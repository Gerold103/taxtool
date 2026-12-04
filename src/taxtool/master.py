"""Master data: the business, its addresses, counterparties and accounts
as `doc/tax/master.md` defines them, read from `.tax/master/`.

One reader serves two callers. `check_master` returns every finding, so
the owner fixes them all at once; `load_master` returns the data or
raises with the same findings, so nothing works on master data that does
not pass. The reader notes a finding and goes on wherever it can, and a
value it could not read is left out of the data.
"""

import asyncio
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from taxtool.business import tax_dir
from taxtool.check import PLACEHOLDER, Finding, YamlChecks, child_key
from taxtool.errors import TaxError

MASTER_DIR = "master"
BUSINESS_FILE = "business.yaml"
ADDRESSES_FILE = "addresses.yaml"
COUNTERPARTIES_FILE = "counterparties.yaml"
ACCOUNTS_FILE = "accounts.yaml"
VERSION = 1
BUSINESS_KINDS = ("freiberuf", "gewerbe")
PROFIT_METHODS = ("euer",)
ACCOUNT_KINDS = ("bank", "cash", "service", "crypto")
_IBAN = re.compile(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}")
_CURRENCY = re.compile(r"[A-Z][A-Z0-9]{2,9}")


@dataclass(frozen=True)
class Address:
    """A place; it never changes once an entry refers to its id."""

    street: str
    postal_code: str
    city: str
    country: str


@dataclass(frozen=True)
class AddressPeriod:
    """Who was at an address from `start` to `end`, open when `end` is
    None."""

    address: str
    start: date
    end: date | None


@dataclass(frozen=True)
class Business:
    name: str
    owner: str
    kind: str
    tax_number: str
    profit_method: str
    timezone: ZoneInfo
    addresses: tuple[AddressPeriod, ...]


@dataclass(frozen=True)
class Counterparty:
    name: str
    addresses: tuple[AddressPeriod, ...]


@dataclass(frozen=True)
class Account:
    """One place money is held or moves through, kept in `currency`."""

    kind: str
    name: str
    currency: str
    iban: str | None
    wallet: str | None
    broker: str | None


@dataclass(frozen=True)
class MasterData:
    business: Business
    addresses: Mapping[str, Address]
    counterparties: Mapping[str, Counterparty]
    accounts: Mapping[str, Account]


def is_iban(value: str) -> bool:
    """Shape and mod-97 check digits of an IBAN without spaces."""
    if _IBAN.fullmatch(value) is None:
        return False
    rearranged = value[4:] + value[:4]
    digits = "".join(str(int(c, 36)) for c in rearranged)
    return int(digits) % 97 == 1


@dataclass
class _MasterChecks(YamlChecks):
    """Reads the four files in order. The ids declared by `addresses.yaml`
    and `counterparties.yaml` are kept for the references the later files
    make, and are None when the file was too broken to say which ids it
    declares, in which case the references are not checked."""

    address_ids: set[str] | None = None
    counterparty_ids: set[str] | None = None

    def master_file(self, file_name: str) -> dict[str, Any] | None:
        return self.mapping(f"{MASTER_DIR}/{file_name}", VERSION)

    def day(self, key: str, value: Any) -> date | None:
        if value == PLACEHOLDER:
            self.note(key, "placeholder left from init")
            return None
        if isinstance(value, str):
            try:
                return date.fromisoformat(value)
            except ValueError:
                pass
        elif type(value) is date:
            return value
        self.note(key, "must be a date, YYYY-MM-DD")
        return None

    def address_periods(
        self, key: str, value: Any
    ) -> tuple[AddressPeriod, ...]:
        if not isinstance(value, list):
            self.note(key, "must be a list of periods")
            return ()
        periods = []
        for index, item in enumerate(value):
            here = f"{key}[{index}]"
            if not isinstance(item, dict):
                self.note(here, "must be a mapping with address and from")
                continue
            if not self.fields(here, item, ("address", "from"), ("to",)):
                continue
            address = item["address"]
            if not isinstance(address, str):
                self.note(f"{here}.address", "must be an id")
                continue
            if self.address_ids is not None and address not in self.address_ids:
                self.note(
                    f"{here}.address", f"{address!r} is not in {ADDRESSES_FILE}"
                )
                continue
            start = self.day(f"{here}.from", item["from"])
            end = self.day(f"{here}.to", item["to"]) if "to" in item else None
            if start is None or ("to" in item and end is None):
                continue
            if end is not None and end < start:
                self.note(f"{here}.to", "is before from")
                continue
            periods.append(AddressPeriod(address, start, end))
        return tuple(periods)

    def postal_code(self, key: str, data: Mapping[str, Any]) -> str | None:
        if "postal_code" in data and not isinstance(data["postal_code"], str):
            self.note(
                child_key(key, "postal_code"),
                "must be text: quote it, since YAML reads a leading zero "
                "away from a number",
            )
            return None
        return self.text(key, data, "postal_code")

    def addresses(self) -> dict[str, Address]:
        data = self.master_file(ADDRESSES_FILE)
        if data is None:
            return {}
        self.fields("", data, ("version", "addresses"))
        items = self.by_id("", data, "addresses")
        if items is None:
            return {}
        self.address_ids = set(items)
        addresses: dict[str, Address] = {}
        for name, item in items.items():
            here = f"addresses.{name}"
            if not isinstance(item, dict):
                self.note(here, "must be a mapping")
                continue
            self.fields(
                here, item, ("street", "postal_code", "city", "country")
            )
            street = self.text(here, item, "street")
            postal_code = self.postal_code(here, item)
            city = self.text(here, item, "city")
            country = self.text(here, item, "country")
            if None not in (street, postal_code, city, country):
                addresses[name] = Address(
                    street or "", postal_code or "", city or "", country or ""
                )
        return addresses

    def timezone(self, data: Mapping[str, Any]) -> ZoneInfo | None:
        name = self.text("", data, "timezone")
        if name is None:
            return None
        try:
            return ZoneInfo(name)
        except (ZoneInfoNotFoundError, ValueError):
            self.note(
                "timezone",
                f"{name!r} is not an IANA zone name such as Europe/Berlin",
            )
            return None

    def business(self) -> Business | None:
        data = self.master_file(BUSINESS_FILE)
        if data is None:
            return None
        self.fields(
            "",
            data,
            (
                "version",
                "name",
                "owner",
                "kind",
                "tax_number",
                "profit_method",
                "timezone",
                "addresses",
            ),
        )
        name = self.text("", data, "name")
        owner = self.text("", data, "owner")
        kind = self.choice("", data, "kind", BUSINESS_KINDS)
        tax_number = self.text("", data, "tax_number")
        profit_method = self.choice("", data, "profit_method", PROFIT_METHODS)
        timezone = self.timezone(data)
        periods: tuple[AddressPeriod, ...] = ()
        if "addresses" in data:
            periods = self.address_periods("addresses", data["addresses"])
            if periods and all(p.end is not None for p in periods):
                self.note(
                    "addresses", "no address is in use: every period has a to"
                )
        if (
            None in (name, owner, kind, tax_number, profit_method, timezone)
            or not periods
        ):
            return None
        return Business(
            name or "",
            owner or "",
            kind or "",
            tax_number or "",
            profit_method or "",
            timezone or ZoneInfo("UTC"),
            periods,
        )

    def counterparties(self) -> dict[str, Counterparty]:
        data = self.master_file(COUNTERPARTIES_FILE)
        if data is None:
            return {}
        self.fields("", data, ("version", "counterparties"))
        items = self.by_id("", data, "counterparties")
        if items is None:
            return {}
        self.counterparty_ids = set(items)
        counterparties: dict[str, Counterparty] = {}
        for name, item in items.items():
            here = f"counterparties.{name}"
            if not isinstance(item, dict):
                self.note(here, "must be a mapping")
                continue
            self.fields(here, item, ("name",), ("addresses",))
            shown = self.text(here, item, "name")
            periods: tuple[AddressPeriod, ...] = ()
            if "addresses" in item:
                periods = self.address_periods(
                    f"{here}.addresses", item["addresses"]
                )
            if shown is not None:
                counterparties[name] = Counterparty(shown, periods)
        return counterparties

    def iban(self, key: str, data: Mapping[str, Any]) -> str | None:
        value = self.text(key, data, "iban")
        if value is None or value == PLACEHOLDER:
            return value
        iban = value.replace(" ", "")
        if not is_iban(iban):
            self.note(child_key(key, "iban"), f"{value!r} is not a valid IBAN")
            return None
        return iban

    def account_fields(
        self, key: str, item: Mapping[str, Any], kind: str | None
    ) -> None:
        if kind == "bank":
            self.fields(key, item, ("kind", "name", "currency", "iban"))
        elif kind == "crypto":
            self.fields(
                key, item, ("kind", "name", "currency", "wallet"), ("broker",)
            )
        elif kind in ACCOUNT_KINDS:
            self.fields(key, item, ("kind", "name", "currency"))
        else:
            # The kind is wrong, which is the finding; which of the
            # kind-specific fields belong here cannot be said.
            self.fields(
                key,
                item,
                ("kind", "name", "currency"),
                ("iban", "wallet", "broker"),
            )

    def accounts(self) -> dict[str, Account]:
        data = self.master_file(ACCOUNTS_FILE)
        if data is None:
            return {}
        self.fields("", data, ("version", "accounts"))
        items = self.by_id("", data, "accounts")
        if items is None:
            return {}
        accounts: dict[str, Account] = {}
        for name, item in items.items():
            here = f"accounts.{name}"
            if not isinstance(item, dict):
                self.note(here, "must be a mapping")
                continue
            kind = self.choice(here, item, "kind", ACCOUNT_KINDS)
            self.account_fields(here, item, kind)
            shown = self.text(here, item, "name")
            currency = self.text(here, item, "currency")
            if currency is not None and _CURRENCY.fullmatch(currency) is None:
                self.note(
                    f"{here}.currency",
                    f"{currency!r} is not a currency or asset code such as "
                    "EUR or BTC",
                )
                currency = None
            iban = self.iban(here, item) if kind == "bank" else None
            wallet = (
                self.text(here, item, "wallet") if kind == "crypto" else None
            )
            broker = (
                self.text(here, item, "broker") if kind == "crypto" else None
            )
            if (
                broker is not None
                and self.counterparty_ids is not None
                and broker not in self.counterparty_ids
            ):
                self.note(
                    f"{here}.broker",
                    f"{broker!r} is not in {COUNTERPARTIES_FILE}",
                )
                broker = None
            if None in (kind, shown, currency):
                continue
            if (kind == "bank" and iban is None) or (
                kind == "crypto" and wallet is None
            ):
                continue
            accounts[name] = Account(
                kind or "", shown or "", currency or "", iban, wallet, broker
            )
        return accounts

    def master_data(self) -> MasterData | None:
        addresses = self.addresses()
        business = self.business()
        counterparties = self.counterparties()
        accounts = self.accounts()
        if business is None or self.findings:
            return None
        return MasterData(business, addresses, counterparties, accounts)


def _read_master(root: Path) -> tuple[MasterData | None, list[Finding]]:
    checks = _MasterChecks(tax_dir(root))
    return checks.master_data(), checks.findings


async def check_master(root: Path) -> list[Finding]:
    """Every finding about the master files of the business directory,
    in file order; empty when they pass."""
    _, findings = await asyncio.to_thread(_read_master, root)
    return findings


async def load_master(root: Path) -> MasterData:
    """The master data of the business directory; raises TaxError naming
    every finding when the files do not pass."""
    data, findings = await asyncio.to_thread(_read_master, root)
    if data is None:
        listed = "\n".join(str(finding) for finding in findings)
        raise TaxError(
            f"the master files do not pass tax check master:\n{listed}"
        )
    return data
