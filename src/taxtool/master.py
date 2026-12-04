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
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from taxtool.business import tax_dir
from taxtool.check import Finding
from taxtool.errors import TaxError
from taxtool.yamlfile import read_yaml_file

MASTER_DIR = "master"
BUSINESS_FILE = "business.yaml"
ADDRESSES_FILE = "addresses.yaml"
COUNTERPARTIES_FILE = "counterparties.yaml"
ACCOUNTS_FILE = "accounts.yaml"
VERSION = 1
PLACEHOLDER = "<replace>"
BUSINESS_KINDS = ("freiberuf", "gewerbe")
PROFIT_METHODS = ("euer",)
ACCOUNT_KINDS = ("bank", "cash", "service", "crypto")
_ID = re.compile(r"[a-z][a-z0-9-]{0,62}")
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


def is_id(value: object) -> bool:
    """1 to 63 characters from a-z, 0-9 and hyphen, starting with a letter
    and not ending with a hyphen."""
    return (
        isinstance(value, str)
        and _ID.fullmatch(value) is not None
        and not value.endswith("-")
    )


def is_iban(value: str) -> bool:
    """Shape and mod-97 check digits of an IBAN without spaces."""
    if _IBAN.fullmatch(value) is None:
        return False
    rearranged = value[4:] + value[:4]
    digits = "".join(str(int(c, 36)) for c in rearranged)
    return int(digits) % 97 == 1


@dataclass
class _Reader:
    """Reads the four files in order. The ids declared by `addresses.yaml`
    and `counterparties.yaml` are kept for the references the later files
    make, and are None when the file was too broken to say which ids it
    declares, in which case the references are not checked."""

    tax: Path
    findings: list[Finding] = field(default_factory=list)
    address_ids: set[str] | None = None
    counterparty_ids: set[str] | None = None

    def note(self, where: str, what: str) -> None:
        self.findings.append(Finding(where, what))

    def mapping(self, file_name: str) -> dict[str, Any] | None:
        """The file's top-level mapping of the expected version."""
        where = f"{MASTER_DIR}/{file_name}"
        try:
            data = read_yaml_file(self.tax / MASTER_DIR / file_name)
        except TaxError as error:
            self.note(where, str(error))
            return None
        if not isinstance(data, dict):
            self.note(where, "must be a mapping")
            return None
        if data.get("version") != VERSION:
            self.note(where, f"version must be {VERSION}")
            return None
        return {str(key): value for key, value in data.items()}

    def fields(
        self,
        where: str,
        data: Mapping[str, Any],
        required: Sequence[str],
        optional: Sequence[str] = (),
    ) -> bool:
        """Every required key present and no unknown one; the values are
        checked by the caller."""
        complete = True
        for key in required:
            if key not in data:
                self.note(where, f"{key} is missing")
                complete = False
        for key in data:
            if key not in required and key not in optional:
                self.note(where, f"unknown field {key!r}")
        return complete

    def text(self, where: str, data: Mapping[str, Any], key: str) -> str | None:
        """A required text value; None when absent, which `fields` has
        already noted, or wrong."""
        if key not in data:
            return None
        value = data[key]
        if not isinstance(value, str) or not value.strip():
            self.note(f"{where}.{key}", "must be text")
            return None
        if value == PLACEHOLDER:
            self.note(f"{where}.{key}", "placeholder left from init")
        return value

    def choice(
        self,
        where: str,
        data: Mapping[str, Any],
        key: str,
        allowed: Sequence[str],
    ) -> str | None:
        value = self.text(where, data, key)
        if value is not None and value != PLACEHOLDER and value not in allowed:
            self.note(f"{where}.{key}", f"must be one of {', '.join(allowed)}")
        return value

    def day(self, where: str, value: Any) -> date | None:
        if value == PLACEHOLDER:
            self.note(where, "placeholder left from init")
            return None
        if isinstance(value, str):
            try:
                return date.fromisoformat(value)
            except ValueError:
                pass
        elif type(value) is date:
            return value
        self.note(where, "must be a date, YYYY-MM-DD")
        return None

    def by_id(
        self, where: str, data: Mapping[str, Any], key: str
    ) -> dict[str, Any] | None:
        """The mapping under `key` with every key a valid id; None when
        there is no such mapping."""
        if key not in data:
            return None
        items = data[key]
        if not isinstance(items, dict):
            self.note(f"{where}.{key}", "must be a mapping by id")
            return None
        for name in items:
            if not is_id(name):
                self.note(
                    f"{where}.{key}",
                    f"{name!r} is not an id: 1 to 63 of a-z, 0-9 and "
                    "hyphen, starting with a letter, not ending with a "
                    "hyphen",
                )
        return {str(name): item for name, item in items.items() if is_id(name)}

    def address_periods(
        self, where: str, value: Any
    ) -> tuple[AddressPeriod, ...]:
        if not isinstance(value, list):
            self.note(where, "must be a list of periods")
            return ()
        periods = []
        for index, item in enumerate(value):
            here = f"{where}[{index}]"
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

    def addresses(self) -> dict[str, Address]:
        where = f"{MASTER_DIR}/{ADDRESSES_FILE}"
        data = self.mapping(ADDRESSES_FILE)
        if data is None:
            return {}
        self.fields(where, data, ("version", "addresses"))
        items = self.by_id(where, data, "addresses")
        if items is None:
            return {}
        self.address_ids = set(items)
        addresses: dict[str, Address] = {}
        for name, item in items.items():
            here = f"{where}: addresses.{name}"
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

    def postal_code(self, where: str, data: Mapping[str, Any]) -> str | None:
        if "postal_code" in data and not isinstance(data["postal_code"], str):
            self.note(
                f"{where}.postal_code",
                "must be text: quote it, since YAML reads a leading zero "
                "away from a number",
            )
            return None
        return self.text(where, data, "postal_code")

    def timezone(self, where: str, data: Mapping[str, Any]) -> ZoneInfo | None:
        name = self.text(where, data, "timezone")
        if name is None:
            return None
        try:
            return ZoneInfo(name)
        except (ZoneInfoNotFoundError, ValueError):
            self.note(
                f"{where}.timezone",
                f"{name!r} is not an IANA zone name such as Europe/Berlin",
            )
            return None

    def business(self) -> Business | None:
        where = f"{MASTER_DIR}/{BUSINESS_FILE}"
        data = self.mapping(BUSINESS_FILE)
        if data is None:
            return None
        self.fields(
            where,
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
        name = self.text(where, data, "name")
        owner = self.text(where, data, "owner")
        kind = self.choice(where, data, "kind", BUSINESS_KINDS)
        tax_number = self.text(where, data, "tax_number")
        profit_method = self.choice(
            where, data, "profit_method", PROFIT_METHODS
        )
        timezone = self.timezone(where, data)
        periods: tuple[AddressPeriod, ...] = ()
        if "addresses" in data:
            periods = self.address_periods(
                f"{where}: addresses", data["addresses"]
            )
            if periods and all(p.end is not None for p in periods):
                self.note(
                    f"{where}: addresses",
                    "no address is in use: every period has a to",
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
        where = f"{MASTER_DIR}/{COUNTERPARTIES_FILE}"
        data = self.mapping(COUNTERPARTIES_FILE)
        if data is None:
            return {}
        self.fields(where, data, ("version", "counterparties"))
        items = self.by_id(where, data, "counterparties")
        if items is None:
            return {}
        self.counterparty_ids = set(items)
        counterparties: dict[str, Counterparty] = {}
        for name, item in items.items():
            here = f"{where}: counterparties.{name}"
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

    def iban(self, where: str, data: Mapping[str, Any]) -> str | None:
        value = self.text(where, data, "iban")
        if value is None or value == PLACEHOLDER:
            return value
        iban = value.replace(" ", "")
        if not is_iban(iban):
            self.note(f"{where}.iban", f"{value!r} is not a valid IBAN")
            return None
        return iban

    def accounts(self) -> dict[str, Account]:
        where = f"{MASTER_DIR}/{ACCOUNTS_FILE}"
        data = self.mapping(ACCOUNTS_FILE)
        if data is None:
            return {}
        self.fields(where, data, ("version", "accounts"))
        items = self.by_id(where, data, "accounts")
        if items is None:
            return {}
        accounts: dict[str, Account] = {}
        for name, item in items.items():
            here = f"{where}: accounts.{name}"
            if not isinstance(item, dict):
                self.note(here, "must be a mapping")
                continue
            kind = self.choice(here, item, "kind", ACCOUNT_KINDS)
            if kind == "bank":
                self.fields(here, item, ("kind", "name", "currency", "iban"))
            elif kind == "crypto":
                self.fields(
                    here,
                    item,
                    ("kind", "name", "currency", "wallet"),
                    ("broker",),
                )
            elif kind in ACCOUNT_KINDS:
                self.fields(here, item, ("kind", "name", "currency"))
            else:
                # The kind is wrong, which is the finding; which of the
                # kind-specific fields belong here cannot be said.
                self.fields(
                    here,
                    item,
                    ("kind", "name", "currency"),
                    ("iban", "wallet", "broker"),
                )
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
    reader = _Reader(tax_dir(root))
    return reader.master_data(), reader.findings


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
