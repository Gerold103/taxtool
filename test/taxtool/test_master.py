from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest
import yaml

from support.master import ADDRESSES, FILES, write_master
from taxtool.business import init_business_dir
from taxtool.check import Finding
from taxtool.errors import TaxError
from taxtool.master import (
    Account,
    Address,
    AddressPeriod,
    Business,
    Counterparty,
    check_master,
    is_iban,
    is_id,
    load_master,
)

type Edit = Callable[[dict[str, Any]], None]


@pytest.fixture
async def business(tmp_path: Path) -> Path:
    """A business directory whose master files are the examples of
    doc/tax/master.md, which pass."""
    root = tmp_path / "biz"
    await init_business_dir(root)
    for file_name, data in FILES.items():
        write_master(root, file_name, data)
    return root


def edited(root: Path, file_name: str, edit: Edit) -> None:
    data = yaml.safe_load(
        (root / ".tax" / "master" / file_name).read_text(encoding="utf-8")
    )
    edit(data)
    write_master(root, file_name, data)


async def test_the_examples_pass_and_load(business: Path) -> None:
    assert await check_master(business) == []
    master = await load_master(business)
    assert master.business == Business(
        "Max Mustermann IT-Beratung",
        "Max Mustermann",
        "freiberuf",
        "12/345/67890",
        "euer",
        ZoneInfo("Europe/Berlin"),
        (AddressPeriod("berlin-mitte", date(2024, 1, 1), None),),
    )
    assert master.addresses["london"] == Address(
        "1 Example Road", "EC1A 1BB", "London", "United Kingdom"
    )
    assert master.counterparties["acme"] == Counterparty(
        "ACME Ltd",
        (
            AddressPeriod("london", date(2025, 3, 1), date(2025, 12, 31)),
            AddressPeriod("london", date(2026, 1, 1), None),
        ),
    )
    assert master.counterparties["telekom"] == Counterparty(
        "Telekom Deutschland GmbH", ()
    )
    assert master.accounts["giro"] == Account(
        "bank", "Geschaeftskonto", "EUR", "DE02120300000000202051", None, None
    )
    assert master.accounts["btc"].broker == "acme"
    assert master.accounts["kasse"].iban is None


async def test_the_skeleton_reports_exactly_its_placeholders(
    tmp_path: Path,
) -> None:
    root = tmp_path / "biz"
    await init_business_dir(root)
    placeholder = "placeholder left from init"
    assert await check_master(root) == [
        Finding("master/addresses.yaml: addresses.office.street", placeholder),
        Finding(
            "master/addresses.yaml: addresses.office.postal_code", placeholder
        ),
        Finding("master/addresses.yaml: addresses.office.city", placeholder),
        Finding("master/business.yaml.name", placeholder),
        Finding("master/business.yaml.owner", placeholder),
        Finding("master/business.yaml.kind", placeholder),
        Finding("master/business.yaml.tax_number", placeholder),
        Finding("master/business.yaml: addresses[0].from", placeholder),
        Finding("master/accounts.yaml: accounts.giro.name", placeholder),
        Finding("master/accounts.yaml: accounts.giro.iban", placeholder),
    ]
    with pytest.raises(TaxError, match="do not pass") as failure:
        await load_master(root)
    assert "master/business.yaml.name: placeholder" in str(failure.value)


def set_key(path: str, value: Any) -> Edit:
    def edit(data: dict[str, Any]) -> None:
        target = data
        *parents, last = path.split(".")
        for key in parents:
            target = target[key]
        target[last] = value

    return edit


def drop_key(path: str) -> Edit:
    def edit(data: dict[str, Any]) -> None:
        target = data
        *parents, last = path.split(".")
        for key in parents:
            target = target[key]
        del target[last]

    return edit


@pytest.mark.parametrize(
    ("file_name", "edit", "where", "what"),
    [
        (
            "business.yaml",
            set_key("version", 2),
            "master/business.yaml",
            "version must be 1",
        ),
        (
            "business.yaml",
            set_key("fax", "none"),
            "master/business.yaml",
            "unknown field 'fax'",
        ),
        (
            "business.yaml",
            drop_key("owner"),
            "master/business.yaml",
            "owner is missing",
        ),
        (
            "business.yaml",
            set_key("name", ""),
            "master/business.yaml.name",
            "must be text",
        ),
        (
            "business.yaml",
            set_key("kind", "verein"),
            "master/business.yaml.kind",
            "must be one of freiberuf, gewerbe",
        ),
        (
            "business.yaml",
            set_key("profit_method", "bilanz"),
            "master/business.yaml.profit_method",
            "must be one of euer",
        ),
        (
            "business.yaml",
            set_key("timezone", "Europe/Atlantis"),
            "master/business.yaml.timezone",
            "'Europe/Atlantis' is not an IANA zone name such as Europe/Berlin",
        ),
        (
            "business.yaml",
            set_key("addresses", "berlin-mitte"),
            "master/business.yaml: addresses",
            "must be a list of periods",
        ),
        (
            "business.yaml",
            set_key("addresses", [{"address": "paris", "from": "2024-01-01"}]),
            "master/business.yaml: addresses[0].address",
            "'paris' is not in addresses.yaml",
        ),
        (
            "business.yaml",
            set_key("addresses", [{"address": "berlin-mitte", "from": "soon"}]),
            "master/business.yaml: addresses[0].from",
            "must be a date, YYYY-MM-DD",
        ),
        (
            "business.yaml",
            set_key("addresses", [{"address": "berlin-mitte"}]),
            "master/business.yaml: addresses[0]",
            "from is missing",
        ),
        (
            "business.yaml",
            set_key(
                "addresses",
                [
                    {
                        "address": "berlin-mitte",
                        "from": "2024-01-01",
                        "to": "2023-12-31",
                    }
                ],
            ),
            "master/business.yaml: addresses[0].to",
            "is before from",
        ),
        (
            "business.yaml",
            set_key(
                "addresses",
                [
                    {
                        "address": "berlin-mitte",
                        "from": "2024-01-01",
                        "to": "2024-12-31",
                    }
                ],
            ),
            "master/business.yaml: addresses",
            "no address is in use: every period has a to",
        ),
        (
            "addresses.yaml",
            set_key("addresses.berlin-mitte.postal_code", 10115),
            "master/addresses.yaml: addresses.berlin-mitte.postal_code",
            "must be text: quote it, since YAML reads a leading zero away "
            "from a number",
        ),
        (
            "addresses.yaml",
            set_key("addresses.Berlin", ADDRESSES["addresses"]["london"]),
            "master/addresses.yaml.addresses",
            "'Berlin' is not an id: 1 to 63 of a-z, 0-9 and hyphen, starting "
            "with a letter, not ending with a hyphen",
        ),
        (
            "addresses.yaml",
            set_key("addresses", []),
            "master/addresses.yaml.addresses",
            "must be a mapping by id",
        ),
        (
            "counterparties.yaml",
            set_key("counterparties.telekom", "Telekom"),
            "master/counterparties.yaml: counterparties.telekom",
            "must be a mapping",
        ),
        (
            "counterparties.yaml",
            drop_key("counterparties.telekom.name"),
            "master/counterparties.yaml: counterparties.telekom",
            "name is missing",
        ),
        (
            "accounts.yaml",
            drop_key("accounts.giro.iban"),
            "master/accounts.yaml: accounts.giro",
            "iban is missing",
        ),
        (
            "accounts.yaml",
            set_key("accounts.kasse.iban", "DE02120300000000202051"),
            "master/accounts.yaml: accounts.kasse",
            "unknown field 'iban'",
        ),
        (
            "accounts.yaml",
            set_key("accounts.giro.iban", "DE03120300000000202051"),
            "master/accounts.yaml: accounts.giro.iban",
            "'DE03120300000000202051' is not a valid IBAN",
        ),
        (
            "accounts.yaml",
            drop_key("accounts.btc.wallet"),
            "master/accounts.yaml: accounts.btc",
            "wallet is missing",
        ),
        (
            "accounts.yaml",
            set_key("accounts.giro.broker", "acme"),
            "master/accounts.yaml: accounts.giro",
            "unknown field 'broker'",
        ),
        (
            "accounts.yaml",
            set_key("accounts.btc.broker", "kraken"),
            "master/accounts.yaml: accounts.btc.broker",
            "'kraken' is not in counterparties.yaml",
        ),
        (
            "accounts.yaml",
            set_key("accounts.giro.currency", "eur"),
            "master/accounts.yaml: accounts.giro.currency",
            "'eur' is not a currency or asset code such as EUR or BTC",
        ),
        (
            "accounts.yaml",
            set_key("accounts.giro.kind", "sparbuch"),
            "master/accounts.yaml: accounts.giro.kind",
            "must be one of bank, cash, service, crypto",
        ),
    ],
)
async def test_one_mistake_is_one_finding(
    business: Path, file_name: str, edit: Edit, where: str, what: str
) -> None:
    edited(business, file_name, edit)
    assert await check_master(business) == [Finding(where, what)]
    with pytest.raises(TaxError, match="do not pass"):
        await load_master(business)


async def test_a_missing_file_is_a_finding(business: Path) -> None:
    (business / ".tax" / "master" / "accounts.yaml").unlink()
    assert await check_master(business) == [
        Finding(
            "master/accounts.yaml", "cannot read: No such file or directory"
        )
    ]


async def test_a_file_that_is_not_yaml_is_a_finding(business: Path) -> None:
    (business / ".tax" / "master" / "accounts.yaml").write_text("- [\n")
    [finding] = await check_master(business)
    assert finding.where == "master/accounts.yaml"
    assert finding.what.startswith("line 2: ")


async def test_a_list_instead_of_a_mapping_is_a_finding(
    business: Path,
) -> None:
    (business / ".tax" / "master" / "accounts.yaml").write_text("- giro\n")
    assert await check_master(business) == [
        Finding("master/accounts.yaml", "must be a mapping")
    ]


async def test_a_duplicate_id_is_a_finding(business: Path) -> None:
    (business / ".tax" / "master" / "counterparties.yaml").write_text(
        "version: 1\ncounterparties:\n  acme:\n    name: A\n  acme:\n"
        "    name: B\n"
    )
    assert await check_master(business) == [
        Finding("master/counterparties.yaml", "line 5: duplicate key 'acme'")
    ]


async def test_findings_come_in_file_order(business: Path) -> None:
    edited(business, "accounts.yaml", set_key("accounts.giro.currency", "x"))
    edited(business, "addresses.yaml", drop_key("addresses.london.city"))
    edited(business, "business.yaml", set_key("kind", "verein"))
    assert [f.where for f in await check_master(business)] == [
        "master/addresses.yaml: addresses.london",
        "master/business.yaml.kind",
        "master/accounts.yaml: accounts.giro.currency",
    ]


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        ("a", True),
        ("giro-2", True),
        ("a" * 63, True),
        ("a" * 64, False),
        ("2giro", False),
        ("giro-", False),
        ("Giro", False),
        ("", False),
        (7, False),
    ],
)
def test_is_id(value: object, valid: bool) -> None:
    assert is_id(value) is valid


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        ("DE02120300000000202051", True),
        ("GB82WEST12345698765432", True),
        ("DE03120300000000202051", False),
        ("DE02 1203", False),
        ("de02120300000000202051", False),
    ],
)
def test_is_iban(value: str, valid: bool) -> None:
    assert is_iban(value) is valid
