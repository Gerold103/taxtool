from pathlib import Path
from typing import Any

import pytest

from support.seals import NOW
from support.yamledit import Edit, drop_key, edit_yaml_file, set_key
from taxtool.business import init_business_dir
from taxtool.check import Finding
from taxtool.errors import TaxError
from taxtool.law import AssetType, PaymentCategory, check_law, load_law

CATEGORIES = "law/payment-categories.yaml"
ASSET_TYPES = "law/asset-types.yaml"


@pytest.fixture
async def business(tmp_path: Path) -> Path:
    """A business directory with the law files the tool ships, which are
    the lists themselves and pass."""
    root = tmp_path / "biz"
    await init_business_dir(root, NOW)
    return root


def edited(root: Path, file: str, edit: Edit) -> None:
    edit_yaml_file(root / ".tax" / file, edit)


async def test_the_shipped_files_pass_and_load(business: Path) -> None:
    assert await check_law(business) == []
    law = await load_law(business)
    assert set(law.payment_categories) == {"in", "out"}
    assert law.payment_categories["out"]["asset-purchase"] == PaymentCategory(
        "Zugang im Anlageverzeichnis, Anlage AVEÜR", "asset", None
    )
    assert law.payment_categories["in"]["revenue"].requires is None
    assert law.payment_categories["out"]["other"].label == (
        "Übrige unbeschränkt abziehbare Betriebsausgaben"
    )
    assert law.asset_types["car"] == AssetType(
        6, "AfA-Tabelle AV, Personenkraftwagen"
    )
    assert law.asset_types["computer"].years == 1


@pytest.mark.parametrize(
    ("file", "edit", "where", "what"),
    [
        (CATEGORIES, set_key("version", 2), CATEGORIES, "version must be 1"),
        (
            CATEGORIES,
            set_key("payment_categories", ["revenue"]),
            f"{CATEGORIES}: payment_categories",
            "must be a mapping with in and out",
        ),
        (
            CATEGORIES,
            set_key("payment_categories.sideways", {}),
            f"{CATEGORIES}: payment_categories",
            "unknown field 'sideways'",
        ),
        (
            CATEGORIES,
            set_key("payment_categories.in", []),
            f"{CATEGORIES}: payment_categories.in",
            "must be a mapping by id",
        ),
        (
            CATEGORIES,
            drop_key("payment_categories.out.telecom.label"),
            f"{CATEGORIES}: payment_categories.out.telecom",
            "label is missing",
        ),
        (
            CATEGORIES,
            set_key("payment_categories.out.telecom.label", ""),
            f"{CATEGORIES}: payment_categories.out.telecom.label",
            "must be text",
        ),
        (
            CATEGORIES,
            set_key("payment_categories.out.telecom.requires", "invoice"),
            f"{CATEGORIES}: payment_categories.out.telecom.requires",
            "must be one of asset",
        ),
        (
            CATEGORIES,
            set_key("payment_categories.out.telecom.line", 44),
            f"{CATEGORIES}: payment_categories.out.telecom",
            "unknown field 'line'",
        ),
        (
            CATEGORIES,
            set_key("payment_categories.out.Telecom", {"label": "x"}),
            f"{CATEGORIES}: payment_categories.out",
            "'Telecom' is not an id: 1 to 63 of a-z, 0-9 and hyphen, "
            "starting with a letter, not ending with a hyphen",
        ),
        (
            CATEGORIES,
            drop_key("payment_categories.out.asset-purchase"),
            f"{CATEGORIES}: payment_categories.out",
            "asset-purchase is missing: the tool computes the register of "
            "assets from it",
        ),
        (
            CATEGORIES,
            drop_key("payment_categories.in.asset-sale.requires"),
            f"{CATEGORIES}: payment_categories.in.asset-sale",
            "must have requires: asset, since the tool computes the register "
            "of assets from it",
        ),
        (
            ASSET_TYPES,
            drop_key("asset_types.computer.years"),
            f"{ASSET_TYPES}: asset_types.computer",
            "years is missing",
        ),
        (
            ASSET_TYPES,
            set_key("asset_types.computer.note", "x"),
            f"{ASSET_TYPES}: asset_types.computer",
            "unknown field 'note'",
        ),
        (
            ASSET_TYPES,
            set_key("asset_types.computer", 1),
            f"{ASSET_TYPES}: asset_types.computer",
            "must be a mapping",
        ),
        (
            ASSET_TYPES,
            drop_key("asset_types"),
            ASSET_TYPES,
            "asset_types is missing",
        ),
    ],
)
async def test_one_mistake_is_one_finding(
    business: Path, file: str, edit: Edit, where: str, what: str
) -> None:
    edited(business, file, edit)
    assert await check_law(business) == [Finding(where, what)]
    with pytest.raises(TaxError, match="do not pass"):
        await load_law(business)


@pytest.mark.parametrize("years", [0, -3, "five", True, 1.5, None])
async def test_a_useful_life_is_whole_years(business: Path, years: Any) -> None:
    edited(business, ASSET_TYPES, set_key("asset_types.computer.years", years))
    assert await check_law(business) == [
        Finding(
            f"{ASSET_TYPES}: asset_types.computer.years",
            "must be a whole number of years, at least 1",
        )
    ]


async def test_a_duplicate_key_is_a_finding(business: Path) -> None:
    (business / ".tax" / ASSET_TYPES).write_text(
        "version: 1\nasset_types:\n  car:\n    years: 6\n  car:\n    years: 8\n"
    )
    assert await check_law(business) == [
        Finding(ASSET_TYPES, "line 5: duplicate key 'car'")
    ]


async def test_a_missing_file_is_a_finding(business: Path) -> None:
    (business / ".tax" / CATEGORIES).unlink()
    assert await check_law(business) == [
        Finding(CATEGORIES, "cannot read: No such file or directory")
    ]
