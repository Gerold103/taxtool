"""The law files: the categories a payment can be for and the kinds of
assets with their useful lives, as `doc/tax/law.md` defines them, read
from `.tax/law/`.

One reader serves two callers, as for the master data. `check_law`
returns every finding; `load_law` returns the data or raises with the same
findings. On top of the file's own rules, the tool computes the register
of assets from the categories `asset-purchase` and `asset-sale`, so those
two must be there with `requires: asset`.
"""

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from taxtool.business import tax_dir
from taxtool.check import Finding, YamlChecks
from taxtool.errors import TaxError

LAW_DIR = "law"
CATEGORIES_FILE = "payment-categories.yaml"
ASSET_TYPES_FILE = "asset-types.yaml"
VERSION = 1
IN = "in"
OUT = "out"
DIRECTIONS = (IN, OUT)
REQUIRES_ASSET = "asset"
ASSET_PURCHASE = "asset-purchase"
ASSET_SALE = "asset-sale"
ASSET_CATEGORIES = ((OUT, ASSET_PURCHASE), (IN, ASSET_SALE))


@dataclass(frozen=True)
class PaymentCategory:
    """What a payment can be for, named after a line of Anlage EUR by the
    form's own label; `requires` is `asset` when the payment must name
    an asset."""

    label: str
    requires: str | None
    comment: str | None


@dataclass(frozen=True)
class AssetType:
    """A kind of asset with the useful life, in whole years, over which it
    is depreciated."""

    years: int
    comment: str | None


@dataclass(frozen=True)
class Law:
    """`payment_categories` holds the categories by id under `in` and
    `out`, the direction of the payments they are for."""

    payment_categories: Mapping[str, Mapping[str, PaymentCategory]]
    asset_types: Mapping[str, AssetType]


class _LawChecks(YamlChecks):
    def payment_categories(
        self,
    ) -> dict[str, dict[str, PaymentCategory]] | None:
        data = self.mapping(f"{LAW_DIR}/{CATEGORIES_FILE}", VERSION)
        if data is None:
            return None
        self.fields("", data, ("version", "payment_categories"))
        directions = data.get("payment_categories")
        if not isinstance(directions, dict):
            if "payment_categories" in data:
                self.note(
                    "payment_categories",
                    f"must be a mapping with {IN} and {OUT}",
                )
            return None
        self.fields("payment_categories", directions, DIRECTIONS)
        categories: dict[str, dict[str, PaymentCategory]] = {}
        declared: dict[str, dict[str, Any]] = {}
        for direction in DIRECTIONS:
            items = self.by_id("payment_categories", directions, direction)
            if items is None:
                continue
            declared[direction] = items
            categories[direction] = self.categories_of(direction, items)
        for direction, name in ASSET_CATEGORIES:
            if direction not in declared:
                continue
            key = f"payment_categories.{direction}"
            if name not in declared[direction]:
                self.note(
                    key,
                    f"{name} is missing: the tool computes the register of "
                    "assets from it",
                )
            else:
                category = categories[direction].get(name)
                if category is not None and category.requires != REQUIRES_ASSET:
                    self.note(
                        f"{key}.{name}",
                        f"must have requires: {REQUIRES_ASSET}, since the "
                        "tool computes the register of assets from it",
                    )
        return categories if len(categories) == len(DIRECTIONS) else None

    def categories_of(
        self, direction: str, items: Mapping[str, Any]
    ) -> dict[str, PaymentCategory]:
        categories: dict[str, PaymentCategory] = {}
        for name, item in items.items():
            here = f"payment_categories.{direction}.{name}"
            if not isinstance(item, dict):
                self.note(here, "must be a mapping")
                continue
            self.fields(here, item, ("label",), ("requires", "comment"))
            label = self.text(here, item, "label")
            requires = self.choice(here, item, "requires", (REQUIRES_ASSET,))
            comment = self.text(here, item, "comment")
            if label is not None:
                categories[name] = PaymentCategory(label, requires, comment)
        return categories

    def whole_years(self, key: str, item: Mapping[str, Any]) -> int | None:
        if "years" not in item:
            return None
        years = item["years"]
        if type(years) is not int or years < 1:
            self.note(
                f"{key}.years", "must be a whole number of years, at least 1"
            )
            return None
        return years

    def asset_types(self) -> dict[str, AssetType] | None:
        data = self.mapping(f"{LAW_DIR}/{ASSET_TYPES_FILE}", VERSION)
        if data is None:
            return None
        self.fields("", data, ("version", "asset_types"))
        items = self.by_id("", data, "asset_types")
        if items is None:
            return None
        types: dict[str, AssetType] = {}
        for name, item in items.items():
            here = f"asset_types.{name}"
            if not isinstance(item, dict):
                self.note(here, "must be a mapping")
                continue
            self.fields(here, item, ("years",), ("comment",))
            years = self.whole_years(here, item)
            comment = self.text(here, item, "comment")
            if years is not None:
                types[name] = AssetType(years, comment)
        return types

    def law(self) -> Law | None:
        categories = self.payment_categories()
        types = self.asset_types()
        if categories is None or types is None or self.findings:
            return None
        return Law(categories, types)


def _read_law(root: Path) -> tuple[Law | None, list[Finding]]:
    checks = _LawChecks(tax_dir(root))
    return checks.law(), checks.findings


async def check_law(root: Path) -> list[Finding]:
    """Every finding about the law files of the business directory, in
    file order; empty when they pass."""
    _, findings = await asyncio.to_thread(_read_law, root)
    return findings


async def load_law(root: Path) -> Law:
    """The law of the business directory; raises TaxError naming every
    finding when the files do not pass."""
    law, findings = await asyncio.to_thread(_read_law, root)
    if law is None:
        listed = "\n".join(str(finding) for finding in findings)
        raise TaxError(f"the law files do not pass tax check law:\n{listed}")
    return law
