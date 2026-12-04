"""The master files of doc/tax/master.md as Python values, which pass
`tax check master`, and a writer that puts one of them into a business
directory. Shared by the master and command line tests."""

from datetime import date
from pathlib import Path
from typing import Any

import yaml

ADDRESSES: dict[str, Any] = {
    "version": 1,
    "addresses": {
        "berlin-mitte": {
            "street": "Musterstrasse 1",
            "postal_code": "10115",
            "city": "Berlin",
            "country": "Germany",
        },
        "london": {
            "street": "1 Example Road",
            "postal_code": "EC1A 1BB",
            "city": "London",
            "country": "United Kingdom",
        },
    },
}
BUSINESS: dict[str, Any] = {
    "version": 1,
    "name": "Max Mustermann IT-Beratung",
    "owner": "Max Mustermann",
    "kind": "freiberuf",
    "tax_number": "12/345/67890",
    "profit_method": "euer",
    "timezone": "Europe/Berlin",
    "addresses": [{"address": "berlin-mitte", "from": date(2024, 1, 1)}],
}
COUNTERPARTIES: dict[str, Any] = {
    "version": 1,
    "counterparties": {
        "telekom": {"name": "Telekom Deutschland GmbH"},
        "acme": {
            "name": "ACME Ltd",
            "addresses": [
                {
                    "address": "london",
                    "from": "2025-03-01",
                    "to": "2025-12-31",
                },
                {"address": "london", "from": "2026-01-01"},
            ],
        },
    },
}
ACCOUNTS: dict[str, Any] = {
    "version": 1,
    "accounts": {
        "giro": {
            "kind": "bank",
            "name": "Geschaeftskonto",
            "iban": "DE02 1203 0000 0000 2020 51",
            "currency": "EUR",
        },
        "kasse": {"kind": "cash", "name": "Bargeld", "currency": "EUR"},
        "btc": {
            "kind": "crypto",
            "name": "Bitcoin wallet",
            "wallet": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
            "broker": "acme",
            "currency": "BTC",
        },
    },
}
FILES: dict[str, dict[str, Any]] = {
    "addresses.yaml": ADDRESSES,
    "business.yaml": BUSINESS,
    "counterparties.yaml": COUNTERPARTIES,
    "accounts.yaml": ACCOUNTS,
}


def write_master(root: Path, file_name: str, data: dict[str, Any]) -> None:
    text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    (root / ".tax" / "master" / file_name).write_text(text, encoding="utf-8")
