from datetime import date
from pathlib import Path

import pytest
import yaml

from support.seals import NOW
from taxtool.business import init_business_dir, var_dir
from taxtool.logs import LogEvent, log_day_dir, withdraw_log, write_log

DAY = date(2026, 12, 7)
EVENTS = [
    LogEvent("file-added", "2026-12-07 10:00:00+01:00", {"path": "a.txt"}),
    LogEvent(
        "file-moved",
        "2026-12-07 10:00:00+01:00",
        {"from": "in/scan.pdf", "to": "docs/scan.pdf", "comment": "filed"},
    ),
]


@pytest.fixture
async def business(tmp_path: Path) -> Path:
    root = tmp_path / "biz"
    await init_business_dir(root, NOW)
    return root


async def test_a_log_is_written_as_the_events_in_order(business: Path) -> None:
    path = await write_log(business, DAY, EVENTS)
    assert path == log_day_dir(business, DAY) / "log_000001.yaml"
    assert path.relative_to(business).as_posix() == (
        ".tax/logs/2026/12/07/log_000001.yaml"
    )
    text = path.read_text()
    assert text.startswith(
        "- type: file-added\n  time: '2026-12-07 10:00:00+01:00'\n"
        "  path: a.txt\n"
    )
    assert yaml.safe_load(text) == [event.to_mapping() for event in EVENTS]
    assert list(var_dir(business).iterdir()) == []


async def test_logs_of_one_day_are_numbered_in_order(business: Path) -> None:
    first = await write_log(business, DAY, EVENTS)
    second = await write_log(business, DAY, EVENTS[:1])
    other_day = await write_log(business, date(2026, 12, 8), EVENTS[:1])
    assert first.name == "log_000001.yaml"
    assert second.name == "log_000002.yaml"
    assert other_day.name == "log_000001.yaml"
    (log_day_dir(business, DAY) / "log_000007.yaml").write_text("[]\n")
    (log_day_dir(business, DAY) / "notes.txt").write_text("not a log\n")
    assert (await write_log(business, DAY, EVENTS)).name == "log_000008.yaml"


async def test_a_withdrawn_log_waits_in_var_for_the_next(
    business: Path,
) -> None:
    path = await write_log(business, DAY, EVENTS)
    await withdraw_log(business, path)
    assert not path.exists()
    assert [p.name for p in var_dir(business).iterdir()] == ["log.yaml.tmp"]
    again = await write_log(business, DAY, EVENTS[:1])
    assert again == path
    assert list(var_dir(business).iterdir()) == []
