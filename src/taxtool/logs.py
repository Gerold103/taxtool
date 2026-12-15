"""The event logs under `.tax/logs/`: one YAML file per seal that records
events, at `logs/<YYYY>/<MM>/<DD>/log_<NNNNNN>.yaml` for the local day of
the seal, numbered from 000001 within the day.

A log is written whole, as `.tax/var/log.yaml.tmp` renamed into place,
and `tax seal` seals right after; a seal that fails moves the file back
to `.tax/var/`, so that a log no seal lists is left only by a crash. Each
event is a mapping with `type` and `time` first, then the fields of its
type; `doc/tax/entries.md` defines them.
"""

import asyncio
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

import yaml

from taxtool.business import LOGS_DIR, TAX_DIR, tax_dir, var_dir
from taxtool.errors import TaxError

LOG_TEMP_FILE = "log.yaml.tmp"
NUMBER_WIDTH = 6
_LOG_NAME = re.compile(r"log_(\d{6})\.yaml")


@dataclass(frozen=True)
class LogEvent:
    """One event as a log holds it: its type, the local time it was
    recorded with the offset, and the fields of its type in order."""

    type: str
    time: str
    fields: Mapping[str, Any]

    def to_mapping(self) -> dict[str, Any]:
        return {"type": self.type, "time": self.time, **self.fields}


@dataclass(frozen=True)
class EventFields:
    """The fields an event type carries besides `type` and `time`."""

    required: frozenset[str]
    optional: frozenset[str] = frozenset()


EVENT_FIELDS: Mapping[str, EventFields] = {
    "file-added": EventFields(frozenset({"path"}), frozenset({"comment"})),
    "file-moved": EventFields(
        frozenset({"from", "to"}), frozenset({"comment"})
    ),
    "file-amended": EventFields(frozenset({"path", "why"})),
    "file-deleted": EventFields(frozenset({"path", "why"})),
    "log-amended": EventFields(frozenset({"path", "why"})),
}


def event_problems(event: LogEvent) -> list[str]:
    """What is wrong with one event as `doc/tax/entries.md` defines its
    type: an unknown type, a time that is not ISO 8601 with an offset, a
    required field missing, a field that is not a string, or one the
    type does not have. Empty when the event is as it should be."""
    problems = []
    try:
        if datetime.fromisoformat(event.time).tzinfo is None:
            problems.append("time has no offset")
    except ValueError:
        problems.append("time is not ISO 8601")
    fields = EVENT_FIELDS.get(event.type)
    if fields is None:
        problems.append(f"unknown type {event.type!r}")
        return problems
    for name in sorted(fields.required - event.fields.keys()):
        problems.append(f"{name} is missing")
    for name, value in event.fields.items():
        if name not in fields.required | fields.optional:
            problems.append(f"{name} is not a field of {event.type}")
        elif not isinstance(value, str):
            problems.append(f"{name} must be a string")
    return problems


def _read_log_file(root: Path, path: str) -> list[LogEvent]:
    file = root / path
    if not file.is_file():
        raise TaxError(f"{path} is not on disk")
    try:
        text = file.read_text(encoding="utf-8")
    except UnicodeDecodeError as error:
        raise TaxError(f"{path}: not UTF-8") from error
    return parse_log(text, path)


async def read_log_file(root: Path, path: str) -> list[LogEvent]:
    """The events of the log at `path` under the data root, as the file
    is on disk: the current version of that log, amended or not, which
    is what the books use. Raises for a file that is missing or is not a
    log."""
    return await asyncio.to_thread(_read_log_file, root, path)


def is_log_path(path: str) -> bool:
    """Whether a path relative to the data root is a log's, by its place
    under `.tax/logs/` and its name."""
    parts = path.split("/")
    return (
        len(parts) == 6
        and parts[:2] == [TAX_DIR, LOGS_DIR]
        and _LOG_NAME.fullmatch(parts[-1]) is not None
    )


def parse_log(text: str, what: str) -> list[LogEvent]:
    """The events a log holds, in order; `what` names the log in the
    error for a file that is not a log."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise TaxError(f"{what}: not YAML") from error
    if not isinstance(data, list):
        raise TaxError(f"{what}: a log is a list of events")
    events = []
    for index, item in enumerate(data):
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("type"), str)
            or not isinstance(item.get("time"), str)
        ):
            raise TaxError(
                f"{what}: event {index + 1} needs a type and a time first"
            )
        fields = {
            str(k): v for k, v in item.items() if k not in ("type", "time")
        }
        events.append(LogEvent(item["type"], item["time"], fields))
    return events


def log_day_dir(root: Path, day: date) -> Path:
    return tax_dir(root) / LOGS_DIR / f"{day:%Y}" / f"{day:%m}" / f"{day:%d}"


def _next_log_path(root: Path, day: date) -> Path:
    directory = log_day_dir(root, day)
    highest = 0
    if directory.is_dir():
        for entry in directory.iterdir():
            found = _LOG_NAME.fullmatch(entry.name)
            if found is not None:
                highest = max(highest, int(found.group(1)))
    return directory / f"log_{highest + 1:0{NUMBER_WIDTH}d}.yaml"


def _write_log(root: Path, day: date, events: Sequence[LogEvent]) -> Path:
    data = [event.to_mapping() for event in events]
    text: str = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    var = var_dir(root)
    var.mkdir(parents=True, exist_ok=True)
    temporary = var / LOG_TEMP_FILE
    temporary.write_text(text, encoding="utf-8")
    target = _next_log_path(root, day)
    target.parent.mkdir(parents=True, exist_ok=True)
    os.replace(temporary, target)
    return target


async def write_log(root: Path, day: date, events: Sequence[LogEvent]) -> Path:
    """Write the events as the next log of the day; the path written."""
    return await asyncio.to_thread(_write_log, root, day, events)


def _withdraw_log(root: Path, path: Path) -> None:
    os.replace(path, var_dir(root) / LOG_TEMP_FILE)


async def withdraw_log(root: Path, path: Path) -> None:
    """Move a log no seal covers back to `.tax/var/`, where the next seal
    overwrites it; for a seal that failed after the log was written."""
    await asyncio.to_thread(_withdraw_log, root, path)
