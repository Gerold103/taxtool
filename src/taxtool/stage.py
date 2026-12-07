"""The stage: the owner's classifications of the changes since the last
seal, as they stand now, in `.tax/var/stage.yaml`.

It is a mutable state and not a record: `tax add`, `tax rm` and `tax
amend` read it, add to it and write it back whole, `tax reset` takes from
it, and `tax seal` turns it into the events of one log file and empties
it. No seal lists the file, and deleting it loses the stage and nothing
else.

The stage is one list of staged items. Each kind of item, a plain file, a
log edit, later an entry, is one class that answers the questions the
rest of the tool asks of every item: which paths it speaks of, what it
expects to find on disk, how it reads as a line of `status`, and how it
is written to and read from the file. Status, the stale check and the
file loop over the items without knowing the kinds, so a new kind is one
class and the `add` verb that creates it. For every staged file an item
keeps the digest of the file at the moment of staging, so that a file
changed after staging is noticed.
"""

import asyncio
import os
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, ClassVar, Protocol, Self

import yaml

from taxtool.business import VAR_DIR, tax_dir, var_dir
from taxtool.check import YamlChecks
from taxtool.errors import TaxError
from taxtool.logs import LogEvent
from vault.errors import VaultError
from vault.hashing import Digest, is_sha256_hex
from vault.manifest import check_relpath
from vault.removal import remove_file

STAGE_FILE = "stage.yaml"
STAGE_TEMP_FILE = "stage.yaml.tmp"
VERSION = 1


class StageChecks(YamlChecks):
    """The checks of the stage file, with the readers every kind of item
    shares: a relative path and a digest."""

    def relpath(
        self, key: str, data: Mapping[str, Any], name: str
    ) -> str | None:
        value = self.text(key, data, name)
        if value is None:
            return None
        try:
            return check_relpath(value)
        except VaultError as error:
            self.note(f"{key}.{name}", str(error))
            return None

    def digest(self, key: str, data: Mapping[str, Any]) -> Digest | None:
        sha256 = data.get("sha256")
        size = data.get("size")
        if (
            not isinstance(sha256, str)
            or not is_sha256_hex(sha256)
            or type(size) is not int
            or size < 0
        ):
            self.note(key, "sha256 and size must be a digest")
            return None
        return Digest(sha256, size)


class StagedItem(Protocol):
    """One classification on the stage. `kind` names the class in the
    stage file; `paths` are what the item speaks of; `expected` says, per
    path, the digest the file had at staging or None for a path that must
    be absent; `str()` is the item's line in `tax status`."""

    kind: ClassVar[str]

    def paths(self) -> tuple[str, ...]: ...

    def expected(self) -> Mapping[str, Digest | None]: ...

    def events(self, time: str) -> list[LogEvent]:
        """The events `tax seal` records for the item, at `time`."""
        ...

    def to_mapping(self) -> dict[str, Any]: ...

    @classmethod
    def from_mapping(
        cls, checks: StageChecks, key: str, item: Mapping[str, Any]
    ) -> Self | None:
        """The item as the stage file holds it, or None after noting what
        is wrong with it."""
        ...

    def __str__(self) -> str: ...


def digest_mapping(digest: Digest) -> dict[str, Any]:
    return {"sha256": digest.sha256, "size": digest.size}


class FileChange(StrEnum):
    """What the owner says happened to a plain file: the vault's kind of
    change, with a changed file called amended, since that is the verb."""

    ADDED = "added"
    MOVED = "moved"
    AMENDED = "amended"
    DELETED = "deleted"


@dataclass(frozen=True)
class StagedFile:
    """A plain file classified: its path, now or before it was deleted;
    its digest at staging, none for a deleted file; a move's old path;
    the owner's comment on an added or moved file, or reason for an
    amended or deleted one."""

    kind: ClassVar[str] = "file"

    path: str
    change: FileChange
    digest: Digest | None
    from_path: str | None = None
    comment: str | None = None
    why: str | None = None

    def paths(self) -> tuple[str, ...]:
        if self.from_path is None:
            return (self.path,)
        return (self.path, self.from_path)

    def expected(self) -> Mapping[str, Digest | None]:
        expected: dict[str, Digest | None] = {self.path: self.digest}
        if self.from_path is not None:
            expected[self.from_path] = None
        return expected

    def to_mapping(self) -> dict[str, Any]:
        item: dict[str, Any] = {
            "kind": self.kind,
            "path": self.path,
            "change": self.change.value,
        }
        if self.from_path is not None:
            item["from"] = self.from_path
        if self.digest is not None:
            item.update(digest_mapping(self.digest))
        if self.comment is not None:
            item["comment"] = self.comment
        if self.why is not None:
            item["why"] = self.why
        return item

    @classmethod
    def from_mapping(
        cls, checks: StageChecks, key: str, item: Mapping[str, Any]
    ) -> Self | None:
        checks.fields(
            key,
            item,
            ("kind", "path", "change"),
            ("from", "sha256", "size", "comment", "why"),
        )
        path = checks.relpath(key, item, "path")
        change_name = checks.choice(key, item, "change", list(FileChange))
        if path is None or change_name not in list(FileChange):
            return None
        change = FileChange(change_name)
        digest = None
        if change is not FileChange.DELETED:
            digest = checks.digest(key, item)
        from_path = (
            checks.relpath(key, item, "from") if "from" in item else None
        )
        comment = (
            checks.text(key, item, "comment") if "comment" in item else None
        )
        why = checks.text(key, item, "why") if "why" in item else None
        if change is FileChange.MOVED and from_path is None:
            checks.note(key, "a moved file needs from")
        if change in (FileChange.AMENDED, FileChange.DELETED) and why is None:
            checks.note(key, f"{change} needs why")
        return cls(path, change, digest, from_path, comment, why)

    def events(self, time: str) -> list[LogEvent]:
        fields: dict[str, Any] = {}
        if self.change is FileChange.MOVED:
            fields["from"] = self.from_path
            fields["to"] = self.path
        else:
            fields["path"] = self.path
        if self.comment is not None:
            fields["comment"] = self.comment
        if self.why is not None:
            fields["why"] = self.why
        return [LogEvent(f"file-{self.change}", time, fields)]

    def __str__(self) -> str:
        note = self.comment if self.comment is not None else self.why
        tail = f"  ({note})" if note else ""
        if self.change is FileChange.MOVED:
            return f"moved    {self.from_path} -> {self.path}{tail}"
        return f"{self.change:<8} {self.path}{tail}"


@dataclass(frozen=True)
class StagedLog:
    """A log edited in place, with its digest at staging and the reason."""

    kind: ClassVar[str] = "log"

    path: str
    digest: Digest
    why: str

    def paths(self) -> tuple[str, ...]:
        return (self.path,)

    def expected(self) -> Mapping[str, Digest | None]:
        return {self.path: self.digest}

    def to_mapping(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "path": self.path,
            **digest_mapping(self.digest),
            "why": self.why,
        }

    @classmethod
    def from_mapping(
        cls, checks: StageChecks, key: str, item: Mapping[str, Any]
    ) -> Self | None:
        checks.fields(key, item, ("kind", "path", "sha256", "size", "why"))
        path = checks.relpath(key, item, "path")
        digest = checks.digest(key, item)
        why = checks.text(key, item, "why")
        if path is None or digest is None or why is None:
            return None
        return cls(path, digest, why)

    def events(self, time: str) -> list[LogEvent]:
        fields = {"path": self.path, "why": self.why}
        return [LogEvent("log-amended", time, fields)]

    def __str__(self) -> str:
        return f"log      {self.path}  ({self.why})"


STAGED_KINDS: Mapping[str, type[StagedItem]] = {
    StagedFile.kind: StagedFile,
    StagedLog.kind: StagedLog,
}


@dataclass(frozen=True)
class Stage:
    items: tuple[StagedItem, ...] = ()

    def paths(self) -> set[str]:
        """Every path the stage speaks of, a move's old path included."""
        return {path for item in self.items for path in item.paths()}

    def is_empty(self) -> bool:
        return not self.items

    def to_yaml(self) -> str:
        data = {
            "version": VERSION,
            "items": [item.to_mapping() for item in self.items],
        }
        text: str = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
        return text


def stage_file(root: Path) -> Path:
    return var_dir(root) / STAGE_FILE


def _read_item(checks: StageChecks, key: str, item: Any) -> StagedItem | None:
    if not isinstance(item, dict):
        checks.note(key, "must be a mapping")
        return None
    kind = checks.text(key, item, "kind")
    if kind is None:
        if "kind" not in item:
            checks.note(key, "kind is missing")
        return None
    staged_kind = STAGED_KINDS.get(kind)
    if staged_kind is None:
        checks.note(f"{key}.kind", f"unknown kind {kind!r}")
        return None
    return staged_kind.from_mapping(checks, key, item)


def _read_stage(checks: StageChecks) -> Stage | None:
    data = checks.mapping(f"{VAR_DIR}/{STAGE_FILE}", VERSION)
    if data is None:
        return None
    checks.fields("", data, ("version", "items"))
    items = data.get("items")
    if not isinstance(items, list):
        checks.note("items", "must be a list")
        return None
    read = [
        _read_item(checks, f"items[{i}]", item) for i, item in enumerate(items)
    ]
    if checks.findings:
        return None
    return Stage(tuple(item for item in read if item is not None))


def _load_stage(root: Path) -> Stage:
    path = stage_file(root)
    if not path.is_file():
        return Stage()
    checks = StageChecks(tax_dir(root))
    stage = _read_stage(checks)
    if stage is None:
        listed = "\n".join(str(finding) for finding in checks.findings)
        raise TaxError(
            f"{path} is damaged; tax reset drops it. Findings:\n{listed}"
        )
    return stage


async def load_stage(root: Path) -> Stage:
    """The stage of the business directory, empty when there is none."""
    return await asyncio.to_thread(_load_stage, root)


def _save_stage(root: Path, stage: Stage) -> None:
    path = stage_file(root)
    if stage.is_empty():
        if path.is_file():
            remove_file(path, var_dir(root))
        return
    var = var_dir(root)
    var.mkdir(parents=True, exist_ok=True)
    temporary = var / STAGE_TEMP_FILE
    temporary.write_text(stage.to_yaml(), encoding="utf-8")
    os.replace(temporary, path)


async def save_stage(root: Path, stage: Stage) -> None:
    """Write the stage whole, as `stage.yaml.tmp` renamed over the file,
    so that a crash leaves either the old stage or the new one; an empty
    stage removes the file."""
    await asyncio.to_thread(_save_stage, root, stage)
