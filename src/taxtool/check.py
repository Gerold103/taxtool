"""What `tax check` reports, and the reader its checks share.

A Finding is one thing wrong: where it is and what was expected, so that
the owner fixes them all at once. `YamlChecks` reads the YAML files the
owner edits under `.tax/`, one file at a time, and notes a finding for
everything that is not as the file's document says, going on wherever it
can. The checks of one kind of file, the master data or the law, subclass
it with their rules.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from taxtool.business import vault_home
from taxtool.errors import TaxError
from taxtool.history import SealEntry, walk_history
from taxtool.logs import (
    LogEvent,
    event_problems,
    is_log_path,
    read_log_file,
)
from taxtool.yamlfile import read_yaml_file
from vault import verify
from vault.scan import Changes
from vault.seal import Failed, SealStatus, home_relative_to_root

PLACEHOLDER = "<replace>"
_ID = re.compile(r"[a-z][a-z0-9-]{0,62}")


@dataclass(frozen=True)
class Finding:
    """`where` is the file and, after a colon, the key inside it; `what`
    says what is wrong in words the owner can act on."""

    where: str
    what: str

    def __str__(self) -> str:
        return f"{self.where}: {self.what}"


def is_id(value: object) -> bool:
    """1 to 63 characters from a-z, 0-9 and hyphen, starting with a letter
    and not ending with a hyphen."""
    return (
        isinstance(value, str)
        and _ID.fullmatch(value) is not None
        and not value.endswith("-")
    )


def child_key(key: str, name: str) -> str:
    """`name` below `key`, where the empty key is the file's top level."""
    return f"{key}.{name}" if key else name


@dataclass
class YamlChecks:
    """Findings about the files under `tax`; `file` is the one being read,
    relative to `tax`, and every key a method takes is a path inside it,
    empty for the top level."""

    tax: Path
    findings: list[Finding] = field(default_factory=list)
    file: str = ""

    def note(self, key: str, what: str) -> None:
        where = f"{self.file}: {key}" if key else self.file
        self.findings.append(Finding(where, what))

    def mapping(self, file: str, version: int) -> dict[str, Any] | None:
        """Start reading `file`: its top-level mapping of that version, or
        None after a finding."""
        self.file = file
        try:
            data = read_yaml_file(self.tax / file)
        except TaxError as error:
            self.note("", str(error))
            return None
        if not isinstance(data, dict):
            self.note("", "must be a mapping")
            return None
        if data.get("version") != version:
            self.note("", f"version must be {version}")
            return None
        return {str(key): value for key, value in data.items()}

    def fields(
        self,
        key: str,
        data: Mapping[str, Any],
        required: Sequence[str],
        optional: Sequence[str] = (),
    ) -> bool:
        """Every required field present and no unknown one; the values are
        checked by the caller."""
        complete = True
        for name in required:
            if name not in data:
                self.note(key, f"{name} is missing")
                complete = False
        for name in data:
            if name not in required and name not in optional:
                self.note(key, f"unknown field {name!r}")
        return complete

    def text(self, key: str, data: Mapping[str, Any], name: str) -> str | None:
        """A text value; None when absent, which `fields` has noted, or
        wrong. A placeholder is a finding and is returned."""
        if name not in data:
            return None
        value = data[name]
        if not isinstance(value, str) or not value.strip():
            self.note(child_key(key, name), "must be text")
            return None
        if value == PLACEHOLDER:
            self.note(child_key(key, name), "placeholder left from init")
        return value

    def choice(
        self,
        key: str,
        data: Mapping[str, Any],
        name: str,
        allowed: Sequence[str],
    ) -> str | None:
        value = self.text(key, data, name)
        if value is not None and value != PLACEHOLDER and value not in allowed:
            self.note(
                child_key(key, name), f"must be one of {', '.join(allowed)}"
            )
        return value

    def by_id(
        self, key: str, data: Mapping[str, Any], name: str
    ) -> dict[str, Any] | None:
        """The mapping under `name` with every key a valid id; None when
        there is no such mapping."""
        if name not in data:
            return None
        items = data[name]
        if not isinstance(items, dict):
            self.note(child_key(key, name), "must be a mapping by id")
            return None
        for item_id in items:
            if not is_id(item_id):
                self.note(
                    child_key(key, name),
                    f"{item_id!r} is not an id: 1 to 63 of a-z, 0-9 and "
                    "hyphen, starting with a letter, not ending with a "
                    "hyphen",
                )
        return {str(k): item for k, item in items.items() if is_id(k)}


def _vault_findings(
    findings: Sequence[verify.Finding], statuses: Sequence[SealStatus]
) -> list[Finding]:
    """The vault's findings and its failed proofs as the owner's findings,
    by seal: `seal 3` for the whole, `seal 3, proof by ots` for a proof,
    `vault` for a finding about no seal in particular."""
    by_seal: list[tuple[int, Finding]] = [
        (
            f.seal_id or 0,
            Finding(
                "vault" if f.seal_id is None else f"seal {f.seal_id}", f.what
            ),
        )
        for f in findings
    ]
    for status in statuses:
        for name, proof in status.proofs.items():
            if isinstance(proof, Failed):
                where = f"seal {status.seal.id}, proof by {name}"
                by_seal.append((status.seal.id, Finding(where, proof.why)))
    by_seal.sort(key=lambda pair: pair[0])
    return [finding for _, finding in by_seal]


async def check_vault(root: Path) -> list[Finding]:
    """`tax check vault`: the vault's verification of the whole history,
    every seal, chain link, tree, blob and proof."""
    verification = await verify.verify_history(root, vault_home(root))
    return _vault_findings(verification.findings, verification.seals)


async def check_seal(root: Path, seal_id: int) -> list[Finding]:
    """`tax check seal SEAL`: the same for one seal."""
    verification = await verify.verify_seal(root, vault_home(root), seal_id)
    statuses = [] if verification.status is None else [verification.status]
    return _vault_findings(verification.findings, statuses)


def _paths_the_event_explains(
    event: LogEvent, changes: Changes
) -> tuple[set[str], str | None]:
    """The paths of the seal's changes that the event accounts for, and
    what is wrong when the seal did not change them as the event says.
    An event whose paths are missing or not strings accounts for
    nothing; `event_problems` says so."""
    fields = {k: v for k, v in event.fields.items() if isinstance(v, str)}
    match event.type, fields:
        case "file-added", {"path": path}:
            if path in changes.added:
                return {path}, None
            return set(), f"the seal did not add {path}"
        case "file-moved", {"from": old, "to": new}:
            if changes.moved.get(new, (None,))[0] == old:
                return {old, new}, None
            return set(), f"the seal did not move {old} to {new}"
        case "file-amended" | "log-amended", {"path": path}:
            if path in changes.changed:
                return {path}, None
            return set(), f"the seal did not change {path}"
        case "file-deleted", {"path": path}:
            if path in changes.deleted:
                return {path}, None
            return set(), f"the seal did not delete {path}"
    return set(), None


async def _log_findings(
    root: Path, entry: SealEntry, vault: str
) -> list[Finding]:
    """The findings about one seal: every log it added, read from disk
    in its current version, is a log of well-formed events, each naming
    a change the seal made; and every change the seal made is named by
    an event, except the logs it added and the vault's own files under
    `vault`. The sealed versions of a log are history and not judged;
    the disk holds the version the books use, amended or not, and every
    log is added by exactly one seal, so each is checked once."""
    where_seal = f"seal {entry.seal.id}"
    findings: list[Finding] = []
    explained: set[str] = set()
    for log in sorted(p for p in entry.changes.added if is_log_path(p)):
        try:
            events = await read_log_file(root, log)
        except TaxError as error:
            findings.append(Finding(where_seal, str(error)))
            continue
        for index, event in enumerate(events, 1):
            where = f"{log}: event {index}"
            findings.extend(
                Finding(where, what) for what in event_problems(event)
            )
            paths, problem = _paths_the_event_explains(event, entry.changes)
            explained |= paths
            if problem is not None:
                findings.append(Finding(where, problem))
    for path in entry.changes.paths():
        if path in explained or path.startswith(f"{vault}/"):
            continue
        if path in entry.changes.added and is_log_path(path):
            continue
        findings.append(Finding(where_seal, f"{path} changed without an event"))
    return findings


async def check_logs(root: Path) -> list[Finding]:
    """`tax check logs`: every log, in its version on disk, holds events
    of known types with their fields, each naming a change the seal
    that added the log made, and every change a seal made is named by
    an event; the seals are walked from the newest down and the
    findings given oldest first."""
    vault = str(home_relative_to_root(root, vault_home(root)))
    findings: list[Finding] = []
    async for entry in walk_history(root):
        findings = [*await _log_findings(root, entry, vault), *findings]
    return findings
