"""Events: what the changes since the last seal mean.

The scanner reports changes as facts about paths and bytes. This module
names them: a change inside the vault's own home directory is one of the
specific events below, such as a seal added or a proof abandoned, and
anything else is a generic file event the caller interprets by path.

Each specific event class knows how to make itself from one Change, or
declines with None. `EVENT_KINDS` lists these classes in the order they
are tried, most specific first, and the first that accepts the change
classifies it. A new specific event is one class with one `make` and one
entry in `EVENT_KINDS`. Every `make` states on its own which kinds of
change it accepts, so the order only settles which of several fitting
events wins, never whether a class fits.

The generic file events are not in the list: a change no specific class
claims becomes the file event of its kind, with no pattern to match. A
move is classified at both of its ends, as a deletion at the old path and
an addition at the new, and is one file-moved event only when neither
end is a file of the vault's own.

The authority events are about a directory, not a path: an authority is
added when its directory had no file before, removed when it has none
after, and changed otherwise, whatever happened inside. They are made
from every change under `authorities/<name>/` together, against the
manifest the changes were computed from.
"""

import re
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Self

from vault.manifest import Manifest, check_relpath
from vault.scan import Changes

SEALS_DIR = "seals"
SEAL_FILE = "seal.yaml"
PROOF_DIR = "proof"
ABANDONED_FILE = "abandoned.yaml"
AUTHORITIES_DIR = "authorities"


class LazyPattern:
    """A regex compiled on first use, so that importing this module costs
    nothing when no change needs classifying."""

    def __init__(self, source: str) -> None:
        self._source = source
        self._compiled: re.Pattern[str] | None = None

    def match(self, text: str) -> re.Match[str] | None:
        if self._compiled is None:
            self._compiled = re.compile(self._source)
        return self._compiled.match(text)


SEAL_RECORD_PATTERN = LazyPattern(
    rf"{re.escape(SEALS_DIR)}/(\d+)/{re.escape(SEAL_FILE)}$"
)
PROOF_FILE_PATTERN = LazyPattern(
    rf"{re.escape(SEALS_DIR)}/(\d+)/{re.escape(PROOF_DIR)}/([^/]+)/(.+)$"
)
AUTHORITY_FILE_PATTERN = LazyPattern(
    rf"{re.escape(AUTHORITIES_DIR)}/([^/]+)/.+$"
)


class ChangeKind(StrEnum):
    ADDED = "added"
    CHANGED = "changed"
    DELETED = "deleted"


@dataclass(frozen=True)
class Change:
    """One changed path: a manifest key, relative to the data root."""

    kind: ChangeKind
    path: str


def check_home(home: PurePosixPath) -> PurePosixPath:
    """The vault's home directory relative to the data root, in the same
    normalised form as a manifest key, so that paths compare by component
    and never by string prefix."""
    check_relpath(str(home))
    return home


@dataclass(frozen=True)
class ProofPath:
    """Where inside the seals a proof file lies."""

    seal: int
    authority: str
    name: str


def _path_inside_home(path: str, home: PurePosixPath) -> str | None:
    """The path relative to the vault's home, or None outside it."""
    pure = PurePosixPath(path)
    if pure == home or not pure.is_relative_to(home):
        return None
    return str(pure.relative_to(home))


def _proof_path(change: Change, home: PurePosixPath) -> ProofPath | None:
    inside = _path_inside_home(change.path, home)
    if inside is None:
        return None
    found = PROOF_FILE_PATTERN.match(inside)
    if found is None:
        return None
    return ProofPath(int(found.group(1)), found.group(2), found.group(3))


def _record_seal_id(change: Change, home: PurePosixPath) -> int | None:
    """Id of the seal whose record a change touches."""
    inside = _path_inside_home(change.path, home)
    if inside is None:
        return None
    found = SEAL_RECORD_PATTERN.match(inside)
    return None if found is None else int(found.group(1))


def _authority_name(path: str, home: PurePosixPath) -> str | None:
    """Name of the authority whose directory holds the path."""
    inside = _path_inside_home(path, home)
    if inside is None:
        return None
    found = AUTHORITY_FILE_PATTERN.match(inside)
    return None if found is None else found.group(1)


@dataclass(frozen=True)
class ProofAbandoned:
    seal: int
    authority: str

    @classmethod
    def make(cls, change: Change, home: PurePosixPath) -> Self | None:
        if change.kind is not ChangeKind.ADDED:
            return None
        proof = _proof_path(change, home)
        if proof is None or proof.name != ABANDONED_FILE:
            return None
        return cls(proof.seal, proof.authority)


@dataclass(frozen=True)
class ProofCompleted:
    seal: int
    authority: str

    @classmethod
    def make(cls, change: Change, home: PurePosixPath) -> Self | None:
        if change.kind is not ChangeKind.ADDED:
            return None
        proof = _proof_path(change, home)
        if proof is None or proof.name == ABANDONED_FILE:
            return None
        return cls(proof.seal, proof.authority)


@dataclass(frozen=True)
class ProofTampered:
    """A proof file was rewritten or removed; nothing in a proof directory
    is ever rewritten, so this is never legitimate."""

    seal: int
    authority: str
    path: str

    @classmethod
    def make(cls, change: Change, home: PurePosixPath) -> Self | None:
        if change.kind is ChangeKind.ADDED:
            return None
        proof = _proof_path(change, home)
        if proof is None:
            return None
        return cls(proof.seal, proof.authority, change.path)


@dataclass(frozen=True)
class SealAdded:
    seal: int

    @classmethod
    def make(cls, change: Change, home: PurePosixPath) -> Self | None:
        if change.kind is not ChangeKind.ADDED:
            return None
        seal = _record_seal_id(change, home)
        return None if seal is None else cls(seal)


@dataclass(frozen=True)
class SealRemoved:
    seal: int

    @classmethod
    def make(cls, change: Change, home: PurePosixPath) -> Self | None:
        if change.kind is not ChangeKind.DELETED:
            return None
        seal = _record_seal_id(change, home)
        return None if seal is None else cls(seal)


@dataclass(frozen=True)
class SealTampered:
    seal: int

    @classmethod
    def make(cls, change: Change, home: PurePosixPath) -> Self | None:
        if change.kind is not ChangeKind.CHANGED:
            return None
        seal = _record_seal_id(change, home)
        return None if seal is None else cls(seal)


@dataclass(frozen=True)
class AuthorityAdded:
    name: str


@dataclass(frozen=True)
class AuthorityChanged:
    name: str


@dataclass(frozen=True)
class AuthorityRemoved:
    name: str


@dataclass(frozen=True)
class FileAdded:
    path: str


@dataclass(frozen=True)
class FileChanged:
    path: str


@dataclass(frozen=True)
class FileDeleted:
    path: str


@dataclass(frozen=True)
class FileMoved:
    from_path: str
    to_path: str


type Event = (
    ProofAbandoned
    | ProofCompleted
    | ProofTampered
    | SealAdded
    | SealRemoved
    | SealTampered
    | AuthorityAdded
    | AuthorityChanged
    | AuthorityRemoved
    | FileAdded
    | FileChanged
    | FileDeleted
    | FileMoved
)

type HomeEvent = (
    ProofAbandoned
    | ProofCompleted
    | ProofTampered
    | SealAdded
    | SealRemoved
    | SealTampered
)

EVENT_KINDS: tuple[type[HomeEvent], ...] = (
    ProofAbandoned,
    ProofCompleted,
    ProofTampered,
    SealAdded,
    SealRemoved,
    SealTampered,
)


def _home_event(change: Change, home: PurePosixPath) -> HomeEvent | None:
    """The specific event of a change to the vault's own files, or None
    when no class claims the change."""
    for kind in EVENT_KINDS:
        event = kind.make(change, home)
        if event is not None:
            return event
    return None


def _file_event(change: Change) -> Event:
    match change.kind:
        case ChangeKind.ADDED:
            return FileAdded(change.path)
        case ChangeKind.CHANGED:
            return FileChanged(change.path)
        case ChangeKind.DELETED:
            return FileDeleted(change.path)


def _classify_change(change: Change, home: PurePosixPath) -> Event:
    claimed = _home_event(change, home)
    return _file_event(change) if claimed is None else claimed


def _classify_move(
    old: Change, new: Change, home: PurePosixPath
) -> list[Event]:
    """A move as one event when it only moves a file of the user's, and
    otherwise as its two ends, since a file of the vault's own that
    appears or disappears is that event wherever its bytes went."""
    old_event = _home_event(old, home)
    new_event = _home_event(new, home)
    if old_event is None and new_event is None:
        return [FileMoved(old.path, new.path)]
    return [
        _file_event(old) if old_event is None else old_event,
        _file_event(new) if new_event is None else new_event,
    ]


@dataclass
class _AuthorityDirectory:
    """What the changes did inside one `authorities/<name>/`: the paths
    that came and the paths that went. A changed path touches the
    directory without being either."""

    name: str
    came: set[str] = field(default_factory=set)
    gone: set[str] = field(default_factory=set)

    def event(self, before: Manifest, home: PurePosixPath) -> Event:
        """Added when the directory had no file before, removed when it
        has none after, changed otherwise."""
        had = {p for p in before.files if _authority_name(p, home) == self.name}
        if not had:
            return AuthorityAdded(self.name)
        if not (had - self.gone) | self.came:
            return AuthorityRemoved(self.name)
        return AuthorityChanged(self.name)


def _take_authority_file(
    change: Change,
    directories: dict[str, _AuthorityDirectory],
    home: PurePosixPath,
) -> bool:
    """Note a change under `authorities/<name>/` in that directory's
    record; False when the path is not an authority's."""
    name = _authority_name(change.path, home)
    if name is None:
        return False
    directory = directories.setdefault(name, _AuthorityDirectory(name))
    if change.kind is ChangeKind.ADDED:
        directory.came.add(change.path)
    elif change.kind is ChangeKind.DELETED:
        directory.gone.add(change.path)
    return True


def classify_changes(
    changes: Changes, before: Manifest, home: PurePosixPath
) -> list[Event]:
    """One event per changed path, the most specific that applies, with
    repeats dropped: completing one proof adds several files but is one
    event. Added paths come first, then changed, deleted and moved ones,
    sorted by path within each kind, then the authority directories
    touched, by name. `before` is the manifest the changes were computed
    against; `home` is the vault's home directory relative to the data
    root."""
    check_home(home)
    events: dict[Event, None] = {}
    directories: dict[str, _AuthorityDirectory] = {}
    for kind, paths in (
        (ChangeKind.ADDED, changes.added),
        (ChangeKind.CHANGED, changes.changed),
        (ChangeKind.DELETED, changes.deleted),
    ):
        for path in sorted(paths):
            change = Change(kind, path)
            if not _take_authority_file(change, directories, home):
                events[_classify_change(change, home)] = None
    for new_path, (old_path, _) in sorted(changes.moved.items()):
        old = Change(ChangeKind.DELETED, old_path)
        new = Change(ChangeKind.ADDED, new_path)
        old_taken = _take_authority_file(old, directories, home)
        new_taken = _take_authority_file(new, directories, home)
        if not old_taken and not new_taken:
            events.update(dict.fromkeys(_classify_move(old, new, home)))
        elif not old_taken:
            events[_classify_change(old, home)] = None
        elif not new_taken:
            events[_classify_change(new, home)] = None
    for name in sorted(directories):
        events[directories[name].event(before, home)] = None
    return list(events)
