"""Events: what the changes since the last seal mean.

The scanner reports changes as facts about paths and bytes. This module
names them: a change under `authorities/` in the vault's own home is an
authority event, and anything else is a file event the caller interprets
by path. The seals are in no tree, so nothing here is about them.

The authority events are about a directory, not a path: an authority is
added when its directory had no file before, removed when it has none
after, and changed otherwise, whatever happened inside. They are made
from every change under `authorities/<name>/` together, against the
manifest the changes were computed from. A move is one file-moved event
when neither end is an authority's file; otherwise the authority end is
that directory's event and the other end a deletion or an addition.
"""

import re
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import PurePosixPath

from vault.manifest import Manifest, check_relpath
from vault.scan import Changes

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


def _path_inside_home(path: str, home: PurePosixPath) -> str | None:
    """The path relative to the vault's home, or None outside it."""
    pure = PurePosixPath(path)
    if pure == home or not pure.is_relative_to(home):
        return None
    return str(pure.relative_to(home))


def _authority_name(path: str, home: PurePosixPath) -> str | None:
    """Name of the authority whose directory holds the path."""
    inside = _path_inside_home(path, home)
    if inside is None:
        return None
    found = AUTHORITY_FILE_PATTERN.match(inside)
    return None if found is None else found.group(1)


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
    AuthorityAdded
    | AuthorityChanged
    | AuthorityRemoved
    | FileAdded
    | FileChanged
    | FileDeleted
    | FileMoved
)


def _file_event(change: Change) -> Event:
    match change.kind:
        case ChangeKind.ADDED:
            return FileAdded(change.path)
        case ChangeKind.CHANGED:
            return FileChanged(change.path)
        case ChangeKind.DELETED:
            return FileDeleted(change.path)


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
                events[_file_event(change)] = None
    for new_path, (old_path, _) in sorted(changes.moved.items()):
        old = Change(ChangeKind.DELETED, old_path)
        new = Change(ChangeKind.ADDED, new_path)
        old_taken = _take_authority_file(old, directories, home)
        new_taken = _take_authority_file(new, directories, home)
        if not old_taken and not new_taken:
            events[FileMoved(old_path, new_path)] = None
        elif not old_taken:
            events[_file_event(old)] = None
        elif not new_taken:
            events[_file_event(new)] = None
    for name in sorted(directories):
        events[directories[name].event(before, home)] = None
    return list(events)
