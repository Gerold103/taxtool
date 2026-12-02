"""Working-tree scanning: from a directory on disk to a Manifest, and from
an old and a new Manifest to the changes between them."""

import asyncio
import os
import stat
import time
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path

from vault.cache import (
    CacheEntry,
    StatCache,
    load_stat_cache,
    save_stat_cache,
)
from vault.errors import VaultError
from vault.hashing import Digest, digest_stream
from vault.manifest import Manifest, check_relpath


def _is_excluded(rel: str, exclude: Collection[str]) -> bool:
    return any(rel == e or rel.startswith(e + "/") for e in exclude)


def _collect_files(
    root: Path, exclude: Collection[str]
) -> list[tuple[str, Path, os.stat_result]]:
    found: list[tuple[str, Path, os.stat_result]] = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if _is_excluded(rel, exclude):
            continue
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode):
            raise VaultError(f"{path}: symlinks are not allowed in the tree")
        if stat.S_ISDIR(st.st_mode):
            continue
        if not stat.S_ISREG(st.st_mode):
            raise VaultError(f"{path}: not a regular file")
        found.append((rel, path, st))
    return found


def _scan_files(
    root: Path, exclude: Collection[str], cache: Path | None
) -> Manifest:
    if not root.is_dir():
        raise VaultError(f"{root}: not a directory")
    for entry in exclude:
        check_relpath(entry)
    started_ns = time.time_ns()
    known = load_stat_cache(cache) if cache else StatCache()
    files: dict[str, Digest] = {}
    entries: dict[str, CacheEntry] = {}
    for rel, path, st in _collect_files(root, exclude):
        digest = known.lookup(rel, st) or digest_stream(path)
        files[rel] = digest
        entries[rel] = CacheEntry(st.st_size, st.st_mtime_ns, digest.sha256)
    if cache:
        save_stat_cache(cache, StatCache(started_ns, entries))
    return Manifest(files)


async def scan_files(
    root: Path, exclude: Collection[str] = (), cache: Path | None = None
) -> Manifest:
    """Hash every regular file under root, except excluded paths.

    `exclude` lists relative POSIX paths of files or directories to leave
    out; a directory is skipped with everything below it. Symlinks and
    special files are errors, because a sealed tree must be plain files
    whose bytes are what the hash covers. With `cache`, digests of files
    whose size and mtime are unchanged since the previous scan are reused
    and the file is rewritten for the next one; see vault.cache.
    """
    return await asyncio.to_thread(_scan_files, root, exclude, cache)


@dataclass(frozen=True)
class Changes:
    """Difference between two manifests of the same directory, by path.
    `changed` holds the old and the new digest of a file present in both
    with different bytes. `moved` is keyed by the new path and holds the
    old path and the digest of a file that disappeared at one path and
    appeared with the same bytes at another."""

    added: Mapping[str, Digest]
    changed: Mapping[str, tuple[Digest, Digest]]
    deleted: Mapping[str, Digest]
    moved: Mapping[str, tuple[str, Digest]]

    def __bool__(self) -> bool:
        return bool(self.added or self.changed or self.deleted or self.moved)

    def paths(self) -> list[str]:
        old_paths = (old for old, _ in self.moved.values())
        return sorted(
            {*self.added, *self.changed, *self.deleted, *self.moved, *old_paths}
        )


def _pair_moves(
    added: dict[str, Digest], deleted: dict[str, Digest]
) -> dict[str, tuple[str, Digest]]:
    """Pair deletions and additions of the same bytes in path order and
    take the pairs out of both maps; what is left stays as it was. A file
    moved and changed at once is not paired, since nothing links the two."""
    deleted_by_digest: dict[Digest, list[str]] = {}
    for path in sorted(deleted):
        deleted_by_digest.setdefault(deleted[path], []).append(path)
    moved: dict[str, tuple[str, Digest]] = {}
    for new_path in sorted(added):
        digest = added[new_path]
        old_paths = deleted_by_digest.get(digest)
        if not old_paths:
            continue
        old_path = old_paths.pop(0)
        moved[new_path] = (old_path, digest)
        del added[new_path]
        del deleted[old_path]
    return moved


def compare_manifests(old: Manifest, new: Manifest) -> Changes:
    added = {p: d for p, d in new.files.items() if p not in old.files}
    deleted = {p: d for p, d in old.files.items() if p not in new.files}
    changed = {
        p: (old.files[p], d)
        for p, d in new.files.items()
        if p in old.files and old.files[p] != d
    }
    moved = _pair_moves(added, deleted)
    return Changes(added, changed, deleted, moved)
