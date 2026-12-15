"""What `tax log` prints: the seals from the newest down, one at a time,
each with what it recorded.

A seal's entry is read against the seal before it: the tree comparison
descends only into the listings whose digests differ, so a seal costs
its record, the authorities its tree lists, its proof directories, the
listings on the way to what changed and the log it covers. The log is
the file added under `.tax/logs/` in that comparison, read from the
store and parsed into its events, so no index of logs is needed. The
proof phases come from the proof directories with the authorities as the
seal's own tree lists them, so a removed authority still names its
proof. Nothing is verified; `tax check` does that.
"""

from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from taxtool.business import vault_home
from taxtool.logs import LogEvent, is_log_path, parse_log
from vault.authorities import ProofPhase
from vault.authorities.config import load_sealed_authorities
from vault.errors import VaultError
from vault.events import (
    AUTHORITIES_DIR,
    AuthorityAdded,
    AuthorityChanged,
    AuthorityRemoved,
    classify_changes,
)
from vault.hashing import Digest
from vault.manifest import Manifest
from vault.objects import ObjectStore
from vault.scan import Changes
from vault.seal import (
    Abandoned,
    Failed,
    Seal,
    home_relative_to_root,
    load_seal,
    object_store,
    previous_seal,
    read_proof_phases,
    read_vault_state,
    walk_seals,
)
from vault.tree import compare_trees, digest_at, read_subtree

type AuthorityEvent = AuthorityAdded | AuthorityChanged | AuthorityRemoved


@dataclass(frozen=True)
class SealEntry:
    """One seal as the log shows it: the phase of each proof, the logs it
    covers with their events, the vault's own events, and every change
    against the seal before."""

    seal: Seal
    proofs: Mapping[str, ProofPhase | Abandoned | Failed]
    logs: Mapping[str, tuple[LogEvent, ...]]
    authority_events: tuple[AuthorityEvent, ...]
    changes: Changes

    @property
    def events(self) -> tuple[LogEvent, ...]:
        """The events of every log the seal covers, in order."""
        return tuple(e for events in self.logs.values() for e in events)


async def read_sealed_log(
    store: ObjectStore, path: str, digest: Digest
) -> tuple[LogEvent, ...]:
    """The events of the log at `path` as a seal lists it, from its blob
    in the store."""
    data = await store.get(digest)
    try:
        text = data.decode()
    except UnicodeDecodeError as error:
        raise VaultError(f"{path}: not UTF-8") from error
    return tuple(parse_log(text, path))


async def _logs_added(
    store: ObjectStore, changes: Changes
) -> dict[str, tuple[LogEvent, ...]]:
    """The logs the changes added, by path, each with its events."""
    return {
        path: await read_sealed_log(store, path, changes.added[path])
        for path in sorted(p for p in changes.added if is_log_path(p))
    }


async def _authority_events(
    root: Path,
    home: Path,
    store: ObjectStore,
    changes: Changes,
    before: Seal | None,
) -> tuple[AuthorityEvent, ...]:
    """The authority events among the changes, told apart with the
    authorities directory of the seal before, read as one subtree."""
    inside = home_relative_to_root(root, home)
    had = Manifest()
    if before is not None:
        had = await read_subtree(
            store, before.record.tree, f"{inside}/{AUTHORITIES_DIR}"
        )
    return tuple(
        event
        for event in classify_changes(changes, had, inside)
        if isinstance(
            event, AuthorityAdded | AuthorityChanged | AuthorityRemoved
        )
    )


async def read_seal_entry(
    root: Path, home: Path, store: ObjectStore, seal: Seal, before: Seal | None
) -> SealEntry:
    """The entry of `seal`, read against `before`, None for the first."""
    sealed = await load_sealed_authorities(root, home, seal)
    proofs = await read_proof_phases(seal, sealed)
    old_root = None if before is None else before.record.tree
    changes = await compare_trees(store, old_root, seal.record.tree)
    return SealEntry(
        seal,
        proofs,
        await _logs_added(store, changes),
        await _authority_events(root, home, store, changes, before),
        changes,
    )


async def walk_history(root: Path) -> AsyncIterator[SealEntry]:
    """Every seal from the newest down, one entry at a time."""
    home = vault_home(root)
    store = object_store(home)
    async for seal, before in walk_seals(home):
        yield await read_seal_entry(root, home, store, seal, before)


async def path_history(root: Path, path: str) -> AsyncIterator[SealEntry]:
    """The seals at which `path` changed, appeared or went away, from
    the newest down; a descent of the path's depth per seal decides."""
    home = vault_home(root)
    store = object_store(home)
    async for seal, before in walk_seals(home):
        now = await digest_at(store, seal.record.tree, path)
        was = await digest_at(
            store, None if before is None else before.record.tree, path
        )
        if now != was:
            yield await read_seal_entry(root, home, store, seal, before)


async def pending_history(root: Path) -> AsyncIterator[SealEntry]:
    """The seals the state lists as pending, the ones `seal complete`
    and `seal abandon` act on, loaded one by one and not walked."""
    home = vault_home(root)
    store = object_store(home)
    state = await read_vault_state(home)
    for seal_id in () if state is None else state.pending:
        seal = await load_seal(home, seal_id)
        before = await previous_seal(home, seal)
        yield await read_seal_entry(root, home, store, seal, before)
