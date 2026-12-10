"""What `tax status` shows: the newest seal with the phase of each of its
proofs, and what changed since it, sorted into the staged changes, the
owner's changes still to classify, the staged files that changed again
since, the failure state, a change under `.tax/logs/` that no seal made
and no staged amendment explains, and the vault's own events, which need
nothing.

Everything here is offline and verifies nothing: the proof phases come
from the names of the files in the proof directories, and the changes
from hashing the working tree against the newest seal's tree. `tax
check` is what verifies. Status must work while something is wrong, since
the owner reads it to see what, so a broken authority directory shows in
the proof phases instead of failing the command.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from taxtool.business import LOGS_DIR, TAX_DIR, unsealed_paths, vault_home
from taxtool.errors import TaxError
from taxtool.stage import Stage, StagedItem, load_stage
from vault.authorities import ProofPhase
from vault.authorities.config import collect_authorities
from vault.errors import VaultError
from vault.events import Event, FileAdded, FileChanged, FileDeleted, FileMoved
from vault.hashing import Digest, digest_file
from vault.seal import (
    Abandoned,
    Failed,
    Seal,
    authorities_by_name,
    read_proof_phases,
    read_vault_state,
)
from vault.verify import changes_since_newest

type FileEvent = FileAdded | FileChanged | FileDeleted | FileMoved


@dataclass(frozen=True)
class BusinessStatus:
    """The newest seal, the phase of each of its proofs, the stage, and
    the vault's report of what changed since the seal: `all_changes` is
    every change to a file, staged or not, and the source of the groups
    that follow: `failure`, the unstaged ones under `.tax/logs/`;
    `unclassified`, the unstaged ones elsewhere; `stale`, the staged items
    whose files changed since staging. `vault_events` are the vault's own
    and need nothing. `pending_seals` are the seals the vault's state
    lists as still having a pending proof, which `tax seal complete`
    finishes."""

    newest: Seal
    proofs: Mapping[str, ProofPhase | Abandoned | Failed]
    pending_seals: tuple[int, ...]
    stage: Stage
    all_changes: list[FileEvent]
    failure: list[FileEvent]
    unclassified: list[FileEvent]
    stale: list[StagedItem]
    vault_events: list[Event]


def paths_of(event: FileEvent) -> tuple[str, ...]:
    """The path a file event is about; both for a move."""
    match event:
        case FileMoved(from_path=from_path, to_path=to_path):
            return (from_path, to_path)
        case (
            FileAdded(path=path)
            | FileChanged(path=path)
            | FileDeleted(path=path)
        ):
            return (path,)


def _under_logs(event: FileEvent) -> bool:
    prefix = f"{TAX_DIR}/{LOGS_DIR}/"
    return any(path.startswith(prefix) for path in paths_of(event))


def refuse_failure_state(status: BusinessStatus) -> None:
    """Raise while the failure state stands; `add`, `rm`, `amend file`
    and `seal` do nothing in it."""
    if status.failure:
        listed = ", ".join(p for e in status.failure for p in paths_of(e))
        raise TaxError(
            f"the failure state stands: {TAX_DIR}/{LOGS_DIR}/ differs from "
            f"seal {status.newest.id} at {listed}; tax status says how to "
            "resolve it"
        )


async def _proof_phases(
    home: Path, newest: Seal
) -> Mapping[str, ProofPhase | Abandoned | Failed]:
    try:
        configured = await collect_authorities(home)
    except VaultError as error:
        return {name: Failed(str(error)) for name in newest.record.authorities}
    named = authorities_by_name([c.authority for c in configured])
    return await read_proof_phases(newest, named)


async def _digest_matches(file: Path, digest: Digest | None) -> bool:
    if digest is None:
        return not file.exists()
    return file.is_file() and await digest_file(file) == digest


async def _stale_items(root: Path, stage: Stage) -> list[StagedItem]:
    """Staged items whose files are not as the item expects them: bytes
    that differ from the digest at staging, a file that is gone, or one
    that is back where the item says none is."""
    stale: list[StagedItem] = []
    for item in stage.items:
        for path, digest in item.expected().items():
            if not await _digest_matches(root / path, digest):
                stale.append(item)
                break
    return stale


async def read_status(root: Path) -> BusinessStatus:
    """The status of the business directory. Raises when there is no seal,
    since `tax init` makes the first one, or when the newest seal or its
    tree cannot be read, which `tax check vault` explains."""
    home = vault_home(root)
    newest, events = await changes_since_newest(
        root, home, await unsealed_paths(root)
    )
    if newest is None:
        raise TaxError(
            f"{root} has no seal: tax init makes the first one, so the vault "
            f"under {home} is damaged"
        )
    state = await read_vault_state(home)
    stage = await load_stage(root)
    staged_paths = stage.paths()
    all_changes: list[FileEvent] = []
    failure: list[FileEvent] = []
    unclassified: list[FileEvent] = []
    vault_events: list[Event] = []
    for event in events:
        if isinstance(event, FileAdded | FileChanged | FileDeleted | FileMoved):
            all_changes.append(event)
            if staged_paths.isdisjoint(paths_of(event)):
                (failure if _under_logs(event) else unclassified).append(event)
        else:
            vault_events.append(event)
    return BusinessStatus(
        newest,
        await _proof_phases(home, newest),
        () if state is None else state.pending,
        stage,
        all_changes,
        failure,
        unclassified,
        await _stale_items(root, stage),
        vault_events,
    )
