"""What `tax status` shows: the newest seal with the phase of each of its
proofs, and what changed since it, sorted into the owner's changes, which
need classifying, the failure state, a change under `.tax/logs/` that no
seal made, and the vault's own events, which need nothing.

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
from vault.authorities import ProofPhase
from vault.authorities.config import collect_authorities
from vault.errors import VaultError
from vault.events import Event, FileAdded, FileChanged, FileDeleted, FileMoved
from vault.seal import (
    Abandoned,
    Failed,
    Seal,
    authorities_by_name,
    read_proof_phases,
)
from vault.verify import changes_since_newest

type FileEvent = FileAdded | FileChanged | FileDeleted | FileMoved


@dataclass(frozen=True)
class BusinessStatus:
    """The newest seal, the phase of each of its proofs, the changes under
    `.tax/logs/` that mean the failure state, the owner's changes still to
    classify, and the vault's own events since the seal."""

    newest: Seal
    proofs: Mapping[str, ProofPhase | Abandoned | Failed]
    failure: list[FileEvent]
    unclassified: list[FileEvent]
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


async def _proof_phases(
    home: Path, newest: Seal
) -> Mapping[str, ProofPhase | Abandoned | Failed]:
    try:
        configured = await collect_authorities(home)
    except VaultError as error:
        return {name: Failed(str(error)) for name in newest.record.authorities}
    named = authorities_by_name([c.authority for c in configured])
    return await read_proof_phases(newest, named)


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
    failure: list[FileEvent] = []
    unclassified: list[FileEvent] = []
    vault_events: list[Event] = []
    for event in events:
        if isinstance(event, FileAdded | FileChanged | FileDeleted | FileMoved):
            (failure if _under_logs(event) else unclassified).append(event)
        else:
            vault_events.append(event)
    return BusinessStatus(
        newest,
        await _proof_phases(home, newest),
        failure,
        unclassified,
        vault_events,
    )
