"""Finishing and giving up proofs after the seal is made.

A proof that an authority answered as pending is finished later by asking
the authority again, which writes the missing files next to it; one that
will never finish is abandoned by writing `abandoned.yaml` next to it.
Both work on the seals the state lists as pending, so that nothing lists
`seals/`, and a seal leaves that list once every proof it asked for is
complete or abandoned.

Completing needs the configured authorities, since it talks to their
current servers. Abandoning needs none: whether the seal's other proofs
are settled is read from the file names with the authorities as the
seal's own tree lists them.
"""

import asyncio
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path

from vault.authorities import Authority, Complete, ProofPhase, check_time
from vault.authorities.config import load_sealed_authorities
from vault.errors import VaultError
from vault.seal import (
    Abandoned,
    Failed,
    ProofStatus,
    Seal,
    SealStatus,
    authorities_by_name,
    drop_from_pending,
    load_seal,
    proof_dir,
    read_abandoned_marker,
    read_proof_phases,
    read_vault_state,
    write_abandoned_marker,
)


def _is_settled(
    proofs: Mapping[str, ProofStatus | ProofPhase | Abandoned | Failed],
) -> bool:
    """Whether nothing about these proofs will change: each is complete
    or abandoned. A failed one stays pending, since the next attempt may
    succeed."""
    return all(
        isinstance(p, Complete | Abandoned) or p is ProofPhase.COMPLETE
        for p in proofs.values()
    )


async def abandon_proof(
    root: Path,
    home: Path,
    seal_id: int,
    authority: str,
    now: datetime,
    why: str,
) -> Abandoned:
    """Give up the proof of `authority` for seal `seal_id` by writing the
    marker file; `complete_proofs` skips it from then on."""
    if not why.strip():
        raise VaultError("abandoning a proof needs a reason")
    seal = await load_seal(home, seal_id)
    if authority not in seal.record.authorities:
        raise VaultError(f"seal {seal_id} did not ask authority {authority!r}")
    marker = Abandoned(check_time(now), why)
    await asyncio.to_thread(
        write_abandoned_marker, proof_dir(seal, authority), marker
    )
    sealed = await load_sealed_authorities(root, home, seal)
    if _is_settled(await read_proof_phases(seal, sealed)):
        await asyncio.to_thread(drop_from_pending, home, seal_id)
    return marker


async def _complete_proofs_of_seal(
    seal: Seal, named_authorities: Mapping[str, Authority]
) -> SealStatus:
    proofs: dict[str, ProofStatus] = {}
    for name in seal.record.authorities:
        directory = proof_dir(seal, name)
        marker = await asyncio.to_thread(read_abandoned_marker, directory)
        if marker is not None:
            proofs[name] = marker
            continue
        authority = named_authorities.get(name)
        if authority is None:
            proofs[name] = Failed(f"authority {name!r} is not configured")
            continue
        try:
            proofs[name] = await authority.complete(seal.root, directory)
        except VaultError as error:
            proofs[name] = Failed(str(error))
    return SealStatus(seal, proofs)


async def complete_proofs(
    home: Path, authorities: Sequence[Authority], seal_id: int | None = None
) -> list[SealStatus]:
    """Ask every authority of one seal, or of every seal the state lists
    as pending, to finish its proof; abandoned proofs are reported as
    such and not asked. The authorities are the configured ones, since
    finishing needs their current servers; `verify_proofs` checks with
    the sealed material."""
    named = authorities_by_name(authorities)
    if seal_id is None:
        state = await read_vault_state(home)
        chosen = () if state is None else state.pending
    else:
        chosen = (seal_id,)
    statuses = []
    for chosen_id in chosen:
        seal = await load_seal(home, chosen_id)
        status = await _complete_proofs_of_seal(seal, named)
        if _is_settled(status.proofs):
            await asyncio.to_thread(drop_from_pending, home, chosen_id)
        statuses.append(status)
    return statuses
