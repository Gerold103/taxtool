"""Reading the seals back: what changed since the newest one, and whether
the whole history still holds.

`check_status` compares the working tree with the newest seal's tree and
reports the difference as events, and reports what the newest seal's
proofs are. The newest seal's own directory is left out of the comparison,
as git leaves the HEAD commit out of `git status`: its record and proofs
are the seal, not changes to it. No tree covers that directory yet, so
the newest seal is protected by its proofs alone, and tampering with its
record shows as proofs that no longer match. Every older seal is covered
by the next seal's tree, so a change to one of those is an event.

`verify_history` does the same and then checks every seal: the record is
readable and names the id of its directory, the chain of previous root
hashes is unbroken from the first seal, the tree objects are present and
intact, every blob a tree lists is present and hashes to its name, and
the proofs verify offline. Problems with the seals as a whole are
findings; what each authority says is a status per proof.

A proof is verified with the authority as the seal's own tree lists it,
its config and material read through the store, so a rotated key or a
renewed chain leaves every older proof checkable against the material
that made it. Nothing here reads the authorities directory.
"""

import asyncio
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path

from vault.authorities.config import load_sealed_authority
from vault.errors import VaultError
from vault.events import SEALS_DIR, Event, classify_changes
from vault.hashing import Digest, digest_file
from vault.manifest import Manifest
from vault.objects import ObjectStore
from vault.scan import compare_manifests, scan_files
from vault.seal import (
    CACHE_FILE,
    Failed,
    ProofStatus,
    Seal,
    SealStatus,
    SealWithTree,
    home_relative_to_root,
    latest_seal,
    load_seal,
    object_store,
    proof_dir,
    read_abandoned_marker,
    seal_ids,
    unsealed_paths,
)


@dataclass(frozen=True)
class Finding:
    """Something wrong with the seals as a whole, at one seal: a missing
    directory, an unreadable record, a broken chain link, a tree that
    cannot be read from the store."""

    seal_id: int
    what: str


@dataclass(frozen=True)
class Status:
    """The newest seal with its proof statuses, or None before the first
    seal, and what changed since it."""

    newest: SealStatus | None
    events: list[Event]


@dataclass(frozen=True)
class Verification:
    """Every readable seal with its proof statuses, the findings about
    the chain, and what changed since the newest readable seal."""

    seals: list[SealStatus]
    findings: list[Finding]
    events: list[Event]


async def _changes_since(
    root: Path,
    home: Path,
    newest: SealWithTree | None,
    exclude: Collection[str],
) -> list[Event]:
    """Events for what differs between the newest seal's tree and the
    working tree, with the store, the scratch space, the cache and the
    newest seal's own directory left out. Before the first seal every
    file is new."""
    inside = home_relative_to_root(root, home)
    left_out = [*exclude, *unsealed_paths(inside)]
    if newest is None:
        sealed = Manifest()
    else:
        left_out.append(str(inside / SEALS_DIR / newest.seal.dir.name))
        sealed = newest.manifest
    current = await scan_files(root, left_out, home / CACHE_FILE)
    return classify_changes(compare_manifests(sealed, current), sealed, inside)


async def verify_proofs(
    root: Path, home: Path, sealed: SealWithTree
) -> SealStatus:
    """What each authority the seal asked says about its proof, checked
    offline with the authority as the seal's own tree lists it, so that
    nothing in the authorities directory today bears on the result."""
    seal = sealed.seal
    proofs: dict[str, ProofStatus] = {}
    for name in seal.record.authorities:
        directory = proof_dir(seal, name)
        marker = await asyncio.to_thread(read_abandoned_marker, directory)
        if marker is not None:
            proofs[name] = marker
            continue
        try:
            authority = await load_sealed_authority(root, home, sealed, name)
            proofs[name] = await authority.verify(seal.root, directory)
        except VaultError as error:
            proofs[name] = Failed(str(error))
    return SealStatus(seal, proofs)


async def _unverifiable_proofs(seal: Seal, why: str) -> SealStatus:
    """The proofs of a seal whose tree cannot be read: the abandoned ones
    as such, every other one failed for `why`, since the material to
    check it with is out of reach."""
    proofs: dict[str, ProofStatus] = {}
    for name in seal.record.authorities:
        marker = await asyncio.to_thread(
            read_abandoned_marker, proof_dir(seal, name)
        )
        proofs[name] = Failed(why) if marker is None else marker
    return SealStatus(seal, proofs)


async def check_status(
    root: Path, home: Path, exclude: Collection[str] = ()
) -> Status:
    """The newest seal's proofs, verified offline, and the changes since
    it. Raises if the newest seal cannot be read; `verify_history` says
    what is wrong with it."""
    newest = await latest_seal(home)
    if newest is None:
        return Status(None, await _changes_since(root, home, None, exclude))
    with_tree = await newest.with_tree(object_store(home))
    return Status(
        await verify_proofs(root, home, with_tree),
        await _changes_since(root, home, with_tree, exclude),
    )


def _chain_findings(seal: Seal, before: Seal | None) -> list[Finding]:
    """Whether `seal` names the root of the seal before it, which is the
    one chain link each record carries."""
    if seal.id == 1:
        if seal.record.previous is None:
            return []
        return [Finding(1, "the first seal names a previous seal")]
    if before is None:
        return [
            Finding(
                seal.id,
                f"cannot check the chain: seal {seal.id - 1} is missing "
                "or unreadable",
            )
        ]
    if seal.record.previous != before.root:
        return [
            Finding(
                seal.id,
                f"names previous root {seal.record.previous!r}, but seal "
                f"{before.id}'s record hashes to {before.root}",
            )
        ]
    return []


async def _blob_problem(store: ObjectStore, sha256: str) -> str | None:
    try:
        await store.check(sha256)
    except VaultError as error:
        return str(error)
    return None


async def _data_root_still_has(root: Path, path: str, digest: Digest) -> bool:
    file = root / path
    return file.is_file() and await digest_file(file) == digest


async def _blob_findings(
    store: ObjectStore,
    root: Path,
    sealed: SealWithTree,
    problems: dict[str, str | None],
) -> list[Finding]:
    """One finding per listed file whose blob is missing or corrupt.
    `problems` keeps the result per hash across seals, since an unchanged
    file is the same blob in every seal that lists it. For a missing blob
    the finding says whether the file in the data root still holds the
    bytes, which decides whether a new seal can restore the copy."""
    findings: list[Finding] = []
    for path, digest in sealed.manifest.files.items():
        if digest.sha256 not in problems:
            problems[digest.sha256] = await _blob_problem(store, digest.sha256)
        problem = problems[digest.sha256]
        if problem is None:
            continue
        if not store.has(digest.sha256):
            if await _data_root_still_has(root, path, digest):
                problem += "; the file in the data root still has these bytes"
            else:
                problem += (
                    "; the file in the data root does not have these bytes, "
                    "so they are lost at this seal"
                )
        findings.append(Finding(sealed.seal.id, f"{path}: {problem}"))
    return findings


async def verify_history(
    root: Path, home: Path, exclude: Collection[str] = ()
) -> Verification:
    """Check every seal and the chain between them, every blob the
    seals' trees list, verify every proof offline, and report the
    changes since the newest seal whose tree could be read."""
    store = object_store(home)
    present = seal_ids(home)
    findings: list[Finding] = []
    statuses: list[SealStatus] = []
    readable: dict[int, Seal] = {}
    blob_problems: dict[str, str | None] = {}
    newest_with_tree: SealWithTree | None = None
    for seal_id in range(1, (present[-1] if present else 0) + 1):
        if seal_id not in present:
            findings.append(Finding(seal_id, "the seal directory is missing"))
            continue
        try:
            seal = await load_seal(home, seal_id)
        except VaultError as error:
            findings.append(Finding(seal_id, str(error)))
            continue
        readable[seal_id] = seal
        findings.extend(_chain_findings(seal, readable.get(seal_id - 1)))
        try:
            with_tree = await seal.with_tree(store)
        except VaultError as error:
            findings.append(Finding(seal_id, f"tree: {error}"))
            statuses.append(
                await _unverifiable_proofs(
                    seal, f"the seal's tree cannot be read: {error}"
                )
            )
            continue
        newest_with_tree = with_tree
        findings.extend(
            await _blob_findings(store, root, with_tree, blob_problems)
        )
        statuses.append(await verify_proofs(root, home, with_tree))
    events = await _changes_since(root, home, newest_with_tree, exclude)
    return Verification(statuses, findings, events)
