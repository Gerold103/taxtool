"""Reading the seals back: what changed since the newest one, and whether
the whole history still holds.

`changes_since_newest` compares the working tree with the newest seal's
tree and reports the difference as events, verifying nothing. The seals
are in no tree, so a change to a seal directory is never an event; it is
a finding of verification, which is where tampering with a record or a
proof belongs: a record is protected by its proofs and by the hash the
next record names, a proof file by the authority's verification and by
the list the next record carries.

`verify_history` does the same and then checks every seal: the record is
readable and names the id of its directory, the chain of previous root
hashes is unbroken from the first seal, every proof file a record lists
for the seal before it is there with that hash, the tree objects are
present and intact, every blob a tree lists is present and hashes to its
name, and the proofs verify offline. Problems with the seals as a whole
are findings; what each authority says is a status per proof.

A proof is verified with the authority as the seal's own tree lists it,
its config and material read through the store, so a rotated key or a
renewed chain leaves every older proof checkable against the material
that made it. Nothing here reads the authorities directory.
"""

import asyncio
from collections.abc import Collection
from dataclasses import dataclass, field
from pathlib import Path

from vault.authorities import Pending
from vault.authorities.config import load_sealed_authorities
from vault.errors import VaultError
from vault.events import Event, classify_changes
from vault.hashing import Digest, digest_file
from vault.manifest import Manifest
from vault.objects import ObjectStore
from vault.scan import compare_manifests, scan_files
from vault.seal import (
    PROOF_DIR,
    Failed,
    ProofStatus,
    Seal,
    SealStatus,
    SealWithTree,
    VaultState,
    cache_file,
    home_relative_to_root,
    latest_seal,
    load_seal,
    object_store,
    proof_dir,
    proofs_are_settled,
    read_abandoned_marker,
    read_vault_state,
    unsealed_paths,
)


@dataclass(frozen=True)
class Finding:
    """Something wrong with the seals as a whole, at one seal: a missing
    directory, an unreadable record, a broken chain link, a tree that
    cannot be read from the store. `seal_id` is None for a finding about
    the vault itself, such as a missing state file."""

    seal_id: int | None
    what: str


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
    working tree, with the home's unsealed paths left out. Before the
    first seal every file is new."""
    inside = home_relative_to_root(root, home)
    left_out = [*exclude, *unsealed_paths(inside)]
    sealed = Manifest() if newest is None else newest.manifest
    current = await scan_files(root, left_out, cache_file(home))
    return classify_changes(compare_manifests(sealed, current), sealed, inside)


async def verify_proofs(
    root: Path, home: Path, sealed: SealWithTree
) -> SealStatus:
    """What each authority the seal asked says about its proof, checked
    offline with the authority as the seal's own tree lists it, so that
    nothing in the authorities directory today bears on the result."""
    seal = sealed.seal
    authorities = await load_sealed_authorities(root, home, seal)
    proofs: dict[str, ProofStatus] = {}
    for name, authority in authorities.items():
        directory = proof_dir(seal, name)
        marker = await asyncio.to_thread(read_abandoned_marker, directory)
        if marker is not None:
            proofs[name] = marker
        elif isinstance(authority, Failed):
            proofs[name] = authority
        else:
            try:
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


async def changes_since_newest(
    root: Path, home: Path, exclude: Collection[str] = ()
) -> tuple[Seal | None, list[Event]]:
    """The newest seal, None before the first, and what changed since it.
    Nothing is verified. Raises if the newest seal or its tree cannot be
    read; `verify_history` says what is wrong with it."""
    newest = await latest_seal(home)
    if newest is None:
        return None, await _changes_since(root, home, None, exclude)
    with_tree = await newest.with_tree(object_store(home))
    return newest, await _changes_since(root, home, with_tree, exclude)


async def _listed_proof_findings(seal: Seal, before: Seal) -> list[Finding]:
    """Whether every proof file `seal` lists for the seal before it is in
    that seal's directory with the listed hash. A file the list lacks is
    allowed, since a proof may complete after the next seal; a listed
    file that is gone or altered is a finding at the seal it belongs to."""
    assert seal.record.previous is not None
    findings = []
    for path, digest in seal.record.previous.proofs.items():
        file = before.dir / PROOF_DIR / path
        if not file.is_file():
            findings.append(
                Finding(
                    before.id,
                    f"proof file {path} is missing, but seal {seal.id} "
                    "lists it",
                )
            )
            continue
        actual = await digest_file(file)
        if actual != digest:
            findings.append(
                Finding(
                    before.id,
                    f"proof file {path} hashes to {actual.sha256}, but seal "
                    f"{seal.id} lists it as {digest.sha256}",
                )
            )
    return findings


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


def _listing_findings(
    status: SealStatus, pending: Collection[int]
) -> list[Finding]:
    """Whether the state's pending list agrees with the proofs: a seal is
    on it exactly when one of its proofs is pending. A failed proof
    decides nothing, being a finding of its own, and so a seal whose tree
    cannot be read, every proof of which is failed."""
    seal_id = status.seal.id
    if seal_id in pending:
        if proofs_are_settled(status.proofs):
            return [
                Finding(
                    seal_id,
                    "listed as pending in the state, but every proof is "
                    "complete or abandoned",
                )
            ]
        return []
    return [
        Finding(
            seal_id,
            f"proof by {name} is pending, but the state does not list the "
            "seal as pending",
        )
        for name, proof in status.proofs.items()
        if isinstance(proof, Pending)
    ]


@dataclass
class _Verifier:
    """The state one walk down the chain accumulates: the blob results
    per hash, since an unchanged file is the same blob in every seal; the
    findings and statuses; the newest seal whose tree could be read,
    which is the first one met on the way down; and the pending list the
    state claims, which every seal met is held against."""

    root: Path
    home: Path
    store: ObjectStore
    pending: tuple[int, ...] = ()
    blob_problems: dict[str, str | None] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    statuses: list[SealStatus] = field(default_factory=list)
    newest_with_tree: SealWithTree | None = None

    async def read_state(self) -> VaultState | None:
        """The state, its pending list taken over; None before the first
        seal, or with the finding when the file cannot be read."""
        try:
            state = await read_vault_state(self.home)
        except VaultError as error:
            self.findings.append(Finding(None, str(error)))
            return None
        if state is not None:
            self.pending = state.pending
        return state

    async def load(self, seal_id: int) -> Seal | None:
        """The seal from its directory, or None with the finding."""
        try:
            return await load_seal(self.home, seal_id)
        except VaultError as error:
            self.findings.append(Finding(seal_id, str(error)))
            return None

    async def verify(self, seal: Seal) -> None:
        """Check one seal on its own: its tree, every blob the tree lists,
        its proofs with the sealed material, and whether the state lists
        it as pending exactly when a proof is."""
        try:
            with_tree = await seal.with_tree(self.store)
        except VaultError as error:
            self.findings.append(Finding(seal.id, f"tree: {error}"))
            status = await _unverifiable_proofs(
                seal, f"the seal's tree cannot be read: {error}"
            )
        else:
            if self.newest_with_tree is None:
                self.newest_with_tree = with_tree
            self.findings.extend(
                await _blob_findings(
                    self.store, self.root, with_tree, self.blob_problems
                )
            )
            status = await verify_proofs(self.root, self.home, with_tree)
        self.statuses.append(status)
        self.findings.extend(_listing_findings(status, self.pending))

    def check_reached(self, head: int) -> None:
        """A finding for every seal the state lists as pending that the
        walk from `head` never met: one beyond the head, past a break in
        the chain, or without a record."""
        reached = {status.seal.id for status in self.statuses}
        for seal_id in self.pending:
            if seal_id not in reached:
                self.findings.append(
                    Finding(
                        seal_id,
                        "listed as pending in the state, but the chain from "
                        f"seal {head} does not reach it",
                    )
                )

    async def before(self, seal: Seal) -> Seal | None:
        """Follow the seal's `previous` link: the seal it names, loaded
        and checked against the link, by name, by the hash of its record
        and by its listed proof files. None where the chain ends or
        cannot be followed, with the findings that say why."""
        previous = seal.record.previous
        if previous is None:
            if seal.id != 1:
                self.findings.append(Finding(seal.id, "names no previous seal"))
            return None
        if seal.id == 1:
            self.findings.append(
                Finding(1, "the first seal names a previous seal")
            )
            return None
        if previous.seal >= seal.id:
            self.findings.append(
                Finding(
                    seal.id,
                    f"names previous seal {previous.seal}, which is not "
                    "before it",
                )
            )
            return None
        if previous.seal != seal.id - 1:
            self.findings.append(
                Finding(
                    seal.id,
                    f"names previous seal {previous.seal}, but follows seal "
                    f"{seal.id - 1}",
                )
            )
        before = await self.load(previous.seal)
        if before is None:
            return None
        if previous.sha256 != before.root:
            self.findings.append(
                Finding(
                    seal.id,
                    f"names previous root {previous.sha256!r}, but seal "
                    f"{before.id}'s record hashes to {before.root}",
                )
            )
        self.findings.extend(await _listed_proof_findings(seal, before))
        return before

    def report(self, events: list[Event]) -> Verification:
        """The walk's result in seal order, oldest first, a finding about
        the vault itself first of all."""
        return Verification(
            sorted(self.statuses, key=lambda s: s.seal.id),
            sorted(self.findings, key=lambda f: f.seal_id or 0),
            events,
        )


async def verify_history(
    root: Path, home: Path, exclude: Collection[str] = ()
) -> Verification:
    """Walk from the newest seal the state names down the chain of
    `previous` links, checking every seal met, every link, every blob the
    seals' trees list and every proof offline, and report the changes
    since the newest seal whose tree could be read. Nothing lists
    `seals/`: a directory the chain does not name is not seen, and one
    beyond the newest is refused by the next sealing. The state's pending
    list is held against the proofs met on the way."""
    verifier = _Verifier(root, home, object_store(home))
    state = await verifier.read_state()
    seal = None if state is None else await verifier.load(state.head)
    while seal is not None:
        await verifier.verify(seal)
        seal = await verifier.before(seal)
    if state is not None:
        verifier.check_reached(state.head)
    events = await _changes_since(
        root, home, verifier.newest_with_tree, exclude
    )
    return verifier.report(events)


@dataclass(frozen=True)
class SealVerification:
    """One seal's proof statuses, None when its record could not be read,
    and the findings about it."""

    status: SealStatus | None
    findings: list[Finding]


async def verify_seal(root: Path, home: Path, seal_id: int) -> SealVerification:
    """Check one seal as `verify_history` would: its record, its tree
    with every blob, its proofs, whether the state lists it as pending
    exactly when a proof is, and its `previous` link to the seal before
    it."""
    verifier = _Verifier(root, home, object_store(home))
    await verifier.read_state()
    seal = await verifier.load(seal_id)
    if seal is not None:
        await verifier.verify(seal)
        await verifier.before(seal)
    status = verifier.statuses[0] if verifier.statuses else None
    return SealVerification(status, verifier.report([]).findings)
