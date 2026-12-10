"""Seals: a signed statement of everything under the data root at a time.

A seal is a directory `seals/NNNNNN/` in the vault's home directory. Its
record `seal.yaml` names the root tree object of the data root as scanned,
the time, the previous seal with its root hash and its proof files, and
the authorities asked. The SHA-256 of the record's bytes is the root hash
the authorities stamp, so one proof covers the tree, the time and the
chain link at once. Sealing also copies the bytes of every file the tree
lists into the object store, so the data root at any seal can be rebuilt
from the store and that seal's tree alone.

`seals/` itself is not in any tree. A seal directory is written once and
stays, plain files by name; the chain of records protects the records,
and each record's `previous` lists the proof files of the seal before it.
A seal is built under `var/seals/new/`, record and proofs, and renamed
into `seals/` in one step once an authority accepted it, so `seals/`
never holds a seal without a proof attempt behind it and a failed attempt
leaves nothing there.

Each authority writes its proof under `proof/<name>/`. A proof that an
authority will never finish is abandoned by writing `abandoned.yaml` next
to it; nothing in a proof directory is ever rewritten, only added, since
the next record lists the files as they are. Creating a seal requires at
least one authority to accept the root hash, complete or pending; the
vault reports what each authority said and the caller decides what to
tell the user.

Vocabulary: a SealRecord is the content of `seal.yaml`; a Seal is that
record as found on disk, with its hash and directory; a ProofStatus is
what one authority's proof is right now; a SealStatus is one Seal with
the ProofStatus of each authority it asked.
"""

import asyncio
import os
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from vault import tree
from vault.authorities import (
    Authority,
    Complete,
    Pending,
    ProofPhase,
    check_time,
)
from vault.errors import VaultError
from vault.events import check_home
from vault.hashing import Digest, digest_bytes, digest_stream, is_sha256_hex
from vault.manifest import Manifest, check_relpath, parse_digest
from vault.objects import READ_ONLY, ObjectStore
from vault.removal import remove_tree
from vault.scan import scan_files
from vault.tree import check_path_component

VERSION = 1
OBJECTS_DIR = "objects"
SEALS_DIR = "seals"
SEAL_FILE = "seal.yaml"
PROOF_DIR = "proof"
ABANDONED_FILE = "abandoned.yaml"
# The seal being built, under var/seals/, until it is renamed into place.
NEW_SEAL_DIR = "new"
VAR_DIR = "var"
STATE_DIR = "state"
HEAD_FILE = "HEAD"
HEAD_TEMP_FILE = "HEAD.tmp"
CACHE_FILE = "cache"
# Seal directories sort by name, so ids are zero-padded. Six digits is
# one seal a day for 2700 years.
ID_WIDTH = 6


def _parse_utc_time(value: Any, what: str) -> datetime:
    """A UTC time from YAML, written as a string or parsed as a timestamp
    by YAML itself when the string was not quoted."""
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            raise VaultError(f"{what}: unreadable time {value!r}") from None
    if not isinstance(value, datetime):
        raise VaultError(f"{what}: time is missing")
    return check_time(value)


def seal_name(seal_id: int) -> str:
    """A seal's id as it is written on disk, in the record, in `previous`
    and in HEAD: its directory name, six digits with leading zeros. In
    memory a seal id is the number; these two functions are the whole of
    the on-disk form, so a later format needs only them changed."""
    return f"{seal_id:0{ID_WIDTH}d}"


def _is_seal_name(name: str) -> bool:
    return name.isdigit() and len(name) == ID_WIDTH


def parse_seal_name(value: Any, what: str) -> int:
    if not isinstance(value, str) or not _is_seal_name(value) or int(value) < 1:
        raise VaultError(
            f"{what}: must name a seal directory, {ID_WIDTH} digits from "
            f"{seal_name(1)}"
        )
    return int(value)


@dataclass(frozen=True)
class PreviousSeal:
    """The chain link a record carries: the seal before it by id, written
    as its directory name, so that the walk from HEAD down is path joins;
    by the hash of its record, so that the link is signed; and by the
    digest of every file under its `proof/` at this moment, paths relative
    to that directory, so that this seal's own proof vouches for the
    bytes of the older proofs once their authority's certificate has
    expired. A proof that completes later adds files the list lacks."""

    seal: int
    sha256: str
    proofs: Mapping[str, Digest]


def _parse_previous(value: Any, what: str) -> PreviousSeal | None:
    if value is None:
        return None
    what = f"{what}: previous"
    if (
        not isinstance(value, dict)
        or not isinstance(value.get("sha256"), str)
        or not is_sha256_hex(value["sha256"])
        or not isinstance(value.get("proofs"), dict)
    ):
        raise VaultError(
            f"{what} must name a seal directory, the sha256 of its record "
            "and its proof files"
        )
    proofs = {}
    for path, entry in value["proofs"].items():
        if not isinstance(path, str):
            raise VaultError(f"{what}: proof file {path!r} is not a path")
        proofs[check_relpath(path)] = parse_digest(path, entry)
    return PreviousSeal(
        parse_seal_name(value.get("seal"), what), value["sha256"], proofs
    )


@dataclass(frozen=True)
class SealRecord:
    """The content of `seal.yaml`: what was sealed, when, after which seal
    and by whom. Its bytes are what the authorities sign."""

    id: int
    time: datetime
    tree: Digest
    previous: PreviousSeal | None
    authorities: tuple[str, ...]

    def to_yaml(self) -> str:
        previous = None
        if self.previous is not None:
            previous = {
                "seal": seal_name(self.previous.seal),
                "sha256": self.previous.sha256,
                "proofs": {
                    path: {"sha256": digest.sha256, "size": digest.size}
                    for path, digest in sorted(self.previous.proofs.items())
                },
            }
        data = {
            "version": VERSION,
            "id": seal_name(self.id),
            "time": self.time.isoformat(),
            "tree": {"sha256": self.tree.sha256, "size": self.tree.size},
            "previous": previous,
            "authorities": list(self.authorities),
        }
        text: str = yaml.safe_dump(
            data, sort_keys=False, default_flow_style=False, width=80
        )
        return text

    @classmethod
    def from_yaml(cls, text: str) -> "SealRecord":
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as error:
            raise VaultError("not a seal record: not YAML") from error
        if not isinstance(data, dict) or data.get("version") != VERSION:
            raise VaultError("not a seal record: missing or unknown version")
        seal_id = parse_seal_name(data.get("id"), "seal record: id")
        what = f"seal {seal_id}"
        time = _parse_utc_time(data.get("time"), what)
        root = parse_digest("tree", data.get("tree"))
        previous = _parse_previous(data.get("previous"), what)
        names = data.get("authorities")
        if (
            not isinstance(names, list)
            or not names
            or not all(isinstance(n, str) for n in names)
        ):
            raise VaultError(f"{what}: authorities must be a list of names")
        return cls(seal_id, time, root, previous, tuple(names))


@dataclass(frozen=True)
class Seal:
    """A seal as found on disk: its record, the hash of the record's bytes
    that the authorities stamped, and its directory, `seals/NNNNNN/` once
    placed, which holds the record and a `proof/<authority>/` directory
    per proof."""

    record: SealRecord
    root: str
    dir: Path

    @property
    def id(self) -> int:
        return self.record.id

    async def with_tree(self, store: ObjectStore) -> "SealWithTree":
        """This seal with its tree read through the store, checked object
        by object; raises when a tree object is missing or corrupt."""
        return SealWithTree(self, await tree.read_tree(store, self.record.tree))


@dataclass(frozen=True)
class SealWithTree:
    """A seal with its tree read: the manifest is every path the seal
    lists with its digest. Whatever needs a seal's tree takes this, so
    that the tree is read once by whoever has the seal in hand."""

    seal: Seal
    manifest: Manifest


@dataclass(frozen=True)
class Abandoned:
    """The owner gave the proof up at `time`; it is not asked again."""

    time: datetime
    why: str


@dataclass(frozen=True)
class Failed:
    """The authority raised: the proof is absent or does not hold."""

    why: str


type ProofStatus = Complete | Pending | Abandoned | Failed


@dataclass(frozen=True)
class SealStatus:
    """One seal with what each authority it asked says about its proof."""

    seal: Seal
    proofs: Mapping[str, ProofStatus]


def seal_dir(home: Path, seal_id: int) -> Path:
    return home / SEALS_DIR / seal_name(seal_id)


def proof_dir(seal: Seal, authority: str) -> Path:
    return seal.dir / PROOF_DIR / authority


def seal_ids(home: Path) -> list[int]:
    """Ids of the seal directories present, ascending. The walk over the
    seals goes from HEAD down the chain; this is for checking that every
    directory is on it."""
    seals = home / SEALS_DIR
    if not seals.is_dir():
        return []
    return sorted(
        int(entry.name)
        for entry in seals.iterdir()
        if entry.is_dir() and _is_seal_name(entry.name)
    )


def cache_file(home: Path) -> Path:
    return home / STATE_DIR / CACHE_FILE


def head_file(home: Path) -> Path:
    return home / STATE_DIR / HEAD_FILE


def read_head(home: Path) -> int | None:
    """The id of the newest seal, from `state/HEAD`; None before the first
    seal. HEAD missing while seals exist is an error, since the newest
    seal is then unknown, and it is not recovered."""
    path = head_file(home)
    if not path.is_file():
        if (home / SEALS_DIR).is_dir():
            raise VaultError(
                f"{path} is missing: the newest seal is unknown; this is not "
                "recovered automatically"
            )
        return None
    return parse_seal_name(path.read_text(encoding="utf-8").strip(), str(path))


def _write_head(home: Path, seal_id: int) -> None:
    state = home / STATE_DIR
    state.mkdir(parents=True, exist_ok=True)
    temporary = state / HEAD_TEMP_FILE
    temporary.write_text(f"{seal_name(seal_id)}\n", encoding="utf-8")
    os.replace(temporary, head_file(home))


def _load_seal(home: Path, seal_id: int) -> Seal:
    path = seal_dir(home, seal_id) / SEAL_FILE
    if not path.is_file():
        raise VaultError(f"seal {seal_id}: no record at {path}")
    data = path.read_bytes()
    try:
        record = SealRecord.from_yaml(data.decode())
    except UnicodeDecodeError as error:
        raise VaultError(f"seal {seal_id}: {path} is not UTF-8") from error
    if record.id != seal_id:
        raise VaultError(f"seal {seal_id}: {path} says it is seal {record.id}")
    return Seal(record, digest_bytes(data).sha256, path.parent)


async def load_seal(home: Path, seal_id: int) -> Seal:
    return await asyncio.to_thread(_load_seal, home, seal_id)


async def latest_seal(home: Path) -> Seal | None:
    """The seal HEAD names; None before the first seal."""
    newest = await asyncio.to_thread(read_head, home)
    return None if newest is None else await load_seal(home, newest)


def home_relative_to_root(root: Path, home: Path) -> PurePosixPath:
    """The home directory relative to the data root, as a manifest key."""
    try:
        relative = home.resolve().relative_to(root.resolve())
    except ValueError:
        raise VaultError(
            f"vault home {home} is not inside the data root {root}"
        ) from None
    return check_home(PurePosixPath(relative.as_posix()))


def object_store(home: Path) -> ObjectStore:
    return ObjectStore(home / OBJECTS_DIR, home / VAR_DIR / OBJECTS_DIR)


def unsealed_paths(inside: PurePosixPath) -> list[str]:
    """The paths of the home that no seal's tree lists: the store, which
    is reached by hash; the seals, which the chain of records protects;
    the scratch space; and the state, HEAD and the cache, which no seal
    is about. `inside` is the home relative to the data root."""
    return [
        str(inside / OBJECTS_DIR),
        str(inside / SEALS_DIR),
        str(inside / VAR_DIR),
        str(inside / STATE_DIR),
    ]


def authorities_by_name(
    authorities: Sequence[Authority],
) -> dict[str, Authority]:
    """The authorities keyed by name; names are single path components
    and unique, since each gets a proof directory."""
    named: dict[str, Authority] = {}
    for authority in authorities:
        check_path_component(authority.name)
        if authority.name in named:
            raise VaultError(f"two authorities are named {authority.name!r}")
        named[authority.name] = authority
    return named


async def copy_files_into_store(
    store: ObjectStore, root: Path, manifest: Manifest
) -> None:
    """Store the bytes of every file the manifest lists and the store
    lacks. A file whose bytes no longer hash to the manifest's digest is
    an error, so that a tree never names a hash the store cannot produce."""
    for path, digest in manifest.files.items():
        if store.has(digest.sha256):
            continue
        stored = await store.put_file(root / path)
        if stored != digest:
            raise VaultError(
                f"{path} changed while it was being sealed: scanned as "
                f"{digest.sha256}, stored as {stored.sha256}"
            )


def _refuse_taken_name(home: Path, seal_id: int) -> None:
    directory = seal_dir(home, seal_id)
    if directory.exists():
        raise VaultError(
            f"{directory} exists, but HEAD names seal {seal_id - 1}: a seal "
            "whose last step did not finish. Verify it, then either remove "
            f"the directory or write its name into {head_file(home)}"
        )


def _proof_files(directory: Path) -> dict[str, Digest]:
    """Every file under a seal's `proof/` with its digest, by path relative
    to that directory."""
    return {
        path.relative_to(directory).as_posix(): digest_stream(path)
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


async def _previous_seal(before: Seal) -> PreviousSeal:
    proofs = await asyncio.to_thread(_proof_files, before.dir / PROOF_DIR)
    return PreviousSeal(before.id, before.root, proofs)


def _write_new_seal(home: Path, record: SealRecord) -> Seal:
    """Start the seal under `var/seals/new/`, emptied first: the record is
    written there and the authorities stamp into it; `_place_seal` moves
    it into `seals/`."""
    scratch = home / VAR_DIR / SEALS_DIR
    if scratch.is_dir():
        remove_tree(scratch, home)
    directory = scratch / NEW_SEAL_DIR
    directory.mkdir(parents=True)
    data = record.to_yaml().encode()
    path = directory / SEAL_FILE
    path.write_bytes(data)
    os.chmod(path, READ_ONLY)
    return Seal(record, digest_bytes(data).sha256, directory)


def _place_seal(home: Path, seal: Seal) -> Seal:
    directory = seal_dir(home, seal.id)
    directory.parent.mkdir(exist_ok=True)
    os.rename(seal.dir, directory)
    return replace(seal, dir=directory)


async def create_seal(
    root: Path,
    home: Path,
    authorities: Sequence[Authority],
    now: datetime,
    exclude: Collection[str] = (),
) -> SealStatus:
    """Scan the data root, store the bytes of its files and its tree,
    write the next seal record and ask every authority to stamp it.

    `exclude` lists paths relative to `root` to leave out of the tree, on
    top of the home's unsealed paths. The seal is kept if at least one
    authority accepts the root hash; if none does, the attempt stays in
    the scratch space and the error names every failure.
    """
    if not authorities:
        raise VaultError("sealing needs at least one authority")
    named = authorities_by_name(authorities)
    inside = home_relative_to_root(root, home)
    now = check_time(now)
    before = await latest_seal(home)
    seal_id = 1 if before is None else before.id + 1
    await asyncio.to_thread(_refuse_taken_name, home, seal_id)
    store = object_store(home)
    await store.clear_scratch()
    manifest = await scan_files(
        root, [*exclude, *unsealed_paths(inside)], cache_file(home)
    )
    await copy_files_into_store(store, root, manifest)
    top = await tree.write_tree(store, manifest)
    previous = None if before is None else await _previous_seal(before)
    record = SealRecord(seal_id, now, top, previous, tuple(named))
    seal = await asyncio.to_thread(_write_new_seal, home, record)
    proofs: dict[str, ProofStatus] = {}
    for name, authority in named.items():
        directory = proof_dir(seal, name)
        directory.mkdir(parents=True)
        try:
            proofs[name] = await authority.stamp(seal.root, now, directory)
        except VaultError as error:
            proofs[name] = Failed(str(error))
    failures = [
        f"{n}: {p.why}" for n, p in proofs.items() if isinstance(p, Failed)
    ]
    if len(failures) == len(proofs):
        raise VaultError(
            f"seal {seal_id}: no authority accepted it: {'; '.join(failures)}"
        )
    # Two renames end the sealing: the directory into seals/, then HEAD.
    # A crash between them leaves a complete seal that HEAD does not name,
    # which the next sealing refuses by its taken name and verification
    # reports as a seal that did not complete.
    seal = await asyncio.to_thread(_place_seal, home, seal)
    await asyncio.to_thread(_write_head, home, seal.id)
    return SealStatus(seal, proofs)


def read_abandoned_marker(directory: Path) -> Abandoned | None:
    path = directory / ABANDONED_FILE
    if not path.is_file():
        return None
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("why"), str):
        raise VaultError(f"{path} is malformed")
    return Abandoned(_parse_utc_time(data.get("time"), str(path)), data["why"])


def _write_abandoned_marker(directory: Path, marker: Abandoned) -> None:
    if not directory.is_dir():
        raise VaultError(f"no proof directory {directory}")
    path = directory / ABANDONED_FILE
    if path.exists():
        raise VaultError(f"{path} already exists")
    data = {"time": marker.time.isoformat(), "why": marker.why}
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    os.chmod(path, READ_ONLY)


async def abandon_proof(
    home: Path, seal_id: int, authority: str, now: datetime, why: str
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
        _write_abandoned_marker, proof_dir(seal, authority), marker
    )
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


def _read_proof_phases(
    seal: Seal, named_authorities: Mapping[str, Authority]
) -> dict[str, ProofPhase | Abandoned | Failed]:
    phases: dict[str, ProofPhase | Abandoned | Failed] = {}
    for name in seal.record.authorities:
        directory = proof_dir(seal, name)
        marker = read_abandoned_marker(directory)
        if marker is not None:
            phases[name] = marker
            continue
        authority = named_authorities.get(name)
        if authority is None:
            phases[name] = Failed(f"authority {name!r} is not configured")
            continue
        phase = authority.proof_phase(directory)
        phases[name] = Failed("no proof") if phase is None else phase
    return phases


async def read_proof_phases(
    seal: Seal, named_authorities: Mapping[str, Authority]
) -> dict[str, ProofPhase | Abandoned | Failed]:
    """What the proof directories of the seal say, per authority asked,
    from file names alone: complete, pending, abandoned, or failed for
    a proof that is not there or an authority that is not configured.
    Nothing is verified; `verify_proofs` does that."""
    return await asyncio.to_thread(_read_proof_phases, seal, named_authorities)


async def complete_proofs(
    home: Path, authorities: Sequence[Authority], seal_id: int | None = None
) -> list[SealStatus]:
    """Ask every authority of one seal, or of every seal, to finish its
    proof; abandoned proofs are reported as such and not asked. The
    authorities are the configured ones, since finishing needs their
    current servers; `verify_proofs` checks with the sealed material."""
    named = authorities_by_name(authorities)
    chosen = seal_ids(home) if seal_id is None else [seal_id]
    statuses = []
    for chosen_id in chosen:
        seal = await load_seal(home, chosen_id)
        statuses.append(await _complete_proofs_of_seal(seal, named))
    return statuses
