"""Timestamp authorities: who vouches that a root hash existed at a time.

An authority sees only the 64-hex root hash and the time of sealing. It
writes its proof into a directory of the seal, and later checks such a
proof offline against material saved locally: a certificate chain, a key,
a block header. Only `stamp` and `complete` contact the network.

A proof that exists is Complete, attesting a time and verifying offline,
or Pending: the authority accepted the hash but its final attestation
does not exist yet, as with a calendar that waits for a Bitcoin block.
`complete` asks for it later and may add files to the proof directory,
but never rewrites one, since a later seal may already cover it. A proof
that is absent or does not hold is a VaultError saying why.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol, Self

from vault.errors import VaultError
from vault.hashing import is_sha256_hex


class ProofPhase(StrEnum):
    """Where a proof stands by the names of the files in its directory,
    pending or complete, read without verifying anything."""

    COMPLETE = "complete"
    PENDING = "pending"


@dataclass(frozen=True)
class Complete:
    """The proof verifies offline and attests this UTC time."""

    time: datetime


@dataclass(frozen=True)
class Pending:
    """Accepted at `since`; the final attestation is not available yet."""

    since: datetime
    why: str


class Authority(Protocol):
    name: str

    @classmethod
    def from_config(
        cls, name: str, settings: Mapping[str, Any], directory: Path
    ) -> Self:
        """The authority as its directory configures it: `settings` are
        the type's keys of `authority.yaml`, `directory` holds the files
        the type needs. Raise VaultError naming what is missing."""

    async def stamp(
        self, root: str, now: datetime, proof_dir: Path
    ) -> Complete | Pending:
        """Obtain a proof that `root` existed at `now`; write it under
        `proof_dir`, which exists and is empty."""

    async def complete(self, root: str, proof_dir: Path) -> Complete | Pending:
        """Try to finish a pending proof, adding files next to the existing
        ones. On a proof that is already complete, same as `verify`."""

    async def verify(self, root: str, proof_dir: Path) -> Complete | Pending:
        """Check the proof in `proof_dir` for `root`, offline. Raise
        VaultError saying what is wrong if it does not hold."""

    def proof_phase(self, proof_dir: Path) -> ProofPhase | None:
        """What the file names in `proof_dir` say: a complete or a pending
        proof, or None when there is none. Nothing is read or checked."""


def check_root_hash(root: str) -> str:
    if not is_sha256_hex(root):
        raise VaultError(f"root hash is not a sha256 hex digest: {root!r}")
    return root


def check_time(now: datetime) -> datetime:
    """Seal times are timezone-aware and recorded in UTC."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise VaultError("seal time must be timezone-aware")
    return now.astimezone(UTC)


def text_setting(name: str, settings: Mapping[str, Any], key: str) -> str:
    """A setting of `authority.yaml` that the type needs as text."""
    value = settings.get(key)
    if value is None:
        raise VaultError(f"authority {name}: setting {key!r} is missing")
    if not isinstance(value, str):
        raise VaultError(f"authority {name}: setting {key!r} is not text")
    return value


def required_file(name: str, directory: Path, file_name: str) -> Path:
    """A file of the authority's directory that the type needs."""
    path = directory / file_name
    if not path.is_file():
        raise VaultError(f"authority {name}: {path} is missing")
    return path
