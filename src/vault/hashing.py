"""SHA-256 digests of bytes and files.

A digest here is always the lowercase hex SHA-256 together with the number
of bytes it covers: the trees list both, and a size next to a hash rules
out a replacement of a different length.
"""

import asyncio
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from vault.errors import VaultError

CHUNK_SIZE = 1024 * 1024
_HEX_DIGEST = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class Digest:
    """SHA-256 of some bytes, with how many bytes were hashed."""

    sha256: str
    size: int


def is_sha256_hex(value: str) -> bool:
    return _HEX_DIGEST.match(value) is not None


def digest_bytes(data: bytes) -> Digest:
    return Digest(hashlib.sha256(data).hexdigest(), len(data))


def digest_stream(path: Path) -> Digest:
    """Blocking hash of a file, read in chunks. For callers already running
    on a worker thread; everyone else uses `digest_file`."""
    hasher = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK_SIZE):
            hasher.update(chunk)
            size += len(chunk)
    return Digest(hasher.hexdigest(), size)


async def digest_file(path: Path) -> Digest:
    """Hash a whole file without holding it in memory."""
    return await asyncio.to_thread(digest_stream, path)


def blob_relpath(sha256: str) -> Path:
    """Where a blob with this digest lives inside an object store."""
    if not is_sha256_hex(sha256):
        raise VaultError(f"not a sha256 hex digest: {sha256!r}")
    return Path(sha256[:2]) / sha256[2:]
