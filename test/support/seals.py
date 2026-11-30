"""Constants and helpers shared by the seal and verify tests. The fixtures
that build a data root with authorities live in test/vault/conftest.py."""

import stat
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from vault.objects import ObjectStore
from vault.seal import OBJECTS_DIR

HOME = PurePosixPath(".app/.vault")
NOW = datetime(2026, 11, 27, 10, 0, tzinfo=UTC)
LATER = datetime(2026, 11, 28, 10, 0, tzinfo=UTC)
HEIGHT = 900_000
MINED = datetime(2026, 11, 27, 16, 0, tzinfo=UTC)


def object_store(home: Path) -> ObjectStore:
    return ObjectStore(home / OBJECTS_DIR)


def is_read_only(path: Path) -> bool:
    return not path.stat().st_mode & stat.S_IWUSR
