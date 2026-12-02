"""A data root with a vault home inside it and authorities to seal with:
a working local HMAC authority, one with no key so that every stamp
fails, and an OpenTimestamps authority against local calendar and
explorer servers."""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from support.local_calendar import LocalCalendar
from support.local_explorer import LocalExplorer
from support.seals import HOME
from vault.authorities import local_hmac
from vault.authorities.config import (
    AuthorityConfig,
    FileFromBytes,
    create_authority,
)
from vault.authorities.local_hmac import (
    KEY_FILE,
    LocalHmacAuthority,
    generate_hmac_key,
)
from vault.authorities.opentimestamps import OpenTimestampsAuthority


@pytest.fixture
def root(tmp_path: Path) -> Path:
    data = tmp_path / "data"
    (data / "docs" / "2026").mkdir(parents=True)
    (data / "log").mkdir()
    (data / "config.yaml").write_text("name: example\n")
    (data / "docs" / "2026" / "inv.pdf").write_bytes(b"%PDF-1.7\n")
    (data / "log" / "l.yaml").write_text("- one\n")
    return data


@pytest.fixture
def home(root: Path) -> Path:
    path = root / HOME
    path.mkdir(parents=True)
    return path


@pytest.fixture
async def local_authority(home: Path) -> LocalHmacAuthority:
    created = await create_authority(
        home,
        "local",
        AuthorityConfig(local_hmac.TYPE),
        [FileFromBytes(KEY_FILE, generate_hmac_key())],
    )
    assert isinstance(created.authority, LocalHmacAuthority)
    return created.authority


@pytest.fixture
def broken_authority(home: Path) -> LocalHmacAuthority:
    """An authority whose key file does not exist, so every stamp fails."""
    return LocalHmacAuthority("broken", home / "authorities" / "broken" / "key")


@pytest.fixture
async def calendar() -> AsyncIterator[LocalCalendar]:
    server = LocalCalendar()
    await server.start()
    yield server
    await server.stop()


@pytest.fixture
async def explorer() -> AsyncIterator[LocalExplorer]:
    server = LocalExplorer()
    await server.start()
    yield server
    await server.stop()


@pytest.fixture
def ots_authority(
    calendar: LocalCalendar, explorer: LocalExplorer
) -> OpenTimestampsAuthority:
    return OpenTimestampsAuthority("ots", calendar.url, explorer.url)
