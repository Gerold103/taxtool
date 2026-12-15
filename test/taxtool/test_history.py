from pathlib import Path

import pytest

from support.business import seal_everything
from support.master import FILES, write_master
from support.seals import LATER, NOW
from taxtool.authority import (
    AuthorityOptions,
    add_authority,
    remove_authority,
)
from taxtool.business import vault_home
from taxtool.classify import (
    stage_added_files,
    stage_amended_files,
    stage_deleted_files,
)
from taxtool.history import (
    SealEntry,
    path_history,
    pending_history,
    walk_history,
)
from taxtool.init import init_business_dir
from taxtool.seal import abandon_business_proof, seal_business
from vault.authorities import ProofPhase
from vault.events import AuthorityAdded
from vault.seal import Abandoned, VaultState, state_file

LOG = ".tax/logs/2026/11/28/log_000001.yaml"


@pytest.fixture
async def business(tmp_path: Path) -> Path:
    """Four seals: init over `.tax/` alone, the master files with the
    owner's files, four classified changes with their log, and a second
    authority added with no stage."""
    root = tmp_path / "biz"
    (root / "docs").mkdir(parents=True)
    (root / "docs" / "contract.pdf").write_bytes(b"%PDF-1.7\n")
    (root / "old.txt").write_text("to go\n")
    (root / "edit.txt").write_text("v1\n")
    await init_business_dir(root, NOW)
    for file_name, data in FILES.items():
        write_master(root, file_name, data)
    await seal_everything(root, NOW)
    (root / "new.txt").write_text("new\n")
    (root / "docs" / "contract.pdf").rename(root / "docs" / "lease.pdf")
    (root / "edit.txt").write_text("v2\n")
    (root / "old.txt").unlink()
    await stage_added_files(root, ["new.txt", "docs/lease.pdf"], "filed")
    await stage_amended_files(root, ["edit.txt"], "second version")
    await stage_deleted_files(root, ["old.txt"], "obsolete")
    await seal_business(root, LATER)
    await add_authority(root, "second", "local-hmac-sha256", AuthorityOptions())
    await seal_business(root, LATER)
    return root


async def entries_of(root: Path) -> list[SealEntry]:
    return [entry async for entry in walk_history(root)]


async def test_the_walk_gives_every_seal_with_what_it_recorded(
    business: Path,
) -> None:
    entries = await entries_of(business)
    assert [e.seal.id for e in entries] == [4, 3, 2, 1]
    fourth, third, second, first = entries
    assert first.proofs == {"local": ProofPhase.COMPLETE}
    assert list(first.logs) == [".tax/logs/2026/11/27/log_000001.yaml"]
    assert {e.type for e in first.events} == {"file-added"}
    assert ".tax/master/business.yaml" in {
        e.fields["path"] for e in first.events
    }
    assert first.authority_events == (AuthorityAdded("local"),)
    assert ".tax/master/business.yaml" in first.changes.added
    assert second.logs == {}
    assert second.authority_events == ()
    assert set(second.changes.changed) == {
        ".tax/master/accounts.yaml",
        ".tax/master/addresses.yaml",
        ".tax/master/business.yaml",
        ".tax/master/counterparties.yaml",
    }
    assert third.logs.keys() == {LOG}
    assert [(e.type, e.fields.get("path")) for e in third.events] == [
        ("file-added", "new.txt"),
        ("file-moved", None),
        ("file-amended", "edit.txt"),
        ("file-deleted", "old.txt"),
    ]
    assert third.events[1].fields == {
        "from": "docs/contract.pdf",
        "to": "docs/lease.pdf",
        "comment": "filed",
    }
    assert set(third.changes.added) == {"new.txt", LOG}
    assert set(third.changes.changed) == {"edit.txt"}
    assert set(third.changes.deleted) == {"old.txt"}
    assert set(third.changes.moved) == {"docs/lease.pdf"}
    assert fourth.logs == {}
    assert fourth.authority_events == (AuthorityAdded("second"),)
    assert fourth.proofs == {
        "local": ProofPhase.COMPLETE,
        "second": ProofPhase.COMPLETE,
    }


async def test_proofs_are_read_with_the_sealed_authorities(
    business: Path,
) -> None:
    """A removed authority still names its proof, and an abandoned proof
    shows its marker."""
    await remove_authority(business, "second")
    await abandon_business_proof(business, 4, "local", LATER, "lost")
    [fourth, *_] = await entries_of(business)
    assert fourth.proofs == {
        "local": Abandoned(LATER, "lost"),
        "second": ProofPhase.COMPLETE,
    }


@pytest.mark.parametrize(
    ("path", "seal_ids"),
    [
        ("edit.txt", [3, 2]),
        ("docs/lease.pdf", [3]),
        ("docs/contract.pdf", [3, 2]),
        ("docs", [3, 2]),
        (".tax/master/business.yaml", [2, 1]),
        ("never.txt", []),
    ],
)
async def test_one_paths_history_is_the_seals_it_changed_at(
    business: Path, path: str, seal_ids: list[int]
) -> None:
    found = [entry async for entry in path_history(business, path)]
    assert [e.seal.id for e in found] == seal_ids


async def test_the_pending_view_is_the_states_list(business: Path) -> None:
    assert [e async for e in pending_history(business)] == []
    state_file(vault_home(business)).write_text(VaultState(4, (3, 1)).to_yaml())
    pending = [entry async for entry in pending_history(business)]
    assert [e.seal.id for e in pending] == [3, 1]
    assert pending[0].logs.keys() == {LOG}
