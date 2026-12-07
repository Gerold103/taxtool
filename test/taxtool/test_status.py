import shutil
from datetime import datetime
from pathlib import Path

import pytest

from support.seals import LATER, NOW
from taxtool.business import init_business_dir, unsealed_paths, vault_home
from taxtool.errors import TaxError
from taxtool.status import BusinessStatus, paths_of, read_status
from vault.authorities import ProofPhase
from vault.authorities.config import collect_authorities
from vault.authorities.local_hmac import TOKEN_FILE
from vault.events import (
    AuthorityChanged,
    FileAdded,
    FileChanged,
    FileDeleted,
    FileMoved,
    ProofAbandoned,
)
from vault.seal import Failed, abandon_proof, create_seal, proof_dir

CONTRACT = "docs/contract.pdf"
PLANTED_LOG = ".tax/logs/2026/12/05/log_000001.yaml"


@pytest.fixture
async def business(tmp_path: Path) -> Path:
    """A business directory with one owner's file that predates it."""
    root = tmp_path / "biz"
    (root / "docs").mkdir(parents=True)
    (root / CONTRACT).write_bytes(b"%PDF-1.7\n")
    await init_business_dir(root, NOW)
    return root


async def seal_everything(root: Path, now: datetime) -> int:
    """A seal over the whole directory with its configured authorities;
    the seal's id."""
    configured = await collect_authorities(vault_home(root))
    status = await create_seal(
        root,
        vault_home(root),
        [c.authority for c in configured],
        now,
        await unsealed_paths(root),
    )
    return status.seal.id


def clean(status: BusinessStatus) -> bool:
    return not (status.failure or status.unclassified or status.vault_events)


async def test_after_init_the_owners_files_are_unclassified(
    business: Path,
) -> None:
    status = await read_status(business)
    assert status.newest.id == 1
    assert status.proofs == {"local": ProofPhase.COMPLETE}
    assert status.failure == []
    assert status.unclassified == [FileAdded(CONTRACT)]
    assert status.vault_events == []


async def test_after_a_seal_over_everything_there_is_nothing(
    business: Path,
) -> None:
    assert await seal_everything(business, LATER) == 2
    status = await read_status(business)
    assert status.newest.id == 2
    assert clean(status)


async def test_owners_changes_are_grouped_by_kind(business: Path) -> None:
    (business / "docs" / "gone.txt").write_text("x")
    (business / "docs" / "edited.txt").write_text("v1")
    await seal_everything(business, LATER)
    (business / "docs" / "new.pdf").write_bytes(b"%PDF-1.7\nnew\n")
    (business / "docs" / "edited.txt").write_text("v2")
    (business / "docs" / "gone.txt").unlink()
    (business / CONTRACT).rename(business / "docs" / "moved.pdf")
    status = await read_status(business)
    assert status.unclassified == [
        FileAdded("docs/new.pdf"),
        FileChanged("docs/edited.txt"),
        FileDeleted("docs/gone.txt"),
        FileMoved(CONTRACT, "docs/moved.pdf"),
    ]
    assert status.failure == []
    assert status.vault_events == []


async def test_a_master_file_edit_is_a_change_to_amend(
    business: Path,
) -> None:
    await seal_everything(business, LATER)
    accounts = business / ".tax" / "master" / "accounts.yaml"
    accounts.write_text(accounts.read_text() + "# new account\n")
    status = await read_status(business)
    assert status.unclassified == [FileChanged(".tax/master/accounts.yaml")]


async def test_a_log_no_seal_made_is_the_failure_state(business: Path) -> None:
    await seal_everything(business, LATER)
    planted = business / PLANTED_LOG
    planted.parent.mkdir(parents=True)
    planted.write_text("- type: file-added\n")
    (business / "docs" / "new.pdf").write_bytes(b"%PDF-1.7\nnew\n")
    status = await read_status(business)
    assert status.failure == [FileAdded(PLANTED_LOG)]
    assert status.unclassified == [FileAdded("docs/new.pdf")]


async def test_the_vaults_own_events_are_kept_apart(business: Path) -> None:
    await seal_everything(business, LATER)
    await abandon_proof(vault_home(business), 1, "local", LATER, "testing")
    (vault_home(business) / "authorities" / "local" / "note").write_text("x")
    status = await read_status(business)
    assert status.unclassified == []
    assert status.vault_events == [
        ProofAbandoned(1, "local"),
        AuthorityChanged("local"),
    ]


async def test_ignored_paths_are_not_changes(business: Path) -> None:
    (business / ".taxignore").write_text("drafts\nnotes.txt\n")
    (business / "drafts").mkdir()
    (business / "drafts" / "idea.txt").write_text("later")
    (business / "notes.txt").write_text("private")
    status = await read_status(business)
    assert status.unclassified == [FileAdded(CONTRACT)]
    assert await unsealed_paths(business) == [
        ".taxignore",
        "drafts",
        "notes.txt",
        ".tax/var",
        ".tax/env",
    ]


@pytest.mark.parametrize("line", ["../outside", "/etc/passwd", "a//b"])
async def test_a_bad_ignore_line_is_an_error(business: Path, line: str) -> None:
    (business / ".taxignore").write_text(f"drafts\n{line}\n")
    with pytest.raises(TaxError, match=r"\.taxignore line 2: "):
        await read_status(business)


async def test_a_missing_proof_and_a_broken_authority_show_in_the_proofs(
    business: Path,
) -> None:
    status = await read_status(business)
    (proof_dir(status.newest, "local") / TOKEN_FILE).unlink()
    status = await read_status(business)
    assert status.proofs == {"local": Failed("no proof")}
    (vault_home(business) / "authorities" / "local" / "key").unlink()
    status = await read_status(business)
    [failed] = status.proofs.values()
    assert isinstance(failed, Failed)
    assert failed.why.endswith("key is missing")
    assert status.vault_events == [AuthorityChanged("local")]


async def test_without_a_seal_the_vault_is_damaged(business: Path) -> None:
    shutil.rmtree(vault_home(business) / "seals")
    with pytest.raises(TaxError, match="has no seal"):
        await read_status(business)


def test_paths_of_a_move_are_both_ends() -> None:
    assert paths_of(FileMoved("a", "b")) == ("a", "b")
    assert paths_of(FileDeleted("a")) == ("a",)
