from pathlib import Path

import pytest
import yaml

from support.business import seal_everything
from support.master import FILES, write_master
from support.seals import LATER, NOW
from taxtool.business import var_dir, vault_home
from taxtool.classify import (
    stage_added_files,
    stage_amended_files,
    stage_deleted_files,
)
from taxtool.errors import TaxError
from taxtool.init import init_business_dir
from taxtool.seal import (
    abandon_business_proof,
    complete_business_proofs,
    seal_business,
)
from taxtool.status import read_status
from vault.authorities import Complete
from vault.errors import VaultError
from vault.seal import Abandoned, object_store

LOCAL_LATER = "2026-11-28 11:00:00+01:00"
LOG = ".tax/logs/2026/11/28/log_000001.yaml"


@pytest.fixture
async def business(tmp_path: Path) -> Path:
    """A business directory with passing master files, sealed over three
    owner's files."""
    root = tmp_path / "biz"
    (root / "docs").mkdir(parents=True)
    (root / "docs" / "contract.pdf").write_bytes(b"%PDF-1.7\n")
    (root / "old.txt").write_text("to go\n")
    (root / "edit.txt").write_text("v1\n")
    await init_business_dir(root, NOW)
    for file_name, data in FILES.items():
        write_master(root, file_name, data)
    await seal_everything(root, NOW)
    return root


async def stage_four_changes(root: Path) -> None:
    (root / "new.txt").write_text("new\n")
    (root / "docs" / "contract.pdf").rename(root / "docs" / "lease.pdf")
    (root / "edit.txt").write_text("v2\n")
    (root / "old.txt").unlink()
    await stage_added_files(root, ["new.txt", "docs/lease.pdf"], "filed")
    await stage_amended_files(root, ["edit.txt"], "second version")
    await stage_deleted_files(root, ["old.txt"], "obsolete")


async def test_seal_writes_the_log_and_empties_the_stage(
    business: Path,
) -> None:
    await stage_four_changes(business)
    report = await seal_business(business, LATER)
    assert report.sealed.seal.id == 3
    assert report.sealed.proofs == {"local": Complete(LATER)}
    assert report.log == business / LOG
    assert report.events == 4
    assert yaml.safe_load((business / LOG).read_text()) == [
        {"type": "file-added", "time": LOCAL_LATER, "path": "new.txt",
         "comment": "filed"},
        {"type": "file-moved", "time": LOCAL_LATER, "from": "docs/contract.pdf",
         "to": "docs/lease.pdf", "comment": "filed"},
        {"type": "file-amended", "time": LOCAL_LATER, "path": "edit.txt",
         "why": "second version"},
        {"type": "file-deleted", "time": LOCAL_LATER, "path": "old.txt",
         "why": "obsolete"},
    ]  # fmt: skip
    status = await read_status(business)
    assert status.newest.id == 3
    assert status.stage.is_empty()
    assert status.unclassified == []
    assert status.failure == []
    with_tree = await status.newest.with_tree(
        object_store(vault_home(business))
    )
    assert LOG in with_tree.manifest.files
    assert list(var_dir(business).iterdir()) == []


async def test_a_second_seal_on_the_day_numbers_its_log(business: Path) -> None:
    await stage_four_changes(business)
    await seal_business(business, LATER)
    (business / "more.txt").write_text("more\n")
    await stage_added_files(business, ["more.txt"], None)
    report = await seal_business(business, LATER)
    assert report.log == business / ".tax/logs/2026/11/28/log_000002.yaml"
    assert report.events == 1


async def test_a_seal_with_nothing_staged_writes_no_log(business: Path) -> None:
    report = await seal_business(business, LATER)
    assert report.sealed.seal.id == 3
    assert report.log is None
    assert report.events == 0
    # Only init's log is there.
    assert len(list((business / ".tax" / "logs").rglob("log_*.yaml"))) == 1


async def test_seal_refuses_unclassified_changes(business: Path) -> None:
    (business / "new.txt").write_text("new\n")
    with pytest.raises(TaxError, match="unclassified changes: new.txt;"):
        await seal_business(business, LATER)


async def test_seal_refuses_a_stale_stage(business: Path) -> None:
    (business / "new.txt").write_text("new\n")
    await stage_added_files(business, ["new.txt"], None)
    (business / "new.txt").write_text("newer\n")
    with pytest.raises(TaxError, match="staged but changed since: new.txt"):
        await seal_business(business, LATER)


async def test_seal_refuses_the_failure_state(business: Path) -> None:
    planted = (
        business / ".tax" / "logs" / "2026" / "12" / "01" / "log_000001.yaml"
    )
    planted.parent.mkdir(parents=True)
    planted.write_text("[]\n")
    with pytest.raises(TaxError, match="the failure state stands"):
        await seal_business(business, LATER)


async def test_a_log_needs_the_master_files_to_pass(tmp_path: Path) -> None:
    root = tmp_path / "biz"
    await init_business_dir(root, NOW)
    (root / "new.txt").write_text("new\n")
    await stage_added_files(root, ["new.txt"], None)
    with pytest.raises(TaxError, match="do not pass tax check master"):
        await seal_business(root, LATER)
    # Only init's log is there.
    assert len(list((root / ".tax" / "logs").rglob("log_*.yaml"))) == 1


async def test_a_failed_seal_takes_its_log_back(business: Path) -> None:
    await stage_four_changes(business)
    key = vault_home(business) / "authorities" / "local" / "key"
    key.write_text("not hex\n")
    with pytest.raises(VaultError, match="no authority accepted"):
        await seal_business(business, LATER)
    assert not (business / LOG).exists()
    assert [p.name for p in var_dir(business).iterdir()] == [
        "log.yaml.tmp",
        "stage.yaml",
    ]
    status = await read_status(business)
    assert status.newest.id == 2
    assert status.failure == []
    assert len(status.stage.items) == 4


async def test_no_enabled_authority_is_an_error(business: Path) -> None:
    config = vault_home(business) / "authorities" / "local" / "authority.yaml"
    config.write_text(config.read_text() + "enabled: false\n")
    with pytest.raises(TaxError, match="no authority is enabled"):
        await seal_business(business, LATER)


async def test_proofs_are_completed_and_abandoned_by_seal(
    business: Path,
) -> None:
    marker = await abandon_business_proof(business, 1, "local", LATER, "lost")
    assert marker == Abandoned(LATER, "lost")
    with pytest.raises(TaxError, match="a reason is needed"):
        await abandon_business_proof(business, 2, "local", LATER, " ")
    assert await complete_business_proofs(business, None) == []
    [first] = await complete_business_proofs(business, 1)
    assert first.proofs == {"local": marker}
    [only] = await complete_business_proofs(business, 2)
    assert only.seal.id == 2
    assert only.proofs == {"local": Complete(NOW)}
