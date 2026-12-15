import os
import stat
from datetime import date
from pathlib import Path

import pytest
import yaml

from support.business import seal_everything
from support.master import FILES, write_master
from support.seals import LATER, NOW
from taxtool.business import vault_home
from taxtool.check import check_logs, check_seal, check_vault
from taxtool.classify import (
    stage_added_files,
    stage_amended_files,
    stage_amended_log,
)
from taxtool.init import init_business_dir
from taxtool.logs import LogEvent, write_log
from taxtool.seal import seal_business
from taxtool.stage import Stage, StagedLog, save_stage
from vault.hashing import digest_bytes, digest_file
from vault.seal import VaultState, object_store, state_file

CONTRACT = "docs/contract.pdf"
PDF = b"%PDF-1.7\n"


@pytest.fixture
async def business(tmp_path: Path) -> Path:
    """A business directory with two seals, the second over an owner's
    file."""
    root = tmp_path / "biz"
    (root / "docs").mkdir(parents=True)
    (root / CONTRACT).write_bytes(PDF)
    await init_business_dir(root, NOW)
    await seal_everything(root, LATER)
    return root


def rewrite_record(root: Path, seal_id: int) -> None:
    path = vault_home(root) / "seals" / f"{seal_id:06d}" / "seal.yaml"
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    data = yaml.safe_load(path.read_text())
    data["time"] = LATER.isoformat()
    path.write_text(yaml.safe_dump(data, sort_keys=False))


async def test_a_sound_vault_has_no_findings(business: Path) -> None:
    assert await check_vault(business) == []
    assert await check_seal(business, 1) == []
    assert await check_seal(business, 2) == []


async def test_a_rewritten_record_fails_its_proof_and_the_chain(
    business: Path,
) -> None:
    rewrite_record(business, 1)
    findings = await check_vault(business)
    assert [f.where for f in findings] == ["seal 1, proof by local", "seal 2"]
    assert "is for hash" in findings[0].what
    assert findings[1].what.startswith("names previous root")
    assert await check_seal(business, 2) == findings[1:]
    [proof] = await check_seal(business, 1)
    assert proof.where == "seal 1, proof by local"


async def test_a_lost_blob_is_found_at_every_seal_listing_it(
    business: Path,
) -> None:
    store = object_store(vault_home(business))
    store.path(digest_bytes(PDF).sha256).unlink()
    (business / CONTRACT).write_bytes(b"%PDF-1.7\nrewritten\n")
    findings = await check_vault(business)
    assert [f.where for f in findings] == ["seal 2"]
    assert findings[0].what.startswith(f"{CONTRACT}: no object")
    assert findings[0].what.endswith("so they are lost at this seal")
    assert await check_seal(business, 2) == findings


async def test_a_stale_pending_list_is_a_finding(business: Path) -> None:
    home = vault_home(business)
    state_file(home).write_text(VaultState(2, (1, 4)).to_yaml())
    findings = await check_vault(business)
    assert [str(f) for f in findings] == [
        "seal 1: listed as pending in the state, but every proof is "
        "complete or abandoned",
        "seal 4: listed as pending in the state, but the chain from seal 2 "
        "does not reach it",
    ]
    assert await check_seal(business, 1) == findings[:1]


@pytest.fixture
async def kept(tmp_path: Path) -> Path:
    """A business directory whose books are kept as the tool wants:
    passing master files and every change classified, so seal 2 covers
    a log. The `business` fixture's seal 2 is a bare vault seal with no
    log, which `check logs` reports."""
    root = tmp_path / "kept"
    (root / "docs").mkdir(parents=True)
    (root / CONTRACT).write_bytes(PDF)
    await init_business_dir(root, NOW)
    for file_name, data in FILES.items():
        write_master(root, file_name, data)
    master = [f".tax/master/{name}" for name in FILES]
    await stage_amended_files(root, master, "filled in")
    await stage_added_files(root, [CONTRACT], "the contract")
    await seal_business(root, LATER)
    return root


async def test_sound_logs_have_no_findings(business: Path, kept: Path) -> None:
    assert await check_logs(kept) == []
    assert [str(f) for f in await check_logs(business)] == [
        f"seal 2: {CONTRACT} changed without an event"
    ]


async def test_a_sealed_change_without_an_event_is_a_finding(
    kept: Path,
) -> None:
    (kept / "docs" / "late.pdf").write_bytes(PDF)
    await seal_everything(kept, LATER)
    assert [str(f) for f in await check_logs(kept)] == [
        "seal 3: docs/late.pdf changed without an event"
    ]


async def test_an_event_that_does_not_match_its_seal_is_a_finding(
    kept: Path,
) -> None:
    time = "2026-11-28 11:00:00+01:00"
    log = await write_log(
        kept,
        date(2026, 11, 28),
        [
            LogEvent("file-added", time, {"path": "docs/ghost.pdf"}),
            LogEvent("file-lost", time, {"path": CONTRACT}),
            LogEvent("file-deleted", "yesterday", {"path": CONTRACT}),
            LogEvent("file-amended", time, {"path": CONTRACT, "why": "x"}),
        ],
    )
    await seal_everything(kept, LATER)
    rel = log.relative_to(kept).as_posix()
    assert [str(f) for f in await check_logs(kept)] == [
        f"{rel}: event 1: the seal did not add docs/ghost.pdf",
        f"{rel}: event 2: unknown type 'file-lost'",
        f"{rel}: event 3: time is not ISO 8601",
        f"{rel}: event 3: why is missing",
        f"{rel}: event 3: the seal did not delete {CONTRACT}",
        f"{rel}: event 4: the seal did not change {CONTRACT}",
    ]


async def test_a_log_is_checked_as_it_is_on_disk(kept: Path) -> None:
    """The version on disk is the one the books use, so it is the one
    held to the rules, at the seal that added the log; an amendment
    that breaks a log is a finding, one that mends it clears the
    finding, and the sealed older versions are history, not judged."""
    (kept / "docs" / "late.pdf").write_bytes(PDF)
    await stage_added_files(kept, ["docs/late.pdf"], "late")
    report = await seal_business(kept, LATER)
    assert report.log is not None
    rel = report.log.relative_to(kept).as_posix()
    good = report.log.read_text()
    report.log.write_text(good.replace("comment: late", "extra: 1"))
    # The edit stands on disk, staged or not.
    assert [str(f) for f in await check_logs(kept)] == [
        f"{rel}: event 1: extra is not a field of file-added"
    ]
    # `amend log` refuses a broken log, so one is sealed only past the
    # tool, as by an older version with fewer rules: the stage is
    # written by hand.
    broken = StagedLog(rel, await digest_file(kept / rel), "a word added")
    await save_stage(kept, Stage((broken,)))
    await seal_business(kept, LATER)
    assert [str(f) for f in await check_logs(kept)] == [
        f"{rel}: event 1: extra is not a field of file-added"
    ]
    report.log.write_text(good)
    await stage_amended_log(kept, rel, "mended")
    await seal_business(kept, LATER)
    assert await check_logs(kept) == []
    # A log that cannot be read explains nothing of its seal.
    report.log.write_text("a: [\n")
    assert [str(f) for f in await check_logs(kept)] == [
        f"seal 3: {rel}: not YAML",
        "seal 3: docs/late.pdf changed without an event",
    ]
    report.log.unlink()
    assert [str(f) for f in await check_logs(kept)] == [
        f"seal 3: {rel} is not on disk",
        "seal 3: docs/late.pdf changed without an event",
    ]


async def test_a_missing_seal_is_a_finding(business: Path) -> None:
    [finding] = await check_seal(business, 3)
    assert finding.where == "seal 3"
    assert finding.what.startswith("no record at ")
