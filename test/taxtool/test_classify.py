from pathlib import Path

import pytest

from support.business import seal_everything
from support.seals import LATER, NOW
from taxtool.business import var_dir, vault_home
from taxtool.classify import (
    reset_everything,
    reset_hard,
    reset_paths,
    stage_added_files,
    stage_amended_files,
    stage_amended_log,
    stage_deleted_files,
)
from taxtool.errors import TaxError
from taxtool.init import init_business_dir
from taxtool.stage import (
    FileChange,
    StagedFile,
    StagedLog,
    load_stage,
    stage_file,
)
from taxtool.status import read_status
from vault.events import FileAdded, FileChanged, FileDeleted
from vault.hashing import digest_bytes
from vault.seal import object_store

CONTRACT = "docs/contract.pdf"
LOG = ".tax/logs/2026/12/05/log_000001.yaml"
LOG_TEXT = (
    "- type: file-added\n"
    "  time: '2026-12-05 10:00:00+01:00'\n"
    "  path: notes.txt\n"
)


@pytest.fixture
async def business(tmp_path: Path) -> Path:
    """A business directory sealed over one owner's file and one log."""
    root = tmp_path / "biz"
    (root / "docs").mkdir(parents=True)
    (root / CONTRACT).write_bytes(b"%PDF-1.7\n")
    await init_business_dir(root, NOW)
    (root / LOG).parent.mkdir(parents=True)
    (root / LOG).write_text(LOG_TEXT)
    await seal_everything(root, LATER)
    return root


async def test_add_file_stages_an_added_file_with_its_digest(
    business: Path,
) -> None:
    (business / "notes.txt").write_text("remember\n")
    staged = await stage_added_files(business, ["notes.txt"], "my notes")
    assert staged == [
        StagedFile(
            "notes.txt",
            FileChange.ADDED,
            digest_bytes(b"remember\n"),
            comment="my notes",
        )
    ]
    status = await read_status(business)
    assert status.stage.items == tuple(staged)
    assert status.unclassified == []
    assert status.stale == []


async def test_add_file_stages_a_moved_file_by_its_new_path(
    business: Path,
) -> None:
    (business / CONTRACT).rename(business / "docs" / "lease.pdf")
    [staged] = await stage_added_files(business, ["docs/lease.pdf"], None)
    assert staged == StagedFile(
        "docs/lease.pdf",
        FileChange.MOVED,
        digest_bytes(b"%PDF-1.7\n"),
        from_path=CONTRACT,
    )
    status = await read_status(business)
    assert status.unclassified == []
    with pytest.raises(TaxError, match="already staged"):
        await stage_added_files(business, [CONTRACT], None)


@pytest.mark.parametrize(
    ("prepare", "problem"),
    [
        ("edit", "is changed since seal 2: tax amend file"),
        ("delete", "is deleted since seal 2: tax rm file"),
        ("nothing", "is not a change since seal 2"),
    ],
)
async def test_add_file_refuses_what_is_not_added(
    business: Path, prepare: str, problem: str
) -> None:
    if prepare == "edit":
        (business / CONTRACT).write_bytes(b"%PDF-1.7\nedited\n")
    elif prepare == "delete":
        (business / CONTRACT).unlink()
    with pytest.raises(TaxError, match=f"{CONTRACT} {problem}"):
        await stage_added_files(business, [CONTRACT], None)
    assert (await load_stage(business)).is_empty()


async def test_a_call_stages_everything_or_nothing(business: Path) -> None:
    (business / "a.txt").write_text("a")
    with pytest.raises(TaxError, match="b.txt is not a change"):
        await stage_added_files(business, ["a.txt", "b.txt"], None)
    assert (await load_stage(business)).is_empty()
    with pytest.raises(TaxError, match="a.txt is given twice"):
        await stage_added_files(business, ["a.txt", "a.txt"], None)
    await stage_added_files(business, ["a.txt"], None)
    with pytest.raises(TaxError, match="a.txt is already staged"):
        await stage_added_files(business, ["a.txt"], None)


async def test_rm_file_stages_a_deleted_file(business: Path) -> None:
    (business / CONTRACT).unlink()
    [staged] = await stage_deleted_files(business, [CONTRACT], "expired")
    assert staged == StagedFile(
        CONTRACT, FileChange.DELETED, None, why="expired"
    )
    assert (await read_status(business)).unclassified == []


async def test_rm_file_needs_a_deleted_file_and_a_reason(
    business: Path,
) -> None:
    with pytest.raises(TaxError, match="a reason is needed"):
        await stage_deleted_files(business, [CONTRACT], " ")
    with pytest.raises(TaxError, match=f"{CONTRACT} is not a change"):
        await stage_deleted_files(business, [CONTRACT], "gone")
    (business / "new.txt").write_text("x")
    with pytest.raises(
        TaxError, match="new.txt is added since seal 2: tax add"
    ):
        await stage_deleted_files(business, ["new.txt"], "gone")


async def test_amend_file_stages_a_changed_file(business: Path) -> None:
    (business / CONTRACT).write_bytes(b"%PDF-1.7\nsigned\n")
    [staged] = await stage_amended_files(business, [CONTRACT], "signed copy")
    assert staged == StagedFile(
        CONTRACT,
        FileChange.AMENDED,
        digest_bytes(b"%PDF-1.7\nsigned\n"),
        why="signed copy",
    )
    assert (await read_status(business)).unclassified == []


async def test_amend_file_refuses_an_unchanged_file_and_a_log(
    business: Path,
) -> None:
    with pytest.raises(TaxError, match=f"{CONTRACT} is not a change"):
        await stage_amended_files(business, [CONTRACT], "why")
    (business / LOG).write_text(LOG_TEXT + "# fixed\n")
    with pytest.raises(TaxError, match=f"{LOG} is a log: tax amend log"):
        await stage_amended_files(business, [LOG], "why")


async def test_amend_log_lifts_the_failure_state(business: Path) -> None:
    (business / LOG).write_text(LOG_TEXT + "# fixed\n")
    status = await read_status(business)
    assert status.failure == [FileChanged(LOG)]
    with pytest.raises(TaxError, match="the failure state stands"):
        await stage_added_files(business, [CONTRACT], None)
    staged = await stage_amended_log(business, LOG, "typo in the amount")
    assert staged == StagedLog(
        LOG,
        digest_bytes((LOG_TEXT + "# fixed\n").encode()),
        "typo in the amount",
    )
    status = await read_status(business)
    assert status.failure == []
    assert status.stage.items == (staged,)


async def test_amend_log_refuses_what_is_not_an_edited_log(
    business: Path,
) -> None:
    with pytest.raises(TaxError, match=f"{LOG} is not a log changed"):
        await stage_amended_log(business, LOG, "why")
    planted = ".tax/logs/2026/12/06/log_000001.yaml"
    (business / planted).parent.mkdir(parents=True)
    (business / planted).write_text("[]\n")
    with pytest.raises(TaxError, match="is a log no seal lists"):
        await stage_amended_log(business, planted, "why")
    (business / planted).unlink()
    (business / LOG).unlink()
    with pytest.raises(TaxError, match="a log is never removed"):
        await stage_amended_log(business, LOG, "why")
    with pytest.raises(TaxError, match="a reason is needed"):
        await stage_amended_log(business, LOG, "")


async def test_amend_log_refuses_an_edit_that_breaks_the_log(
    business: Path,
) -> None:
    """What passes at staging is what gets sealed, since `seal` refuses
    a staged file that changed since, so the edited log is held to the
    rules here and every problem is listed at once."""
    (business / LOG).write_text(
        LOG_TEXT.replace("  path: notes.txt\n", "  why: 1\n")
        + "- type: file-lost\n  time: '2026-12-05 10:00:00+01:00'\n"
    )
    with pytest.raises(TaxError) as refused:
        await stage_amended_log(business, LOG, "why")
    assert str(refused.value) == (
        f"{LOG}: event 1: path is missing\n"
        f"{LOG}: event 1: why is not a field of file-added\n"
        f"{LOG}: event 2: unknown type 'file-lost'\n"
        "fix the log and stage it again"
    )
    (business / LOG).write_text("- 1\n")
    with pytest.raises(TaxError) as refused:
        await stage_amended_log(business, LOG, "why")
    assert str(refused.value) == (
        f"{LOG}: event 1 needs a type and a time first\n"
        "fix the log and stage it again"
    )
    status = await read_status(business)
    assert status.stage.is_empty()
    assert status.failure == [FileChanged(LOG)]


async def test_a_staged_file_changed_since_is_stale(business: Path) -> None:
    (business / "notes.txt").write_text("v1")
    (business / "old.txt").write_text("to go")
    await seal_everything(business, LATER)
    (business / "old.txt").unlink()
    (business / "notes.txt").write_text("v2")
    [amended] = await stage_amended_files(business, ["notes.txt"], "edited")
    [deleted] = await stage_deleted_files(business, ["old.txt"], "gone")
    assert (await read_status(business)).stale == []
    (business / "notes.txt").write_text("v3")
    (business / "old.txt").write_text("back")
    status = await read_status(business)
    assert status.stale == [amended, deleted]
    assert status.unclassified == []


async def test_a_staged_move_undone_is_stale(business: Path) -> None:
    (business / CONTRACT).rename(business / "docs" / "lease.pdf")
    [moved] = await stage_added_files(business, ["docs/lease.pdf"], None)
    (business / "docs" / "lease.pdf").rename(business / CONTRACT)
    status = await read_status(business)
    assert status.stale == [moved]
    assert status.unclassified == []
    with pytest.raises(TaxError, match="any more; its staged item is stale"):
        await stage_added_files(business, ["docs/lease.pdf"], None)


async def test_a_stale_item_is_replaced_by_staging_again(
    business: Path,
) -> None:
    (business / "notes.txt").write_text("v1")
    [first] = await stage_added_files(business, ["notes.txt"], "first")
    (business / "notes.txt").write_text("v2")
    [second] = await stage_added_files(business, ["notes.txt"], "second")
    assert second == StagedFile(
        "notes.txt", FileChange.ADDED, digest_bytes(b"v2"), comment="second"
    )
    status = await read_status(business)
    assert status.stage.items == (second,)
    assert status.stale == []
    assert first not in status.stage.items


async def test_a_stale_move_edited_since_is_a_deletion_and_an_addition(
    business: Path,
) -> None:
    (business / CONTRACT).rename(business / "docs" / "lease.pdf")
    await stage_added_files(business, ["docs/lease.pdf"], None)
    (business / "docs" / "lease.pdf").write_bytes(b"%PDF-1.7\nsigned\n")
    [added] = await stage_added_files(business, ["docs/lease.pdf"], None)
    assert added.change is FileChange.ADDED
    status = await read_status(business)
    assert status.stage.items == (added,)
    assert status.unclassified == [FileDeleted(CONTRACT)]


async def test_reset_takes_the_named_items_off_and_passes_the_rest(
    business: Path,
) -> None:
    (business / "a.txt").write_text("a")
    (business / CONTRACT).rename(business / "docs" / "lease.pdf")
    [added] = await stage_added_files(business, ["a.txt"], None)
    [moved] = await stage_added_files(business, ["docs/lease.pdf"], None)
    assert await reset_paths(business, [CONTRACT, "nothing.txt"]) == [moved]
    assert (await load_stage(business)).items == (added,)
    assert await reset_paths(business, ["nothing.txt"]) == []
    assert await reset_paths(business, ["a.txt", "a.txt"]) == [added]
    assert (await load_stage(business)).is_empty()
    assert not stage_file(business).exists()


async def test_reset_without_paths_drops_everything_even_damaged(
    business: Path,
) -> None:
    (business / "a.txt").write_text("a")
    [added] = await stage_added_files(business, ["a.txt"], None)
    assert await reset_everything(business) == [added]
    assert not stage_file(business).exists()
    assert await reset_everything(business) == []
    stage_file(business).write_text("version: 1\nitems: broken\n")
    with pytest.raises(TaxError, match="is damaged"):
        await read_status(business)
    assert await reset_everything(business) is None
    assert not stage_file(business).exists()
    assert (await read_status(business)).unclassified == [FileAdded("a.txt")]


async def test_reset_hard_returns_to_the_newest_seal(business: Path) -> None:
    (business / "edit.txt").write_text("v1")
    (business / "old.txt").write_text("old")
    await seal_everything(business, LATER)
    (business / "edit.txt").write_text("v2")
    (business / "old.txt").unlink()
    (business / CONTRACT).rename(business / "docs" / "lease.pdf")
    (business / "new.txt").write_text("new")
    await stage_added_files(business, ["new.txt"], None)
    planted = ".tax/logs/2026/12/06/log_000001.yaml"
    (business / planted).parent.mkdir(parents=True)
    (business / planted).write_text("[]\n")
    result = await reset_hard(business)
    assert result.seal.id == 3
    assert result.restored == ["edit.txt", "old.txt", CONTRACT]
    assert result.deleted == [planted]
    assert (business / "edit.txt").read_text() == "v1"
    assert (business / "old.txt").read_text() == "old"
    assert (business / CONTRACT).read_bytes() == b"%PDF-1.7\n"
    assert (business / "docs" / "lease.pdf").is_file()
    assert (business / "new.txt").read_text() == "new"
    assert not (business / planted).exists()
    assert not var_dir(business).exists()
    status = await read_status(business)
    assert status.failure == []
    assert status.stage.is_empty()
    assert status.unclassified == [
        FileAdded("docs/lease.pdf"),
        FileAdded("new.txt"),
    ]
    assert (await reset_hard(business)).restored == []


async def test_reset_hard_reports_lost_bytes_after_restoring_the_rest(
    business: Path,
) -> None:
    (business / "edit.txt").write_text("v1")
    await seal_everything(business, LATER)
    (business / "edit.txt").write_text("v2")
    (business / CONTRACT).write_bytes(b"%PDF-1.7\nedited\n")
    object_store(vault_home(business)).path(digest_bytes(b"v1").sha256).unlink()
    with pytest.raises(TaxError, match="edit.txt: no object") as failure:
        await reset_hard(business)
    assert str(failure.value).startswith(
        "not everything could be restored to seal 3:\n"
    )
    assert (business / CONTRACT).read_bytes() == b"%PDF-1.7\n"
    assert (business / "edit.txt").read_text() == "v2"
