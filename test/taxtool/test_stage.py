from pathlib import Path

import pytest

from support.seals import NOW
from taxtool.errors import TaxError
from taxtool.init import init_business_dir
from taxtool.stage import (
    FileChange,
    Stage,
    StagedFile,
    StagedLog,
    load_stage,
    save_stage,
    stage_file,
)
from vault.hashing import digest_bytes

A = digest_bytes(b"a")
B = digest_bytes(b"b")
ADDED = StagedFile("notes.xlsx", FileChange.ADDED, A, comment="supplier list")
MOVED = StagedFile("new/scan.pdf", FileChange.MOVED, B, from_path="in/scan.pdf")
AMENDED = StagedFile(
    ".tax/master/accounts.yaml", FileChange.AMENDED, A, why="new USD account"
)
DELETED = StagedFile("alt/draft.docx", FileChange.DELETED, None, why="old")
LOG = StagedLog(".tax/logs/2026/12/10/log_000001.yaml", B, "typo")
FULL = Stage((ADDED, MOVED, AMENDED, DELETED, LOG))


@pytest.fixture
async def business(tmp_path: Path) -> Path:
    root = tmp_path / "biz"
    await init_business_dir(root, NOW)
    return root


async def test_an_absent_stage_is_empty(business: Path) -> None:
    assert await load_stage(business) == Stage()
    assert not stage_file(business).exists()


async def test_the_stage_round_trips_through_its_file(business: Path) -> None:
    await save_stage(business, FULL)
    text = stage_file(business).read_text()
    assert text.startswith("version: 1\nitems:\n- kind: file\n  path: notes")
    assert "  from: in/scan.pdf\n" in text
    assert "- kind: log\n" in text
    assert await load_stage(business) == FULL
    assert sorted(p.name for p in stage_file(business).parent.iterdir()) == [
        "stage.yaml"
    ]


async def test_saving_an_empty_stage_removes_the_file(business: Path) -> None:
    await save_stage(business, FULL)
    await save_stage(business, Stage())
    assert not stage_file(business).exists()
    assert list(stage_file(business).parent.iterdir()) == []


def test_items_answer_for_their_paths_and_expectations() -> None:
    assert FULL.paths() == {
        "notes.xlsx",
        "new/scan.pdf",
        "in/scan.pdf",
        ".tax/master/accounts.yaml",
        "alt/draft.docx",
        ".tax/logs/2026/12/10/log_000001.yaml",
    }
    assert MOVED.expected() == {"new/scan.pdf": B, "in/scan.pdf": None}
    assert DELETED.expected() == {"alt/draft.docx": None}
    assert LOG.expected() == {LOG.path: B}
    assert Stage().is_empty()
    assert not FULL.is_empty()


def test_items_read_as_status_lines() -> None:
    assert str(ADDED) == "added    notes.xlsx  (supplier list)"
    assert str(MOVED) == "moved    in/scan.pdf -> new/scan.pdf"
    assert (
        str(AMENDED) == "amended  .tax/master/accounts.yaml  (new USD account)"
    )
    assert str(DELETED) == "deleted  alt/draft.docx  (old)"
    assert str(LOG) == f"log      {LOG.path}  (typo)"


def test_items_become_the_events_of_entries_md() -> None:
    time = "2026-11-30 18:02:11+01:00"
    events = [e.to_mapping() for item in FULL.items for e in item.events(time)]
    assert events == [
        {"type": "file-added", "time": time, "path": "notes.xlsx",
         "comment": "supplier list"},
        {"type": "file-moved", "time": time, "from": "in/scan.pdf",
         "to": "new/scan.pdf"},
        {"type": "file-amended", "time": time,
         "path": ".tax/master/accounts.yaml", "why": "new USD account"},
        {"type": "file-deleted", "time": time, "path": "alt/draft.docx",
         "why": "old"},
        {"type": "log-amended", "time": time, "path": LOG.path, "why": "typo"},
    ]  # fmt: skip


FILE_ITEM = f"- kind: file\n  path: a\n  change: added\n  sha256: {A.sha256}\n"


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ("version: 2\nitems: []\n", "version must be 1"),
        ("version: 1\nitems: {}\n", "items: must be a list"),
        ("version: 1\nitems:\n- path: a\n", "items[0]: kind is missing"),
        ("version: 1\nitems:\n- kind: entry\n", "unknown kind 'entry'"),
        (
            "version: 1\nitems:\n- kind: file\n  path: a\n  change: lost\n",
            "must be one of added, moved, amended, deleted",
        ),
        (
            f"version: 1\nitems:\n- kind: file\n  path: a\n  change: moved\n"
            f"  sha256: {A.sha256}\n  size: 1\n",
            "a moved file needs from",
        ),
        (
            "version: 1\nitems:\n- kind: file\n  path: a\n  change: deleted\n",
            "deleted needs why",
        ),
        (f"version: 1\nitems:\n{FILE_ITEM}  size: -1\n", "must be a digest"),
        (
            f"version: 1\nitems:\n- kind: file\n  path: ../a\n  change: added\n"
            f"  sha256: {A.sha256}\n  size: 1\n",
            "items[0].path",
        ),
        (
            "version: 1\nitems:\n- kind: log\n  path: a\n  path: b\n",
            "duplicate key",
        ),
    ],
)
async def test_a_damaged_stage_is_an_error(
    business: Path, text: str, problem: str
) -> None:
    stage_file(business).parent.mkdir(parents=True, exist_ok=True)
    stage_file(business).write_text(text)
    with pytest.raises(TaxError, match="is damaged; tax reset drops it") as f:
        await load_stage(business)
    assert problem in str(f.value)
