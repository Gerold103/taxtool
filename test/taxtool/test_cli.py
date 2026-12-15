import asyncio
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from support.master import FILES, write_master
from taxtool import VERSION
from taxtool.business import TOOL_DIR, env_dir, tax_dir
from taxtool.cli import THREAD_POOL_SIZE, limit_thread_pool, main


async def test_no_arguments_prints_help(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert await main([]) == 0
    assert capsys.readouterr().out.startswith("usage: tax")


async def test_init_creates_and_says_what_next(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "biz"
    assert await main(["init", str(root)]) == 0
    assert tax_dir(root).is_dir()
    out = capsys.readouterr().out
    assert out.startswith(f"Created the business directory {root}.\n")
    assert "Seal 1 covers .tax/: local complete.\n" in out
    assert "tax check master" in out
    assert f". {root}/.tax/env/activate" in out


async def test_an_error_is_reported_and_returns_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "biz"
    assert await main(["init", str(root)]) == 0
    assert await main(["init", str(root)]) == 1
    captured = capsys.readouterr()
    assert (
        captured.err
        == f"tax: {root} is already a business directory: {root}/.tax exists\n"
    )


async def test_init_env_rebuilds(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "biz"
    assert await main(["init", str(root)]) == 0
    (env_dir(root) / "bin" / "tax").unlink()
    assert await main(["init-env", str(root)]) == 0
    assert (env_dir(root) / "bin" / "tax").is_symlink()
    assert capsys.readouterr().out.endswith(f"Rebuilt {root}/.tax/env/.\n")


async def test_check_master_lists_findings_from_inside_the_directory(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "biz"
    assert await main(["init", str(root)]) == 0
    (root / "docs").mkdir()
    monkeypatch.chdir(root / "docs")
    capsys.readouterr()
    assert await main(["check", "master"]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 11
    assert lines[0] == "master"
    assert lines[1] == (
        "  master/addresses.yaml: addresses.office.street: placeholder left "
        "from init"
    )
    assert all("placeholder left from init" in line for line in lines[1:])
    assert await main(["--color=always", "check", "master"]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "\x1b[1mmaster\x1b[0m"
    assert lines[1].startswith(
        "  \x1b[31mmaster/addresses.yaml: addresses.office.street\x1b[0m: "
    )


async def test_check_without_findings_says_so(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "biz"
    assert await main(["init", str(root)]) == 0
    for file_name, data in FILES.items():
        write_master(root, file_name, data)
    monkeypatch.chdir(root)
    capsys.readouterr()
    assert await main(["check"]) == 0
    assert capsys.readouterr().out == (
        "master: no findings\n\nlaw: no findings\n\nlogs: no findings\n\n"
        "vault: no findings\n"
    )


async def test_check_runs_every_check_and_reports_each(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "biz"
    assert await main(["init", str(root)]) == 0
    monkeypatch.chdir(root)
    capsys.readouterr()
    assert await main(["check", "law"]) == 0
    assert capsys.readouterr().out == "law: no findings\n"
    assert await main(["check"]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "master"
    assert lines[1].startswith("  master/addresses.yaml: ")
    assert lines[-6:] == [
        "",
        "law: no findings",
        "",
        "logs: no findings",
        "",
        "vault: no findings",
    ]
    assert await main(["check", "seal", "1"]) == 0
    assert capsys.readouterr().out == "seal 1: no findings\n"
    assert await main(["check", "seal"]) == 1
    assert "needs the seal's id" in capsys.readouterr().err
    assert await main(["check", "vault", "1"]) == 1
    assert "only check seal takes a seal id" in capsys.readouterr().err
    assert await main(["check", "seal", "4"]) == 1
    assert capsys.readouterr().out.startswith("seal 4\n  seal 4: no record at ")


async def test_check_outside_a_business_directory_fails(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    assert await main(["check"]) == 1
    assert "not inside a business directory" in capsys.readouterr().err


async def test_status_prints_the_seal_and_the_changes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "biz"
    assert await main(["init", str(root)]) == 0
    monkeypatch.chdir(root)
    capsys.readouterr()
    assert await main(["status"]) == 0
    first = capsys.readouterr().out.splitlines()
    assert re.match(
        r"Seal 1 of 20\d\d-\d\d-\d\d \d\d:\d\d:\d\d\+00:00: ", first[0]
    )
    assert first[0].endswith(": local complete")
    assert first[1:] == ["", "Nothing to classify."]
    (root / "docs").mkdir()
    (root / "docs" / "inv.pdf").write_bytes(b"%PDF-1.7\n")
    (root / ".tax" / "master" / "business.yaml").write_text("version: 1\n")
    assert await main(["status"]) == 0
    assert capsys.readouterr().out.splitlines()[1:] == [
        "",
        "Unclassified changes",
        "  added    docs/inv.pdf  (tax add)",
        "  changed  .tax/master/business.yaml  (tax amend)",
    ]
    assert await main(["--color=always", "status"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].endswith(": \x1b[32mlocal complete\x1b[0m")
    assert lines[2] == "\x1b[1mUnclassified changes\x1b[0m"
    assert lines[3] == "  \x1b[31madded    docs/inv.pdf  (tax add)\x1b[0m"


async def test_status_reports_the_failure_state_and_fails(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "biz"
    assert await main(["init", str(root)]) == 0
    planted = root / ".tax" / "logs" / "2026" / "12" / "05" / "log_000001.yaml"
    planted.parent.mkdir(parents=True)
    planted.write_text("[]\n")
    monkeypatch.chdir(root)
    capsys.readouterr()
    assert await main(["status"]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines[1] == ""
    assert lines[2] == (
        "Failure state: .tax/logs/ differs from seal 1 without a staged "
        "amendment"
    )
    assert (
        lines[3] == "  added    .tax/logs/2026/12/05/log_000001.yaml  (tax add)"
    )
    assert "tax reset --hard" in lines[4]
    assert len(lines) == 5


async def test_the_plain_file_verbs_stage_from_a_subdirectory(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "biz"
    (root / "docs").mkdir(parents=True)
    (root / "docs" / "a.pdf").write_bytes(b"a")
    (root / "docs" / "b.pdf").write_bytes(b"b")
    assert await main(["init", str(root)]) == 0
    monkeypatch.chdir(root / "docs")
    capsys.readouterr()
    assert await main(["add", "file", "a.pdf", "--comment", "offer"]) == 0
    assert capsys.readouterr().out == "Staged added    docs/a.pdf  (offer)\n"
    assert await main(["rm", "file", "b.pdf", "--why", "gone"]) == 1
    assert "docs/b.pdf is added since seal 1: tax add file" in (
        capsys.readouterr().err
    )
    assert await main(["add", "file", "../.tax/master/business.yaml"]) == 1
    assert "is not a change since seal 1" in capsys.readouterr().err
    assert await main(["add", "file", "../../elsewhere.txt"]) == 1
    assert "is outside the business directory" in capsys.readouterr().err
    assert await main(["status"]) == 0
    assert capsys.readouterr().out.splitlines()[1:] == [
        "",
        "Staged",
        "  added    docs/a.pdf  (offer)",
        "",
        "Unclassified changes",
        "  added    docs/b.pdf  (tax add)",
    ]


async def test_status_shows_stale_staged_files(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "biz"
    root.mkdir()
    (root / "notes.txt").write_text("v1")
    assert await main(["init", str(root)]) == 0
    monkeypatch.chdir(root)
    assert await main(["add", "file", "notes.txt"]) == 0
    (root / "notes.txt").write_text("v2")
    capsys.readouterr()
    assert await main(["status"]) == 0
    assert capsys.readouterr().out.splitlines()[1:] == [
        "",
        "Staged but changed since; stage again, or tax reset",
        "  added    notes.txt",
        "",
        "Nothing to classify.",
    ]
    assert await main(["--color=always", "add", "file", "notes.txt"]) == 0
    assert capsys.readouterr().out == (
        "\x1b[32mStaged added    notes.txt\x1b[0m\n"
    )
    assert await main(["status"]) == 0
    assert capsys.readouterr().out.splitlines()[1:] == [
        "",
        "Staged",
        "  added    notes.txt",
        "",
        "Nothing to classify.",
    ]


async def test_version_prints_and_exits(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as info:
        await main(["--version"])
    assert info.value.code == 0
    assert capsys.readouterr().out.strip() == f"taxtool {VERSION}"


async def test_thread_pool_runs_at_most_two_at_once() -> None:
    limit_thread_pool()
    running = 0
    peak = 0
    lock = threading.Lock()

    def work() -> None:
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        time.sleep(0.05)
        with lock:
            running -= 1

    await asyncio.gather(*(asyncio.to_thread(work) for _ in range(6)))
    assert peak == THREAD_POOL_SIZE


async def test_reset_prints_what_it_dropped(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "biz"
    root.mkdir()
    (root / "a.txt").write_text("a")
    (root / "b.txt").write_text("b")
    assert await main(["init", str(root)]) == 0
    monkeypatch.chdir(root)
    assert await main(["add", "file", "a.txt", "b.txt"]) == 0
    capsys.readouterr()
    assert await main(["reset", "a.txt", "c.txt"]) == 0
    assert capsys.readouterr().out == "Dropped added    a.txt\n"
    assert await main(["reset", "c.txt"]) == 0
    assert capsys.readouterr().out == "Nothing was staged for that.\n"
    assert await main(["reset"]) == 0
    assert capsys.readouterr().out == "Dropped added    b.txt\n"
    assert await main(["status"]) == 0
    assert capsys.readouterr().out.splitlines()[1:] == [
        "",
        "Unclassified changes",
        "  added    a.txt  (tax add)",
        "  added    b.txt  (tax add)",
    ]


async def test_seal_commands_print_the_seal_and_its_proofs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "biz"
    root.mkdir()
    (root / "a.txt").write_text("a")
    assert await main(["init", str(root)]) == 0
    for file_name, data in FILES.items():
        write_master(root, file_name, data)
    monkeypatch.chdir(root)
    assert await main(["seal"]) == 1
    assert "unclassified changes: a.txt, .tax/master/accounts.yaml" in (
        capsys.readouterr().err
    )
    assert await main(["add", "file", "a.txt"]) == 0
    master = [f".tax/master/{name}" for name in FILES]
    assert await main(["amend", "file", *master, "--why", "filled in"]) == 0
    capsys.readouterr()
    assert await main(["seal"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "Seal 2: local complete"
    assert lines[1].startswith("Wrote .tax/logs/20")
    assert lines[1].endswith("/log_000002.yaml with 5 events.")
    assert await main(["seal"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "Seal 3: local complete",
        "No events to record: the stage was empty.",
    ]
    assert await main(["seal", "abandon", "1", "local", "--why", "test"]) == 0
    assert capsys.readouterr().out == (
        "Abandoned the proof of seal 1 by local: test\n"
    )
    assert await main(["seal", "complete"]) == 0
    assert capsys.readouterr().out == "No seal has a pending proof.\n"
    assert await main(["seal", "complete", "1"]) == 0
    assert capsys.readouterr().out == "Seal 1: local abandoned\n"


async def test_authority_commands_print_what_they_did(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "biz"
    assert await main(["init", str(root)]) == 0
    monkeypatch.chdir(root)
    capsys.readouterr()
    assert await main(["authority", "list"]) == 0
    assert capsys.readouterr().out == "local: local-hmac-sha256, enabled\n"
    ots = ["--calendar", "https://c.example", "--explorer", "https://e.example"]
    assert (
        await main(
            ["authority", "add", "ots", "--type", "opentimestamps", *ots]
        )
        == 0
    )
    assert capsys.readouterr().out == (
        "Added ots: opentimestamps, enabled, calendar: https://c.example, "
        "explorer: https://e.example\n"
    )
    assert await main(["authority", "add", "x", "--type", "rfc3161"]) == 1
    assert "--url is needed" in capsys.readouterr().err
    assert await main(["authority", "disable", "ots"]) == 0
    assert capsys.readouterr().out.startswith(
        "Now ots: opentimestamps, disabled"
    )
    assert await main(["authority", "rm", "ots"]) == 0
    assert capsys.readouterr().out == (
        "Removed the authority ots; its proofs stay.\n"
    )
    assert await main(["authority", "rm", "ots"]) == 1
    assert "no directory" in capsys.readouterr().err


async def test_reset_hard_prints_what_it_restored_and_deleted(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "biz"
    assert await main(["init", str(root)]) == 0
    monkeypatch.chdir(root)
    (root / ".tax" / "master" / "business.yaml").write_text("version: 1\n")
    planted = root / ".tax" / "logs" / "2026" / "12" / "06" / "log_000001.yaml"
    planted.parent.mkdir(parents=True)
    planted.write_text("[]\n")
    capsys.readouterr()
    assert await main(["reset", "--hard", "x"]) == 1
    assert "takes no paths" in capsys.readouterr().err
    assert await main(["reset", "--hard"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "Returned to seal 1.",
        "Restored .tax/master/business.yaml",
        "Deleted  .tax/logs/2026/12/06/log_000001.yaml",
    ]
    assert await main(["status"]) == 0
    assert capsys.readouterr().out.splitlines()[1:] == [
        "",
        "Nothing to classify.",
    ]
    assert await main(["reset", "--hard"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "Returned to seal 1.",
        "Nothing the seal lists had changed.",
    ]


async def test_log_streams_the_seals_newest_first(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "biz"
    root.mkdir()
    (root / "a.txt").write_text("a\n")
    assert await main(["init", str(root)]) == 0
    for file_name, data in FILES.items():
        write_master(root, file_name, data)
    monkeypatch.chdir(root)
    assert await main(["add", "file", "a.txt", "--comment", "first"]) == 0
    master = [f".tax/master/{name}" for name in FILES]
    assert await main(["amend", "file", *master, "--why", "filled in"]) == 0
    assert await main(["seal"]) == 0
    capsys.readouterr()
    assert await main(["log", "--no-pager"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("seal 2  20")
    assert lines[1:4] == [
        "  local complete",
        "  ---",
        "  file-added  path: a.txt  comment: first",
    ]
    assert (
        "  file-amended  path: .tax/master/business.yaml  why: filled in"
        in lines
    )
    blank = lines.index("")
    assert lines[blank + 1].startswith("seal 1  20")
    assert lines[blank + 2 : blank + 5] == [
        "  local complete",
        "  ---",
        "  file-added  path: .tax/README.md  comment: copied by tax init "
        "from the skeleton",
    ]
    assert lines[-1] == "  authority local added"
    assert await main(["log", "--no-pager", "a.txt"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("seal 2  20")
    assert lines[-2:] == ["  ---", "  added    a.txt"]
    assert "" not in lines
    assert await main(["log", "--no-pager", "--files"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "  added    .tax/.vault/authorities/local/key" in lines
    assert lines.count("  ---") == 4
    assert await main(["log", "--no-pager", "--only-pending"]) == 0
    assert capsys.readouterr().out == ""
    assert await main(["--color=always", "log", "--no-pager"]) == 0
    assert capsys.readouterr().out.startswith("\x1b[33mseal 2  20")


async def test_a_reader_that_quits_ends_the_log_quietly(
    tmp_path: Path,
) -> None:
    """`tax log --no-pager | head` stops when head closes the pipe, with
    no traceback and exit 0; the seals head did not want are not read."""
    root = tmp_path / "biz"
    assert await main(["init", str(root)]) == 0
    reader = subprocess.Popen(
        [sys.executable, "-m", "taxtool", "log", "--no-pager", "--files"],
        cwd=root,
        env={**os.environ, "PYTHONPATH": str(TOOL_DIR / "src")},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert reader.stdout is not None
    first = reader.stdout.readline()
    reader.stdout.close()
    _, err = reader.communicate()
    assert first.startswith("seal 1  20")
    assert err == ""
    assert reader.returncode == 0
