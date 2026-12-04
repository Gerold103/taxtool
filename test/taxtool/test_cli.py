import asyncio
import threading
import time
from pathlib import Path

import pytest

from taxtool import VERSION
from taxtool.business import env_dir, tax_dir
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
