import asyncio
import shutil
import stat
from pathlib import Path

import pytest

from support.seals import LATER, NOW
from taxtool import VERSION
from taxtool.business import (
    SKELETON_DIR,
    TOOL_DIR,
    env_dir,
    find_business_dir,
    init_env,
    tax_dir,
    vault_home,
)
from taxtool.check import check_logs
from taxtool.errors import TaxError
from taxtool.init import SKELETON_COMMENT, init_business_dir
from taxtool.logs import parse_log
from vault.authorities import Complete, local_hmac
from vault.authorities.config import collect_authorities
from vault.seal import create_seal, object_store

UNSEALED = [".taxignore", ".tax/env"]


@pytest.fixture
async def business(tmp_path: Path) -> Path:
    root = tmp_path / "biz"
    await init_business_dir(root, NOW)
    return root


def files_below(directory: Path) -> dict[str, bytes]:
    """Relative path to content of every regular file, links left out."""
    return {
        str(path.relative_to(directory)): path.read_bytes()
        for path in sorted(directory.rglob("*"))
        if path.is_file() and not path.is_symlink()
    }


async def run_shell(
    shell: str, script: str, *args: str
) -> tuple[int, str, str]:
    process = await asyncio.create_subprocess_exec(
        shell,
        "-c",
        script,
        shell,
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await process.communicate()
    assert process.returncode is not None
    return process.returncode, out.decode(), err.decode()


async def test_init_adds_exactly_two_entries(business: Path) -> None:
    assert sorted(p.name for p in business.iterdir()) == [".tax", ".taxignore"]
    assert (business / ".taxignore").read_bytes() == b""


async def test_init_copies_the_skeleton_file_for_file(business: Path) -> None:
    skeleton = files_below(SKELETON_DIR)
    assert "README.md" in skeleton
    assert "env/activate" in skeleton
    copied = {
        path: content
        for path, content in files_below(tax_dir(business)).items()
        if not path.startswith((".vault/", "logs/"))
    }
    assert copied == skeleton
    activate = tax_dir(business) / "env" / "activate"
    assert activate.stat().st_mode & stat.S_IXUSR


async def test_init_logs_every_skeleton_file_it_sealed(business: Path) -> None:
    """Seal 1 covers a log like every seal after it: one file-added event
    per skeleton file the seal lists, none for the env no seal lists, so
    that `check logs` holds from the first seal on."""
    [log] = (tax_dir(business) / "logs").rglob("log_*.yaml")
    assert log.relative_to(business).as_posix() == (
        ".tax/logs/2026/11/27/log_000001.yaml"
    )
    events = parse_log(log.read_text(), "init's log")
    assert {e.type for e in events} == {"file-added"}
    assert {e.time for e in events} == {"2026-11-27 10:00:00+00:00"}
    paths = [e.fields["path"] for e in events]
    assert paths == sorted(paths)
    assert ".tax/master/business.yaml" in paths
    assert ".tax/README.md" in paths
    assert not any(p.startswith(".tax/env/") for p in paths)
    assert all(e.fields["comment"] == SKELETON_COMMENT for e in events)
    assert await check_logs(business) == []


async def test_init_seals_the_tax_directory_alone(tmp_path: Path) -> None:
    root = tmp_path / "biz"
    (root / "docs").mkdir(parents=True)
    (root / "docs" / "contract.pdf").write_bytes(b"%PDF-1.7\n")
    sealed = await init_business_dir(root, NOW)
    assert sealed.seal.id == 1
    assert sealed.proofs == {"local": Complete(NOW)}
    [found] = await collect_authorities(vault_home(root))
    assert found.config.type == local_hmac.TYPE
    assert found.authority.name == "local"
    with_tree = await sealed.seal.with_tree(object_store(vault_home(root)))
    listed = set(with_tree.manifest.files)
    assert all(path.startswith(".tax/") for path in listed)
    assert not any(
        path.startswith((".tax/var/", ".tax/env/")) for path in listed
    )
    assert ".tax/master/business.yaml" in listed
    assert ".tax/.vault/authorities/local/key" in listed
    assert "docs/contract.pdf" not in listed
    assert ".taxignore" not in listed
    second = await create_seal(
        root, vault_home(root), [found.authority], LATER, UNSEALED
    )
    assert second.seal.id == 2


async def test_init_keeps_the_owners_files_and_ignore_file(
    tmp_path: Path,
) -> None:
    root = tmp_path / "biz"
    (root / "docs").mkdir(parents=True)
    (root / "docs" / "contract.pdf").write_bytes(b"%PDF-1.7\n")
    (root / ".taxignore").write_text("drafts\n")
    await init_business_dir(root, NOW)
    assert (root / "docs" / "contract.pdf").read_bytes() == b"%PDF-1.7\n"
    assert (root / ".taxignore").read_text() == "drafts\n"
    assert tax_dir(root).is_dir()


async def test_init_refuses_a_business_directory(business: Path) -> None:
    key = (vault_home(business) / "authorities" / "local" / "key").read_bytes()
    with pytest.raises(TaxError, match="already a business directory"):
        await init_business_dir(business, NOW)
    assert (
        vault_home(business) / "authorities" / "local" / "key"
    ).read_bytes() == key


async def test_a_failed_init_leaves_no_tax_directory(tmp_path: Path) -> None:
    root = tmp_path / "biz"
    (root / ".taxignore").mkdir(parents=True)
    with pytest.raises(TaxError, match=f"init {root}: .*directory"):
        await init_business_dir(root, NOW)
    assert not tax_dir(root).exists()
    assert (root / ".taxignore").is_dir()


async def test_the_link_leads_to_this_checkouts_command(business: Path) -> None:
    link = env_dir(business) / "bin" / "tax"
    assert link.is_symlink()
    assert link.resolve() == TOOL_DIR / "tax"


@pytest.mark.parametrize("shell", ["bash", "zsh"])
async def test_activate_puts_tax_on_the_path(
    business: Path, shell: str
) -> None:
    if shutil.which(shell) is None:
        pytest.skip(f"{shell} not installed")
    code, out, err = await run_shell(
        shell,
        '. "$1/.tax/env/activate" && command -v tax && tax --version',
        str(business),
    )
    assert (code, err) == (0, "")
    assert out.splitlines() == [
        str(env_dir(business) / "bin" / "tax"),
        f"taxtool {VERSION}",
    ]


@pytest.mark.parametrize("shell", ["bash", "zsh"])
async def test_deactivate_restores_the_path(business: Path, shell: str) -> None:
    if shutil.which(shell) is None:
        pytest.skip(f"{shell} not installed")
    code, out, err = await run_shell(
        shell,
        'before="$PATH"'
        ' && . "$1/.tax/env/activate" && . "$1/.tax/env/activate"'
        ' && [ "$PATH" = "$1/.tax/env/bin:$before" ]'
        ' && deactivate && [ "$PATH" = "$before" ]'
        " && ! command -v tax && ! command -v deactivate && echo restored",
        str(business),
    )
    assert (code, out, err) == (0, "restored\n", "")


async def test_activate_run_instead_of_sourced_says_so(business: Path) -> None:
    activate = env_dir(business) / "activate"
    process = await asyncio.create_subprocess_exec(
        str(activate), stderr=asyncio.subprocess.PIPE
    )
    _, err = await process.communicate()
    assert process.returncode == 1
    assert err.decode() == f"activate must be sourced, not run: . {activate}\n"


async def test_init_env_rebuilds_a_broken_env(business: Path) -> None:
    env = env_dir(business)
    (env / "bin" / "tax").unlink()
    (env / "activate").write_text("broken\n")
    (env / "stray.txt").write_text("left over\n")
    await init_env(business)
    assert files_below(env) == files_below(SKELETON_DIR / "env")
    assert (env / "bin" / "tax").resolve() == TOOL_DIR / "tax"
    assert sorted(p.name for p in env.iterdir()) == ["activate", "bin"]


async def test_init_env_needs_a_business_directory(tmp_path: Path) -> None:
    with pytest.raises(TaxError, match="not a business directory"):
        await init_env(tmp_path)
    assert not (tmp_path / ".tax").exists()


async def test_the_business_directory_is_found_from_below(
    business: Path,
) -> None:
    deep = business / "docs" / "2026"
    deep.mkdir(parents=True)
    assert find_business_dir(deep) == business.resolve()
    assert find_business_dir(business) == business.resolve()
    assert find_business_dir(tax_dir(business) / "master") == business.resolve()


def test_outside_a_business_directory_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(TaxError, match="not inside a business directory"):
        find_business_dir(tmp_path)
