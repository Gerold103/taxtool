"""The business directory as `doc/tax/layout.md` lays it out: the owner's
files in any layout, `.taxignore`, and `.tax/` owned by taxtool with the
vault's home `.tax/.vault/` inside.

`init` writes `.tax/` from the skeleton the tool ships next to this
package, a directory that mirrors `.tax/` on its first day, and adds what
the skeleton cannot hold: the vault with one local authority and its
fresh key, and `.tax/env/bin/tax`, a link to the tool's own command so
that sourcing `.tax/env/activate` puts `tax` on the PATH. The link names
this checkout, so `init-env` rebuilds `.tax/env/` when the business
directory or the tool has moved. `init` ends with seal 1 over `.tax/`
alone, so that the books start from a sealed baseline while the owner's
files already in the directory stay changes to classify.
"""

import asyncio
import os
import shutil
from datetime import datetime
from pathlib import Path

from taxtool.errors import TaxError
from vault.authorities import local_hmac
from vault.authorities.config import (
    AuthorityConfig,
    FileFromBytes,
    create_authority,
)
from vault.authorities.local_hmac import KEY_FILE, generate_hmac_key
from vault.errors import VaultError
from vault.manifest import check_relpath
from vault.removal import remove_tree
from vault.seal import SealStatus, create_seal

TAX_DIR = ".tax"
IGNORE_FILE = ".taxignore"
VAULT_DIR = ".vault"
ENV_DIR = "env"
VAR_DIR = "var"
LOGS_DIR = "logs"
BIN_DIR = "bin"
TAX_COMMAND = "tax"
LOCAL_AUTHORITY = "local"
SKELETON_DIR = Path(__file__).resolve().parent / "skeleton"
# src/taxtool/business.py -> the checkout holding the `tax` script.
TOOL_DIR = Path(__file__).resolve().parents[2]


def tax_dir(root: Path) -> Path:
    return root / TAX_DIR


def vault_home(root: Path) -> Path:
    return root / TAX_DIR / VAULT_DIR


def env_dir(root: Path) -> Path:
    return root / TAX_DIR / ENV_DIR


def var_dir(root: Path) -> Path:
    return root / TAX_DIR / VAR_DIR


def unsealed_tax_paths() -> list[str]:
    """The parts of `.tax/` no seal lists: the scratch space and the env,
    relative to the data root."""
    return [f"{TAX_DIR}/{VAR_DIR}", f"{TAX_DIR}/{ENV_DIR}"]


def _read_unsealed_paths(root: Path) -> list[str]:
    ignore = root / IGNORE_FILE
    listed: list[str] = []
    if ignore.is_file():
        for number, line in enumerate(
            ignore.read_text("utf-8").splitlines(), 1
        ):
            path = line.strip()
            if not path:
                continue
            try:
                listed.append(check_relpath(path))
            except VaultError as error:
                raise TaxError(
                    f"{IGNORE_FILE} line {number}: {error}"
                ) from error
    return [IGNORE_FILE, *listed, *unsealed_tax_paths()]


async def unsealed_paths(root: Path) -> list[str]:
    """Every path a seal of the business directory leaves out: `.taxignore`
    and the exact relative paths it lists, one per line, and the parts of
    `.tax/` no seal lists. A line that is not a clean relative path is an
    error naming the line."""
    return await asyncio.to_thread(_read_unsealed_paths, root)


def _everything_but_tax(root: Path) -> list[str]:
    """What the first seal leaves out: every top-level entry other than
    `.tax/`, so the owner's files stay changes to classify."""
    others = [entry.name for entry in root.iterdir() if entry.name != TAX_DIR]
    return [*others, *unsealed_tax_paths()]


def find_business_dir(start: Path) -> Path:
    """The business directory `start` lies in: the nearest directory from
    `start` upwards that holds `.tax/`, as git finds its repository."""
    start = start.resolve()
    for candidate in (start, *start.parents):
        if tax_dir(candidate).is_dir():
            return candidate
    raise TaxError(
        f"{start} is not inside a business directory: no {TAX_DIR}/ here or "
        "above"
    )


def _link_tool(env: Path) -> None:
    command = TOOL_DIR / TAX_COMMAND
    if not command.is_file():
        raise TaxError(f"{command} is missing: the tool's checkout is broken")
    (env / BIN_DIR).mkdir()
    os.symlink(command, env / BIN_DIR / TAX_COMMAND)


def _init_env(root: Path) -> None:
    env = env_dir(root)
    if env.exists():
        remove_tree(env, root)
    shutil.copytree(SKELETON_DIR / ENV_DIR, env)
    _link_tool(env)


async def init_env(root: Path) -> None:
    """Rebuild `.tax/env/` of a business directory from the skeleton and
    this checkout, replacing whatever is there."""
    if not tax_dir(root).is_dir():
        raise TaxError(f"{root} is not a business directory: no {TAX_DIR}/")
    await asyncio.to_thread(_init_env, root)


def _copy_skeleton(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    shutil.copytree(SKELETON_DIR, tax_dir(root))


def _write_ignore_file(root: Path) -> None:
    """An empty `.taxignore`, unless the owner already keeps one."""
    path = root / IGNORE_FILE
    if not path.is_file():
        path.write_text("")


async def init_business_dir(root: Path, now: datetime) -> SealStatus:
    """Make `root` a business directory: `.tax/` from the skeleton with
    the vault, its local authority and the env inside, `.taxignore`, and
    seal 1 over `.tax/` with that authority. The owner's files in `root`
    are untouched and left out of the seal. If anything fails after the
    copy, `.tax/` is removed again so that nothing half made stays."""
    tax = tax_dir(root)
    if tax.exists():
        raise TaxError(f"{root} is already a business directory: {tax} exists")
    await asyncio.to_thread(_copy_skeleton, root)
    try:
        await asyncio.to_thread(_link_tool, env_dir(root))
        home = vault_home(root)
        await asyncio.to_thread(home.mkdir)
        created = await create_authority(
            home,
            LOCAL_AUTHORITY,
            AuthorityConfig(local_hmac.TYPE),
            [FileFromBytes(KEY_FILE, generate_hmac_key())],
        )
        await asyncio.to_thread(_write_ignore_file, root)
        return await create_seal(
            root, home, [created.authority], now, _everything_but_tax(root)
        )
    except (OSError, VaultError, TaxError) as error:
        await asyncio.to_thread(remove_tree, tax, root)
        raise TaxError(f"init {root}: {error}") from error
