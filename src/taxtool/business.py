"""The business directory as `doc/tax/layout.md` lays it out: the owner's
files in any layout, `.taxignore`, and `.tax/` owned by taxtool with the
vault's home `.tax/.vault/` inside.

The paths of its parts, what a seal leaves out, finding the directory
from anywhere inside it, and `.tax/env/`: `env/bin/tax` is a link to
the tool's own command so that sourcing `.tax/env/activate` puts `tax`
on the PATH. The link names this checkout, so `init-env` rebuilds
`.tax/env/` when the business directory or the tool has moved. `init`
itself, which writes `.tax/` from the skeleton, is `taxtool.init`.
"""

import asyncio
import os
import shutil
from pathlib import Path

from taxtool.errors import TaxError
from vault.errors import VaultError
from vault.manifest import check_relpath
from vault.removal import remove_tree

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


def link_tool(env: Path) -> None:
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
    link_tool(env)


async def init_env(root: Path) -> None:
    """Rebuild `.tax/env/` of a business directory from the skeleton and
    this checkout, replacing whatever is there."""
    if not tax_dir(root).is_dir():
        raise TaxError(f"{root} is not a business directory: no {TAX_DIR}/")
    await asyncio.to_thread(_init_env, root)
