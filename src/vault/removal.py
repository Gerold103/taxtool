"""Deletion below a boundary, and nowhere else.

Every file or directory the vault deletes goes through this module, and
every call names the directory below which the deletion is allowed: the
vault's home for its own files, the data root once checkout and reset
exist. The raw calls, `shutil.rmtree`, `os.remove` and `Path.unlink`,
are banned everywhere else under `src/` by ruff and `check.sh`.

A wrong path here is a bug in the caller, so a refusal is a RuntimeError
and not a VaultError: nothing catches it, and the operation stops. The
functions are synchronous and small so that the threads the callers
already run in can use them.
"""

import shutil
from pathlib import Path


def _user_home() -> Path | None:
    try:
        return Path.home().resolve()
    except RuntimeError:
        return None


def check_removable(path: Path, inside: Path) -> Path:
    """The resolved `path`, provided it may be deleted: it exists, it is
    strictly below `inside`, and it is neither the filesystem root, a
    directory directly under it, nor the user's home."""
    target = path.resolve(strict=True)
    boundary = inside.resolve(strict=True)
    if len(target.parents) <= 1:
        raise RuntimeError(f"refusing to delete {target}: a top-level path")
    if target == _user_home():
        raise RuntimeError(f"refusing to delete {target}: the user's home")
    if boundary not in target.parents:
        raise RuntimeError(f"refusing to delete {target}: not below {boundary}")
    return target


def remove_tree(path: Path, inside: Path) -> None:
    shutil.rmtree(check_removable(path, inside))


def remove_file(path: Path, inside: Path) -> None:
    check_removable(path, inside).unlink()
