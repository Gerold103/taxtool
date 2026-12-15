"""`tax init`: a business directory from the skeleton, sealed.

`init` writes `.tax/` from the skeleton the tool ships next to this
package, a directory that mirrors `.tax/` on its first day, and adds what
the skeleton cannot hold: the vault with one local authority and its
fresh key, and `.tax/env/bin/tax`, a link to the tool's own command so
that sourcing `.tax/env/activate` puts `tax` on the PATH. It ends with
seal 1 over `.tax/` alone, so that the books start from a sealed
baseline while the owner's files already in the directory stay changes
to classify. Seal 1 covers a log like every seal after it: one
`file-added` event per skeleton file, so that no sealed change is
without an event, from the first seal on. The business has no timezone
yet, so that log's day and times are UTC.
"""

import asyncio
import shutil
from datetime import datetime
from pathlib import Path

from taxtool.business import (
    IGNORE_FILE,
    LOCAL_AUTHORITY,
    SKELETON_DIR,
    TAX_DIR,
    env_dir,
    link_tool,
    tax_dir,
    unsealed_tax_paths,
    vault_home,
)
from taxtool.errors import TaxError
from taxtool.logs import LogEvent, write_log
from vault.authorities import local_hmac
from vault.authorities.config import (
    AuthorityConfig,
    FileFromBytes,
    create_authority,
)
from vault.authorities.local_hmac import KEY_FILE, generate_hmac_key
from vault.errors import VaultError
from vault.removal import remove_tree
from vault.seal import SealStatus, create_seal

SKELETON_COMMENT = "copied by tax init from the skeleton"


def _copy_skeleton(root: Path) -> list[str]:
    """Copy the skeleton to `.tax/`; the files copied that seal 1 covers,
    relative to the data root, in path order. The env is copied too but
    no seal lists it."""
    root.mkdir(parents=True, exist_ok=True)
    tax = tax_dir(root)
    shutil.copytree(SKELETON_DIR, tax)
    unsealed = tuple(f"{path}/" for path in unsealed_tax_paths())
    copied = []
    for path in tax.rglob("*"):
        relative = path.relative_to(root).as_posix()
        if path.is_file() and not relative.startswith(unsealed):
            copied.append(relative)
    return sorted(copied)


def _write_ignore_file(root: Path) -> None:
    """An empty `.taxignore`, unless the owner already keeps one."""
    path = root / IGNORE_FILE
    if not path.is_file():
        path.write_text("")


def _everything_but_tax(root: Path) -> list[str]:
    """What the first seal leaves out: every top-level entry other than
    `.tax/`, so the owner's files stay changes to classify."""
    others = [entry.name for entry in root.iterdir() if entry.name != TAX_DIR]
    return [*others, *unsealed_tax_paths()]


def skeleton_events(copied: list[str], now: datetime) -> list[LogEvent]:
    """The events of seal 1's log: every skeleton file added, at `now`
    in UTC, since the business has no timezone yet."""
    time = now.isoformat(sep=" ", timespec="seconds")
    fields = {"comment": SKELETON_COMMENT}
    return [
        LogEvent("file-added", time, {"path": path, **fields})
        for path in copied
    ]


async def init_business_dir(root: Path, now: datetime) -> SealStatus:
    """Make `root` a business directory: `.tax/` from the skeleton with
    the vault, its local authority and the env inside, `.taxignore`, the
    log that records the skeleton files as added, and seal 1 over
    `.tax/` with that authority. The owner's files in `root` are
    untouched and left out of the seal. If anything fails after the
    copy, `.tax/` is removed again so that nothing half made stays."""
    tax = tax_dir(root)
    if tax.exists():
        raise TaxError(f"{root} is already a business directory: {tax} exists")
    copied = await asyncio.to_thread(_copy_skeleton, root)
    try:
        await asyncio.to_thread(link_tool, env_dir(root))
        home = vault_home(root)
        await asyncio.to_thread(home.mkdir)
        created = await create_authority(
            home,
            LOCAL_AUTHORITY,
            AuthorityConfig(local_hmac.TYPE),
            [FileFromBytes(KEY_FILE, generate_hmac_key())],
        )
        await asyncio.to_thread(_write_ignore_file, root)
        await write_log(root, now.date(), skeleton_events(copied, now))
        return await create_seal(
            root, home, [created.authority], now, _everything_but_tax(root)
        )
    except (OSError, VaultError, TaxError) as error:
        await asyncio.to_thread(remove_tree, tax, root)
        raise TaxError(f"init {root}: {error}") from error
