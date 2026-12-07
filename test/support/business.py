"""Sealing a business directory in tests, with the authorities it has,
over everything a seal of the business directory covers."""

from datetime import datetime
from pathlib import Path

from taxtool.business import unsealed_paths, vault_home
from vault.authorities.config import collect_authorities
from vault.seal import create_seal


async def seal_everything(root: Path, now: datetime) -> int:
    """A seal over the whole directory with its configured authorities;
    the seal's id."""
    configured = await collect_authorities(vault_home(root))
    status = await create_seal(
        root,
        vault_home(root),
        [c.authority for c in configured],
        now,
        await unsealed_paths(root),
    )
    return status.seal.id
