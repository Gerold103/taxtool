"""Sealing the business directory: the stage becomes the events of one
log file, and the vault seals everything.

`seal_business` refuses in the failure state, while any change is
unclassified and while any staged file changed since staging, so that
nothing is sealed unexplained. It writes the log for the local day of the
seal, which needs the business's time zone from the master files, asks
the vault to seal with the enabled authorities, and empties the stage
only after the seal succeeded. A seal that fails takes its log back to
`.tax/var/`, so the stage can be sealed again as it is. Completing and
abandoning proofs are the vault's, with the configured authorities.
"""

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from taxtool.business import unsealed_paths, vault_home
from taxtool.errors import TaxError
from taxtool.logs import withdraw_log, write_log
from taxtool.master import load_master
from taxtool.stage import Stage, save_stage
from taxtool.status import paths_of, read_status, refuse_failure_state
from vault.authorities import Authority
from vault.authorities.config import collect_authorities
from vault.errors import VaultError
from vault.proofs import abandon_proof, complete_proofs
from vault.seal import Abandoned, SealStatus, create_seal


@dataclass(frozen=True)
class SealReport:
    """What `tax seal` did: the seal with its proofs, the log it wrote,
    None when nothing was staged, and how many events the log holds."""

    sealed: SealStatus
    log: Path | None
    events: int


async def _configured_authorities(root: Path) -> list[Authority]:
    configured = await collect_authorities(vault_home(root))
    return [c.authority for c in configured]


async def _enabled_authorities(root: Path) -> list[Authority]:
    configured = await collect_authorities(vault_home(root))
    enabled = [c.authority for c in configured if c.config.enabled]
    if not enabled:
        raise TaxError(
            "no authority is enabled: tax authority add, or tax authority "
            "enable NAME"
        )
    return enabled


async def seal_business(root: Path, now: datetime) -> SealReport:
    """Turn the stage into a log and seal the business directory at
    `now`, a timezone-aware moment."""
    status = await read_status(root)
    refuse_failure_state(status)
    if status.unclassified:
        listed = ", ".join(p for e in status.unclassified for p in paths_of(e))
        raise TaxError(
            f"unclassified changes: {listed}; tax add, tax amend or tax rm "
            "classifies them, and nothing is sealed unexplained"
        )
    if status.stale:
        listed = ", ".join(p for item in status.stale for p in item.paths())
        raise TaxError(
            f"staged but changed since: {listed}; stage them again, or tax "
            "reset"
        )
    enabled = await _enabled_authorities(root)
    log = None
    events = []
    if not status.stage.is_empty():
        master = await load_master(root)
        local = now.astimezone(master.business.timezone)
        time = local.isoformat(sep=" ", timespec="seconds")
        events = [e for item in status.stage.items for e in item.events(time)]
        log = await write_log(root, local.date(), events)
    try:
        sealed = await create_seal(
            root, vault_home(root), enabled, now, await unsealed_paths(root)
        )
    except VaultError:
        if log is not None:
            await withdraw_log(root, log)
        raise
    await save_stage(root, Stage())
    return SealReport(sealed, log, len(events))


async def complete_business_proofs(
    root: Path, seal_id: int | None
) -> list[SealStatus]:
    """`tax seal complete`: ask the configured authorities to finish the
    pending proofs of one seal, or of every seal."""
    return await complete_proofs(
        vault_home(root), await _configured_authorities(root), seal_id
    )


async def abandon_business_proof(
    root: Path, seal_id: int, authority: str, now: datetime, why: str
) -> Abandoned:
    """`tax seal abandon`: give up one proof by writing its marker."""
    if not why.strip():
        raise TaxError("a reason is needed: --why TEXT")
    return await abandon_proof(
        root, vault_home(root), seal_id, authority, now, why
    )
