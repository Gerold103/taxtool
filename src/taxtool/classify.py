"""Classifying the changes since the last seal: the verbs that put a
plain file or a log edit on the stage, and `reset`, which takes items
off it.

Each verb reads the status, looks up the vault's kind of change for the
path and refuses every other kind with the verb that fits, so that what
is staged is what the directory shows. A file is hashed at staging, so
that a change after staging is noticed. All paths of one call are checked
before any is staged, so a call stages everything or nothing.
"""

import asyncio
import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from taxtool.business import LOGS_DIR, TAX_DIR, var_dir, vault_home
from taxtool.errors import TaxError
from taxtool.logs import event_problems, read_log_file
from taxtool.stage import (
    FileChange,
    Stage,
    StagedFile,
    StagedItem,
    StagedLog,
    load_stage,
    save_stage,
    stage_file,
)
from taxtool.status import (
    BusinessStatus,
    FileEvent,
    paths_of,
    read_status,
    refuse_failure_state,
)
from vault.errors import VaultError
from vault.events import FileAdded, FileChanged, FileDeleted, FileMoved
from vault.hashing import digest_file
from vault.removal import remove_file, remove_tree
from vault.seal import Seal, object_store

RESTORE_TEMP_FILE = "restore.tmp"


def _changes_by_path(events: Sequence[FileEvent]) -> dict[str, FileEvent]:
    by_path: dict[str, FileEvent] = {}
    for event in events:
        for path in paths_of(event):
            by_path[path] = event
    return by_path


def _check_reason(why: str) -> str:
    if not why.strip():
        raise TaxError("a reason is needed: --why TEXT")
    return why


def _check_paths(
    status: BusinessStatus, paths: Sequence[str]
) -> list[StagedItem]:
    """Refuse a path that is staged, unless its item is stale: those items
    the call replaces, and they are returned."""
    staged = {p: item for item in status.stage.items for p in item.paths()}
    replaced: list[StagedItem] = []
    seen: set[str] = set()
    for path in paths:
        if path in seen:
            raise TaxError(f"{path} is given twice")
        seen.add(path)
        item = staged.get(path)
        if item is None:
            continue
        if item not in status.stale:
            raise TaxError(f"{path} is already staged; tax reset {path} first")
        if item not in replaced:
            replaced.append(item)
    return replaced


def _unexpected(
    status: BusinessStatus, path: str, event: FileEvent | None
) -> TaxError:
    seal = status.newest.id
    match event:
        case FileAdded():
            return TaxError(f"{path} is added since seal {seal}: tax add file")
        case FileMoved(from_path=from_path):
            return TaxError(
                f"{path} is moved from {from_path} since seal {seal}: tax add "
                "file"
            )
        case FileChanged():
            return TaxError(
                f"{path} is changed since seal {seal}: tax amend file"
            )
        case FileDeleted():
            return TaxError(f"{path} is deleted since seal {seal}: tax rm file")
        case None:
            if any(path in item.paths() for item in status.stale):
                return TaxError(
                    f"{path} is not a change since seal {seal} any more; its "
                    f"staged item is stale, tax reset {path} drops it"
                )
            return TaxError(f"{path} is not a change since seal {seal}")


async def _stage_more(
    root: Path,
    status: BusinessStatus,
    items: Sequence[StagedItem],
    replaced: Sequence[StagedItem],
) -> None:
    kept = [item for item in status.stage.items if item not in replaced]
    await save_stage(root, Stage((*kept, *items)))


async def stage_added_files(
    root: Path, paths: Sequence[str], comment: str | None
) -> list[StagedFile]:
    """`tax add file`: plain files the vault reports as added, or as moved
    by their new path."""
    status = await read_status(root)
    refuse_failure_state(status)
    replaced = _check_paths(status, paths)
    changes = _changes_by_path(status.all_changes)
    staged: list[StagedFile] = []
    for path in paths:
        event = changes.get(path)
        match event:
            case FileAdded():
                digest = await digest_file(root / path)
                staged.append(
                    StagedFile(path, FileChange.ADDED, digest, comment=comment)
                )
            case FileMoved(from_path=from_path, to_path=to_path) if (
                to_path == path
            ):
                digest = await digest_file(root / path)
                staged.append(
                    StagedFile(
                        path, FileChange.MOVED, digest, from_path, comment
                    )
                )
            case _:
                raise _unexpected(status, path, event)
    await _stage_more(root, status, staged, replaced)
    return staged


async def stage_deleted_files(
    root: Path, paths: Sequence[str], why: str
) -> list[StagedFile]:
    """`tax rm file`: plain files the vault reports as deleted."""
    _check_reason(why)
    status = await read_status(root)
    refuse_failure_state(status)
    replaced = _check_paths(status, paths)
    changes = _changes_by_path(status.all_changes)
    staged: list[StagedFile] = []
    for path in paths:
        event = changes.get(path)
        if not isinstance(event, FileDeleted):
            raise _unexpected(status, path, event)
        staged.append(StagedFile(path, FileChange.DELETED, None, why=why))
    await _stage_more(root, status, staged, replaced)
    return staged


async def stage_amended_files(
    root: Path, paths: Sequence[str], why: str
) -> list[StagedFile]:
    """`tax amend file`: plain files the vault reports as changed."""
    _check_reason(why)
    for path in paths:
        if path.startswith(f"{TAX_DIR}/{LOGS_DIR}/"):
            raise TaxError(f"{path} is a log: tax amend log")
    status = await read_status(root)
    refuse_failure_state(status)
    replaced = _check_paths(status, paths)
    changes = _changes_by_path(status.all_changes)
    staged: list[StagedFile] = []
    for path in paths:
        event = changes.get(path)
        if not isinstance(event, FileChanged):
            raise _unexpected(status, path, event)
        digest = await digest_file(root / path)
        staged.append(StagedFile(path, FileChange.AMENDED, digest, why=why))
    await _stage_more(root, status, staged, replaced)
    return staged


async def _check_edited_log(root: Path, path: str) -> None:
    """The edited log, as it is on disk, is a log of well-formed events;
    the stage records its digest and `seal` refuses a staged file that
    changed since, so what passes here is what gets sealed, and no seal
    records an amendment `check logs` would find malformed."""
    try:
        events = await read_log_file(root, path)
    except TaxError as error:
        problems = [str(error)]
    else:
        problems = [
            f"{path}: event {index}: {what}"
            for index, event in enumerate(events, 1)
            for what in event_problems(event)
        ]
    if problems:
        problems.append("fix the log and stage it again")
        raise TaxError("\n".join(problems))


async def stage_amended_log(root: Path, path: str, why: str) -> StagedLog:
    """`tax amend log`: a log the last seal lists, edited in place, held
    to the rules of a log before it is staged. It is the way out of the
    failure state a changed log makes, so it does not refuse in that
    state; a log no seal lists cannot be amended."""
    _check_reason(why)
    if not path.startswith(f"{TAX_DIR}/{LOGS_DIR}/"):
        raise TaxError(f"{path} is not a log: tax amend file")
    status = await read_status(root)
    replaced = _check_paths(status, [path])
    event = _changes_by_path(status.all_changes).get(path)
    match event:
        case FileChanged():
            pass
        case FileAdded():
            raise TaxError(
                f"{path} is a log no seal lists, not an edit: delete it, or "
                "tax reset --hard"
            )
        case FileDeleted() | FileMoved():
            raise TaxError(
                f"{path} is gone from where seal {status.newest.id} lists "
                "it: a log is never removed; tax reset --hard restores it"
            )
        case None:
            raise TaxError(
                f"{path} is not a log changed since seal {status.newest.id}"
            )
    await _check_edited_log(root, path)
    staged = StagedLog(path, await digest_file(root / path), why)
    await _stage_more(root, status, [staged], replaced)
    return staged


async def reset_paths(root: Path, paths: Sequence[str]) -> list[StagedItem]:
    """`tax reset PATH...`: take the items for these paths off the stage,
    a move by either of its paths; the items taken off. A path that is
    not staged has nothing to take off and is passed over, as git does."""
    stage = await load_stage(root)
    by_path = {p: item for item in stage.items for p in item.paths()}
    dropped: list[StagedItem] = []
    for path in paths:
        item = by_path.get(path)
        if item is not None and item not in dropped:
            dropped.append(item)
    kept = tuple(item for item in stage.items if item not in dropped)
    await save_stage(root, Stage(kept))
    return dropped


async def reset_everything(root: Path) -> list[StagedItem] | None:
    """`tax reset` without paths: remove the stage file, whatever it holds;
    the items taken off, or None when the file was damaged and they could
    not be read."""
    try:
        stage = await load_stage(root)
    except TaxError:
        stage = None
    file = stage_file(root)
    if file.is_file():
        await asyncio.to_thread(remove_file, file, var_dir(root))
    return None if stage is None else list(stage.items)


@dataclass(frozen=True)
class HardReset:
    """What `tax reset --hard` did: the seal returned to, the paths put
    back to the bytes its tree lists, and the paths deleted."""

    seal: Seal
    restored: list[str]
    deleted: list[str]


def _restore_file(root: Path, path: str, data: bytes) -> None:
    var = var_dir(root)
    var.mkdir(parents=True, exist_ok=True)
    temporary = var / RESTORE_TEMP_FILE
    temporary.write_bytes(data)
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    os.replace(temporary, target)


def _remove_var(root: Path) -> None:
    var = var_dir(root)
    if var.is_dir():
        remove_tree(var, root)


async def reset_hard(root: Path) -> HardReset:
    """`tax reset --hard`: every file the newest seal lists is put back to
    the bytes the store holds for it, a log no seal lists is deleted, and
    `.tax/var/` goes with the stage. Owner's files the seal does not list
    stay and become changes to classify. A listed file whose bytes
    neither the store nor the file holds is reported after everything
    else was restored."""
    status = await read_status(root)
    store = object_store(vault_home(root))
    listed = (await status.newest.with_tree(store)).manifest.files
    logs = f"{TAX_DIR}/{LOGS_DIR}/"
    restored: list[str] = []
    deleted: list[str] = []
    lost: list[str] = []
    for event in status.all_changes:
        match event:
            case FileAdded(path=path):
                if path.startswith(logs):
                    await asyncio.to_thread(remove_file, root / path, root)
                    deleted.append(path)
                continue
            case FileChanged(path=path) | FileDeleted(path=path):
                pass
            case FileMoved(from_path=path):
                pass
        try:
            data = await store.get(listed[path], root / path)
        except VaultError as error:
            lost.append(f"{path}: {error}")
            continue
        await asyncio.to_thread(_restore_file, root, path, data)
        restored.append(path)
    if lost:
        raise TaxError(
            "not everything could be restored to seal "
            f"{status.newest.id}:\n" + "\n".join(lost)
        )
    await asyncio.to_thread(_remove_var, root)
    return HardReset(status.newest, restored, deleted)
