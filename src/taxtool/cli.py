import argparse
import asyncio
import sys
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from taxtool import VERSION
from taxtool.authority import (
    OPTIONS_BY_TYPE,
    AuthorityOptions,
    add_authority,
    describe_authority,
    list_authorities,
    remove_authority,
    set_authority_enabled,
)
from taxtool.business import (
    ENV_DIR,
    LOGS_DIR,
    TAX_DIR,
    find_business_dir,
    init_business_dir,
    init_env,
)
from taxtool.check import Finding, check_seal, check_vault
from taxtool.classify import (
    reset_everything,
    reset_hard,
    reset_paths,
    stage_added_files,
    stage_amended_files,
    stage_amended_log,
    stage_deleted_files,
)
from taxtool.errors import TaxError
from taxtool.law import check_law
from taxtool.master import check_master
from taxtool.seal import (
    abandon_business_proof,
    complete_business_proofs,
    seal_business,
)
from taxtool.status import FileEvent, read_status
from vault.authorities import Complete, Pending, ProofPhase
from vault.errors import VaultError
from vault.events import (
    AuthorityAdded,
    AuthorityChanged,
    AuthorityRemoved,
    Event,
    FileAdded,
    FileChanged,
    FileDeleted,
    FileMoved,
    ProofAbandoned,
    ProofCompleted,
    ProofTampered,
    SealAdded,
    SealRemoved,
    SealTampered,
)
from vault.seal import Abandoned, Failed, ProofStatus

# File hashing and copying run on this pool via asyncio.to_thread. The tool
# handles a few documents per session; two workers keep it light while one
# large file never blocks a second small one.
THREAD_POOL_SIZE = 2
CHECKS = ("master", "law", "vault")


def limit_thread_pool() -> None:
    """Replace the loop's default executor with a two-thread pool."""
    pool = ThreadPoolExecutor(
        max_workers=THREAD_POOL_SIZE, thread_name_prefix="taxtool-io"
    )
    asyncio.get_running_loop().set_default_executor(pool)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tax", description="Local, sealed bookkeeping."
    )
    parser.add_argument(
        "--version", action="version", version=f"taxtool {VERSION}"
    )
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    init = commands.add_parser(
        "init", help="create a business directory to fill in"
    )
    init.add_argument("dir", type=Path, metavar="DIR")
    env = commands.add_parser(
        "init-env", help=f"rebuild {TAX_DIR}/{ENV_DIR}/ of a business directory"
    )
    env.add_argument("dir", type=Path, metavar="DIR")
    check = commands.add_parser(
        "check", help="report what is wrong in the business directory"
    )
    check.add_argument(
        "what",
        nargs="?",
        choices=(*CHECKS, "seal"),
        metavar="WHAT",
        help=f"one of {', '.join(CHECKS)}, all of them when absent, or "
        "seal SEAL for one seal",
    )
    check.add_argument("seal", nargs="?", type=int, metavar="SEAL")
    commands.add_parser(
        "status", help="what changed since the last seal and what it needs"
    )
    add = commands.add_parser("add", help="stage something added")
    add_kinds = add.add_subparsers(dest="kind", metavar="KIND", required=True)
    add_file = add_kinds.add_parser(
        "file", help="a plain file the vault reports as added or moved"
    )
    add_file.add_argument("paths", nargs="+", type=Path, metavar="PATH")
    add_file.add_argument("--comment", metavar="TEXT")
    rm = commands.add_parser("rm", help="stage a removal")
    rm_kinds = rm.add_subparsers(dest="kind", metavar="KIND", required=True)
    rm_file = rm_kinds.add_parser(
        "file", help="a plain file the vault reports as deleted"
    )
    rm_file.add_argument("paths", nargs="+", type=Path, metavar="PATH")
    rm_file.add_argument("--why", required=True, metavar="TEXT")
    amend = commands.add_parser(
        "amend", help="stage a change to what an earlier seal fixed"
    )
    amend_kinds = amend.add_subparsers(
        dest="kind", metavar="KIND", required=True
    )
    amend_file = amend_kinds.add_parser(
        "file", help="a plain file the vault reports as changed"
    )
    amend_file.add_argument("paths", nargs="+", type=Path, metavar="PATH")
    amend_file.add_argument("--why", required=True, metavar="TEXT")
    amend_log = amend_kinds.add_parser(
        "log", help=f"a log under {TAX_DIR}/{LOGS_DIR}/ edited in place"
    )
    amend_log.add_argument("log", type=Path, metavar="LOG")
    amend_log.add_argument("--why", required=True, metavar="TEXT")
    reset = commands.add_parser(
        "reset", help="take classifications off the stage; files stay"
    )
    reset.add_argument("paths", nargs="*", type=Path, metavar="PATH")
    reset.add_argument(
        "--hard",
        action="store_true",
        help="return the directory to the last seal instead",
    )
    seal = commands.add_parser(
        "seal", help="turn the stage into a log and seal everything"
    )
    seal_actions = seal.add_subparsers(dest="action", metavar="ACTION")
    complete = seal_actions.add_parser(
        "complete", help="ask the authorities to finish pending proofs"
    )
    complete.add_argument("seal", nargs="?", type=int, metavar="SEAL")
    abandon = seal_actions.add_parser("abandon", help="give up one proof")
    abandon.add_argument("seal", type=int, metavar="SEAL")
    abandon.add_argument("authority", metavar="AUTHORITY")
    abandon.add_argument("--why", required=True, metavar="TEXT")
    authority = commands.add_parser(
        "authority", help="the authorities that sign the seals"
    )
    actions = authority.add_subparsers(
        dest="action", metavar="ACTION", required=True
    )
    actions.add_parser("list", help="every authority with its settings")
    add_authority = actions.add_parser("add", help="a new authority")
    add_authority.add_argument("name", metavar="NAME")
    add_authority.add_argument(
        "--type", required=True, choices=sorted(OPTIONS_BY_TYPE), metavar="TYPE"
    )
    add_authority.add_argument("--url", metavar="URL", help="rfc3161")
    add_authority.add_argument(
        "--chain", type=Path, metavar="FILE", help="rfc3161: certificate chain"
    )
    add_authority.add_argument(
        "--calendar", metavar="URL", help="opentimestamps"
    )
    add_authority.add_argument(
        "--explorer", metavar="URL", help="opentimestamps: block headers"
    )
    for action, help_text in (
        ("enable", "ask this authority at the next seals"),
        ("disable", "stop asking this authority; its proofs stay"),
        ("rm", "delete the directory; its proofs stay verifiable"),
    ):
        actions.add_parser(action, help=help_text).add_argument(
            "name", metavar="NAME"
        )
    return parser


def relative_paths(root: Path, given: Sequence[Path]) -> list[str]:
    """The paths the owner gave, relative to the current directory as to
    git, as the data root sees them."""
    paths = []
    for path in given:
        full = (Path.cwd() / path).resolve()
        try:
            paths.append(full.relative_to(root.resolve()).as_posix())
        except ValueError:
            raise TaxError(
                f"{path} is outside the business directory {root}"
            ) from None
    return paths


def describe_proofs(proofs: Mapping[str, ProofStatus | ProofPhase]) -> str:
    """Each authority with the state of its proof, as `local complete,
    ots pending`."""
    words = []
    for name, proof in proofs.items():
        match proof:
            case Complete() | ProofPhase.COMPLETE:
                words.append(f"{name} complete")
            case Pending() | ProofPhase.PENDING:
                words.append(f"{name} pending")
            case Abandoned():
                words.append(f"{name} abandoned")
            case Failed(why=why):
                words.append(f"{name} failed: {why}")
    return ", ".join(words)


def describe_change(event: FileEvent) -> str:
    """One owner's change as the status prints it: the vault's kind of
    change, the path, and the verb that classifies it."""
    match event:
        case FileAdded(path=path):
            return f"added    {path}  (tax add)"
        case FileChanged(path=path):
            return f"changed  {path}  (tax amend)"
        case FileDeleted(path=path):
            return f"deleted  {path}  (tax rm)"
        case FileMoved(from_path=from_path, to_path=to_path):
            return f"moved    {from_path} -> {to_path}  (tax add)"


def describe_vault_event(event: Event) -> str:
    match event:
        case ProofCompleted(seal=seal, authority=authority):
            return f"proof of seal {seal} by {authority} completed"
        case ProofAbandoned(seal=seal, authority=authority):
            return f"proof of seal {seal} by {authority} abandoned"
        case ProofTampered(seal=seal, authority=authority, path=path):
            return f"proof of seal {seal} by {authority} tampered: {path}"
        case SealAdded(seal=seal):
            return f"seal {seal} added"
        case SealRemoved(seal=seal):
            return f"seal {seal} removed"
        case SealTampered(seal=seal):
            return f"seal {seal} tampered"
        case AuthorityAdded(name=name):
            return f"authority {name} added"
        case AuthorityChanged(name=name):
            return f"authority {name} changed"
        case AuthorityRemoved(name=name):
            return f"authority {name} removed"
        case _:
            return describe_change(event)


async def _status() -> int:
    status = await read_status(find_business_dir(Path.cwd()))
    record = status.newest.record
    print(
        f"Seal {record.id} of {record.time.isoformat(sep=' ')}: "
        f"{describe_proofs(status.proofs)}"
    )
    if status.failure:
        print(
            f"Failure state: {TAX_DIR}/{LOGS_DIR}/ differs from seal "
            f"{record.id} without a staged amendment:"
        )
        for event in status.failure:
            print(f"  {describe_change(event)}")
        print(
            "A log is written by tax seal alone. `tax reset --hard` returns "
            "to the seal; or delete a file no seal lists by hand."
        )
        return 1
    fresh = [item for item in status.stage.items if item not in status.stale]
    if fresh:
        print("Staged:")
        for item in fresh:
            print(f"  {item}")
    if status.stale:
        print("Staged but changed since; stage again, or tax reset:")
        for stale in status.stale:
            print(f"  {stale}")
    if status.unclassified:
        print("Unclassified changes:")
        for event in status.unclassified:
            print(f"  {describe_change(event)}")
    else:
        print("Nothing to classify.")
    for vault_event in status.vault_events:
        print(f"Vault: {describe_vault_event(vault_event)}")
    return 0


async def _classify(args: argparse.Namespace) -> None:
    root = find_business_dir(Path.cwd())
    match args.command, args.kind:
        case "add", "file":
            paths = relative_paths(root, args.paths)
            for staged in await stage_added_files(root, paths, args.comment):
                print(f"Staged {staged}")
        case "rm", "file":
            paths = relative_paths(root, args.paths)
            for staged in await stage_deleted_files(root, paths, args.why):
                print(f"Staged {staged}")
        case "amend", "file":
            paths = relative_paths(root, args.paths)
            for staged in await stage_amended_files(root, paths, args.why):
                print(f"Staged {staged}")
        case "amend", "log":
            [path] = relative_paths(root, [args.log])
            log = await stage_amended_log(root, path, args.why)
            print(f"Staged {log}")


async def _reset_hard(root: Path) -> None:
    result = await reset_hard(root)
    print(f"Returned to seal {result.seal.id}.")
    for path in result.restored:
        print(f"Restored {path}")
    for path in result.deleted:
        print(f"Deleted  {path}")
    if not result.restored and not result.deleted:
        print("Nothing the seal lists had changed.")


async def _reset(given: Sequence[Path], hard: bool) -> None:
    root = find_business_dir(Path.cwd())
    if hard:
        if given:
            raise TaxError("reset --hard takes no paths: it is all or nothing")
        await _reset_hard(root)
        return
    if given:
        dropped = await reset_paths(root, relative_paths(root, given))
    else:
        everything = await reset_everything(root)
        if everything is None:
            print("Dropped the damaged stage.")
            return
        dropped = everything
    for item in dropped:
        print(f"Dropped {item}")
    if not dropped:
        print("Nothing was staged for that.")


async def _findings(root: Path, name: str) -> list[Finding]:
    match name:
        case "master":
            return await check_master(root)
        case "law":
            return await check_law(root)
        case "vault":
            return await check_vault(root)
    raise ValueError(f"no check named {name!r}")


async def _check(what: str | None, seal_id: int | None) -> int:
    root = find_business_dir(Path.cwd())
    if what == "seal":
        if seal_id is None:
            raise TaxError("check seal needs the seal's id: tax check seal 3")
        findings = await check_seal(root, seal_id)
        for finding in findings:
            print(finding)
        if not findings:
            print(f"seal {seal_id}: no findings")
        return 1 if findings else 0
    if seal_id is not None:
        raise TaxError("only check seal takes a seal id")
    chosen = CHECKS if what is None else (what,)
    failed = 0
    for name in chosen:
        findings = await _findings(root, name)
        for finding in findings:
            print(finding)
        if findings:
            failed += 1
        else:
            print(f"{name}: no findings")
    return 1 if failed else 0


async def _run(args: argparse.Namespace) -> int:
    match args.command:
        case "init":
            sealed = await init_business_dir(args.dir, datetime.now(UTC))
            print(f"Created the business directory {args.dir}.")
            print(
                f"Seal {sealed.seal.id} covers {TAX_DIR}/: "
                f"{describe_proofs(sealed.proofs)}."
            )
            print(
                f"Fill in {args.dir / TAX_DIR}/master/, then `tax check "
                f"master`; `. {args.dir / TAX_DIR}/{ENV_DIR}/activate` puts "
                "`tax` on the PATH."
            )
        case "init-env":
            await init_env(args.dir)
            print(f"Rebuilt {args.dir / TAX_DIR}/{ENV_DIR}/.")
        case "check":
            return await _check(args.what, args.seal)
        case "status":
            return await _status()
        case "add" | "rm" | "amend":
            await _classify(args)
        case "reset":
            await _reset(args.paths, args.hard)
        case "seal":
            await _seal(args)
        case "authority":
            await _authority(args)
    return 0


async def _authority(args: argparse.Namespace) -> None:
    root = find_business_dir(Path.cwd())
    match args.action:
        case "list":
            for configured in await list_authorities(root):
                print(describe_authority(configured))
        case "add":
            options = AuthorityOptions(
                args.url,
                None if args.chain is None else Path.cwd() / args.chain,
                args.calendar,
                args.explorer,
            )
            added = await add_authority(root, args.name, args.type, options)
            print(f"Added {describe_authority(added)}")
        case "enable" | "disable":
            changed = await set_authority_enabled(
                root, args.name, args.action == "enable"
            )
            print(f"Now {describe_authority(changed)}")
        case "rm":
            await remove_authority(root, args.name)
            print(f"Removed the authority {args.name}; its proofs stay.")


async def _seal(args: argparse.Namespace) -> None:
    root = find_business_dir(Path.cwd())
    now = datetime.now(UTC)
    match args.action:
        case None:
            report = await seal_business(root, now)
            sealed = report.sealed
            print(f"Seal {sealed.seal.id}: {describe_proofs(sealed.proofs)}")
            if report.log is None:
                print("No events to record: the stage was empty.")
            else:
                print(
                    f"Wrote {report.log.relative_to(root)} with "
                    f"{report.events} events."
                )
        case "complete":
            for status in await complete_business_proofs(root, args.seal):
                proofs = describe_proofs(status.proofs)
                print(f"Seal {status.seal.id}: {proofs}")
        case "abandon":
            marker = await abandon_business_proof(
                root, args.seal, args.authority, now, args.why
            )
            print(
                f"Abandoned the proof of seal {args.seal} by {args.authority}: "
                f"{marker.why}"
            )


async def main(argv: list[str]) -> int:
    limit_thread_pool()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        return await _run(args)
    except (TaxError, VaultError) as error:
        print(f"tax: {error}", file=sys.stderr)
        return 1
