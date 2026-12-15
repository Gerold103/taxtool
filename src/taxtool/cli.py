import argparse
import asyncio
import os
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
    init_env,
)
from taxtool.check import Finding, check_logs, check_seal, check_vault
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
from taxtool.history import (
    SealEntry,
    path_history,
    pending_history,
    walk_history,
)
from taxtool.init import init_business_dir
from taxtool.law import check_law
from taxtool.master import check_master
from taxtool.seal import (
    abandon_business_proof,
    complete_business_proofs,
    seal_business,
)
from taxtool.status import FileEvent, paths_of, read_status
from taxtool.terminal import (
    COLOR_CHOICES,
    Ink,
    Terminal,
    paged_terminal,
    pager_command,
    wants_colour,
)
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
)
from vault.scan import Changes
from vault.seal import Abandoned, Failed, ProofStatus

# File hashing and copying run on this pool via asyncio.to_thread. The tool
# handles a few documents per session; two workers keep it light while one
# large file never blocks a second small one.
THREAD_POOL_SIZE = 2
CHECKS = ("master", "law", "logs", "vault")


def _now() -> datetime:
    """The current UTC time to the second, as seals and events record it."""
    return datetime.now(UTC).replace(microsecond=0)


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
    parser.add_argument(
        "--color",
        choices=COLOR_CHOICES,
        default="auto",
        metavar="WHEN",
        help="auto (default), always or never; auto colours a terminal "
        "unless NO_COLOR is set",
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
    log = commands.add_parser(
        "log", help="the seals from the newest back, with what each recorded"
    )
    log.add_argument(
        "path",
        nargs="?",
        type=Path,
        metavar="PATH",
        help="only the seals at which PATH changed, appeared or went away",
    )
    log.add_argument(
        "--only-pending",
        action="store_true",
        help="only the seals with a pending proof",
    )
    log.add_argument(
        "--files",
        action="store_true",
        help="every path changed against the seal before",
    )
    log.add_argument(
        "--no-pager",
        action="store_true",
        help="print directly instead of through $PAGER",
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


def describe_proof(
    name: str, proof: ProofStatus | ProofPhase, terminal: Terminal
) -> str:
    """One authority with the state of its proof, as `ots pending`:
    complete in green, pending in yellow, failed in red, abandoned in no
    colour."""
    match proof:
        case Complete() | ProofPhase.COMPLETE:
            return terminal.paint(Ink.GREEN, f"{name} complete")
        case Pending() | ProofPhase.PENDING:
            return terminal.paint(Ink.YELLOW, f"{name} pending")
        case Abandoned():
            return f"{name} abandoned"
        case Failed(why=why):
            return terminal.paint(Ink.RED, f"{name} failed: {why}")


def describe_proofs(
    proofs: Mapping[str, ProofStatus | ProofPhase], terminal: Terminal
) -> str:
    """Every proof on one line, as `local complete, ots pending`."""
    return ", ".join(
        describe_proof(name, proof, terminal) for name, proof in proofs.items()
    )


def describe_path_change(event: FileEvent) -> str:
    """The vault's kind of change and the path, as `added    docs/a.pdf`."""
    match event:
        case FileAdded(path=path):
            return f"added    {path}"
        case FileChanged(path=path):
            return f"changed  {path}"
        case FileDeleted(path=path):
            return f"deleted  {path}"
        case FileMoved(from_path=from_path, to_path=to_path):
            return f"moved    {from_path} -> {to_path}"


_VERB_FOR_CHANGE = {
    FileAdded: "tax add",
    FileMoved: "tax add",
    FileChanged: "tax amend",
    FileDeleted: "tax rm",
}


def describe_change(event: FileEvent) -> str:
    """One owner's change as the status prints it: the path change and
    the verb that classifies it."""
    return f"{describe_path_change(event)}  ({_VERB_FOR_CHANGE[type(event)]})"


def _changed_paths(changes: Changes, only: str | None) -> list[str]:
    """Every changed path as `--files` prints it, added first, then
    changed, deleted and moved; with `only`, the lines about that path."""
    events: list[FileEvent] = [
        *(FileAdded(p) for p in sorted(changes.added)),
        *(FileChanged(p) for p in sorted(changes.changed)),
        *(FileDeleted(p) for p in sorted(changes.deleted)),
        *(
            FileMoved(old, new)
            for new, (old, _) in sorted(changes.moved.items())
        ),
    ]
    if only is not None:
        events = [e for e in events if only in paths_of(e)]
    return [describe_path_change(event) for event in events]


def describe_seal_entry(
    entry: SealEntry, files: bool, only: str | None, terminal: Terminal
) -> tuple[str, list[str]]:
    """One seal as `log` prints it: the title line, and under it three
    groups with a `---` line between them: a line per proof; the events
    of the log it covers, type and fields, with the vault's own events;
    and with `files` every changed path."""
    seal = entry.seal
    title = f"seal {seal.id}  {seal.record.time.isoformat(sep=' ')}"
    proofs = [
        describe_proof(name, proof, terminal)
        for name, proof in entry.proofs.items()
    ]
    events = []
    if not entry.logs:
        events.append("no log")
    for event in entry.events:
        fields = "  ".join(f"{k}: {v}" for k, v in event.fields.items())
        events.append(f"{event.type}  {fields}".rstrip())
    events.extend(describe_vault_event(e) for e in entry.authority_events)
    groups = [proofs, events]
    if files:
        groups.append(_changed_paths(entry.changes, only))
    lines: list[str] = []
    for group in groups:
        if group and lines:
            lines.append("---")
        lines.extend(group)
    return title, lines


def describe_vault_event(event: Event) -> str:
    match event:
        case AuthorityAdded(name=name):
            return f"authority {name} added"
        case AuthorityChanged(name=name):
            return f"authority {name} changed"
        case AuthorityRemoved(name=name):
            return f"authority {name} removed"
        case _:
            return describe_change(event)


async def _status(terminal: Terminal) -> int:
    """The segments of `tax status`, coloured as `git status` does: the
    staged in green, every other change in red."""
    status = await read_status(find_business_dir(Path.cwd()))
    record = status.newest.record
    seal = [
        f"Seal {record.id} of {record.time.isoformat(sep=' ')}: "
        f"{describe_proofs(status.proofs, terminal)}"
    ]
    if status.pending_seals:
        waiting = ", ".join(str(seal_id) for seal_id in status.pending_seals)
        seal.append(
            f"Pending proofs on seals {waiting}; tax seal complete asks."
        )
    terminal.segment(seal)
    if status.failure:
        terminal.segment(
            [
                *(
                    terminal.paint(Ink.RED, describe_change(event))
                    for event in status.failure
                ),
                "A log is written by tax seal alone. `tax reset --hard` "
                "returns to the seal; or delete a file no seal lists by hand.",
            ],
            heading=f"Failure state: {TAX_DIR}/{LOGS_DIR}/ differs from seal "
            f"{record.id} without a staged amendment",
        )
        return 1
    fresh = [item for item in status.stage.items if item not in status.stale]
    if fresh:
        terminal.segment(
            [terminal.paint(Ink.GREEN, str(item)) for item in fresh],
            heading="Staged",
        )
    if status.stale:
        terminal.segment(
            [terminal.paint(Ink.RED, str(stale)) for stale in status.stale],
            heading="Staged but changed since; stage again, or tax reset",
        )
    if status.unclassified:
        terminal.segment(
            [
                terminal.paint(Ink.RED, describe_change(event))
                for event in status.unclassified
            ],
            heading="Unclassified changes",
        )
    else:
        terminal.segment(["Nothing to classify."])
    if status.vault_events:
        terminal.segment(
            [describe_vault_event(event) for event in status.vault_events],
            heading="Vault",
        )
    return 0


async def _log(args: argparse.Namespace, terminal: Terminal) -> None:
    """Stream the seals through the pager, one segment per seal with its
    title in yellow, as git shows a commit."""
    root = find_business_dir(Path.cwd())
    only = None
    if args.only_pending:
        entries = pending_history(root)
    elif args.path is not None:
        [only] = relative_paths(root, [args.path])
        entries = path_history(root, only)
    else:
        entries = walk_history(root)
    files = args.files or only is not None
    pager = pager_command(args.no_pager, terminal.stream)
    with paged_terminal(terminal.stream, terminal.colour, pager) as paged:
        async for entry in entries:
            title, lines = describe_seal_entry(entry, files, only, paged)
            paged.segment(lines, heading=title, heading_ink=Ink.YELLOW)


async def _classify(args: argparse.Namespace, terminal: Terminal) -> None:
    """Stage what the verb says and print each staged item in green, as
    `status` shows the stage."""
    root = find_business_dir(Path.cwd())
    staged: Sequence[object]
    match args.command, args.kind:
        case "add", "file":
            paths = relative_paths(root, args.paths)
            staged = await stage_added_files(root, paths, args.comment)
        case "rm", "file":
            paths = relative_paths(root, args.paths)
            staged = await stage_deleted_files(root, paths, args.why)
        case "amend", "file":
            paths = relative_paths(root, args.paths)
            staged = await stage_amended_files(root, paths, args.why)
        case "amend", "log":
            [path] = relative_paths(root, [args.log])
            staged = [await stage_amended_log(root, path, args.why)]
    terminal.segment(
        terminal.paint(Ink.GREEN, f"Staged {item}") for item in staged
    )


async def _reset_hard(root: Path, terminal: Terminal) -> None:
    result = await reset_hard(root)
    lines = [
        f"Returned to seal {result.seal.id}.",
        *(f"Restored {path}" for path in result.restored),
        *(f"Deleted  {path}" for path in result.deleted),
    ]
    if not result.restored and not result.deleted:
        lines.append("Nothing the seal lists had changed.")
    terminal.segment(lines)


async def _reset(given: Sequence[Path], hard: bool, terminal: Terminal) -> None:
    root = find_business_dir(Path.cwd())
    if hard:
        if given:
            raise TaxError("reset --hard takes no paths: it is all or nothing")
        await _reset_hard(root, terminal)
        return
    if given:
        dropped = await reset_paths(root, relative_paths(root, given))
    else:
        everything = await reset_everything(root)
        if everything is None:
            terminal.segment(["Dropped the damaged stage."])
            return
        dropped = everything
    if dropped:
        terminal.segment(f"Dropped {item}" for item in dropped)
    else:
        terminal.segment(["Nothing was staged for that."])


async def _findings(root: Path, name: str) -> list[Finding]:
    match name:
        case "master":
            return await check_master(root)
        case "law":
            return await check_law(root)
        case "logs":
            return await check_logs(root)
        case "vault":
            return await check_vault(root)
    raise ValueError(f"no check named {name!r}")


def _report_findings(
    terminal: Terminal, name: str, findings: Sequence[Finding]
) -> bool:
    """One check's segment: its findings under its name, each with the
    place in red, or the one line that it found nothing. Whether it found
    anything."""
    if findings:
        terminal.segment(
            [f"{terminal.paint(Ink.RED, f.where)}: {f.what}" for f in findings],
            heading=name,
        )
    else:
        terminal.segment([f"{name}: no findings"])
    return bool(findings)


async def _check(
    what: str | None, seal_id: int | None, terminal: Terminal
) -> int:
    root = find_business_dir(Path.cwd())
    if what == "seal":
        if seal_id is None:
            raise TaxError("check seal needs the seal's id: tax check seal 3")
        findings = await check_seal(root, seal_id)
        return int(_report_findings(terminal, f"seal {seal_id}", findings))
    if seal_id is not None:
        raise TaxError("only check seal takes a seal id")
    chosen = CHECKS if what is None else (what,)
    failed = False
    for name in chosen:
        findings = await _findings(root, name)
        failed |= _report_findings(terminal, name, findings)
    return int(failed)


async def _run(args: argparse.Namespace, terminal: Terminal) -> int:
    match args.command:
        case "init":
            sealed = await init_business_dir(args.dir, _now())
            terminal.segment(
                [
                    f"Created the business directory {args.dir}.",
                    f"Seal {sealed.seal.id} covers {TAX_DIR}/: "
                    f"{describe_proofs(sealed.proofs, terminal)}.",
                    f"Fill in {args.dir / TAX_DIR}/master/, then `tax check "
                    f"master`; `. {args.dir / TAX_DIR}/{ENV_DIR}/activate` "
                    "puts `tax` on the PATH.",
                ]
            )
        case "init-env":
            await init_env(args.dir)
            terminal.segment([f"Rebuilt {args.dir / TAX_DIR}/{ENV_DIR}/."])
        case "check":
            return await _check(args.what, args.seal, terminal)
        case "status":
            return await _status(terminal)
        case "log":
            await _log(args, terminal)
        case "add" | "rm" | "amend":
            await _classify(args, terminal)
        case "reset":
            await _reset(args.paths, args.hard, terminal)
        case "seal":
            await _seal(args, terminal)
        case "authority":
            await _authority(args, terminal)
    return 0


async def _authority(args: argparse.Namespace, terminal: Terminal) -> None:
    root = find_business_dir(Path.cwd())
    match args.action:
        case "list":
            terminal.segment(
                describe_authority(configured)
                for configured in await list_authorities(root)
            )
        case "add":
            options = AuthorityOptions(
                args.url,
                None if args.chain is None else Path.cwd() / args.chain,
                args.calendar,
                args.explorer,
            )
            added = await add_authority(root, args.name, args.type, options)
            terminal.segment([f"Added {describe_authority(added)}"])
        case "enable" | "disable":
            changed = await set_authority_enabled(
                root, args.name, args.action == "enable"
            )
            terminal.segment([f"Now {describe_authority(changed)}"])
        case "rm":
            await remove_authority(root, args.name)
            terminal.segment(
                [f"Removed the authority {args.name}; its proofs stay."]
            )


async def _seal(args: argparse.Namespace, terminal: Terminal) -> None:
    root = find_business_dir(Path.cwd())
    now = _now()
    match args.action:
        case None:
            report = await seal_business(root, now)
            sealed = report.sealed
            proofs = describe_proofs(sealed.proofs, terminal)
            if report.log is None:
                wrote = "No events to record: the stage was empty."
            else:
                wrote = (
                    f"Wrote {report.log.relative_to(root)} with "
                    f"{report.events} events."
                )
            terminal.segment([f"Seal {sealed.seal.id}: {proofs}", wrote])
        case "complete":
            statuses = await complete_business_proofs(root, args.seal)
            if not statuses:
                terminal.segment(["No seal has a pending proof."])
            else:
                terminal.segment(
                    f"Seal {s.seal.id}: {describe_proofs(s.proofs, terminal)}"
                    for s in statuses
                )
        case "abandon":
            marker = await abandon_business_proof(
                root, args.seal, args.authority, now, args.why
            )
            terminal.segment(
                [
                    f"Abandoned the proof of seal {args.seal} by "
                    f"{args.authority}: {marker.why}"
                ]
            )


async def main(argv: list[str]) -> int:
    limit_thread_pool()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    terminal = Terminal(sys.stdout, wants_colour(args.color, sys.stdout))
    try:
        return await _run(args, terminal)
    except (TaxError, VaultError) as error:
        print(f"tax: {error}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        # The reader went away, as `head` does once it has its lines;
        # nothing is wrong. Stdout is pointed at nothing so that the
        # interpreter's final flush does not complain about the pipe.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
