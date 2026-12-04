import argparse
import asyncio
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from taxtool import VERSION
from taxtool.business import (
    ENV_DIR,
    TAX_DIR,
    find_business_dir,
    init_business_dir,
    init_env,
)
from taxtool.check import Finding
from taxtool.errors import TaxError
from taxtool.law import check_law
from taxtool.master import check_master
from vault.errors import VaultError

# File hashing and copying run on this pool via asyncio.to_thread. The tool
# handles a few documents per session; two workers keep it light while one
# large file never blocks a second small one.
THREAD_POOL_SIZE = 2
CHECKS = ("master", "law")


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
        choices=CHECKS,
        metavar="WHAT",
        help=f"one of {', '.join(CHECKS)}; all of them when absent",
    )
    return parser


async def _findings(root: Path, name: str) -> list[Finding]:
    match name:
        case "master":
            return await check_master(root)
        case "law":
            return await check_law(root)
    raise ValueError(f"no check named {name!r}")


async def _check(what: str | None) -> int:
    root = find_business_dir(Path.cwd())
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
            await init_business_dir(args.dir)
            print(f"Created the business directory {args.dir}.")
            print(
                f"Fill in {args.dir / TAX_DIR}/master/, then `tax check "
                f"master`; `. {args.dir / TAX_DIR}/{ENV_DIR}/activate` puts "
                "`tax` on the PATH."
            )
        case "init-env":
            await init_env(args.dir)
            print(f"Rebuilt {args.dir / TAX_DIR}/{ENV_DIR}/.")
        case "check":
            return await _check(args.what)
    return 0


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
