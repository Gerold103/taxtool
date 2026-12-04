import argparse
import asyncio
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from taxtool import VERSION
from taxtool.business import (
    ENV_DIR,
    TAX_DIR,
    init_business_dir,
    init_env,
)
from taxtool.errors import TaxError
from vault.errors import VaultError

# File hashing and copying run on this pool via asyncio.to_thread. The tool
# handles a few documents per session; two workers keep it light while one
# large file never blocks a second small one.
THREAD_POOL_SIZE = 2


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
    return parser


async def _run(args: argparse.Namespace) -> None:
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


async def main(argv: list[str]) -> int:
    limit_thread_pool()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        await _run(args)
    except (TaxError, VaultError) as error:
        print(f"tax: {error}", file=sys.stderr)
        return 1
    return 0
