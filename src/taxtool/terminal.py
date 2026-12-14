"""What every command prints through: segments and colour.

A command's output is segments, each a few lines under an optional bold
heading, with one blank line between segments and none before the first.
Colour follows `git status`: green for what is staged or complete, red
for what is not staged, failed or wrong, yellow for what is pending or
for a seal's title, and no colour for what is settled, such as an
abandoned proof. The decision to colour is made once, from `--color` and
the stream, and painting a text with colour off returns it unchanged, so
the commands pad and align plain text and paint it after.

A command whose output is the whole history prints through a pager when
stdout is a terminal, as git does, so the walk pauses while the owner
reads and ends when they quit.
"""

import os
import shlex
import subprocess
from collections.abc import Iterable, Iterator
from contextlib import contextmanager, suppress
from enum import Enum
from typing import IO

COLOR_CHOICES = ("auto", "always", "never")


class Ink(Enum):
    """The SGR codes to paint with."""

    GREEN = "32"
    YELLOW = "33"
    RED = "31"
    BOLD = "1"


def wants_colour(choice: str, stream: IO[str]) -> bool:
    """What `--color=CHOICE` means for `stream`: `always` and `never` as
    they say, `auto` when the stream is a terminal and `NO_COLOR` is
    unset or empty."""
    match choice:
        case "always":
            return True
        case "never":
            return False
    return stream.isatty() and not os.environ.get("NO_COLOR")


class Terminal:
    """The stream a command prints to and whether it paints."""

    def __init__(self, stream: IO[str], colour: bool) -> None:
        self.stream = stream
        self.colour = colour
        self._printed = False

    def paint(self, ink: Ink, text: str) -> str:
        """`text` in `ink`, or as given when colour is off."""
        if not self.colour:
            return text
        return f"\x1b[{ink.value}m{text}\x1b[0m"

    def segment(
        self,
        lines: Iterable[str],
        heading: str | None = None,
        heading_ink: Ink = Ink.BOLD,
    ) -> None:
        """Print one segment: the heading in its ink with the lines
        indented under it, or the lines alone, after a blank line unless
        it is the first segment. The stream is flushed, so a pager shows
        the segment as soon as it is printed."""
        if self._printed:
            self.stream.write("\n")
        self._printed = True
        indent = ""
        if heading is not None:
            self.stream.write(self.paint(heading_ink, heading) + "\n")
            indent = "  "
        for line in lines:
            self.stream.write(f"{indent}{line}\n")
        self.stream.flush()


DEFAULT_PAGER = "less -FRX"


def pager_command(no_pager: bool, stream: IO[str]) -> str | None:
    """The pager to print through, `$PAGER` or `less -FRX`, when the
    stream is a terminal and `--no-pager` was not given; None to print
    directly."""
    if no_pager or not stream.isatty():
        return None
    return os.environ.get("PAGER") or DEFAULT_PAGER


@contextmanager
def paged_terminal(
    stream: IO[str], colour: bool, pager: str | None
) -> Iterator[Terminal]:
    """A terminal on `stream`, or on the pager's input when `pager` is a
    command: a write into the full pipe waits for the pager to read, so
    a long walk pauses with it, and the pager quitting ends the block
    quietly, since what was not shown was not wanted. The pager is waited
    for at the end."""
    if pager is None:
        yield Terminal(stream, colour)
        return
    process = subprocess.Popen(
        shlex.split(pager), stdin=subprocess.PIPE, text=True
    )
    assert process.stdin is not None
    try:
        yield Terminal(process.stdin, colour)
    except BrokenPipeError:
        pass
    finally:
        with suppress(BrokenPipeError):
            process.stdin.close()
        process.wait()
