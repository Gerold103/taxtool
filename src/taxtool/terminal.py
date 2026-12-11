"""What every command prints through: segments and colour.

A command's output is segments, each a few lines under an optional bold
heading, with one blank line between segments and none before the first.
Colour follows `git status`: green for what is staged or complete, red
for what is not staged, failed or wrong, yellow for what is pending or
for a seal's title, and no colour for what is settled, such as an
abandoned proof. The decision to colour is made once, from `--color` and
the stream, and painting a text with colour off returns it unchanged, so
the commands pad and align plain text and paint it after.
"""

import os
from collections.abc import Iterable
from enum import Enum
from typing import TextIO

COLOR_CHOICES = ("auto", "always", "never")


class Ink(Enum):
    """The SGR codes to paint with."""

    GREEN = "32"
    YELLOW = "33"
    RED = "31"
    BOLD = "1"


def wants_colour(choice: str, stream: TextIO) -> bool:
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

    def __init__(self, stream: TextIO, colour: bool) -> None:
        self.stream = stream
        self.colour = colour
        self._printed = False

    def paint(self, ink: Ink, text: str) -> str:
        """`text` in `ink`, or as given when colour is off."""
        if not self.colour:
            return text
        return f"\x1b[{ink.value}m{text}\x1b[0m"

    def segment(self, lines: Iterable[str], heading: str | None = None) -> None:
        """Print one segment: the heading in bold with the lines indented
        under it, or the lines alone, after a blank line unless it is the
        first segment."""
        if self._printed:
            self.stream.write("\n")
        self._printed = True
        indent = ""
        if heading is not None:
            self.stream.write(self.paint(Ink.BOLD, heading) + "\n")
            indent = "  "
        for line in lines:
            self.stream.write(f"{indent}{line}\n")
