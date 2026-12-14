import io
import sys
from pathlib import Path
from typing import TextIO

import pytest

from taxtool.terminal import (
    DEFAULT_PAGER,
    Ink,
    Terminal,
    paged_terminal,
    pager_command,
    wants_colour,
)


class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_segments_are_separated_by_one_blank_line() -> None:
    out = io.StringIO()
    terminal = Terminal(out, colour=False)
    terminal.segment(["Seal 3: local complete"])
    terminal.segment(["docs/a.pdf", "docs/b.pdf"], heading="Staged")
    terminal.segment(["Nothing to classify."])
    assert out.getvalue() == (
        "Seal 3: local complete\n"
        "\n"
        "Staged\n"
        "  docs/a.pdf\n"
        "  docs/b.pdf\n"
        "\n"
        "Nothing to classify.\n"
    )


def test_paint_wraps_in_the_code_only_with_colour_on() -> None:
    assert Terminal(io.StringIO(), colour=False).paint(Ink.RED, "x") == "x"
    painted = Terminal(io.StringIO(), colour=True).paint(Ink.GREEN, "x")
    assert painted == "\x1b[32mx\x1b[0m"


def test_a_heading_is_bold_unless_given_another_ink() -> None:
    out = io.StringIO()
    terminal = Terminal(out, colour=True)
    terminal.segment(["a"], heading="Staged")
    terminal.segment(["b"], heading="seal 3", heading_ink=Ink.YELLOW)
    assert out.getvalue() == (
        "\x1b[1mStaged\x1b[0m\n  a\n\n\x1b[33mseal 3\x1b[0m\n  b\n"
    )


def test_the_pager_is_for_a_terminal_without_no_pager(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PAGER", raising=False)
    assert pager_command(no_pager=False, stream=io.StringIO()) is None
    assert pager_command(no_pager=True, stream=_Tty()) is None
    assert pager_command(no_pager=False, stream=_Tty()) == DEFAULT_PAGER
    monkeypatch.setenv("PAGER", "more")
    assert pager_command(no_pager=False, stream=_Tty()) == "more"


def test_the_pager_gets_the_segments_and_its_quitting_ends_them(
    tmp_path: Path,
) -> None:
    pager = tmp_path / "pager.py"
    received = tmp_path / "received.txt"
    pager.write_text(
        "import pathlib, sys\n"
        "pathlib.Path(sys.argv[1]).write_text(sys.stdin.read())\n"
    )
    with paged_terminal(
        io.StringIO(), False, f"{sys.executable} {pager} {received}"
    ) as terminal:
        terminal.segment(["a"])
        terminal.segment(["b"], heading="h")
    assert received.read_text() == "a\n\nh\n  b\n"

    quitter = tmp_path / "quitter.py"
    quitter.write_text("import sys\nsys.stdin.readline()\n")
    printed = 0
    with paged_terminal(
        io.StringIO(), False, f"{sys.executable} {quitter}"
    ) as terminal:
        for printed in range(1, 100_001):
            terminal.segment([f"line {printed}"])
    assert 0 < printed < 100_000


@pytest.mark.parametrize(
    ("choice", "stream", "no_color", "expected"),
    [
        ("auto", _Tty(), None, True),
        ("auto", _Tty(), "", True),
        ("auto", _Tty(), "1", False),
        ("auto", io.StringIO(), None, False),
        ("always", io.StringIO(), "1", True),
        ("never", _Tty(), None, False),
    ],
)
def test_colour_follows_the_choice_the_stream_and_no_color(
    monkeypatch: pytest.MonkeyPatch,
    choice: str,
    stream: TextIO,
    no_color: str | None,
    expected: bool,
) -> None:
    if no_color is None:
        monkeypatch.delenv("NO_COLOR", raising=False)
    else:
        monkeypatch.setenv("NO_COLOR", no_color)
    assert wants_colour(choice, stream) is expected
