import io
from typing import TextIO

import pytest

from taxtool.terminal import Ink, Terminal, wants_colour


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


def test_a_heading_is_bold() -> None:
    out = io.StringIO()
    Terminal(out, colour=True).segment(["a"], heading="Staged")
    assert out.getvalue() == "\x1b[1mStaged\x1b[0m\n  a\n"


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
