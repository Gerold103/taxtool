import re
from pathlib import PurePosixPath
from typing import get_args

import pytest

from vault.errors import VaultError
from vault.events import (
    AuthorityAdded,
    AuthorityChanged,
    AuthorityRemoved,
    ChangeKind,
    Event,
    FileAdded,
    FileChanged,
    FileDeleted,
    FileMoved,
    LazyPattern,
    check_home,
    classify_changes,
)
from vault.hashing import digest_bytes
from vault.manifest import Manifest
from vault.scan import Changes

HOME = PurePosixPath(".app/.vault")
SEAL = ".app/.vault/seals/000003/seal.yaml"
PROOF = ".app/.vault/seals/000003/proof/ots/root.ots"
CONFIG = ".app/.vault/authorities/tsa/authority.yaml"
CHAIN = ".app/.vault/authorities/tsa/chain.pem"
OTHER_CHAIN = ".app/.vault/authorities/tsa2/chain.pem"
A = digest_bytes(b"a")
B = digest_bytes(b"b")

NOTHING = Manifest()
TSA_SEALED = Manifest({CONFIG: A, CHAIN: B})
FILE_EVENTS = {FileAdded, FileChanged, FileDeleted, FileMoved}
AUTHORITY_EVENTS = {AuthorityAdded, AuthorityChanged, AuthorityRemoved}


def one(kind: ChangeKind, path: str) -> Changes:
    match kind:
        case ChangeKind.ADDED:
            return Changes({path: A}, {}, {}, {})
        case ChangeKind.CHANGED:
            return Changes({}, {path: (A, B)}, {}, {})
        case ChangeKind.DELETED:
            return Changes({}, {}, {path: A}, {})


def one_move(old_path: str, new_path: str) -> Changes:
    return Changes({}, {}, {}, {new_path: (old_path, A)})


def test_the_events_are_the_file_and_the_authority_ones() -> None:
    assert set(get_args(Event.__value__)) == FILE_EVENTS | AUTHORITY_EVENTS


@pytest.mark.parametrize(
    ("kind", "path", "expected"),
    [
        (ChangeKind.ADDED, "docs/x.pdf", FileAdded("docs/x.pdf")),
        (ChangeKind.CHANGED, "config.yaml", FileChanged("config.yaml")),
        (ChangeKind.DELETED, "docs/x.pdf", FileDeleted("docs/x.pdf")),
    ],
)
def test_one_change_gives_its_event(
    kind: ChangeKind, path: str, expected: Event
) -> None:
    assert classify_changes(one(kind, path), NOTHING, HOME) == [expected]


@pytest.mark.parametrize(
    "path",
    [
        ".app/.vault/authorities.yaml",
        ".app/.vault/authorities/notes.txt",
        SEAL,
        PROOF,
        ".app/.vault/seals/000003/notes.txt",
    ],
)
@pytest.mark.parametrize("kind", list(ChangeKind))
def test_other_vault_files_are_file_events(kind: ChangeKind, path: str) -> None:
    """No tree lists the seals, so a change there is a file like any
    other to the events; it is verification's finding."""
    [event] = classify_changes(one(kind, path), NOTHING, HOME)
    assert type(event) in FILE_EVENTS


def test_home_is_compared_by_component_not_prefix() -> None:
    path = ".app/.vaultx/authorities/tsa/authority.yaml"
    assert classify_changes(one(ChangeKind.ADDED, path), NOTHING, HOME) == [
        FileAdded(path)
    ]
    assert classify_changes(
        one(ChangeKind.ADDED, CONFIG), NOTHING, PurePosixPath(".app")
    ) == [FileAdded(CONFIG)]
    assert classify_changes(
        one(ChangeKind.ADDED, str(HOME)), NOTHING, HOME
    ) == [FileAdded(str(HOME))]


def test_a_move_outside_the_authorities_is_one_event() -> None:
    changes = one_move("inbox/scan.pdf", "docs/2026/scan.pdf")
    assert classify_changes(changes, NOTHING, HOME) == [
        FileMoved("inbox/scan.pdf", "docs/2026/scan.pdf")
    ]
    changes = one_move(SEAL, "backup.yaml")
    assert classify_changes(changes, NOTHING, HOME) == [
        FileMoved(SEAL, "backup.yaml")
    ]


@pytest.mark.parametrize(
    ("changes", "before", "expected"),
    [
        (one(ChangeKind.ADDED, CONFIG), NOTHING, AuthorityAdded("tsa")),
        (
            Changes({CONFIG: A, CHAIN: B}, {}, {}, {}),
            NOTHING,
            AuthorityAdded("tsa"),
        ),
        (
            one(ChangeKind.ADDED, CHAIN),
            Manifest({CONFIG: A}),
            AuthorityChanged("tsa"),
        ),
        (one(ChangeKind.CHANGED, CONFIG), TSA_SEALED, AuthorityChanged("tsa")),
        (one(ChangeKind.CHANGED, CHAIN), TSA_SEALED, AuthorityChanged("tsa")),
        (one(ChangeKind.DELETED, CONFIG), TSA_SEALED, AuthorityChanged("tsa")),
        (
            Changes({}, {}, {CONFIG: A, CHAIN: B}, {}),
            TSA_SEALED,
            AuthorityRemoved("tsa"),
        ),
        (
            one(ChangeKind.DELETED, CONFIG),
            Manifest({CONFIG: A}),
            AuthorityRemoved("tsa"),
        ),
        (
            Changes({CHAIN: A}, {}, {CONFIG: A}, {}),
            Manifest({CONFIG: A}),
            AuthorityChanged("tsa"),
        ),
    ],
)
def test_an_authority_event_is_about_its_directory(
    changes: Changes, before: Manifest, expected: Event
) -> None:
    assert classify_changes(changes, before, HOME) == [expected]


def test_a_file_moved_out_of_an_authority_is_an_addition_elsewhere() -> None:
    changes = one_move(CHAIN, "backup.pem")
    assert classify_changes(changes, TSA_SEALED, HOME) == [
        FileAdded("backup.pem"),
        AuthorityChanged("tsa"),
    ]


def test_a_file_moved_into_an_authority_is_a_deletion_elsewhere() -> None:
    changes = one_move("new-chain.pem", CHAIN)
    assert classify_changes(changes, Manifest({CONFIG: A}), HOME) == [
        FileDeleted("new-chain.pem"),
        AuthorityChanged("tsa"),
    ]


def test_a_file_moved_between_authorities_touches_both() -> None:
    changes = one_move(CHAIN, OTHER_CHAIN)
    assert classify_changes(changes, TSA_SEALED, HOME) == [
        AuthorityChanged("tsa"),
        AuthorityAdded("tsa2"),
    ]
    assert classify_changes(changes, Manifest({CHAIN: A}), HOME) == [
        AuthorityRemoved("tsa"),
        AuthorityAdded("tsa2"),
    ]


def test_events_are_ordered_by_kind_then_path_then_authority() -> None:
    changes = Changes(
        {"docs/new.pdf": B, "docs/also.pdf": B, CHAIN: A},
        {"config.yaml": (A, B)},
        {"docs/old.pdf": B},
        {"docs/b.pdf": ("docs/a.pdf", A), "docs/a.pdf": ("docs/z.pdf", A)},
    )
    assert classify_changes(changes, NOTHING, HOME) == [
        FileAdded("docs/also.pdf"),
        FileAdded("docs/new.pdf"),
        FileChanged("config.yaml"),
        FileDeleted("docs/old.pdf"),
        FileMoved("docs/z.pdf", "docs/a.pdf"),
        FileMoved("docs/a.pdf", "docs/b.pdf"),
        AuthorityAdded("tsa"),
    ]


def test_no_changes_give_no_events() -> None:
    assert classify_changes(Changes({}, {}, {}, {}), TSA_SEALED, HOME) == []


@pytest.mark.parametrize("home", ["", "/abs", "a/../b", "."])
def test_unclean_home_is_rejected(home: str) -> None:
    with pytest.raises(VaultError):
        check_home(PurePosixPath(home))
    with pytest.raises(VaultError):
        classify_changes(
            one(ChangeKind.ADDED, "x"), NOTHING, PurePosixPath(home)
        )


def test_lazy_pattern_compiles_on_first_match() -> None:
    assert LazyPattern(r"a(b)$").match("ab") is not None
    assert LazyPattern(r"a(b)$").match("abc") is None
    broken = LazyPattern("(")
    with pytest.raises(re.error):
        broken.match("x")
