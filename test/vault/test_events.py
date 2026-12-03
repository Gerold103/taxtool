import re
from pathlib import PurePosixPath
from typing import get_args

import pytest

from vault.errors import VaultError
from vault.events import (
    EVENT_KINDS,
    AuthorityAdded,
    AuthorityChanged,
    AuthorityRemoved,
    Change,
    ChangeKind,
    Event,
    FileAdded,
    FileChanged,
    FileDeleted,
    FileMoved,
    LazyPattern,
    ProofAbandoned,
    ProofCompleted,
    ProofTampered,
    SealAdded,
    SealRemoved,
    SealTampered,
    check_home,
    classify_changes,
)
from vault.hashing import digest_bytes
from vault.manifest import Manifest
from vault.scan import Changes

HOME = PurePosixPath(".app/.vault")
SEAL = ".app/.vault/seals/000003/seal.yaml"
PROOF = ".app/.vault/seals/000003/proof/ots/root.ots"
MARKER = ".app/.vault/seals/000003/proof/ots/abandoned.yaml"
LATER_SEAL = ".app/.vault/seals/000004/seal.yaml"
LATER_PROOF = ".app/.vault/seals/000004/proof/ots/root.ots"
OTHER_MARKER = ".app/.vault/seals/000003/proof/tsa/abandoned.yaml"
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


def test_kinds_lists_every_per_path_home_event_once() -> None:
    assert len(EVENT_KINDS) == len(set(EVENT_KINDS))
    assert set(EVENT_KINDS) | FILE_EVENTS | AUTHORITY_EVENTS == set(
        get_args(Event.__value__)
    )
    assert not set(EVENT_KINDS) & (FILE_EVENTS | AUTHORITY_EVENTS)


@pytest.mark.parametrize(
    ("kind", "path", "expected"),
    [
        (ChangeKind.ADDED, SEAL, SealAdded(3)),
        (ChangeKind.CHANGED, SEAL, SealTampered(3)),
        (ChangeKind.DELETED, SEAL, SealRemoved(3)),
        (ChangeKind.ADDED, PROOF, ProofCompleted(3, "ots")),
        (ChangeKind.CHANGED, PROOF, ProofTampered(3, "ots", PROOF)),
        (ChangeKind.DELETED, PROOF, ProofTampered(3, "ots", PROOF)),
        (ChangeKind.ADDED, MARKER, ProofAbandoned(3, "ots")),
        (ChangeKind.CHANGED, MARKER, ProofTampered(3, "ots", MARKER)),
        (ChangeKind.DELETED, MARKER, ProofTampered(3, "ots", MARKER)),
        (ChangeKind.ADDED, "docs/x.pdf", FileAdded("docs/x.pdf")),
        (ChangeKind.CHANGED, "config.yaml", FileChanged("config.yaml")),
        (ChangeKind.DELETED, "docs/x.pdf", FileDeleted("docs/x.pdf")),
    ],
)
def test_one_change_gives_its_event(
    kind: ChangeKind, path: str, expected: Event
) -> None:
    assert classify_changes(one(kind, path), NOTHING, HOME) == [expected]


@pytest.mark.parametrize("path", [SEAL, PROOF, MARKER])
@pytest.mark.parametrize("kind", list(ChangeKind))
def test_every_make_decides_on_its_own(kind: ChangeKind, path: str) -> None:
    """The order of EVENT_KINDS picks among fitting events; it never has to
    shield a class from a change it does not fit."""
    change = Change(kind, path)
    accepting = [k for k in EVENT_KINDS if k.make(change, HOME) is not None]
    [specific] = classify_changes(one(kind, path), NOTHING, HOME)
    assert accepting == [type(specific)]


@pytest.mark.parametrize("kind", list(ChangeKind))
def test_no_make_claims_a_file_outside_the_home(kind: ChangeKind) -> None:
    change = Change(kind, "docs/x.pdf")
    assert all(k.make(change, HOME) is None for k in EVENT_KINDS)


@pytest.mark.parametrize(
    "path",
    [
        ".app/.vault/authorities.yaml",
        ".app/.vault/authorities/notes.txt",
        ".app/.vault/seals/000003/notes.txt",
        ".app/.vault/seals/latest/seal.yaml",
        ".app/.vault/seals/000003/proof/seal.yaml",
    ],
)
def test_other_vault_files_are_generic(path: str) -> None:
    assert classify_changes(one(ChangeKind.ADDED, path), NOTHING, HOME) == [
        FileAdded(path)
    ]


def test_home_is_compared_by_component_not_prefix() -> None:
    path = ".app/.vaultx/seals/000003/seal.yaml"
    assert classify_changes(one(ChangeKind.ADDED, path), NOTHING, HOME) == [
        FileAdded(path)
    ]
    assert classify_changes(
        one(ChangeKind.ADDED, SEAL), NOTHING, PurePosixPath(".app")
    ) == [FileAdded(SEAL)]
    assert classify_changes(
        one(ChangeKind.ADDED, str(HOME)), NOTHING, HOME
    ) == [FileAdded(str(HOME))]


def test_seal_id_is_parsed() -> None:
    path = ".app/.vault/seals/000012/seal.yaml"
    assert classify_changes(one(ChangeKind.ADDED, path), NOTHING, HOME) == [
        SealAdded(12)
    ]


def test_completing_one_proof_is_one_event() -> None:
    changes = Changes(
        {
            ".app/.vault/seals/000003/proof/ots/root.ots": A,
            ".app/.vault/seals/000003/proof/ots/block-header.bin": B,
            ".app/.vault/seals/000003/proof/tsa/token.tsr": A,
        },
        {},
        {},
        {},
    )
    assert classify_changes(changes, NOTHING, HOME) == [
        ProofCompleted(3, "ots"),
        ProofCompleted(3, "tsa"),
    ]


def test_a_move_outside_the_home_is_one_event() -> None:
    changes = one_move("inbox/scan.pdf", "docs/2026/scan.pdf")
    assert classify_changes(changes, NOTHING, HOME) == [
        FileMoved("inbox/scan.pdf", "docs/2026/scan.pdf")
    ]


@pytest.mark.parametrize(
    ("old_path", "new_path", "expected"),
    [
        (SEAL, "backup.yaml", [SealRemoved(3), FileAdded("backup.yaml")]),
        ("stray.yaml", SEAL, [FileDeleted("stray.yaml"), SealAdded(3)]),
        (SEAL, LATER_SEAL, [SealRemoved(3), SealAdded(4)]),
        (
            PROOF,
            LATER_PROOF,
            [ProofTampered(3, "ots", PROOF), ProofCompleted(4, "ots")],
        ),
        (
            MARKER,
            OTHER_MARKER,
            [ProofTampered(3, "ots", MARKER), ProofAbandoned(3, "tsa")],
        ),
        (
            PROOF,
            ".app/.vault/seals/000003/notes.txt",
            [
                ProofTampered(3, "ots", PROOF),
                FileAdded(".app/.vault/seals/000003/notes.txt"),
            ],
        ),
    ],
)
def test_a_moved_vault_file_is_reported_at_both_ends(
    old_path: str, new_path: str, expected: list[Event]
) -> None:
    changes = one_move(old_path, new_path)
    assert classify_changes(changes, NOTHING, HOME) == expected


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
