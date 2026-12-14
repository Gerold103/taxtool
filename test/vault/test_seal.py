import shutil
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from support.local_calendar import LocalCalendar
from support.local_explorer import LocalExplorer
from support.seals import HEIGHT, HOME, LATER, MINED, NOW, is_read_only
from vault import tree
from vault.authorities import Authority, Complete, Pending, ProofPhase
from vault.authorities.local_hmac import TOKEN_FILE, LocalHmacAuthority
from vault.authorities.opentimestamps import (
    COMPLETE_FILE,
    OpenTimestampsAuthority,
)
from vault.errors import VaultError
from vault.events import FileChanged, classify_changes
from vault.hashing import digest_bytes, digest_file
from vault.manifest import Manifest
from vault.proofs import abandon_proof, complete_proofs
from vault.scan import compare_manifests, scan_files
from vault.seal import (
    ABANDONED_FILE,
    NEW_SEAL_DIR,
    SEALS_DIR,
    VAR_DIR,
    Abandoned,
    Failed,
    PreviousSeal,
    SealRecord,
    VaultState,
    cache_file,
    copy_files_into_store,
    create_seal,
    latest_seal,
    load_seal,
    object_store,
    proof_dir,
    read_proof_phases,
    read_state,
    seal_dir,
    state_file,
    unsealed_paths,
    walk_seals,
)

A = digest_bytes(b"a")
B = digest_bytes(b"bb")
PREVIOUS = PreviousSeal(
    2, digest_bytes(b"previous").sha256, {"local/token.yaml": B}
)


async def test_first_seal_records_tree_time_and_authorities(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    status = await create_seal(root, home, [local_authority], NOW)
    seal = status.seal
    assert seal.id == 1
    assert seal.dir == home / "seals" / "000001"
    assert seal.record.time == NOW
    assert seal.record.previous is None
    assert seal.record.authorities == ("local",)
    data = (seal.dir / "seal.yaml").read_bytes()
    assert SealRecord.from_yaml(data.decode()) == seal.record
    assert digest_bytes(data).sha256 == seal.root
    assert is_read_only(seal.dir / "seal.yaml")
    assert status.proofs == {"local": Complete(NOW)}
    assert (proof_dir(seal, "local") / TOKEN_FILE).is_file()


async def test_tree_covers_data_and_home_but_not_store_scratch_and_cache(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    leftover = home / VAR_DIR / "objects" / "blob-abc"
    leftover.parent.mkdir(parents=True)
    leftover.write_bytes(b"half")
    status = await create_seal(root, home, [local_authority], NOW)
    assert not leftover.exists()
    manifest = await tree.read_tree(object_store(home), status.seal.record.tree)
    assert set(manifest.files) == {
        "config.yaml",
        "docs/2026/inv.pdf",
        "log/l.yaml",
        ".app/.vault/authorities/local/authority.yaml",
        ".app/.vault/authorities/local/key",
    }
    assert cache_file(home).is_file()
    assert state_file(home).read_text() == "head: '000001'\npending: []\n"
    assert len(list(object_store(home))) > 0


async def test_seal_stores_the_bytes_of_every_listed_file(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    status = await create_seal(root, home, [local_authority], NOW)
    store = object_store(home)
    manifest = await tree.read_tree(store, status.seal.record.tree)
    for path, digest in manifest.files.items():
        assert await store.get(digest) == (root / path).read_bytes()
    key = manifest.files[".app/.vault/authorities/local/key"]
    assert is_read_only(store.path(key.sha256))


async def test_sealed_bytes_survive_a_later_change(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    status = await create_seal(root, home, [local_authority], NOW)
    invoice = root / "docs" / "2026" / "inv.pdf"
    invoice.write_bytes(b"%PDF-1.7\nrewritten\n")
    manifest = await tree.read_tree(object_store(home), status.seal.record.tree)
    sealed = manifest.files["docs/2026/inv.pdf"]
    assert await object_store(home).get(sealed) == b"%PDF-1.7\n"


async def test_unchanged_file_is_not_copied_again(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    first = await create_seal(root, home, [local_authority], NOW)
    manifest = await tree.read_tree(object_store(home), first.seal.record.tree)
    blob = object_store(home).path(manifest.files["config.yaml"].sha256)
    inode = blob.stat().st_ino
    await create_seal(root, home, [local_authority], LATER)
    assert blob.stat().st_ino == inode


async def test_copy_refuses_a_file_that_differs_from_its_digest(
    root: Path, home: Path
) -> None:
    manifest = Manifest({"config.yaml": digest_bytes(b"something else\n")})
    with pytest.raises(VaultError, match="changed while it was being sealed"):
        await copy_files_into_store(object_store(home), root, manifest)
    assert not object_store(home).has(manifest.files["config.yaml"].sha256)


async def test_second_seal_chains_to_the_first_and_lists_its_proofs(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    first = await create_seal(root, home, [local_authority], NOW)
    with (root / "log" / "l.yaml").open("a") as log:
        log.write("- two\n")
    second = await create_seal(root, home, [local_authority], LATER)
    assert second.seal.id == 2
    token = proof_dir(first.seal, "local") / TOKEN_FILE
    assert second.seal.record.previous == PreviousSeal(
        1, first.seal.root, {f"local/{TOKEN_FILE}": await digest_file(token)}
    )
    assert read_state(home) == VaultState(2, ())
    assert (await latest_seal(home)) == second.seal
    manifest = await tree.read_tree(object_store(home), second.seal.record.tree)
    assert not any(p.startswith(".app/.vault/seals/") for p in manifest.files)
    assert "log/l.yaml" in manifest.files


async def test_a_seal_is_built_in_scratch_and_a_failed_one_stays_there(
    root: Path,
    home: Path,
    local_authority: LocalHmacAuthority,
    broken_authority: LocalHmacAuthority,
) -> None:
    with pytest.raises(VaultError, match="no authority accepted"):
        await create_seal(root, home, [broken_authority], NOW)
    attempt = home / VAR_DIR / SEALS_DIR / NEW_SEAL_DIR
    assert (attempt / "seal.yaml").is_file()
    assert (attempt / "proof" / "broken").is_dir()
    assert not (home / SEALS_DIR).exists()
    status = await create_seal(root, home, [local_authority], NOW)
    assert not attempt.exists()
    assert status.seal.dir == home / SEALS_DIR / "000001"


async def test_a_seal_the_state_does_not_name_blocks_the_next_one(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    """A crash between placing the directory and writing the state leaves
    a complete seal the state does not name; the owner decides about it."""
    await create_seal(root, home, [local_authority], NOW)
    second = await create_seal(root, home, [local_authority], LATER)
    state_file(home).write_text(VaultState(1, ()).to_yaml())
    with pytest.raises(VaultError, match="whose last step did not finish"):
        await create_seal(root, home, [local_authority], LATER)
    assert (second.seal.dir / "seal.yaml").is_file()
    assert read_state(home) == VaultState(1, ())


async def test_exclude_leaves_paths_out_of_the_tree(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    status = await create_seal(
        root, home, [local_authority], NOW, exclude=["docs"]
    )
    manifest = await tree.read_tree(object_store(home), status.seal.record.tree)
    assert "config.yaml" in manifest.files
    assert not any(p.startswith("docs/") for p in manifest.files)


async def test_latest_and_load(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    assert read_state(home) is None
    assert await latest_seal(home) is None
    await create_seal(root, home, [local_authority], NOW)
    await create_seal(root, home, [local_authority], LATER)
    newest = await latest_seal(home)
    assert newest is not None and newest.id == 2
    assert (await load_seal(home, 1)).record.time == NOW


async def test_the_walk_follows_the_links_from_the_newest_seal_down(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    async def ids() -> list[tuple[int, int | None]]:
        return [
            (seal.id, None if before is None else before.id)
            async for seal, before in walk_seals(home)
        ]

    assert await ids() == []
    for time in (NOW, LATER, LATER):
        await create_seal(root, home, [local_authority], time)
    assert await ids() == [(3, 2), (2, 1), (1, None)]
    # The walk follows the link as written, and a link that cannot be
    # followed is an error here; `verify_history` makes it a finding.
    state_file(home).write_text(VaultState(2, ()).to_yaml())
    assert await ids() == [(2, 1), (1, None)]
    shutil.rmtree(seal_dir(home, 1))
    with pytest.raises(VaultError, match="no record at"):
        await ids()


def test_state_round_trips_and_is_readable_by_hand() -> None:
    state = VaultState(7, (3, 5))
    assert state.to_yaml() == (
        "head: '000007'\npending:\n- '000003'\n- '000005'\n"
    )
    assert VaultState.from_yaml(state.to_yaml(), "state") == state


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "must be a mapping"),
        ("a: [", "not YAML"),
        ("head: '000001'\n", "must be a mapping"),
        ("pending: []\n", "head: must name a seal directory"),
        ("head: 1\npending: []\n", "head: must name a seal directory"),
        ("head: '000001'\npending: [1]\n", "pending: must name a seal"),
    ],
)
def test_malformed_state_is_rejected(text: str, message: str) -> None:
    with pytest.raises(VaultError, match=message):
        VaultState.from_yaml(text, "state")


async def test_a_lost_or_broken_state_is_a_critical_error(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(root, home, [local_authority], NOW)
    state_file(home).unlink()
    with pytest.raises(VaultError, match="is missing: the newest seal"):
        read_state(home)
    with pytest.raises(VaultError, match="is missing: the newest seal"):
        await create_seal(root, home, [local_authority], LATER)
    state_file(home).write_text("head: nope\n")
    with pytest.raises(VaultError, match="must be a mapping"):
        await latest_seal(home)


async def test_create_needs_an_authority(root: Path, home: Path) -> None:
    with pytest.raises(VaultError, match="at least one authority"):
        await create_seal(root, home, [], NOW)


async def test_duplicate_authority_names_are_rejected(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    with pytest.raises(VaultError, match="two authorities"):
        await create_seal(root, home, [local_authority, local_authority], NOW)
    assert not (home / SEALS_DIR).exists()


async def test_authority_name_must_be_one_path_component(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    with pytest.raises(VaultError, match="single path component"):
        await create_seal(
            root,
            home,
            [LocalHmacAuthority("a/b", local_authority.key_file)],
            NOW,
        )


async def test_home_must_be_inside_the_root(
    tmp_path: Path, root: Path, local_authority: LocalHmacAuthority
) -> None:
    with pytest.raises(VaultError, match="not inside"):
        await create_seal(root, tmp_path / "elsewhere", [local_authority], NOW)
    with pytest.raises(VaultError):
        await create_seal(root, root, [local_authority], NOW)


async def test_naive_time_is_rejected(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    with pytest.raises(VaultError, match="timezone"):
        await create_seal(root, home, [local_authority], datetime(2026, 11, 27))


async def test_no_accepting_authority_leaves_no_seal(
    root: Path, home: Path, broken_authority: LocalHmacAuthority
) -> None:
    with pytest.raises(VaultError, match="no authority accepted") as info:
        await create_seal(root, home, [broken_authority], NOW)
    assert "broken: authority broken: cannot read hex key" in str(info.value)
    assert not (home / "seals").exists()
    assert not state_file(home).exists()


async def test_one_failing_authority_is_reported_and_kept(
    root: Path,
    home: Path,
    local_authority: LocalHmacAuthority,
    broken_authority: LocalHmacAuthority,
) -> None:
    status = await create_seal(
        root, home, [local_authority, broken_authority], NOW
    )
    assert status.seal.record.authorities == ("local", "broken")
    assert status.proofs["local"] == Complete(NOW)
    failed = status.proofs["broken"]
    assert isinstance(failed, Failed)
    assert "cannot read hex key" in failed.why
    assert proof_dir(status.seal, "broken").is_dir()


def test_record_yaml_is_readable_by_hand() -> None:
    record = SealRecord(3, NOW, A, PREVIOUS, ("local", "ots"))
    assert record.to_yaml() == (
        "version: 1\n"
        "id: '000003'\n"
        "time: '2026-11-27T10:00:00+00:00'\n"
        "tree:\n"
        f"  sha256: {A.sha256}\n"
        "  size: 1\n"
        "previous:\n"
        "  seal: '000002'\n"
        f"  sha256: {PREVIOUS.sha256}\n"
        "  proofs:\n"
        "    local/token.yaml:\n"
        f"      sha256: {B.sha256}\n"
        "      size: 2\n"
        "authorities:\n"
        "- local\n"
        "- ots\n"
    )


def test_record_round_trips_with_and_without_previous() -> None:
    for previous in [PREVIOUS, None]:
        record = SealRecord(1, NOW, A, previous, ("local",))
        assert SealRecord.from_yaml(record.to_yaml()) == record


def test_unquoted_time_is_accepted() -> None:
    record = SealRecord(1, NOW, A, None, ("local",))
    quoted = f"'{NOW.isoformat()}'"
    text = record.to_yaml().replace(quoted, NOW.isoformat())
    assert isinstance(yaml.safe_load(text)["time"], datetime)
    assert SealRecord.from_yaml(text) == record


def record_text(**overrides: Any) -> str:
    data: dict[str, Any] = {
        "version": 1,
        "id": "000001",
        "time": NOW.isoformat(),
        "tree": {"sha256": A.sha256, "size": 1},
        "previous": None,
        "authorities": ["local"],
    }
    data.update(overrides)
    return yaml.safe_dump({k: v for k, v in data.items() if v != "absent"})


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "not a seal record"),
        ("a: [", "not YAML"),
        (record_text(version=2), "unknown version"),
        (record_text(id=1), "must name a seal directory"),
        (record_text(id="000000"), "must name a seal directory"),
        (record_text(id="1"), "must name a seal directory"),
        (record_text(time="absent"), "time is missing"),
        (record_text(time="yesterday"), "unreadable time"),
        (record_text(time="2026-11-27T10:00:00"), "timezone"),
        (record_text(tree="absent"), "digest entry"),
        (record_text(tree={"sha256": A.sha256, "size": -1}), "digest entry"),
        (record_text(previous="xyz"), "previous must name"),
        (
            record_text(previous={"seal": "000001", "sha256": A.sha256}),
            "previous must name",
        ),
        (
            record_text(
                previous={
                    "seal": "000001",
                    "sha256": A.sha256,
                    "proofs": {"local/token.yaml": "abc"},
                }
            ),
            "digest entry",
        ),
        (
            record_text(
                previous={
                    "seal": "000001",
                    "sha256": A.sha256,
                    "proofs": {"../key": {"sha256": A.sha256, "size": 1}},
                }
            ),
            "not a clean relative path",
        ),
        (record_text(authorities=[]), "list of names"),
        (record_text(authorities="local"), "list of names"),
        (record_text(authorities=[1]), "list of names"),
    ],
)
def test_malformed_records_are_rejected(text: str, message: str) -> None:
    with pytest.raises(VaultError, match=message):
        SealRecord.from_yaml(text)


async def test_load_reports_a_missing_record(home: Path) -> None:
    with pytest.raises(VaultError, match="no record"):
        await load_seal(home, 1)


async def test_load_detects_a_moved_seal(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    status = await create_seal(root, home, [local_authority], NOW)
    status.seal.dir.rename(home / "seals" / "000002")
    with pytest.raises(VaultError, match="says it is seal 1"):
        await load_seal(home, 2)


async def test_load_rejects_a_binary_record(home: Path) -> None:
    directory = home / "seals" / "000001"
    directory.mkdir(parents=True)
    (directory / "seal.yaml").write_bytes(b"\xff\xfe")
    with pytest.raises(VaultError, match="not UTF-8"):
        await load_seal(home, 1)


async def test_abandon_writes_a_marker_that_complete_reports(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    status = await create_seal(root, home, [local_authority], NOW)
    marker = await abandon_proof(root, home, 1, "local", LATER, "key lost")
    assert marker == Abandoned(LATER, "key lost")
    path = proof_dir(status.seal, "local") / ABANDONED_FILE
    assert yaml.safe_load(path.read_text()) == {
        "time": LATER.isoformat(),
        "why": "key lost",
    }
    assert is_read_only(path)
    [report] = await complete_proofs(home, [local_authority], 1)
    assert report.proofs == {"local": marker}


async def test_abandon_refuses_bad_requests(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(root, home, [local_authority], NOW)
    with pytest.raises(VaultError, match="needs a reason"):
        await abandon_proof(root, home, 1, "local", LATER, "  ")
    with pytest.raises(VaultError, match="did not ask"):
        await abandon_proof(root, home, 1, "ots", LATER, "dead")
    with pytest.raises(VaultError, match="no record"):
        await abandon_proof(root, home, 2, "local", LATER, "dead")
    await abandon_proof(root, home, 1, "local", LATER, "dead")
    with pytest.raises(VaultError, match="already exists"):
        await abandon_proof(root, home, 1, "local", LATER, "dead again")


async def test_complete_reports_an_unconfigured_authority(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(root, home, [local_authority], NOW)
    [report] = await complete_proofs(home, [], 1)
    assert report.proofs == {
        "local": Failed("authority 'local' is not configured")
    }


async def test_proof_phases_come_from_the_files_alone(
    root: Path,
    home: Path,
    local_authority: LocalHmacAuthority,
    ots_authority: OpenTimestampsAuthority,
    calendar: LocalCalendar,
    explorer: LocalExplorer,
) -> None:
    status = await create_seal(
        root, home, [local_authority, ots_authority], NOW
    )
    named: dict[str, Authority] = {
        "local": local_authority,
        "ots": ots_authority,
    }
    assert await read_proof_phases(status.seal, named) == {
        "local": ProofPhase.COMPLETE,
        "ots": ProofPhase.PENDING,
    }
    explorer.headers[HEIGHT] = calendar.mine(HEIGHT, MINED)
    await complete_proofs(home, [local_authority, ots_authority])
    assert await read_proof_phases(status.seal, named) == {
        "local": ProofPhase.COMPLETE,
        "ots": ProofPhase.COMPLETE,
    }
    (proof_dir(status.seal, "local") / TOKEN_FILE).write_text("garbage\n")
    assert (await read_proof_phases(status.seal, named))["local"] == (
        ProofPhase.COMPLETE
    )
    assert await read_proof_phases(status.seal, {"ots": ots_authority}) == {
        "local": Failed("authority 'local' is not configured"),
        "ots": ProofPhase.COMPLETE,
    }


async def test_proof_phases_report_abandoned_and_missing_proofs(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    status = await create_seal(root, home, [local_authority], NOW)
    (proof_dir(status.seal, "local") / TOKEN_FILE).unlink()
    named = {"local": local_authority}
    assert await read_proof_phases(status.seal, named) == {
        "local": Failed("no proof")
    }
    marker = await abandon_proof(root, home, 1, "local", LATER, "key lost")
    assert await read_proof_phases(status.seal, named) == {"local": marker}


async def test_complete_works_on_the_pending_list_or_one_seal(
    root: Path,
    home: Path,
    local_authority: LocalHmacAuthority,
    ots_authority: OpenTimestampsAuthority,
    calendar: LocalCalendar,
    explorer: LocalExplorer,
) -> None:
    """Without a seal id, `complete` reads the state's pending list and
    nothing else; a seal leaves the list once nothing of it is pending."""
    await create_seal(root, home, [local_authority], NOW)
    await create_seal(root, home, [local_authority, ots_authority], LATER)
    await create_seal(root, home, [local_authority], LATER)
    assert read_state(home) == VaultState(3, (2,))
    authorities: list[Authority] = [local_authority, ots_authority]
    [waiting] = await complete_proofs(home, authorities)
    assert waiting.seal.id == 2
    assert isinstance(waiting.proofs["ots"], Pending)
    assert read_state(home) == VaultState(3, (2,))

    explorer.headers[HEIGHT] = calendar.mine(HEIGHT, MINED)
    [mined] = await complete_proofs(home, authorities)
    assert mined.proofs == {"local": Complete(LATER), "ots": Complete(MINED)}
    assert read_state(home) == VaultState(3, ())
    assert await complete_proofs(home, authorities) == []

    [only] = await complete_proofs(home, authorities, 3)
    assert only.proofs == {"local": Complete(LATER)}
    with pytest.raises(VaultError, match="no record"):
        await complete_proofs(home, authorities, 5)


async def test_a_failed_completion_keeps_the_seal_pending(
    root: Path,
    home: Path,
    local_authority: LocalHmacAuthority,
    ots_authority: OpenTimestampsAuthority,
) -> None:
    await create_seal(root, home, [local_authority, ots_authority], NOW)
    [report] = await complete_proofs(home, [local_authority])
    assert report.proofs["ots"] == Failed("authority 'ots' is not configured")
    assert read_state(home) == VaultState(1, (1,))


async def test_abandon_settles_the_seal_once_nothing_else_is_pending(
    root: Path,
    home: Path,
    local_authority: LocalHmacAuthority,
    ots_authority: OpenTimestampsAuthority,
) -> None:
    """The phases of the other proofs are read with the authorities from
    the seal's own tree, so no configured authority is involved."""
    await create_seal(root, home, [local_authority, ots_authority], NOW)
    await create_seal(root, home, [local_authority, ots_authority], LATER)
    assert read_state(home) == VaultState(2, (1, 2))
    await abandon_proof(root, home, 1, "ots", LATER, "calendar gone")
    assert read_state(home) == VaultState(2, (2,))
    shutil.rmtree(home / "authorities" / "ots")
    await abandon_proof(root, home, 2, "ots", LATER, "calendar gone")
    assert read_state(home) == VaultState(2, ())


async def test_pending_proof_completes_once_mined(
    root: Path,
    home: Path,
    local_authority: LocalHmacAuthority,
    ots_authority: OpenTimestampsAuthority,
    calendar: LocalCalendar,
    explorer: LocalExplorer,
) -> None:
    status = await create_seal(
        root, home, [local_authority, ots_authority], NOW
    )
    assert status.proofs["local"] == Complete(NOW)
    assert isinstance(status.proofs["ots"], Pending)
    assert read_state(home) == VaultState(1, (1,))
    [report] = await complete_proofs(home, [local_authority, ots_authority])
    assert isinstance(report.proofs["ots"], Pending)
    assert not (proof_dir(status.seal, "ots") / COMPLETE_FILE).exists()

    explorer.headers[HEIGHT] = calendar.mine(HEIGHT, MINED)
    [report] = await complete_proofs(home, [local_authority, ots_authority])
    assert report.proofs == {"local": Complete(NOW), "ots": Complete(MINED)}
    assert (proof_dir(status.seal, "ots") / COMPLETE_FILE).is_file()
    assert read_state(home) == VaultState(1, ())


async def test_a_seals_own_files_are_no_change_against_any_tree(
    root: Path,
    home: Path,
    local_authority: LocalHmacAuthority,
    ots_authority: OpenTimestampsAuthority,
    calendar: LocalCalendar,
    explorer: LocalExplorer,
) -> None:
    """The seals are an unsealed path: neither the seal's own files nor a
    proof completed later show against the tree."""
    status = await create_seal(
        root, home, [local_authority, ots_authority], NOW
    )
    explorer.headers[HEIGHT] = calendar.mine(HEIGHT, MINED)
    await complete_proofs(home, [local_authority, ots_authority])
    with (root / "log" / "l.yaml").open("a") as log:
        log.write("- two\n")

    sealed = await tree.read_tree(object_store(home), status.seal.record.tree)
    now = await scan_files(root, unsealed_paths(HOME))
    events = classify_changes(compare_manifests(sealed, now), sealed, HOME)
    assert events == [FileChanged("log/l.yaml")]
