import os
import shutil
import stat
from pathlib import Path
from typing import Any

import pytest
import yaml

from support.local_calendar import LocalCalendar
from support.local_explorer import LocalExplorer
from support.local_tsa import CHAIN, LocalTsa
from support.seals import HEIGHT, HOME, LATER, MINED, NOW
from vault.authorities import Complete, Pending, local_hmac, rfc3161
from vault.authorities.config import (
    AUTHORITY_FILE,
    AuthorityConfig,
    FileFromBytes,
    FileFromPath,
    authority_dir,
    create_authority,
)
from vault.authorities.local_hmac import (
    KEY_FILE,
    LocalHmacAuthority,
    generate_hmac_key,
)
from vault.authorities.opentimestamps import OpenTimestampsAuthority
from vault.authorities.rfc3161 import CHAIN_FILE
from vault.errors import VaultError
from vault.events import (
    AuthorityAdded,
    AuthorityChanged,
    AuthorityRemoved,
    FileAdded,
    FileChanged,
    FileDeleted,
    FileMoved,
    ProofAbandoned,
    ProofCompleted,
    ProofTampered,
    SealAdded,
    SealRemoved,
    SealTampered,
)
from vault.hashing import digest_bytes
from vault.seal import (
    VAR_DIR,
    Failed,
    PreviousSeal,
    Seal,
    abandon_proof,
    complete_proofs,
    create_seal,
    head_file,
    object_store,
)
from vault.tree import read_tree
from vault.verify import (
    Finding,
    changes_since_newest,
    verify_history,
    verify_seal,
)

PREVIOUS = digest_bytes(b"previous").sha256
INVOICE = "docs/2026/inv.pdf"
KEY_PATH = f"{HOME}/authorities/local/{KEY_FILE}"


def rewrite_record(seal: Seal, **changes: Any) -> None:
    """Edit the record in place, as someone tampering with it would."""
    path = seal.dir / "seal.yaml"
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    data = yaml.safe_load(path.read_text())
    data.update(changes)
    path.write_text(yaml.safe_dump(data, sort_keys=False))


async def sealed_hash(home: Path, seal: Seal, path: str) -> str:
    """The hash the seal's tree lists for a file."""
    manifest = await read_tree(object_store(home), seal.record.tree)
    return manifest.files[path].sha256


def append_to_log(root: Path) -> None:
    with (root / "log" / "l.yaml").open("a") as log:
        log.write("- two\n")


async def test_status_before_any_seal_lists_every_file_as_new(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    newest, events = await changes_since_newest(root, home)
    assert newest is None
    assert events == [
        FileAdded("config.yaml"),
        FileAdded("docs/2026/inv.pdf"),
        FileAdded("log/l.yaml"),
        AuthorityAdded("local"),
    ]


async def test_status_ignores_the_scratch_space(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(root, home, [local_authority], NOW)
    leftover = home / VAR_DIR / "authorities" / "new" / "key"
    leftover.parent.mkdir(parents=True)
    leftover.write_bytes(b"half")
    _, events = await changes_since_newest(root, home)
    assert events == []


async def test_status_right_after_a_seal_reports_no_changes(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(root, home, [local_authority], NOW)
    newest, events = await changes_since_newest(root, home)
    assert newest is not None
    assert newest.id == 1
    assert events == []


async def test_status_reports_changes_since_the_newest_seal(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(root, home, [local_authority], NOW)
    append_to_log(root)
    (root / "docs" / "2026" / "inv-2.pdf").write_bytes(b"%PDF-1.7\n")
    (root / "config.yaml").unlink()
    _, events = await changes_since_newest(root, home)
    assert events == [
        FileAdded("docs/2026/inv-2.pdf"),
        FileChanged("log/l.yaml"),
        FileDeleted("config.yaml"),
    ]


async def test_status_reports_a_renamed_file_as_moved(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(root, home, [local_authority], NOW)
    (root / INVOICE).rename(root / "docs" / "2026" / "invoice.pdf")
    _, events = await changes_since_newest(root, home)
    assert events == [FileMoved(INVOICE, "docs/2026/invoice.pdf")]


async def test_status_reports_authorities_by_directory(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(root, home, [local_authority], NOW)
    await create_authority(
        home,
        "second",
        AuthorityConfig(local_hmac.TYPE),
        [FileFromBytes(KEY_FILE, generate_hmac_key())],
    )
    _, events = await changes_since_newest(root, home)
    assert events == [AuthorityAdded("second")]

    await create_seal(root, home, [local_authority], LATER)
    local_authority.key_file.write_bytes(generate_hmac_key())
    shutil.rmtree(authority_dir(home, "second"))
    _, events = await changes_since_newest(root, home)
    assert events == [
        AuthorityChanged("local"),
        AuthorityRemoved("second"),
    ]


async def test_status_reports_an_older_seals_proof_completed(
    root: Path,
    home: Path,
    local_authority: LocalHmacAuthority,
    ots_authority: OpenTimestampsAuthority,
    calendar: LocalCalendar,
    explorer: LocalExplorer,
) -> None:
    await create_seal(root, home, [local_authority, ots_authority], NOW)
    await create_seal(root, home, [local_authority], LATER)
    _, events = await changes_since_newest(root, home)
    assert events == []

    explorer.headers[HEIGHT] = calendar.mine(HEIGHT, MINED)
    await complete_proofs(home, [local_authority, ots_authority], 1)
    newest, events = await changes_since_newest(root, home)
    assert events == [ProofCompleted(1, "ots")]
    assert newest is not None
    assert newest.id == 2


async def test_status_reports_an_older_seals_proof_abandoned(
    root: Path,
    home: Path,
    local_authority: LocalHmacAuthority,
    ots_authority: OpenTimestampsAuthority,
) -> None:
    await create_seal(root, home, [local_authority, ots_authority], NOW)
    await create_seal(root, home, [local_authority], LATER)
    await abandon_proof(home, 1, "ots", LATER, "calendar gone")
    _, events = await changes_since_newest(root, home)
    assert events == [ProofAbandoned(1, "ots")]


async def test_history_reports_the_newest_seals_pending_proof(
    root: Path,
    home: Path,
    local_authority: LocalHmacAuthority,
    ots_authority: OpenTimestampsAuthority,
) -> None:
    await create_seal(root, home, [local_authority, ots_authority], NOW)
    [sealed] = (await verify_history(root, home)).seals
    assert sealed.proofs["local"] == Complete(NOW)
    assert isinstance(sealed.proofs["ots"], Pending)


async def test_history_catches_a_rewritten_newest_record(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    created = await create_seal(root, home, [local_authority], NOW)
    rewrite_record(created.seal, time=LATER.isoformat())
    verification = await verify_history(root, home)
    [sealed] = verification.seals
    failed = sealed.proofs["local"]
    assert isinstance(failed, Failed)
    assert "is for hash" in failed.why
    assert verification.events == []


async def test_status_catches_a_rewritten_older_record(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    first = await create_seal(root, home, [local_authority], NOW)
    await create_seal(root, home, [local_authority], LATER)
    rewrite_record(first.seal, time=LATER.isoformat())
    _, events = await changes_since_newest(root, home)
    assert events == [SealTampered(1)]


async def test_status_fails_loudly_on_an_unreadable_newest_tree(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    created = await create_seal(root, home, [local_authority], NOW)
    object_store(home).path(created.seal.record.tree.sha256).unlink()
    with pytest.raises(VaultError, match="no object"):
        await changes_since_newest(root, home)


async def test_history_of_a_clean_chain_has_no_findings(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(root, home, [local_authority], NOW)
    append_to_log(root)
    await create_seal(root, home, [local_authority], LATER)
    verification = await verify_history(root, home)
    assert verification.findings == []
    assert [s.seal.id for s in verification.seals] == [1, 2]
    assert [s.proofs for s in verification.seals] == [
        {"local": Complete(NOW)},
        {"local": Complete(LATER)},
    ]
    assert verification.events == []


async def test_history_without_seals_is_empty(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    verification = await verify_history(root, home)
    assert verification.seals == []
    assert verification.findings == []
    assert len(verification.events) == 4


async def test_history_reports_a_broken_chain_link(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    first = await create_seal(root, home, [local_authority], NOW)
    second = await create_seal(root, home, [local_authority], LATER)
    rewrite_record(first.seal, time=LATER.isoformat())
    verification = await verify_history(root, home)
    [finding] = verification.findings
    assert finding.seal_id == 2
    assert f"names previous root '{first.seal.root}'" in finding.what
    assert "seal 1's record hashes to" in finding.what
    assert second.seal.record.previous == PreviousSeal(1, first.seal.root)
    assert isinstance(verification.seals[0].proofs["local"], Failed)
    assert verification.seals[1].proofs == {"local": Complete(LATER)}
    assert verification.events == [SealTampered(1)]


async def test_history_reports_a_first_seal_with_a_previous(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    created = await create_seal(root, home, [local_authority], NOW)
    rewrite_record(
        created.seal, previous={"seal": "000005", "sha256": PREVIOUS}
    )
    verification = await verify_history(root, home)
    assert verification.findings == [
        Finding(1, "the first seal names a previous seal")
    ]


async def test_history_reports_a_missing_seal(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    first = await create_seal(root, home, [local_authority], NOW)
    await create_seal(root, home, [local_authority], LATER)
    shutil.rmtree(first.seal.dir)
    verification = await verify_history(root, home)
    assert verification.findings == [
        Finding(1, "the seal directory is missing"),
        Finding(2, "cannot check the chain: seal 1 is missing or unreadable"),
    ]
    assert [s.seal.id for s in verification.seals] == [2]
    assert verification.events == [
        ProofTampered(
            1, "local", ".app/.vault/seals/000001/proof/local/token.yaml"
        ),
        SealRemoved(1),
    ]


async def test_a_seal_beyond_head_did_not_complete(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(root, home, [local_authority], NOW)
    append_to_log(root)
    await create_seal(root, home, [local_authority], LATER)
    head_file(home).write_text("000001\n")
    newest, events = await changes_since_newest(root, home)
    assert newest is not None
    assert newest.id == 1
    assert SealAdded(2) in events
    verification = await verify_history(root, home)
    assert verification.findings == [
        Finding(
            2, "beyond HEAD, which names seal 1: a seal that did not complete"
        )
    ]
    assert [s.seal.id for s in verification.seals] == [1, 2]
    assert SealAdded(2) in verification.events


async def test_a_lost_or_wrong_head_is_a_finding_and_an_error(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(root, home, [local_authority], NOW)
    head_file(home).write_text("000007\n")
    verification = await verify_history(root, home)
    assert verification.findings == [
        Finding(7, "HEAD names this seal, but it has no directory")
    ]
    with pytest.raises(VaultError, match="no record"):
        await changes_since_newest(root, home)
    head_file(home).unlink()
    verification = await verify_history(root, home)
    [finding] = verification.findings
    assert finding.seal_id == 1
    assert "HEAD is missing: the newest seal is unknown" in finding.what
    with pytest.raises(VaultError, match="HEAD is missing"):
        await changes_since_newest(root, home)
    with pytest.raises(VaultError, match="HEAD is missing"):
        await create_seal(root, home, [local_authority], LATER)


async def test_a_wrong_previous_name_is_a_chain_finding(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    first = await create_seal(root, home, [local_authority], NOW)
    second = await create_seal(root, home, [local_authority], LATER)
    rewrite_record(
        second.seal, previous={"seal": "000009", "sha256": first.seal.root}
    )
    verification = await verify_history(root, home)
    assert [f.what for f in verification.findings] == [
        "names previous seal 9, but follows seal 1"
    ]
    rewrite_record(second.seal, previous=None)
    verification = await verify_history(root, home)
    assert [f.what for f in verification.findings] == ["names no previous seal"]


async def test_history_reports_an_unreadable_record(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(root, home, [local_authority], NOW)
    second = await create_seal(root, home, [local_authority], LATER)
    path = second.seal.dir / "seal.yaml"
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    path.write_bytes(b"\xff\xfe")
    verification = await verify_history(root, home)
    [finding] = verification.findings
    assert finding.seal_id == 2
    assert "not UTF-8" in finding.what
    assert [s.seal.id for s in verification.seals] == [1]
    assert SealAdded(2) in verification.events


async def test_history_reports_an_unreadable_tree(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    first = await create_seal(root, home, [local_authority], NOW)
    await create_seal(root, home, [local_authority], LATER)
    object_store(home).path(first.seal.record.tree.sha256).unlink()
    verification = await verify_history(root, home)
    [finding] = verification.findings
    assert finding.seal_id == 1
    assert finding.what.startswith("tree: no object")
    assert [s.seal.id for s in verification.seals] == [1, 2]
    assert verification.events == []
    failed = verification.seals[0].proofs["local"]
    assert isinstance(failed, Failed)
    assert failed.why.startswith("the seal's tree cannot be read: no object")
    assert verification.seals[1].proofs == {"local": Complete(LATER)}


async def test_an_unreadable_tree_keeps_an_abandoned_proof_abandoned(
    root: Path,
    home: Path,
    local_authority: LocalHmacAuthority,
    ots_authority: OpenTimestampsAuthority,
) -> None:
    first = await create_seal(root, home, [local_authority, ots_authority], NOW)
    await create_seal(root, home, [local_authority], LATER)
    abandoned = await abandon_proof(home, 1, "ots", LATER, "calendar gone")
    object_store(home).path(first.seal.record.tree.sha256).unlink()
    verification = await verify_history(root, home)
    proofs = verification.seals[0].proofs
    assert proofs["ots"] == abandoned
    assert isinstance(proofs["local"], Failed)


async def test_an_old_proof_verifies_with_the_key_that_made_it(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(root, home, [local_authority], NOW)
    local_authority.key_file.write_bytes(generate_hmac_key())
    await create_seal(root, home, [local_authority], LATER)
    verification = await verify_history(root, home)
    assert verification.findings == []
    assert [s.proofs for s in verification.seals] == [
        {"local": Complete(NOW)},
        {"local": Complete(LATER)},
    ]
    rebuilt = home / VAR_DIR / "authorities"
    assert [p.name for p in rebuilt.iterdir()] == ["local"]


async def test_a_proof_fails_when_its_key_is_lost(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    first = await create_seal(root, home, [local_authority], NOW)
    old_key = await sealed_hash(home, first.seal, KEY_PATH)
    local_authority.key_file.write_bytes(generate_hmac_key())
    await create_seal(root, home, [local_authority], LATER)
    store = object_store(home)
    store.path(old_key).unlink()
    verification = await verify_history(root, home)
    [finding] = verification.findings
    assert finding.seal_id == 1
    assert finding.what.startswith(f"{KEY_PATH}: no object {old_key}")
    failed = verification.seals[0].proofs["local"]
    assert failed == Failed(
        f"authority local: seal 1: {KEY_PATH}: no object {old_key} in "
        f"{store.root}; {root / KEY_PATH} does not have these bytes either, "
        "so they are lost"
    )
    assert verification.seals[1].proofs == {"local": Complete(LATER)}


async def test_a_proof_fails_when_the_seal_does_not_list_its_authority(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(
        root, home, [local_authority], NOW, exclude=[str(HOME / "authorities")]
    )
    [sealed] = (await verify_history(root, home)).seals
    assert sealed.proofs == {
        "local": Failed(
            "authority local: seal 1 does not list "
            f"{HOME}/authorities/local/{AUTHORITY_FILE}"
        )
    }


@pytest.mark.skipif(
    shutil.which("openssl") is None, reason="openssl binary not installed"
)
async def test_a_timestamp_proof_verifies_with_the_sealed_chain(
    root: Path, home: Path, tsa: LocalTsa
) -> None:
    created = await create_authority(
        home,
        "tsa",
        AuthorityConfig(rfc3161.TYPE, settings={"url": tsa.url}),
        [FileFromPath(CHAIN_FILE, CHAIN)],
    )
    status = await create_seal(root, home, [created.authority], NOW)
    assert isinstance(status.proofs["tsa"], Complete)
    (authority_dir(home, "tsa") / CHAIN_FILE).write_text("renewed later\n")
    verification = await verify_history(root, home)
    assert verification.findings == []
    [sealed] = verification.seals
    assert sealed.proofs == status.proofs


async def test_history_reports_a_missing_blob_whose_file_is_intact(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    created = await create_seal(root, home, [local_authority], NOW)
    sha256 = await sealed_hash(home, created.seal, INVOICE)
    object_store(home).path(sha256).unlink()
    verification = await verify_history(root, home)
    [finding] = verification.findings
    assert finding.seal_id == 1
    assert finding.what.startswith(f"{INVOICE}: no object {sha256}")
    assert finding.what.endswith("the data root still has these bytes")


async def test_history_reports_a_missing_blob_whose_bytes_are_lost(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    created = await create_seal(root, home, [local_authority], NOW)
    sha256 = await sealed_hash(home, created.seal, INVOICE)
    object_store(home).path(sha256).unlink()
    (root / INVOICE).write_bytes(b"%PDF-1.7\nrewritten\n")
    verification = await verify_history(root, home)
    [finding] = verification.findings
    assert finding.what.startswith(f"{INVOICE}: no object {sha256}")
    assert finding.what.endswith("so they are lost at this seal")


async def test_history_reports_a_corrupt_blob(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    created = await create_seal(root, home, [local_authority], NOW)
    sha256 = await sealed_hash(home, created.seal, INVOICE)
    blob = object_store(home).path(sha256)
    os.chmod(blob, stat.S_IRUSR | stat.S_IWUSR)
    blob.write_bytes(b"%PDF-1.7\nrewritten\n")
    verification = await verify_history(root, home)
    [finding] = verification.findings
    assert finding.seal_id == 1
    assert finding.what == (
        f"{INVOICE}: object {sha256} is corrupt: its content hashes to "
        f"{digest_bytes(b'%PDF-1.7\nrewritten\n').sha256}"
    )


async def test_history_reports_a_shared_blob_at_every_seal_listing_it(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    created = await create_seal(root, home, [local_authority], NOW)
    append_to_log(root)
    await create_seal(root, home, [local_authority], LATER)
    sha256 = await sealed_hash(home, created.seal, "config.yaml")
    object_store(home).path(sha256).unlink()
    verification = await verify_history(root, home)
    assert [f.seal_id for f in verification.findings] == [1, 2]
    assert all(
        f.what.startswith("config.yaml: ") for f in verification.findings
    )


async def test_history_compares_against_the_newest_readable_tree(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    await create_seal(root, home, [local_authority], NOW)
    second = await create_seal(root, home, [local_authority], LATER)
    object_store(home).path(second.seal.record.tree.sha256).unlink()
    verification = await verify_history(root, home)
    assert [f.seal_id for f in verification.findings] == [2]
    assert SealAdded(2) in verification.events


async def test_one_seal_is_verified_like_the_history_does(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    first = await create_seal(root, home, [local_authority], NOW)
    append_to_log(root)
    await create_seal(root, home, [local_authority], LATER)
    clean = await verify_seal(root, home, 2)
    assert clean.findings == []
    assert clean.status is not None
    assert clean.status.proofs == {"local": Complete(LATER)}
    rewrite_record(first.seal, time=LATER.isoformat())
    broken = await verify_seal(root, home, 2)
    history = await verify_history(root, home)
    assert broken.findings == history.findings
    assert "names previous root" in broken.findings[0].what
    assert broken.status == history.seals[1]
    tampered = await verify_seal(root, home, 1)
    assert tampered.findings == []
    assert tampered.status is not None
    assert isinstance(tampered.status.proofs["local"], Failed)


async def test_one_seal_reports_its_blobs_and_its_absence(
    root: Path, home: Path, local_authority: LocalHmacAuthority
) -> None:
    created = await create_seal(root, home, [local_authority], NOW)
    sha256 = await sealed_hash(home, created.seal, INVOICE)
    object_store(home).path(sha256).unlink()
    [finding] = (await verify_seal(root, home, 1)).findings
    assert finding.what.startswith(f"{INVOICE}: no object {sha256}")
    missing = await verify_seal(root, home, 2)
    assert missing.status is None
    assert missing.findings == [Finding(2, "the seal directory is missing")]
    shutil.rmtree(created.seal.dir)
    after_gap = await verify_seal(root, home, 2)
    assert after_gap.findings == [Finding(2, "the seal directory is missing")]
