import os
import stat
from pathlib import Path

import pytest
import yaml

from support.business import seal_everything
from support.seals import LATER, NOW
from taxtool.business import init_business_dir, vault_home
from taxtool.check import check_seal, check_vault
from vault.hashing import digest_bytes
from vault.seal import VaultState, object_store, state_file

CONTRACT = "docs/contract.pdf"
PDF = b"%PDF-1.7\n"


@pytest.fixture
async def business(tmp_path: Path) -> Path:
    """A business directory with two seals, the second over an owner's
    file."""
    root = tmp_path / "biz"
    (root / "docs").mkdir(parents=True)
    (root / CONTRACT).write_bytes(PDF)
    await init_business_dir(root, NOW)
    await seal_everything(root, LATER)
    return root


def rewrite_record(root: Path, seal_id: int) -> None:
    path = vault_home(root) / "seals" / f"{seal_id:06d}" / "seal.yaml"
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    data = yaml.safe_load(path.read_text())
    data["time"] = LATER.isoformat()
    path.write_text(yaml.safe_dump(data, sort_keys=False))


async def test_a_sound_vault_has_no_findings(business: Path) -> None:
    assert await check_vault(business) == []
    assert await check_seal(business, 1) == []
    assert await check_seal(business, 2) == []


async def test_a_rewritten_record_fails_its_proof_and_the_chain(
    business: Path,
) -> None:
    rewrite_record(business, 1)
    findings = await check_vault(business)
    assert [f.where for f in findings] == ["seal 1, proof by local", "seal 2"]
    assert "is for hash" in findings[0].what
    assert findings[1].what.startswith("names previous root")
    assert await check_seal(business, 2) == findings[1:]
    [proof] = await check_seal(business, 1)
    assert proof.where == "seal 1, proof by local"


async def test_a_lost_blob_is_found_at_every_seal_listing_it(
    business: Path,
) -> None:
    store = object_store(vault_home(business))
    store.path(digest_bytes(PDF).sha256).unlink()
    (business / CONTRACT).write_bytes(b"%PDF-1.7\nrewritten\n")
    findings = await check_vault(business)
    assert [f.where for f in findings] == ["seal 2"]
    assert findings[0].what.startswith(f"{CONTRACT}: no object")
    assert findings[0].what.endswith("so they are lost at this seal")
    assert await check_seal(business, 2) == findings


async def test_a_stale_pending_list_is_a_finding(business: Path) -> None:
    home = vault_home(business)
    state_file(home).write_text(VaultState(2, (1, 4)).to_yaml())
    findings = await check_vault(business)
    assert [str(f) for f in findings] == [
        "seal 1: listed as pending in the state, but every proof is "
        "complete or abandoned",
        "seal 4: listed as pending in the state, but the chain from seal 2 "
        "does not reach it",
    ]
    assert await check_seal(business, 1) == findings[:1]


async def test_a_missing_seal_is_a_finding(business: Path) -> None:
    [finding] = await check_seal(business, 3)
    assert finding.where == "seal 3"
    assert finding.what.startswith("seal 3: no record at ")
