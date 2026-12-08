from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from support.local_tsa import CHAIN
from vault.authorities import Complete, local_hmac, opentimestamps, rfc3161
from vault.authorities.config import (
    AUTHORITY_FILE,
    AUTHORITY_TYPES,
    AuthorityConfig,
    AuthorityFile,
    ConfiguredAuthority,
    FileFromBytes,
    FileFromPath,
    authority_dir,
    collect_authorities,
    create_authority,
    remove_authority,
    set_authority_enabled,
)
from vault.authorities.local_hmac import (
    KEY_FILE,
    LocalHmacAuthority,
    generate_hmac_key,
)
from vault.authorities.opentimestamps import OpenTimestampsAuthority
from vault.authorities.rfc3161 import CHAIN_FILE, Rfc3161Authority
from vault.errors import VaultError
from vault.hashing import digest_bytes
from vault.seal import VAR_DIR

ROOT = digest_bytes(b"root record").sha256
NOW = datetime(2026, 12, 2, 9, 0, tzinfo=UTC)
TSA_SETTINGS = {"url": "https://tsa.example/tsr"}
OTS_SETTINGS = {
    "calendar": "https://calendar.example",
    "explorer": "https://explorer.example/api",
}


@pytest.fixture
def home(tmp_path: Path) -> Path:
    path = tmp_path / ".app" / ".vault"
    path.mkdir(parents=True)
    return path


async def create_local(home: Path, name: str = "local") -> ConfiguredAuthority:
    return await create_authority(
        home,
        name,
        AuthorityConfig(local_hmac.TYPE),
        [FileFromBytes(KEY_FILE, generate_hmac_key())],
    )


async def create_tsa(home: Path, name: str = "tsa") -> ConfiguredAuthority:
    return await create_authority(
        home,
        name,
        AuthorityConfig(rfc3161.TYPE, settings=TSA_SETTINGS),
        [FileFromPath(CHAIN_FILE, CHAIN)],
    )


async def create_ots(home: Path, name: str = "ots") -> ConfiguredAuthority:
    return await create_authority(
        home, name, AuthorityConfig(opentimestamps.TYPE, False, OTS_SETTINGS)
    )


def scratch_is_empty(home: Path) -> bool:
    scratch = home / VAR_DIR
    return not scratch.exists() or list(scratch.iterdir()) == []


def test_every_type_names_its_class() -> None:
    assert {
        "local-hmac-sha256": LocalHmacAuthority,
        "rfc3161": Rfc3161Authority,
        "opentimestamps": OpenTimestampsAuthority,
    } == AUTHORITY_TYPES


async def test_local_authority_is_created_with_a_working_key(
    home: Path, tmp_path: Path
) -> None:
    created = await create_local(home)
    directory = authority_dir(home, "local")
    assert created.config == AuthorityConfig("local-hmac-sha256")
    assert isinstance(created.authority, LocalHmacAuthority)
    assert created.authority.name == "local"
    assert created.authority.key_file == directory / KEY_FILE
    assert yaml.safe_load((directory / AUTHORITY_FILE).read_text()) == {
        "type": "local-hmac-sha256",
        "enabled": True,
    }
    proof_dir = tmp_path / "proof"
    proof_dir.mkdir()
    stamped = await created.authority.stamp(ROOT, NOW, proof_dir)
    assert await created.authority.verify(ROOT, proof_dir) == stamped


def test_generated_keys_are_hex_lines_and_differ() -> None:
    first, second = generate_hmac_key(), generate_hmac_key()
    assert first != second
    for key in (first, second):
        text = key.decode()
        assert text.endswith("\n")
        assert len(bytes.fromhex(text.strip())) == local_hmac.KEY_BYTES


async def test_rfc3161_authority_copies_the_chain_and_takes_the_url(
    home: Path,
) -> None:
    created = await create_tsa(home)
    directory = authority_dir(home, "tsa")
    assert isinstance(created.authority, Rfc3161Authority)
    assert created.authority.url == TSA_SETTINGS["url"]
    assert created.authority.chain_file == directory / CHAIN_FILE
    assert (directory / CHAIN_FILE).read_bytes() == CHAIN.read_bytes()
    assert yaml.safe_load((directory / AUTHORITY_FILE).read_text()) == {
        "type": "rfc3161",
        "enabled": True,
        **TSA_SETTINGS,
    }


async def test_opentimestamps_authority_has_settings_only(home: Path) -> None:
    created = await create_ots(home)
    assert isinstance(created.authority, OpenTimestampsAuthority)
    assert created.authority.calendar == OTS_SETTINGS["calendar"]
    assert created.authority.explorer == OTS_SETTINGS["explorer"]
    assert created.config.enabled is False
    assert sorted(p.name for p in authority_dir(home, "ots").iterdir()) == [
        AUTHORITY_FILE
    ]


async def test_collect_returns_every_directory_by_name(home: Path) -> None:
    created = [
        await create_ots(home),
        await create_local(home),
        await create_tsa(home),
    ]
    collected = await collect_authorities(home)
    assert [c.authority.name for c in collected] == ["local", "ots", "tsa"]
    assert [c.config for c in collected] == [
        created[1].config,
        created[0].config,
        created[2].config,
    ]
    by_name = {c.authority.name: c.authority for c in collected}
    assert isinstance(by_name["local"], LocalHmacAuthority)
    assert isinstance(by_name["ots"], OpenTimestampsAuthority)
    assert isinstance(by_name["tsa"], Rfc3161Authority)
    assert by_name["tsa"].url == TSA_SETTINGS["url"]


async def test_collect_without_the_directory_is_empty(home: Path) -> None:
    assert await collect_authorities(home) == []


async def test_enabled_defaults_to_true_when_absent(home: Path) -> None:
    directory = authority_dir(home, "tsa")
    directory.mkdir(parents=True)
    (directory / AUTHORITY_FILE).write_text(yaml.safe_dump({
        "type": "rfc3161",
        "url": TSA_SETTINGS["url"],
    }))  # fmt: skip
    (directory / CHAIN_FILE).write_bytes(CHAIN.read_bytes())
    [collected] = await collect_authorities(home)
    assert collected.config == AuthorityConfig("rfc3161", True, TSA_SETTINGS)


async def test_settings_keep_their_yaml_types(home: Path) -> None:
    config = AuthorityConfig(
        opentimestamps.TYPE, settings={**OTS_SETTINGS, "retries": 3}
    )
    created = await create_authority(home, "ots", config)
    [collected] = await collect_authorities(home)
    assert created.config == collected.config == config
    assert collected.config.settings["retries"] == 3


@pytest.mark.parametrize("key", ["type", "enabled"])
def test_the_fixed_keys_are_not_settings(key: str) -> None:
    with pytest.raises(VaultError, match="not a setting"):
        AuthorityConfig(local_hmac.TYPE, settings={key: "x"})


@pytest.mark.parametrize(
    ("config", "files", "problem"),
    [
        (AuthorityConfig("notary"), [], "unknown type 'notary'"),
        (AuthorityConfig(rfc3161.TYPE), [], "setting 'url' is missing"),
        (
            AuthorityConfig(rfc3161.TYPE, settings={"url": 7}),
            [FileFromPath(CHAIN_FILE, CHAIN)],
            "setting 'url' is not text",
        ),
        (
            AuthorityConfig(rfc3161.TYPE, settings=TSA_SETTINGS),
            [],
            f"{CHAIN_FILE} is missing",
        ),
        (AuthorityConfig(local_hmac.TYPE), [], f"{KEY_FILE} is missing"),
        (
            AuthorityConfig(opentimestamps.TYPE, settings={"calendar": "c"}),
            [],
            "setting 'explorer' is missing",
        ),
        (
            AuthorityConfig(local_hmac.TYPE),
            [FileFromPath(KEY_FILE, Path("/nowhere/key"))],
            "/nowhere/key",
        ),
        (
            AuthorityConfig(local_hmac.TYPE),
            [FileFromBytes(AUTHORITY_FILE, b"type: x\n")],
            "is the config",
        ),
        (
            AuthorityConfig(local_hmac.TYPE),
            [FileFromBytes("sub/key", b"")],
            "not a single path component",
        ),
    ],
)
async def test_a_refused_create_leaves_nothing_behind(
    home: Path,
    config: AuthorityConfig,
    files: list[AuthorityFile],
    problem: str,
) -> None:
    with pytest.raises(VaultError, match=problem):
        await create_authority(home, "new", config, files)
    assert not authority_dir(home, "new").exists()
    assert scratch_is_empty(home)
    assert await collect_authorities(home) == []


async def test_a_created_authority_works_from_its_directory(
    home: Path, tmp_path: Path
) -> None:
    leftover = home / VAR_DIR / "authorities" / "old" / "key"
    leftover.parent.mkdir(parents=True)
    leftover.write_bytes(b"from a crash")
    created = await create_local(home)
    assert scratch_is_empty(home)
    assert not leftover.exists()
    proof = tmp_path / "proof"
    proof.mkdir()
    assert await created.authority.stamp(ROOT, NOW, proof) == Complete(NOW)


@pytest.mark.parametrize("name", ["", "a/b", "..", "."])
async def test_a_name_is_one_path_component(home: Path, name: str) -> None:
    with pytest.raises(VaultError):
        await create_local(home, name)
    assert sorted(home.iterdir()) in ([], [home / "authorities"])
    assert await collect_authorities(home) == []


async def test_an_existing_directory_is_kept(home: Path) -> None:
    before = await create_local(home)
    directory = authority_dir(home, "local")
    key = (directory / KEY_FILE).read_bytes()
    with pytest.raises(VaultError, match="already exists"):
        await create_local(home)
    assert (directory / KEY_FILE).read_bytes() == key
    [collected] = await collect_authorities(home)
    assert collected.config == before.config


async def test_a_stray_file_among_the_directories_is_an_error(
    home: Path,
) -> None:
    await create_local(home)
    (home / "authorities" / "notes.txt").write_text("remember\n")
    with pytest.raises(VaultError, match="notes.txt: not an authority"):
        await collect_authorities(home)


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ("- a list\n", "not a mapping"),
        ("enabled: true\n", "type is missing"),
        ("type: 5\n", "type is missing or not text"),
        ("type: local-hmac-sha256\nenabled: yes please\n", "not true or false"),
        ("type: notary\n", "unknown type 'notary'"),
    ],
)
async def test_a_broken_config_names_its_file(
    home: Path, text: str, problem: str
) -> None:
    await create_local(home)
    path = authority_dir(home, "local") / AUTHORITY_FILE
    path.write_text(text)
    with pytest.raises(VaultError, match=problem) as failure:
        await collect_authorities(home)
    assert str(path) in str(failure.value) or "unknown type" in problem


async def test_a_directory_without_a_config_is_an_error(home: Path) -> None:
    await create_local(home)
    (authority_dir(home, "local") / AUTHORITY_FILE).unlink()
    with pytest.raises(VaultError, match=f"{AUTHORITY_FILE} is missing"):
        await collect_authorities(home)


async def test_a_lost_material_file_is_an_error(home: Path) -> None:
    await create_local(home)
    (authority_dir(home, "local") / KEY_FILE).unlink()
    with pytest.raises(VaultError, match=f"{KEY_FILE} is missing"):
        await collect_authorities(home)


def test_config_round_trips_through_yaml() -> None:
    config = AuthorityConfig(rfc3161.TYPE, False, TSA_SETTINGS)
    text = config.to_yaml()
    assert text.splitlines()[0] == "type: rfc3161"
    assert AuthorityConfig.from_yaml(text, "x") == config


async def test_an_authority_is_disabled_and_enabled_in_place(
    home: Path,
) -> None:
    await create_tsa(home)
    disabled = await set_authority_enabled(home, "tsa", False)
    assert disabled.config == AuthorityConfig(rfc3161.TYPE, False, TSA_SETTINGS)
    [collected] = await collect_authorities(home)
    assert collected.config == disabled.config
    assert (authority_dir(home, "tsa") / CHAIN_FILE).is_file()
    enabled = await set_authority_enabled(home, "tsa", True)
    assert enabled.config == AuthorityConfig(rfc3161.TYPE, True, TSA_SETTINGS)
    text = (authority_dir(home, "tsa") / AUTHORITY_FILE).read_text()
    assert (
        text == "type: rfc3161\nenabled: true\nurl: https://tsa.example/tsr\n"
    )


async def test_an_authority_is_removed_whole(home: Path) -> None:
    await create_local(home)
    await create_ots(home)
    await remove_authority(home, "local")
    assert not authority_dir(home, "local").exists()
    [collected] = await collect_authorities(home)
    assert collected.authority.name == "ots"


@pytest.mark.parametrize("name", ["nobody", "a/b"])
async def test_a_missing_authority_cannot_be_changed_or_removed(
    home: Path, name: str
) -> None:
    await create_local(home)
    with pytest.raises(VaultError):
        await set_authority_enabled(home, name, False)
    with pytest.raises(VaultError):
        await remove_authority(home, name)
    [collected] = await collect_authorities(home)
    assert collected.config.enabled
