from pathlib import Path

import pytest

from support.business import seal_everything
from support.local_tsa import CHAIN
from support.seals import LATER, NOW
from taxtool.authority import (
    AuthorityOptions,
    add_authority,
    describe_authority,
    list_authorities,
    remove_authority,
    set_authority_enabled,
)
from taxtool.business import vault_home
from taxtool.errors import TaxError
from taxtool.init import init_business_dir
from taxtool.status import read_status
from vault.authorities.config import AuthorityConfig
from vault.authorities.rfc3161 import CHAIN_FILE, Rfc3161Authority
from vault.errors import VaultError
from vault.events import AuthorityAdded, AuthorityChanged, AuthorityRemoved

TSA = AuthorityOptions(url="https://tsa.example/tsr", chain=CHAIN)
OTS = AuthorityOptions(
    calendar="https://calendar.example", explorer="https://explorer.example"
)


@pytest.fixture
async def business(tmp_path: Path) -> Path:
    root = tmp_path / "biz"
    await init_business_dir(root, NOW)
    return root


async def test_add_builds_each_type_from_its_options(business: Path) -> None:
    tsa = await add_authority(business, "tsa", "rfc3161", TSA)
    assert tsa.config == AuthorityConfig(
        "rfc3161", True, {"url": "https://tsa.example/tsr"}
    )
    assert isinstance(tsa.authority, Rfc3161Authority)
    chain = vault_home(business) / "authorities" / "tsa" / CHAIN_FILE
    assert chain.read_bytes() == CHAIN.read_bytes()
    ots = await add_authority(business, "ots", "opentimestamps", OTS)
    assert ots.config.settings == {
        "calendar": "https://calendar.example",
        "explorer": "https://explorer.example",
    }
    second = await add_authority(
        business, "second", "local-hmac-sha256", AuthorityOptions()
    )
    key = vault_home(business) / "authorities" / "second" / "key"
    assert len(bytes.fromhex(key.read_text().strip())) == 32
    assert second.config == AuthorityConfig("local-hmac-sha256")
    assert [
        describe_authority(c) for c in await list_authorities(business)
    ] == [
        "local: local-hmac-sha256, enabled",
        "ots: opentimestamps, enabled, calendar: https://calendar.example, "
        "explorer: https://explorer.example",
        "second: local-hmac-sha256, enabled",
        "tsa: rfc3161, enabled, url: https://tsa.example/tsr",
    ]


@pytest.mark.parametrize(
    ("type_name", "options", "problem"),
    [
        ("notary", AuthorityOptions(), "unknown authority type 'notary'"),
        (
            "rfc3161",
            AuthorityOptions(url="https://tsa.example/tsr"),
            "--chain is needed for an authority of type rfc3161",
        ),
        (
            "opentimestamps",
            AuthorityOptions(calendar="https://c.example"),
            "--explorer is needed for an authority of type opentimestamps",
        ),
        (
            "local-hmac-sha256",
            AuthorityOptions(url="https://tsa.example/tsr"),
            "--url is not an option of type local-hmac-sha256",
        ),
        (
            "rfc3161",
            AuthorityOptions(
                url="https://tsa.example/tsr",
                chain=CHAIN,
                calendar="https://c.example",
            ),
            "--calendar is not an option of type rfc3161",
        ),
    ],
)
async def test_add_refuses_the_wrong_options(
    business: Path, type_name: str, options: AuthorityOptions, problem: str
) -> None:
    with pytest.raises(TaxError, match=problem):
        await add_authority(business, "new", type_name, options)
    assert [c.authority.name for c in await list_authorities(business)] == [
        "local"
    ]


async def test_add_refuses_a_missing_chain_file(
    business: Path, tmp_path: Path
) -> None:
    options = AuthorityOptions(
        url="https://tsa.example/tsr", chain=tmp_path / "x"
    )
    with pytest.raises(VaultError, match="authority tsa"):
        await add_authority(business, "tsa", "rfc3161", options)
    assert not (vault_home(business) / "authorities" / "tsa").exists()


async def test_enable_disable_and_rm_show_in_the_status(
    business: Path,
) -> None:
    await add_authority(
        business, "second", "local-hmac-sha256", AuthorityOptions()
    )
    assert (await read_status(business)).vault_events == [
        AuthorityAdded("second")
    ]
    await seal_everything(business, LATER)
    disabled = await set_authority_enabled(business, "second", False)
    assert describe_authority(disabled) == "second: local-hmac-sha256, disabled"
    assert (await read_status(business)).vault_events == [
        AuthorityChanged("second")
    ]
    enabled = await set_authority_enabled(business, "second", True)
    assert enabled.config.enabled
    assert (await read_status(business)).vault_events == []
    await remove_authority(business, "second")
    assert (await read_status(business)).vault_events == [
        AuthorityRemoved("second")
    ]
    assert [c.authority.name for c in await list_authorities(business)] == [
        "local"
    ]
    with pytest.raises(VaultError, match="no directory"):
        await remove_authority(business, "second")
