"""The authority commands: the vault's authority directories under the
business directory's home, listed, added by type with the options the
type takes, enabled, disabled and removed.

Which options a type takes is one table here, since argparse offers every
option to every type; an option the type does not take, or one it needs
and did not get, is refused by name.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from taxtool.business import vault_home
from taxtool.errors import TaxError
from vault.authorities import config as authority_config
from vault.authorities import local_hmac, opentimestamps, rfc3161
from vault.authorities.config import (
    AuthorityConfig,
    AuthorityFile,
    ConfiguredAuthority,
    FileFromBytes,
    FileFromPath,
    collect_authorities,
    create_authority,
)
from vault.authorities.local_hmac import KEY_FILE, generate_hmac_key
from vault.authorities.rfc3161 import CHAIN_FILE

OPTIONS_BY_TYPE: Mapping[str, tuple[str, ...]] = {
    local_hmac.TYPE: (),
    rfc3161.TYPE: ("url", "chain"),
    opentimestamps.TYPE: ("calendar", "explorer"),
}


@dataclass(frozen=True)
class AuthorityOptions:
    """What `tax authority add` was given besides the name and type."""

    url: str | None = None
    chain: Path | None = None
    calendar: str | None = None
    explorer: str | None = None

    def given(self) -> dict[str, str | Path]:
        return {
            name: value
            for name, value in vars(self).items()
            if value is not None
        }


def _check_options(type_name: str, options: AuthorityOptions) -> None:
    takes = OPTIONS_BY_TYPE.get(type_name)
    if takes is None:
        raise TaxError(
            f"unknown authority type {type_name!r}: one of "
            f"{', '.join(OPTIONS_BY_TYPE)}"
        )
    given = options.given()
    for name in takes:
        if name not in given:
            raise TaxError(
                f"--{name} is needed for an authority of type {type_name}"
            )
    for name in given:
        if name not in takes:
            raise TaxError(f"--{name} is not an option of type {type_name}")


def _config_and_files(
    type_name: str, options: AuthorityOptions
) -> tuple[AuthorityConfig, Sequence[AuthorityFile]]:
    _check_options(type_name, options)
    match type_name:
        case local_hmac.TYPE:
            key = FileFromBytes(KEY_FILE, generate_hmac_key())
            return AuthorityConfig(type_name), [key]
        case rfc3161.TYPE:
            assert options.url is not None and options.chain is not None
            config = AuthorityConfig(type_name, settings={"url": options.url})
            return config, [FileFromPath(CHAIN_FILE, options.chain)]
        case _:
            settings = {
                "calendar": options.calendar,
                "explorer": options.explorer,
            }
            return AuthorityConfig(type_name, settings=settings), []


async def add_authority(
    root: Path, name: str, type_name: str, options: AuthorityOptions
) -> ConfiguredAuthority:
    """`tax authority add`: a new directory of the type, with a fresh key
    for the local type and the chain copied in for RFC 3161."""
    config, files = _config_and_files(type_name, options)
    return await create_authority(vault_home(root), name, config, files)


async def list_authorities(root: Path) -> list[ConfiguredAuthority]:
    """`tax authority list`: every authority directory, by name."""
    return await collect_authorities(vault_home(root))


async def set_authority_enabled(
    root: Path, name: str, enabled: bool
) -> ConfiguredAuthority:
    """`tax authority enable` and `disable`."""
    return await authority_config.set_authority_enabled(
        vault_home(root), name, enabled
    )


async def remove_authority(root: Path, name: str) -> None:
    """`tax authority rm`: delete the directory; the next seal records the
    authority as removed, and its proofs stay verifiable."""
    await authority_config.remove_authority(vault_home(root), name)


def describe_authority(configured: ConfiguredAuthority) -> str:
    """One line of `tax authority list`: the name, type, flag and the
    settings, as `tsa: rfc3161, enabled, url: https://...`."""
    config = configured.config
    words = [config.type, "enabled" if config.enabled else "disabled"]
    words.extend(f"{key}: {value}" for key, value in config.settings.items())
    return f"{configured.authority.name}: {', '.join(words)}"
