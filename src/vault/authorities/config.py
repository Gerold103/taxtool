"""Authority directories: `authorities/<name>/` in the vault's home.

One directory is one authority, named by the directory. `authority.yaml`
holds `type`, `enabled` and the settings of that type; the files next to
it are the type's material, a key or a certificate chain. The type names
the class, and the class builds itself from the settings and the
directory, so this module knows no setting or file of any type.
"""

import asyncio
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Self

import yaml

from vault.authorities import Authority, local_hmac, opentimestamps, rfc3161
from vault.authorities.local_hmac import LocalHmacAuthority
from vault.authorities.opentimestamps import OpenTimestampsAuthority
from vault.authorities.rfc3161 import Rfc3161Authority
from vault.errors import VaultError
from vault.events import AUTHORITIES_DIR
from vault.removal import remove_tree
from vault.tree import check_path_component

AUTHORITY_FILE = "authority.yaml"
# The keys of authority.yaml that are not settings of the type.
TYPE_KEY = "type"
ENABLED_KEY = "enabled"

AUTHORITY_TYPES: Mapping[str, type[Authority]] = {
    local_hmac.TYPE: LocalHmacAuthority,
    rfc3161.TYPE: Rfc3161Authority,
    opentimestamps.TYPE: OpenTimestampsAuthority,
}


@dataclass(frozen=True)
class AuthorityConfig:
    """The content of `authority.yaml`: the type, whether new seals ask
    the authority, and the settings of the type."""

    type: str
    enabled: bool = True
    settings: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for key in (TYPE_KEY, ENABLED_KEY):
            if key in self.settings:
                raise VaultError(f"{key!r} is not a setting of an authority")

    def to_yaml(self) -> str:
        data = {TYPE_KEY: self.type, ENABLED_KEY: self.enabled, **self.settings}
        text: str = yaml.safe_dump(data, sort_keys=False)
        return text

    @classmethod
    def from_yaml(cls, text: str, what: str) -> Self:
        data = yaml.safe_load(text)
        if not isinstance(data, dict):
            raise VaultError(f"{what}: not a mapping")
        kind = data.get(TYPE_KEY)
        if not isinstance(kind, str):
            raise VaultError(f"{what}: {TYPE_KEY} is missing or not text")
        enabled = data.get(ENABLED_KEY, True)
        if not isinstance(enabled, bool):
            raise VaultError(f"{what}: {ENABLED_KEY} is not true or false")
        settings = {
            str(key): value
            for key, value in data.items()
            if key not in (TYPE_KEY, ENABLED_KEY)
        }
        return cls(kind, enabled, settings)


@dataclass(frozen=True)
class FileFromPath:
    """A file of the authority's directory, copied from `source`."""

    name: str
    source: Path


@dataclass(frozen=True)
class FileFromBytes:
    """A file of the authority's directory, written from `content`."""

    name: str
    content: bytes


type AuthorityFile = FileFromPath | FileFromBytes


@dataclass(frozen=True)
class ConfiguredAuthority:
    """One authority directory: what its config says and the authority
    the config describes."""

    config: AuthorityConfig
    authority: Authority


def authority_dir(home: Path, name: str) -> Path:
    return home / AUTHORITIES_DIR / check_path_component(name)


def _build_authority(
    name: str, config: AuthorityConfig, directory: Path
) -> Authority:
    kind = AUTHORITY_TYPES.get(config.type)
    if kind is None:
        raise VaultError(f"authority {name}: unknown type {config.type!r}")
    return kind.from_config(name, config.settings, directory)


def _load_authority(directory: Path) -> ConfiguredAuthority:
    name = directory.name
    path = directory / AUTHORITY_FILE
    if not path.is_file():
        raise VaultError(f"authority {name}: {path} is missing")
    config = AuthorityConfig.from_yaml(
        path.read_text(encoding="utf-8"), f"authority {name}: {path}"
    )
    return ConfiguredAuthority(
        config, _build_authority(name, config, directory)
    )


def _collect_authorities(home: Path) -> list[ConfiguredAuthority]:
    authorities = home / AUTHORITIES_DIR
    if not authorities.is_dir():
        return []
    found: list[ConfiguredAuthority] = []
    for entry in sorted(authorities.iterdir()):
        if not entry.is_dir():
            raise VaultError(f"{entry}: not an authority directory")
        found.append(_load_authority(entry))
    return found


async def collect_authorities(home: Path) -> list[ConfiguredAuthority]:
    """Every authority directory of the home, by name. Disabled ones are
    included, since completing and verifying their proofs still needs
    them; the caller seals with the enabled ones."""
    return await asyncio.to_thread(_collect_authorities, home)


def _write_file(directory: Path, file: AuthorityFile) -> None:
    target = directory / file.name
    match file:
        case FileFromPath():
            shutil.copyfile(file.source, target)
        case FileFromBytes():
            target.write_bytes(file.content)


def _create_authority(
    home: Path,
    name: str,
    config: AuthorityConfig,
    files: Sequence[AuthorityFile],
) -> ConfiguredAuthority:
    directory = authority_dir(home, name)
    for file in files:
        if check_path_component(file.name) == AUTHORITY_FILE:
            raise VaultError(
                f"authority {name}: {AUTHORITY_FILE} is the config, not a "
                "file of the type"
            )
    try:
        directory.mkdir(parents=True)
    except FileExistsError:
        raise VaultError(
            f"authority {name}: {directory} already exists"
        ) from None
    try:
        (directory / AUTHORITY_FILE).write_text(
            config.to_yaml(), encoding="utf-8"
        )
        for file in files:
            _write_file(directory, file)
        return _load_authority(directory)
    except OSError as exc:
        remove_tree(directory, home)
        raise VaultError(f"authority {name}: {exc}") from exc
    except VaultError:
        remove_tree(directory, home)
        raise


async def create_authority(
    home: Path,
    name: str,
    config: AuthorityConfig,
    files: Sequence[AuthorityFile] = (),
) -> ConfiguredAuthority:
    """Create `authorities/NAME/` with the config and the files, and load
    the authority from it as every later run will. If the type rejects
    what was written, the directory is removed again and nothing is left
    behind."""
    return await asyncio.to_thread(_create_authority, home, name, config, files)
