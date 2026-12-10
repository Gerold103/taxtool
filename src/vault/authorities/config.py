"""Authority directories: `authorities/<name>/` in the vault's home.

One directory is one authority, named by the directory. `authority.yaml`
holds `type`, `enabled` and the settings of that type; the files next to
it are the type's material, a key or a certificate chain. The type names
the class, and the class builds itself from the settings and the
directory, so this module knows no setting or file of any type.
"""

import asyncio
import os
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Self

import yaml

from vault.authorities import Authority, local_hmac, opentimestamps, rfc3161
from vault.authorities.local_hmac import LocalHmacAuthority
from vault.authorities.opentimestamps import OpenTimestampsAuthority
from vault.authorities.rfc3161 import Rfc3161Authority
from vault.errors import VaultError
from vault.events import AUTHORITIES_DIR
from vault.manifest import Manifest
from vault.removal import remove_tree
from vault.seal import (
    VAR_DIR,
    Failed,
    Seal,
    home_relative_to_root,
    object_store,
)
from vault.tree import check_path_component, read_subtree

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


def _clear_scratch(home: Path) -> Path:
    scratch = home / VAR_DIR / AUTHORITIES_DIR
    if scratch.is_dir():
        remove_tree(scratch, home)
    return scratch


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
    if directory.exists():
        raise VaultError(f"authority {name}: {directory} already exists")
    build = _clear_scratch(home) / name
    try:
        build.mkdir(parents=True)
        (build / AUTHORITY_FILE).write_text(config.to_yaml(), encoding="utf-8")
        for file in files:
            _write_file(build, file)
        _load_authority(build)
        directory.parent.mkdir(exist_ok=True)
        os.rename(build, directory)
    except OSError as exc:
        raise VaultError(f"authority {name}: {exc}") from exc
    finally:
        _clear_scratch(home)
    # Loaded again from its final place: the authority remembers the
    # paths of its files.
    return _load_authority(directory)


def _write_rebuilt_file(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


async def _load_sealed_authority(
    root: Path,
    home: Path,
    seal: Seal,
    listed: Manifest,
    prefix: str,
    name: str,
) -> Authority:
    """One authority rebuilt under `var/authorities/<name>/` from the
    files the seal's tree lists under `prefix`, its directory in the
    home relative to the data root."""
    files = {
        path: digest
        for path, digest in listed.files.items()
        if path.startswith(prefix)
    }
    if prefix + AUTHORITY_FILE not in files:
        raise VaultError(
            f"authority {name}: seal {seal.id} does not list "
            f"{prefix}{AUTHORITY_FILE}"
        )
    store = object_store(home)
    build = home / VAR_DIR / AUTHORITIES_DIR / name
    for path, digest in files.items():
        try:
            data = await store.get(digest, root / path)
        except VaultError as error:
            raise VaultError(
                f"authority {name}: seal {seal.id}: {path}: {error}"
            ) from error
        await asyncio.to_thread(
            _write_rebuilt_file, build / path.removeprefix(prefix), data
        )
    loaded = await asyncio.to_thread(_load_authority, build)
    return loaded.authority


async def load_sealed_authorities(
    root: Path, home: Path, seal: Seal
) -> dict[str, Authority | Failed]:
    """Every authority the seal's record names, as the seal's own tree
    lists it: the files under `authorities/<name>/` in that tree, read
    through the store with the data root as the fallback, rebuilt under
    the scratch space and loaded from there, so that a proof is checked
    with the key or chain in force when it was made, whatever the
    directory holds today. Only the `authorities/` part of the tree is
    read. An authority the tree does not list or that does not load is
    Failed with the reason, and the others are unaffected."""
    inside = home_relative_to_root(root, home)
    listed = await read_subtree(
        object_store(home), seal.record.tree, str(inside / AUTHORITIES_DIR)
    )
    await asyncio.to_thread(_clear_scratch, home)
    authorities: dict[str, Authority | Failed] = {}
    for name in seal.record.authorities:
        prefix = f"{inside / AUTHORITIES_DIR / check_path_component(name)}/"
        try:
            authorities[name] = await _load_sealed_authority(
                root, home, seal, listed, prefix, name
            )
        except VaultError as error:
            authorities[name] = Failed(str(error))
    return authorities


async def create_authority(
    home: Path,
    name: str,
    config: AuthorityConfig,
    files: Sequence[AuthorityFile] = (),
) -> ConfiguredAuthority:
    """Create `authorities/NAME/` with the config and the files. The
    directory is built under the home's scratch space and loaded there as
    every later run will load it, then moved into place in one rename, so
    `authorities/` never receives a directory that does not load."""
    return await asyncio.to_thread(_create_authority, home, name, config, files)


def _existing_authority_dir(home: Path, name: str) -> Path:
    directory = authority_dir(home, name)
    if not directory.is_dir():
        raise VaultError(f"authority {name}: no directory {directory}")
    return directory


def _set_authority_enabled(
    home: Path, name: str, enabled: bool
) -> ConfiguredAuthority:
    directory = _existing_authority_dir(home, name)
    loaded = _load_authority(directory)
    config = replace(loaded.config, enabled=enabled)
    (directory / AUTHORITY_FILE).write_text(config.to_yaml(), encoding="utf-8")
    return ConfiguredAuthority(config, loaded.authority)


async def set_authority_enabled(
    home: Path, name: str, enabled: bool
) -> ConfiguredAuthority:
    """Write `authorities/NAME/authority.yaml` with the flag set and the
    type and settings as they were; the directory must load."""
    return await asyncio.to_thread(_set_authority_enabled, home, name, enabled)


def _remove_authority(home: Path, name: str) -> None:
    remove_tree(_existing_authority_dir(home, name), home)


async def remove_authority(home: Path, name: str) -> None:
    """Delete `authorities/NAME/`; the next seal records the authority as
    removed, and its proofs stay verifiable from the seals' trees."""
    await asyncio.to_thread(_remove_authority, home, name)
