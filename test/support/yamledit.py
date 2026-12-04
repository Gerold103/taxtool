"""Editing a YAML file in a business directory the way an owner with an
editor would: load it, change one thing, write it back."""

from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

type Edit = Callable[[dict[str, Any]], None]


def _parent_of(data: dict[str, Any], path: str) -> tuple[dict[str, Any], str]:
    target = data
    *parents, last = path.split(".")
    for key in parents:
        target = target[key]
    return target, last


def set_key(path: str, value: Any) -> Edit:
    """Set the dotted `path` to `value`, adding the key if needed."""

    def edit(data: dict[str, Any]) -> None:
        target, last = _parent_of(data, path)
        target[last] = value

    return edit


def drop_key(path: str) -> Edit:
    def edit(data: dict[str, Any]) -> None:
        target, last = _parent_of(data, path)
        del target[last]

    return edit


def edit_yaml_file(path: Path, edit: Edit) -> None:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    edit(data)
    text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    path.write_text(text, encoding="utf-8")
