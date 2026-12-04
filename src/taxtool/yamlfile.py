"""Reading the YAML files the owner edits by hand.

The safe loader, with one addition: a mapping with a duplicate key is
refused. PyYAML keeps the last value silently, and a duplicated id in a
master file is exactly the mistake worth catching. The error says what is
wrong and on which line; the caller names the file.
"""

from pathlib import Path
from typing import Any

import yaml

from taxtool.errors import TaxError


class _Loader(yaml.SafeLoader):
    def construct_mapping(
        self, node: yaml.MappingNode, deep: bool = False
    ) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark
                )
            seen.add(key)
        return super().construct_mapping(node, deep)


def read_yaml_file(path: Path) -> Any:
    """The file's YAML as Python values. Raises TaxError, without the
    file's name, when it cannot be read or is not YAML."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise TaxError(f"cannot read: {error.strerror}") from error
    try:
        return yaml.load(text, Loader=_Loader)  # noqa: S506 - SafeLoader
    except yaml.MarkedYAMLError as error:
        line = error.problem_mark.line + 1 if error.problem_mark else "?"
        raise TaxError(f"line {line}: {error.problem}") from error
    except yaml.YAMLError as error:
        raise TaxError(f"not YAML: {error}") from error
