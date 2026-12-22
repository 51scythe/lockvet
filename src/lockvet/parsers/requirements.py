"""Pinned requirements.txt parser (pip freeze / pip-compile output)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List

from lockvet.models import Dependency

# name[extras] == version -- anything else (ranges, URLs, unpinned names) is
# not a locked dependency and is skipped.
_PINNED_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*(?P<version>[^\s;#]+)"
)


def parse(path: Path, source: str, text: str) -> List[Dependency]:
    dependencies: List[Dependency] = []
    # Join backslash-continued lines while remembering where each logical line started.
    logical: List[tuple[int, str]] = []
    buffer = ""
    start_line = 1
    for number, raw in enumerate(text.splitlines(), start=1):
        stripped_comment = _strip_comment(raw).rstrip()
        if not buffer:
            start_line = number
        if stripped_comment.endswith("\\"):
            buffer += stripped_comment[:-1] + " "
            continue
        buffer += stripped_comment
        if buffer.strip():
            logical.append((start_line, buffer))
        buffer = ""
    if buffer.strip():
        logical.append((start_line, buffer))

    for line_number, line in logical:
        line = line.strip()
        if not line or line.startswith("-"):
            # Options: -r, -c, -e, --index-url, --hash, ...
            continue
        match = _PINNED_RE.match(line)
        if not match:
            continue
        version = match.group("version")
        if "*" in version:
            continue
        dependencies.append(
            Dependency(
                name=match.group("name"),
                version=version,
                ecosystem="PyPI",
                source=source,
                line=line_number,
            )
        )
    return dependencies


def _strip_comment(line: str) -> str:
    # A comment starts at '#' only at line start or after whitespace, so URL
    # fragments like #egg=... survive (those lines are skipped as options anyway).
    for index, char in enumerate(line):
        if char == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line
