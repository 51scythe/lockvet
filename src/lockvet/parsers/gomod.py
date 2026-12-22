"""go.mod parser: extracts pinned `require` entries."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional

from lockvet.models import Dependency

_BLOCK_OPEN_RE = re.compile(r"^(require|replace|exclude|retract|tool)\s*\($")


def parse(path: Path, source: str, text: str) -> List[Dependency]:
    dependencies: List[Dependency] = []
    block: Optional[str] = None

    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue

        if block is not None:
            if line == ")" or line.startswith(")"):
                block = None
                continue
            if block == "require":
                _parse_require_body(line, source, number, dependencies)
            continue

        opened = _BLOCK_OPEN_RE.match(line)
        if opened:
            block = opened.group(1)
            continue

        if line.startswith("require "):
            _parse_require_body(line[len("require "):].strip(), source, number, dependencies)

    return dependencies


def _parse_require_body(body: str, source: str, line: int, out: List[Dependency]) -> None:
    tokens = body.split()
    if len(tokens) < 2:
        return
    module = tokens[0].strip('"')
    version = tokens[1].strip('"')
    # Pinned Go modules always carry a leading v (semver or pseudo-version).
    if not module or not version.startswith("v"):
        return
    out.append(Dependency(name=module, version=version, ecosystem="Go", source=source, line=line))
