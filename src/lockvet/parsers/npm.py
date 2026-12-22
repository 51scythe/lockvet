"""package-lock.json parser (npm lockfile v1, v2 and v3)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

from lockvet.errors import LockfileError
from lockvet.models import Dependency

# Recursion guard for the v1 nested `dependencies` tree.
_MAX_DEPTH = 64


def parse(path: Path, source: str, text: str) -> List[Dependency]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LockfileError(f"{source}: invalid JSON at line {exc.lineno}: {exc.msg}") from exc

    if not isinstance(data, dict):
        raise LockfileError(f"{source}: expected a JSON object at the top level")

    dependencies: List[Dependency] = []
    packages = data.get("packages")

    if isinstance(packages, dict):
        # v2/v3: flat map keyed by install path, e.g. "node_modules/lodash".
        for key in sorted(packages):
            entry = packages[key]
            if not isinstance(entry, dict) or "node_modules/" not in key:
                continue
            version = entry.get("version")
            if not isinstance(version, str) or not version:
                continue
            name = entry.get("name")
            if not isinstance(name, str) or not name:
                name = key.rsplit("node_modules/", 1)[-1]
            dependencies.append(Dependency(name=name, version=version, ecosystem="npm", source=source))
        return dependencies

    # v1: nested `dependencies` map keyed by package name.
    root = data.get("dependencies")
    if isinstance(root, dict):
        stack = [(root, 0)]
        while stack:
            tree, depth = stack.pop()
            if depth > _MAX_DEPTH:
                raise LockfileError(f"{source}: dependencies nested deeper than {_MAX_DEPTH} levels")
            for name in sorted(tree):
                entry = tree[name]
                if not isinstance(entry, dict):
                    continue
                version = entry.get("version")
                if isinstance(version, str) and version:
                    dependencies.append(
                        Dependency(name=name, version=version, ecosystem="npm", source=source)
                    )
                children = entry.get("dependencies")
                if isinstance(children, dict):
                    stack.append((children, depth + 1))
    return dependencies
