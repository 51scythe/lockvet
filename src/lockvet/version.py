"""Small dependency-free version comparator good enough to order fix versions."""

from __future__ import annotations

import re

_TOKEN_RE = re.compile(r"\d+|[A-Za-z]+")
_PRE_RANK = {"dev": 0, "a": 1, "alpha": 1, "b": 2, "beta": 2, "c": 3, "rc": 3, "pre": 3, "preview": 3}


def compare_versions(a: str, b: str) -> int:
    """Return -1, 0 or 1. Never raises; unknown syntax falls back to string compare."""
    try:
        return _compare(a, b)
    except Exception:
        return (a > b) - (a < b)


def _strip_v(value: str) -> str:
    value = value.strip()
    if len(value) > 1 and value[0] in "vV" and value[1].isdigit():
        return value[1:]
    return value


def _split(value: str):
    value = _strip_v(value).split("+", 1)[0]
    if "-" in value:
        core, pre = value.split("-", 1)
        return core, pre
    # PEP 440 style with no separator: 1.0rc1, 2.1b2
    match = re.match(r"^(\d+(?:\.\d+)*)([A-Za-z].*)$", value)
    if match:
        return match.group(1), match.group(2)
    return value, None


def _compare(a: str, b: str) -> int:
    a_core, a_pre = _split(a)
    b_core, b_pre = _split(b)
    core = _compare_core(a_core, b_core)
    if core != 0:
        return core
    if a_pre is None and b_pre is None:
        return 0
    if a_pre is None:
        return 1  # a release outranks its pre-releases
    if b_pre is None:
        return -1
    return _compare_pre(a_pre, b_pre)


def _compare_core(a: str, b: str) -> int:
    parts_a = a.split(".")
    parts_b = b.split(".")
    for index in range(max(len(parts_a), len(parts_b))):
        left = parts_a[index] if index < len(parts_a) else "0"
        right = parts_b[index] if index < len(parts_b) else "0"
        result = _compare_tokens(_TOKEN_RE.findall(left), _TOKEN_RE.findall(right))
        if result != 0:
            return result
    return 0


def _compare_pre(a: str, b: str) -> int:
    tokens_a = _TOKEN_RE.findall(a.lower())
    tokens_b = _TOKEN_RE.findall(b.lower())
    for index in range(max(len(tokens_a), len(tokens_b))):
        if index >= len(tokens_a):
            return -1
        if index >= len(tokens_b):
            return 1
        left, right = tokens_a[index], tokens_b[index]
        if left.isdigit() and right.isdigit():
            result = _cmp(int(left), int(right))
        elif left.isdigit():
            result = -1  # numeric identifiers sort below alphanumeric ones
        elif right.isdigit():
            result = 1
        else:
            result = _cmp(_PRE_RANK.get(left, 10), _PRE_RANK.get(right, 10))
            if result == 0:
                result = _cmp(left, right)
        if result != 0:
            return result
    return 0


def _compare_tokens(tokens_a, tokens_b) -> int:
    for index in range(max(len(tokens_a), len(tokens_b))):
        if index >= len(tokens_a):
            return -1
        if index >= len(tokens_b):
            return 1
        left, right = tokens_a[index], tokens_b[index]
        if left.isdigit() and right.isdigit():
            result = _cmp(int(left), int(right))
        elif left.isdigit():
            result = 1
        elif right.isdigit():
            result = -1
        else:
            result = _cmp(left.lower(), right.lower())
        if result != 0:
            return result
    return 0


def _cmp(a, b) -> int:
    return (a > b) - (a < b)
