"""Errors raised by lockfile discovery/parsing."""


class LockfileError(Exception):
    """A lockfile is missing, unreadable, malformed, or unsupported."""
