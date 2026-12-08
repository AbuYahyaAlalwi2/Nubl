"""Shared authorization errors used by scope validation components."""


class ScopeDenied(PermissionError):
    """Raised whenever an operation cannot be proven authorized."""
