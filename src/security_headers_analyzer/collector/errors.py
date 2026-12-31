"""Exception types for the collector. All scan-time failures derive from ScanError."""

from __future__ import annotations


class ScanError(RuntimeError):
    """The scan could not be completed (blocked target, network failure, redirect loop)."""


class NetworkError(ScanError):
    """A connection, TLS or protocol failure while talking to a validated target."""


class BudgetExceeded(ScanError):
    """The per-scan request budget was used up."""


class OutOfScope(ScanError):
    """A request (initial target, redirect hop or probe) is outside the authorised scope."""
