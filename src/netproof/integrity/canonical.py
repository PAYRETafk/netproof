"""Canonical serialisation and hashing of report contents (RFC 8785 + SHA-256).

Floats are rejected: their textual form is the usual reason two languages hash
the "same" JSON differently. Callers scale to integers first.
"""

from __future__ import annotations

import hashlib
from typing import Any

import rfc8785

MAX_SAFE_INT = 2**53 - 1  # JavaScript reads larger integers imprecisely


class NotCanonical(ValueError):
    pass


def _check(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise NotCanonical(f"{path}: integer outside the safe range")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise NotCanonical(f"{path}: non-string key")
            _check(v, f"{path}.{k}")
        return
    if isinstance(value, list):
        for i, v in enumerate(value):
            _check(v, f"{path}[{i}]")
        return
    raise NotCanonical(f"{path}: {type(value).__name__} is not allowed")


def canonical_bytes(content: dict[str, Any]) -> bytes:
    _check(content)
    return rfc8785.dumps(content)


def content_hash(content: dict[str, Any]) -> bytes:
    return hashlib.sha256(canonical_bytes(content)).digest()


def scaled(x: float, factor: int = 1_000_000) -> int:
    """Fixed-point integer, clamped to the safe range."""
    if x != x:
        raise NotCanonical("NaN cannot be reported")
    limit = float(MAX_SAFE_INT)
    return int(round(max(-limit, min(limit, float(x) * factor))))
