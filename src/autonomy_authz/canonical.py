"""Canonical serialization helpers shared by policy and certificate code."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable


def canonical_json(value: Any) -> str:
    """Return stable UTF-8-safe JSON with no insignificant whitespace."""

    return json.dumps(
        value,
        ensure_ascii=True,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def canonical_lines(lines: Iterable[str]) -> str:
    """Join canonical certificate records with exactly one final LF."""

    return "\n".join(lines) + "\n"

