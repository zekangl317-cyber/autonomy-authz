"""Stable error types and process exit codes used by the JSON CLI."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping


EXIT_SUCCESS = 0
EXIT_INPUT = 2
EXIT_POLICY_DENIED = 3
EXIT_UNSATISFIABLE = 4
EXIT_IO = 5
EXIT_INTERNAL = 6


@dataclass(slots=True)
class AuthzError(Exception):
    code: str
    message: str
    exit_code: int = EXIT_INPUT
    details: Mapping[str, Any] = field(default_factory=dict)

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"

    def as_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            result["details"] = dict(self.details)
        return result

