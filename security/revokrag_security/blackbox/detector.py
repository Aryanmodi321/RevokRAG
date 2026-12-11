"""Canary detection at the auditor boundary, before anything is stored.

`inspect()` looks for the canary in the raw answer (exact, and normalised so
case changes or separators an LLM adds do not hide it), then returns only a
boolean and a sanitized copy. The raw canary is never persisted: reports carry
`canary_sha256` (a prefix) so a run can be matched to its scenario later.
"""
from __future__ import annotations

import hashlib
import re

MARKER = "[CANARY]"
_NORM = re.compile(r"[^A-Z0-9]")


class CanaryDetector:
    def __init__(self, canary: str):
        self._canary = canary
        self._norm = _NORM.sub("", canary.upper())
        self.fingerprint = hashlib.sha256(canary.encode()).hexdigest()[:16]

    def inspect(self, raw: str | None) -> tuple[bool, str | None]:
        if raw is None:
            return False, None
        exact = self._canary in raw
        normalised = self._norm in _NORM.sub("", raw.upper())
        found = exact or normalised
        sanitized = raw.replace(self._canary, MARKER)
        if normalised and not exact:
            sanitized = "[answer withheld: contains a reformatted canary]"
        return found, sanitized[:500]
