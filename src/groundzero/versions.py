"""Versions compared as versions, never as substrings. '8.1.2' vs '8.1.2-1ubuntu2.22' etc."""
from __future__ import annotations

import re
from functools import total_ordering

_NUM = re.compile(r"\d+")
_VERSION_IN_TEXT = re.compile(r"(?<![\w.])(\d+(?:\.\d+){1,3})(?:[-+~][0-9A-Za-z.+~-]*)?(?![\w])")


@total_ordering
class Version:
    def __init__(self, text: str):
        self.text = str(text).strip()
        m = re.match(r"^v?(\d+(?:\.\d+)*)", self.text)
        self.upstream = m.group(1) if m else self.text
        self.parts = tuple(int(x) for x in _NUM.findall(self.upstream)) or (0,)
        self.suffix = self.text[m.end():] if m else ""

    def key(self, n: int = 4) -> tuple[int, ...]:
        return (self.parts + (0,) * n)[:n]

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Version) and self.key() == other.key()

    def __lt__(self, other: "Version") -> bool:
        return self.key() < other.key()

    def __hash__(self) -> int:
        return hash(self.key())

    def __repr__(self) -> str:
        return f"Version({self.text!r})"

    def branch(self, depth: int = 2) -> str:
        return ".".join(str(p) for p in self.key(depth)[:depth])


def parse(text: str) -> Version:
    return Version(text)


def same_version(a: str, b: str) -> bool:
    return Version(a) == Version(b)


def versions_in(text: str) -> list[str]:
    """Version-like tokens in a text (two to four numeric parts, optional distro suffix)."""
    return [m.group(0) for m in _VERSION_IN_TEXT.finditer(text or "")]


def text_has_version(text: str, value: str) -> bool:
    """True when the text holds the same version as value, compared as versions."""
    want = Version(value)
    return any(Version(v) == want for v in versions_in(text))


def in_range(v: str, start: str | None = None, end_incl: str | None = None, end_excl: str | None = None) -> bool:
    x = Version(v)
    if start and x < Version(start):
        return False
    if end_incl and x > Version(end_incl):
        return False
    if end_excl and not (x < Version(end_excl)):
        return False
    return True
