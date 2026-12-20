"""The four ecosystems' version syntaxes and orders (stage-2 spec, "Versions").

`order_key(ecosystem, text)` is None for text that is not a version of the ecosystem and
otherwise a value whose Python ordering is the ecosystem's order: two versions are the same
version exactly when their keys are equal.
"""
from __future__ import annotations

import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64                         # characters of a version

_N = r"(?:0|[1-9][0-9]{0,8})"        # a number
_IDS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_PLAIN = re.compile(rf"({_N})\.({_N})\.({_N})")
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-({_IDS}))?(?:\+{_IDS})?")
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_DIGITS = re.compile(r"[0-9]+")
_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
_TEN_DIGITS = re.compile(r"[0-9]{10}")
_SUFFIX = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_CHARACTER = {"~": -1, ".": 300, "+": 301}      # `~` < the end of a run < letters < `.` < `+`
_END = ((0,), 0)                                # the end of a crane part


def _plain(text: str):
    found = _PLAIN.fullmatch(text)
    return tuple(int(part) for part in found.groups()) if found else None


def _wren(text: str):
    found = _WREN.fullmatch(text)
    if not found:
        return None
    core = tuple(int(part) for part in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()
    identifiers = []
    for identifier in found[4].split("."):
        if _DIGITS.fullmatch(identifier):          # made only of digits: a number
            if not re.fullmatch(_N, identifier):
                return None
            identifiers.append((1, int(identifier)))
        else:
            identifiers.append((0, identifier))
    return core, 0, tuple(identifiers)


def _heron(text: str):
    found = _HERON.fullmatch(text)
    if not found:
        return None
    epoch, release, pre, pre_number, other, other_number = found.groups()
    numbers = [int(part) for part in release.split(".")]
    while numbers and numbers[-1] == 0:             # a shorter release is followed by zeros
        numbers.pop()
    kind, number = (pre, pre_number) if pre else (other, other_number)
    return int(epoch or 0), tuple(numbers), _SUFFIX[kind], int(number or 0)


def _part(text: str) -> tuple:
    runs = []
    for letters, digits in _RUNS.findall(text):
        if letters or digits:
            runs.append(((*(_CHARACTER.get(c) or ord(c) for c in letters), 0), int(digits or 0)))
    runs.append(_END)
    return tuple(runs)


def _crane(text: str):
    found = _CRANE.fullmatch(text)
    if not found or _TEN_DIGITS.search(text):
        return None
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _part(upstream), _part(revision or "0")


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}
_CACHE: dict[tuple[str, str], tuple | None] = {}


def order_key(ecosystem: str, text) -> tuple | None:
    """The sort key of `text` in `ecosystem`, or None when it is not a version of it."""
    if not isinstance(text, str):
        return None
    cached = _CACHE.get((ecosystem, text), False)
    if cached is not False:
        return cached
    parser = _PARSERS.get(ecosystem)
    key = None
    if parser is not None and len(text) <= LONGEST and text.isascii():
        key = parser(text)
    if len(_CACHE) < 400_000:
        _CACHE[(ecosystem, text)] = key
    return key
