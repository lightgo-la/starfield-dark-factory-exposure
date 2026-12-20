"""Strict request validation: versions, names, ids, days and exact object shapes (spec §3, §4)."""
from __future__ import annotations

import json
import re

from .versions import ECOSYSTEMS, order_key

NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

MAX_PACKAGES_PER_DEPLOYMENT = 30


class Invalid(Exception):
    """A request the service refuses with 422 validation_failed."""


def is_int(value) -> bool:
    """An integer in the JSON sense: booleans and floats are not."""
    return type(value) is int  # pylint: disable=unidiomatic-typecheck


def int_in(value, low: int, high: int | None, what: str) -> int:
    """`value` as an integer from `low` to `high` (no upper bound when None)."""
    if not is_int(value) or value < low or (high is not None and value > high):
        bound = f"{low} or more" if high is None else f"{low} to {high}"
        raise Invalid(f"{what} must be an integer {bound}")
    return value


def day_of(value) -> int:
    """A day: an integer 0 or more."""
    return int_in(value, 0, None, "day")


def ecosystem_of(obj: dict) -> str:
    """The ecosystem a record names, `plain` when it names none (stage-2 spec, "Ecosystems")."""
    if "ecosystem" not in obj:
        return "plain"
    if not isinstance(obj["ecosystem"], str) or obj["ecosystem"] not in ECOSYSTEMS:
        raise Invalid("ecosystem must be one of " + ", ".join(ECOSYSTEMS))
    return obj["ecosystem"]


def version_of(value, ecosystem: str, what: str = "version") -> tuple:
    """The order key of a version of `ecosystem`; anything else is invalid."""
    key = order_key(ecosystem, value)
    if key is None:
        raise Invalid(f"{what} is not a {ecosystem} version")
    return key


def package_of(value) -> str:
    """A package name."""
    if not isinstance(value, str) or not NAME_RE.fullmatch(value):
        raise Invalid("package must match ^[a-z0-9][a-z0-9-]{0,63}$")
    return value


def id_of(value, what: str) -> str:
    """A team, deployment or advisory id."""
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise Invalid(f"{what} must match ^[A-Za-z0-9_.:-]{{1,64}}$")
    return value


def text_of(value, what: str) -> str:
    """A non-empty string."""
    if not isinstance(value, str) or not value:
        raise Invalid(f"{what} must be a non-empty string")
    return value


def exact(obj, required: tuple = (), optional: tuple = (), what: str = "body") -> dict:
    """`obj` as an object holding every `required` key and no key beyond `optional`."""
    if not isinstance(obj, dict):
        raise Invalid(f"{what} must be a JSON object")
    missing = [k for k in required if k not in obj]
    if missing:
        raise Invalid(f"{what} lacks {', '.join(missing)}")
    extra = [k for k in obj if k not in required and k not in optional]
    if extra:
        raise Invalid(f"{what} has unknown field {extra[0]!r}")
    return obj


def windows_of(value) -> list[int]:
    """A non-empty list of distinct integers from 0 to 6."""
    if not isinstance(value, list) or not value:
        raise Invalid("windows must be a non-empty list")
    for one in value:
        int_in(one, 0, 6, "a window")
    if len(set(value)) != len(value):
        raise Invalid("windows must be distinct")
    return list(value)


def range_of(one, ecosystem: str) -> dict:
    """One `{"introduced": version|null, "fixed": version|null}` with the bounds in `ecosystem`."""
    exact(one, ("introduced", "fixed"), what="a range")
    low, high = one["introduced"], one["fixed"]
    low_key = None if low is None else version_of(low, ecosystem, "introduced")
    high_key = None if high is None else version_of(high, ecosystem, "fixed")
    if low_key is not None and high_key is not None and not low_key < high_key:
        raise Invalid("introduced must be older than fixed")
    return {"introduced": low, "fixed": high}


def ranges_of(value, ecosystem: str) -> list[dict]:
    """1 to 10 ranges, as `range_of`."""
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        raise Invalid("ranges must hold 1 to 10 ranges")
    return [range_of(one, ecosystem) for one in value]


def requires_of(value, ecosystem: str, own: str) -> list[dict]:
    """A release's `requires`: up to 10 `{"package", "range"}` naming other packages of the
    release's ecosystem, each at most once."""
    if not isinstance(value, list) or len(value) > 10:
        raise Invalid("requires must be a list of at most 10 requirements")
    out, seen = [], set()
    for one in value:
        exact(one, ("package", "range"), what="a requirement")
        name = package_of(one["package"])
        if name == own:
            raise Invalid("a release cannot require its own package")
        if name in seen:
            raise Invalid(f"{name} is required twice")
        seen.add(name)
        out.append({"package": name, "range": range_of(one["range"], ecosystem)})
    return out


def packages_of(value) -> list[tuple[str, str, str]]:
    """A scan's `[{"ecosystem"?, "package", "version"}]`, each package once, as
    (ecosystem, package, version)."""
    if not isinstance(value, list) or len(value) > MAX_PACKAGES_PER_DEPLOYMENT:
        raise Invalid(f"packages must be a list of at most {MAX_PACKAGES_PER_DEPLOYMENT}")
    out, seen = [], set()
    for one in value:
        exact(one, ("package", "version"), ("ecosystem",), what="a package entry")
        ecosystem = ecosystem_of(one)
        name = package_of(one["package"])
        version_of(one["version"], ecosystem)
        if (ecosystem, name) in seen:
            raise Invalid(f"package {ecosystem} {name} is listed twice")
        seen.add((ecosystem, name))
        out.append((ecosystem, name, one["version"]))
    return out


def _no_constant(name):
    raise Invalid(f"{name} is not valid JSON")


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise Invalid(f"duplicate key {key!r}")
        out[key] = value
    return out


def parse_body(raw: bytes):
    """The JSON value of a request body; anything unparsable is invalid."""
    if not raw:
        raise Invalid("a JSON body is required")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates,
                          parse_constant=_no_constant)
    except Invalid:
        raise
    except (ValueError, UnicodeDecodeError, RecursionError) as error:
        raise Invalid(f"malformed JSON: {str(error)[:80]}") from None


def canonical(body) -> str:
    """A body in one canonical text, for telling a repeated request from a different one."""
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def idempotency_key(headers) -> str:
    """The request's Idempotency-Key: 1 to 200 characters."""
    key = headers.get("Idempotency-Key")
    if key is None or not 1 <= len(key) <= 200:
        raise Invalid("an Idempotency-Key of 1 to 200 characters is required")
    return key
