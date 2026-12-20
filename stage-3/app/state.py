"""The service's world: teams, deployments, releases, advisories, exposures, plans, tokens and
idempotency records, and the transitions between them. Nothing here reads a clock or does I/O, so
the same sequence of transitions always yields the same state (the journal replays them).

A package is named `<ecosystem>/<package>` inside the service (the *package key*); a version is
compared by its order key in the package's ecosystem, so "the same version" is key equality.

History (stage 3, "Reading the past"). Requests arrive in non-decreasing `day` order, so what the
fleet looked like at the end of day `t` is what it was after the last change made on a day of at
most `t`. Each deployment therefore keeps its settings, its scans and its exposure intervals
(opened, closed, and the version and `via` they had from which day), and a read as of `t` picks
the last entry of each with a day of at most `t`."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from functools import lru_cache

from .validation import (Invalid, canonical, day_of, ecosystem_of, exact, id_of, int_in, is_int,
                         package_of, packages_of, ranges_of, requires_of, text_of,
                         version_of, windows_of)
from .versions import ECOSYSTEMS, order_key

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))      # spec §9: severity floor, days to fix
EXPLOITED_FACTOR = 10                                # spec §11
OVERDUE_FACTOR = 5
FORMAT = "exposure-state/3"
FORMAT_2 = "exposure-state/2"                        # what the stage-2 service exports
FORMAT_1 = "exposure-state/1"                        # what the stage-1 service exports


def fix_by_day(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure opened on `opened_day` (spec §9)."""
    for floor, days in BANDS:
        if severity >= floor:
            return opened_day + days
    raise AssertionError("severity below zero")


def package_key(ecosystem: str, package: str) -> str:
    """The key of a package in its ecosystem."""
    return f"{ecosystem}/{package}"


def ecosystem_part(key: str) -> str:
    """The ecosystem of a package key."""
    return key[:key.index("/")]


def vkey(key: str, text: str) -> tuple:
    """The order key of version `text` of package `key`."""
    found = order_key(ecosystem_part(key), text)
    if found is None:
        raise Invalid(f"{text!r} is not a version of {key}")
    return found


@lru_cache(maxsize=None)
def named(key: str) -> dict:
    """The `ecosystem` and `package` fields of a package key (shared: only ever spread into
    another dict, never changed)."""
    ecosystem, _, package = key.partition("/")
    return {"ecosystem": ecosystem, "package": package}


def parsed_ranges(key: str, ranges: list[dict]) -> list[tuple]:
    """Ranges as (introduced key or None, fixed key or None) in the package's ecosystem."""
    return [(None if r["introduced"] is None else vkey(key, r["introduced"]),
             None if r["fixed"] is None else vkey(key, r["fixed"])) for r in ranges]


def inside(version: tuple, ranges: list[tuple]) -> bool:
    """Whether the version with order key `version` lies inside any of `ranges` (spec §3)."""
    for low, high in ranges:
        if (low is None or version >= low) and (high is None or version < high):
            return True
    return False


def plan_cost(upgrades) -> int:
    """The slots a plan's upgrades take: one for each `plain` upgrade, and one for all the
    upgrades of one other package to one version (stage-2 spec, "Plans")."""
    shared, plain = set(), 0
    for upgrade in upgrades:
        if upgrade["ecosystem"] == "plain":
            plain += 1
        else:
            shared.add((upgrade["ecosystem"], upgrade["package"],
                        order_key(upgrade["ecosystem"], upgrade["version"])))
    return plain + len(shared)


def top_levels(running: dict, needs) -> dict:
    """For each package key of `running` ({key: order key}), the names of the top-level packages
    that reach it (stage-3 spec, "Top-level packages"), sorted. A package is top-level when no
    other package that is run lists it as a requirement; `needs(key, at)` lists what a release
    requires as (package key, range)."""
    edges = {key: [d for d, _ in needs(key, at) if d in running and d != key]
             for key, at in running.items()}
    required = {d for found in edges.values() for d in found}
    reached: dict[str, set] = {key: set() for key in running}
    for top in sorted(set(running) - required):
        name, seen, stack = top[top.index("/") + 1:], set(), [top]
        while stack:
            key = stack.pop()
            if key not in seen:
                seen.add(key)
                reached[key].add(name)
                stack.extend(edges[key])
    return {key: tuple(sorted(names)) for key, names in reached.items()}


class Deployment:  # pylint: disable=too-many-instance-attributes,too-few-public-methods
    """One deployment: its settings, what its latest scan reported, its open exposures and the
    history of all of them."""
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "wset", "packages",
                 "last_scan_day", "exposures", "freezes", "via", "settings", "scans", "closed")

    def __init__(self, deployment_id: str, team_id: str, criticality: int, windows: list[int]):
        self.deployment_id, self.team_id = deployment_id, team_id
        self.criticality = criticality
        self.set_windows(windows)
        self.packages: dict[str, str] = {}      # package key -> version as the scan wrote it
        self.last_scan_day: int | None = None
        # advisory_id -> {package, version, opened_day, fix_by, changes: [[day, version, via]]}
        self.exposures: dict[str, dict] = {}
        self.freezes: list[tuple[int, int, int]] = []     # (from, until, day asked)
        self.via: dict[str, tuple] = {}         # package key -> its top-level packages
        self.settings: list[tuple] = [(0, criticality, tuple(windows))]   # (day, criticality, windows)
        self.scans: list[tuple] = []            # (day, ((package key, version), ...))
        self.closed: list[tuple[str, dict]] = []    # (advisory_id, exposure with its closed_day)

    def set_windows(self, windows: list[int]) -> None:
        """Replace the maintenance windows."""
        self.windows = list(windows)
        self.wset = frozenset(windows)

    def frozen_on(self, day: int) -> bool:
        """Whether a freeze covers `day`."""
        return any(start <= day <= until for start, until, _ in self.freezes)

    def settings_at(self, day: int) -> tuple:
        """(criticality, windows) at the end of `day`."""
        for entry in reversed(self.settings):
            if entry[0] <= day:
                return entry[1], entry[2]
        return self.settings[0][1], self.settings[0][2]

    def scan_at(self, day: int) -> tuple:
        """(last scan day, packages) as the latest scan of a day of at most `day` reported."""
        for entry in reversed(self.scans):
            if entry[0] <= day:
                return entry
        return None, ()

    def view(self) -> dict:
        """The deployment as the API shows it (spec §8)."""
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": list(self.windows),
                "packages": [{**named(k), "version": self.packages[k]}
                             for k in sorted(self.packages)],
                "last_scan_day": self.last_scan_day}

    def view_at(self, day: int) -> dict:
        """The deployment as it stood at the end of `day`."""
        criticality, windows = self.settings_at(day)
        scanned, packages = self.scan_at(day)
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": criticality, "windows": list(windows),
                "packages": [{**named(k), "version": v} for k, v in packages],
                "last_scan_day": scanned}

    def push_setting(self, day: int) -> None:
        """Record the current criticality and windows as the setting from `day` on."""
        entry = (day, self.criticality, tuple(self.windows))
        if self.settings[-1][0] == day:
            self.settings[-1] = entry
        else:
            self.settings.append(entry)

    def exposure_entries(self, day: int) -> list[tuple]:
        """The exposures open at the end of `day` as (advisory_id, exposure, version, via),
        in advisory order."""
        found = []
        for advisory_id, ex in self.exposures.items():
            if ex["opened_day"] <= day:
                found.append((advisory_id, ex) + at_day(ex, day))
        for advisory_id, ex in self.closed:
            if ex["opened_day"] <= day < ex["closed_day"]:
                found.append((advisory_id, ex) + at_day(ex, day))
        found.sort(key=lambda entry: entry[0])
        return found


def at_day(ex: dict, day: int) -> tuple:
    """The version and `via` an exposure had at the end of `day`."""
    for entry in reversed(ex["changes"]):
        if entry[0] <= day:
            return entry[1], entry[2]
    return ex["changes"][0][1], ex["changes"][0][2]


class Advisory:  # pylint: disable=too-many-instance-attributes,too-few-public-methods
    """A published advisory."""
    __slots__ = ("advisory_id", "package", "ranges", "parsed", "severity", "likelihood",
                 "published_day", "exploited_day")

    def __init__(self, advisory_id: str, package: str, ranges: list[dict], severity: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                 likelihood: int, published_day: int, exploited_day: int | None = None):
        self.advisory_id, self.package, self.ranges = advisory_id, package, ranges
        self.parsed = parsed_ranges(package, ranges)
        self.severity, self.likelihood = severity, likelihood
        self.published_day, self.exploited_day = published_day, exploited_day

    def view(self) -> dict:
        """The advisory as the API shows it (spec §7)."""
        return {"advisory_id": self.advisory_id, **named(self.package),
                "ranges": [dict(r) for r in self.ranges], "severity": self.severity,
                "likelihood": self.likelihood, "published_day": self.published_day,
                "exploited_day": self.exploited_day}


class IdemRecord:  # pylint: disable=too-few-public-methods
    """A completed response, kept for a repeat of its request (spec §12)."""
    __slots__ = ("path", "body", "status", "response")

    def __init__(self, path: str, body: str, status: int, response: dict):
        self.path, self.body, self.status, self.response = path, body, status, response


class State:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """Everything the service knows."""

    def __init__(self, config: dict):
        self.config = config
        self.current_token: dict[str, str] = {}          # caller -> its token
        self.token_owner: dict[str, str] = {}            # token -> caller
        self.ever_held: set[str] = set()
        self.teams: set[str] = set()
        for team in config["teams"]:
            self.teams.add(team["team_id"])
            self._give(f"team:{team['team_id']}", team["token"])
        for role in ("feed", "scanner", "ops"):
            self._give(role, config[f"{role}_token"])
        self.deployments: dict[str, Deployment] = {}
        for row in config["deployments"]:
            self.deployments[row["deployment_id"]] = Deployment(
                row["deployment_id"], row["team_id"], row["criticality"], row["windows"])
        self.dep_order = sorted(self.deployments)
        # key -> {order key: (text, day, requires as released)}
        self.releases: dict[str, dict[tuple, tuple]] = {}
        self.rel_keys: dict[str, list] = {}              # key -> sorted order keys
        self.rel_texts: dict[str, list] = {}             # key -> release texts, same order
        self.req_parsed: dict[tuple, tuple] = {}         # (key, order key) -> ((package key, range), ...)
        self.yanked: dict[str, set] = {}                 # key -> order keys of yanked releases
        self.yank_log: list[dict] = []                   # yanks as answered, in order
        self.rel_stamp: dict[str, int] = {}              # key -> grows when its releases or yanks change
        self.group_cache: dict[tuple, tuple] = {}        # planner memo: (package, running) -> (stamp, rows)
        self.closer_cache: dict[tuple, tuple] = {}       # planner memo: (advisory, running) -> (stamp, closers)
        self.advisories: dict[str, Advisory] = {}
        self.by_package: dict[str, list[Advisory]] = {}
        self.plans: dict[int, dict] = {}
        self.highest_day = 0
        self.epoch = 0                  # grows when something a plan is computed from changes
        self.history_from = 0           # the first day that can be read back with `as_of`
        self.idem: dict[tuple[str, str], IdemRecord] = {}

    # ---- tokens --------------------------------------------------------------------------

    def _give(self, caller: str, token: str) -> None:
        self.current_token[caller] = token
        self.token_owner[token] = caller
        self.ever_held.add(token)

    def rotate_token(self, caller: str, token: str) -> None:
        """Give `caller` a new token; its old one stops working, and stays taken."""
        self.token_owner.pop(self.current_token[caller], None)
        self._give(caller, token)

    # ---- releases ------------------------------------------------------------------------

    def release_text(self, key: str, at: tuple) -> str | None:
        """The text a version was released as, or None when no such version is released."""
        found = self.releases.get(key, {}).get(at)
        return None if found is None else found[0]

    def release_requires(self, key: str, at: tuple) -> list:
        """What a release requires, as it was released."""
        return self.releases[key][at][2]

    def requirements(self, key: str, at: tuple) -> tuple:
        """What the release of `key` with order key `at` requires: ((package key, range), ...)."""
        return self.req_parsed.get((key, at), ())

    def add_release(self, key: str, text: str, day: int, requires: list | None = None) -> None:
        """Record a release."""
        requires = requires or []
        at = vkey(key, text)
        self.releases.setdefault(key, {})[at] = (text, day, requires)
        if requires:
            ecosystem = ecosystem_part(key)
            parsed = []
            for requirement in requires:
                dep = package_key(ecosystem, requirement["package"])
                wanted = requirement["range"]
                parsed.append((dep, (
                    None if wanted["introduced"] is None else vkey(dep, wanted["introduced"]),
                    None if wanted["fixed"] is None else vkey(dep, wanted["fixed"]))))
            self.req_parsed[(key, at)] = tuple(parsed)
        self.rel_stamp[key] = self.rel_stamp.get(key, 0) + 1
        keys = self.rel_keys.setdefault(key, [])
        texts = self.rel_texts.setdefault(key, [])
        place = bisect_left(keys, at)
        keys.insert(place, at)
        texts.insert(place, text)

    def add_yank(self, key: str, at: tuple, day: int) -> dict:
        """Yank a released version; returns the answer's record."""
        self.yanked.setdefault(key, set()).add(at)
        self.rel_stamp[key] = self.rel_stamp.get(key, 0) + 1
        record = {**named(key), "version": self.releases[key][at][0], "day": day}
        self.yank_log.append(record)
        return record

    def newer_releases(self, key: str, running: tuple):
        """(order key, text) of every released version newer than `running` that is not
        yanked, oldest first."""
        keys = self.rel_keys.get(key)
        if not keys:
            return
        texts, gone = self.rel_texts[key], self.yanked.get(key, ())
        for place in range(bisect_right(keys, running), len(keys)):
            if keys[place] not in gone:
                yield keys[place], texts[place]

    # ---- top-level packages ----------------------------------------------------------------

    def compute_via(self, packages: dict) -> dict:
        """`top_levels` of a deployment running `packages` ({key: version text})."""
        running = {key: vkey(key, text) for key, text in packages.items()}
        return top_levels(running, self.requirements)

    # ---- advisories and exposures --------------------------------------------------------

    def add_advisory(self, advisory: Advisory) -> None:
        """Record an advisory and open the exposures it creates on its publication day."""
        self.advisories[advisory.advisory_id] = advisory
        self.by_package.setdefault(advisory.package, []).append(advisory)
        for deployment in self.deployments.values():
            running = deployment.packages.get(advisory.package)
            if running is not None and inside(vkey(advisory.package, running), advisory.parsed):
                deployment.exposures[advisory.advisory_id] = {
                    "package": advisory.package, "version": running,
                    "opened_day": advisory.published_day,
                    "fix_by": fix_by_day(advisory.published_day, advisory.severity),
                    "changes": [[advisory.published_day, running,
                                 deployment.via.get(advisory.package, ())]]}

    def apply_scan(self, deployment_id: str, day: int, packages: list) -> None:
        """Replace what a deployment runs; open and close its exposures on `day`. `packages`
        is a list of (package key, version text)."""
        deployment = self.deployments[deployment_id]
        deployment.packages = {k: v for k, v in packages}
        deployment.last_scan_day = day
        entry = (day, tuple(sorted(deployment.packages.items())))
        if deployment.scans and deployment.scans[-1][0] == day:
            deployment.scans[-1] = entry
        else:
            deployment.scans.append(entry)
        deployment.via = self.compute_via(deployment.packages)
        holding: dict[str, tuple[str, str]] = {}
        for key, text in packages:
            advisories = self.by_package.get(key)
            if advisories:
                at = vkey(key, text)
                for advisory in advisories:
                    if inside(at, advisory.parsed):
                        holding[advisory.advisory_id] = (key, text)
        exposures = deployment.exposures
        for advisory_id in [a for a in exposures if a not in holding]:
            ex = exposures.pop(advisory_id)
            ex["closed_day"] = day
            deployment.closed.append((advisory_id, ex))
        for advisory_id, (key, text) in holding.items():
            via = deployment.via.get(key, ())
            exposure = exposures.get(advisory_id)
            if exposure is None:
                exposures[advisory_id] = {
                    "package": key, "version": text, "opened_day": day,
                    "fix_by": fix_by_day(day, self.advisories[advisory_id].severity),
                    "changes": [[day, text, via]]}
            else:
                exposure["version"] = text
                last = exposure["changes"][-1]
                if last[1] != text or last[2] != via:
                    if last[0] == day:
                        exposure["changes"][-1] = [day, text, via]
                    else:
                        exposure["changes"].append([day, text, via])

    def apply_change(self, deployment_id: str, day: int, criticality: int | None,
                     windows: list | None) -> None:
        """Change a deployment's criticality and/or windows from `day` on."""
        deployment = self.deployments[deployment_id]
        if criticality is not None:
            deployment.criticality = criticality
        if windows is not None:
            deployment.set_windows(windows)
        deployment.push_setting(day)

    def exposure_row(self, deployment_id: str, advisory_id: str, key: str, version: str,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                     via, opened_day: int, fix_by: int, at: int) -> dict:
        """An exposure as the API shows it (spec §9) on day `at`."""
        exploited_day = self.advisories[advisory_id].exploited_day
        return {"deployment_id": deployment_id, "advisory_id": advisory_id, **named(key),
                "version": version, "via": list(via), "opened_day": opened_day,
                "fix_by": fix_by,
                "exploited": exploited_day is not None and exploited_day <= at,
                "overdue": at > fix_by}

    def list_exposures(self, team_id: str | None, deployment_id: str | None,  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
                       ecosystem: str | None, limit: int, after: tuple[str, str] | None,
                       as_of: int | None = None) -> tuple[list[dict], bool]:
        """A page of open exposures in (deployment_id, advisory_id) order, as they stood at the
        end of day `as_of` (now when None)."""
        if deployment_id is not None:
            order = [deployment_id]
        else:
            order = self.dep_order
            if after is not None:
                order = order[bisect_left(order, after[0]):]
        at = self.highest_day if as_of is None else as_of
        out: list[dict] = []
        for did in order:
            deployment = self.deployments[did]
            if team_id is not None and deployment.team_id != team_id:
                continue
            if as_of is None:
                if not deployment.exposures:
                    continue
                entries = [(a, ex, ex["version"], deployment.via.get(ex["package"], ()))
                           for a, ex in sorted(deployment.exposures.items())]
            else:
                entries = deployment.exposure_entries(as_of)
                if not entries:
                    continue
            for advisory_id, ex, version, via in entries:
                if after is not None and (did, advisory_id) <= after:
                    continue
                if ecosystem is not None and ecosystem_part(ex["package"]) != ecosystem:
                    continue
                if len(out) == limit:
                    return out, True
                out.append(self.exposure_row(did, advisory_id, ex["package"], version, via,
                                             ex["opened_day"], ex["fix_by"], at))
        return out, False

    def summary(self, as_of: int | None = None) -> dict:
        """The fleet as of the end of day `as_of` (the highest accepted day when None),
        spec §11."""
        day = self.highest_day if as_of is None else as_of
        opened = overdue = exploited = risk = 0
        for deployment in self.deployments.values():
            if as_of is None:
                if not deployment.exposures:
                    continue
                criticality = deployment.criticality
                rows = [(a, ex) for a, ex in deployment.exposures.items()]
            else:
                rows = [(a, ex) for a, ex, _, _ in deployment.exposure_entries(day)]
                if not rows:
                    continue
                criticality = deployment.settings_at(day)[0]
            for advisory_id, ex in rows:
                advisory = self.advisories[advisory_id]
                opened += 1
                late = day > ex["fix_by"]
                overdue += late
                flagged = advisory.exploited_day is not None and advisory.exploited_day <= day
                exploited += flagged
                risk += (criticality * advisory.severity * (EXPLOITED_FACTOR if flagged else 1)
                         * (OVERDUE_FACTOR if late else 1))
        return {"day": day, "open_exposures": opened, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    # ---- export ----------------------------------------------------------------------------

    def exposure_docs(self) -> list[dict]:
        """The open exposures as rows of an export."""
        return [{"deployment_id": did, "advisory_id": aid, **named(e["package"]),
                 "version": e["version"], "via": list(self.deployments[did].via.get(
                     e["package"], ())), "opened_day": e["opened_day"], "fix_by": e["fix_by"]}
                for did in self.dep_order
                for aid, e in sorted(self.deployments[did].exposures.items())]

    def export(self) -> dict:
        """The whole state as a document `from_export` restores."""
        intervals = []
        for did in self.dep_order:
            deployment = self.deployments[did]
            for advisory_id, ex in sorted(list(deployment.exposures.items()) + deployment.closed,
                                          key=lambda item: (item[0], item[1]["opened_day"])):
                intervals.append({"deployment_id": did, "advisory_id": advisory_id,
                                  "opened_day": ex["opened_day"], "fix_by": ex["fix_by"],
                                  "closed_day": ex.get("closed_day"),
                                  "changes": [[d, v, list(via)] for d, v, via in ex["changes"]]})
        return {
            "format": FORMAT,
            "config": self.config,
            "tokens": {"current": dict(self.current_token), "ever_held": sorted(self.ever_held)},
            "history_from": self.history_from,
            "deployments": [
                {"deployment_id": d.deployment_id, "criticality": d.criticality,
                 "windows": list(d.windows), "last_scan_day": d.last_scan_day,
                 "packages": [{**named(k), "version": d.packages[k]} for k in sorted(d.packages)],
                 "freezes": [{"deployment_id": d.deployment_id, "from": start, "until": until,
                              "day": day} for start, until, day in d.freezes],
                 "settings": [[day, crit, list(windows)] for day, crit, windows in d.settings],
                 "scans": [[day, [{**named(k), "version": v} for k, v in packages]]
                           for day, packages in d.scans]}
                for d in (self.deployments[i] for i in self.dep_order)],
            "releases": [{**named(k), "version": text, "day": day, "requires": requires}
                         for k, found in self.releases.items()
                         for text, day, requires in found.values()],
            "yanks": [dict(y) for y in self.yank_log],
            "advisories": [a.view() for a in self.advisories.values()],
            "exposures": self.exposure_docs(),
            "intervals": intervals,
            "plans": [self.plans[d] for d in sorted(self.plans)],
            "highest_day": self.highest_day,
            "idempotency": [{"caller": caller, "key": key, "path": r.path, "body": r.body,
                             "status": r.status, "response": r.response}
                            for (caller, key), r in self.idem.items()],
        }

    @classmethod
    def from_export(cls, doc) -> "State":  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
        """Restore a state from an exported document, of this service or of the stage-1 or stage-2
        service. Raises `Invalid` for anything else."""
        if isinstance(doc, dict) and doc.get("format") == FORMAT_1:
            doc = upgrade_document_1(doc)
        if isinstance(doc, dict) and doc.get("format") == FORMAT_2:
            doc = upgrade_document_2(doc)
        exact(doc, ("format", "config", "tokens", "history_from", "deployments", "releases", "yanks",
                    "advisories", "exposures", "intervals", "plans", "highest_day",
                    "idempotency"), what="the document")
        if doc["format"] != FORMAT:
            raise Invalid("not an exposure state document")
        state = cls(validate_reset(doc["config"]))
        tokens = exact(doc["tokens"], ("current", "ever_held"), what="tokens")
        current = tokens["current"]
        if not isinstance(current, dict) or set(current) != set(state.current_token):
            raise Invalid("tokens.current does not name the callers")
        held = tokens["ever_held"]
        if not isinstance(held, list) or any(not isinstance(t, str) or not t for t in held) \
                or len(set(held)) != len(held):
            raise Invalid("tokens.ever_held must be a list of distinct tokens")
        for token in current.values():
            text_of(token, "a token")
            if token not in held:
                raise Invalid("a current token is not among those ever held")
        state.ever_held = set(held) | state.ever_held
        state.current_token = dict(current)
        state.token_owner = {t: c for c, t in current.items()}
        if len(state.token_owner) != len(current):
            raise Invalid("two callers hold one token")
        state.highest_day = day_of(doc["highest_day"])
        state.history_from = day_of(doc["history_from"])
        if state.history_from > state.highest_day:
            raise Invalid("history_from is after the highest day")

        # releases first: what a deployment runs is checked against them
        if not isinstance(doc["releases"], list):
            raise Invalid("releases must be a list")
        for row in doc["releases"]:
            exact(row, ("ecosystem", "package", "version", "day", "requires"), what="a release")
            ecosystem = ecosystem_of(row)
            name = package_of(row["package"])
            key = package_key(ecosystem, name)
            at = version_of(row["version"], ecosystem)
            if state.release_text(key, at) is not None:
                raise Invalid("a release is listed twice")
            state.add_release(key, row["version"], day_of(row["day"]),
                              requires_of(row["requires"], ecosystem, name))

        rows = doc["deployments"]
        if not isinstance(rows, list) or len(rows) != len(state.deployments):
            raise Invalid("deployments do not match the configuration")
        seen = set()
        for row in rows:
            exact(row, ("deployment_id", "criticality", "windows", "last_scan_day", "packages",
                        "freezes", "settings", "scans"), what="a deployment")
            deployment = state.deployments.get(row["deployment_id"]) \
                if isinstance(row["deployment_id"], str) else None
            if deployment is None or deployment.deployment_id in seen:
                raise Invalid("unknown or repeated deployment")
            seen.add(deployment.deployment_id)
            deployment.criticality = int_in(row["criticality"], 1, 5, "criticality")
            deployment.set_windows(windows_of(row["windows"]))
            if row["last_scan_day"] is not None:
                day_of(row["last_scan_day"])
            deployment.last_scan_day = row["last_scan_day"]
            deployment.packages = {package_key(e, p): v for e, p, v in packages_of(row["packages"])}
            for key, text in deployment.packages.items():
                if state.release_text(key, vkey(key, text)) is None:
                    raise Invalid("a deployment runs an unreleased version")
            deployment.via = state.compute_via(deployment.packages)
            if not isinstance(row["freezes"], list):
                raise Invalid("freezes must be a list")
            for freeze in row["freezes"]:
                exact(freeze, ("deployment_id", "from", "until", "day"), what="a freeze")
                start, until = day_of(freeze["from"]), day_of(freeze["until"])
                asked = day_of(freeze["day"])
                if freeze["deployment_id"] != deployment.deployment_id or start < asked \
                        or until < start:
                    raise Invalid("a freeze does not fit its deployment")
                deployment.freezes.append((start, until, asked))
            if not isinstance(row["settings"], list) or not row["settings"]:
                raise Invalid("settings must be a non-empty list")
            deployment.settings = []
            for entry in row["settings"]:
                if not isinstance(entry, list) or len(entry) != 3:
                    raise Invalid("a setting is [day, criticality, windows]")
                day = day_of(entry[0])
                if deployment.settings and day <= deployment.settings[-1][0]:
                    raise Invalid("settings must be in increasing day order")
                deployment.settings.append((day, int_in(entry[1], 1, 5, "criticality"),
                                            tuple(windows_of(entry[2]))))
            if deployment.settings[-1][1:] != (deployment.criticality, tuple(deployment.windows)):
                raise Invalid("the last setting is not the current one")
            if deployment.settings[-1][0] > state.highest_day:
                raise Invalid("a setting is from after the highest day")
            if not isinstance(row["scans"], list):
                raise Invalid("scans must be a list")
            for entry in row["scans"]:
                if not isinstance(entry, list) or len(entry) != 2:
                    raise Invalid("a scan is [day, packages]")
                day = day_of(entry[0])
                if deployment.scans and day <= deployment.scans[-1][0]:
                    raise Invalid("scans must be in increasing day order")
                if day > state.highest_day:
                    raise Invalid("a scan is from after the highest day")
                deployment.scans.append((day, tuple(sorted(
                    (package_key(e, p), v) for e, p, v in packages_of(entry[1])))))
            if deployment.scans:
                last = deployment.scans[-1]
                if last[0] != deployment.last_scan_day or \
                        last[1] != tuple(sorted(deployment.packages.items())):
                    raise Invalid("the last scan is not the current one")
            elif deployment.last_scan_day is not None or deployment.packages:
                raise Invalid("a deployment runs packages without a scan")

        if not isinstance(doc["yanks"], list):
            raise Invalid("yanks must be a list")
        for row in doc["yanks"]:
            exact(row, ("ecosystem", "package", "version", "day"), what="a yank")
            key = package_key(ecosystem_of(row), package_of(row["package"]))
            at = version_of(row["version"], row["ecosystem"])
            if state.release_text(key, at) != row["version"] or at in state.yanked.get(key, ()):
                raise Invalid("a yank does not name a release once")
            state.add_yank(key, at, day_of(row["day"]))

        if not isinstance(doc["advisories"], list):
            raise Invalid("advisories must be a list")
        for row in doc["advisories"]:
            exact(row, ("advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
                        "published_day", "exploited_day"), what="an advisory")
            advisory_id = id_of(row["advisory_id"], "advisory_id")
            if advisory_id in state.advisories:
                raise Invalid("an advisory is listed twice")
            exploited = row["exploited_day"]
            if exploited is not None:
                day_of(exploited)
            ecosystem = ecosystem_of(row)
            advisory = Advisory(advisory_id, package_key(ecosystem, package_of(row["package"])),
                                ranges_of(row["ranges"], ecosystem),
                                int_in(row["severity"], 0, 100, "severity"),
                                int_in(row["likelihood"], 0, 1000, "likelihood"),
                                day_of(row["published_day"]), exploited)
            state.advisories[advisory_id] = advisory
            state.by_package.setdefault(advisory.package, []).append(advisory)

        derived = {}
        for deployment in state.deployments.values():
            for key, text in deployment.packages.items():
                at = vkey(key, text)
                for advisory in state.by_package.get(key, ()):
                    if inside(at, advisory.parsed):
                        derived[(deployment.deployment_id, advisory.advisory_id)] = (key, text)

        if not isinstance(doc["intervals"], list):
            raise Invalid("intervals must be a list")
        live = 0
        for row in doc["intervals"]:
            exact(row, ("deployment_id", "advisory_id", "opened_day", "fix_by", "closed_day",
                        "changes"), what="an interval")
            deployment = state.deployments.get(row["deployment_id"]) \
                if isinstance(row["deployment_id"], str) else None
            advisory = state.advisories.get(row["advisory_id"]) \
                if isinstance(row["advisory_id"], str) else None
            if deployment is None or advisory is None:
                raise Invalid("an interval names an unknown deployment or advisory")
            opened = day_of(row["opened_day"])
            closed = row["closed_day"]
            if closed is not None and (day_of(closed) < opened or closed > state.highest_day):
                raise Invalid("an interval closes before it opens")
            if opened > state.highest_day:
                raise Invalid("an interval opens after the highest day")
            if not is_int(row["fix_by"]) or row["fix_by"] != fix_by_day(opened, advisory.severity):
                raise Invalid("an interval's fix_by does not follow its opened_day")
            if not isinstance(row["changes"], list) or not row["changes"]:
                raise Invalid("an interval needs its changes")
            changes = []
            for entry in row["changes"]:
                if not isinstance(entry, list) or len(entry) != 3 or \
                        not isinstance(entry[2], list) or \
                        any(not isinstance(n, str) for n in entry[2]):
                    raise Invalid("a change is [day, version, via]")
                day = day_of(entry[0])
                version_of(entry[1], ecosystem_part(advisory.package))
                if (changes and day <= changes[-1][0]) or day < opened or \
                        (closed is not None and day > closed):
                    raise Invalid("an interval's changes are out of order")
                changes.append([day, entry[1], tuple(entry[2])])
            if changes[0][0] != opened:
                raise Invalid("an interval's first change is not its opening")
            ex = {"package": advisory.package, "version": changes[-1][1], "opened_day": opened,
                  "fix_by": row["fix_by"], "changes": changes}
            if closed is None:
                if row["advisory_id"] in deployment.exposures:
                    raise Invalid("an exposure is open twice")
                deployment.exposures[row["advisory_id"]] = ex
                live += 1
            else:
                ex["closed_day"] = closed
                deployment.closed.append((row["advisory_id"], ex))
        if live != len(derived):
            raise Invalid("exposures do not match what the deployments run")
        for (did, aid), (key, text) in derived.items():
            ex = state.deployments[did].exposures.get(aid)
            if ex is None or ex["package"] != key or ex["version"] != text or \
                    ex["changes"][-1][2] != state.deployments[did].via.get(key, ()):
                raise Invalid("an exposure does not match what its deployment runs")
        if doc["exposures"] != state.exposure_docs():
            raise Invalid("exposures do not match what the deployments run")

        if not isinstance(doc["plans"], list):
            raise Invalid("plans must be a list")
        for row in doc["plans"]:
            exact(row, ("day", "slots", "upgrades"), what="a plan")
            day = day_of(row["day"])
            if day in state.plans:
                raise Invalid("two plans for one day")
            int_in(row["slots"], 0, 1000, "slots")
            if not isinstance(row["upgrades"], list):
                raise Invalid("a plan's upgrades must be a list")
            upgrades = []
            for upgrade in row["upgrades"]:
                exact(upgrade, ("deployment_id", "ecosystem", "package", "version"),
                      what="an upgrade")
                if not isinstance(upgrade["deployment_id"], str) or \
                        upgrade["deployment_id"] not in state.deployments:
                    raise Invalid("an upgrade names an unknown deployment")
                key = package_key(ecosystem_of(upgrade), package_of(upgrade["package"]))
                if state.release_text(key, version_of(upgrade["version"], upgrade["ecosystem"])) \
                        != upgrade["version"]:
                    raise Invalid("an upgrade names an unreleased version")
                upgrades.append({"deployment_id": upgrade["deployment_id"],
                                 "ecosystem": upgrade["ecosystem"], "package": upgrade["package"],
                                 "version": upgrade["version"]})
            if plan_cost(upgrades) > row["slots"]:
                raise Invalid("a plan's upgrades take more than its slots")
            state.plans[day] = {"day": day, "slots": row["slots"], "upgrades": upgrades}

        if not isinstance(doc["idempotency"], list):
            raise Invalid("idempotency must be a list")
        callers = set(state.current_token)
        for row in doc["idempotency"]:
            exact(row, ("caller", "key", "path", "body", "status", "response"),
                  what="an idempotency record")
            if not isinstance(row["caller"], str) or row["caller"] not in callers \
                    or not isinstance(row["key"], str) \
                    or not 1 <= len(row["key"]) <= 200 or not isinstance(row["path"], str) \
                    or not isinstance(row["body"], str) or not is_int(row["status"]) \
                    or not isinstance(row["response"], dict):
                raise Invalid("a malformed idempotency record")
            if (row["caller"], row["key"]) in state.idem:
                raise Invalid("an idempotency key is listed twice")
            state.idem[(row["caller"], row["key"])] = IdemRecord(
                row["path"], row["body"], row["status"], row["response"])
        return state


def upgrade_document_1(doc: dict) -> dict:
    """A document exported by the stage-1 service as one of the stage-2 service's: every package
    in it is `plain`, and its stored responses stay as they were. Raises `Invalid` unless whole."""
    exact(doc, ("format", "config", "tokens", "deployments", "releases", "advisories",
                "exposures", "plans", "highest_day", "idempotency"), what="the document")

    def rows(name: str, keys: tuple) -> list:
        if not isinstance(doc[name], list):
            raise Invalid(f"{name} must be a list")
        for row in doc[name]:
            exact(row, keys, what=f"an entry of {name}")
        return doc[name]

    def plain(row: dict) -> dict:
        return {**row, "ecosystem": "plain"}

    deployments = []
    for row in rows("deployments", ("deployment_id", "criticality", "windows", "last_scan_day",
                                    "packages")):
        if not isinstance(row["packages"], list):
            raise Invalid("packages must be a list")
        deployments.append({**row, "freezes": [], "packages": [
            plain(exact(p, ("package", "version"), what="a package entry"))
            for p in row["packages"]]})
    plans = []
    for row in rows("plans", ("day", "slots", "upgrades")):
        if not isinstance(row["upgrades"], list):
            raise Invalid("upgrades must be a list")
        plans.append({**row, "upgrades": [
            plain(exact(u, ("deployment_id", "package", "version"), what="an upgrade"))
            for u in row["upgrades"]]})
    return {
        "format": FORMAT_2, "config": doc["config"], "tokens": doc["tokens"],
        "deployments": deployments,
        "releases": [plain(r) for r in rows("releases", ("package", "version", "day"))],
        "yanks": [],
        "advisories": [plain(a) for a in rows("advisories", (
            "advisory_id", "package", "ranges", "severity", "likelihood", "published_day",
            "exploited_day"))],
        "exposures": [plain(e) for e in rows("exposures", (
            "deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"))],
        "plans": plans, "highest_day": doc["highest_day"], "idempotency": doc["idempotency"]}


def upgrade_document_2(doc: dict) -> dict:
    """A document exported by the stage-2 service as one of this service's: its releases require
    nothing, so every package is top-level, and nothing before its highest day can be read back.
    Raises `Invalid` unless it is whole."""
    exact(doc, ("format", "config", "tokens", "deployments", "releases", "yanks", "advisories",
                "exposures", "plans", "highest_day", "idempotency"), what="the document")
    floor = day_of(doc["highest_day"])
    if not all(isinstance(doc[name], list) for name in ("deployments", "releases", "exposures")):
        raise Invalid("deployments, releases and exposures must be lists")
    deployments = []
    for row in doc["deployments"]:
        exact(row, ("deployment_id", "criticality", "windows", "last_scan_day", "packages",
                    "freezes"), what="a deployment")
        if not isinstance(row["packages"], list):
            raise Invalid("packages must be a list")
        scans = [] if row["last_scan_day"] is None else [[row["last_scan_day"], row["packages"]]]
        deployments.append({**row, "settings": [[floor, row["criticality"], row["windows"]]],
                            "scans": scans})
    releases = []
    for row in doc["releases"]:
        exact(row, ("ecosystem", "package", "version", "day"), what="a release")
        releases.append({**row, "requires": []})
    exposures, intervals = [], []
    for row in doc["exposures"]:
        exact(row, ("deployment_id", "advisory_id", "ecosystem", "package", "version",
                    "opened_day", "fix_by"), what="an exposure")
        if not isinstance(row["package"], str):
            raise Invalid("a package must be a string")
        via = [row["package"]]
        exposures.append({**{k: row[k] for k in ("deployment_id", "advisory_id", "ecosystem",
                                                 "package", "version")},
                          "via": via, "opened_day": row["opened_day"], "fix_by": row["fix_by"]})
        intervals.append({"deployment_id": row["deployment_id"],
                          "advisory_id": row["advisory_id"], "opened_day": row["opened_day"],
                          "fix_by": row["fix_by"], "closed_day": None,
                          "changes": [[row["opened_day"], row["version"], via]]})
    return {"format": FORMAT, "config": doc["config"], "tokens": doc["tokens"],
            "history_from": floor, "deployments": deployments, "releases": releases,
            "yanks": doc["yanks"], "advisories": doc["advisories"], "exposures": exposures,
            "intervals": intervals, "plans": doc["plans"], "highest_day": doc["highest_day"],
            "idempotency": doc["idempotency"]}


def validate_reset(body) -> dict:  # pylint: disable=too-many-locals
    """A reset body, checked (spec §4) and returned in canonical form. Raises `Invalid`."""
    exact(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens, team_ids, teams = set(), set(), []
    if not isinstance(body["teams"], list):
        raise Invalid("teams must be a list")
    for row in body["teams"]:
        exact(row, ("team_id", "token"), what="a team")
        team_id = id_of(row["team_id"], "team_id")
        token = text_of(row["token"], "a token")
        if team_id in team_ids or token in tokens:
            raise Invalid("team ids and tokens must be unique")
        team_ids.add(team_id)
        tokens.add(token)
        teams.append({"team_id": team_id, "token": token})
    for role in ("feed", "scanner", "ops"):
        token = text_of(body[f"{role}_token"], f"{role}_token")
        if token in tokens:
            raise Invalid("tokens must be unique")
        tokens.add(token)
    deployment_ids, deployments = set(), []
    if not isinstance(body["deployments"], list):
        raise Invalid("deployments must be a list")
    for row in body["deployments"]:
        exact(row, ("deployment_id", "team_id", "criticality", "windows"), what="a deployment")
        deployment_id = id_of(row["deployment_id"], "deployment_id")
        if deployment_id in deployment_ids:
            raise Invalid("deployment ids must be unique")
        deployment_ids.add(deployment_id)
        if id_of(row["team_id"], "team_id") not in team_ids:
            raise Invalid("a deployment names a team that is not listed")
        deployments.append({"deployment_id": deployment_id, "team_id": row["team_id"],
                            "criticality": int_in(row["criticality"], 1, 5, "criticality"),
                            "windows": windows_of(row["windows"])})
    return {"teams": teams, "deployments": deployments, "feed_token": body["feed_token"],
            "scanner_token": body["scanner_token"], "ops_token": body["ops_token"]}


def idem_record(raw_path: str, body, status: int, response: dict) -> IdemRecord:
    """The record of a completed request."""
    return IdemRecord(raw_path, canonical(body), status, response)


__all__ = ["State", "Deployment", "Advisory", "IdemRecord", "fix_by_day", "inside", "ECOSYSTEMS",
           "idem_record", "validate_reset", "package_key", "vkey", "named", "plan_cost",
           "top_levels"]
