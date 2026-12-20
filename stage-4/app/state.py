"""The service's world: teams, deployments, releases, advisories, exposures, plans, tokens and
idempotency records, and the transitions between them. Nothing here reads a clock or does I/O, so
the same sequence of transitions always yields the same state (the journal replays them).

A package is named `<ecosystem>/<package>` inside the service (the *package key*); a version is
compared by its order key in the package's ecosystem, so "the same version" is key equality.

History (stage 3, "Reading the past"). Each deployment keeps its settings, its scans and its
exposure intervals (opened, closed, and the version and `via` they had from which day), and a read
as of `t` picks the last entry of each with a day of at most `t`.

Moments (stage 4). Requests are ordered by (`day`, the order they were accepted): a request's
*moment*. Only scans may be dated before the highest accepted day (by up to 14), so every other
request is the latest moment there is. A deployment's exposures are what replaying its scans and
the revisions of the advisories on the packages it runs, in moment order, gives. A request made at
the latest moment changes the exposures in place; a late scan has the deployment replayed. A read
of what was `known` on a day leaves out the scans accepted after the first request of a later day
(the *cut*), which are the only requests that can change a day before it."""
from __future__ import annotations

from bisect import bisect_left, bisect_right, insort
from functools import lru_cache

from .validation import (Invalid, canonical, day_of, ecosystem_of, exact, id_of, int_in, is_int,
                         package_of, packages_of, ranges_of, requires_of, text_of,
                         version_of, windows_of)
from .versions import ECOSYSTEMS, order_key

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))      # spec §9: severity floor, days to fix
LATE = 14                                            # stage 4: how many days a scan may lag
EXPLOITED_FACTOR = 10                                # spec §11
OVERDUE_FACTOR = 5
FORMAT = "exposure-state/4"
FORMAT_3 = "exposure-state/3"                        # what the stage-3 service exports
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


@lru_cache(maxsize=1 << 18)
def _vkey(key: str, text: str):
    return order_key(key[:key.index("/")], text)


def vkey(key: str, text: str) -> tuple:
    """The order key of version `text` of package `key`."""
    found = _vkey(key, text)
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
                 "last_scan_day", "exposures", "freezes", "via", "settings", "scans", "closed",
                 "base")

    def __init__(self, deployment_id: str, team_id: str, criticality: int, windows: list[int]):
        self.deployment_id, self.team_id = deployment_id, team_id
        self.criticality = criticality
        self.set_windows(windows)
        self.packages: dict[str, str] = {}      # package key -> version as the latest scan wrote it
        self.last_scan_day: int | None = None   # the highest day among its scans
        # advisory_id -> {package, version, opened_day, changes: [[day, version, via]]}
        self.exposures: dict[str, dict] = {}
        self.freezes: list[tuple[int, int, int]] = []     # (from, until, day asked)
        self.via: dict[str, tuple] = {}         # package key -> its top-level packages
        self.settings: list[tuple] = [(0, criticality, tuple(windows))]   # (day, criticality, windows)
        # (day, seq, ((package key, version), ...)) in (day, seq) order; seq 0: imported
        self.scans: list[tuple] = []
        self.closed: list[tuple[str, dict]] = []    # (advisory_id, exposure with its closed_day)
        # what an import left, from which the exposures are worked out again after a late scan:
        # {"running": {key: text}, "records": [(advisory_id, exposure)]}
        self.base: dict | None = None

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
                return entry[0], entry[2]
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
        return entries_at(list(self.exposures.items()) + self.closed, day)


def entries_at(pairs, day: int) -> list[tuple]:
    """Of (advisory_id, exposure) pairs, those open at the end of `day`, as (advisory_id,
    exposure, version, via) in advisory order."""
    found = []
    for advisory_id, ex in pairs:
        if ex["opened_day"] <= day:
            closed = ex.get("closed_day")
            if closed is None or day < closed:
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
    """A published advisory, with every revision it has had."""
    __slots__ = ("advisory_id", "package", "ranges", "parsed", "severity", "likelihood",
                 "published_day", "exploited_day", "flag_seq", "amended_day", "withdrawn_day",
                 "revs", "gone")

    def __init__(self, advisory_id: str, package: str, ranges: list[dict], severity: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                 likelihood: int, published_day: int, exploited_day: int | None = None,
                 seq: int = 0):
        self.advisory_id, self.package, self.ranges = advisory_id, package, ranges
        self.parsed = parsed_ranges(package, ranges)
        self.severity, self.likelihood = severity, likelihood
        self.published_day, self.exploited_day = published_day, exploited_day
        self.flag_seq = 0                       # the sequence number of the request that flagged it
        self.amended_day: int | None = None
        self.withdrawn_day: int | None = None
        # (day, seq, ranges, parsed ranges, severity), the publication first
        self.revs: list[tuple] = [(published_day, seq, ranges, self.parsed, severity)]
        self.gone: tuple | None = None          # (day, seq) of the withdrawal

    def view(self) -> dict:
        """The advisory as the API shows it (spec §7, stage 4)."""
        return {"advisory_id": self.advisory_id, **named(self.package),
                "ranges": [dict(r) for r in self.ranges], "severity": self.severity,
                "likelihood": self.likelihood, "published_day": self.published_day,
                "exploited_day": self.exploited_day, "amended_day": self.amended_day,
                "withdrawn_day": self.withdrawn_day}

    def amend(self, day: int, seq: int, ranges: list[dict] | None, severity: int | None) -> None:
        """From the moment (`day`, `seq`) on the advisory has the given ranges and severity."""
        if ranges is not None:
            self.ranges, self.parsed = ranges, parsed_ranges(self.package, ranges)
        if severity is not None:
            self.severity = severity
        self.amended_day = day
        self.revs.append((day, seq, self.ranges, self.parsed, self.severity))

    def withdraw(self, day: int, seq: int) -> None:
        """From the moment (`day`, `seq`) on the advisory covers nothing."""
        self.withdrawn_day, self.gone = day, (day, seq)

    def at(self, day: int, seq: int):
        """The revision (day, seq, ranges, parsed, severity) in force at the moment (`day`,
        `seq`), or None before its publication or after its withdrawal."""
        if self.gone is not None and self.gone <= (day, seq):
            return None
        found = None
        for rev in self.revs:
            if rev[0] < day or (rev[0] == day and rev[1] <= seq):
                found = rev
            else:
                break
        return found

    def severity_on(self, day: int) -> int:
        """The severity at the end of `day`."""
        found = self.revs[0][4]
        for rev in self.revs:
            if rev[0] > day:
                break
            found = rev[4]
        return found


class IdemRecord:  # pylint: disable=too-few-public-methods
    """A completed response, kept for a repeat of its request (spec §12)."""
    __slots__ = ("path", "body", "status", "response")

    def __init__(self, path: str, body: str, status: int, response: dict):
        self.path, self.body, self.status, self.response = path, body, status, response


def touch_changes(changes: list, day: int, text: str, via: tuple) -> None:
    """Record that an exposure's version and `via` are `text` and `via` from `day` on."""
    if changes[-1][0] == day:
        changes.pop()
    if not changes or changes[-1][1] != text or changes[-1][2] != via:
        changes.append([day, text, via])


class Reading:  # pylint: disable=too-many-instance-attributes
    """One way of reading the fleet: day `day`, as known at the sequence number `cut` (all when
    None), the deployments `redone` in the light of that cut worked out apart."""
    __slots__ = ("state", "day", "cut", "redone", "live", "facts", "has_acceptances")

    def __init__(self, state, day: int, cut, redone, live: bool):
        self.state, self.day, self.cut, self.redone, self.live = state, day, cut, redone, live
        self.facts: dict[str, tuple] = {}
        self.has_acceptances = bool(state.acceptances)

    def entries(self, deployment: Deployment) -> list[tuple]:
        """The deployment's open exposures, as (advisory_id, exposure, version, via)."""
        if self.live:
            if not deployment.exposures:
                return []
            return [(a, ex, ex["version"], deployment.via.get(ex["package"], ()))
                    for a, ex in sorted(deployment.exposures.items())]
        if self.redone is not None:
            pairs = self.redone.get(deployment.deployment_id)
            if pairs is not None:
                return entries_at(pairs, self.day)
        return deployment.exposure_entries(self.day)

    def criticality(self, deployment: Deployment) -> int:
        """What the deployment's criticality was on the day read."""
        return deployment.criticality if self.live else deployment.settings_at(self.day)[0]

    def fact(self, advisory_id: str) -> tuple:
        """(severity on the day read, whether exploited on it) of an advisory."""
        found = self.facts.get(advisory_id)
        if found is None:
            advisory = self.state.advisories[advisory_id]
            flagged = advisory.exploited_day is not None and advisory.exploited_day <= self.day \
                and (self.cut is None or advisory.flag_seq < self.cut)
            found = self.facts[advisory_id] = (
                advisory.severity if self.live else advisory.severity_on(self.day), flagged)
        return found

    def accepted(self, deployment_id: str, advisory_id: str) -> int | None:
        """The highest `until` of the acceptances covering the day read, or None."""
        if not self.has_acceptances:
            return None
        return self.state.accepted_until(deployment_id, advisory_id, self.day)

    def row(self, deployment_id: str, advisory_id: str, ex: dict, version: str, via) -> dict:
        """An exposure as the API shows it (spec §9, stage 4)."""
        severity, flagged = self.fact(advisory_id)
        until = self.accepted(deployment_id, advisory_id)
        due = fix_by_day(ex["opened_day"], severity)
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                **named(ex["package"]), "version": version, "via": list(via),
                "opened_day": ex["opened_day"], "fix_by": due, "exploited": flagged,
                "overdue": self.day > due and until is None, "accepted_until": until}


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
        self.by_package: dict[str, list[Advisory]] = {}      # those not withdrawn
        self.all_by_package: dict[str, list[Advisory]] = {}  # every one
        self.plans: dict[int, dict] = {}
        self.highest_day = 0
        self.epoch = 0                  # grows when something a plan is computed from changes
        self.history_from = 0           # the first day that can be read back with `as_of`
        self.known_from = 0             # the first day `known` may name (an import's last day)
        self.late_floor = 0             # no scan may be dated before it (an import's last day)
        self.seq = 0                    # the sequence number of the latest accepted request
        self.prior = 0                  # the highest day before that request
        self.raise_days: list[int] = []     # each day the highest accepted day rose to, ...
        self.raise_seqs: list[int] = []     # ... and the sequence number of the request that did
        self.late_scans: list[tuple] = []   # (seq, day, deployment_id) of scans dated before the highest
        self.acceptances: dict[tuple, list] = {}     # (deployment, advisory) -> [(from, until)]
        self.acceptance_log: list[dict] = []
        self.known_cache: dict[tuple, dict] = {}     # (cut, as_of) -> deployments worked out again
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

    # ---- accepted requests -----------------------------------------------------------------

    def accept(self, day: int) -> None:
        """Count a request that is being accepted, which raises the highest accepted day to `day`
        when it is higher. Called before the request's change is made."""
        self.seq += 1
        self.prior = self.highest_day
        if day > self.highest_day:
            self.highest_day = day
            self.raise_days.append(day)
            self.raise_seqs.append(self.seq)

    def cut_for(self, known: int) -> int | None:
        """The sequence number of the first request accepted with a day after `known`, or None
        when there is not one yet: what was known on `known` is what was accepted before it."""
        place = bisect_right(self.raise_days, known)
        return self.raise_seqs[place] if place < len(self.raise_seqs) else None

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
        self.all_by_package.setdefault(advisory.package, []).append(advisory)
        self.touch(advisory, advisory.published_day)

    def touch(self, advisory: Advisory, day: int) -> None:
        """The advisory changed at the latest moment, `day`: open the exposures it now creates
        and close those it no longer does."""
        key, advisory_id = advisory.package, advisory.advisory_id
        active = advisory.gone is None
        for deployment in self.deployments.values():
            running = deployment.packages.get(key)
            held = deployment.exposures.get(advisory_id)
            if active and running is not None and inside(vkey(key, running), advisory.parsed):
                if held is None:
                    deployment.exposures[advisory_id] = {
                        "package": key, "version": running, "opened_day": day,
                        "changes": [[day, running, deployment.via.get(key, ())]]}
            elif held is not None:
                held["closed_day"] = day
                deployment.closed.append((advisory_id, deployment.exposures.pop(advisory_id)))

    def amend_advisory(self, advisory: Advisory, day: int, ranges, severity) -> None:
        """An amendment, accepted now."""
        advisory.amend(day, self.seq, ranges, severity)
        self.rel_stamp[advisory.package] = self.rel_stamp.get(advisory.package, 0) + 1
        self.touch(advisory, day)

    def withdraw_advisory(self, advisory: Advisory, day: int) -> None:
        """A withdrawal, accepted now."""
        advisory.withdraw(day, self.seq)
        self.rel_stamp[advisory.package] = self.rel_stamp.get(advisory.package, 0) + 1
        listed = self.by_package.get(advisory.package, [])
        if advisory in listed:
            listed.remove(advisory)
        self.touch(advisory, day)

    def flag_advisory(self, advisory: Advisory, day: int, since: int | None) -> None:
        """A flag of exploitation, accepted now."""
        advisory.exploited_day = day if since is None else since
        advisory.flag_seq = self.seq

    def accept_risk(self, deployment_id: str, advisory_id: str, until: int, day: int) -> dict:
        """An acceptance, from `day` until `until`."""
        row = {"deployment_id": deployment_id, "advisory_id": advisory_id, "from": day,
               "until": until}
        self.acceptances.setdefault((deployment_id, advisory_id), []).append((day, until))
        self.acceptance_log.append(row)
        return dict(row)

    def accepted_until(self, deployment_id: str, advisory_id: str, day: int) -> int | None:
        """The highest `until` of the acceptances of the pair that cover `day`, or None."""
        found = None
        for start, until in self.acceptances.get((deployment_id, advisory_id), ()):
            if start <= day <= until and (found is None or until > found):
                found = until
        return found

    def apply_scan(self, deployment_id: str, day: int, packages: list) -> None:
        """Record a scan, accepted now, and work the deployment's exposures out again.
        `packages` is a list of (package key, version text)."""
        deployment = self.deployments[deployment_id]
        entry = (day, self.seq, tuple(sorted(packages)))
        late = day < self.prior
        if deployment.scans and (deployment.scans[-1][0], deployment.scans[-1][1]) > (day, self.seq):
            insort(deployment.scans, entry)
        else:
            deployment.scans.append(entry)
        deployment.last_scan_day = max(deployment.last_scan_day or 0, day)
        if late:
            self.late_scans.append((self.seq, day, deployment_id))
            self.known_cache.clear()
            self.rebuild(deployment)
            return
        deployment.packages = {k: v for k, v in packages}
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
                    "changes": [[day, text, via]]}
            else:
                exposure["version"] = text
                touch_changes(exposure["changes"], day, text, via)

    def rebuild(self, deployment: Deployment) -> None:
        """Work a deployment's exposures out again, moment by moment (after a late scan)."""
        running, via, held, made = self.replay(deployment)
        deployment.packages, deployment.via, deployment.exposures = running, via, held
        deployment.closed = [(a, ex) for a, ex in made if "closed_day" in ex]

    def replay(self, deployment: Deployment, cut: int | None = None, upto: int | None = None):  # pylint: disable=too-many-locals,too-many-branches
        """What replaying a deployment's moments gives: (what it runs, its `via`, the exposures
        held, every exposure as (advisory_id, exposure)). Only requests accepted before sequence
        number `cut`, and dated at most `upto`, are replayed. After an import the replay starts
        from what the import left."""
        base = deployment.base
        running: dict[str, str] = {}
        held: dict[str, dict] = {}
        made: list[tuple[str, dict]] = []
        keys: set[str] = set()
        if base is not None:
            running = dict(base["running"])
            keys.update(running)
            for advisory_id, ex in base["records"]:
                ex = {**ex, "changes": [list(c) for c in ex["changes"]]}
                made.append((advisory_id, ex))
                if "closed_day" not in ex:
                    held[advisory_id] = ex
        via = self.compute_via(running) if running else {}
        moments = []
        for day, seq, packages in deployment.scans:
            if (base is not None and seq == 0) or (cut is not None and seq >= cut) \
                    or (upto is not None and day > upto):
                continue
            moments.append((day, seq, None, packages))
            keys.update(k for k, _ in packages)
        for key in keys:
            for advisory in self.all_by_package.get(key, ()):
                for rev in advisory.revs:
                    if not ((base is not None and rev[1] == 0) or (cut is not None and rev[1] >= cut)
                            or (upto is not None and rev[0] > upto)):
                        moments.append((rev[0], rev[1], advisory, None))
                gone = advisory.gone
                if gone is not None and not ((cut is not None and gone[1] >= cut)
                                             or (upto is not None and gone[0] > upto)):
                    moments.append((gone[0], gone[1], advisory, None))
        moments.sort(key=lambda m: (m[0], m[1]))
        previous = None
        for day, seq, advisory, packages in moments:
            if advisory is None:
                if packages == previous:
                    continue                # nothing it says is new
                previous = packages
                running = dict(packages)
                via = self.compute_via(running)
                check = {}
                for key in running:
                    for found in self.all_by_package.get(key, ()):
                        check[found.advisory_id] = found
                for advisory_id in held:
                    check[advisory_id] = self.advisories[advisory_id]
            else:
                check = {advisory.advisory_id: advisory}
            for advisory_id, found in check.items():
                key = found.package
                text = running.get(key)
                then = found.at(day, seq)
                ex = held.get(advisory_id)
                if text is None or then is None or not inside(vkey(key, text), then[3]):
                    if ex is not None:
                        ex["closed_day"] = day
                        del held[advisory_id]
                    continue
                if ex is None:
                    ex = held[advisory_id] = {"package": key, "version": text, "opened_day": day,
                                              "changes": [[day, text, via.get(key, ())]]}
                    made.append((advisory_id, ex))
                else:
                    ex["version"] = text
                    touch_changes(ex["changes"], day, text, via.get(key, ()))
        return running, via, held, made

    def apply_change(self, deployment_id: str, day: int, criticality: int | None,
                     windows: list | None) -> None:
        """Change a deployment's criticality and/or windows from `day` on."""
        deployment = self.deployments[deployment_id]
        if criticality is not None:
            deployment.criticality = criticality
        if windows is not None:
            deployment.set_windows(windows)
        deployment.push_setting(day)

    # ---- what a read shows -----------------------------------------------------------------

    def view_of(self, as_of: int | None, known: int | None) -> "Reading":
        """What a read of day `as_of` (now when None) as known on day `known` (now when None)
        shows."""
        if as_of is None:
            return Reading(self, self.highest_day, None, None, True)
        cut = None if known is None else self.cut_for(known)
        redone = None
        if cut is not None:
            redone = self.known_cache.get((cut, as_of))
            if redone is None:
                redone = {}
                place = bisect_left(self.late_scans, (cut,))
                for _, day, deployment_id in self.late_scans[place:]:
                    if day <= as_of and deployment_id not in redone:
                        deployment = self.deployments[deployment_id]
                        redone[deployment_id] = self.replay(deployment, cut, as_of)[3]
                if len(self.known_cache) >= 4:
                    self.known_cache.pop(next(iter(self.known_cache)))
                self.known_cache[(cut, as_of)] = redone
        return Reading(self, as_of, cut, redone, False)

    def list_exposures(self, team_id: str | None, deployment_id: str | None,  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
                       ecosystem: str | None, limit: int, after: tuple[str, str] | None,
                       as_of: int | None = None, known: int | None = None) -> tuple[list[dict], bool]:
        """A page of open exposures in (deployment_id, advisory_id) order, as they stood at the
        end of day `as_of` (now when None) as known on day `known`."""
        if deployment_id is not None:
            order = [deployment_id]
        else:
            order = self.dep_order
            if after is not None:
                order = order[bisect_left(order, after[0]):]
        reading = self.view_of(as_of, known)
        out: list[dict] = []
        for did in order:
            deployment = self.deployments[did]
            if team_id is not None and deployment.team_id != team_id:
                continue
            entries = reading.entries(deployment)
            if not entries:
                continue
            for advisory_id, ex, version, via in entries:
                if after is not None and (did, advisory_id) <= after:
                    continue
                if ecosystem is not None and ecosystem_part(ex["package"]) != ecosystem:
                    continue
                if len(out) == limit:
                    return out, True
                out.append(reading.row(did, advisory_id, ex, version, via))
        return out, False

    def summary(self, as_of: int | None = None, known: int | None = None) -> dict:
        """The fleet as of the end of day `as_of` (the highest accepted day when None) as known
        on day `known`, spec §11."""
        reading = self.view_of(as_of, known)
        day = reading.day
        opened = overdue = exploited = risk = 0
        for deployment in self.deployments.values():
            entries = reading.entries(deployment)
            if not entries:
                continue
            criticality = reading.criticality(deployment)
            for advisory_id, ex, _, _ in entries:
                severity, flagged = reading.fact(advisory_id)
                accepted = reading.accepted(deployment.deployment_id, advisory_id)
                late = day > fix_by_day(ex["opened_day"], severity) and accepted is None
                opened += 1
                overdue += late
                exploited += flagged
                if accepted is None:
                    risk += (criticality * severity * (EXPLOITED_FACTOR if flagged else 1)
                             * (OVERDUE_FACTOR if late else 1))
        return {"day": day, "open_exposures": opened, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    # ---- export ----------------------------------------------------------------------------

    def exposure_docs(self) -> list[dict]:
        """The open exposures as rows of an export."""
        return [{"deployment_id": did, "advisory_id": aid, **named(e["package"]),
                 "version": e["version"], "via": list(self.deployments[did].via.get(
                     e["package"], ())), "opened_day": e["opened_day"],
                 "fix_by": fix_by_day(e["opened_day"], self.advisories[aid].severity)}
                for did in self.dep_order
                for aid, e in sorted(self.deployments[did].exposures.items())]

    @staticmethod
    def interval_doc(did: str, advisory_id: str, ex: dict) -> dict:
        """An exposure as a row of an export's `intervals`."""
        return {"deployment_id": did, "advisory_id": advisory_id, "opened_day": ex["opened_day"],
                "closed_day": ex.get("closed_day"),
                "changes": [[d, v, list(via)] for d, v, via in ex["changes"]]}

    def export(self) -> dict:  # pylint: disable=too-many-locals
        """The whole state as a document `from_export` restores."""
        intervals = []
        for did in self.dep_order:
            deployment = self.deployments[did]
            for advisory_id, ex in sorted(list(deployment.exposures.items()) + deployment.closed,
                                          key=lambda item: (item[0], item[1]["opened_day"])):
                intervals.append(self.interval_doc(did, advisory_id, ex))

        def base_doc(deployment: Deployment):
            base = deployment.base
            if base is None:
                return None
            return {"running": [{**named(k), "version": base["running"][k]}
                                for k in sorted(base["running"])],
                    "intervals": [self.interval_doc(deployment.deployment_id, a, ex)
                                  for a, ex in base["records"]]}

        return {
            "format": FORMAT,
            "config": self.config,
            "tokens": {"current": dict(self.current_token), "ever_held": sorted(self.ever_held)},
            "history_from": self.history_from,
            "known_from": self.known_from,
            "late_floor": self.late_floor,
            "seq": self.seq,
            "raises": [[d, q] for d, q in zip(self.raise_days, self.raise_seqs)],
            "late_scans": [list(entry) for entry in self.late_scans],
            "deployments": [
                {"deployment_id": d.deployment_id, "criticality": d.criticality,
                 "windows": list(d.windows), "last_scan_day": d.last_scan_day,
                 "packages": [{**named(k), "version": d.packages[k]} for k in sorted(d.packages)],
                 "freezes": [{"deployment_id": d.deployment_id, "from": start, "until": until,
                              "day": day} for start, until, day in d.freezes],
                 "settings": [[day, crit, list(windows)] for day, crit, windows in d.settings],
                 "scans": [[day, seq, [{**named(k), "version": v} for k, v in packages]]
                           for day, seq, packages in d.scans],
                 "base": base_doc(d)}
                for d in (self.deployments[i] for i in self.dep_order)],
            "releases": [{**named(k), "version": text, "day": day, "requires": requires}
                         for k, found in self.releases.items()
                         for text, day, requires in found.values()],
            "yanks": [dict(y) for y in self.yank_log],
            "advisories": [{**a.view(), "revisions": [[d, q, r, v] for d, q, r, _, v in a.revs],
                            "gone": None if a.gone is None else list(a.gone),
                            "flag_seq": a.flag_seq} for a in self.advisories.values()],
            "acceptances": [dict(row) for row in self.acceptance_log],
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
        """Restore a state from an exported document, of this service or of an earlier stage's
        service. Raises `Invalid` for anything else."""
        if isinstance(doc, dict) and doc.get("format") == FORMAT_1:
            doc = upgrade_document_1(doc)
        if isinstance(doc, dict) and doc.get("format") == FORMAT_2:
            doc = upgrade_document_2(doc)
        if isinstance(doc, dict) and doc.get("format") == FORMAT_3:
            doc = upgrade_document_3(doc)
        exact(doc, ("format", "config", "tokens", "history_from", "known_from", "late_floor", "seq",
                    "raises", "late_scans", "deployments", "releases", "yanks", "advisories",
                    "acceptances", "exposures", "intervals", "plans", "highest_day",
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
        state.known_from = day_of(doc["known_from"])
        state.late_floor = day_of(doc["late_floor"])
        state.seq = int_in(doc["seq"], 0, None, "seq")
        if state.history_from > state.highest_day or state.known_from > state.highest_day \
                or state.late_floor > state.highest_day:
            raise Invalid("a floor is after the highest day")
        if not isinstance(doc["raises"], list):
            raise Invalid("raises must be a list")
        for entry in doc["raises"]:
            if not isinstance(entry, list) or len(entry) != 2:
                raise Invalid("a raise is [day, seq]")
            day, seq = day_of(entry[0]), int_in(entry[1], 1, state.seq, "seq")
            if state.raise_days and (day <= state.raise_days[-1] or seq <= state.raise_seqs[-1]):
                raise Invalid("raises must increase")
            state.raise_days.append(day)
            state.raise_seqs.append(seq)
        if (state.raise_days[-1] if state.raise_days else 0) > state.highest_day:
            raise Invalid("a raise is after the highest day")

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

        def running_of(rows) -> dict:
            found = {}
            for e, p, v in packages_of(rows):
                key = package_key(e, p)
                if state.release_text(key, vkey(key, v)) is None:
                    raise Invalid("a deployment runs an unreleased version")
                found[key] = v
            return found

        rows = doc["deployments"]
        if not isinstance(rows, list) or len(rows) != len(state.deployments):
            raise Invalid("deployments do not match the configuration")
        seen = set()
        bases = {}
        for row in rows:
            exact(row, ("deployment_id", "criticality", "windows", "last_scan_day", "packages",
                        "freezes", "settings", "scans", "base"), what="a deployment")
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
            deployment.packages = running_of(row["packages"])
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
                if not isinstance(entry, list) or len(entry) != 3:
                    raise Invalid("a scan is [day, seq, packages]")
                day, seq = day_of(entry[0]), int_in(entry[1], 0, state.seq, "seq")
                if deployment.scans and (day, seq) <= deployment.scans[-1][:2]:
                    raise Invalid("scans must be in increasing order")
                if day > state.highest_day:
                    raise Invalid("a scan is from after the highest day")
                deployment.scans.append((day, seq, tuple(sorted(
                    (package_key(e, p), v) for e, p, v in packages_of(entry[2])))))
            if deployment.scans:
                last = deployment.scans[-1]
                if max(s[0] for s in deployment.scans) != deployment.last_scan_day or \
                        last[2] != tuple(sorted(deployment.packages.items())):
                    raise Invalid("the last scan is not the current one")
            elif deployment.last_scan_day is not None or deployment.packages:
                raise Invalid("a deployment runs packages without a scan")
            bases[deployment.deployment_id] = row["base"]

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
                        "published_day", "exploited_day", "amended_day", "withdrawn_day",
                        "revisions", "gone", "flag_seq"), what="an advisory")
            advisory_id = id_of(row["advisory_id"], "advisory_id")
            if advisory_id in state.advisories:
                raise Invalid("an advisory is listed twice")
            ecosystem = ecosystem_of(row)
            key = package_key(ecosystem, package_of(row["package"]))
            revisions = row["revisions"]
            if not isinstance(revisions, list) or not revisions:
                raise Invalid("an advisory needs its revisions")
            parsed_revs = []
            for entry in revisions:
                if not isinstance(entry, list) or len(entry) != 4:
                    raise Invalid("a revision is [day, seq, ranges, severity]")
                day, seq = day_of(entry[0]), int_in(entry[1], 0, state.seq, "seq")
                if parsed_revs and (day, seq) <= parsed_revs[-1][:2]:
                    raise Invalid("revisions must increase")
                ranges = ranges_of(entry[2], ecosystem)
                parsed_revs.append((day, seq, ranges, parsed_ranges(key, ranges),
                                    int_in(entry[3], 0, 100, "severity")))
            published = day_of(row["published_day"])
            if parsed_revs[0][0] != published or parsed_revs[-1][0] > state.highest_day:
                raise Invalid("an advisory's revisions do not fit its publication")
            advisory = Advisory(advisory_id, key, parsed_revs[-1][2], parsed_revs[-1][4],
                                int_in(row["likelihood"], 0, 1000, "likelihood"), published,
                                None, parsed_revs[0][1])
            advisory.revs = parsed_revs
            advisory.amended_day = parsed_revs[-1][0] if len(parsed_revs) > 1 else None
            if row["ranges"] != advisory.ranges or row["severity"] != advisory.severity:
                raise Invalid("an advisory does not show its last revision")
            expected_amended = parsed_revs[-1][0] if len(parsed_revs) > 1 else None
            if row["amended_day"] != expected_amended:
                raise Invalid("an advisory's amended_day does not fit its revisions")
            exploited = row["exploited_day"]
            if exploited is not None:
                day_of(exploited)
                if exploited > state.highest_day:
                    raise Invalid("an advisory is exploited after the highest day")
            advisory.exploited_day = exploited
            advisory.flag_seq = int_in(row["flag_seq"], 0, state.seq, "flag_seq")
            if row["gone"] is not None:
                gone = row["gone"]
                if not isinstance(gone, list) or len(gone) != 2:
                    raise Invalid("gone is [day, seq]")
                advisory.gone = (day_of(gone[0]), int_in(gone[1], 0, state.seq, "seq"))
                if advisory.gone <= parsed_revs[-1][:2] or advisory.gone[0] > state.highest_day:
                    raise Invalid("a withdrawal comes before a revision")
            advisory.withdrawn_day = None if advisory.gone is None else advisory.gone[0]
            if row["withdrawn_day"] != advisory.withdrawn_day:
                raise Invalid("an advisory's withdrawn_day does not fit")
            state.advisories[advisory_id] = advisory
            state.all_by_package.setdefault(key, []).append(advisory)
            if advisory.gone is None:
                state.by_package.setdefault(key, []).append(advisory)

        derived = {}
        for deployment in state.deployments.values():
            for key, text in deployment.packages.items():
                at = vkey(key, text)
                for advisory in state.by_package.get(key, ()):
                    if inside(at, advisory.parsed):
                        derived[(deployment.deployment_id, advisory.advisory_id)] = (key, text)

        def interval_of(row, what: str):
            """(deployment, advisory id, exposure, closed day) of an interval row."""
            exact(row, ("deployment_id", "advisory_id", "opened_day", "closed_day", "changes"),
                  what=what)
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
                  "changes": changes}
            if closed is not None:
                ex["closed_day"] = closed
            return deployment, row["advisory_id"], ex

        if not isinstance(doc["intervals"], list):
            raise Invalid("intervals must be a list")
        live = 0
        for row in doc["intervals"]:
            deployment, advisory_id, ex = interval_of(row, "an interval")
            if "closed_day" not in ex:
                if advisory_id in deployment.exposures:
                    raise Invalid("an exposure is open twice")
                deployment.exposures[advisory_id] = ex
                live += 1
            else:
                deployment.closed.append((advisory_id, ex))
        if live != len(derived):
            raise Invalid("exposures do not match what the deployments run")
        for (did, aid), (key, text) in derived.items():
            ex = state.deployments[did].exposures.get(aid)
            if ex is None or ex["package"] != key or ex["version"] != text or \
                    ex["changes"][-1][2] != state.deployments[did].via.get(key, ()):
                raise Invalid("an exposure does not match what its deployment runs")
        if doc["exposures"] != state.exposure_docs():
            raise Invalid("exposures do not match what the deployments run")

        for did, given in bases.items():
            if given is None:
                continue
            exact(given, ("running", "intervals"), what="a base")
            if not isinstance(given["intervals"], list):
                raise Invalid("a base's intervals must be a list")
            records = []
            for row in given["intervals"]:
                deployment, advisory_id, ex = interval_of(row, "a base interval")
                if deployment.deployment_id != did:
                    raise Invalid("a base interval names another deployment")
                records.append((advisory_id, ex))
            state.deployments[did].base = {"running": running_of(given["running"]),
                                           "records": records}

        if not isinstance(doc["late_scans"], list):
            raise Invalid("late_scans must be a list")
        for entry in doc["late_scans"]:
            if not isinstance(entry, list) or len(entry) != 3 or not isinstance(entry[2], str) \
                    or entry[2] not in state.deployments:
                raise Invalid("a late scan is [seq, day, deployment_id]")
            seq, day = int_in(entry[0], 1, state.seq, "seq"), day_of(entry[1])
            if state.late_scans and seq <= state.late_scans[-1][0]:
                raise Invalid("late scans must increase")
            state.late_scans.append((seq, day, entry[2]))

        if not isinstance(doc["acceptances"], list):
            raise Invalid("acceptances must be a list")
        for row in doc["acceptances"]:
            exact(row, ("deployment_id", "advisory_id", "from", "until"), what="an acceptance")
            if not isinstance(row["deployment_id"], str) or \
                    row["deployment_id"] not in state.deployments or \
                    not isinstance(row["advisory_id"], str) or \
                    row["advisory_id"] not in state.advisories:
                raise Invalid("an acceptance names an unknown deployment or advisory")
            start, until = day_of(row["from"]), day_of(row["until"])
            if until < start or start > state.highest_day:
                raise Invalid("an acceptance does not fit its days")
            state.accept_risk(row["deployment_id"], row["advisory_id"], until, start)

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


def upgrade_document_3(doc: dict) -> dict:  # pylint: disable=too-many-locals
    """A document exported by the stage-3 service as one of this service's: its advisories were
    never revised, it has no acceptances, and the quarter goes on from its highest day, before
    which no scan is accepted and nothing earlier can be named by `known`. What it records of
    each deployment stays as the base later moments are worked out from. Raises `Invalid` unless
    it is whole."""
    exact(doc, ("format", "config", "tokens", "history_from", "deployments", "releases", "yanks",
                "advisories", "exposures", "intervals", "plans", "highest_day", "idempotency"),
          what="the document")
    floor = day_of(doc["highest_day"])
    for name in ("deployments", "advisories", "intervals"):
        if not isinstance(doc[name], list):
            raise Invalid(f"{name} must be a list")
    severities = {}
    advisories = []
    for row in doc["advisories"]:
        exact(row, ("advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
                    "published_day", "exploited_day"), what="an advisory")
        if isinstance(row["advisory_id"], str):
            severities[row["advisory_id"]] = row["severity"]
        advisories.append({**row, "amended_day": None, "withdrawn_day": None,
                           "revisions": [[row["published_day"], 0, row["ranges"], row["severity"]]],
                           "gone": None, "flag_seq": 0})
    intervals: dict[str, list] = {}
    rows = []
    for row in doc["intervals"]:
        exact(row, ("deployment_id", "advisory_id", "opened_day", "fix_by", "closed_day",
                    "changes"), what="an interval")
        severity = severities.get(row["advisory_id"]) if isinstance(row["advisory_id"], str) \
            else None
        if not is_int(severity) or not is_int(row["opened_day"]) or not is_int(row["fix_by"]) \
                or not 0 <= severity <= 100 or row["fix_by"] != fix_by_day(row["opened_day"],
                                                                           severity):
            raise Invalid("an interval's fix_by does not follow its opened_day")
        out = {k: row[k] for k in ("deployment_id", "advisory_id", "opened_day", "closed_day",
                                   "changes")}
        rows.append(out)
        if isinstance(row["deployment_id"], str):
            intervals.setdefault(row["deployment_id"], []).append(out)
    deployments = []
    for row in doc["deployments"]:
        exact(row, ("deployment_id", "criticality", "windows", "last_scan_day", "packages",
                    "freezes", "settings", "scans"), what="a deployment")
        if not isinstance(row["scans"], list) or not isinstance(row["packages"], list):
            raise Invalid("scans and packages must be lists")
        scans = []
        for entry in row["scans"]:
            if not isinstance(entry, list) or len(entry) != 2:
                raise Invalid("a scan is [day, packages]")
            scans.append([entry[0], 0, entry[1]])
        deployments.append({**row, "scans": scans, "base": {
            "running": row["packages"],
            "intervals": intervals.get(row["deployment_id"], [])}})
    return {"format": FORMAT, "config": doc["config"], "tokens": doc["tokens"],
            "history_from": doc["history_from"], "known_from": floor, "late_floor": floor,
            "seq": 0, "raises": [], "late_scans": [], "deployments": deployments,
            "releases": doc["releases"], "yanks": doc["yanks"], "advisories": advisories,
            "acceptances": [], "exposures": doc["exposures"], "intervals": rows,
            "plans": doc["plans"], "highest_day": doc["highest_day"],
            "idempotency": doc["idempotency"]}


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
    return {"format": FORMAT_3, "config": doc["config"], "tokens": doc["tokens"],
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
