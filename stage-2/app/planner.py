"""Choosing the day's upgrades (rules 3 and 4 of spec §1, stage-2 "Plans" and "A starting policy")."""
from __future__ import annotations

from .state import EXPLOITED_FACTOR, OVERDUE_FACTOR, Advisory, State, ecosystem_part, inside, vkey


def closers(state: State, key: str, running: str, advisory: Advisory):
    """The released, not yanked versions newer than `running` that lie outside every range of
    `advisory` -- the versions that close the exposure -- oldest first, as (order key, text)."""
    for at, text in state.newer_releases(key, vkey(key, running)):
        if not inside(at, advisory.parsed):
            yield at, text


class Slots:
    """The slots a plan under construction takes: one for each `plain` upgrade and one for all the
    upgrades of one other package to one version."""

    def __init__(self, limit: int):
        self.limit = limit
        self.used = 0
        self.shared: set[tuple] = set()

    def extra(self, key: str, at: tuple) -> int:
        """Slots one more upgrade of `key` to the version with order key `at` would add."""
        if ecosystem_part(key) == "plain":
            return 1
        return 0 if (key, at) in self.shared else 1

    def take(self, key: str, at: tuple) -> None:
        """Count an upgrade of `key` to `at`."""
        if self.extra(key, at):
            self.used += 1
            if ecosystem_part(key) != "plain":
                self.shared.add((key, at))


def weight_on(state: State, deployment, advisory_id: str, exposure: dict, day: int) -> int:
    """The weight of an open exposure on `day` (spec §11)."""
    advisory = state.advisories[advisory_id]
    exploited = advisory.exploited_day is not None and advisory.exploited_day <= day
    return (deployment.criticality * advisory.severity * (EXPLOITED_FACTOR if exploited else 1)
            * (OVERDUE_FACTOR if day > exposure["fix_by"] else 1))


def can_upgrade(deployment, day: int) -> bool:
    """Whether a plan may upgrade `deployment` on `day`: in a window and not frozen."""
    return day % 7 in deployment.wset and not deployment.frozen_on(day)


def plan_baseline(state: State, day: int, slots: int) -> list[dict]:
    """The starting policy: open exposures that some released, not yanked, newer version would
    close, on deployments that may be upgraded on `day`, ranked by weight on `day` (highest first,
    then deployment id, then advisory id). Each in turn that has no upgrade for its deployment and
    package yet adds one, to the oldest version that closes it and leaves the plan within
    `slots` slots; an exposure no version fits is passed over."""
    if slots <= 0:
        return []
    ranked = []
    for deployment_id in state.dep_order:
        deployment = state.deployments[deployment_id]
        if not deployment.exposures or not can_upgrade(deployment, day):
            continue
        for advisory_id, exposure in deployment.exposures.items():
            ranked.append((-weight_on(state, deployment, advisory_id, exposure, day),
                           deployment_id, advisory_id))
    ranked.sort()
    taken, chosen, upgrades = Slots(slots), set(), []
    for _, deployment_id, advisory_id in ranked:
        exposure = state.deployments[deployment_id].exposures[advisory_id]
        key = exposure["package"]
        if (deployment_id, key) in chosen:
            continue
        for at, text in closers(state, key, exposure["version"], state.advisories[advisory_id]):
            if taken.used + taken.extra(key, at) <= slots:
                taken.take(key, at)
                chosen.add((deployment_id, key))
                upgrades.append({"deployment_id": deployment_id, **_named(key), "version": text})
                break
    return upgrades


def _named(key: str) -> dict:
    ecosystem, _, package = key.partition("/")
    return {"ecosystem": ecosystem, "package": package}




# ---- the improved planner ---------------------------------------------------------------------

import heapq
from bisect import bisect_left, bisect_right

HORIZON_DAYS = 5        # least number of days an exposure is counted as staying open if not closed today


def deferral_days(deployment, day: int) -> int:
    """Days until `deployment` may next be upgraded after `day` (in a window and not frozen): how
    long an exposure it holds stays open if it is not closed today."""
    for step in range(1, 15):
        if can_upgrade(deployment, day + step):
            return step
    return 15


def span_weight(base: int, exploited: bool, fix_by: int, day: int, days: int) -> int:
    """Weight over the `days` days from `day` of an exposure with weight `base` = criticality x
    severity: ten times as much if its advisory is exploited, five times as much from the day
    after `fix_by` on."""
    late = max(0, day + days - max(day, fix_by + 1))
    return base * (EXPLOITED_FACTOR if exploited else 1) * (days + (OVERDUE_FACTOR - 1) * late)


class Releases:
    """The released, not yanked versions of each package and the advisory boundaries among them,
    gathered once per plan."""

    def __init__(self, state: State):
        self.state = state
        self.listed: dict[str, tuple] = {}
        self.bounds: dict[str, list] = {}
        self.cover: dict[tuple, list] = {}

    def versions(self, key: str) -> tuple:
        """(order keys, texts) of the usable releases of `key`, oldest first."""
        found = self.listed.get(key)
        if found is None:
            state = self.state
            gone = state.yanked.get(key, ())
            keys = [k for k in state.rel_keys.get(key, ()) if k not in gone]
            texts = [t for k, t in zip(state.rel_keys.get(key, ()), state.rel_texts.get(key, ()))
                     if k not in gone]
            found = self.listed[key] = (keys, texts)
        return found

    def candidates(self, key: str, running: tuple) -> list:
        """Usable releases newer than `running` worth considering: coverage by advisories only
        changes at a range boundary, so the first release at or after each boundary, the oldest
        newer release and the newest release stand for all the others. (order key, text)."""
        keys, texts = self.versions(key)
        first = bisect_right(keys, running)
        if first >= len(keys):
            return []
        bounds = self.bounds.get(key)
        if bounds is None:
            found = set()
            for advisory in self.state.by_package.get(key, ()):
                for low, high in advisory.parsed:
                    if low is not None:
                        found.add(low)
                    if high is not None:
                        found.add(high)
            bounds = self.bounds[key] = sorted(found)
        picks = {first, len(keys) - 1}
        for bound in bounds:
            at = bisect_left(keys, bound)
            if first <= at < len(keys):
                picks.add(at)
        return [(keys[at], texts[at]) for at in sorted(picks)]

    def covering(self, key: str, at: tuple) -> dict:
        """The advisories of `key` whose ranges hold the version `at`, by id."""
        found = self.cover.get((key, at))
        if found is None:
            found = self.cover[(key, at)] = {
                a.advisory_id: a for a in self.state.by_package.get(key, ()) if inside(at, a.parsed)}
        return found


def make_plan_improved(state: State, day: int, slots: int) -> list[dict]:  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
    """The upgrades of the plan for `day` (rules 3 and 4 of §1, stage-2 "Plans").

    For every deployment that may be upgraded today and every package it runs with open
    exposures, each usable newer version is valued by the weight of the package's exposures it
    closes net of the weight of the exposures it would open to other advisories, counted over the
    days they stay open if not closed today (until the deployment may next be upgraded, at least
    `HORIZON_DAYS`), with the fivefold weight from the day after fix-by on. A `plain` upgrade is
    a slot of its own; upgrades of another package to one version share one, so that a slot is
    valued by the sum of the values of the deployments it serves. Slots are filled greedily by
    value, then, if some remain, with whatever closes an exposure at all (rule 4)."""
    if slots <= 0:
        return []
    releases = Releases(state)
    pairs: dict[tuple, dict] = {}       # (deployment_id, key) -> {version order key: value}
    texts: dict[tuple, str] = {}        # (key, order key) -> release text
    for deployment_id in state.dep_order:
        deployment = state.deployments[deployment_id]
        if not deployment.exposures or not can_upgrade(deployment, day):
            continue
        criticality = deployment.criticality
        days = max(deferral_days(deployment, day), HORIZON_DAYS)
        by_package: dict[str, dict] = {}
        for advisory_id, exposure in deployment.exposures.items():
            advisory = state.advisories[advisory_id]
            exploited = advisory.exploited_day is not None and advisory.exploited_day <= day
            by_package.setdefault(exposure["package"], {})[advisory_id] = span_weight(
                criticality * advisory.severity, exploited, exposure["fix_by"], day, days)
        for key, open_weights in by_package.items():
            running = vkey(key, deployment.packages[key])
            values: dict[tuple, int] = {}
            for at, text in releases.candidates(key, running):
                holding = releases.covering(key, at)
                closed = [w for a, w in open_weights.items() if a not in holding]
                if not closed:
                    continue
                opened = 0
                for advisory_id, advisory in holding.items():
                    if advisory_id not in open_weights:
                        exploited = (advisory.exploited_day is not None
                                     and advisory.exploited_day <= day)
                        opened += (criticality * advisory.severity * days
                                   * (EXPLOITED_FACTOR if exploited else 1))
                values[at] = sum(closed) - opened
                texts[(key, at)] = text
            if values:
                pairs[(deployment_id, key)] = {"values": values, "running": running,
                                               "open": open_weights, "days": days,
                                               "criticality": criticality}

    def value_at(pair: dict, key: str, at: tuple):
        """The value of moving `pair` to `at` (any usable newer release), or None if it closes
        nothing."""
        found = pair["values"].get(at)
        if found is not None or at <= pair["running"]:
            return found
        holding = releases.covering(key, at)
        closed = [w for a, w in pair["open"].items() if a not in holding]
        if not closed:
            return None
        opened = 0
        for advisory_id, advisory in holding.items():
            if advisory_id not in pair["open"]:
                exploited = advisory.exploited_day is not None and advisory.exploited_day <= day
                opened += (pair["criticality"] * advisory.severity * pair["days"]
                           * (EXPLOITED_FACTOR if exploited else 1))
        pair["values"][at] = sum(closed) - opened
        return pair["values"][at]

    # the versions each shared package may be moved to together
    members: dict[str, dict[tuple, list]] = {}      # key -> {version: [pair ids]}
    for (deployment_id, key), pair in pairs.items():
        if ecosystem_part(key) == "plain":
            continue
        for at in {a for a in pair["values"]}:
            members.setdefault(key, {}).setdefault(at, []).append((deployment_id, key))
    for key, versions in members.items():       # every pair may join any version it can close
        everyone = [p for p in pairs if p[1] == key]
        for at in versions:
            versions[at] = [p for p in everyone if value_at(pairs[p], key, at) is not None]

    taken = Slots(slots)
    chosen: dict[tuple, tuple] = {}     # pair id -> version order key
    order: list[tuple] = []

    def assign(pair_id: tuple, at: tuple) -> None:
        chosen[pair_id] = at
        order.append(pair_id)

    def newest(pair: dict):
        best = max(pair["values"].items(), key=lambda item: (item[1], item[0]))
        return best

    # phase 1: positive value, best first; a heap of items whose values only fall
    heap: list = []
    for (deployment_id, key), pair in pairs.items():
        if ecosystem_part(key) == "plain":
            at, value = newest(pair)
            if value > 0:
                heap.append((-value, 0, key, deployment_id, at, None))
    for key, versions in members.items():
        for at, ids in versions.items():
            total = sum(max(0, value_at(pairs[p], key, at)) for p in ids)
            if total > 0:
                heap.append((-total, 1, key, "", at, None))
    heapq.heapify(heap)
    while heap and taken.used < slots:
        negative, kind, key, deployment_id, at, _ = heapq.heappop(heap)
        if kind == 0:
            if (deployment_id, key) in chosen:
                continue
            taken.take(key, at)
            assign((deployment_id, key), at)
            continue
        ids = [p for p in members[key][at] if p not in chosen]
        total = sum(max(0, value_at(pairs[p], key, at)) for p in ids)
        if total <= 0:
            continue
        if total < -negative:
            heapq.heappush(heap, (-total, 1, key, "", at, None))
            continue
        taken.take(key, at)
        for p in ids:
            if value_at(pairs[p], key, at) > 0:
                assign(p, at)

    # phase 2 (rule 4): slots left, so everything that closes an exposure is taken
    if taken.used < slots:
        rest = sorted((-newest(pair)[1], deployment_id, key)
                      for (deployment_id, key), pair in pairs.items()
                      if (deployment_id, key) not in chosen)
        for _, deployment_id, key in rest:
            pair = pairs[(deployment_id, key)]
            joined = None
            if ecosystem_part(key) != "plain":
                for shared_key, at in taken.shared:
                    if shared_key == key and value_at(pair, key, at) is not None and (
                            joined is None or (value_at(pair, key, at), at) > joined[:2]):
                        joined = (value_at(pair, key, at), at)
            if joined is not None:
                assign((deployment_id, key), joined[1])
            elif taken.used < slots:
                at = newest(pair)[0]
                taken.take(key, at)
                assign((deployment_id, key), at)

    return [{"deployment_id": deployment_id, **_named(key), "version": texts[(key, at)]
             if (key, at) in texts else _text(state, key, at)}
            for (deployment_id, key), at in ((p, chosen[p]) for p in order)]


def _text(state: State, key: str, at: tuple) -> str:
    """The text a version was released as."""
    return state.release_text(key, at)


def make_plan(state: State, day: int, slots: int) -> list[dict]:
    """The upgrades of the plan for `day`."""
    return make_plan_improved(state, day, slots)
