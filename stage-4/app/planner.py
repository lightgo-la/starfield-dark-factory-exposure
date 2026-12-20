"""Choosing the day's upgrades (rules 3 and 4 of spec §1 as stage 3 changes them, stage-2 "Plans"
and the starting policy of stage 3).

Rule 3 now reads: after a deployment's upgrades in a plan are carried out together, every
requirement of an upgraded package holds, and so does every requirement on an upgraded package. A
requirement holds when the deployment runs the required package at a version inside its range, so
one that names a package the deployment does not run never holds. Rule 4: slots may stay free only
if no *set* of upgrades of one deployment that rule 3 allows to be added to the plan together would
close an open exposure.

`Plan` keeps the upgrades chosen so far and answers one question exactly: the smallest set of
upgrades of one deployment that moves a package to one of some versions and leaves every
requirement it touches holding (`Plan.search`). A broken requirement can only be mended by moving
the required package into the range or the requiring package to another release, so the search
branches on those two and nothing else; it is iterative deepening on the number of upgrades, with a
memo of the sets already tried and a prune on the slots the set would take."""
from __future__ import annotations

import heapq
import sys
import time
from bisect import bisect_left, bisect_right

from .state import (EXPLOITED_FACTOR, OVERDUE_FACTOR, Advisory, State, ecosystem_part, fix_by_day,
                    inside, vkey)


# A plan is one request and must answer inside a second. Searches are exact, but on a requirement
# graph built to defeat them the number of sets can explode; past this many seconds from the start
# of a plan it stops looking for more sets (what it has still satisfies rule 3). On the largest
# state the specification allows a plan takes a fraction of this, so the guard is never reached.
TIME_LIMIT = 0.85
trips = [0]         # plans that reached the guard (a test reads it; a worker's count dies with it)


def named(key: str) -> dict:
    """The `ecosystem` and `package` fields of a package key."""
    ecosystem, _, package = key.partition("/")
    return {"ecosystem": ecosystem, "package": package}


class Slots:
    """The slots a plan under construction takes: one for each `plain` upgrade and one for all the
    upgrades of one other package to one version."""

    def __init__(self, limit: int):
        self.limit = limit
        self.used = 0
        self.shared: set[tuple] = set()
        self.version = 0                # grows when a shared slot is opened

    def extra(self, items) -> int:
        """Slots the upgrades `items` ((package key, order key) pairs) would add."""
        added, fresh = 0, set()
        for key, at in items:
            if ecosystem_part(key) == "plain":
                added += 1
            elif (key, at) not in self.shared and (key, at) not in fresh:
                fresh.add((key, at))
                added += 1
        return added

    def fits(self, items) -> bool:
        """Whether the upgrades `items` could be added within the limit."""
        return self.used + self.extra(items) <= self.limit

    def fits_chosen(self, chosen: dict) -> bool:
        """`fits` for a set {package key: (order key, text)}."""
        added = 0
        fresh = None
        for key, row in chosen.items():
            if key.startswith("plain/"):
                added += 1
            else:
                pair = (key, row[0])
                if pair not in self.shared:
                    if fresh is None:
                        fresh = {pair}
                        added += 1
                    elif pair not in fresh:
                        fresh.add(pair)
                        added += 1
        return self.used + added <= self.limit

    def take(self, items) -> None:
        """Count the upgrades `items`."""
        for key, at in items:
            if ecosystem_part(key) == "plain":
                self.used += 1
            elif (key, at) not in self.shared:
                self.shared.add((key, at))
                self.used += 1
                self.version += 1


def weight_on(state: State, deployment, advisory_id: str, exposure: dict, day: int) -> int:
    """The weight of an open exposure on `day` (spec §11)."""
    advisory = state.advisories[advisory_id]
    exploited = advisory.exploited_day is not None and advisory.exploited_day <= day
    return (deployment.criticality * advisory.severity * (EXPLOITED_FACTOR if exploited else 1)
            * (OVERDUE_FACTOR if day > fix_by_day(exposure["opened_day"], advisory.severity)
               else 1))


def can_upgrade(deployment, day: int) -> bool:
    """Whether a plan may upgrade `deployment` on `day`: in a window and not frozen."""
    return day % 7 in deployment.wset and not deployment.frozen_on(day)


class Plan:  # pylint: disable=too-many-instance-attributes
    """The upgrades chosen so far for one day's plan."""

    def __init__(self, state: State, day: int, slots: int):
        self.state, self.day = state, day
        self.slots = Slots(slots)
        self.ups: dict[str, dict[str, tuple]] = {}      # deployment -> {key: (order key, text)}
        self.stamp: dict[str, int] = {}                 # deployment -> upgrades chosen so far
        self.order: list[tuple[str, str]] = []
        self.runs: dict[str, dict] = {}
        self.dst: dict[str, tuple] = {}
        self.mends: dict[tuple, list] = {}
        self.moves: dict[tuple, list] = {}
        self.newer: dict[tuple, list] = {}
        self.nodes = 0
        self.budget: int | None = None      # node limit of a search (None: exact)
        self.deadline = time.monotonic() + TIME_LIMIT   # past it no search goes on (see TIME_LIMIT)
        self.timed_out = False
        self.cost_cut = False           # whether the last search was cut short by the slots

    # ---- what a deployment runs ----------------------------------------------------------

    def run(self, deployment_id: str) -> dict:
        """{package key: order key} of what the deployment runs."""
        found = self.runs.get(deployment_id)
        if found is None:
            packages = self.state.deployments[deployment_id].packages
            found = self.runs[deployment_id] = {k: vkey(k, v) for k, v in packages.items()}
        return found

    def newer_than(self, key: str, at: tuple) -> list:
        """Usable (not yanked) releases of `key` newer than `at`: [(order key, text)]."""
        found = self.newer.get((key, at))
        if found is None:
            found = self.newer[(key, at)] = list(self.state.newer_releases(key, at))
        return found

    def dstate(self, deployment_id: str) -> tuple:
        """(what the deployment runs once the plan's upgrades of it are carried out, {required
        package: {requiring package: range}} among those)."""
        found = self.dst.get(deployment_id)
        if found is None:
            requirements = self.state.requirements
            after = dict(self.run(deployment_id))
            rev: dict[str, dict] = {}
            for key, at in after.items():
                for dep, wanted in requirements(key, at):
                    rev.setdefault(dep, {})[key] = wanted
            found = self.dst[deployment_id] = (after, rev)
        return found

    def single_ok(self, deployment_id: str, key: str, at: tuple) -> int:
        """Whether upgrading `key` alone to the version `at` may be added to the plan: 0 when rule 3
        forbids it, 1 when rule 3 allows it but the slots do not, 2 when it may be added."""
        if self.first_broken(deployment_id, {key: (at, None)}) is not None:
            return 0
        return 2 if self.slots.fits([(key, at)]) else 1

    def reachable(self, key: str, found: list) -> list:
        """The versions of `found` that the slots left could still take an upgrade of `key` to:
        all of them while a slot is free, else only those that join a shared slot."""
        if self.slots.used < self.slots.limit:
            return found
        if ecosystem_part(key) == "plain":
            return []
        shared = self.slots.shared
        return [target for target in found if (key, target[0]) in shared]

    def chosen(self, deployment_id: str, key: str) -> bool:
        """Whether the plan already upgrades `key` on the deployment."""
        return key in self.ups.get(deployment_id, ())

    # ---- rule 3 --------------------------------------------------------------------------

    def broken(self, deployment_id: str, extra: dict, first: bool = True) -> list:
        """The requirements left unmet if the plan's upgrades of the deployment and `extra`
        ({key: (order key, text)}) are carried out together, each as (holder, required, range): the
        first only, or all of them. Only requirements of or on a package that moves can break
        (`World.broken`): those of the packages of `extra`, and those of every package of the
        deployment, upgraded by the plan or not, on them; the plan's earlier upgrades held
        before, so only what `extra` touches is looked at."""
        after, rev = self.dstate(deployment_id)
        requirements = self.state.requirements
        found = []
        for key, (at, _) in extra.items():
            for dep, (low, high) in requirements(key, at):
                have = extra[dep][0] if dep in extra else after.get(dep)
                if have is None or (low is not None and have < low) \
                        or (high is not None and have >= high):
                    found.append((key, dep, (low, high)))
                    if first:
                        return found
            for holder, (low, high) in rev.get(key, {}).items():
                if holder not in extra and ((low is not None and at < low)
                                            or (high is not None and at >= high)):
                    found.append((holder, key, (low, high)))
                    if first:
                        return found
        return found

    def first_broken(self, deployment_id: str, extra: dict):
        """The first requirement `broken` finds, or None."""
        found = self.broken(deployment_id, extra)
        return found[0] if found else None

    def fixes(self, run: dict, base: dict, chosen: dict, problem: tuple) -> list:
        """The moves that would mend the broken requirement `problem` = (holder, required, range):
        the required package to a newer release inside the range, or the holder to any newer
        release; neither of a package that is running no more, nor of one already chosen or
        upgraded by the plan."""
        holder, dep, wanted = problem
        options = []
        if dep in run and dep not in chosen and dep not in base:
            key = (dep, run[dep], wanted)
            found = self.mends.get(key)
            if found is None:
                found = self.mends[key] = [(dep, row) for row in self.newer_than(dep, run[dep])
                                           if inside(row[0], [wanted])]
            options = found
        if holder in run and holder not in chosen and holder not in base:
            key = (holder, run[holder])
            found = self.moves.get(key)
            if found is None:
                found = self.moves[key] = [(holder, row)
                                           for row in self.newer_than(holder, run[holder])]
            options = options + found if options else found
        return options

    def search(self, deployment_id: str, key: str, targets: list, max_size: int | None = None,
               collect: int = 0):
        """The smallest set of upgrades of the deployment, to be added to the plan, that moves
        `key` to one of `targets` ((order key, text), oldest first) and leaves every requirement
        of rule 3 holding within the slots left; None when there is none of at most `max_size`
        upgrades. A found set is {package key: (order key, text)}. With `collect`, every set of
        the smallest size that is found (up to that many) is returned, as a list."""
        run = self.run(deployment_id)
        if key not in run or self.chosen(deployment_id, key):
            return None
        base = self.ups.get(deployment_id, {})
        self.cost_cut = False
        bound = max_size if max_size is not None else len(run)
        for limit in sorted({n for n in (1, 2, 3, 5, bound) if n <= bound}):
            seen: set = set()
            cut = [False]
            gathered: list | None = [] if collect else None
            for target in targets:
                found = self._extend(deployment_id, run, base, {key: target}, limit, seen, cut,
                                     gathered, collect)
                if found is not None:
                    return found
                if gathered and len(gathered) >= collect:
                    break
            if gathered:
                return gathered
            if not cut[0]:
                return None
        return None

    def _extend(self, deployment_id, run, base, chosen, limit, seen, cut, gathered=None, collect=0):  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
        if self.budget is not None and self.nodes > self.budget:
            return None
        if self.nodes & 127 == 0 and time.monotonic() > self.deadline:
            self.timed_out = True
        if self.timed_out:
            return None
        signature = frozenset([(k, v[1]) for k, v in chosen.items()])
        if signature in seen:
            return None
        seen.add(signature)
        self.nodes += 1
        if not self.slots.fits_chosen(chosen):
            self.cost_cut = True
            return None
        problems = self.broken(deployment_id, chosen, first=False)
        if not problems:
            if gathered is None:
                return dict(chosen)
            gathered.append(dict(chosen))
            return None
        if len(chosen) >= limit:
            cut[0] = True
            return None
        options = None
        for problem in (problems if MRV else problems[:1]):
            fixes = self.fixes(run, base, chosen, problem)
            if options is None or len(fixes) < len(options):
                options = fixes
                if not fixes:
                    return None
        for package, found in options:
            chosen[package] = found
            result = self._extend(deployment_id, run, base, chosen, limit, seen, cut, gathered,
                                  collect)
            del chosen[package]
            if result is not None:
                return result
            if gathered is not None and len(gathered) >= collect:
                return None
        return None

    def add(self, deployment_id: str, found: dict) -> None:
        """Put a set of upgrades found by `search` into the plan."""
        self.slots.take([(k, v[0]) for k, v in found.items()])
        after, rev = self.dstate(deployment_id)
        requirements = self.state.requirements
        for key, (at, _) in found.items():
            for dep, _ in requirements(key, after[key]):
                rev[dep].pop(key, None)
            after[key] = at
            for dep, wanted in requirements(key, at):
                rev.setdefault(dep, {})[key] = wanted
        self.ups.setdefault(deployment_id, {}).update(found)
        self.stamp[deployment_id] = self.stamp.get(deployment_id, 0) + len(found)
        for key in found:
            self.order.append((deployment_id, key))

    def upgrades(self) -> list[dict]:
        """The plan's upgrades, in the order they were chosen."""
        return [{"deployment_id": d, **named(k), "version": self.ups[d][k][1]}
                for d, k in self.order]


def closers(state: State, key: str, running: str, advisory: Advisory) -> list:
    """The released, not yanked versions newer than `running` that lie outside every range of
    `advisory` -- the versions that close the exposure -- oldest first, as (order key, text).
    Remembered on the state until a release or yank of the package changes the answer."""
    stamp = state.rel_stamp.get(key, 0)
    memo = state.closer_cache.get((advisory.advisory_id, running))
    if memo is not None and memo[0] == stamp:
        return memo[1]
    found = [(at, text) for at, text in state.newer_releases(key, vkey(key, running))
             if not inside(at, advisory.parsed)]
    state.closer_cache[(advisory.advisory_id, running)] = (stamp, found)
    return found


def ranked_exposures(state: State, day: int):
    """Open exposures that a plan on `day` might close: on a deployment that may be upgraded, with
    some usable newer version outside the advisory's ranges. Ranked by weight on `day`, highest
    first, then deployment id, then advisory id: [(deployment id, advisory id, key, closers)]."""
    ranked = []
    for deployment_id in state.dep_order:
        deployment = state.deployments[deployment_id]
        if not deployment.exposures or not can_upgrade(deployment, day):
            continue
        for advisory_id, exposure in deployment.exposures.items():
            if state.accepted_until(deployment_id, advisory_id, day) is not None:
                continue                    # accepted on the plan's day: rule 4 leaves it out
            found = closers(state, exposure["package"], exposure["version"],
                            state.advisories[advisory_id])
            if found:
                ranked.append((-weight_on(state, deployment, advisory_id, exposure, day),
                               deployment_id, advisory_id, exposure["package"], found))
    ranked.sort(key=lambda row: row[:3])
    return [row[1:] for row in ranked]


def complete(plan: Plan, ranked: list) -> list[dict]:  # pylint: disable=too-many-locals
    """Finish `plan` by the starting policy: walk the ranked exposures; each that has no upgrade for
    its deployment and package yet adds one, to the oldest version that closes it and that rule 3
    allows to be added to the plan. When a walk adds an upgrade, walk again; when it adds nothing,
    take the first exposure that a set of upgrades of its deployment, which rule 3 allows to be
    added to the plan together, would close, add such a set with the fewest upgrades and walk
    again. When neither adds anything, no set of upgrades of one deployment that fits closes an
    open exposure (rule 4)."""
    failed: dict[tuple, tuple] = {}

    def stamp_of(deployment_id: str, slot_bound: bool) -> tuple:
        """What a failure to add something for the deployment depends on: the upgrades already
        chosen for it and, when the slots were what stopped it, the shared slots opened."""
        return plan.stamp.get(deployment_id, 0), plan.slots.version if slot_bound else None

    while True:
        added = False
        for deployment_id, advisory_id, key, found in ranked:
            if plan.chosen(deployment_id, key):
                continue
            seen = failed.get(("one", deployment_id, advisory_id))
            if seen is not None and seen == stamp_of(deployment_id, seen[1] is not None):
                continue
            reach = plan.reachable(key, found)
            blocked = len(reach) < len(found)
            for target in reach:
                verdict = plan.single_ok(deployment_id, key, target[0])
                if verdict == 2:
                    plan.add(deployment_id, {key: target})
                    added = True
                    break
                blocked = blocked or verdict == 1
            else:
                failed[("one", deployment_id, advisory_id)] = stamp_of(deployment_id, blocked)
        if added:
            continue
        for deployment_id, advisory_id, key, found in ranked:
            if plan.chosen(deployment_id, key):
                continue
            seen = failed.get(("set", deployment_id, advisory_id))
            if seen is not None and seen == stamp_of(deployment_id, seen[1] is not None):
                continue
            targets = plan.reachable(key, found)
            if not targets:
                continue
            many = plan.search(deployment_id, key, targets)
            if many is not None:
                plan.add(deployment_id, many)
                added = True
                break
            failed[("set", deployment_id, advisory_id)] = stamp_of(deployment_id, plan.cost_cut)
        if not added or plan.timed_out:
            return plan.upgrades()


def plan_baseline(state: State, day: int, slots: int) -> list[dict]:
    """The starting policy of the specification (see `complete`)."""
    if slots <= 0:
        return []
    return complete(Plan(state, day, slots), ranked_exposures(state, day))


# ---- the improved planner ---------------------------------------------------------------------

HORIZON_DAYS = 5            # least number of days an exposure counts as open if not closed today
SET_NODES = 150             # search nodes one candidate set may cost while the plan is being valued
MRV = 1
SET_CHOICES = 12           # smallest sets compared (by value per slot) when one is chosen
SET_SIZE = 5                # most upgrades in a candidate set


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
    """What moving a package from one version to another does, gathered once per plan: it depends
    on the package, the version it runs and the version it goes to, not on the deployment."""

    def __init__(self, state: State, day: int):
        self.state, self.day = state, day
        self.listed: dict[str, tuple] = {}
        self.bounds: dict[str, list] = {}
        self.cover: dict[tuple, dict] = {}
        self.groups: dict[tuple, list] = {}
        self.picks: dict[tuple, list] = {}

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
        found = self.picks.get((key, running))
        if found is not None:
            return found
        keys, texts = self.versions(key)
        first = bisect_right(keys, running)
        if first >= len(keys):
            self.picks[(key, running)] = []
            return []
        bounds = self.bounds.get(key)
        if bounds is None:
            edges = set()
            for advisory in self.state.by_package.get(key, ()):
                for low, high in advisory.parsed:
                    if low is not None:
                        edges.add(low)
                    if high is not None:
                        edges.add(high)
            bounds = self.bounds[key] = sorted(edges)
        picked = {first, len(keys) - 1}
        for bound in bounds:
            at = bisect_left(keys, bound)
            if first <= at < len(keys):
                picked.add(at)
        found = self.picks[(key, running)] = [(keys[at], texts[at]) for at in sorted(picked)]
        return found

    def covering(self, key: str, at: tuple) -> dict:
        """The advisories of `key` whose ranges hold the version `at`, by id."""
        found = self.cover.get((key, at))
        if found is None:
            found = self.cover[(key, at)] = {
                a.advisory_id: a for a in self.state.by_package.get(key, ())
                if inside(at, a.parsed)}
        return found

    def frontier(self, key: str, running: tuple) -> list:
        """The versions `key` may be moved to from `running` (one for each stretch between
        advisory boundaries), as (order key, text, the advisories open on `running` that it
        leaves, weight per criticality and day of those it is inside that `running` is not).
        Which versions those are depends only on the releases, yanks and advisories of the
        package, so it is remembered on the state until one of them changes."""
        found = self.groups.get((key, running))
        if found is not None:
            return found
        state = self.state
        stamp = (state.rel_stamp.get(key, 0), len(state.by_package.get(key, ())))
        memo = state.group_cache.get((key, running))
        if memo is None or memo[0] != stamp:
            memo = state.group_cache[(key, running)] = (stamp, self._frontier(key, running))
        day = self.day
        found = self.groups[(key, running)] = [
            (at, text, closed, sum(a.severity * (EXPLOITED_FACTOR if a.exploited_day is not None
                                                 and a.exploited_day <= day else 1)
                                   for a in opened))
            for at, text, closed, opened in memo[1]]
        return found

    def _frontier(self, key: str, running: tuple) -> list:
        held = self.covering(key, running)
        rows = []
        for at, text in self.candidates(key, running):
            there = self.covering(key, at)
            rows.append((at, text, tuple(a for a in held if a not in there),
                         tuple(a for advisory_id, a in there.items() if advisory_id not in held)))
        return rows


def plan_improved(state: State, day: int, slots: int) -> list[dict]:  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
    """The day's plan: sets of upgrades, valued by the weight they close per slot they take, are
    taken greedily (a set that joins a shared slot costs nothing, so it is taken first); whatever
    slots are left are then filled by `finish`, so rule 4 holds exactly.

    A move of a package on a deployment is valued by the weight of the open exposures it closes,
    counted over the days they stay open if not closed today (until the deployment may next be
    upgraded, at least `HORIZON_DAYS`; ten times if the advisory is exploited, five times from the
    day after fix-by on), less that of the exposures it would open to other advisories."""
    if slots <= 0:
        return []
    plan = Plan(state, day, slots)
    ranked = ranked_exposures(state, day)
    releases = Releases(state, day)
    horizon: dict[str, int] = {}
    weights: dict[tuple, dict] = {}             # (deployment, package) -> {advisory: weight}
    for deployment_id, advisory_id, key, _ in ranked:
        deployment = state.deployments[deployment_id]
        days = horizon.get(deployment_id)
        if days is None:
            days = horizon[deployment_id] = max(deferral_days(deployment, day), HORIZON_DAYS)
        advisory = state.advisories[advisory_id]
        exploited = advisory.exploited_day is not None and advisory.exploited_day <= day
        weights.setdefault((deployment_id, key), {})[advisory_id] = span_weight(
            deployment.criticality * advisory.severity, exploited,
            fix_by_day(deployment.exposures[advisory_id]["opened_day"], advisory.severity),
            day, days)

    rows_of: dict[tuple, dict] = {}              # (deployment, package) -> {order key: worth}

    def value(deployment_id: str, key: str, at: tuple) -> int:
        """What moving the package to `at` is worth on the deployment."""
        running = plan.run(deployment_id)[key]
        for version, _, closed, penalty in releases.frontier(key, running):
            if version == at:
                break
        else:
            held = releases.covering(key, running)
            there = releases.covering(key, at)
            closed = tuple(a for a in held if a not in there)
            penalty = sum(a.severity * (EXPLOITED_FACTOR if a.exploited_day is not None
                                        and a.exploited_day <= day else 1)
                          for i, a in there.items() if i not in held)
        return (sum(weights.get((deployment_id, key), {}).get(a, 0) for a in closed)
                - state.deployments[deployment_id].criticality * horizon[deployment_id] * penalty)

    options: dict[tuple, list] = {}             # (deployment, package) -> [(value, at, text)], best first
    by_key: dict[str, list] = {}
    for pair, held in weights.items():
        deployment_id, key = pair
        scale = state.deployments[deployment_id].criticality * horizon[deployment_id]
        found = []
        for at, text, closed, penalty in releases.frontier(key, plan.run(deployment_id)[key]):
            worth = sum(held.get(a, 0) for a in closed) - scale * penalty
            if worth > 0:
                found.append((worth, at, text))
        if found:
            found.sort(reverse=True)
            options[pair] = found
            by_key.setdefault(key, []).append(deployment_id)

    heap: list = []
    counter = [0]

    def push(density: float, deployment_id: str, key: str, index: int, at: tuple, text: str) -> None:  # pylint: disable=too-many-arguments,too-many-positional-arguments
        counter[0] += 1
        heapq.heappush(heap, (-density, counter[0], deployment_id, key, index, at, text))

    def push_option(deployment_id: str, key: str, index: int) -> None:
        rows = options[(deployment_id, key)]
        if index < len(rows):
            worth, at, text = rows[index]
            cost = plan.slots.extra([(key, at)])
            push(worth / cost if cost else float("inf"), deployment_id, key, index, at, text)

    for deployment_id, key in options:
        push_option(deployment_id, key, 0)

    shared_seen: set = set()
    while heap:
        negative, _, deployment_id, key, index, at, text = heapq.heappop(heap)
        if plan.chosen(deployment_id, key):
            continue
        if not plan.slots.fits([(key, at)]):
            if index >= 0:
                push_option(deployment_id, key, index + 1)
            continue
        verdict = plan.single_ok(deployment_id, key, at)
        if verdict == 2:
            found = {key: (at, text)}
        elif SET_SIZE < 2:
            if index >= 0:
                push_option(deployment_id, key, index + 1)
            continue
        else:
            plan.budget = plan.nodes + SET_NODES
            found = plan.search(deployment_id, key, [(at, text)], SET_SIZE, SET_CHOICES)
            plan.budget = None
            if found is None:
                if index >= 0:
                    push_option(deployment_id, key, index + 1)
                continue
            if isinstance(found, list):         # the best of the smallest sets found
                found = max(found, key=lambda one: sum(value(deployment_id, k, v[0])
                                                       for k, v in one.items())
                            / max(1, plan.slots.extra([(k, v[0]) for k, v in one.items()])))
        members = [(k, v[0]) for k, v in found.items()]
        if len(found) > 1:
            worth = sum(value(deployment_id, k, v[0]) for k, v in found.items())
            cost = plan.slots.extra(members)
            density = worth / cost if cost else float("inf")
            if worth <= 0:
                continue
            if heap and density < -heap[0][0] - 1e-9:
                push(density, deployment_id, key, index, at, text)
                continue
        plan.add(deployment_id, found)
        for package, (version, _) in found.items():
            if ecosystem_part(package) != "plain" and (package, version) not in shared_seen:
                shared_seen.add((package, version))
                for other in by_key.get(package, ()):
                    if not plan.chosen(other, package) and version > plan.run(other)[package] \
                            and (other, package) in weights:
                        again = value(other, package, version)
                        if again > 0:
                            push(float("inf"), other, package, -1, version,
                                 state.release_text(package, version))
    upgrades = finish(plan, ranked)
    if plan.timed_out:
        trips[0] += 1
        print(f"planner: the {TIME_LIMIT} s guard was reached; rule 4 may be relaxed for day {day}",
              file=sys.stderr, flush=True)
    return upgrades


def finish(plan: Plan, ranked: list) -> list[dict]:  # pylint: disable=too-many-locals
    """Take what is left until rule 4 holds: no set of upgrades of one deployment that rule 3
    lets join the plan, and the slots left allow, closes an open exposure. A pass over the ranked
    exposures gives each one that has no upgrade of its package yet the oldest closing version
    that rule 3 allows alone; when a pass adds nothing, a pass looks for the smallest closing set
    instead, adding every one it finds; then singles again. It ends when neither adds anything.
    What a failure depends on is remembered: the upgrades chosen for the deployment and, when the
    slots were the reason, the shared slots opened."""
    failed: dict[tuple, tuple] = {}

    def memo_holds(deployment_id: str, advisory_id: str, kind: str) -> bool:
        memo = failed.get((kind, deployment_id, advisory_id))
        return memo is not None and memo == (plan.stamp.get(deployment_id, 0),
                                             plan.slots.version if memo[1] is not None else None)

    def remember(deployment_id: str, advisory_id: str, kind: str, blocked: bool) -> None:
        failed[(kind, deployment_id, advisory_id)] = (plan.stamp.get(deployment_id, 0),
                                                      plan.slots.version if blocked else None)

    while True:
        added = False
        for deployment_id, advisory_id, key, found in ranked:
            if plan.chosen(deployment_id, key) or memo_holds(deployment_id, advisory_id, "one"):
                continue
            reach = plan.reachable(key, found)
            blocked = len(reach) < len(found)
            for target in reach:
                verdict = plan.single_ok(deployment_id, key, target[0])
                if verdict == 2:
                    plan.add(deployment_id, {key: target})
                    added = True
                    break
                blocked = blocked or verdict == 1
            else:
                remember(deployment_id, advisory_id, "one", blocked)
        if added:
            continue
        for deployment_id, advisory_id, key, found in ranked:
            if plan.chosen(deployment_id, key) or memo_holds(deployment_id, advisory_id, "set"):
                continue
            reach = plan.reachable(key, found)
            if not reach:
                continue
            many = plan.search(deployment_id, key, reach)
            if many is not None:
                plan.add(deployment_id, many)
                added = True
            else:
                remember(deployment_id, advisory_id, "set", plan.cost_cut)
            if plan.timed_out or time.monotonic() > plan.deadline:
                plan.timed_out = True
                return plan.upgrades()
        if not added:
            return plan.upgrades()


def prepare(state: State, day: int) -> None:
    """Fill the memos a plan for `day` reads (the closing versions of each open exposure, the
    worthwhile versions of each package a deployment runs), so that a worker forked from this
    state starts with them: what it learns would die with it. Only what a release, a yank, an
    advisory or a scan has changed since the last plan costs anything."""
    releases = Releases(state, day)
    for deployment in state.deployments.values():
        if deployment.exposures and can_upgrade(deployment, day):
            for advisory_id, exposure in deployment.exposures.items():
                if state.accepted_until(deployment.deployment_id, advisory_id, day) is not None:
                    continue
                key = exposure["package"]
                if closers(state, key, exposure["version"], state.advisories[advisory_id]):
                    releases.frontier(key, vkey(key, exposure["version"]))


def make_plan(state: State, day: int, slots: int) -> list[dict]:
    """The upgrades of the plan for `day`."""
    return plan_improved(state, day, slots)
