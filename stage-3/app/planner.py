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

from .state import EXPLOITED_FACTOR, OVERDUE_FACTOR, Advisory, State, ecosystem_part, inside, vkey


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
            * (OVERDUE_FACTOR if day > exposure["fix_by"] else 1))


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
        self.holders: dict[str, dict] = {}
        self.newer: dict[tuple, list] = {}
        self.nodes = 0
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

    def requirers(self, deployment_id: str) -> dict:
        """{package key: [(requiring package, range)]} among what the deployment runs."""
        found = self.holders.get(deployment_id)
        if found is None:
            found = self.holders[deployment_id] = {}
            requirements = self.state.requirements
            for key, at in self.run(deployment_id).items():
                for dep, wanted in requirements(key, at):
                    found.setdefault(dep, []).append((key, wanted))
        return found

    def single_ok(self, deployment_id: str, key: str, at: tuple) -> int:
        """Whether upgrading `key` alone to the version `at` may be added to the plan: 0 when rule 3
        forbids it, 1 when rule 3 allows it but the slots do not, 2 when it may be added."""
        if self.ups.get(deployment_id):
            if self.first_broken(deployment_id, {key: (at, None)}) is not None:
                return 0
        else:
            run = self.run(deployment_id)
            for dep, wanted in self.state.requirements(key, at):
                have = run.get(dep)
                if have is None or not inside(have, [wanted]):
                    return 0
            for _, wanted in self.requirers(deployment_id).get(key, ()):
                if not inside(at, [wanted]):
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

    def first_broken(self, deployment_id: str, extra: dict):
        """The first requirement left unmet if the plan's upgrades of the deployment and `extra`
        ({key: (order key, text)}) are carried out together, as (holder, required, range), or
        None."""
        run = self.run(deployment_id)
        base = self.ups.get(deployment_id, {})
        after = dict(run)
        for key, (at, _) in base.items():
            after[key] = at
        for key, (at, _) in extra.items():
            after[key] = at
        requirements = self.state.requirements
        for key, at in after.items():
            moved_key = key in base or key in extra
            for dep, wanted in requirements(key, at):
                if moved_key or dep in base or dep in extra:
                    have = after.get(dep)
                    if have is None or not inside(have, [wanted]):
                        return key, dep, wanted
        return None

    def search(self, deployment_id: str, key: str, targets: list, max_size: int | None = None):
        """The smallest set of upgrades of the deployment, to be added to the plan, that moves
        `key` to one of `targets` ((order key, text), oldest first) and leaves every requirement
        of rule 3 holding within the slots left; None when there is none of at most `max_size`
        upgrades. A found set is {package key: (order key, text)}."""
        run = self.run(deployment_id)
        if key not in run or self.chosen(deployment_id, key):
            return None
        base = self.ups.get(deployment_id, {})
        self.cost_cut = False
        bound = max_size if max_size is not None else len(run)
        for limit in range(1, bound + 1):
            seen: set = set()
            cut = [False]
            for target in targets:
                found = self._extend(deployment_id, run, base, {key: target}, limit, seen, cut)
                if found is not None:
                    return found
            if not cut[0]:
                return None
        return None

    def _extend(self, deployment_id, run, base, chosen, limit, seen, cut):  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
        signature = tuple(sorted((k, v[0]) for k, v in chosen.items()))
        if signature in seen:
            return None
        seen.add(signature)
        self.nodes += 1
        if not self.slots.fits([(k, v[0]) for k, v in chosen.items()]):
            self.cost_cut = True
            return None
        problem = self.first_broken(deployment_id, chosen)
        if problem is None:
            return dict(chosen)
        if len(chosen) >= limit:
            cut[0] = True
            return None
        holder, dep, wanted = problem
        options = []
        if dep in run and dep not in chosen and dep not in base:
            options += [(dep, found) for found in self.newer_than(dep, run[dep])
                        if inside(found[0], [wanted])]
        if holder in run and holder not in chosen and holder not in base:
            options += [(holder, found) for found in self.newer_than(holder, run[holder])]
        for package, found in options:
            chosen[package] = found
            result = self._extend(deployment_id, run, base, chosen, limit, seen, cut)
            del chosen[package]
            if result is not None:
                return result
        return None

    def add(self, deployment_id: str, found: dict) -> None:
        """Put a set of upgrades found by `search` into the plan."""
        self.slots.take([(k, v[0]) for k, v in found.items()])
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
    `advisory` -- the versions that close the exposure -- oldest first, as (order key, text)."""
    return [(at, text) for at, text in state.newer_releases(key, vkey(key, running))
            if not inside(at, advisory.parsed)]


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
            found = closers(state, exposure["package"], exposure["version"],
                            state.advisories[advisory_id])
            if found:
                ranked.append((-weight_on(state, deployment, advisory_id, exposure, day),
                               deployment_id, advisory_id, exposure["package"], found))
    ranked.sort(key=lambda row: row[:3])
    return [row[1:] for row in ranked]


def plan_baseline(state: State, day: int, slots: int) -> list[dict]:  # pylint: disable=too-many-locals
    """The starting policy: walk the ranked exposures; each that has no upgrade for its deployment
    and package yet adds one, to the oldest version that closes it and that rule 3 allows to be
    added to the plan. When a walk adds an upgrade, walk again; when it adds nothing, take the
    first exposure that a set of upgrades of its deployment, which rule 3 allows to be added to the
    plan together, would close, add such a set with the fewest upgrades and walk again."""
    if slots <= 0:
        return []
    plan = Plan(state, day, slots)
    ranked = ranked_exposures(state, day)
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
        if not added:
            return plan.upgrades()


def make_plan(state: State, day: int, slots: int) -> list[dict]:
    """The upgrades of the plan for `day`."""
    return plan_baseline(state, day, slots)
