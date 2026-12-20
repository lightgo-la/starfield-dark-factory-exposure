"""Choosing the day's upgrades (spec §10, rules 3 and 4 of §1)."""
from __future__ import annotations

from bisect import bisect_left, bisect_right

from .state import EXPLOITED_FACTOR, OVERDUE_FACTOR, Advisory, State, inside
from .validation import version_tuple


def closing_target(state: State, package: str, running: str, advisory: Advisory):
    """The oldest released version newer than `running` that lies outside every range of
    `advisory` -- the version that closes the exposure with the smallest step -- or None."""
    for at, text in state.newer_releases(package, running):
        if not inside(at, advisory.parsed):
            return text
    return None


def plan_baseline(state: State, day: int, slots: int) -> list[dict]:  # pylint: disable=too-many-locals
    """The starting policy of spec §14, kept as the reference the improved planner is measured
    against. The upgrades of the plan for `day`: only deployments whose windows include `day`, only
    packages they run, only to released newer versions, at most one per deployment and package
    and at most `slots` in all; and fewer than `slots` only when no further upgrade would close
    an open exposure.

    Open exposures that some newer release would close are ranked by their weight on `day`,
    highest first, then by deployment id and advisory id; each one in turn that does not yet
    have an upgrade for its deployment and package adds one, to the oldest released version
    that lies outside the advisory's ranges."""
    if slots <= 0:
        return []
    weekday = day % 7
    ranked = []
    for deployment_id in state.dep_order:
        deployment = state.deployments[deployment_id]
        if not deployment.exposures or weekday not in deployment.wset:
            continue
        criticality = deployment.criticality
        for advisory_id, exposure in deployment.exposures.items():
            advisory = state.advisories[advisory_id]
            target = closing_target(state, exposure["package"], exposure["version"], advisory)
            if target is None:
                continue
            exploited = advisory.exploited_day is not None and advisory.exploited_day <= day
            weight = (criticality * advisory.severity * (EXPLOITED_FACTOR if exploited else 1)
                      * (OVERDUE_FACTOR if day > exposure["fix_by"] else 1))
            ranked.append((-weight, deployment_id, advisory_id, exposure["package"], target))
    ranked.sort()
    chosen: set[tuple[str, str]] = set()
    upgrades: list[dict] = []
    for _, deployment_id, _, package, target in ranked:
        if (deployment_id, package) in chosen:
            continue
        chosen.add((deployment_id, package))
        upgrades.append({"deployment_id": deployment_id, "package": package, "version": target})
        if len(upgrades) == slots:
            break
    return upgrades


# ---- the improved planner ---------------------------------------------------------------------


def candidate_versions(state: State, package: str, running: tuple, cache: dict) -> list:
    """Released versions newer than `running` worth considering as an upgrade target: coverage by
    advisories only changes at a range boundary, so the first release at or after each boundary,
    the oldest newer release and the newest release stand for all the others."""
    entry = cache.get(package)
    if entry is None:
        bounds = set()
        for advisory in state.by_package.get(package, ()):
            for low, high in advisory.parsed:
                if low is not None:
                    bounds.add(low)
                if high is not None:
                    bounds.add(high)
        entry = cache[package] = sorted(bounds)
    tuples = state.rel_tuples.get(package)
    if not tuples:
        return []
    texts = state.rel_texts[package]
    first = bisect_right(tuples, running)
    if first >= len(tuples):
        return []
    picks = {first, len(tuples) - 1}
    for bound in entry:
        at = bisect_left(tuples, bound)
        if first <= at < len(tuples):
            picks.add(at)
    return [(tuples[at], texts[at]) for at in sorted(picks)]


HORIZON_DAYS = 5        # least number of days an exposure is counted as staying open if not closed today


def deferral_days(wset: frozenset, day: int) -> int:
    """Days until the deployment's next window after `day`: how long an exposure it holds stays
    open if it is not closed today."""
    for step in range(1, 8):
        if (day + step) % 7 in wset:
            return step
    return 7


def span_weight(base: int, exploited: bool, fix_by: int, day: int, days: int) -> int:
    """Weight over the `days` days from `day` of an exposure with weight `base` = criticality x
    severity: ten times as much if its advisory is exploited, five times as much from the day
    after `fix_by` on."""
    late = max(0, day + days - max(day, fix_by + 1))
    return base * (EXPLOITED_FACTOR if exploited else 1) * (days + (OVERDUE_FACTOR - 1) * late)


def make_plan(state: State, day: int, slots: int) -> list[dict]:  # pylint: disable=too-many-locals,too-many-branches
    """The upgrades of the plan for `day` (rules 3 and 4 of spec §1).

    For every deployment in its window and every package it runs that has open exposures, the
    best released newer version to move to is the one that removes the most weight of this
    package's exposures net of the weight of exposures the new version would open to other
    advisories. Weight is counted over the days an exposure stays open if it is not closed today
    (until the deployment's next window, at least `HORIZON_DAYS`), with the fivefold weight from
    the day after fix-by on. The (deployment, package) pairs are then taken by that net weight,
    highest first. A pair is only a candidate when some newer version closes at least one of its
    exposures, so the plan is full unless nothing more can be closed."""
    if slots <= 0:
        return []
    weekday = day % 7
    bounds_cache: dict = {}
    covering: dict = {}

    def covers(package: str, at: tuple) -> list:
        found = covering.get((package, at))
        if found is None:
            found = covering[(package, at)] = [
                a for a in state.by_package.get(package, ()) if inside(at, a.parsed)]
        return found

    ranked = []
    for deployment_id in state.dep_order:
        deployment = state.deployments[deployment_id]
        if not deployment.exposures or weekday not in deployment.wset:
            continue
        criticality = deployment.criticality
        days = max(deferral_days(deployment.wset, day), HORIZON_DAYS)
        by_package: dict[str, dict] = {}
        for advisory_id, exposure in deployment.exposures.items():
            advisory = state.advisories[advisory_id]
            exploited = advisory.exploited_day is not None and advisory.exploited_day <= day
            by_package.setdefault(exposure["package"], {})[advisory_id] = span_weight(
                criticality * advisory.severity, exploited, exposure["fix_by"], day, days)
        for package, open_weights in by_package.items():
            running = version_tuple(deployment.packages[package])
            best = None
            for at, text in candidate_versions(state, package, running, bounds_cache):
                holding = {a.advisory_id: a for a in covers(package, at)}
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
                value = sum(closed) - opened
                if best is None or (value, at) > best[:2]:
                    best = (value, at, text)
            if best is not None:
                ranked.append((-best[0], deployment_id, package, best[2]))
    ranked.sort()
    return [{"deployment_id": d, "package": p, "version": v} for _, d, p, v in ranked[:slots]]
