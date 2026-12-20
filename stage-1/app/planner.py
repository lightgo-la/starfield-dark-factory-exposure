"""Choosing the day's upgrades (spec §10, rules 3 and 4 of §1)."""
from __future__ import annotations

from .state import EXPLOITED_FACTOR, OVERDUE_FACTOR, Advisory, State, inside


def closing_target(state: State, package: str, running: str, advisory: Advisory):
    """The oldest released version newer than `running` that lies outside every range of
    `advisory` -- the version that closes the exposure with the smallest step -- or None."""
    for at, text in state.newer_releases(package, running):
        if not inside(at, advisory.parsed):
            return text
    return None


def make_plan(state: State, day: int, slots: int) -> list[dict]:  # pylint: disable=too-many-locals
    """The upgrades of the plan for `day`: only deployments whose windows include `day`, only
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
