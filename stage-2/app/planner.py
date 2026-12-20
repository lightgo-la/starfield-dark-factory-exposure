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


def make_plan(state: State, day: int, slots: int) -> list[dict]:
    """The upgrades of the plan for `day`."""
    return plan_baseline(state, day, slots)
