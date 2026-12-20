# Exposure — stage 4 (amendments, withdrawals, late scans, what was known, accepted risk)

One HTTP service in a single image, written in Python 3.12 with its standard library only (no
packages are fetched, at build or at run time).

## Build and start

```sh
docker build -t exposure-stage-4 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-4
```

`PORT` is the port the service listens on (default 8080). `GET /health` answers `200` once the
service is ready. To keep the data across containers, mount a folder on `/data`
(`-v exposure-data:/data`); inside one container it is kept across `docker restart` and
`docker kill` followed by a start.

## Layout

| Path | What it is |
|---|---|
| `app/server.py` | threaded HTTP/1.1 server, keep-alive, one write per response |
| `app/service.py` | routing, authentication, the §4 check order, idempotency, the transitions |
| `app/state.py` | the world (deployments, releases, advisories and their revisions, exposure timelines, acceptances, plans, tokens), the moment replay, the `known` readings and the export |
| `app/planner.py` | the day's upgrades: requirement-aware walk plus the exact set search for rules 3 and 4 |
| `app/versions.py` | the four ecosystems' version syntaxes and total orders (parsed keys are cached) |
| `app/dashboard.py` | the `GET /dashboard` page: inline CSS and JS, nothing loaded from elsewhere |
| `app/wal.py` | the journal: every change is appended and fsynced before its response is sent |
| `app/validation.py` | strict validation of versions, names, ids and request shapes |
| `tests/` | `python3 tests/check.py` — stage 1 to stage 4 edge-case checks against a service it starts itself |

## Design notes

- **Durability.** All state lives in `DATA_DIR` (default `/data`) as one append-only journal of JSON
  lines. A request that changes anything (or whose refusal must be repeated, §12) is appended and
  `fsync`ed *before* its response is written; at start the journal is replayed. A process killed
  with SIGKILL can tear at most the record being written, whose response was never sent: replay
  cuts such a tail off. Idempotency records, every token ever held and the plans are in the journal.
  `POST /_test/reset` and `POST /_test/import` atomically replace the journal by one record.
- **Concurrency.** One lock covers every request: the highest-accepted-day check, the mutation, the
  journal write and the stored response are one atomic step; reads see no half-applied change. The one
  request that can take long, `POST /plans`, does **not** compute while holding it (see *Plans off the lock*).
- **Check order** (§4), first failure wins: token (`401`) → what the caller may do (`403`) → ids in
  the path (`404`) → the body and `Idempotency-Key` header (`422`) → a repeated key (replay, or
  `409 idempotency_key_reuse`) → `stale_time` → the state the request needs (`404`/`409`). Every
  response from the repeated-key step on, refusals included, is stored and replayed.
- **`POST /tokens` body.** The spec's wording of which keys name the caller is ambiguous; the
  chosen reading, taken from the simulator's `rotate` and the shipped sample, is
  `{"token": "...", "day": N}` plus **exactly one** of `"role": "feed"|"scanner"` or
  `"team_id": "<id>"`. Any other key, a missing key, both keys at once, or any other `role` value
  is `422 validation_failed`; an unknown team is `404 not_found`; a token that any caller holds or
  has ever held (reset tokens and replaced tokens included) is `409 token_taken`. The answer is
  `{"token": {"team_id"|"role": ..., "day": N}}` and never repeats the token.
- **Ecosystems** (stage 2). A package is its ecosystem (`plain`, `wren`, `heron`, `crane`) and its name; inside the
  service it is the key `ecosystem/name`. `ecosystem` is optional on a release, advisory, scan entry and yank
  (default `plain`; anything else, including `null`, a wrong case or `""`, is `422`) and every record the
  API returns carries it beside `package`. A version is parsed once per (ecosystem, text) into an order key
  (`app/versions.py`, differential-tested against the simulator's `order`); "the same version" is key equality,
  so `heron 2.0` and `2.0.0` are one release (`409 already_released`), a scan may spell it either way, and
  every record keeps the text of the request that wrote it (a plan upgrade names the release's text).
  Text over 64 characters or not ASCII is not a version. Deployment `packages` are ordered by ecosystem, then name.
- **`GET /exposures?ecosystem=`** filters by ecosystem and composes with `deployment_id`, `limit`, `after` and
  team scoping: the filter is applied while walking the (deployment_id, advisory_id) order, `after` is a
  position in that order (it need not itself match), and `has_more` is true only if a further row *matching the
  filter* exists. An unknown or repeated `ecosystem`, or an empty one, is `422`.
- **Plans and slots.** Upgrades of one non-`plain` package to one version share a slot (any number of
  deployments); each `plain` upgrade takes its own. The walk of §14 picks, for each exposure, the oldest
  closing version that keeps the plan within `slots`; an exposure that fits nowhere is passed over, and later
  exposures may still join a shared slot at no cost. Deployments frozen on the day and yanked releases are
  never used. A frozen day wins over the windows.
- **Yanks and freezes.** `POST /yanks` (feed) and `POST /freezes` (ops, or a team for its own deployments; another
  team's or an unknown deployment is `404`, decided after the repeated-key and `stale_time` steps like other
  state refusals) take an `Idempotency-Key`, raise the highest accepted day, are journaled before the response
  and are part of the export. A yank does not change exposures; a scan may still report a yanked release.
- **Import of a stage-1 document.** `POST /_test/import` accepts the stage-1 service's export
  (`exposure-state/1`, every package plain, stored responses kept byte for byte, so a repeated stage-1
  request gets its old answer without `ecosystem` fields) and stage 2's (`exposure-state/2`, see Stage 3 below); anything
  else, or a document that does not add up, is `422` and changes nothing.
- **Dashboard.** `GET /dashboard` (no token) is one HTML page with inline CSS/JS and a CSP that allows
  only same-origin `fetch`. `Open` reads `GET /summary`, then `GET /exposures?limit=50[&ecosystem=…]`, with the
  token as a bearer; any non-200 hides everything and shows `dashboard-error`. Rows are built with DOM APIs
  (`textContent`), so ids with `/`, `:` or `.` are safe. Late answers of superseded requests are dropped, and the
  rows of the old filter are removed as soon as the select changes. (A rejected token shows in a browser's console as
  the failed `fetch`'s 401/403 line; the page itself raises no script error.)
- **Limits enforced.** A scan lists at most 30 packages; a plan has at most 1,000 slots.
- **Export / import** (§13). `GET /_test/export` is a self-describing document (`format`
  `exposure-state/3`): configuration, current and ever-held tokens, what each deployment runs, its freezes, settings
  and scans, releases (with `requires`), yanks, advisories, open exposures with their `opened_day` / `fix_by`, plans, the highest
  accepted day and all idempotency records. An import checks the document completely (shapes,
  references, that the exposures are exactly those the deployments' packages imply) and changes
  nothing unless it is whole.

## Stage 3

- **Requirements.** A release may carry `requires`: 0 to 10 entries `{"package", "range"}`, each exactly those two keys,
  the package in the release's own ecosystem, not the release's own package, not repeated, its `range` a §3 range
  (`introduced` and `fixed` both present, valid in the ecosystem's order, `introduced` strictly older than `fixed`).
  A missing `requires` is `[]`; `null`, a non-list, 11 entries or any bad entry is `422`. The required package may not
  be released (yet). The `201` always shows `requires` as given; a second release of one version is `409
  already_released` whatever it requires. P requires Q *on a deployment* when the release of the version the deployment
  runs for P (same-version match) lists Q; it holds when the deployment runs Q inside the range (not running: it does not hold).
- **`via`.** An exposure row shows `via`, the sorted names of the top-level packages that reach the exposure's package
  (itself included when it is top-level), without repeats. A package is top-level when no *other* package the deployment
  runs requires it; an edge exists for every requirement whose target is run, whether or not the range holds. Cycles give
  `[]` for each member (nothing reaches them); diamonds list the top once. It is computed when a scan is applied (a
  deployment's `via` map is cached on it) and when an advisory publishes; a scan that keeps an exposure open updates its
  `version` and `via`, never `opened_day` / `fix_by`. Responses stored before stage 3 are replayed byte for byte.
- **Reading the past (`as_of`).** `GET /exposures`, `/summary` and `/deployments/{id}` take `as_of=<day>`: a plain ASCII
  integer from the first day the history reaches (0 after a reset) up to the highest accepted day; anything else, empty,
  repeated, or out of range is `422` (checked after `limit` / `after`; for summary and deployments after token, role and
  path id). The fleet is shown *at the end of that day*. Storage is compact and per deployment: `settings` (day,
  criticality, windows — a same-day change replaces the entry), `scans` (day, packages — same), and for each exposure an
  interval `opened_day .. closed_day` with a short `changes` list `[day, version, via]` appended only when a scan changes
  the version or `via`. A read walks the deployments' lists and bisects nothing larger than that deployment's own history,
  so a read at 180 days × 300 deployments takes about 1–15 ms. Closing and reopening makes two intervals (the reopened
  exposure is new: new `opened_day`, new `fix_by`); an exposure opened and closed on the same day is never visible.
  `exploited` is `exploited_day <= as_of`, `overdue` is `as_of > fix_by`, the weight uses the criticality of that day.
- **Import of a stage-2 document.** `POST /_test/import` also takes the stage-2 service's exact export
  (`exposure-state/2`): releases require nothing, every exposure's `via` is its own package, stored responses are kept
  byte for byte (no `requires` / `via`), and since nothing before that document's `highest_day` is known, `as_of` below
  it is `422` (≥ it works). Stage-1 documents still import (through the stage-2 form). This service's own export
  (`exposure-state/3`) carries the full history (`settings`, `scans`, `intervals`, `history_from`) and round-trips
  exactly; the import cross-checks it against the live state. Anything foreign or tampered is `422` and changes nothing.
- **Plans, rules 3 and 4** (`app/planner.py`). Rule 3 is the executable `World.broken`: with *all* of a deployment's plan
  upgrades applied, every requirement of an upgraded package and every requirement on an upgraded package must hold. A
  requirement on a package the deployment does not run never holds. Rule 4 is exact: slots stay free only if no *set* of
  upgrades of one deployment that rule 3 lets join the plan (and that fits the remaining slots; a join of an already
  shared slot costs nothing) would close an open exposure (`World.closing`'s completeness).
  The algorithm is the §14 starting policy extended to sets:
  1. Rank the open exposures that some newer, not yanked version outside the advisory's ranges would close, on
     deployments that may be upgraded that day (in a window, not frozen), by weight on that day, then deployment id,
     then advisory id.
  2. *Walk*: for each exposure whose (deployment, package) is not yet upgraded, take the oldest closing version such
     that the **single** upgrade may join the plan (rule 3 with what the plan already has, slots). Repeat walks while
     one adds something.
  3. When a walk adds nothing, take the first exposure on the list that some **set** of that deployment's upgrades would
     close (rule 3 with the plan, slots), add the smallest such set and walk again; stop when none remains.
  The set search is `Plan.search`: iterative deepening on the number of upgrades; a node is a set of (package, version)
  with the first broken requirement found as in `World.broken`; a broken requirement is mended only by moving the required
  package to a newer release inside the range, or the requiring package to any newer release, each package at most once
  and never one the plan already upgrades; branches are pruned by slot cost (monotone in the set) and a memo of visited
  sets. Failed searches are remembered per (deployment, advisory) and redone only when that deployment's upgrades (or,
  when the slots were the reason, the shared slots) changed. **Worst case:** the search per deployment is bounded by
  (options per broken requirement)^(packages the deployment runs, ≤ 30) in theory, but each level has at most (releases
  of two packages) options and the slot bound cuts a set at `slots` upgrades. What makes it cheap in practice:
  - *Incremental rule 3.* A plan keeps, per deployment, the running versions after its upgrades and a map "required
    package → holders and ranges"; adding or removing an upgrade re-checks only the requirements of or on the moved
    packages, never the whole deployment.
  - *Fail-first branching.* A node collects **all** broken requirements and branches on the one with the fewest ways to
    be mended; a node where some broken requirement has none is cut at once. (This took the finish phase on the largest
    allowed state from 100–200 k nodes to about 20 k.)
  - *Memos that survive between plans* (kept on the state, valid while no release, yank or advisory has changed): the
    versions that close each open exposure, and for each (package, running version) the candidate target versions
    with what each closes and opens. Plans for later days reuse them; a forked worker starts with them filled (see
    below).
  - *Memo of failures* per (deployment, advisory), redone only when that deployment's upgrades (or, when the slots were
    the reason, the shared slots) changed.

  Measured on the §2 data maximum (300 deployments × 30 packages, 3,000 releases with requirements, 600 advisories,
  44,120 open exposures, 20 yanks, 100 freezes): a plan with 1,000 slots takes 0.18–0.25 s, with 6 slots 0.05–0.09 s
  (in-process, warm; 0.3 s through `Service.handle` with the fork, the journal write and the reply). Over HTTP with 38
  readers hammering the service (the checker's `probe9`), the slowest plan was 0.44 s and no request took more than
  that; with four plans asked for at once on top of the readers, the slowest plan was 0.46 s and the slowest other
  request 0.19 s. On the simulator's largest profile the slowest `POST /plans` is about 0.3 s.
- **Plans off the lock** (`Service.handle` / `_plan_apart`). `POST /plans` runs the whole §4 pipeline under the lock
  as every request does (token, role, ids, body, key replay, `stale_time`, `already_planned`); only when the plan itself
  has to be computed the check raises `NeedPlan` and the lock is released. A worker is then **forked** while briefly
  holding the lock (so it sees the state exactly as it is, never half-applied; the memos above are filled first), the
  lock is released, and the worker computes the plan and writes it to a pipe; the request thread reads it, then runs the
  **whole pipeline again from the top under the lock**. The plan is used only if the state object and `state.epoch`
  (bumped by every accepted request that changes what a plan depends on, which is everything except plans and token
  rotations; a reset or import makes a new state object) are those the worker saw; otherwise the plan is computed again,
  up to `PLAN_TRIES` = 3 times, and after that in-process under the lock, so a stream of changes can delay a plan but
  never starve it nor give it a stale answer. Because the pipeline runs again at commit, authentication, idempotency
  replay, `stale_time` and `already_planned` are decided on the state at commit time, exactly as before. Reads
  (`GET /summary`, `/exposures`, `/deployments/{id}`, `as_of`) take the lock only for their own few milliseconds and never
  wait for a plan. At most `PLAN_WORKERS` = 2 workers run at once (the CPUs there are); more plans queue without holding
  the lock, and a queued plan whose day was planned meanwhile is not computed. A worker that does not answer in
  `PLAN_WAIT` = 2.5 s is killed and the plan is computed in-process; if `fork` fails the same fallback applies. The
  worker touches no file and no socket (it closes every inherited descriptor but its pipe); the plan is journaled by the
  request thread at commit as before, and a restart replays the stored plan (it is never recomputed).
- **The guard.** `TIME_LIMIT` = 0.85 s (from the start of one plan's computation): past it no further set search is
  started, and what the plan holds still satisfies rule 3, so the only thing that can then be missing is rule 4's
  completeness. It is a last-resort net against a requirement graph built to defeat the search (30 packages × 7 releases
  chained so that no set is ever consistent, 300 deployments), **not** something real data reaches: at the §2 maximum
  above the planner finishes in about 0.25 s and never reaches it (`tests/check.py`
  `test_the_guard_never_changes_a_plan` checks the plan is identical with the guard out of the way; a plan that does
  reach the guard logs one line to stderr).
- **The plan actually served (`plan_improved`).** The starting policy above is `plan_baseline`; `POST /plans` runs a
  value-driven planner and then *finishes with the same completion routine*, so rules 3 and 4 hold exactly. Phase 1:
  every (deployment, package) with an open exposure and every usable newer release that stands for a stretch between
  advisory boundaries is a candidate; a candidate is valued by the weight of the open exposures it closes (counted over the
  days they stay open if not closed today — until the deployment may next be upgraded, at least 5 — with ten times for
  exploited and five times from the day after `fix_by`) less the weight of exposures it would open to other advisories. A
  candidate that rule 3 forbids alone is expanded into a dependency set (`Plan.search`, at most 5 upgrades and 150
  nodes: the one with the best value per slot among the 12 smallest found is taken). Sets are taken greedily by value per slot they would add; joins of a shared slot already
  open cost nothing and are tried first (a shared package then pulls in every other deployment's upgrade to that version).
  Every candidate of a pair is tried for a set (not only the pair's best): the set search takes the smallest sets and
  keeps the best by value per slot. Phase 2 is `finish()`: the baseline's walk and exact set search, made incremental,
  fill what is left, so rules 3 and 4 hold exactly as the specification's starting policy would give. On `world_3`
  quarters this lowered the total loss against the baseline by 61.1 % (standard profile, seeds 1–10: 1,844,090,874 →
  718,107,024), 64.0 % (shared: 2,793,130,454 → 1,004,532,054) and 67.9 % (staggered: 2,702,994,923 → 866,860,996),
  lower on every seed, and by 63.7 % on the largest profile (seeds 101–103: 2,530,853,967 → 919,742,156 in three
  separate runs, 60.0 % / 68.1 % / 64.1 %), with every audit passing; the slowest `POST /plans` there is about 0.3 s.

## Stage 4

- **Moments and the timeline.** Every accepted request (200/201) gets the next sequence number; a request's *moment* is
  (its `day`, that number). A deployment runs what its latest scan up to a moment reported (same-day scans: the later
  accepted wins). An advisory has the `ranges` and `severity` of its latest revision up to a moment (the publication is
  the first) and covers nothing before its publication or from its withdrawal on. An exposure is open from the moment
  rule 2 starts to hold until it stops; `opened_day` is the day of its first moment, closing and holding again is a new
  exposure, and a scan that keeps it open only updates `version` / `via`. Everything but a scan must be dated at or after
  the highest accepted day, so those are always the latest moment and change the open exposures in place; amendments and
  withdrawals touch the deployments that run the advisory's package. A scan may be dated up to 14 days before the highest
  accepted day (`LATE` in `app/state.py`; lower is `409 stale_time`, and after an import also before the import's day);
  it does not raise the highest day. A late scan has the deployment's exposures worked out again from the day of the scan:
  what the deployment had at the end of the day before is read off its exposure records, and the moments from there on
  (scans, revisions, withdrawals of the packages it ran) are replayed in order. Equal days are ordered by acceptance, the
  first accepted first. `last_scan_day` is the highest scan day (as of a day: the highest scan day up to it).
- **`fix_by` is derived.** `opened_day` plus the band of the advisory's severity on the day read (the highest accepted
  day, or `as_of`), so an amendment of `severity` moves every `fix_by` and a read as of an earlier day uses the earlier
  severity. `overdue` is the day read after `fix_by` and not accepted.
- **Amendments, withdrawal, late flags.** `POST /advisories/{id}/amendments` (`day` and at least one of `ranges`,
  `severity`, validated as at publication) and `/withdrawal` (`day` only) are feed requests with an `Idempotency-Key`;
  both answer `{"advisory": …}`. The advisory always shows `amended_day` and `withdrawn_day` (null until then).
  `exploited` takes an optional `since`: an integer from 0 to the request's `day` (anything else, bools and floats
  included, is `422`); `exploited_day` is `since` or else `day`. Error precedence, after the path's `404`: `422`,
  the repeated key, `409 stale_time`, then the state refusals in this order: `409 withdrawn`, `409 already_exploited`,
  `409 before_publication` (`since` before the publication day); amendments and withdrawals of a withdrawn advisory are
  `409 withdrawn`. These refusals are stored
  and replayed like any other (§12).
- **Reading what was known.** `GET /exposures` and `GET /summary` take `known` next to `as_of`: a plain integer from
  `as_of` to the highest accepted day, otherwise `422` (after the `as_of` check; without `as_of` it is `422` too; other
  routes ignore it). The *cut* is the sequence number of the first accepted request whose day was above `known` (none:
  nothing is cut). The reading is made as if the requests from the cut on had not been made. Only late scans can change a
  day that was already over, so the deployments with a late scan from the cut on (dated up to `as_of`) have their
  exposures worked out again without those scans and with `exploited_day` of flags made from the cut on left out; every
  other record is read as it is (what was accepted from the cut on is dated later than `known`). The result is cached by
  (cut, `as_of`) in a bounded cache (12 entries, emptied by a late scan). After an import of an earlier stage's
  document `known` must be at least that document's highest day (the days before it were not recorded).
- **Accepted risk.** `POST /acceptances` (ops, or a team for its own deployments; feed and scanner `403`):
  `deployment_id`, `advisory_id`, `until` (an integer at least `day`), `day` → `201 {"acceptance": {deployment_id,
  advisory_id, from, until}}`. An unknown deployment, or another team's seen by a team, is `404 not_found`; an advisory
  with no open exposure on the deployment now (unknown or withdrawn included) is `409 not_exposed`, decided after
  `stale_time`. Several acceptances may stand; an exposure is accepted on a day covered by one of them (later
  exposures of the pair too), shows `accepted_until` (the highest `until` covering the day read, else `null`), is not
  overdue and weighs nothing, but still counts in `open_exposures` and `exploited_open`. Rule 4 does not count an exposure
  accepted on the plan's day, and neither the starting policy nor the served planner (`app/planner.py`) lists it.
- **Failed upgrades** need nothing from the service: a scan may report no change and the exposures stay open.
- **Export and import.** `GET /_test/export` writes `exposure-state/4`: the stage-3 document plus the events it needs to
  replay (scans with their sequence numbers, advisory revisions and withdrawals, flags, acceptances, the days the highest
  day rose on, the late scans, and the floors). `POST /_test/import` also accepts the documents of stages 1, 2 and 3: an
  imported advisory has one revision and no amendment, there are no acceptances, imported scans and revisions have
  sequence number 0, and the quarter goes on from the document's highest day (`known` and scans before it are refused;
  `as_of` keeps the floor it had). Responses completed before the export replay as stored. A document that does not
  match what its own parts derive is `422` and changes nothing.
- **Latency (§2 maximum: 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 packages each, 180 days).**
  A late scan costs about a millisecond (only the days from it on are replayed); an amendment of a heavily exposed
  advisory under a millisecond; `/summary` about 5 ms; a cold `known` reading in which every one of the 300 deployments
  has a late scan from the cut on about 0.2 s, and later pages of it a few milliseconds (cached). Under 38 readers,
  concurrent writes of every kind and four identical plans a day, nothing but `POST /plans` took more than 0.45 s and the
  plan about 0.6 s at most (the plan alone about 0.3 s).
- **Assumptions.** Same-day requests are ordered by acceptance. A scan dated before the import day is refused after an
  import. Withdrawal does not delete the advisory: reads show it, `exploited_day` stays, and a withdrawn advisory is not
  published again (`409 already_exists`). An acceptance whose `until` is beyond any day is stored as given.
