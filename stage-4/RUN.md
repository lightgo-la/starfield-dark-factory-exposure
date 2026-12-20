# Exposure — stage 3 (requirements, `via`, plans that hold together, reading the past)

One HTTP service in a single image, written in Python 3.12 with its standard library only (no
packages are fetched, at build or at run time).

## Build and start

```sh
docker build -t exposure-stage-3 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-3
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
| `app/state.py` | the world (deployments, releases, advisories, exposures, plans, tokens) and its export |
| `app/planner.py` | the day's upgrades: requirement-aware walk plus the exact set search for rules 3 and 4 |
| `app/versions.py` | the four ecosystems' version syntaxes and total orders (parsed keys are cached) |
| `app/dashboard.py` | the `GET /dashboard` page: inline CSS and JS, nothing loaded from elsewhere |
| `app/wal.py` | the journal: every change is appended and fsynced before its response is sent |
| `app/validation.py` | strict validation of versions, names, ids and request shapes |
| `tests/` | `python3 tests/check.py` — stage 1 to stage 3 edge-case checks against a service it starts itself |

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
