# Exposure — stage 2 (ecosystems, shared slots, yanks, freezes, dashboard)

One HTTP service in a single image, written in Python 3.12 with its standard library only (no
packages are fetched, at build or at run time).

## Build and start

```sh
docker build -t exposure-stage-2 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-2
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
| `app/planner.py` | the day's upgrades (slot-aware, honours freezes and yanks) |
| `app/versions.py` | the four ecosystems' version syntaxes and total orders (parsed keys are cached) |
| `app/dashboard.py` | the `GET /dashboard` page: inline CSS and JS, nothing loaded from elsewhere |
| `app/wal.py` | the journal: every change is appended and fsynced before its response is sent |
| `app/validation.py` | strict validation of versions, names, ids and request shapes |
| `tests/` | `python3 tests/check.py` — stage 1 and stage 2 edge-case checks against a service it starts itself |

## Design notes

- **Durability.** All state lives in `DATA_DIR` (default `/data`) as one append-only journal of JSON
  lines. A request that changes anything (or whose refusal must be repeated, §12) is appended and
  `fsync`ed *before* its response is written; at start the journal is replayed. A process killed
  with SIGKILL can tear at most the record being written, whose response was never sent: replay
  cuts such a tail off. Idempotency records, every token ever held and the plans are in the journal.
  `POST /_test/reset` and `POST /_test/import` atomically replace the journal by one record.
- **Concurrency.** One lock covers every request: the highest-accepted-day check, the mutation, the
  journal write and the stored response are one atomic step; reads see no half-applied change.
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
- **Plans** (§10, §14). Open exposures on deployments whose windows include the day, that some
  released newer version would close, are ranked by weight on that day; each adds, for its
  deployment and package, one upgrade to the best released version outside the advisory's ranges,
  until `slots` is full or none remain (so rule 4 holds). See `app/planner.py`.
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
  request gets its old answer without `ecosystem` fields) and stage 2's own (`exposure-state/2`); anything
  else, or a document that does not add up, is `422` and changes nothing.
- **Dashboard.** `GET /dashboard` (no token) is one HTML page with inline CSS/JS and a CSP that allows
  only same-origin `fetch`. `Open` reads `GET /summary`, then `GET /exposures?limit=50[&ecosystem=…]`, with the
  token as a bearer; any non-200 hides everything and shows `dashboard-error`. Rows are built with DOM APIs
  (`textContent`), so ids with `/`, `:` or `.` are safe. Late answers of superseded requests are dropped, and the
  rows of the old filter are removed as soon as the select changes. (A rejected token shows in a browser's console as
  the failed `fetch`'s 401/403 line; the page itself raises no script error.)
- **Limits enforced.** A scan lists at most 30 packages; a plan has at most 1,000 slots.
- **Export / import** (§13). `GET /_test/export` is a self-describing document (`format`
  `exposure-state/2`): configuration, current and ever-held tokens, what each deployment runs and its freezes,
  releases, yanks, advisories, open exposures with their `opened_day` / `fix_by`, plans, the highest
  accepted day and all idempotency records. An import checks the document completely (shapes,
  references, that the exposures are exactly those the deployments' packages imply) and changes
  nothing unless it is whole.
