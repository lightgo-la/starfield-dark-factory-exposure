# Exposure — stage 1

One HTTP service in a single image, written in Python 3.12 with its standard library only (no
packages are fetched, at build or at run time).

## Build and start

```sh
docker build -t exposure-stage-1 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-1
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
| `app/planner.py` | the day's upgrades |
| `app/wal.py` | the journal: every change is appended and fsynced before its response is sent |
| `app/validation.py` | strict validation of versions, names, ids and request shapes |
| `tests/` | `python3 tests/check.py` — edge-case checks against a service it starts itself |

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
- **Limits enforced.** A scan lists at most 30 packages; a plan has at most 1,000 slots.
- **Export / import** (§13). `GET /_test/export` is a self-describing document (`format`
  `exposure-state/1`): configuration, current and ever-held tokens, what each deployment runs,
  releases, advisories, open exposures with their `opened_day` / `fix_by`, plans, the highest
  accepted day and all idempotency records. An import checks the document completely (shapes,
  references, that the exposures are exactly those the deployments' packages imply) and changes
  nothing unless it is whole.
