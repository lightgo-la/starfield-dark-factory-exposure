# Software Factory Design (`FACTORY.md`)

## 1. Overview & Seats

Our dark factory uses **3 distinct coding-agent seats** running inside WSL2 Ubuntu (native Linux Claude Code `v2.1.353` with the `band-peer` plugin `v0.6.2`), collaborating asynchronously in a single Band Desktop room (`Exposure Dark Factory`) over one shared Git result repository.

| Seat | Mandate | Harness | Model | Effort | Messages | Primary Responsibility |
|---|---|---|---|---|---:|---|
| `@lightgo1230/df-planner-3cwg` | `mandates/df-planner-3cwg.md` | Claude Code | `claude-sonnet-5-5` | `high` | 39 | Stage sequencing, strict stage-material isolation, full normative spec decomposition, self-contained handoffs, final reporting |
| `@lightgo1230/df-builder-3cwg` | `mandates/df-builder-3cwg.md` | Claude Code | `claude-sonnet-5-5` | `high` | 10 | Architecture, full-spec implementation, browser dashboard UI, `Dockerfile`, `RUN.md`, simulator benchmarking, append-only Git commits |
| `@lightgo1230/df-checker-3cwj` | `mandates/df-checker-3cwj.md` | Claude Code | `claude-sonnet-5-5` | `high` | 7 | Independent harness runs (host + `--mode isolated`), black-box fuzz/load/UI/simulator audits of the 90%+ untested spec surface, `APPROVE`/`REJECT` verdicts |

Human input in the submitted room: **1 message** (the single initial dispatch naming the four stage spec/simulator file paths, absolute repository paths, and verification commands) and **0** interventions thereafter.

---

## 2. How to Stand Up This Factory From Scratch

Another team can reproduce this exact factory using only this file and `mandates/`:

1. **Host Environment (Windows + WSL2 or native Linux)**:
   - Install WSL2 Ubuntu 24.04+, Docker daemon inside WSL2, Python 3.12+, Git, Playwright Chromium (`python -m playwright install --with-deps chromium`), Band Desktop, and native Linux Claude Code inside WSL2 with the `band-peer` plugin enabled.
   - Keep the kickoff kit (`starfield-buildathon-2026/`), result repository (`band-work/result/`), check outputs (`band-work/checks/`), and per-seat launch directories (`band-work/seats/<seat>/`) completely separate, and always pass absolute paths to seats.
   - On Windows+WSL2, bridge each seat to Windows `band.exe` through its own persistent WSL keepalive interop socket (`/run/band-interop-<seat>`) so Band Desktop's daemon (`jamd`) recognizes all three seats as independent windows and never loses `WSL_INTEROP` inside `tmux`. Ensure `jam-monitor.sh` uses Unix LF line endings.
2. **Clean Submission Repository**:
   - Initialize `git init -b main` containing only the three generic seat mandates under `mandates/`.
   - Verify global `CLAUDE.md` and saved memories are empty so no state leaks from earlier experiments.
3. **Launch the 3 Seats** in isolated launch directories (`tmux` windows) matching each mandate's `Model:` and `Effort:` lines:
   ```sh
   claude --model claude-sonnet-5-5 --effort high --permission-mode auto \
     --append-system-prompt-file /root/band-work/result/mandates/<seat>.md
   ```
   Onboard each seat with `/jam as <role>`, connect all three into one fresh Band room, verify each seat has an active `jam-monitor.sh` pull receiver, and verify mandate filenames match the exact Band display names.
4. **Single Dark-Factory Dispatch**: Send one human message mentioning the lead seat with workspace paths, stage material paths (instructing that stage `N`'s material is opened only after stage `N-1` is approved), and verification commands. Do not intervene after dispatch.

---

## 3. Design Choices and Rationale

- **Uniform `claude-sonnet-5-5` (`high` effort) across all 3 seats**: Before launch, our Claude Max 5x subscription was already at 81% weekly utilization (19% remaining until reset). Standardizing all three seats on `claude-sonnet-5-5` at `high` effort cut token/quota burn roughly in half compared to Opus (`$2/$10` vs `$4/$20` per MTok), allowing the entire 4-stage factory run to finish unattended for **$35.18** equivalent API cost without ever hitting the subscription cap.
- **Strict Role Separation & Independent Verification**: `@df-planner-3cwg` never edits service code; `@df-builder-3cwg` never self-approves; `@df-checker-3cwj` never edits `stage-N/` files and runs its own scratch fuzzers, concurrency/load probes, Chromium UI checks, and fresh-seed simulator audits outside the result repository.
- **Two-Phase Per-Stage Execution (Correctness First → Bounded Optimization)**: Because shipped tests cover only 3–9% of grading checks and a single spec violation, state mismatch, or >1 s timeout zeros a scored quarter, every stage runs Phase A (exhaustive normative checklist + black-box stress audit + `--mode isolated`) before Phase B (benchmarking baseline vs. improved planner on the stage-local simulator across multiple seeds/profiles).
- **Strict Stage-Material Isolation & Append-Only Git History**: Neither stage `N`'s spec nor its `world_N.py` simulator is opened until stage `N-1` receives `VERDICT: APPROVE` with passing isolated checks. Earlier stage folders are verified byte-unchanged via `git diff`, and `amend`/`rebase`/`squash` are strictly prohibited.
- **100% Generic Mandates**: All three mandate files describe purely domain-agnostic engineering workflows and pass `python -m harness check --track exposure` with zero vocabulary flags.
- **Serialized Container Checks**: Only one Docker/harness suite runs at a time to eliminate CPU/memory contention and false 1-second latency timeouts.

---

## 4. Concrete Bad Outputs Caught by the Factory

Our independent review loop caught **two blocking defects** (triggering real `VERDICT: REJECT` cycles and new fix commits) plus **one repository hygiene issue**—none of which were caught by the shipped sample tests:

### Catch 1 (Primary): Stage 3 Global-Lock Concurrency Timeout & Truncating Plan Guard (`a7f4cc20 → 520710a1`)
- **Stage / Rejected Commit**: `stage-3/`, commit `a7f4cc20be258f998026eace85937f9a8533a24a`
- **What Went Wrong**: The submission passed all shipped Stage 3 tests (`8/8`, `12/12`, `6/6`), but `@df-checker-3cwj`'s independent spec-maximum stress probe (`probe9.py`: 20 teams, 300 deployments, 3,000 releases with dependency requirements, 600 advisories, ~44k open exposures, 38 concurrent readers + writers + `POST /plans`) uncovered two blocking failures:
  1. `POST /plans` with `slots=1000` took **652–698 ms** while holding the global state lock; under 4 concurrent plan requests it spiked to **1,031–3,168 ms** and pushed 45 of 432 `GET /summary` reads over the 1-second limit (max **3,172 ms**).
  2. A 0.6 s time guard inside the planner truncated plans early at max scale, violating Stage 3 Rule 4 completeness.
- **How `@df-checker-3cwj` Caught It**: Built an independent black-box stress harness outside the result repo, reproduced exact timing and truncation failures against the container, and issued `VERDICT: REJECT` in the Band room to `@df-builder-3cwg` and `@df-planner-3cwg`.
- **How `@df-builder-3cwg` Resolved It**: Committed `520710a1bd82ae229bddf2de7391de98a024d45f`, redesigning `POST /plans` to compute off the global lock on a state snapshot (re-validating atomically at commit), optimizing exact search with caching, and removing the truncating guard.
- **Verified Outcome**: Re-audited by `@df-checker-3cwj` on the exact same `probe9.py` stress test: standalone `POST /plans` (`slots=1000`) dropped from **652–698 ms → 240 ms**; across **7,654 requests** over 40 simulated days, **p50 108 ms, p99 194 ms, max 623 ms, 0 over 1 s, 0 5xx**, followed by passing `--mode isolated` (`s3-final`) and `VERDICT: APPROVE`.

### Catch 2: Stage 1 Unhashable `team_id` 500 Internal Error (`3b759dfc → 8549be19`)
- **Stage / Rejected Commit**: `stage-1/`, commit `3b759dfc504a4658736abe6cd997a26420d913a0`
- **What Went Wrong**: `@df-checker-3cwj`'s fuzz probe found that `POST /_test/reset` returned `500 internal_error` instead of `422 validation_failed` when `team_id` was a list or object (`[]`, `{}`, etc.), because set membership ran before type validation and raised `TypeError`.
- **Resolution**: `@df-checker-3cwj` issued `VERDICT: REJECT`; `@df-builder-3cwg` fixed validation in new commit `8549be19dfb96ddb3296a50120aa78dc6e715d28` (and added regression tests); `@df-checker-3cwj` re-verified all fuzz cases and approved with passing `--mode isolated` (`s1-c04`).

### Catch 3: Stage 2 Untracked `__pycache__` Hygiene Guard
- Before approving Stage 2 (`ea6c8fe7`), `@df-checker-3cwj` spotted an untracked `stage-1/app/__pycache__/` created when a local roundtrip script ran stage-1 code without `PYTHONDONTWRITEBYTECODE=1`, required `@df-builder-3cwg` to clean it and switch all subsequent local checks to `PYTHONDONTWRITEBYTECODE=1`, and verified `git status --porcelain --ignored` was empty before issuing `VERDICT: APPROVE`.

---

## 5. Pre-Submission Setup Failures & Fixes

During pre-run setup on Windows + WSL2 (before launching the submitted dark-factory room), we hit and resolved four environment failures:
1. **Existing Band agent role collision**: Three pre-existing Windows-owned Band agents (`planner`, `builder`, `checker`) had swapped roles and a non-Claude runtime (`opencode`). Fix: created three clean WSL-native seats (`df-planner-3cwg`, `df-builder-3cwg`, `df-checker-3cwj`) and aligned `mandates/` filenames to their exact Band display names.
2. **WSL2 `tmux` interop socket expiry (`UtilAcceptVsock:271: accept4 failed 110`) & shared parent PID collision**: Calling Windows `band.exe` from inside `tmux` failed once the launcher exited, and sharing one `WSL_INTEROP` socket made `jamd` see all 3 seats as one window. Fix: ran three dedicated persistent WSL keepalive daemons (`/run/band-interop-{planner,builder,checker}`) and a `/usr/local/bin/band` wrapper pinning each seat to its own live socket.
3. **`jam-monitor.sh` exit 127**: The copied Windows plugin marketplace contained CRLF line endings. Fix: normalized all plugin `.sh`/`.md`/`.json` files to Unix LF and verified `jam-monitor.sh` live on all three seats.
4. **Root `--dangerously-skip-permissions` refusal & PATH shadowing**: Non-login `tmux` shells resolved Windows `claude` (`v2.1.352`) instead of WSL native `claude` (`v2.1.353`), and root refused `--dangerously-skip-permissions`. Fix: explicitly invoked `/root/.local/bin/claude` with `--permission-mode auto`.

---

## 6. Measured Delivery Time, Stages Reached, Benchmarks, and Cost

- **Contiguous Claimed Stages (`--all --mode isolated`)**: **All 4 stages** (`stage-1/`, `stage-2/`, `stage-3/`, `stage-4/` — 100% pass on shipped suites, exact non-overshoot at stages 1–3, zero skips/errors).
- **Where the Run Stopped**: Completed all 4 stages cleanly (`HEAD 169da04f70bd5cb8b41d281bfb8980f4a9c95e75`, clean working tree).
- **Wall-Clock Delivery Time**: **7h 11m 16s** (`2026-12-20T12:56:52Z` first seat message → `2026-12-20T20:08:08Z` final report; 14 append-only commits total).
- **Local Simulator Benchmark Summary** (zero rule faults, zero audit mismatches, zero >1 s timeouts across all runs):
  - **Stage 1**: builder held-out seeds 11–20: `695.6M → 326.3M` (**-53.1%**); checker fresh seeds: **-46% to -62%**.
  - **Stage 2**: checker fresh default seeds 801–804 (`69.0M→23.8M`, `55.5M→20.5M`, `46.4M→20.3M`, `46.9M→22.5M`) and largest profile 811–812 (`202.9M→72.7M`, `194.1M→62.9M`): **-52% to -68%**; Chromium dashboard UI: **55/55** checks pass, 0 external requests, 0 page errors; 5.1k-request load test max **264 ms**.
  - **Stage 3**: builder seeds 1–10: standard **-61.1%**, shared **-64.0%**, staggered **-67.9%**, largest **-63.7%**; checker fresh seeds: standard `213.6M→79.9M` (-62.6%), shared `225.9M→88.3M` (-60.9%), staggered `268.1M→77.8M` (-71.0%).
  - **Stage 4**: builder seeds 1–10: standard `2,076M→938M` (**-54.8%**), largest **-56.4%**, interrupted **-49.7%**; checker fresh seeds: standard 1001 `200.5M→74.0M` (-63.1%), interrupted 1002 `327.7M→117.5M` (-64.1%), staggered 1003 `242.2M→103.2M` (-57.4%), largest standard 1011 `939.6M→233.8M` (**-75.1%**), largest interrupted 1012 `1,346.2M→425.3M` (-68.4%); `docker run --cpus 2 --memory 2g` load test: **8,219 requests, p99 229 ms, max 654 ms, 0 over 1 s**.
- **Token Usage & Estimated Cost** (`usage.json`, `claude-sonnet-5-5` across 3 seat sessions):
  - `input`: `1,898` tokens (`$0.00`)
  - `cache_write`: `2,419,769` tokens (`$6.05`)
  - `cache_read`: `186,200,666` tokens (`$18.62`)
  - `output`: `1,050,180` tokens (`$10.50`)
  - **Total Estimated Cost (harness pricing)**: **`$35.18`** (actual out-of-pocket: `$0` incremental on Claude Max 5x subscription).
