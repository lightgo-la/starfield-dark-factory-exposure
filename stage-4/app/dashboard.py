"""The operations dashboard: one self-contained page (inline CSS and JavaScript, nothing loaded from
anywhere else) that reads `GET /summary` and `GET /exposures` with the ops token."""

HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure dashboard</title>
<link rel="icon" href="data:,">
<style>
  :root {
    --bg: #f4f5f7; --card: #ffffff; --ink: #1b2430; --muted: #5c6877; --line: #d9dee5;
    --accent: #1f5fbf; --accent-ink: #ffffff;
    --exploited: #b3261e; --exploited-bg: #fdecea;
    --overdue: #8a5300; --overdue-bg: #fff3d6;
    --open: #2b4f81; --open-bg: #e6eefb;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--ink);
         font: 15px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
  header { background: #16202e; color: #fff; padding: 14px 24px; }
  header h1 { margin: 0; font-size: 18px; font-weight: 650; letter-spacing: .2px; }
  header p { margin: 2px 0 0; color: #b8c3d1; font-size: 13px; }
  main { max-width: 1080px; margin: 0 auto; padding: 20px 16px 48px; display: grid; gap: 18px; }
  .card { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 16px; }
  form.open { display: flex; flex-wrap: wrap; gap: 10px; align-items: end; }
  label { display: grid; gap: 4px; font-size: 13px; color: var(--muted); }
  input[type=text], select { font: inherit; color: var(--ink); background: #fff; min-height: 38px;
         padding: 6px 10px; border: 1px solid #aeb7c3; border-radius: 6px; }
  input[type=text] { min-width: 260px; flex: 1 1 260px; }
  input:focus-visible, select:focus-visible, button:focus-visible { outline: 3px solid #8db4f0;
         outline-offset: 1px; }
  button { font: inherit; min-height: 38px; padding: 6px 16px; border-radius: 6px; cursor: pointer;
           border: 1px solid #aeb7c3; background: #fff; color: var(--ink); }
  button.primary { background: var(--accent); border-color: var(--accent); color: var(--accent-ink);
           font-weight: 600; }
  button:hover { filter: brightness(.96); }
  .error { margin: 12px 0 0; padding: 10px 12px; border-radius: 6px; background: var(--exploited-bg);
           color: var(--exploited); border: 1px solid #f0b4af; font-weight: 600; }
  .status { margin: 10px 0 0; color: var(--muted); font-size: 13px; min-height: 18px; }
  .tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
  .tile { border: 1px solid var(--line); border-radius: 8px; padding: 12px; background: #fbfcfd; }
  .tile .name { font-size: 12px; text-transform: uppercase; letter-spacing: .6px; color: var(--muted); }
  .tile .value { font-size: 28px; font-weight: 700; font-variant-numeric: tabular-nums;
                 word-break: break-all; }
  .bar { display: flex; flex-wrap: wrap; gap: 12px; justify-content: space-between;
         align-items: end; margin-bottom: 10px; }
  .note { color: var(--muted); font-size: 13px; }
  .wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line); white-space: nowrap; }
  th { font-size: 12px; text-transform: uppercase; letter-spacing: .5px; color: var(--muted); }
  .badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 12px;
           font-weight: 650; }
  .badge.exploited { background: var(--exploited-bg); color: var(--exploited); }
  .badge.overdue { background: var(--overdue-bg); color: var(--overdue); }
  .badge.open { background: var(--open-bg); color: var(--open); }
  .empty { padding: 24px 8px; text-align: center; color: var(--muted); }
  [hidden] { display: none !important; }
  @media (max-width: 560px) { header { padding: 12px 16px; } .tile .value { font-size: 24px; } }
</style>
</head>
<body>
<header>
  <h1>Exposure dashboard</h1>
  <p>Operations view of the fleet: open exposures and the risk they carry.</p>
</header>
<main>
  <section class="card" aria-label="Access">
    <form class="open" id="open-form" autocomplete="off">
      <label>Ops token
        <input type="text" id="token" data-testid="dashboard-token" autocomplete="off"
               autocapitalize="off" spellcheck="false" placeholder="paste the ops token">
      </label>
      <button type="submit" class="primary" data-testid="dashboard-open">Open</button>
      <button type="button" data-testid="dashboard-refresh" id="refresh">Refresh</button>
    </form>
    <div id="error-slot" aria-live="assertive"></div>
    <p class="status" id="status" role="status" aria-live="polite">Enter the ops token and press Open.</p>
  </section>

  <section class="card" id="summary-card" aria-label="Summary" hidden>
    <div class="tiles" id="tiles"></div>
  </section>

  <section class="card" aria-label="Open exposures">
    <div class="bar">
      <label>Ecosystem
        <select id="ecosystem" data-testid="exposures-ecosystem">
          <option value="">All ecosystems</option>
          <option value="plain">plain</option>
          <option value="wren">wren</option>
          <option value="heron">heron</option>
          <option value="crane">crane</option>
        </select>
      </label>
      <span class="note" id="shown" aria-live="polite"></span>
    </div>
    <div class="wrap">
      <table>
        <thead><tr><th>Deployment</th><th>Advisory</th><th>Package</th><th>Version</th>
                   <th>Fix by</th><th>State</th></tr></thead>
        <tbody id="rows" data-testid="exposures"></tbody>
      </table>
    </div>
    <p class="empty" id="empty" hidden>No open exposures here.</p>
  </section>
</main>
<script>
"use strict";
(function () {
  var LIMIT = 50;
  var tokenInput = document.getElementById("token");
  var select = document.getElementById("ecosystem");
  var statusLine = document.getElementById("status");
  var errorSlot = document.getElementById("error-slot");
  var tiles = document.getElementById("tiles");
  var summaryCard = document.getElementById("summary-card");
  var rows = document.getElementById("rows");
  var empty = document.getElementById("empty");
  var shown = document.getElementById("shown");
  var opened = false;       // a load has succeeded: the select now re-reads the fleet
  var sequence = 0;         // the newest load; the answers of older ones are dropped
  var inflight = null;

  var FIELDS = [
    ["day", "Day"], ["open-exposures", "Open exposures"], ["overdue", "Overdue"],
    ["exploited-open", "Exploited, open"], ["risk", "Risk"]
  ];
  var KEYS = ["day", "open_exposures", "overdue", "exploited_open", "risk"];

  function clearFleet() {
    tiles.textContent = "";
    summaryCard.hidden = true;
    rows.textContent = "";
    empty.hidden = true;
    shown.textContent = "";
  }

  function showError(message) {
    errorSlot.textContent = "";
    if (message === null) { return; }
    var box = document.createElement("div");
    box.className = "error";
    box.setAttribute("data-testid", "dashboard-error");
    box.setAttribute("role", "alert");
    box.textContent = message;
    errorSlot.appendChild(box);
  }

  function fail(message) {
    opened = false;
    clearFleet();
    showError(message);
    statusLine.textContent = "Nothing is shown.";
  }

  function cell(text, testid) {
    var td = document.createElement("td");
    td.textContent = text;
    if (testid) { td.setAttribute("data-testid", testid); }
    return td;
  }

  function renderSummary(summary) {
    tiles.textContent = "";
    for (var i = 0; i < FIELDS.length; i++) {
      var tile = document.createElement("div");
      tile.className = "tile";
      var name = document.createElement("div");
      name.className = "name";
      name.textContent = FIELDS[i][1];
      var value = document.createElement("div");
      value.className = "value";
      value.setAttribute("data-testid", "summary-" + FIELDS[i][0]);
      value.textContent = String(summary[KEYS[i]]);
      tile.appendChild(name);
      tile.appendChild(value);
      tiles.appendChild(tile);
    }
    summaryCard.hidden = false;
  }

  function renderRows(list, more, total) {
    rows.textContent = "";
    for (var i = 0; i < list.length; i++) {
      var e = list[i];
      var id = "exposure-" + e.deployment_id + "/" + e.advisory_id;
      var state = e.exploited ? "exploited" : (e.overdue ? "overdue" : "open");
      var tr = document.createElement("tr");
      tr.setAttribute("data-testid", id);
      tr.appendChild(cell(e.deployment_id));
      tr.appendChild(cell(e.advisory_id));
      tr.appendChild(cell(e.ecosystem + " " + e.package, id + "-package"));
      tr.appendChild(cell(e.version, id + "-version"));
      tr.appendChild(cell(String(e.fix_by), id + "-due"));
      var td = document.createElement("td");
      var badge = document.createElement("span");
      badge.className = "badge " + state;
      badge.textContent = state;
      badge.setAttribute("data-testid", id + "-state");
      td.appendChild(badge);
      tr.appendChild(td);
      rows.appendChild(tr);
    }
    empty.hidden = list.length > 0;
    shown.textContent = more
      ? "Showing the first " + list.length + " of " + total + " open exposures"
      : (list.length ? "Showing " + list.length + (list.length === 1 ? " exposure" : " exposures") : "");
  }

  function get(path, token, signal) {
    return fetch(path, { headers: { "Authorization": "Bearer " + token }, signal: signal,
                         cache: "no-store" });
  }

  function load() {
    var mine = ++sequence;
    if (inflight) { inflight.abort(); }
    var token = tokenInput.value;
    if (token === "") { fail("Enter the ops token to open the dashboard."); return; }
    var controller = new AbortController();
    inflight = controller;
    var ecosystem = select.value;
    showError(null);
    statusLine.textContent = "Loading…";
    var summary = null;
    get("/summary", token, controller.signal).then(function (response) {
      if (mine !== sequence) { return null; }
      if (!response.ok) {
        fail(response.status === 401 || response.status === 403
          ? "That token is not the ops token (HTTP " + response.status + ")."
          : "The fleet could not be read (HTTP " + response.status + ").");
        return null;
      }
      return response.json().then(function (body) {
        summary = body;
        var query = "/exposures?limit=" + LIMIT + (ecosystem ? "&ecosystem=" + encodeURIComponent(ecosystem) : "");
        return get(query, token, controller.signal);
      });
    }).then(function (response) {
      if (response === null || mine !== sequence) { return null; }
      if (!response.ok) {
        fail("The exposures could not be read (HTTP " + response.status + ").");
        return null;
      }
      return response.json();
    }).then(function (body) {
      if (body === null || mine !== sequence) { return; }
      renderSummary(summary);
      renderRows(body.exposures, body.has_more, summary.open_exposures);
      opened = true;
      statusLine.textContent = "Day " + summary.day + ", " + (ecosystem ? ecosystem : "all ecosystems") + ".";
    }).catch(function (error) {
      if (mine !== sequence || (error && error.name === "AbortError")) { return; }
      fail("The service could not be reached.");
    });
  }

  document.getElementById("open-form").addEventListener("submit", function (event) {
    event.preventDefault();
    load();
  });
  document.getElementById("refresh").addEventListener("click", load);
  select.addEventListener("change", function () {
    if (!opened) { return; }
    rows.textContent = "";            // never leave rows of the old filter behind
    empty.hidden = true;
    shown.textContent = "";
    load();
  });
})();
</script>
</body>
</html>
"""

PAGE = HTML.encode("utf-8")
