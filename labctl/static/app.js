"use strict";

const qs = new URLSearchParams(location.search);
let token = qs.get("token") || "";
try {
  if (token) sessionStorage.setItem("labctl-token", token);
  else token = sessionStorage.getItem("labctl-token") || "";
} catch (e) {
  /* session storage can be blocked; the token then lives only in this page */
}
if (qs.has("token")) history.replaceState(null, "", location.pathname + location.hash);

// Helpers

function describeError(data, status) {
  const d = data && data.detail;
  if (typeof d === "string") return d;
  if (Array.isArray(d)) return d.map((x) => (x.key ? x.key + ": " : "") + (x.message || x.msg || "")).join("; ");
  return "Request failed (" + status + ")";
}

async function api(path, opts) {
  const o = opts || {};
  const init = { method: o.method || "GET", headers: { "X-Labctl-Token": token } };
  if (o.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(o.body);
  }
  const res = await fetch(path, init);
  let data = null;
  try {
    data = await res.json();
  } catch (e) {
    data = null;
  }
  if (!res.ok) throw new Error(describeError(data, res.status));
  return data;
}

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k in el) el[k] = v;
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : String(kid));
  }
  return el;
}

function s(tag, attrs, ...kids) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, String(v));
  for (const kid of kids) el.append(String(kid));
  return el;
}

function put(target, ...nodes) {
  target.replaceChildren(...nodes.flat().filter((n) => n !== null && n !== undefined && n !== false));
}

const STATES = {
  running: ["Online", "ok"],
  stopped: ["Offline", "off"],
  paused: ["Paused", "warn"],
  unknown: ["Unknown", "off"],
  unsupported: ["Unsupported", "off"],
  error: ["Problem", "bad"],
  not_installed: ["Not installed", "bad"],
  permission_blocked: ["No access", "warn"],
  found: ["Ready", "ok"],
  done: ["Done", "ok"],
  failed: ["Failed", "bad"],
  cancelled: ["Stopped", "warn"],
  queued: ["Queued", "off"],
};

function pill(state, labelOverride) {
  const [label, tone] = STATES[state] || [String(state), "off"];
  return h("span", { class: "pill " + tone }, labelOverride || label);
}

function livePill() {
  return h("span", { class: "pill ok live" }, "Running");
}

function humanize(name) {
  const t = String(name).replace(/_/g, " ");
  return t.charAt(0).toUpperCase() + t.slice(1);
}

function when(ts) {
  return ts ? new Date(ts * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "";
}

function fmtNum(x) {
  if (x === null || x === undefined || !Number.isFinite(x)) return "";
  return Math.abs(x) >= 1000 ? x.toFixed(0) : String(Number(x.toPrecision(4)));
}

let statusTimer = null;
function notify(message, bad) {
  const el = document.getElementById("status");
  el.textContent = message;
  el.className = "show" + (bad ? " bad" : "");
  clearTimeout(statusTimer);
  statusTimer = setTimeout(() => {
    el.className = "";
  }, bad ? 9000 : 3500);
}

function errorCard(err) {
  return h("div", { class: "notice bad", role: "alert" }, String(err && err.message ? err.message : err));
}

function table(headers, rows, numericCols, rowClick) {
  const nums = new Set(numericCols || []);
  return h(
    "div",
    { class: "scroll" },
    h(
      "table",
      {},
      h("thead", {}, h("tr", {}, headers.map((t, i) => h("th", { class: nums.has(i) ? "num" : "" }, t)))),
      h(
        "tbody",
        {},
        rows.map((r, ri) =>
          h("tr", rowClick ? { class: "pick", onclick: () => rowClick(ri) } : {}, r.map((c, i) => h("td", { class: nums.has(i) ? "num" : "" }, c)))
        )
      )
    )
  );
}

let entriesCache = null;
async function entries() {
  if (!entriesCache) entriesCache = (await api("/api/scripts")).entries;
  return entriesCache;
}
async function titleOf(entryId) {
  const e = (await entries()).find((x) => x.id === entryId);
  return e ? e.title : humanize(entryId);
}

// Charts

function lineChart(values) {
  const W = 640, H = 160, P = 28;
  const svg = s("svg", { viewBox: "0 0 " + W + " " + H, class: "chart", role: "img", "aria-label": "Line chart" });
  if (values.length < 2) return svg;
  let min = Infinity, max = -Infinity;
  for (const v of values) {
    if (v < min) min = v;
    if (v > max) max = v;
  }
  const span = max - min || 1;
  const pts = values
    .map((v, i) => {
      const x = P + (i / (values.length - 1)) * (W - 2 * P);
      const y = H - P - ((v - min) / span) * (H - 2 * P);
      return x.toFixed(1) + "," + y.toFixed(1);
    })
    .join(" ");
  svg.append(
    s("polyline", { points: pts, class: "line" }),
    s("text", { x: 4, y: 12, class: "axis" }, fmtNum(max)),
    s("text", { x: 4, y: H - 6, class: "axis" }, fmtNum(min))
  );
  return svg;
}

function barChart(items) {
  const rowH = 24, labelW = 150, W = 640;
  const svg = s("svg", { viewBox: "0 0 " + W + " " + Math.max(1, items.length) * rowH, class: "chart", role: "img", "aria-label": "Bar chart" });
  const max = Math.max(1e-9, ...items.map((i) => Math.abs(i.value)));
  items.forEach((it, idx) => {
    const w = (Math.abs(it.value) / max) * (W - labelW - 70);
    svg.append(
      s("text", { x: 0, y: idx * rowH + 16, class: "label" }, it.label.slice(0, 22)),
      s("rect", { x: labelW, y: idx * rowH + 4, width: Math.max(1, w), height: 14, class: "bar" + (it.value < 0 ? " neg" : "") }),
      s("text", { x: labelW + w + 6, y: idx * rowH + 16, class: "axis" }, fmtNum(it.value))
    );
  });
  return svg;
}

// Overview

function tile(label, value, sub, tone, href) {
  return h("a", { class: "tile " + (tone || ""), href: href || "#/overview" }, h("div", { class: "label" }, label), h("div", { class: "value" }, value), h("div", { class: "sub" }, sub));
}

async function viewOverview(root) {
  root.append(h("h1", {}, "Overview"));
  const soft = (p) => p.catch(() => null);
  const [vms, setup, runs, cur] = await Promise.all([soft(api("/api/vms")), soft(api("/api/setup")), soft(api("/api/runs")), soft(api("/api/jobs/current"))]);

  const machines = vms ? vms.vms : [];
  const online = machines.filter((m) => m.state === "running").length;
  const problems = machines.filter((m) => m.state === "error" || m.state === "not_installed" || m.state === "permission_blocked").length;
  const tools = setup && Array.isArray(setup.tools) ? setup.tools : [];
  const ready = tools.filter((t) => t.state === "found").length;
  const last = runs && runs.runs.length ? runs.runs[0] : null;
  const current = cur && cur.job;

  const lastTitle = last ? await titleOf(last.entry_id) : "";
  const curTitle = current ? await titleOf(current.entry_id) : "";

  root.append(
    h(
      "div",
      { class: "tiles" },
      tile("Machines online", machines.length ? online + " / " + machines.length : "0", problems ? problems + " with problems" : machines.length ? "All reachable" : "None set up", problems ? "bad" : online === machines.length && machines.length ? "ok" : "warn", "#/machines"),
      tile("Tools ready", tools.length ? ready + " / " + tools.length : "0", ready === tools.length ? "All found" : tools.length - ready + " missing", ready === tools.length && tools.length ? "ok" : "warn", "#/settings"),
      tile("Running now", current ? curTitle : "Idle", current ? "Open live view" : "Nothing running", current ? "ok" : "", current ? "#/run/" + encodeURIComponent(current.id) : "#/playbooks"),
      tile("Last run", last ? (STATES[last.status] || [last.status])[0] : "None", last ? lastTitle + ", " + when(last.started) : "No runs yet", last ? (last.status === "done" ? "ok" : last.status === "failed" ? "bad" : "warn") : "", "#/results")
    )
  );

  if (machines.length) {
    root.append(h("h2", {}, "Machines"), h("div", { class: "panel" }, table(["Machine", "Status"], machines.map((m) => [m.name, pill(m.state)]))));
  }
  if (runs && runs.runs.length) {
    const recent = runs.runs.slice(0, 5);
    const names = await Promise.all(recent.map((r) => titleOf(r.entry_id)));
    root.append(h("h2", {}, "Recent runs"), h("div", { class: "panel" }, table(["Playbook", "Started", "Status"], recent.map((r, i) => [names[i], when(r.started), pill(r.status)]))));
  }
}

// Machines

const MAIN_ACTIONS = [["start", "Start"], ["stop", "Stop"], ["snapshot", "Snapshot"], ["restore", "Restore"]];
const MORE_ACTIONS = [["force_stop", "Force stop"], ["list_snapshots", "Snapshots"], ["ip", "Address"]];

async function viewMachines(root) {
  const holder = h("div", {});
  root.append(h("h1", {}, "Machines"), holder);
  let busy = false;

  async function act(vm, action, label) {
    let snapshot = "";
    if (action === "snapshot" || action === "restore") {
      snapshot = window.prompt("Snapshot name") || "";
      if (!snapshot) return;
    }
    if (action === "force_stop" && !window.confirm("Cut power to " + vm.name + " now?")) return;
    busy = true;
    try {
      const r = await api("/api/vms/" + encodeURIComponent(vm.name) + "/" + action, { method: "POST", body: { snapshot } });
      const extra = r.data !== null && r.data !== undefined ? ": " + (Array.isArray(r.data) ? (r.data.join(", ") || "none") : r.data) : !r.ok && r.message ? ": " + r.message : "";
      notify(vm.name + ": " + label + (r.ok ? " done" : " failed") + extra, !r.ok);
    } catch (err) {
      notify(err.message, true);
    } finally {
      busy = false;
      await load();
    }
  }

  async function load() {
    try {
      const data = await api("/api/vms");
      const rows = data.vms.map((vm) => {
        const btn = ([a, label]) => (vm.capabilities.includes(a) ? h("button", { type: "button", class: "small" + (a === "force_stop" ? " danger" : ""), onclick: () => act(vm, a, label) }, label) : null);
        const more = MORE_ACTIONS.map((x) => btn(x)).filter(Boolean);
        const bad = vm.state === "error" || vm.state === "not_installed" || vm.state === "permission_blocked";
        return [
          h("div", {}, h("strong", {}, vm.name), h("div", { class: "muted small" }, vm.driver)),
          h("div", {}, pill(vm.state), bad ? h("div", { class: "muted small" }, vm.message.slice(0, 120)) : null),
          h("div", { class: "actions" }, MAIN_ACTIONS.map((x) => btn(x)), more.length ? h("details", {}, h("summary", { class: "small" }, "More"), h("div", { class: "actions" }, more)) : null),
        ];
      });
      put(holder, data.note ? h("div", { class: "notice" }, data.note) : null, h("div", { class: "panel" }, table(["Machine", "Status", ""], rows)));
    } catch (err) {
      put(holder, errorCard(err));
    }
  }

  await load();
  const timer = setInterval(() => {
    if (!busy) load();
  }, 8000);
  return () => clearInterval(timer);
}

// Playbooks

const GROUPS = [
  ["capture", "Capture"],
  ["benchmark", "Benchmark"],
  ["validate", "Validate"],
  ["train", "Train"],
  ["install", "Setup"],
];

function paramField(p) {
  const name = humanize(p.name);
  const hint = p.help ? h("div", { class: "muted small" }, p.help) : null;
  if (p.type === "bool") {
    const box = h("input", { type: "checkbox", checked: ["true", "1", "yes"].includes(String(p.default).toLowerCase()) });
    return { el: h("div", { class: "field" }, h("label", { class: "check" }, box, name), hint), read: () => (box.checked ? "true" : "false") };
  }
  if (p.type === "choice") {
    const sel = h("select", {}, p.choices.map((c) => h("option", { value: c, selected: c === p.default }, c)));
    return { el: h("div", { class: "field" }, h("label", {}, name), sel, hint), read: () => sel.value };
  }
  if (p.options_from) {
    const boxes = [];
    const list = h("div", { class: "tick-list" }, h("div", { class: "muted small" }, "Loading..."));
    const setAll = (on) => boxes.forEach((b) => { b.checked = on; });
    api("/api/options/" + encodeURIComponent(p.options_from)).then((res) => {
      list.replaceChildren();
      if (!res.options.length) {
        list.append(h("div", { class: "muted small" }, "Nothing found yet"));
        return;
      }
      for (const o of res.options) {
        const box = h("input", { type: "checkbox", value: o.value });
        boxes.push(box);
        list.append(h("label", { class: "check" }, box, o.label));
      }
    }).catch((e) => { list.replaceChildren(h("div", { class: "muted small" }, e.message)); });
    const tools = h("div", { class: "actions" },
      h("button", { type: "button", class: "small", onclick: () => setAll(true) }, "Select all"),
      h("button", { type: "button", class: "small", onclick: () => setAll(false) }, "Clear"));
    return { el: h("div", { class: "field" }, h("label", {}, name), tools, list, hint), read: () => boxes.filter((b) => b.checked).map((b) => b.value) };
  }
  if (p.multiple) {
    const area = h("textarea", { rows: 3, placeholder: "One per line" });
    return { el: h("div", { class: "field" }, h("label", {}, name), area, hint), read: () => area.value.split("\n").map((x) => x.trim()).filter(Boolean) };
  }
  const input = h("input", { type: "text", value: p.default === null || p.default === undefined ? "" : String(p.default), placeholder: p.required ? "Required" : "" });
  return { el: h("div", { class: "field" }, h("label", {}, name), input, hint), read: () => input.value.trim() };
}

async function startEntry(entry, fields, confirmed) {
  const params = {};
  for (const { p, f } of fields) {
    const v = f.read();
    if (Array.isArray(v) ? v.length : v !== "") params[p.name] = v;
  }
  const job = await api("/api/jobs", { method: "POST", body: { entry_id: entry.id, params, confirm: confirmed } });
  location.hash = "#/run/" + encodeURIComponent(job.id);
}

function openRunDialog(entry) {
  const fields = entry.params.map((p) => ({ p, f: paramField(p) }));
  if (!fields.length && !entry.dangerous) {
    startEntry(entry, fields, false).catch((e) => notify(e.message, true));
    return;
  }
  const confirm = h("input", { type: "checkbox" });
  const msg = h("div", {});
  const dlg = h("dialog", {});
  const go = h("button", { type: "button", class: "primary", disabled: entry.dangerous }, "Run");
  confirm.addEventListener("change", () => {
    go.disabled = !confirm.checked;
  });
  go.addEventListener("click", async () => {
    go.disabled = true;
    msg.replaceChildren();
    try {
      await startEntry(entry, fields, confirm.checked);
      dlg.close();
    } catch (err) {
      msg.replaceChildren(errorCard(err));
      go.disabled = entry.dangerous && !confirm.checked;
    }
  });
  const parts = [
    h("h3", {}, entry.title),
    ...fields.map((x) => x.f.el),
    entry.dangerous ? h("div", { class: "field" }, h("label", { class: "check" }, confirm, "This changes the lab. Continue.")) : null,
    msg,
    h("div", { class: "buttons" }, h("button", { type: "button", onclick: () => dlg.close() }, "Cancel"), go),
  ];
  dlg.append(...parts.filter(Boolean));
  dlg.addEventListener("close", () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
}

function playbookCard(entry, last) {
  return h(
    "div",
    { class: "card g-" + entry.group },
    h("div", { class: "title" }, entry.title),
    entry.description ? h("div", { class: "muted small" }, entry.description) : null,
    entry.needs.length ? h("div", { class: "chips" }, entry.needs.map((n) => h("span", { class: "chip" }, n))) : null,
    h(
      "div",
      { class: "foot" },
      last ? h("a", { class: "small", href: "#/run/" + encodeURIComponent(last.id) }, pill(last.status)) : h("span", { class: "muted small" }, "Never run"),
      h("div", { class: "actions" }, entry.dangerous ? h("span", { class: "chip warn", title: "Changes the lab" }, "Changes lab") : null, h("button", { type: "button", class: "primary small", onclick: () => openRunDialog(entry) }, "Run"))
    )
  );
}

async function viewPlaybooks(root) {
  root.append(h("h1", {}, "Playbooks"));
  const all = await entries();
  const runs = await api("/api/runs").then((r) => r.runs, () => []);
  const lastBy = {};
  for (const r of runs) if (!lastBy[r.entry_id]) lastBy[r.entry_id] = r;

  let group = "all";
  let query = "";
  const list = h("div", {});
  const chips = h("div", { class: "filters" });
  const search = h("input", { type: "text", placeholder: "Search playbooks", "aria-label": "Search playbooks", oninput: (e) => { query = e.target.value.trim().toLowerCase(); draw(); } });

  function draw() {
    put(
      chips,
      [["all", "All"], ...GROUPS].map(([key, label]) => {
        const n = key === "all" ? all.length : all.filter((e) => e.group === key).length;
        return h("button", { type: "button", class: "filter" + (group === key ? " on" : ""), onclick: () => { group = key; draw(); } }, label + " ", h("span", { class: "count" }, n));
      })
    );
    const match = (e) => (group === "all" || e.group === group) && (!query || (e.title + " " + (e.description || "")).toLowerCase().includes(query));
    const blocks = [];
    for (const [key, label] of GROUPS) {
      const items = all.filter((e) => e.group === key && match(e));
      if (items.length) blocks.push(h("h2", {}, label), h("div", { class: "grid" }, items.map((e) => playbookCard(e, lastBy[e.id]))));
    }
    put(list, blocks.length ? blocks : h("div", { class: "panel" }, h("p", { class: "muted" }, "Nothing matches.")));
  }

  root.append(h("div", { class: "toolbar" }, h("div", { class: "grow" }, search), chips), list);
  draw();
}

// Run

async function viewRun(root, args) {
  const id = args[0];
  const bar = h("progress", { max: 1, value: 0, hidden: true, "aria-label": "Progress" });
  const state = h("span", {});
  const log = h("pre", { class: "log", tabIndex: 0 });
  const stop = h("button", { type: "button", class: "danger", onclick: () => api("/api/jobs/" + encodeURIComponent(id) + "/cancel", { method: "POST" }).catch((e) => notify(e.message, true)) }, "Stop");
  const title = h("h1", {}, "Run");
  root.append(title, h("div", { class: "panel" }, h("div", { class: "row spread" }, state, h("div", { class: "actions" }, stop, h("a", { href: "#/results" }, "Results"))), h("p", {}), bar, h("p", {}), log));
  const entryId = id.replace(/^\d{8}-\d{6}-/, "").replace(/-\d+$/, "");
  titleOf(entryId).then((t) => {
    title.textContent = t;
  });

  const setState = (st) => {
    state.replaceChildren(st === "running" ? livePill() : pill(st));
    stop.disabled = st !== "running";
  };
  setState("running");

  const append = (text) => {
    const stick = log.scrollTop + log.clientHeight >= log.scrollHeight - 30;
    log.append(document.createTextNode(text));
    while (log.childNodes.length > 3000) log.removeChild(log.firstChild);
    if (stick) log.scrollTop = log.scrollHeight;
  };

  async function fallback() {
    try {
      const f = await api("/api/runs/" + encodeURIComponent(id) + "/files/log.txt");
      log.replaceChildren(document.createTextNode(f.text));
      const runs = await api("/api/runs");
      const mine = runs.runs.find((r) => r.id === id);
      setState(mine ? mine.status : "unknown");
    } catch (err) {
      log.replaceChildren(errorCard(err));
    }
  }

  const es = new EventSource("/api/jobs/" + encodeURIComponent(id) + "/events?token=" + encodeURIComponent(token));
  let finished = false;
  es.addEventListener("log", (e) => append(JSON.parse(e.data)));
  es.addEventListener("progress", (e) => {
    const [n, total] = JSON.parse(e.data).split("/").map(Number);
    bar.hidden = false;
    bar.max = total || 1;
    bar.value = n;
  });
  es.addEventListener("status", (e) => {
    finished = true;
    setState(JSON.parse(e.data));
    es.close();
  });
  es.onerror = () => {
    es.close();
    if (!finished) fallback();
  };
  return () => es.close();
}

// Results

function fileLabel(name) {
  return name.replace(/^outputs\//, "");
}

const REPORT_NAME = "benchmark_report.pdf";

function isReport(name) {
  return name === REPORT_NAME || name.endsWith("/" + REPORT_NAME);
}

async function downloadFile(runId, name, button) {
  const label = button.textContent;
  button.disabled = true;
  try {
    const res = await fetch("/api/runs/" + encodeURIComponent(runId) + "/download/" + name.split("/").map(encodeURIComponent).join("/"), { headers: { "X-Labctl-Token": token } });
    if (!res.ok) throw new Error("Download failed (" + res.status + ")");
    const url = URL.createObjectURL(await res.blob());
    const a = h("a", { href: url, download: name.split("/").pop() });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (err) {
    button.textContent = "Download failed";
    setTimeout(() => (button.textContent = label), 3000);
  } finally {
    button.disabled = false;
  }
}

function reportButton(runId, files) {
  const report = files.find((f) => isReport(f.name));
  if (!report) return null;
  const btn = h("button", { type: "button", class: "primary small" }, "Report (PDF)");
  btn.addEventListener("click", () => downloadFile(runId, report.name, btn));
  return btn;
}

async function showFile(target, runId, name) {
  put(target, h("p", { class: "muted" }, "Loading..."));
  try {
    const f = await api("/api/runs/" + encodeURIComponent(runId) + "/files/" + name.split("/").map(encodeURIComponent).join("/"));
    if (f.kind === "binary") {
      const btn = h("button", { type: "button", class: "small" }, "Download");
      btn.addEventListener("click", () => downloadFile(runId, name, btn));
      put(target, h("p", { class: "muted" }, "This file is not shown here."), btn);
      return;
    }
    if (f.kind === "text") {
      put(target, h("pre", { class: "log" }, f.text), f.truncated ? h("p", { class: "muted small" }, "Showing the first part only.") : null);
      return;
    }
    const v = f.view;
    const cols = Object.keys(f.summary);
    const pick = h("select", { "aria-label": "Column to chart" }, cols.map((c) => h("option", { value: c }, c)));
    const chartBox = h("div", {});
    const drawChart = () => {
      const i = v.columns.indexOf(pick.value);
      put(chartBox, lineChart(v.rows.map((r) => Number(r[i])).filter(Number.isFinite)));
    };
    pick.addEventListener("change", drawChart);
    const notes = [];
    if (v.truncated) notes.push("Showing the first rows only");
    if (v.skipped_rows) notes.push(v.skipped_rows + " rows skipped");
    if (v.clipped_columns) notes.push(v.clipped_columns + " columns hidden");
    put(
      target,
      notes.length ? h("div", { class: "notice" }, notes.join(". ")) : null,
      cols.length ? h("div", {}, table(["Column", "Count", "Min", "Max", "Mean"], cols.map((c) => [c, String(f.summary[c].count), fmtNum(f.summary[c].min), fmtNum(f.summary[c].max), fmtNum(f.summary[c].mean)]), [1, 2, 3, 4]), h("div", { class: "field" }, h("label", {}, "Chart"), pick), chartBox) : null,
      h("h2", {}, "Rows"),
      table(v.columns, v.rows.slice(0, 100))
    );
    if (cols.length) drawChart();
  } catch (err) {
    put(target, errorCard(err));
  }
}

async function viewResults(root) {
  root.append(h("h1", {}, "Results"));
  const { runs } = await api("/api/runs");
  if (!runs.length) {
    root.append(h("div", { class: "panel" }, h("p", { class: "muted" }, "No runs yet."), h("a", { href: "#/playbooks" }, "Open Playbooks")));
    return;
  }
  const titles = await Promise.all(runs.map((r) => titleOf(r.entry_id)));
  const detail = h("div", { class: "panel" }, h("p", { class: "muted" }, "Select a run."));
  const compareOut = h("div", {});
  const picked = new Set();
  const compareBtn = h("button", { type: "button", disabled: true }, "Compare selected");

  async function openRun(r, title) {
    put(detail, h("h2", {}, title + ", " + when(r.started)), h("p", { class: "muted" }, "Loading..."));
    try {
      const { files } = await api("/api/runs/" + encodeURIComponent(r.id) + "/files");
      const view = h("div", {});
      const wanted = files.find((f) => f.name.endsWith(".csv")) || files.find((f) => f.name === "log.txt");
      put(detail, h("h2", {}, title + ", " + when(r.started)), reportButton(r.id, files), h("div", { class: "actions field" }, files.filter((f) => f.name !== "params.json").map((f) => h("button", { type: "button", class: "small", onclick: () => showFile(view, r.id, f.name) }, fileLabel(f.name)))), view);
      if (wanted) showFile(view, r.id, wanted.name);
    } catch (err) {
      put(detail, errorCard(err));
    }
  }

  compareBtn.addEventListener("click", async () => {
    const [a, b] = [...picked].sort();
    put(compareOut);
    try {
      const [fa, fb] = await Promise.all([a, b].map((id) => api("/api/runs/" + encodeURIComponent(id) + "/files")));
      const shared = fa.files.map((f) => f.name).find((n) => n.endsWith(".csv") && fb.files.some((g) => g.name === n));
      if (!shared) {
        put(compareOut, h("div", { class: "notice" }, "These runs share no table to compare."));
        return;
      }
      const r = await api("/api/compare?a=" + encodeURIComponent(a) + "&b=" + encodeURIComponent(b) + "&file=" + encodeURIComponent(shared));
      put(
        compareOut,
        h("h2", {}, "Comparison, newer minus older"),
        r.deltas.length ? h("div", { class: "panel" }, table(["Column", "Older", "Newer", "Change", "Percent"], r.deltas.map((d) => [d.column, fmtNum(d.mean_a), fmtNum(d.mean_b), fmtNum(d.delta), d.pct === null ? "" : fmtNum(d.pct) + "%"]), [1, 2, 3, 4]), barChart(r.deltas.filter((d) => d.pct !== null).slice(0, 14).map((d) => ({ label: d.column, value: d.pct })))) : h("p", { class: "muted" }, "No shared numeric columns.")
      );
    } catch (err) {
      put(compareOut, errorCard(err));
    }
  });

  const rows = runs.map((r, i) => [
    h("input", {
      type: "checkbox",
      "aria-label": "Select " + titles[i],
      onclick: (e) => e.stopPropagation(),
      onchange: (e) => {
        if (e.target.checked) picked.add(r.id);
        else picked.delete(r.id);
        compareBtn.disabled = picked.size !== 2;
      },
    }),
    titles[i],
    when(r.started),
    pill(r.status),
  ]);
  root.append(h("div", { class: "panel" }, table(["", "Playbook", "Started", "Status"], rows, [], (i) => openRun(runs[i], titles[i])), h("div", { class: "actions" }, compareBtn)), compareOut, detail);
}

// Settings

function confEditor(conf) {
  if (!conf || conf.error) return errorCard(conf && conf.error);
  const rows = Object.entries(conf.values);
  const body = h("div", {});
  const problems = h("div", {});
  const draw = () =>
    put(
      body,
      rows.map((pair, i) =>
        h(
          "div",
          { class: "row field" },
          h("div", { class: "grow" }, h("input", { type: "text", value: pair[0], "aria-label": "Setting", oninput: (e) => (pair[0] = e.target.value) })),
          h("div", { class: "grow" }, h("input", { type: "text", value: pair[1], "aria-label": "Value", oninput: (e) => (pair[1] = e.target.value) })),
          h("button", { type: "button", class: "small", onclick: () => { rows.splice(i, 1); draw(); } }, "Remove")
        )
      )
    );
  draw();
  const save = async (btn) => {
    btn.disabled = true;
    put(problems);
    try {
      const values = {};
      for (const [k, v] of rows) if (k.trim()) values[k.trim()] = v;
      await api("/api/setup/conf", { method: "PUT", body: { values } });
      notify("Saved");
    } catch (err) {
      put(problems, errorCard(err));
    } finally {
      btn.disabled = false;
    }
  };
  return h(
    "div",
    {},
    conf.exists ? null : h("p", { class: "muted small" }, "No settings file yet. Saving creates it."),
    conf.errors.length ? h("div", { class: "notice bad" }, conf.errors.map((e) => h("div", {}, e.key + ": " + e.message))) : null,
    body,
    problems,
    h("div", { class: "actions" }, h("button", { type: "button", class: "small", onclick: () => { rows.push(["", ""]); draw(); } }, "Add"), h("button", { type: "button", class: "primary small", onclick: (e) => save(e.target) }, "Save"))
  );
}

async function viewSettings(root) {
  root.append(h("h1", {}, "Settings"));
  const data = await api("/api/setup");
  const tools = Array.isArray(data.tools) ? data.tools : [];
  root.append(h("h2", {}, "Tools"), h("div", { class: "panel" }, tools.length ? table(["Tool", "Status"], tools.map((t) => [t.name, pill(t.state)])) : errorCard(data.tools && data.tools.error)));

  const machines = h("div", { class: "panel" });
  root.append(h("h2", {}, "Connections"), machines);
  try {
    const { vms } = await api("/api/vms");
    if (!vms.length) put(machines, h("p", { class: "muted" }, "No machines set up."));
    else {
      put(
        machines,
        table(
          ["Machine", "Connection"],
          vms.map((vm) => {
            const out = h("span", {});
            const btn = h(
              "button",
              {
                type: "button",
                class: "small",
                onclick: async () => {
                  btn.disabled = true;
                  out.replaceChildren("Testing...");
                  try {
                    const r = await api("/api/setup/check/" + encodeURIComponent(vm.name), { method: "POST" });
                    out.replaceChildren(r.ok ? pill("found", "Reachable") : pill(r.state, r.state === "permission_blocked" ? "No access" : "Unreachable"));
                  } catch (err) {
                    out.replaceChildren(pill("error", "Unreachable"));
                  } finally {
                    btn.disabled = false;
                  }
                },
              },
              "Test"
            );
            return [vm.name, h("div", { class: "actions" }, btn, out)];
          })
        )
      );
    }
  } catch (err) {
    put(machines, errorCard(err));
  }
  root.append(h("h2", {}, "Advanced"), h("div", { class: "panel" }, h("details", {}, h("summary", {}, "Edit lab settings"), h("p", {}), confEditor(data.conf))));
}

// Router

const VIEWS = { overview: viewOverview, machines: viewMachines, playbooks: viewPlaybooks, run: viewRun, results: viewResults, settings: viewSettings };
let cleanup = null;

async function route() {
  if (cleanup) {
    cleanup();
    cleanup = null;
  }
  const parts = (location.hash.replace(/^#\/?/, "") || "overview").split("/");
  const name = VIEWS[parts[0]] ? parts[0] : "overview";
  document.querySelectorAll("nav a").forEach((a) => a.toggleAttribute("aria-current", a.dataset.route === (name === "run" ? "playbooks" : name)));
  const root = h("section", {});
  document.getElementById("view").replaceChildren(root);
  try {
    const result = await VIEWS[name](root, parts.slice(1).map(decodeURIComponent));
    if (typeof result === "function") {
      if (document.getElementById("view").firstChild === root) cleanup = result;
      else result();
    }
  } catch (err) {
    root.append(errorCard(err));
  }
}

window.addEventListener("hashchange", route);
route();
