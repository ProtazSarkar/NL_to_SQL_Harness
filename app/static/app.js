// NL-to-SQL Workbench — ChatGPT-style conversation + Live DB Viewer & Inspector
// Zero build step, XSS-safe DOM rendering (no innerHTML with untrusted data).

const state = {
  connectionId: null,
  policy: null,
  schema: null,
  tools: [],
  health: null,
  runs: [],
  // Ordered chat thread items: { id, kind: 'user' | 'run' | 'quick' | 'error' | 'loading', ... }
  messages: [],
  activeRunId: null,
  approvalTokens: {}, // runId -> single-use token (memory only)
  ttlTimers: {},
  composerMode: "sandbox", // "sandbox" | "quick"
  busy: false,
  // Right inspector state
  inspectorTab: "results", // "results" | "livedb" | "schema" | "audit"
  results: null, // { title, sql, columns, rows, row_count, duration_ms, truncated, masked_columns }
  resultsSort: { colIdx: -1, dir: "asc" },
  resultsFilter: "",
  liveDb: {
    table: null,
    columns: [],
    rows: [],
    totalCount: null,
    limit: 50,
    offset: 0,
    orderBy: null,
    orderDir: "asc",
    durationMs: 0,
    maskedColumns: [],
    blockedOmitted: [],
    selectedRow: null,
  },
};

const $ = (id) => document.getElementById(id);

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "className") node.className = v;
    else if (k === "textContent") node.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v !== undefined && v !== null && v !== false) node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function makeSvg(paths, size = 14) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.8");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  for (const p of paths) {
    const node = document.createElementNS(ns, p.tag || "path");
    for (const [k, v] of Object.entries(p)) {
      if (k !== "tag") node.setAttribute(k, String(v));
    }
    svg.appendChild(node);
  }
  return svg;
}

function toast(message, kind = "info") {
  const host = $("toast-host");
  const node = el("div", { className: `toast ${kind}` }, [
    el("span", { textContent: message }),
    el("button", { type: "button", textContent: "×", onclick: () => node.remove() }),
  ]);
  host.appendChild(node);
  setTimeout(() => node.remove(), kind === "err" ? 7000 : 4000);
}

async function apiFetch(url, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  const resp = await fetch(url, { credentials: "same-origin", ...options, headers });
  let data = null;
  try { data = await resp.json(); } catch { data = null; }
  if (!resp.ok) {
    const detail = data?.detail
      ? typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail)
      : `HTTP ${resp.status}`;
    throw new Error(detail);
  }
  return data;
}

// Theme
function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  localStorage.setItem("nl2sql_theme", theme);
}
function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme") || "dark";
  applyTheme(current === "dark" ? "light" : "dark");
}
applyTheme(localStorage.getItem("nl2sql_theme") || "dark");

// Safe SQL syntax highlighter using DOM spans only (zero innerHTML)
const SQL_KEYWORDS = new Set([
  "SELECT", "FROM", "WHERE", "AND", "OR", "NOT", "IN", "IS", "NULL", "TRUE", "FALSE",
  "AS", "ON", "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "OUTER", "CROSS", "GROUP", "BY",
  "ORDER", "ASC", "DESC", "HAVING", "LIMIT", "OFFSET", "UNION", "ALL", "DISTINCT", "WITH",
  "CASE", "WHEN", "THEN", "ELSE", "END", "CAST", "EXISTS", "BETWEEN", "LIKE", "ILIKE",
  "INSERT", "INTO", "VALUES", "UPDATE", "SET", "DELETE", "RETURNING", "COUNT", "SUM",
  "AVG", "MIN", "MAX", "COALESCE", "DATE_TRUNC", "EXTRACT", "NOW", "INTERVAL", "OVER",
  "PARTITION", "ROW_NUMBER", "RANK", "EXPLAIN",
]);

function renderHighlightedSql(sql) {
  const pre = el("pre", { className: "sql-pre" });
  const text = String(sql || "");
  const tokenRe = /(--[^\n]*|\/\*[\s\S]*?\*\/|'(?:''|[^'])*'|\b\d+(?:\.\d+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b)/g;
  let last = 0;
  let m;
  while ((m = tokenRe.exec(text)) !== null) {
    if (m.index > last) pre.appendChild(document.createTextNode(text.slice(last, m.index)));
    const tok = m[0];
    if (tok.startsWith("--") || tok.startsWith("/*")) {
      pre.appendChild(el("span", { className: "tok-cmt", textContent: tok }));
    } else if (tok.startsWith("'")) {
      pre.appendChild(el("span", { className: "tok-str", textContent: tok }));
    } else if (/^\d/.test(tok)) {
      pre.appendChild(el("span", { className: "tok-num", textContent: tok }));
    } else if (SQL_KEYWORDS.has(tok.toUpperCase())) {
      pre.appendChild(el("span", { className: "tok-kw", textContent: tok }));
    } else {
      pre.appendChild(document.createTextNode(tok));
    }
    last = tokenRe.lastIndex;
  }
  if (last < text.length) pre.appendChild(document.createTextNode(text.slice(last)));
  return pre;
}

function buildSqlBlock(sql, label = "SQL") {
  const copyBtn = el("button", {
    className: "btn btn-quiet btn-xs",
    type: "button",
    textContent: "Copy",
    onclick: () => {
      navigator.clipboard?.writeText(sql || "");
      copyBtn.textContent = "Copied";
      setTimeout(() => { copyBtn.textContent = "Copy"; }, 1400);
    },
  });
  return el("div", { className: "sql-block" }, [
    el("div", { className: "sql-block-head" }, [
      el("span", { className: "muted-xs mono", textContent: label }),
      copyBtn,
    ]),
    renderHighlightedSql(sql),
  ]);
}

function downloadCsv(columns, rows, filename = "query_results.csv") {
  const esc = (v) => {
    if (v === null || v === undefined) return "";
    const s = typeof v === "object" ? JSON.stringify(v) : String(v);
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const lines = [columns.map(esc).join(",")];
  for (const row of rows) {
    lines.push(columns.map((c, idx) => esc(Array.isArray(row) ? row[idx] : row?.[c])).join(","));
  }
  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
  const a = el("a", { href: URL.createObjectURL(blob), download: filename });
  document.body.appendChild(a);
  a.click();
  a.remove();
}

function formatCell(v) {
  if (v === null || v === undefined) return "NULL";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

// Health / Badges
function updateBadges() {
  if (state.health) {
    const llmText = `LLM: ${state.health.llm_provider}`;
    const sbxText = `Sandbox: ${state.health.sandbox_engine === "sqlite_fallback" ? "SQLite fallback" : "Postgres"}`;
    $("connect-llm-chip").textContent = llmText;
    $("connect-sandbox-chip").textContent = sbxText;
    $("badge-llm").textContent = llmText;
    const bs = $("badge-sandbox");
    bs.textContent = sbxText;
    bs.className = "meta-chip hide-sm " + (state.health.sandbox_parity_mode === "postgres_native" ? "ok" : "warn");
  }
  if (state.policy) {
    const bp = $("badge-policy");
    bp.textContent = `${state.policy.mode} · v${state.policy.version}`;
    bp.className = "meta-chip " + (state.policy.mode === "safe_write" ? "warn" : "");
    $("composer-policy-note").textContent =
      state.policy.mode === "safe_write"
        ? "Safe write enabled (approval required)"
        : "Read-only enforced";
  }
  $("rail-tools-summary").textContent = `${state.tools.length} tools registered`;
}

async function loadHealthAndTools() {
  try {
    const [health, toolsData] = await Promise.all([apiFetch("/api/health"), apiFetch("/api/tools")]);
    state.health = health;
    state.tools = toolsData.tools || [];
    updateBadges();
    const hasDefault = Boolean(health.has_default_database);
    $("default-db-box").classList.toggle("hidden", !hasDefault);
    $("connect-or-divider").classList.toggle("hidden", !hasDefault);
    if (hasDefault && health.default_database_preview) {
      $("default-db-hint").textContent = health.default_database_preview;
    }
  } catch (err) {
    toast(`Server status unavailable: ${err.message}`, "err");
  }
}

// Inspector Tabs
function switchInspectorTab(tab) {
  state.inspectorTab = tab;
  document.querySelectorAll(".itab").forEach((b) => b.classList.toggle("active", b.getAttribute("data-itab") === tab));
  ["results", "livedb", "schema", "audit"].forEach((name) => {
    $(`ipane-${name}`).classList.toggle("hidden", name !== tab);
  });
  if (tab === "audit") loadAudit().catch((e) => toast(e.message, "err"));
  if (tab === "livedb" && state.schema?.tables?.length && !state.liveDb.table) {
    loadLiveTable(state.schema.tables[0].name, true);
  }
}

function showInspectorPanel() {
  $("inspector-pane").classList.remove("collapsed");
  $("pane-splitter").classList.remove("collapsed");
}

// Left Rail Rendering
function renderRail() {
  // History runs
  const rl = $("runs-list");
  rl.replaceChildren();
  if (!state.runs.length) {
    rl.appendChild(el("div", { className: "muted-xs", style: "padding: 4px 8px;", textContent: "No queries yet" }));
  } else {
    for (const run of state.runs.slice(0, 30)) {
      const dotCls =
        run.state === "executed_on_main" ? "status-live"
          : ["blocked", "sandbox_failed", "rejected", "expired"].includes(run.state) ? "status-err"
            : run.state === "awaiting_main_approval" ? "status-warn" : "status-muted";
      rl.appendChild(
        el(
          "button",
          {
            type: "button",
            className: `rail-item ${run.run_id === state.activeRunId ? "active" : ""}`,
            title: `${run.prompt} (${run.state})`,
            onclick: () => openRunInChat(run.run_id),
          },
          [
            el("span", { className: `status-dot ${dotCls}` }),
            el("span", { className: "rail-item-title", textContent: run.prompt }),
          ]
        )
      );
    }
  }

  // Tables
  const tl = $("rail-tables-list");
  tl.replaceChildren();
  const tables = state.schema?.tables || [];
  if (!tables.length) {
    tl.appendChild(el("div", { className: "muted-xs", style: "padding: 4px 8px;", textContent: "No tables found" }));
  } else {
    for (const t of tables) {
      const active = state.inspectorTab === "livedb" && state.liveDb.table === t.name;
      tl.appendChild(
        el(
          "button",
          {
            type: "button",
            className: `rail-item ${active ? "active" : ""}`,
            onclick: () => {
              showInspectorPanel();
              switchInspectorTab("livedb");
              loadLiveTable(t.name, true);
            },
          },
          [
            el("span", { className: "rail-table-left" }, [
              makeSvg([{ tag: "rect", x: 3, y: 4, width: 18, height: 16, rx: 2 }, { tag: "line", x1: 3, y1: 10, x2: 21, y2: 10 }, { tag: "line", x1: 9, y1: 10, x2: 9, y2: 20 }], 13),
              el("span", { className: "rail-item-title mono", textContent: t.name }),
            ]),
            el("span", { className: "rail-item-meta", textContent: t.approx_row_count !== null && t.approx_row_count >= 0 ? String(t.approx_row_count) : `${t.columns.length}c` }),
          ]
        )
      );
    }
  }
}

// Live DB Viewer
function populateLiveDbSelect() {
  const sel = $("livedb-table-select");
  sel.replaceChildren();
  const tables = state.schema?.tables || [];
  for (const t of tables) {
    const opt = el("option", { value: t.name, textContent: t.name });
    if (state.liveDb.table === t.name) opt.selected = true;
    sel.appendChild(opt);
  }
}

async function loadLiveTable(tableName, resetOffset = false) {
  if (!state.connectionId || !tableName) return;
  if (resetOffset) {
    state.liveDb.offset = 0;
    state.liveDb.orderBy = null;
    state.liveDb.orderDir = "asc";
    state.liveDb.selectedRow = null;
    $("row-detail-drawer").classList.add("hidden");
  }
  state.liveDb.table = tableName;
  populateLiveDbSelect();
  renderRail();

  const qs = new URLSearchParams({
    limit: String(state.liveDb.limit),
    offset: String(state.liveDb.offset),
    order_dir: state.liveDb.orderDir,
  });
  if (state.liveDb.orderBy) qs.set("order_by", state.liveDb.orderBy);

  const wrap = $("livedb-grid-wrap");
  wrap.replaceChildren(el("div", { className: "empty-state" }, [el("span", { className: "spinner" })]));
  try {
    const data = await apiFetch(`/api/connections/${state.connectionId}/tables/${encodeURIComponent(tableName)}/rows?${qs.toString()}`);
    state.liveDb.columns = data.columns || [];
    state.liveDb.rows = data.rows || [];
    state.liveDb.totalCount = data.total_count;
    state.liveDb.durationMs = data.duration_ms;
    state.liveDb.maskedColumns = data.masked_columns || [];
    state.liveDb.blockedOmitted = data.blocked_columns_omitted || [];
    renderLiveDb();
  } catch (err) {
    wrap.replaceChildren(el("div", { className: "empty-state" }, [el("p", { textContent: "Unable to browse table" }), el("span", { textContent: err.message })]));
    $("livedb-meta").textContent = "";
    $("livedb-range").textContent = "—";
  }
}

function renderLiveDb() {
  const db = state.liveDb;
  $("livedb-meta").textContent = `${db.durationMs} ms`;
  const noticeParts = [];
  if (db.blockedOmitted.length) noticeParts.push(`Hidden by policy: ${db.blockedOmitted.join(", ")}`);
  if (db.maskedColumns.length) noticeParts.push(`Masked: ${db.maskedColumns.join(", ")}`);
  const notice = $("livedb-notice");
  if (noticeParts.length) {
    notice.textContent = noticeParts.join(" · ");
    notice.classList.remove("hidden");
  } else {
    notice.classList.add("hidden");
  }

  const wrap = $("livedb-grid-wrap");
  if (!db.columns.length) {
    wrap.replaceChildren(el("div", { className: "empty-state" }, [el("p", { textContent: "No visible columns" })]));
    return;
  }

  const thead = el("thead", {}, [
    el("tr", {}, db.columns.map((col) => {
      const sorted = db.orderBy === col;
      const indicator = sorted ? (db.orderDir === "asc" ? "▲" : "▼") : "";
      return el("th", {
        className: "sortable",
        title: `Sort by ${col}`,
        onclick: () => {
          if (db.orderBy === col) db.orderDir = db.orderDir === "asc" ? "desc" : "asc";
          else { db.orderBy = col; db.orderDir = "asc"; }
          db.offset = 0;
          loadLiveTable(db.table, false);
        },
      }, [col, indicator ? el("span", { className: "sort-ind", textContent: indicator }) : null]);
    })),
  ]);

  const tbody = el("tbody");
  if (!db.rows.length) {
    tbody.appendChild(el("tr", {}, [el("td", { colspan: String(db.columns.length), className: "null-cell", textContent: "Table is empty." })]));
  } else {
    db.rows.forEach((row, rIdx) => {
      const tr = el("tr", {
        className: db.selectedRow === rIdx ? "selected" : "",
        onclick: () => {
          db.selectedRow = rIdx;
          renderLiveDb();
          openRowDetail(db.columns, row);
        },
      }, row.map((cell) => {
        const isNull = cell === null || cell === undefined;
        return el("td", {
          className: `clickable ${isNull ? "null-cell" : ""}`,
          title: formatCell(cell),
          textContent: formatCell(cell),
        });
      }));
      tbody.appendChild(tr);
    });
  }
  wrap.replaceChildren(el("table", { className: "data-grid" }, [thead, tbody]));

  const start = db.rows.length ? db.offset + 1 : 0;
  const end = db.offset + db.rows.length;
  const totalLabel = db.totalCount !== null && db.totalCount !== undefined ? ` of ${db.totalCount.toLocaleString()}` : "";
  $("livedb-range").textContent = `${start}–${end}${totalLabel}`;
  $("btn-livedb-prev").disabled = db.offset <= 0;
  $("btn-livedb-next").disabled = db.totalCount !== null ? end >= db.totalCount : db.rows.length < db.limit;
}

function openRowDetail(columns, row) {
  const body = $("row-detail-body");
  body.replaceChildren();
  const obj = {};
  columns.forEach((col, i) => {
    obj[col] = row[i];
    body.appendChild(el("div", { className: "kv-row" }, [
      el("span", { className: "kv-key", textContent: col }),
      el("span", { className: `kv-val ${row[i] === null ? "null-cell" : ""}`, textContent: formatCell(row[i]) }),
    ]));
  });
  $("btn-copy-row-json").onclick = () => {
    navigator.clipboard?.writeText(JSON.stringify(obj, null, 2));
    toast("Row JSON copied", "ok");
  };
  $("row-detail-drawer").classList.remove("hidden");
}

// Results Viewer
function setResults(payload) {
  state.results = payload;
  state.resultsSort = { colIdx: -1, dir: "asc" };
  state.resultsFilter = "";
  $("results-filter").value = "";
  $("results-sql-drawer").classList.add("hidden");
  renderResults();
  showInspectorPanel();
  switchInspectorTab("results");
}

function renderResults() {
  const res = state.results;
  const meta = $("results-meta");
  const wrap = $("results-grid-wrap");
  const hasData = Boolean(res);
  $("btn-results-sql").classList.toggle("hidden", !res?.sql);
  $("btn-results-copy-json").classList.toggle("hidden", !res?.columns?.length);
  $("btn-results-csv").classList.toggle("hidden", !res?.columns?.length);

  if (!hasData) {
    meta.replaceChildren(el("span", { className: "muted-sm", textContent: "No query results yet" }));
    wrap.replaceChildren(el("div", { className: "empty-state" }, [
      el("p", { textContent: "Run a query in chat to inspect rows here." }),
      el("span", { textContent: "Or switch to Live DB to browse tables directly." }),
    ]));
    return;
  }

  meta.replaceChildren(
    el("span", { className: "meta-chip ok", textContent: `${res.row_count} row${res.row_count === 1 ? "" : "s"}` }),
    el("span", { className: "meta-chip", textContent: `${res.duration_ms} ms` }),
    res.truncated ? el("span", { className: "meta-chip warn", textContent: "truncated" }) : null,
    res.masked_columns?.length ? el("span", { className: "meta-chip warn", textContent: `masked: ${res.masked_columns.join(", ")}` }) : null,
  );

  if (res.sql) {
    $("results-sql-drawer").replaceChildren(renderHighlightedSql(res.sql));
  }

  if (!res.columns?.length) {
    wrap.replaceChildren(el("div", { className: "empty-state" }, [
      el("p", { textContent: "Statement executed" }),
      el("span", { textContent: `${res.row_count} row(s) affected in ${res.duration_ms} ms.` }),
    ]));
    return;
  }

  const filter = state.resultsFilter.trim().toLowerCase();
  let rows = [...res.rows];
  if (filter) {
    rows = rows.filter((r) => r.some((cell) => formatCell(cell).toLowerCase().includes(filter)));
  }
  if (state.resultsSort.colIdx >= 0) {
    const idx = state.resultsSort.colIdx;
    const mul = state.resultsSort.dir === "asc" ? 1 : -1;
    rows.sort((a, b) => {
      const va = a[idx], vb = b[idx];
      if (va === vb) return 0;
      if (va === null || va === undefined) return 1;
      if (vb === null || vb === undefined) return -1;
      if (typeof va === "number" && typeof vb === "number") return (va - vb) * mul;
      return String(va).localeCompare(String(vb)) * mul;
    });
  }

  const thead = el("thead", {}, [
    el("tr", {}, res.columns.map((col, idx) => {
      const active = state.resultsSort.colIdx === idx;
      const ind = active ? (state.resultsSort.dir === "asc" ? "▲" : "▼") : "";
      return el("th", {
        className: "sortable",
        onclick: () => {
          if (state.resultsSort.colIdx === idx) state.resultsSort.dir = state.resultsSort.dir === "asc" ? "desc" : "asc";
          else state.resultsSort = { colIdx: idx, dir: "asc" };
          renderResults();
        },
      }, [col, ind ? el("span", { className: "sort-ind", textContent: ind }) : null]);
    })),
  ]);

  const tbody = el("tbody");
  for (const row of rows) {
    tbody.appendChild(el("tr", {}, row.map((cell) => {
      const isNull = cell === null || cell === undefined;
      return el("td", {
        className: isNull ? "null-cell" : "",
        title: formatCell(cell),
        textContent: formatCell(cell),
      });
    })));
  }
  wrap.replaceChildren(el("table", { className: "data-grid" }, [thead, tbody]));
}

// Schema Inspector Tab
function renderSchemaTab() {
  const filter = ($("schema-search").value || "").trim().toLowerCase();
  const wrap = $("schema-detail-wrap");
  wrap.replaceChildren();
  const tables = state.schema?.tables || [];
  if (!tables.length) {
    wrap.appendChild(el("div", { className: "empty-state" }, [el("p", { textContent: "No tables found" })]));
    return;
  }

  for (const t of tables) {
    const colHits = t.columns.filter((c) => c.name.toLowerCase().includes(filter));
    if (filter && !t.name.toLowerCase().includes(filter) && !colHits.length) continue;
    const fkCols = new Set((t.foreign_keys || []).map((f) => f.column));

    const cols = filter && !t.name.toLowerCase().includes(filter) ? colHits : t.columns;
    const card = el("div", { className: "schema-card" }, [
      el("div", { className: "schema-card-head" }, [
        el("div", {}, [
          el("span", { className: "schema-card-name", textContent: t.name }),
          el("span", { className: "muted-xs mono", style: "margin-left:8px;", textContent: `${t.columns.length} cols` }),
        ]),
        el("button", {
          className: "btn btn-quiet btn-xs",
          type: "button",
          textContent: "Browse rows",
          onclick: () => {
            switchInspectorTab("livedb");
            loadLiveTable(t.name, true);
          },
        }),
      ]),
      ...cols.map((c) => el("div", { className: "schema-col-row" }, [
        el("span", { className: "mono", textContent: c.name }),
        el("span", { className: "schema-col-type", textContent: c.data_type }),
        el("div", { className: "row-gap" }, [
          c.is_primary_key ? el("span", { className: "col-tag", textContent: "PK" }) : null,
          fkCols.has(c.name) ? el("span", { className: "col-tag", textContent: "FK" }) : null,
          !c.is_nullable ? el("span", { className: "col-tag", textContent: "NN" }) : null,
        ]),
      ])),
    ]);
    wrap.appendChild(card);
  }
}

// Audit Tab
async function loadAudit() {
  if (!state.connectionId) return;
  const wrap = $("audit-grid-wrap");
  const data = await apiFetch(`/api/connections/${state.connectionId}/history`);
  const events = data.events || [];
  if (!events.length) {
    wrap.replaceChildren(el("div", { className: "empty-state" }, [el("p", { textContent: "No activity recorded yet" })]));
    return;
  }
  const cols = ["time", "status", "event", "op", "rows", "ms", "sql"];
  const thead = el("thead", {}, [el("tr", {}, cols.map((c) => el("th", { textContent: c })))]);
  const tbody = el("tbody");
  for (const e of events) {
    const vals = [
      new Date(e.timestamp * 1000).toLocaleTimeString(),
      e.status,
      e.event_type,
      e.operation || "—",
      e.row_count ?? "—",
      e.duration_ms ?? "—",
      (e.sql || "").slice(0, 120),
    ];
    tbody.appendChild(el("tr", {}, vals.map((v) => el("td", { textContent: String(v), title: String(v) }))));
  }
  wrap.replaceChildren(el("table", { className: "data-grid" }, [thead, tbody]));
}

// Mini table renderer for test fixtures & expected rows inside chat cards
function renderMiniRows(rows, label) {
  if (!rows || !rows.length) {
    return el("div", {}, [
      label ? el("div", { className: "tc-sublabel", textContent: label }) : null,
      el("div", { className: "muted-xs mono", textContent: "0 rows (empty)" }),
    ]);
  }
  const cols = [...new Set(rows.flatMap((r) => Object.keys(r || {})))];
  return el("div", {}, [
    label ? el("div", { className: "tc-sublabel", textContent: label }) : null,
    el("div", { className: "mini-table-wrap" }, [
      el("table", { className: "mini-table" }, [
        el("thead", {}, [el("tr", {}, cols.map((c) => el("th", { textContent: c })))]),
        el("tbody", {}, rows.map((r) => el("tr", {}, cols.map((c) => el("td", { textContent: formatCell(r?.[c]) }))))),
      ]),
    ]),
  ]);
}

// Countdown timers for Gate 2 approval tokens
function clearRunTimer(runId) {
  if (state.ttlTimers[runId]) {
    clearInterval(state.ttlTimers[runId]);
    delete state.ttlTimers[runId];
  }
}

function attachTtlChip(chipEl, runId, expiresAt, applyBtn) {
  clearRunTimer(runId);
  const tick = () => {
    const rem = Math.max(0, Math.floor(expiresAt - Date.now() / 1000));
    chipEl.textContent = rem > 0 ? `Expires in ${rem}s` : "Expired";
    chipEl.className = "meta-chip " + (rem > 45 ? "ok" : rem > 0 ? "warn" : "err");
    if (rem === 0) {
      if (applyBtn) applyBtn.disabled = true;
      clearRunTimer(runId);
    }
  };
  tick();
  state.ttlTimers[runId] = setInterval(tick, 1000);
}

// Chat Thread Rendering
function buildStarterPrompts() {
  const names = new Set((state.schema?.tables || []).map((t) => t.name.toLowerCase()));
  if (names.has("orders") && names.has("customers")) {
    return [
      "Show all orders with total amount greater than 500",
      "Total revenue by customer country for paid and shipped orders",
      "Top 5 customers by number of orders",
      "List products in electronics with stock under 35",
    ];
  }
  const first = state.schema?.tables?.[0]?.name || "orders";
  return [
    `Show the first 20 rows from ${first}`,
    `Count total records in ${first}`,
  ];
}

function renderRunMessage(run) {
  const wrapper = el("div", { className: "msg-assistant" });
  wrapper.appendChild(el("div", { className: "msg-label" }, [
    el("span", { textContent: "Harness" }),
    el("span", { className: `meta-chip ${run.state === "executed_on_main" ? "ok" : ["blocked", "sandbox_failed", "rejected", "expired"].includes(run.state) ? "err" : "warn"}`, textContent: run.state }),
  ]));

  // Gate 1: Proposed Test Cases
  const editable = ["draft_tests", "sandbox_failed"].includes(run.state);
  const gate1Done = !["draft_tests"].includes(run.state);
  const caseEditors = [];

  const gate1Body = el("div", { className: "step-card-body" });
  for (const w of [...(run.input_warnings || []), ...(run.test_suite?.notes || [])]) {
    gate1Body.appendChild(el("div", { className: "callout warn", textContent: w }));
  }

  for (const [idx, tc] of (run.test_suite?.cases || []).entries()) {
    const verdict = run.sandbox_report?.case_results?.find((r) => r.case_id === tc.id);
    const jsonEditor = el("textarea", { className: "tc-json hidden", rows: "8" });
    jsonEditor.value = JSON.stringify(tc, null, 2);
    caseEditors.push({ editor: jsonEditor, removed: false });

    const editToggle = editable ? el("button", {
      className: "btn btn-quiet btn-xs",
      type: "button",
      textContent: "Edit JSON",
      onclick: () => {
        const hidden = jsonEditor.classList.toggle("hidden");
        editToggle.textContent = hidden ? "Edit JSON" : "Hide JSON";
      },
    }) : null;

    const itemCard = el("div", { className: `tc-item ${verdict ? (verdict.passed ? "pass" : "fail") : ""}` });
    itemCard.appendChild(el("div", { className: "tc-head" }, [
      el("div", { className: "row-gap" }, [
        el("span", { className: "tc-title", textContent: tc.name || `Case ${idx + 1}` }),
        el("span", { className: "meta-chip", textContent: tc.case_type || "happy_path" }),
        verdict ? el("span", { className: `meta-chip ${verdict.passed ? "ok" : "err"}`, textContent: verdict.passed ? `PASS · ${verdict.duration_ms}ms` : "FAIL" }) : null,
      ]),
      el("div", { className: "row-gap" }, [
        editToggle,
        editable ? el("button", {
          className: "btn btn-danger-outline btn-xs",
          type: "button",
          textContent: "Remove",
          onclick: () => {
            caseEditors[idx].removed = true;
            itemCard.remove();
          },
        }) : null,
      ]),
    ]));
    if (tc.description) itemCard.appendChild(el("p", { className: "tc-desc", textContent: tc.description }));

    // Friendly fixture & expectation previews
    for (const fx of tc.fixtures || []) {
      itemCard.appendChild(renderMiniRows(fx.rows, `Fixture: ${fx.table}`));
    }
    const asrt = tc.assertion || {};
    if (asrt.kind === "rows_match") {
      itemCard.appendChild(renderMiniRows(asrt.expected_rows || [], "Expected rows"));
    } else if (asrt.kind === "row_count") {
      itemCard.appendChild(el("div", { className: "muted-xs mono", textContent: `Expected row count: ${asrt.expected_count}` }));
    } else if (asrt.kind === "state_diff") {
      itemCard.appendChild(renderMiniRows(asrt.expected_table_rows || [], `Expected state: ${asrt.target_table || "table"}`));
      if (asrt.unchanged_tables?.length) {
        itemCard.appendChild(el("div", { className: "muted-xs mono", textContent: `Must stay unchanged: ${asrt.unchanged_tables.join(", ")}` }));
      }
    }
    if (verdict && !verdict.passed && verdict.diff_summary?.length) {
      itemCard.appendChild(el("div", { className: "callout err mono", textContent: verdict.diff_summary.join(" | ") }));
    }
    itemCard.appendChild(jsonEditor);
    gate1Body.appendChild(itemCard);
  }

  const collectCases = () => caseEditors.filter((x) => !x.removed).map((x) => JSON.parse(x.editor.value));

  const gate1Foot = editable ? el("div", { className: "step-card-foot" }, [
    el("div", { className: "row-gap" }, [
      el("button", {
        className: "btn btn-quiet btn-sm",
        type: "button",
        textContent: "+ Add case",
        onclick: () => {
          const tbl = run.test_suite?.tables_used?.[0] || state.schema?.tables?.[0]?.name || "orders";
          const blank = {
            id: `tc_custom_${Date.now().toString().slice(-4)}`,
            name: "Custom edge case",
            description: "",
            case_type: "edge_case",
            fixtures: [{ table: tbl, rows: [] }],
            assertion: { kind: "rows_match", expected_rows: [] },
          };
          const ed = el("textarea", { className: "tc-json", rows: "8" });
          ed.value = JSON.stringify(blank, null, 2);
          const entry = { editor: ed, removed: false };
          caseEditors.push(entry);
          const box = el("div", { className: "tc-item" }, [
            el("div", { className: "tc-head" }, [
              el("span", { className: "tc-title", textContent: "Custom edge case" }),
              el("button", { className: "btn btn-danger-outline btn-xs", type: "button", textContent: "Remove", onclick: () => { entry.removed = true; box.remove(); } }),
            ]),
            ed,
          ]);
          gate1Body.appendChild(box);
        },
      }),
      el("button", {
        className: "btn btn-quiet btn-sm",
        type: "button",
        textContent: "Save edits",
        onclick: () => saveRunTests(run.run_id, collectCases),
      }),
    ]),
    el("button", {
      className: "btn btn-primary btn-sm",
      type: "button",
      textContent: "Approve tests & verify SQL",
      onclick: () => approveAndVerifyRun(run.run_id, collectCases),
    }),
  ]) : null;

  wrapper.appendChild(el("div", { className: "step-card" }, [
    el("div", { className: "step-card-head" }, [
      el("span", { className: "step-index " + (gate1Done ? "done" : ""), textContent: "1" }),
      el("span", { className: "step-card-title", textContent: "Test specification (Gate 1)" }),
      run.approved_suite_hash
        ? el("span", { className: "meta-chip ok", textContent: `locked ${run.approved_suite_hash.slice(0, 8)}` })
        : el("span", { className: "meta-chip warn", textContent: "awaiting review" }),
    ]),
    gate1Body,
    gate1Foot,
  ]));

  // Step 2: SQL & Sandbox Verification
  if (run.candidate_sql || run.guardrail_violations?.length || run.sandbox_report || run.state === "tests_approved") {
    const verifyBody = el("div", { className: "step-card-body" });
    if (run.candidate_sql) {
      verifyBody.appendChild(buildSqlBlock(run.candidate_sql, `${run.operation || "SQL"} · sha256:${(run.canonical_sql_hash || "").slice(0, 12)}`));
    }
    if (run.explanation) verifyBody.appendChild(el("div", { className: "muted-sm", textContent: run.explanation }));
    if (run.guardrail_violations?.length) {
      verifyBody.appendChild(el("div", { className: "callout err", textContent: `Blocked by AST Guard: ${run.guardrail_violations.join(" | ")}` }));
    }
    for (const w of [...(run.guardrail_warnings || []), ...(run.sandbox_report?.warnings || [])]) {
      verifyBody.appendChild(el("div", { className: "callout warn", textContent: w }));
    }
    if (run.clarification_question) {
      verifyBody.appendChild(el("div", { className: "callout", textContent: run.clarification_question }));
    }
    if (run.sandbox_report) {
      const rep = run.sandbox_report;
      verifyBody.appendChild(el("div", { className: "row-gap" }, [
        el("span", { className: `meta-chip ${rep.all_passed ? "ok" : "err"}`, textContent: `${rep.passed_count}/${rep.case_results.length} sandbox checks passed` }),
        el("span", { className: `meta-chip ${rep.parity_mode === "postgres_native" ? "ok" : "warn"}`, textContent: rep.parity_mode }),
        run.attempts > 1 ? el("span", { className: "meta-chip", textContent: `${run.attempts} attempts (self-corrected)` }) : null,
      ]));
    }

    const canReverify = ["tests_approved", "sandbox_failed", "expired"].includes(run.state);
    wrapper.appendChild(el("div", { className: "step-card" }, [
      el("div", { className: "step-card-head" }, [
        el("span", { className: "step-index " + (run.sandbox_report?.all_passed ? "done" : ""), textContent: "2" }),
        el("span", { className: "step-card-title", textContent: "Generated SQL & sandbox verification" }),
        canReverify ? el("button", { className: "btn btn-primary btn-xs", type: "button", textContent: run.attempts ? "Re-verify" : "Verify now", onclick: () => verifyExistingRun(run.run_id) }) : null,
      ]),
      verifyBody,
    ]));
  }

  // Step 3: Gate 2 Apply / Executed Summary
  if (["awaiting_main_approval", "executed_on_main", "rejected", "expired"].includes(run.state)) {
    const token = state.approvalTokens[run.run_id];
    const ttlChip = el("span", { className: "meta-chip", textContent: run.state });
    const gate2Body = el("div", { className: "step-card-body" });

    if (run.explain_plan) {
      const ep = run.explain_plan;
      gate2Body.appendChild(el("div", {
        className: "callout mono",
        textContent: `EXPLAIN · ${ep.node_type || "Plan"} · est_rows=${ep.plan_rows ?? "?"} · est_cost=${ep.total_cost ?? "?"}` + (ep.warnings?.length ? ` · ${ep.warnings.join("; ")}` : ""),
      }));
    }
    if (run.write_preview) {
      gate2Body.appendChild(el("div", {
        className: "callout warn",
        textContent: `Write preview (${run.write_preview.preview_mode}): ~${run.write_preview.estimated_affected_rows ?? "?"} row(s) affected`,
      }));
    }

    let applyBtn = null;
    let gate2Foot = null;
    if (run.state === "awaiting_main_approval") {
      applyBtn = el("button", {
        className: "btn btn-ok btn-sm",
        type: "button",
        disabled: !token,
        textContent: token ? "Apply to main DB" : "Re-verify for token",
        onclick: () => applyRun(run.run_id),
      });
      if (run.approval_expires_at && token) {
        attachTtlChip(ttlChip, run.run_id, run.approval_expires_at, applyBtn);
      }
      gate2Foot = el("div", { className: "step-card-foot" }, [
        el("span", { className: "muted-xs", textContent: "Executes the exact SHA-256-locked SQL on the live database." }),
        el("div", { className: "row-gap" }, [
          el("button", { className: "btn btn-danger-outline btn-sm", type: "button", textContent: "Reject", onclick: () => rejectRun(run.run_id) }),
          applyBtn,
        ]),
      ]);
    } else if (run.state === "executed_on_main" && run.main_result) {
      ttlChip.className = "meta-chip ok";
      ttlChip.textContent = "executed";
      gate2Body.appendChild(el("div", { className: "callout ok" }, [
        document.createTextNode(`Executed in ${run.main_result.duration_ms} ms · ${run.main_result.row_count} row(s). `),
      ]));
      gate2Foot = el("div", { className: "step-card-foot" }, [
        el("span", { className: "muted-xs mono", textContent: `${run.main_result.row_count} row(s) · ${run.main_result.duration_ms} ms` }),
        el("button", {
          className: "btn btn-quiet btn-sm",
          type: "button",
          textContent: "Inspect results →",
          onclick: () => setResults({ ...run.main_result, sql: run.candidate_sql, title: run.prompt }),
        }),
      ]);
    } else {
      ttlChip.className = "meta-chip err";
      ttlChip.textContent = run.state;
    }

    wrapper.appendChild(el("div", { className: "step-card" }, [
      el("div", { className: "step-card-head" }, [
        el("span", { className: "step-index " + (run.state === "executed_on_main" ? "done" : ""), textContent: "3" }),
        el("span", { className: "step-card-title", textContent: "Main database execution (Gate 2)" }),
        ttlChip,
      ]),
      gate2Body,
      gate2Foot,
    ]));
  }

  return wrapper;
}

function renderChat() {
  const thread = $("chat-thread");
  thread.replaceChildren();

  if (!state.messages.length) {
    const starters = buildStarterPrompts();
    thread.appendChild(el("div", { className: "chat-empty" }, [
      el("h2", { textContent: "Ask your database anything" }),
      el("p", { textContent: "Sandbox TDD drafts synthetic test cases for approval before running SQL against your main database. Results appear in the inspector on the right." }),
      el("div", { className: "starter-grid" }, starters.map((q) =>
        el("button", {
          type: "button",
          className: "starter-btn",
          textContent: q,
          onclick: () => {
            $("composer-input").value = q;
            autoResizeComposer();
            $("composer-input").focus();
          },
        })
      )),
    ]));
    return;
  }

  for (const msg of state.messages) {
    if (msg.kind === "user") {
      thread.appendChild(el("div", { className: "msg-user" }, [
        el("div", { className: "msg-user-bubble", textContent: msg.text }),
      ]));
    } else if (msg.kind === "loading") {
      thread.appendChild(el("div", { className: "msg-assistant" }, [
        el("div", { className: "thinking-row" }, [
          el("span", { className: "spinner" }),
          el("span", { textContent: msg.text }),
        ]),
      ]));
    } else if (msg.kind === "error") {
      thread.appendChild(el("div", { className: "msg-assistant" }, [
        el("div", { className: "callout err", textContent: msg.text }),
      ]));
    } else if (msg.kind === "run") {
      thread.appendChild(renderRunMessage(msg.run));
    } else if (msg.kind === "quick") {
      const q = msg.data;
      const body = el("div", { className: "step-card-body" });
      if (q.sql) body.appendChild(buildSqlBlock(q.sql, `${q.operation || "SELECT"} · quick read`));
      if (q.explanation) body.appendChild(el("div", { className: "muted-sm", textContent: q.explanation }));
      if (q.violations?.length) body.appendChild(el("div", { className: "callout err", textContent: `Blocked: ${q.violations.join(" | ")}` }));
      if (q.clarification_question) body.appendChild(el("div", { className: "callout", textContent: q.clarification_question }));
      const foot = q.result ? el("div", { className: "step-card-foot" }, [
        el("span", { className: "muted-xs mono", textContent: `${q.result.row_count} row(s) · ${q.result.duration_ms} ms` }),
        el("button", {
          className: "btn btn-quiet btn-sm",
          type: "button",
          textContent: "Inspect results →",
          onclick: () => setResults({ ...q.result, sql: q.sql, title: msg.prompt }),
        }),
      ]) : null;
      thread.appendChild(el("div", { className: "msg-assistant" }, [
        el("div", { className: "msg-label" }, [
          el("span", { textContent: "Harness" }),
          el("span", { className: `meta-chip ${q.status === "executed" ? "ok" : q.status === "blocked" ? "err" : ""}`, textContent: q.status }),
        ]),
        el("div", { className: "step-card" }, [body, foot]),
      ]));
    }
  }

  const sc = $("chat-scroll");
  sc.scrollTop = sc.scrollHeight;
}

// Actions
async function refreshRunsList() {
  if (!state.connectionId) return;
  try {
    const data = await apiFetch(`/api/connections/${state.connectionId}/runs`);
    state.runs = data.runs || [];
    renderRail();
  } catch { /* ignore */ }
}

async function openRunInChat(runId) {
  try {
    const run = await apiFetch(`/api/connections/${state.connectionId}/runs/${runId}`);
    state.activeRunId = run.run_id;
    state.messages = [
      { id: `u_${run.run_id}`, kind: "user", text: run.prompt },
      { id: `r_${run.run_id}`, kind: "run", run },
    ];
    renderRail();
    renderChat();
    if (run.main_result) {
      setResults({ ...run.main_result, sql: run.candidate_sql, title: run.prompt });
    }
  } catch (err) {
    toast(err.message, "err");
  }
}

function replaceRunInMessages(updatedRun) {
  const idx = state.messages.findIndex((m) => m.kind === "run" && m.run.run_id === updatedRun.run_id);
  if (idx >= 0) state.messages[idx].run = updatedRun;
  else state.messages.push({ id: `r_${updatedRun.run_id}`, kind: "run", run: updatedRun });
  const rIdx = state.runs.findIndex((r) => r.run_id === updatedRun.run_id);
  if (rIdx >= 0) state.runs[rIdx] = updatedRun;
  else state.runs.unshift(updatedRun);
  renderRail();
  renderChat();
}

async function saveRunTests(runId, collectCases) {
  try {
    const cases = collectCases();
    const updated = await apiFetch(`/api/connections/${state.connectionId}/runs/${runId}/tests`, {
      method: "PATCH",
      body: JSON.stringify({ cases }),
    });
    delete state.approvalTokens[runId];
    replaceRunInMessages(updated);
    toast("Test cases saved", "ok");
  } catch (err) {
    toast(`Could not save tests: ${err.message}`, "err");
  }
}

async function approveAndVerifyRun(runId, collectCases) {
  try {
    const cases = collectCases();
    await apiFetch(`/api/connections/${state.connectionId}/runs/${runId}/tests`, {
      method: "PATCH",
      body: JSON.stringify({ cases }),
    });
    const approved = await apiFetch(`/api/connections/${state.connectionId}/runs/${runId}/tests/approve`, {
      method: "POST",
    });
    replaceRunInMessages(approved);
    await verifyExistingRun(runId);
  } catch (err) {
    toast(err.message, "err");
  }
}

async function verifyExistingRun(runId) {
  const loadingId = `load_${Date.now()}`;
  state.messages.push({ id: loadingId, kind: "loading", text: "Generating SQL and verifying in isolated sandbox…" });
  renderChat();
  try {
    const verified = await apiFetch(`/api/connections/${state.connectionId}/runs/${runId}/verify`, {
      method: "POST",
    });
    if (verified.approval_token) state.approvalTokens[runId] = verified.approval_token;
    state.messages = state.messages.filter((m) => m.id !== loadingId);
    replaceRunInMessages(verified);
    if (verified.state === "awaiting_main_approval") {
      toast("Sandbox passed — ready to apply to main DB", "ok");
    } else if (verified.state === "blocked") {
      toast("Blocked by AST guardrails", "err");
    } else if (verified.state === "sandbox_failed") {
      toast("Sandbox verification failed — review diffs", "err");
    }
  } catch (err) {
    state.messages = state.messages.filter((m) => m.id !== loadingId);
    renderChat();
    toast(err.message, "err");
  }
}

async function applyRun(runId) {
  const token = state.approvalTokens[runId];
  if (!token) return;
  try {
    const applied = await apiFetch(`/api/connections/${state.connectionId}/runs/${runId}/apply`, {
      method: "POST",
      body: JSON.stringify({ approval_token: token }),
    });
    delete state.approvalTokens[runId];
    clearRunTimer(runId);
    replaceRunInMessages(applied);
    if (applied.main_result) {
      setResults({ ...applied.main_result, sql: applied.candidate_sql, title: applied.prompt });
    }
    toast("Executed on main database", "ok");
  } catch (err) {
    toast(err.message, "err");
  }
}

async function rejectRun(runId) {
  try {
    const res = await apiFetch(`/api/connections/${state.connectionId}/runs/${runId}/reject`, { method: "POST" });
    delete state.approvalTokens[runId];
    clearRunTimer(runId);
    replaceRunInMessages(res);
    toast("Run rejected", "info");
  } catch (err) {
    toast(err.message, "err");
  }
}

async function handleSendPrompt(rawPrompt) {
  const prompt = rawPrompt.trim();
  if (!prompt || state.busy || !state.connectionId) return;
  state.busy = true;
  $("btn-send").disabled = true;

  const loadingId = `load_${Date.now()}`;
  state.messages.push({ id: `u_${Date.now()}`, kind: "user", text: prompt });
  state.messages.push({
    id: loadingId,
    kind: "loading",
    text: state.composerMode === "sandbox" ? "Drafting synthetic test cases…" : "Generating read-only SQL…",
  });
  renderChat();

  try {
    if (state.composerMode === "sandbox") {
      const run = await apiFetch(`/api/connections/${state.connectionId}/runs`, {
        method: "POST",
        body: JSON.stringify({ prompt }),
      });
      state.activeRunId = run.run_id;
      state.messages = state.messages.filter((m) => m.id !== loadingId);
      replaceRunInMessages(run);
    } else {
      const dryRun = $("quick-dry-run").checked;
      const res = await apiFetch(`/api/connections/${state.connectionId}/query`, {
        method: "POST",
        body: JSON.stringify({ prompt, dry_run: dryRun }),
      });
      state.messages = state.messages.filter((m) => m.id !== loadingId);
      state.messages.push({ id: `q_${Date.now()}`, kind: "quick", data: res, prompt });
      renderChat();
      if (res.result) {
        setResults({ ...res.result, sql: res.sql, title: prompt });
      }
    }
  } catch (err) {
    state.messages = state.messages.filter((m) => m.id !== loadingId);
    state.messages.push({ id: `e_${Date.now()}`, kind: "error", text: err.message });
    renderChat();
    toast(err.message, "err");
  } finally {
    state.busy = false;
    $("btn-send").disabled = false;
    $("composer-input").focus();
  }
}

async function enterWorkspace(connRes) {
  state.connectionId = connRes.connection_id;
  state.policy = connRes.policy;
  state.messages = [];
  state.activeRunId = null;
  state.results = null;
  state.liveDb.table = null;
  $("db-url-input").value = "";
  $("badge-conn").textContent = connRes.dsn_preview;
  $("header-conn").title = connRes.dsn_preview;
  updateBadges();

  const schema = await apiFetch(`/api/connections/${state.connectionId}/schema`);
  state.schema = schema;
  populateLiveDbSelect();
  renderSchemaTab();
  renderRail();
  renderResults();
  renderChat();

  $("connect-view").classList.add("hidden");
  $("workspace-view").classList.remove("hidden");
  await refreshRunsList();
  // Preload first table in Live DB so right side feels instantly alive
  if (schema.tables?.length) {
    switchInspectorTab("livedb");
    loadLiveTable(schema.tables[0].name, true);
  }
}

async function refreshSchema(force = false) {
  if (!state.connectionId) return;
  const suffix = force ? "?refresh=true" : "";
  state.schema = await apiFetch(`/api/connections/${state.connectionId}/schema${suffix}`);
  populateLiveDbSelect();
  renderSchemaTab();
  renderRail();
  if (force) toast("Schema refreshed", "ok");
}

function autoResizeComposer() {
  const ta = $("composer-input");
  ta.style.height = "auto";
  ta.style.height = Math.min(ta.scrollHeight, 180) + "px";
}

function openPolicyModal() {
  const p = state.policy;
  if (!p) return;
  $("pol-mode").value = p.mode;
  $("pol-max-rows").value = p.max_rows;
  $("pol-max-affected").value = p.max_affected_rows;
  $("pol-timeout").value = p.statement_timeout_ms;
  $("pol-blocked-tables").value = (p.blocked_tables || []).join(", ");
  $("pol-blocked-cols").value = (p.blocked_columns || []).join(", ");
  $("pol-masked-cols").value = (p.masked_columns || []).join(", ");
  $("pol-allowed-tables").value = (p.allowed_tables || []).join(", ");
  $("pol-version-label").textContent = `version ${p.version}`;
  $("policy-modal").classList.remove("hidden");
}

function splitCsv(text) {
  return text.split(",").map((s) => s.trim()).filter(Boolean);
}

// Resizable Splitter
(function initSplitter() {
  const splitter = $("pane-splitter");
  const inspector = $("inspector-pane");
  const body = $("workbench-body");
  let dragging = false;

  splitter.addEventListener("pointerdown", (e) => {
    dragging = true;
    splitter.classList.add("dragging");
    splitter.setPointerCapture(e.pointerId);
  });
  splitter.addEventListener("pointermove", (e) => {
    if (!dragging) return;
    const rect = body.getBoundingClientRect();
    const rightWidth = rect.right - e.clientX;
    const pct = Math.max(26, Math.min(68, (rightWidth / rect.width) * 100));
    inspector.style.width = `${pct}%`;
  });
  const end = () => {
    dragging = false;
    splitter.classList.remove("dragging");
  };
  splitter.addEventListener("pointerup", end);
  splitter.addEventListener("pointercancel", end);
})();

// Event Bindings
$("btn-theme-connect").addEventListener("click", toggleTheme);
$("btn-theme-work").addEventListener("click", toggleTheme);
$("btn-toggle-rail").addEventListener("click", () => $("left-rail").classList.toggle("collapsed"));
$("btn-toggle-inspector").addEventListener("click", () => {
  $("inspector-pane").classList.toggle("collapsed");
  $("pane-splitter").classList.toggle("collapsed");
});

$("btn-toggle-dsn").addEventListener("click", () => {
  const inp = $("db-url-input");
  const isPwd = inp.type === "password";
  inp.type = isPwd ? "text" : "password";
  $("btn-toggle-dsn").textContent = isPwd ? "Hide" : "Show";
});

$("connect-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btn-connect");
  btn.disabled = true;
  try {
    const res = await apiFetch("/api/connections", {
      method: "POST",
      body: JSON.stringify({
        db_url: $("db-url-input").value.trim(),
        sslmode: $("sslmode-select").value,
        policy: { mode: $("policy-mode-select").value },
      }),
    });
    await enterWorkspace(res);
  } catch (err) {
    toast(`Connection failed: ${err.message}`, "err");
  } finally {
    btn.disabled = false;
  }
});

$("btn-connect-default").addEventListener("click", async () => {
  const btn = $("btn-connect-default");
  btn.disabled = true;
  try {
    const res = await apiFetch("/api/connections/default", {
      method: "POST",
      body: JSON.stringify({
        sslmode: $("sslmode-select").value,
        policy: { mode: $("policy-mode-select").value },
      }),
    });
    await enterWorkspace(res);
  } catch (err) {
    toast(`Connection failed: ${err.message}`, "err");
  } finally {
    btn.disabled = false;
  }
});

$("btn-disconnect").addEventListener("click", async () => {
  if (!state.connectionId) return;
  Object.keys(state.ttlTimers).forEach(clearRunTimer);
  try { await apiFetch(`/api/connections/${state.connectionId}`, { method: "DELETE" }); } catch { /* ignore */ }
  state.connectionId = null;
  state.policy = null;
  state.schema = null;
  state.runs = [];
  state.messages = [];
  state.approvalTokens = {};
  state.results = null;
  state.liveDb.table = null;
  $("workspace-view").classList.add("hidden");
  $("connect-view").classList.remove("hidden");
  toast("Disconnected and session wiped", "ok");
});

$("btn-new-chat").addEventListener("click", () => {
  state.activeRunId = null;
  state.messages = [];
  renderRail();
  renderChat();
  $("composer-input").focus();
});

$("btn-refresh-schema").addEventListener("click", () => refreshSchema(true).catch((e) => toast(e.message, "err")));
$("btn-schema-refresh").addEventListener("click", () => refreshSchema(true).catch((e) => toast(e.message, "err")));
$("schema-search").addEventListener("input", renderSchemaTab);

document.querySelectorAll(".itab").forEach((b) => {
  b.addEventListener("click", () => switchInspectorTab(b.getAttribute("data-itab")));
});

document.querySelectorAll(".mode-seg").forEach((b) => {
  b.addEventListener("click", () => {
    state.composerMode = b.getAttribute("data-mode");
    document.querySelectorAll(".mode-seg").forEach((x) => x.classList.toggle("active", x === b));
    $("quick-dry-wrap").classList.toggle("hidden", state.composerMode !== "quick");
  });
});

$("composer-input").addEventListener("input", autoResizeComposer);
$("composer-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    const val = $("composer-input").value;
    if (val.trim()) {
      $("composer-input").value = "";
      autoResizeComposer();
      handleSendPrompt(val);
    }
  }
});

$("composer-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const val = $("composer-input").value;
  if (val.trim()) {
    $("composer-input").value = "";
    autoResizeComposer();
    handleSendPrompt(val);
  }
});

// Results toolbar
$("results-filter").addEventListener("input", (e) => {
  state.resultsFilter = e.target.value;
  renderResults();
});
$("btn-results-sql").addEventListener("click", () => $("results-sql-drawer").classList.toggle("hidden"));
$("btn-results-csv").addEventListener("click", () => {
  if (state.results?.columns?.length) downloadCsv(state.results.columns, state.results.rows, "query_results.csv");
});
$("btn-results-copy-json").addEventListener("click", () => {
  if (!state.results?.columns?.length) return;
  const objs = state.results.rows.map((r) => Object.fromEntries(state.results.columns.map((c, i) => [c, r[i]])));
  navigator.clipboard?.writeText(JSON.stringify(objs, null, 2));
  toast("Results JSON copied", "ok");
});

// Live DB toolbar
$("livedb-table-select").addEventListener("change", (e) => loadLiveTable(e.target.value, true));
$("btn-livedb-refresh").addEventListener("click", () => loadLiveTable(state.liveDb.table, false));
$("livedb-limit").addEventListener("change", (e) => {
  state.liveDb.limit = Number(e.target.value);
  state.liveDb.offset = 0;
  loadLiveTable(state.liveDb.table, false);
});
$("btn-livedb-prev").addEventListener("click", () => {
  state.liveDb.offset = Math.max(0, state.liveDb.offset - state.liveDb.limit);
  loadLiveTable(state.liveDb.table, false);
});
$("btn-livedb-next").addEventListener("click", () => {
  state.liveDb.offset += state.liveDb.limit;
  loadLiveTable(state.liveDb.table, false);
});
$("btn-livedb-csv").addEventListener("click", () => {
  if (state.liveDb.columns.length) downloadCsv(state.liveDb.columns, state.liveDb.rows, `${state.liveDb.table || "table"}.csv`);
});
$("btn-close-row-detail").addEventListener("click", () => {
  state.liveDb.selectedRow = null;
  $("row-detail-drawer").classList.add("hidden");
  renderLiveDb();
});

// Audit toolbar
$("btn-audit-refresh").addEventListener("click", () => loadAudit().catch((e) => toast(e.message, "err")));

// Policy Modal
$("btn-open-policy").addEventListener("click", openPolicyModal);
$("btn-close-policy").addEventListener("click", () => $("policy-modal").classList.add("hidden"));
$("btn-cancel-policy").addEventListener("click", () => $("policy-modal").classList.add("hidden"));
$("policy-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const allowedText = $("pol-allowed-tables").value.trim();
    state.policy = await apiFetch(`/api/connections/${state.connectionId}/policy`, {
      method: "PATCH",
      body: JSON.stringify({
        mode: $("pol-mode").value,
        max_rows: Number($("pol-max-rows").value),
        max_affected_rows: Number($("pol-max-affected").value),
        statement_timeout_ms: Number($("pol-timeout").value),
        blocked_tables: splitCsv($("pol-blocked-tables").value),
        blocked_columns: splitCsv($("pol-blocked-cols").value),
        masked_columns: splitCsv($("pol-masked-cols").value),
        allowed_tables: allowedText ? splitCsv(allowedText) : null,
        clear_allowed_tables: !allowedText,
      }),
    });
    updateBadges();
    $("policy-modal").classList.add("hidden");
    toast(`Policy updated (v${state.policy.version})`, "ok");
    if (state.inspectorTab === "livedb" && state.liveDb.table) loadLiveTable(state.liveDb.table, false);
  } catch (err) {
    toast(err.message, "err");
  }
});

loadHealthAndTools();
