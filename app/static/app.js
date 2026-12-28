// NL-to-SQL Harness single-origin UI (zero build step, XSS-safe DOM rendering)

const state = {
  connectionId: null,
  policy: null,
  schema: null,
  currentRun: null,
  approvalToken: null,
  ttlTimer: null,
};

const $ = (id) => document.getElementById(id);

function showAlert(message, kind = "info") {
  const box = $("global-alert");
  box.className = "alert" + (kind === "error" ? " alert-error" : kind === "ok" ? " alert-ok" : "");
  $("global-alert-text").textContent = message;
}

function clearAlert() {
  $("global-alert").classList.add("hidden");
}

async function apiFetch(url, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  const resp = await fetch(url, { credentials: "same-origin", ...options, headers });
  let data = null;
  try {
    data = await resp.json();
  } catch {
    data = null;
  }
  if (!resp.ok) {
    const detail = data?.detail
      ? typeof data.detail === "string"
        ? data.detail
        : JSON.stringify(data.detail)
      : `HTTP ${resp.status}`;
    throw new Error(detail);
  }
  return data;
}

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "className") node.className = v;
    else if (k === "textContent") node.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v !== undefined && v !== null) node.setAttribute(k, String(v));
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function updateHeaderBadges(health = null) {
  if (health) {
    $("badge-llm").textContent = `LLM: ${health.llm_provider}`;
    const sbx = $("badge-sandbox");
    sbx.textContent = `Sandbox: ${health.sandbox_engine}`;
    sbx.className = "pill " + (health.sandbox_parity_mode === "postgres_native" ? "pill-ok" : "pill-warn");
  }
  const connected = Boolean(state.connectionId);
  $("badge-policy").classList.toggle("hidden", !connected);
  $("badge-conn").classList.toggle("hidden", !connected);
  $("btn-open-policy").classList.toggle("hidden", !connected);
  $("btn-disconnect").classList.toggle("hidden", !connected);
  if (connected && state.policy) {
    const bp = $("badge-policy");
    bp.textContent = `${state.policy.mode} (v${state.policy.version})`;
    bp.className = "pill " + (state.policy.mode === "safe_write" ? "pill-warn" : "pill-ok");
  }
}

function renderSchemaTree() {
  const filter = ($("schema-search").value || "").trim().toLowerCase();
  const container = $("schema-tree");
  container.replaceChildren();
  const tables = state.schema?.tables || [];
  if (!tables.length) {
    container.appendChild(el("div", { className: "muted small", textContent: "No tables found." }));
    return;
  }

  for (const table of tables) {
    const colMatches = table.columns.filter((c) => c.name.toLowerCase().includes(filter));
    const tableMatches = !filter || table.name.toLowerCase().includes(filter) || colMatches.length > 0;
    if (!tableMatches) continue;

    const colsDiv = el("div", { className: "schema-cols" });
    for (const col of filter && !table.name.toLowerCase().includes(filter) ? colMatches : table.columns) {
      const badge = col.is_primary_key ? "PK " : "";
      colsDiv.appendChild(
        el("div", { className: "schema-col" }, [
          el("span", { className: "schema-col-name", textContent: `${badge}${col.name}` }),
          el("span", { textContent: col.data_type }),
        ])
      );
    }
    const card = el("div", { className: "schema-table" }, [
      el(
        "div",
        {
          className: "schema-table-head",
          onclick: () => colsDiv.classList.toggle("hidden"),
        },
        [
          el("span", { textContent: table.name }),
          el("span", { className: "muted small mono", textContent: `${table.columns.length} cols` }),
        ]
      ),
      colsDiv,
    ]);
    container.appendChild(card);
  }
}

async function loadHealthAndTools() {
  try {
    const [health, toolsData] = await Promise.all([apiFetch("/api/health"), apiFetch("/api/tools")]);
    updateHeaderBadges(health);
    const hasDefault = Boolean(health.has_default_database);
    $("default-db-box").classList.toggle("hidden", !hasDefault);
    $("connect-or-divider").classList.toggle("hidden", !hasDefault);
    if (hasDefault && health.default_database_preview) {
      $("default-db-hint").textContent = health.default_database_preview;
    }
    const tl = $("tools-list");
    tl.replaceChildren();
    for (const t of toolsData.tools || []) {
      tl.appendChild(el("span", { className: "pill", title: t.description, textContent: t.name }));
    }
  } catch (err) {
    showAlert(`Could not load server status: ${err.message}`, "error");
  }
}

async function refreshSchema(force = false) {
  if (!state.connectionId) return;
  const suffix = force ? "?refresh=true" : "";
  state.schema = await apiFetch(`/api/connections/${state.connectionId}/schema${suffix}`);
  renderSchemaTree();
}

function updateStepper(runState) {
  const steps = document.querySelectorAll("#stepper .step");
  let active = 1;
  let doneUpTo = 0;
  if (!runState) active = 1;
  else if (runState === "draft_tests") { active = 2; doneUpTo = 1; }
  else if (["tests_approved", "generating_sql", "sandbox_running", "sandbox_failed", "blocked"].includes(runState)) {
    active = 3; doneUpTo = 2;
  } else if (["awaiting_main_approval", "rejected", "expired"].includes(runState)) {
    active = 4; doneUpTo = 3;
  } else if (runState === "executed_on_main") {
    active = 4; doneUpTo = 4;
  }
  steps.forEach((node) => {
    const n = Number(node.getAttribute("data-step"));
    node.classList.toggle("active", n === active);
    node.classList.toggle("done", n <= doneUpTo);
  });
}

function buildDataTable(columns, rows, options = {}) {
  const wrap = el("div", { className: "table-wrap" });
  if (!columns || columns.length === 0) {
    return el("div", { className: "muted small", textContent: options.emptyText || "No rows returned." });
  }
  const thead = el("thead", {}, [
    el("tr", {}, columns.map((c) => el("th", { textContent: c }))),
  ]);
  const tbody = el("tbody");
  for (const row of rows) {
    tbody.appendChild(
      el(
        "tr",
        {},
        columns.map((c, idx) => {
          const val = Array.isArray(row) ? row[idx] : row?.[c];
          const text = val === null || val === undefined ? "NULL" : typeof val === "object" ? JSON.stringify(val) : String(val);
          return el("td", { textContent: text });
        })
      )
    );
  }
  wrap.appendChild(el("table", { className: "data-table" }, [thead, tbody]));
  return wrap;
}

function downloadCsv(columns, rows, filename = "nl2sql_results.csv") {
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
  const link = el("a", { href: URL.createObjectURL(blob), download: filename });
  document.body.appendChild(link);
  link.click();
  link.remove();
}

function renderResultsBlock(container, result) {
  container.replaceChildren();
  const head = el("div", { className: "row-between wrap gap-sm" }, [
    el("div", { className: "row gap-sm wrap" }, [
      el("span", { className: "pill pill-ok", textContent: `${result.row_count} row(s)` }),
      el("span", { className: "pill", textContent: `${result.duration_ms} ms` }),
      result.truncated ? el("span", { className: "pill pill-warn", textContent: "truncated" }) : null,
      result.masked_columns?.length
        ? el("span", { className: "pill pill-warn", textContent: `masked: ${result.masked_columns.join(", ")}` })
        : null,
    ]),
    result.columns?.length
      ? el("button", {
          className: "btn btn-ghost btn-xs",
          type: "button",
          textContent: "Export CSV",
          onclick: () => downloadCsv(result.columns, result.rows),
        })
      : null,
  ]);
  container.appendChild(head);
  container.appendChild(buildDataTable(result.columns, result.rows, { emptyText: "Statement completed with 0 returned rows." }));
  container.classList.remove("hidden");
}

function stopTtlTimer() {
  if (state.ttlTimer) {
    clearInterval(state.ttlTimer);
    state.ttlTimer = null;
  }
}

function startTtlCountdown(expiresAt) {
  stopTtlTimer();
  const pill = $("approval-ttl-pill");
  const update = () => {
    const remaining = Math.max(0, Math.floor(expiresAt - Date.now() / 1000));
    pill.textContent = remaining > 0 ? `expires in ${remaining}s` : "expired";
    pill.className = "pill " + (remaining > 30 ? "pill-ok" : remaining > 0 ? "pill-warn" : "pill-err");
    if (remaining === 0) {
      $("btn-apply-main").disabled = true;
      stopTtlTimer();
    }
  };
  update();
  state.ttlTimer = setInterval(update, 1000);
}

function collectEditedCasesFromUI() {
  const editors = document.querySelectorAll("#test-cases-list .js-case-json");
  const cases = [];
  for (const ed of editors) {
    cases.push(JSON.parse(ed.value));
  }
  return cases;
}

function renderRun() {
  const run = state.currentRun;
  if (!run) {
    updateStepper(null);
    $("run-state-pill").textContent = "new";
    $("tests-card").classList.add("hidden");
    $("verify-card").classList.add("hidden");
    $("apply-card").classList.add("hidden");
    return;
  }

  updateStepper(run.state);
  const statePill = $("run-state-pill");
  statePill.textContent = run.state;
  statePill.className =
    "pill " +
    (["executed_on_main", "tests_approved", "awaiting_main_approval"].includes(run.state)
      ? "pill-ok"
      : ["blocked", "sandbox_failed", "rejected", "expired"].includes(run.state)
      ? "pill-err"
      : "pill-warn");

  // Step 2: Tests
  $("tests-card").classList.remove("hidden");
  $("suite-hash-pill").textContent = run.approved_suite_hash
    ? `locked: ${run.approved_suite_hash.slice(0, 10)}…`
    : "draft";
  $("suite-hash-pill").className = "pill " + (run.approved_suite_hash ? "pill-ok" : "pill-warn");

  const tw = $("tests-warnings");
  tw.replaceChildren();
  for (const w of [...(run.input_warnings || []), ...(run.test_suite?.notes || [])]) {
    tw.appendChild(el("div", { className: "warn-box", textContent: w }));
  }

  const list = $("test-cases-list");
  list.replaceChildren();
  const editable = ["draft_tests", "sandbox_failed"].includes(run.state);
  for (const [idx, tc] of (run.test_suite?.cases || []).entries()) {
    const editor = el("textarea", {
      className: "json-editor js-case-json",
      rows: "7",
    });
    editor.value = JSON.stringify(tc, null, 2);
    editor.readOnly = !editable;
    const card = el("div", { className: "case-card stack-sm" }, [
      el("div", { className: "row-between" }, [
        el("div", { className: "row gap-sm" }, [
          el("strong", { textContent: tc.name || `Case ${idx + 1}` }),
          el("span", { className: "pill", textContent: tc.case_type || "happy_path" }),
        ]),
        editable
          ? el("button", {
              className: "btn btn-danger btn-xs",
              type: "button",
              textContent: "Remove",
              onclick: () => {
                card.remove();
              },
            })
          : null,
      ]),
      editor,
    ]);
    list.appendChild(card);
  }
  $("btn-add-case").disabled = !editable;
  $("btn-save-tests").disabled = !editable;
  $("btn-approve-tests").disabled = !editable;

  // Step 3: Verify
  const showVerify = !["draft_tests"].includes(run.state) || Boolean(run.candidate_sql);
  $("verify-card").classList.toggle("hidden", !showVerify);
  $("attempts-pill").textContent = `attempts: ${run.attempts || 0}`;
  $("btn-verify-run").disabled = !["tests_approved", "sandbox_failed"].includes(run.state);

  const vout = $("verify-output");
  if (run.candidate_sql || run.guardrail_violations?.length || run.sandbox_report) {
    vout.classList.remove("hidden");
    $("sql-op-pill").textContent = run.operation || "SQL";
    $("sql-hash-label").textContent = run.canonical_sql_hash
      ? `sha256: ${run.canonical_sql_hash.slice(0, 14)}…`
      : "";
    $("candidate-sql").textContent = run.candidate_sql || "(no SQL)";
    $("sql-explanation").textContent = run.explanation || run.clarification_question || "";

    const gbox = $("guardrail-box");
    if (run.guardrail_violations?.length) {
      gbox.textContent = "Guardrail Blocked: " + run.guardrail_violations.join(" | ");
      gbox.classList.remove("hidden");
    } else {
      gbox.classList.add("hidden");
    }

    const sw = $("sandbox-warnings");
    sw.replaceChildren();
    for (const w of [...(run.guardrail_warnings || []), ...(run.sandbox_report?.warnings || [])]) {
      sw.appendChild(el("div", { className: "warn-box", textContent: w }));
    }

    const sc = $("sandbox-scorecard");
    sc.replaceChildren();
    if (run.sandbox_report) {
      const rep = run.sandbox_report;
      sc.appendChild(
        el("div", { className: "row gap-sm wrap" }, [
          el("span", {
            className: "pill " + (rep.all_passed ? "pill-ok" : "pill-err"),
            textContent: `Sandbox: ${rep.passed_count} passed / ${rep.failed_count} failed`,
          }),
          el("span", {
            className: "pill " + (rep.parity_mode === "postgres_native" ? "pill-ok" : "pill-warn"),
            textContent: rep.parity_mode,
          }),
        ])
      );
      for (const cr of rep.case_results || []) {
        sc.appendChild(
          el("div", { className: `case-card ${cr.passed ? "case-pass" : "case-fail"} stack-sm` }, [
            el("div", { className: "row-between" }, [
              el("strong", { textContent: `${cr.passed ? "PASS" : "FAIL"} · ${cr.name}` }),
              el("span", { className: "pill", textContent: `${cr.duration_ms} ms` }),
            ]),
            ...(cr.diff_summary || []).map((line) =>
              el("div", { className: "mono small muted", textContent: line })
            ),
          ])
        );
      }
    }
  } else {
    vout.classList.add("hidden");
  }

  // Step 4: Apply
  const showApply = ["awaiting_main_approval", "executed_on_main", "rejected", "expired"].includes(run.state);
  $("apply-card").classList.toggle("hidden", !showApply);
  if (showApply) {
    if (run.explain_plan) {
      const ep = run.explain_plan;
      $("explain-box").textContent =
        `EXPLAIN Plan: ${ep.node_type || "Plan"} · est_rows=${ep.plan_rows ?? "?"} · est_cost=${ep.total_cost ?? "?"}` +
        (ep.warnings?.length ? ` · Warnings: ${ep.warnings.join("; ")}` : "");
      $("explain-box").classList.remove("hidden");
    } else {
      $("explain-box").classList.add("hidden");
    }

    const wp = $("write-preview-box");
    wp.replaceChildren();
    if (run.write_preview) {
      wp.classList.remove("hidden");
      wp.appendChild(
        el("div", {
          className: "warn-box",
          textContent: `Write preview (${run.write_preview.preview_mode}): estimated affected rows = ${run.write_preview.estimated_affected_rows ?? "?"}`,
        })
      );
      for (const cav of run.write_preview.caveats || []) {
        wp.appendChild(el("div", { className: "muted small", textContent: cav }));
      }
      if (run.write_preview.preview_columns?.length) {
        wp.appendChild(buildDataTable(run.write_preview.preview_columns, run.write_preview.preview_rows));
      }
    } else {
      wp.classList.add("hidden");
    }

    const canApply = run.state === "awaiting_main_approval" && Boolean(state.approvalToken);
    $("gate2-actions").classList.toggle("hidden", run.state !== "awaiting_main_approval");
    $("btn-apply-main").disabled = !canApply;
    if (run.state === "awaiting_main_approval" && run.approval_expires_at) {
      startTtlCountdown(run.approval_expires_at);
    } else {
      stopTtlTimer();
      $("approval-ttl-pill").textContent = run.state;
      $("approval-ttl-pill").className = "pill " + (run.state === "executed_on_main" ? "pill-ok" : "pill-err");
    }

    if (run.main_result) {
      renderResultsBlock($("main-results-container"), run.main_result);
    } else {
      $("main-results-container").classList.add("hidden");
    }
  } else {
    stopTtlTimer();
  }
}

async function loadHistory() {
  if (!state.connectionId) return;
  const data = await apiFetch(`/api/connections/${state.connectionId}/history`);
  const events = data.events || [];
  const cols = ["time", "status", "event_type", "operation", "row_count", "duration_ms", "sql"];
  const rows = events.map((e) => [
    new Date(e.timestamp * 1000).toLocaleTimeString(),
    e.status,
    e.event_type,
    e.operation || "—",
    e.row_count ?? "—",
    e.duration_ms ?? "—",
    (e.sql || "").slice(0, 90),
  ]);
  const container = $("history-container");
  container.replaceChildren(buildDataTable(cols, rows, { emptyText: "No audit events yet." }));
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
  $("pol-version-label").textContent = `version: ${p.version}`;
  $("policy-modal").classList.remove("hidden");
}

function splitCsv(text) {
  return text.split(",").map((s) => s.trim()).filter(Boolean);
}

// Event bindings
$("global-alert-close").addEventListener("click", clearAlert);

$("btn-toggle-dsn").addEventListener("click", () => {
  const inp = $("db-url-input");
  const isPwd = inp.type === "password";
  inp.type = isPwd ? "text" : "password";
  $("btn-toggle-dsn").textContent = isPwd ? "Hide" : "Show";
});

$("connect-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  clearAlert();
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
    state.connectionId = res.connection_id;
    state.policy = res.policy;
    $("db-url-input").value = "";
    $("badge-conn").textContent = res.dsn_preview;
    updateHeaderBadges();
    await refreshSchema(false);
    $("connect-view").classList.add("hidden");
    $("workspace-view").classList.remove("hidden");
    showAlert(`Connected safely (${res.table_count} tables introspected).`, "ok");
  } catch (err) {
    showAlert(`Connection failed: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
  }
});

$("btn-connect-default").addEventListener("click", async () => {
  clearAlert();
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
    state.connectionId = res.connection_id;
    state.policy = res.policy;
    $("db-url-input").value = "";
    $("badge-conn").textContent = res.dsn_preview;
    updateHeaderBadges();
    await refreshSchema(false);
    $("connect-view").classList.add("hidden");
    $("workspace-view").classList.remove("hidden");
    showAlert(`Connected via .env default DB (${res.table_count} tables introspected).`, "ok");
  } catch (err) {
    showAlert(`Connection failed: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
  }
});

$("btn-disconnect").addEventListener("click", async () => {
  if (!state.connectionId) return;
  try {
    await apiFetch(`/api/connections/${state.connectionId}`, { method: "DELETE" });
  } catch {
    // Best-effort cleanup
  }
  stopTtlTimer();
  state.connectionId = null;
  state.policy = null;
  state.schema = null;
  state.currentRun = null;
  state.approvalToken = null;
  updateHeaderBadges();
  renderRun();
  $("workspace-view").classList.add("hidden");
  $("connect-view").classList.remove("hidden");
  showAlert("Disconnected. Ephemeral credentials and caches were wiped.", "ok");
});

$("btn-refresh-schema").addEventListener("click", () => refreshSchema(true).catch((e) => showAlert(e.message, "error")));
$("schema-search").addEventListener("input", renderSchemaTree);

document.querySelectorAll(".tab").forEach((tabBtn) => {
  tabBtn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    tabBtn.classList.add("active");
    const target = tabBtn.getAttribute("data-tab");
    document.querySelectorAll(".tab-pane").forEach((p) => p.classList.add("hidden"));
    $(`pane-${target}`).classList.remove("hidden");
    if (target === "history") {
      loadHistory().catch((e) => showAlert(e.message, "error"));
    }
  });
});

$("intent-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  clearAlert();
  const btn = $("btn-propose-tests");
  btn.disabled = true;
  try {
    state.approvalToken = null;
    state.currentRun = await apiFetch(`/api/connections/${state.connectionId}/runs`, {
      method: "POST",
      body: JSON.stringify({ prompt: $("intent-input").value.trim() }),
    });
    renderRun();
    showAlert("Draft test cases generated. Review/edit them, then approve Gate 1.", "ok");
  } catch (err) {
    showAlert(err.message, "error");
  } finally {
    btn.disabled = false;
  }
});

$("btn-add-case").addEventListener("click", () => {
  const tbl = state.currentRun?.test_suite?.tables_used?.[0] || state.schema?.tables?.[0]?.name || "orders";
  const blank = {
    id: `tc_custom_${Date.now().toString().slice(-4)}`,
    name: "Custom edge case",
    description: "",
    case_type: "edge_case",
    fixtures: [{ table: tbl, rows: [] }],
    assertion: { kind: "rows_match", expected_rows: [] },
  };
  const editor = el("textarea", { className: "json-editor js-case-json", rows: "7" });
  editor.value = JSON.stringify(blank, null, 2);
  const card = el("div", { className: "case-card stack-sm" }, [
    el("div", { className: "row-between" }, [
      el("strong", { textContent: "Custom edge case" }),
      el("button", { className: "btn btn-danger btn-xs", type: "button", textContent: "Remove", onclick: () => card.remove() }),
    ]),
    editor,
  ]);
  $("test-cases-list").appendChild(card);
});

$("btn-save-tests").addEventListener("click", async () => {
  if (!state.currentRun) return;
  try {
    const cases = collectEditedCasesFromUI();
    state.currentRun = await apiFetch(
      `/api/connections/${state.connectionId}/runs/${state.currentRun.run_id}/tests`,
      { method: "PATCH", body: JSON.stringify({ cases }) }
    );
    state.approvalToken = null;
    renderRun();
    showAlert("Test cases saved.", "ok");
  } catch (err) {
    showAlert(`Invalid test case JSON or policy violation: ${err.message}`, "error");
  }
});

$("btn-approve-tests").addEventListener("click", async () => {
  if (!state.currentRun) return;
  clearAlert();
  try {
    // Save any pending edits first before locking Gate 1.
    const cases = collectEditedCasesFromUI();
    await apiFetch(
      `/api/connections/${state.connectionId}/runs/${state.currentRun.run_id}/tests`,
      { method: "PATCH", body: JSON.stringify({ cases }) }
    );
    state.currentRun = await apiFetch(
      `/api/connections/${state.connectionId}/runs/${state.currentRun.run_id}/tests/approve`,
      { method: "POST" }
    );
    renderRun();
    showAlert("Gate 1 approved and test suite hash locked. Ready to generate & verify SQL.", "ok");
  } catch (err) {
    showAlert(err.message, "error");
  }
});

$("btn-verify-run").addEventListener("click", async () => {
  if (!state.currentRun) return;
  clearAlert();
  const btn = $("btn-verify-run");
  btn.disabled = true;
  try {
    const res = await apiFetch(
      `/api/connections/${state.connectionId}/runs/${state.currentRun.run_id}/verify`,
      { method: "POST" }
    );
    state.approvalToken = res.approval_token || null;
    state.currentRun = res;
    renderRun();
    if (res.state === "awaiting_main_approval") {
      showAlert("All sandbox tests passed! Review EXPLAIN/preview and approve Gate 2 to execute.", "ok");
    } else if (res.state === "blocked") {
      showAlert("Candidate SQL was blocked by deterministic AST guardrails.", "error");
    } else if (res.state === "sandbox_failed") {
      showAlert("One or more sandbox test cases failed after retries. Inspect diffs below.", "error");
    }
  } catch (err) {
    showAlert(err.message, "error");
  } finally {
    btn.disabled = false;
  }
});

$("btn-apply-main").addEventListener("click", async () => {
  if (!state.currentRun || !state.approvalToken) return;
  clearAlert();
  const btn = $("btn-apply-main");
  btn.disabled = true;
  try {
    state.currentRun = await apiFetch(
      `/api/connections/${state.connectionId}/runs/${state.currentRun.run_id}/apply`,
      { method: "POST", body: JSON.stringify({ approval_token: state.approvalToken }) }
    );
    state.approvalToken = null;
    renderRun();
    showAlert("Executed successfully on main database.", "ok");
  } catch (err) {
    showAlert(err.message, "error");
  }
});

$("btn-reject-run").addEventListener("click", async () => {
  if (!state.currentRun) return;
  try {
    state.currentRun = await apiFetch(
      `/api/connections/${state.connectionId}/runs/${state.currentRun.run_id}/reject`,
      { method: "POST" }
    );
    state.approvalToken = null;
    renderRun();
    showAlert("Run rejected; approval token invalidated.", "ok");
  } catch (err) {
    showAlert(err.message, "error");
  }
});

$("btn-copy-sql").addEventListener("click", () => {
  navigator.clipboard?.writeText($("candidate-sql").textContent || "");
  showAlert("SQL copied to clipboard.", "ok");
});

$("quick-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  clearAlert();
  const out = $("quick-output");
  out.replaceChildren();
  out.classList.remove("hidden");
  try {
    const res = await apiFetch(`/api/connections/${state.connectionId}/query`, {
      method: "POST",
      body: JSON.stringify({
        prompt: $("quick-input").value.trim(),
        dry_run: $("quick-dry-run").checked,
      }),
    });
    if (res.sql) {
      out.appendChild(
        el("div", { className: "sql-box" }, [
          el("div", { className: "sql-box-head" }, [el("span", { className: "pill", textContent: res.status })]),
          el("pre", { className: "sql-code", textContent: res.sql }),
        ])
      );
    }
    if (res.violations?.length) {
      out.appendChild(el("div", { className: "error-box", textContent: "Blocked: " + res.violations.join(" | ") }));
    }
    if (res.explanation) {
      out.appendChild(el("div", { className: "muted small", textContent: res.explanation }));
    }
    if (res.result) {
      const box = el("div", { className: "stack-sm" });
      renderResultsBlock(box, res.result);
      out.appendChild(box);
    }
  } catch (err) {
    showAlert(err.message, "error");
  }
});

$("btn-refresh-history").addEventListener("click", () => loadHistory().catch((e) => showAlert(e.message, "error")));
$("btn-open-policy").addEventListener("click", openPolicyModal);
$("btn-close-policy").addEventListener("click", () => $("policy-modal").classList.add("hidden"));

$("policy-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const allowedText = $("pol-allowed-tables").value.trim();
    const body = {
      mode: $("pol-mode").value,
      max_rows: Number($("pol-max-rows").value),
      max_affected_rows: Number($("pol-max-affected").value),
      statement_timeout_ms: Number($("pol-timeout").value),
      blocked_tables: splitCsv($("pol-blocked-tables").value),
      blocked_columns: splitCsv($("pol-blocked-cols").value),
      masked_columns: splitCsv($("pol-masked-cols").value),
      allowed_tables: allowedText ? splitCsv(allowedText) : null,
      clear_allowed_tables: !allowedText,
    };
    state.policy = await apiFetch(`/api/connections/${state.connectionId}/policy`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
    updateHeaderBadges();
    $("policy-modal").classList.add("hidden");
    showAlert(`Policy saved (v${state.policy.version}). Pending approvals must be re-verified.`, "ok");
  } catch (err) {
    showAlert(err.message, "error");
  }
});

loadHealthAndTools();
