"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const SEV = ["critical", "high", "medium", "low", "info"];
  const NS = "http://www.w3.org/2000/svg";

  // Every value from logs is attacker-controlled: only ever use textContent / text nodes.
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "class") el.className = v; else el.setAttribute(k, v);
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  const sev = s => h("span", { class: "sev " + s }, s);
  const short = iso => (iso || "—").replace("T", " ").replace("Z", "").slice(0, 16);

  const qs = new URLSearchParams(location.search);
  let token = qs.get("token") || sessionStorage.getItem("falcon-token") || "";
  if (qs.get("token")) { sessionStorage.setItem("falcon-token", token); history.replaceState(null, "", "/"); }

  async function api(path, opts = {}) {
    const res = await fetch(path, { ...opts, headers: { ...(opts.headers || {}), "X-Falcon-Token": token } });
    let data;
    try { data = await res.json(); } catch (e) { data = { error: "unexpected response" }; }
    if (!res.ok) throw new Error(data.error || res.statusText);
    return data;
  }
  const dl = (id, name) => `/api/runs/${id}/${name}?token=${encodeURIComponent(token)}`;

  function banner(message, ok) {
    const b = $("banner");
    b.textContent = message || "";
    b.className = "banner" + (ok ? " ok" : "");
    b.hidden = !message;
  }

  // ---------------------------------------------------------------- upload form
  let files = [];
  function showFiles() {
    const list = $("filelist");
    list.replaceChildren(...files.map(f => h("li", {}, `${f.name} — ${(f.size / 1024).toFixed(1)} KB`)));
  }
  function addFiles(list) { files = files.concat(Array.from(list)); showFiles(); }
  $("files").addEventListener("change", e => { addFiles(e.target.files); e.target.value = ""; });
  const drop = $("drop");
  ["dragenter", "dragover"].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", e => addFiles(e.dataTransfer.files));

  function randomBatch() {
    return Array.from(crypto.getRandomValues(new Uint8Array(12))).map(b => b.toString(16).padStart(2, "0")).join("");
  }

  $("go").addEventListener("click", async () => {
    const useAws = $("aws").checked;
    if (!files.length && !useAws) { banner("Choose at least one file, or turn on the AWS scan."); return; }
    banner("");
    $("go").disabled = true;
    const batch = randomBatch();
    try {
      for (let i = 0; i < files.length; i++) {
        $("progress").textContent = `Uploading ${files[i].name} (${i + 1}/${files.length})…`;
        await api(`/api/upload?batch=${batch}&name=${encodeURIComponent(files[i].name)}`, { method: "POST", body: files[i] });
      }
      $("progress").textContent = useAws ? "Analyzing logs and scanning AWS… this can take a minute" : "Analyzing…";
      const res = await api("/api/analyze", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          batch, name: $("name").value, year: $("year").value, field_map: $("fmap").value,
          aws: useAws ? { profile: $("profile").value, regions: $("regions").value } : null,
        }),
      });
      files = []; showFiles();
      await refreshRuns(res.run_id);
      banner(res.warnings.length ? res.warnings.join(" | ") : "Analysis complete.", !res.warnings.length);
    } catch (err) {
      banner("Analysis failed: " + err.message);
    } finally {
      $("go").disabled = false; $("progress").textContent = "";
    }
  });

  // ---------------------------------------------------------------- runs
  let current = null;
  async function refreshRuns(selectId) {
    const runs = await api("/api/runs");
    const sel = $("runs");
    sel.replaceChildren(...runs.map(r => h("option", { value: r.run_id },
      `${short(r.created_at)} · ${r.name || "Analysis"} · ${r.summary.events} events`)));
    $("runbar").hidden = $("tabs").hidden = runs.length === 0;
    document.querySelectorAll(".tab").forEach(t => { if (!runs.length) t.hidden = true; });
    if (runs.length) {
      sel.value = selectId || runs[0].run_id;
      await loadRun(sel.value);
    } else {
      current = null;
    }
  }
  $("runs").addEventListener("change", e => loadRun(e.target.value).catch(err => banner(err.message)));
  $("del").addEventListener("click", async () => {
    if (!current || !confirm("Delete this run and its evidence from disk?")) return;
    try { await api(`/api/runs/${current.run_id}`, { method: "DELETE" }); await refreshRuns(); }
    catch (err) { banner(err.message); }
  });

  async function loadRun(id) {
    current = await api(`/api/runs/${id}`);
    $("dl-html").href = dl(id, "report.html");
    $("dl-json").href = dl(id, "report.json");
    $("dl-csv").href = dl(id, "alerts.csv");
    $("dl-audit").href = dl(id, "audit.jsonl");
    const ok = current.integrity.ok;
    const pill = $("integrity");
    pill.className = "pill " + (ok ? "ok" : "bad");
    pill.textContent = ok ? "Evidence verified" : "Integrity check failed";
    pill.title = current.integrity.message;
    renderOverview(); renderDetections(); renderPosture(); renderAttack(); renderEvidence();
    const active = document.querySelector("#tabs button.on");
    showTab(active ? active.dataset.tab : "overview");
  }

  // ---------------------------------------------------------------- tabs
  function showTab(name) {
    document.querySelectorAll("#tabs button").forEach(b => b.classList.toggle("on", b.dataset.tab === name));
    document.querySelectorAll(".tab").forEach(t => { t.hidden = t.id !== "tab-" + name; });
    if (name === "rules") renderRules();
  }
  $("tabs").addEventListener("click", e => { if (e.target.dataset.tab) showTab(e.target.dataset.tab); });

  // ---------------------------------------------------------------- charts
  function chart(labels, layers, caption) {
    const W = 900, H = 150, L = 8, B = 20, T = 14;
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.setAttribute("class", "chart");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", caption);
    const n = Math.max(labels.length, 1);
    const totals = labels.map((_, i) => layers.reduce((a, l) => a + (l.values[i] || 0), 0));
    const max = Math.max(1, ...totals);
    const bw = (W - L * 2) / n;
    labels.forEach((label, i) => {
      let y = H - B;
      layers.forEach(layer => {
        const v = layer.values[i] || 0;
        if (!v) return;
        const bh = (H - B - T) * v / max;
        y -= bh;
        const r = document.createElementNS(NS, "rect");
        r.setAttribute("x", L + i * bw + 1); r.setAttribute("y", y);
        r.setAttribute("width", Math.max(1, bw - 2)); r.setAttribute("height", bh);
        r.setAttribute("class", layer.cls);
        const t = document.createElementNS(NS, "title");
        t.textContent = `${short(label)}: ${v} ${layer.name || ""}`;
        r.append(t); svg.append(r);
      });
    });
    const put = (x, y, text, anchor) => {
      const el = document.createElementNS(NS, "text");
      el.setAttribute("x", x); el.setAttribute("y", y); el.setAttribute("text-anchor", anchor); el.textContent = text;
      svg.append(el);
    };
    put(L, 11, `${caption} (peak ${max})`, "start");
    if (labels.length) { put(L, H - 5, short(labels[0]), "start"); put(W - L, H - 5, short(labels[labels.length - 1]), "end"); }
    return svg;
  }

  function chips(counts) {
    return h("div", { class: "chips" }, SEV.filter(s => counts[s]).map(s => h("span", {}, sev(s), " ", counts[s], "  ")));
  }

  // ---------------------------------------------------------------- overview
  function renderOverview() {
    const r = current, s = r.summary, el = $("tab-overview");
    const kpi = (label, value, extra) => h("div", { class: "kpi" }, h("span", {}, label), h("strong", {}, value), extra);
    const labels = r.timeline.events.map(x => x[0]);
    const layers = SEV.filter(k => r.timeline.hits[k]).reverse().map(k =>
      ({ cls: k, name: k + " hits", values: r.timeline.hits[k].map(x => x[1]) }));
    el.replaceChildren(
      r.warnings.length ? h("div", { class: "banner" }, r.warnings.join(" | ")) : null,
      h("div", { class: "kpis" },
        kpi("Events analysed", s.events.toLocaleString(), h("small", {}, `${short(s.time_range.first)} → ${short(s.time_range.last)}` + (s.parse_errors ? ` · ${s.parse_errors} unparsed lines` : ""))),
        kpi("Detections", s.detection_hits.toLocaleString(), chips(s.detections_by_severity)),
        kpi("Rules fired", `${s.detection_rules_fired} / ${s.rules_loaded}`, h("small", {}, "Built-in plus your custom rules")),
        kpi("Posture findings", s.posture_findings, chips(s.posture_by_severity)),
        kpi("ATT&CK techniques seen", `${s.techniques_observed} / ${s.techniques_covered}`, h("small", {}, "Observed in logs / covered by a rule"))),
      h("div", { class: "panel" }, h("h2", {}, "Detection activity over time"),
        labels.length ? chart(labels, layers.length ? layers : [{ cls: "bar", name: "events", values: r.timeline.events.map(x => x[1]) }],
          layers.length ? "Detection hits by severity" : "Events") : h("p", { class: "empty" }, "No timestamps were found in the data.")),
      h("div", { class: "panel" }, h("h2", {}, "Fix first"),
        r.actions.length ? h("ol", { class: "queue" }, r.actions.map(a =>
          h("li", {}, sev(a.severity), " ", h("b", {}, a.title), h("div", { class: "muted" }, a.action)))) :
          h("p", { class: "empty" }, "Nothing to fix from this data.")));
  }

  // ---------------------------------------------------------------- detections
  function entityTable(f) {
    const rows = [];
    for (const [label, key] of [["Users", "user"], ["Source IPs", "src_ip"], ["Hosts", "host"]]) {
      if (f.entities[key].length) rows.push(h("tr", {}, h("th", {}, label), h("td", {}, f.entities[key].map(([v, c]) => `${v} (${c})`).join(", "))));
    }
    return rows.length ? h("table", {}, rows) : null;
  }
  function sampleTable(samples) {
    return h("table", {}, h("tr", {}, ["Time", "Who / where", "Event", "Source"].map(x => h("th", {}, x))),
      samples.map(x => h("tr", {}, h("td", {}, short(x.time)),
        h("td", {}, [x.user, x.src_ip, x.host].filter(Boolean).join(" · ")),
        h("td", { class: "msg" }, x.message), h("td", {}, x.where))));
  }
  function renderDetections() {
    const el = $("tab-detections");
    const q = h("input", { type: "text", placeholder: "Search title, rule id, IP, user" });
    const sel = h("select", {}, h("option", { value: "" }, "All severities"), SEV.slice(0, 4).map(s => h("option", { value: s }, s)));
    const list = h("div", {});
    const draw = () => {
      const text = q.value.trim().toLowerCase();
      const rows = current.detections.filter(f => (!sel.value || f.severity === sel.value) &&
        (!text || JSON.stringify([f.title, f.rule_id, f.entities, f.attack]).toLowerCase().includes(text)));
      list.replaceChildren(...(rows.length ? rows.map(f => h("details", { class: "card" },
        h("summary", {}, sev(f.severity), h("span", { class: "title" }, f.title),
          h("span", { class: "meta" }, `${f.hits} hit${f.hits === 1 ? "" : "s"} · ${f.attack.id} · ${f.rule_id}`)),
        h("div", { class: "body" },
          h("p", {}, f.description),
          h("p", { class: "muted" }, `${f.attack.tactic} — ${f.attack.name}. First ${short(f.first_seen)}, last ${short(f.last_seen)}.`),
          entityTable(f), h("h3", {}, "Example events"), sampleTable(f.samples),
          f.remediation ? h("p", { class: "fix" }, h("b", {}, "What to do: "), f.remediation) : null)))
        : [h("p", { class: "empty" }, current.detections.length ? "No detections match the filter." : "No detection rule fired on this data.")]));
    };
    q.addEventListener("input", draw); sel.addEventListener("change", draw);
    el.replaceChildren(h("div", { class: "toolbar" }, q, sel), list);
    draw();
  }

  // ---------------------------------------------------------------- posture
  function renderPosture() {
    const el = $("tab-posture"), p = current.posture, aws = p.aws;
    const sel = h("select", {}, h("option", { value: "" }, "All severities"), SEV.slice(0, 4).map(s => h("option", { value: s }, s)));
    const list = h("div", {});
    const draw = () => {
      const rows = p.findings.filter(f => !sel.value || f.severity === sel.value);
      list.replaceChildren(...(rows.length ? rows.map(f => h("details", { class: "card" },
        h("summary", {}, sev(f.severity), h("span", { class: "title" }, f.title),
          h("span", { class: "meta" }, `${f.resource}${f.region ? " · " + f.region : ""} · owner: ${f.owner}`)),
        h("div", { class: "body" }, h("p", {}, f.detail),
          h("p", { class: "muted" }, `Source: ${f.source}${f.attack ? " · ATT&CK " + f.attack : ""}`),
          h("p", { class: "fix" }, h("b", {}, "What to do: "), f.remediation))))
        : [h("p", { class: "empty" }, "No posture findings. Run an AWS scan or upload an sshd_config to review configuration.")]));
    };
    sel.addEventListener("change", draw);
    const notes = [];
    if (aws) {
      notes.push(h("p", { class: "muted" }, `AWS account ${aws.account || "unknown"} · checked: ${(aws.checked || []).join(", ") || "none"}`));
      if (aws.error) notes.push(h("div", { class: "banner" }, aws.error));
      if ((aws.skipped || []).length) notes.push(h("details", { class: "card" },
        h("summary", {}, h("span", { class: "title" }, `${aws.skipped.length} AWS check(s) could not run (not the same as clean)`)),
        h("div", { class: "body" }, h("ul", {}, aws.skipped.map(x => h("li", {}, `${x.check}: ${x.reason}`))))));
    }
    el.replaceChildren(h("div", { class: "toolbar" }, sel), ...notes, list);
    draw();
  }

  // ---------------------------------------------------------------- ATT&CK
  function renderAttack() {
    const groups = {};
    current.attack.forEach(t => (groups[t.tactic] = groups[t.tactic] || []).push(t));
    const cols = Object.keys(groups).sort().map(tactic => h("div", { class: "col" }, h("h3", {}, tactic),
      groups[tactic].map(t => h("div", { class: "tile " + t.status }, h("b", {}, `${t.id} ${t.name}`),
        h("span", { class: "muted" }, t.status === "detected" ? `Observed: ${t.hits} hit(s)` : "Rule exists, nothing matched")))));
    $("tab-attack").replaceChildren(
      h("p", { class: "muted" }, "Red = a rule fired on your data. Grey = a rule exists but nothing matched. Techniques without a rule are not shown and are not covered by this tool."),
      h("div", { class: "matrix" }, cols));
  }

  // ---------------------------------------------------------------- evidence
  function renderEvidence() {
    const r = current, i = r.integrity;
    $("tab-evidence").replaceChildren(
      h("div", { class: "panel" }, h("h2", {}, "Integrity"),
        h("p", {}, i.ok ? "Audit chain and report hash verified." : "Verification failed: " + i.message),
        h("p", { class: "muted" }, "Final audit hash: ", h("code", {}, i.head || "—")),
        h("p", { class: "muted" }, "Set FALCON_AUDIT_KEY before starting the server to sign the chain with HMAC; keep the final hash somewhere else for stronger proof.")),
      h("div", { class: "panel" }, h("h2", {}, "Input files"),
        h("table", {}, h("tr", {}, ["File", "Format", "Parsed / lines", "SHA-256"].map(x => h("th", {}, x))),
          r.inputs.map(f => h("tr", {}, h("td", {}, f.file), h("td", {}, f.format), h("td", {}, `${f.parsed} / ${f.lines}`), h("td", {}, h("code", {}, f.sha256)))))));
  }

  // ---------------------------------------------------------------- rules
  async function renderRules() {
    const el = $("tab-rules");
    const rules = await api("/api/rules");
    const status = h("p", { class: "muted" }, "");
    const results = {};
    const body = h("tbody", {});
    const draw = () => body.replaceChildren(...rules.map(r => h("tr", {}, h("td", {}, sev(r.severity)), h("td", {}, r.id),
      h("td", {}, r.title), h("td", {}, r.attack.id), h("td", {}, results[r.id] ? results[r.id].status : (r.has_tests ? "has tests" : "no tests")))));
    const btn = h("button", { class: "btn primary" }, "Run rule self-tests");
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        const res = await api("/api/validate", { method: "POST" });
        res.forEach(x => { results[x.id] = x; });
        const bad = res.filter(x => x.status === "fail" || x.status === "error");
        status.textContent = bad.length ? `${bad.length} rule(s) failed their own tests: ${bad.map(b => b.id).join(", ")}` : `All ${res.length} rules passed their self-tests.`;
        draw();
      } catch (err) { status.textContent = err.message; } finally { btn.disabled = false; }
    });
    el.replaceChildren(h("div", { class: "row" }, btn, status),
      h("p", { class: "muted" }, "Add your own rules as JSON files (see docs/ADDING_RULES.md) and start with --rules PATH."),
      h("table", {}, h("thead", {}, h("tr", {}, ["Severity", "ID", "Title", "ATT&CK", "Self-test"].map(x => h("th", {}, x)))), body));
    draw();
  }

  // ---------------------------------------------------------------- start
  (async () => {
    try {
      const st = await api("/api/status");
      $("status").textContent = `v${st.version} · ${st.rules} rules · AWS scan ${st.boto3 ? "available" : "needs: pip install boto3"}`;
      await refreshRuns();
    } catch (err) {
      banner("Cannot reach the server data: " + err.message + " — open the full URL printed in the terminal (it includes ?token=…).");
    }
  })();
})();
