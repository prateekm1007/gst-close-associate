let CSRF = null, currentJob = null, ME = null, pendingResolve = null;
const $ = id => document.getElementById(id);
const inr = v => v == null ? "—" : "₹" + Number(v).toLocaleString("en-IN", {minimumFractionDigits: 2});

// Safe DOM construction: untrusted strings (supplier names, filenames, messages,
// exception text) are only ever set via textContent - never parsed as HTML.
function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}
function cell(tr, text, cls) { const td = el("td", cls, text); tr.appendChild(td); return td; }
function table(headers, rows) {
  const t = el("table");
  const thead = el("thead"); const hr = el("tr");
  headers.forEach(h => hr.appendChild(el("th", null, h)));
  thead.appendChild(hr); t.appendChild(thead);
  const tb = el("tbody");
  rows.forEach(r => tb.appendChild(r));
  t.appendChild(tb);
  return t;
}

async function api(method, path, body) {
  const headers = {"Content-Type": "application/json"};
  if (CSRF && method !== "GET") headers["X-CSRF-Token"] = CSRF;
  const r = await fetch(path, {method, headers, credentials: "same-origin",
                               body: body ? JSON.stringify(body) : undefined});
  const data = await r.json().catch(() => ({}));
  if (r.status === 401) { showLogin(); throw new Error("Session expired - please log in again"); }
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}
function notice(msg, err) {
  const box = $("notice"); box.replaceChildren();
  const d = el("div", err ? "msg err" : "msg");
  d.style.marginBottom = "12px";
  String(msg).split("\n").forEach((line, i, arr) => {
    d.appendChild(document.createTextNode(line));
    if (i < arr.length - 1) d.appendChild(el("br"));
  });
  box.appendChild(d);
}
function showLogin() { CSRF = null; ME = null; $("loginCard").style.display = "block"; $("appMain").style.display = "none"; }
function showApp() { $("loginCard").style.display = "none"; $("appMain").style.display = "block"; }

async function login(ev) {
  ev.preventDefault();
  try {
    const attempt = async (totp, recovery) => {
      const r = await fetch("/api/auth/login", {method: "POST", credentials: "same-origin",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({email: $("loginEmail").value, password: $("loginPw").value,
                              ...(totp ? {totp} : {}), ...(recovery ? {recovery_code: recovery} : {})})});
      return [r.ok, await r.json().catch(() => ({}))];
    };
    let [ok, data] = await attempt(null);
    if (data.mfa_enrollment_required) {
      notice("Your CA account requires MFA enrollment. Complete enrollment, then log in again.");
      return;
    }
    if (data.mfa_required) {
      const code = prompt("Enter your MFA authenticator code (or a recovery code):");
      if (!code) return;
      [ok, data] = code.includes("-") && code.length > 8 ? await attempt(null, code) : await attempt(code);
    }
    if (!ok) throw new Error(data.error || "login failed");
    CSRF = data.csrf_token; ME = data.user;
    showApp(); await loadAll();
    notice(`Logged in as ${data.user.name} (${data.user.role}) at ${data.firm.name}.`);
    if (data.must_change_password) notice("Password change required before normal use.", true);
  } catch (e) { notice(e.message, true); }
}
async function logout() {
  try { await api("POST", "/api/auth/logout", {}); } catch (e) {}
  showLogin();
}

function pillSpan(status, blocking) {
  let cls = "pill";
  if (blocking > 0) cls += " block";
  else if (["approved", "filed", "closed"].includes(status)) cls += " ok";
  else if (["awaiting_client", "awaiting_review", "exceptions_open", "awaiting_verification"].includes(status)) cls += " wait";
  return el("span", cls, status.replaceAll("_", " "));
}

async function loadAll() {
  try {
    const me = await api("GET", "/api/auth/me");
    CSRF = me.csrf_token; ME = me.user;
    $("firmName").textContent = me.firm.name;
    $("firmPlan").textContent = `${me.firm.plan} plan · up to ${me.firm.client_limit} clients · you: ${me.user.name} (${me.user.role})`;
    const clients = (await api("GET", "/api/clients")).clients;
    const clBox = $("clientList"); clBox.replaceChildren();
    clients.forEach(c => {
      const d = el("div", "client", c.name);
      d.appendChild(el("small", null, `${c.gstin || ""} · state ${c.state_code}${c.is_qrmp ? " · QRMP" : ""}`));
      clBox.appendChild(d);
    });
    if (!clients.length) clBox.appendChild(el("div", "tag", "No clients accessible"));
    const m = await api("GET", "/api/metrics");
    const kpis = $("kpis"); kpis.replaceChildren();
    const bd = m.interventions_breakdown || {};
    [[m.jobs, "accessible jobs"], [(m.match_rate == null ? "—" : m.match_rate + "%"), "books invoices matched"],
     [m.open_exceptions + " (" + m.blocking + " blocking)", "open exceptions"],
     [m.human_interventions_total, `human interventions (CA ${bd.ca || 0} · staff ${bd.staff || 0})`],
     [(m.reviewer_minutes_measured || 0) + " min", "reviewer time (measured via audit)"],
    ].forEach(([v, l]) => {
      const d = el("div", "kpi"); d.appendChild(el("b", null, String(v))); d.appendChild(el("span", null, l));
      kpis.appendChild(d);
    });
    const jobs = (await api("GET", "/api/jobs?period=2026-11")).jobs;
    const tbody = $("jobRows"); tbody.replaceChildren();
    jobs.forEach(j => {
      const tr = el("tr", "job" + (currentJob === j.id ? " selected" : ""));
      tr.onclick = () => openJob(j.id);
      cell(tr, j.client_name);
      const st = cell(tr, ""); st.appendChild(pillSpan(j.status, j.blocking));
      cell(tr, j.due_date);
      cell(tr, j.summary && j.summary.match_rate != null ? j.summary.match_rate + "%" : "—");
      cell(tr, `${j.open_exceptions} / ${j.blocking}`);
      cell(tr, j.summary && j.summary.itc_eligible_recommended ? inr(j.summary.itc_eligible_recommended) : "—");
      cell(tr, String(j.human_interventions));
      tbody.appendChild(tr);
    });
    if (!jobs.length) { const tr = el("tr"); cell(tr, "No jobs"); tr.firstChild.colSpan = 7; tbody.appendChild(tr); }
    if (currentJob) openJob(currentJob, true);
  } catch (e) { if (!e.message.includes("Session expired")) notice(e.message, true); }
}

async function openJob(id, keep) {
  currentJob = id;
  const j = await api("GET", "/api/jobs/" + id);
  $("workspace").style.display = "block";
  $("wsTitle").textContent = `${j.client_name} — ${j.period} GST close`;
  const blockingOpen = (j.exceptions || []).filter(e => ["open", "awaiting_verification"].includes(e.status) && e.blocks_filing).length;
  const ap = j.approval;
  const meta = $("wsMeta"); meta.replaceChildren();
  meta.appendChild(pillSpan(j.status, blockingOpen));
  meta.appendChild(document.createTextNode(
    ` Due ${j.due_date} · GSTR-1: ${j.schedule.gstr1_due} · GSTR-3B: ${j.schedule.gstr3b_due}` +
    `${j.schedule.invoice_upload_due ? " · IFF: " + j.schedule.invoice_upload_due : ""}` +
    `${j.schedule.pmt06_due ? " · PMT-06: " + j.schedule.pmt06_due : ""}` +
    ` · Contact ${j.contact.name} (${j.contact.email} / ${j.contact.phone})` +
    ` Approved by: ${j.approved_by || "—"} · Ack: ${j.filing_ack || "—"}` +
    ` · Package hash: ${(j.package_hash || "").slice(0, 16)}…` +
    ` · Approval snapshot: ${ap ? (ap.invalidated_at ? "INVALIDATED (data changed)" : "valid") : "none"}` +
    ` · Attempts: ${j.attempt_count}`));
  const s = j.summary;
  const itcBox = $("itcBox"); itcBox.replaceChildren();
  if (s) {
    const b = s.potential_eligibility || {};
    const grid = el("div", "itc");
    [[s.book_reported_itc ?? s.itc_as_per_books, "1 · ITC per books"],
     [s.portal_reported_itc ?? s.itc_as_per_gstr2b, "2 · ITC per GSTR-2B"],
     [s.itc_eligible_recommended, "4 · Preliminary rule-based potential (not legal entitlement)"],
     [s.ca_approved_itc, "5 · CA-approved (snapshot-bound)"],
    ].forEach(([v, l]) => {
      const d = el("div"); d.appendChild(el("b", null, inr(v))); d.appendChild(el("span", null, l)); grid.appendChild(d);
    });
    itcBox.appendChild(grid);
    itcBox.appendChild(el("div", "muted",
      `Buckets: IMS pending ${inr(b.ims_pending)} · IMS rejected ${inr(b.ims_rejected)} · IMS/category unknown ${inr((b.ims_unknown || 0) + (b.category_unknown || 0))} · 2B unavailable ${inr(b.itc_unavailable)} · reversals ${inr(b.reversals)} · RCM conditional ${inr(b.rcm_conditional)} · imports ${inr(b.import_itc)} · ISD ${inr(b.isd_itc)} · blocked ${inr(b.blocked_credits)} · duplicates ${inr(b.duplicate)}`));
    if (j.changes_since_previous_run) {
      const parts = Object.entries(j.changes_since_previous_run).map(([k, v]) => `${k}: ${v.previous} → ${v.current}`).join(" · ");
      itcBox.appendChild(el("div", "msg", "Changed since previous reconciliation: " + parts));
    }
  } else {
    itcBox.appendChild(el("div", "muted", "No reconciliation yet."));
  }
  // exceptions (all untrusted text via textContent)
  const excBox = $("excBox"); excBox.replaceChildren();
  const visible = j.exceptions.filter(e => e.status !== "cleared");
  if (visible.length) {
    const rows = visible.map(e => {
      const tr = el("tr");
      const c1 = cell(tr, `${e.type}${e.blocks_filing ? " ⛔" : ""}`);
      c1.appendChild(el("br")); c1.appendChild(el("small", "muted", e.evidence));
      const c2 = cell(tr, e.invoice_no); c2.appendChild(el("br")); c2.appendChild(el("small", "muted", e.supplier_name));
      cell(tr, e.explanation);
      cell(tr, e.recommended_action);
      const c5 = cell(tr, e.owner); c5.appendChild(el("br"));
      c5.appendChild(el("small", "muted", `${e.age_days}d${e.escalated_to ? " · escalated to " + e.escalated_to : ""}${e.ai_needs_review ? " · AI needs review" : ""}`));
      const c6 = cell(tr, e.status);
      if (e.ai_explanation) { try { const ai = JSON.parse(e.ai_explanation); c6.appendChild(el("br")); c6.appendChild(el("small", "muted", "AI: " + (ai.explanation || ""))); } catch (_) {} }
      if (e.evidence_id) { c6.appendChild(el("br")); c6.appendChild(el("small", "muted", "evidence: " + e.evidence_id)); }
      const c7 = cell(tr, "");
      if (["open", "awaiting_verification"].includes(e.status)) {
        const btn = el("button", "secondary", "Resolve");
        btn.onclick = () => resolveExc(e.id);
        c7.appendChild(btn);
      }
      return tr;
    });
    excBox.appendChild(table(["Type", "Invoice", "Finding (evidence-linked)", "Recommended action", "Owner / age", "Status", ""], rows));
  } else {
    excBox.appendChild(el("div", "muted", "No exceptions. Clean close."));
  }
  const resBox = $("resBox"); resBox.replaceChildren();
  if (j.results.length) {
    const rows = j.results.map(r => {
      const tr = el("tr");
      cell(tr, r.invoice_no);
      const c = cell(tr, r.supplier_name); c.appendChild(el("br")); c.appendChild(el("small", "muted", r.supplier_gstin));
      cell(tr, r.doc_type || "INV");
      cell(tr, r.source);
      const st = cell(tr, ""); st.appendChild(pillSpan(r.status, r.status === "MATCHED" ? 0 : 1));
      cell(tr, r.taxable); cell(tr, r.tax); cell(tr, r.total);
      return tr;
    });
    resBox.appendChild(table(["Invoice", "Supplier", "Doc", "Source", "Status", "Taxable ₹", "Tax ₹", "Total ₹"], rows));
  }
  const docBox = $("docBox"); docBox.replaceChildren();
  if (j.documents.length) j.documents.forEach(d => docBox.appendChild(el("div", null,
    `📄 ${d.filename} (${d.kind} v${d.version_no || 1}) sha:${(d.content_hash || "").slice(0, 8)}`)));
  else docBox.appendChild(el("div", "muted", "None yet"));
  const commBox = $("commBox"); commBox.replaceChildren();
  if (j.communications.length) j.communications.forEach(cm => {
    const d = el("div"); d.style.marginBottom = "8px";
    d.appendChild(el("b", null, `${cm.channel} → ${cm.to_addr} `));
    d.appendChild(el("span", "muted", `${cm.created_at} [${cm.status}]`));
    const pre = el("pre", null, cm.body); pre.style.maxHeight = "160px";
    d.appendChild(pre); commBox.appendChild(d);
  }); else commBox.appendChild(el("div", "muted", "No messages yet"));
  $("auditBox").textContent = j.audit.map(a => `[${a.created_at}] ${a.actor} — ${a.action}: ${a.detail}`).join("\n");
  const base = `/api/jobs/${id}/package`;
  for (const [elm, fmt, ext] of [[$("pkgJson"), "json", "json"], [$("pkgCsv"), "csv", "csv"], [$("pkgHtml"), "html", "html"]]) {
    elm.onclick = async (ev) => { ev.preventDefault();
      const r = await fetch(base + "?format=" + fmt, {credentials: "same-origin"});
      if (!r.ok) { notice("Export failed: session expired or access denied", true); return; }
      const blob = await r.blob(); const a = document.createElement("a");
      a.href = URL.createObjectURL(blob); a.download = `package-${id}.${ext}`; a.click(); };
  }
  window.scrollTo({top: document.getElementById("workspace").offsetTop - 10, behavior: "smooth"});
}

async function act(action, body) {
  try {
    const r = await api("POST", `/api/jobs/${currentJob}/${action}`, body);
    let msg = `Done — status: ${r.status || ""}`;
    if (r.body) msg += `\n\n${r.channel} draft queued for ${r.to} (delivery requires provider processing):\n${r.body}`;
    if (r.summary) msg += `\nMatch ${r.summary.matched}/${r.summary.books_count} · potential ITC ${inr(r.summary.itc_eligible_recommended)}`;
    if (r.awaiting_verification != null) msg += `\n${r.awaiting_verification} item(s) moved to awaiting verification - a client reply alone resolves nothing. Resolved: ${r.resolved}.`;
    if (r.package_hash) msg += `\nApproval bound to package hash ${r.package_hash.slice(0, 16)}…`;
    if (r.acknowledgement) msg += `\nFiling acknowledgement recorded: ${r.acknowledgement} (recording ≠ portal submission claim)`;
    notice(msg); await loadAll();
  } catch (e) { notice(e.message, true); }
}
async function processQueue() {
  try {
    const r = await api("POST", "/api/comms/process-queue", {limit: 10});
    notice(`Queue processed: ${r.delivered} delivered, ${r.provider_accepted || 0} provider-accepted, ${r.dead_lettered} dead-lettered, ${r.skipped_no_provider} skipped (no provider configured - messages remain queued, not sent).`);
    await loadAll();
  } catch (e) { notice(e.message, true); }
}
async function clientReply() {
  const note = prompt("Client response received:");
  if (note === null) return;
  const evidence_ref = prompt("Evidence reference (document id / link / ref) supporting this response:", "evidence://") || "";
  const event_id = "evt-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8);
  act("client-reply", {note, evidence_ref, event_id});
}
function resolveExc(id) {
  const note = prompt("Resolution note (recorded in audit trail):", "Verified against supporting evidence.");
  if (note === null) return;
  pendingResolve = {id, note};
  $("evidenceFile").click();
}
async function onEvidenceFile(input) {
  const f = input.files[0];
  input.value = "";
  if (!f || !pendingResolve) return;
  const {id, note} = pendingResolve; pendingResolve = null;
  try {
    const buf = new Uint8Array(await f.arrayBuffer());
    let bin = ""; buf.forEach(b => bin += String.fromCharCode(b));
    const up = await api("POST", `/api/jobs/${currentJob}/exceptions/${id}/upload-evidence`,
                         {filename: f.name, content_type: f.type || "text/plain", content_base64: btoa(bin)});
    await api("POST", `/api/jobs/${currentJob}/exceptions/${id}/verify-evidence`, {evidence_id: up.evidence_id});
    await api("POST", `/api/jobs/${currentJob}/resolve-exception/${id}`, {note, evidence_id: up.evidence_id});
    notice("Evidence uploaded, verified and exception resolved.");
    await loadAll();
  } catch (e) { notice(e.message, true); }
}
async function approve(override) {
  const note = override ? prompt("Override reason (soft blockers only, recorded permanently):", "") : "";
  if (override && note === null) return;
  act("approve", {override, note: note || ""});
}
async function recordFiling() {
  const ack = prompt("Enter the filing acknowledgement reference from the authorised filing process:");
  if (!ack) { notice("A filing acknowledgement reference is required.", true); return; }
  act("record-filing", {acknowledgement: ack});
}
async function uploadFile(input, kind) {
  const f = input.files[0]; if (!f) return;
  const isExcel = f.name.toLowerCase().endsWith(".xlsx");
  try {
    let body;
    if (isExcel) {
      const buf = new Uint8Array(await f.arrayBuffer());
      let bin = ""; buf.forEach(b => bin += String.fromCharCode(b));
      body = {kind, format: "excel", filename: f.name, content_base64: btoa(bin)};
    } else if (f.name.toLowerCase().endsWith(".json")) {
      body = {kind, format: "json", filename: f.name, content_text: await f.text()};
    } else {
      body = {kind, filename: f.name, content_text: await f.text()};
    }
    const r = await api("POST", `/api/jobs/${currentJob}/upload`, body);
    notice(kind === "invoice_text"
      ? `Extracted: ${JSON.stringify(r.extracted)}\nInserted into books: ${r.inserted}${r.needs_verification ? "\nLow confidence - held for human verification, NOT booked." : ""}`
      : `Ingested ${r.rows} rows (${kind}). Reconciliation re-run. Status: ${r.status}`);
    await loadAll();
  } catch (e) { notice(e.message, true); }
  input.value = "";
}
async function addClient(ev) {
  ev.preventDefault();
  try {
    const r = await api("POST", "/api/clients", {name: $("ncName").value, gstin: $("ncGstin").value,
      state_code: $("ncState").value, contact_email: $("ncEmail").value, is_qrmp: $("ncQrmp").checked ? "Y" : "N"});
    notice(`Client added (${r.client_id}); current-period GST job auto-created with the correct schedule.`); await loadAll();
  } catch (e) { notice(e.message, true); }
}

(async () => {
  try {
    const me = await api("GET", "/api/auth/me");
    CSRF = me.csrf_token; ME = me.user; showApp(); await loadAll();
  } catch (e) { showLogin(); }
})();
