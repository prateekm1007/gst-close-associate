let CSRF = null, currentJob = null, ME = null;
const $ = id => document.getElementById(id);
const inr = v => v == null ? "—" : "₹" + Number(v).toLocaleString("en-IN", {minimumFractionDigits: 2});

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
  $("notice").innerHTML = `<div class="${err ? "msg err" : "msg"}" style="margin-bottom:12px">${msg.replace(/\n/g, "<br>")}</div>`;
}
function showLogin() { CSRF = null; ME = null; $("loginCard").style.display = "block"; $("appMain").style.display = "none"; }
function showApp() { $("loginCard").style.display = "none"; $("appMain").style.display = "block"; }

async function login(ev) {
  ev.preventDefault();
  try {
    const attempt = async (totp) => {
      const r = await fetch("/api/auth/login", {method: "POST", credentials: "same-origin",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({email: $("loginEmail").value, password: $("loginPw").value, ...(totp ? {totp} : {})})});
      return [r.ok, await r.json().catch(() => ({}))];
    };
    let [ok, data] = await attempt(null);
    if (data.mfa_required) {
      const code = prompt("Enter your MFA authenticator code:");
      if (!code) return;
      [ok, data] = await attempt(code);
    }
    if (!ok) throw new Error(data.error || "login failed");
    CSRF = data.csrf_token; ME = data.user;
    showApp(); await loadAll();
    notice(`Logged in as <b>${data.user.name}</b> (${data.user.role}) at ${data.firm.name}. Firm identity is resolved by the server from your session.`);
  } catch (e) { notice(e.message, true); }
}
async function logout() {
  try { await api("POST", "/api/auth/logout", {}); } catch (e) {}
  showLogin();
}

function pill(status, blocking) {
  let cls = "pill";
  if (blocking > 0) cls += " block";
  else if (["approved", "filed", "closed"].includes(status)) cls += " ok";
  else if (["awaiting_client", "awaiting_review", "exceptions_open", "awaiting_verification"].includes(status)) cls += " wait";
  return `<span class="${cls}">${status.replaceAll("_", " ")}</span>`;
}

async function loadAll() {
  try {
    const me = await api("GET", "/api/auth/me");
    CSRF = me.csrf_token; ME = me.user;
    $("firmName").textContent = me.firm.name;
    $("firmPlan").textContent = `${me.firm.plan} plan · up to ${me.firm.client_limit} clients · you: ${me.user.name} (${me.user.role})`;
    const clients = (await api("GET", "/api/clients")).clients;
    $("clientList").innerHTML = clients.map(c =>
      `<div class="client">${c.name}<small>${c.gstin || ""} · state ${c.state_code}${c.is_qrmp ? " · QRMP" : ""}</small></div>`).join("") || '<div class="tag">No clients accessible</div>';
    const m = await api("GET", "/api/metrics");
    $("kpis").innerHTML = [
      [m.jobs, "accessible jobs"], [(m.match_rate == null ? "—" : m.match_rate + "%"), "books invoices matched"],
      [m.open_exceptions + " (" + m.blocking + " blocking)", "open exceptions"],
      [m.interventions_per_client, "human interventions / client"],
      [m.reviewer_minutes_total + " min", "CA reviewer time total"],
    ].map(([v, l]) => `<div class="kpi"><b>${v}</b><span>${l}</span></div>`).join("");
    const jobs = (await api("GET", "/api/jobs?period=2026-11")).jobs;
    $("jobRows").innerHTML = jobs.map(j => {
      const s = j.summary || {};
      return `<tr class="job ${currentJob === j.id ? "selected" : ""}" onclick="openJob('${j.id}')">
        <td><b>${j.client_name}</b>${j.is_qrmp ? ' <span class="pill wait">QRMP</span>' : ""}</td><td>${pill(j.status, j.blocking)}</td><td>${j.due_date}</td>
        <td>${s.match_rate != null ? s.match_rate + "%" : "—"}</td><td>${j.open_exceptions} / ${j.blocking}</td>
        <td>${s.itc_eligible_recommended ? inr(s.itc_eligible_recommended) : "—"}</td><td>${j.human_interventions}</td></tr>`;
    }).join("") || '<tr><td colspan="7">No jobs</td></tr>';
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
  $("wsMeta").innerHTML = `${pill(j.status, blockingOpen)}
    &nbsp; Due <b>${j.due_date}</b> · GSTR-1: ${j.schedule.gstr1_due} · GSTR-3B: ${j.schedule.gstr3b_due}${j.schedule.invoice_upload_due ? " · IFF: " + j.schedule.invoice_upload_due : ""}
    · Contact ${j.contact.name} (${j.contact.email} / ${j.contact.phone})<br>
    Approved by: <b>${j.approved_by || "—"}</b> · Ack: <b>${j.filing_ack || "—"}</b> ·
    Package hash: <code>${(j.package_hash || "").slice(0, 16)}…</code> ·
    Approval snapshot: <b>${ap ? (ap.invalidated_at ? "INVALIDATED (data changed)" : "valid, bound to " + ap.package_hash.slice(0, 16) + "…") : "none"}</b> ·
    Attempts: ${j.attempt_count}${j.last_error ? ` · Last error: ${j.last_error}` : ""}`;
  const s = j.summary;
  const b = s ? (s.potential_eligibility || {}) : {};
  $("itcBox").innerHTML = s ? `<div class="itc">
    <div><b>${inr(s.book_reported_itc ?? s.itc_as_per_books)}</b><span>1 · ITC per books</span></div>
    <div><b>${inr(s.portal_reported_itc ?? s.itc_as_per_gstr2b)}</b><span>2 · ITC per GSTR-2B</span></div>
    <div><b>${inr(s.itc_eligible_recommended)}</b><span>4 · Rule-based potential (matched, IMS-cleared)</span></div>
    <div><b>${inr(s.ca_approved_itc)}</b><span>5 · CA-approved (snapshot-bound)</span></div></div>
    <div class="muted" style="margin-top:8px">Buckets: IMS pending ${inr(b.ims_pending)} · IMS rejected ${inr(b.ims_rejected)} · 2B unavailable ${inr(b.itc_unavailable)} ·
    reversals ${inr(b.reversals)} · RCM conditional ${inr(b.rcm_conditional)} · imports ${inr(b.import_itc)} · ISD ${inr(b.isd_itc)} · duplicates ${inr(b.duplicate)}</div>
    ${j.changes_since_previous_run ? `<div class="msg" style="margin-top:8px">Changed since previous reconciliation: ${Object.entries(j.changes_since_previous_run).map(([k, v]) => `${k}: ${v.previous} → ${v.current}`).join(" · ")}</div>` : ""}`
    : '<div class="muted">No reconciliation yet.</div>';
  $("excBox").innerHTML = j.exceptions.length ? `<table><thead><tr><th>Type</th><th>Invoice</th><th>Finding (evidence-linked)</th><th>Recommended action</th><th>Owner / age</th><th>Status</th><th></th></tr></thead><tbody>${
    j.exceptions.map(e => `<tr><td><b>${e.type}</b>${e.blocks_filing ? " ⛔" : ""}<br><small class="muted">${e.evidence}</small></td>
      <td>${e.invoice_no}<br><small class="muted">${e.supplier_name}</small></td><td>${e.explanation}</td><td>${e.recommended_action}</td>
      <td>${e.owner}<br><small class="muted">${e.age_days}d${e.escalated_to ? " · escalated to " + e.escalated_to : ""}</small></td>
      <td>${e.status}${e.evidence_ref ? `<br><small class="muted">evidence: ${e.evidence_ref}</small>` : ""}${e.resolution_note ? `<br><small class="muted">${e.resolution_note}</small>` : ""}</td>
      <td>${["open", "awaiting_verification"].includes(e.status) ? `<button class="secondary" onclick="resolveExc('${e.id}')">Resolve</button>` : ""}</td></tr>`).join("")
    }</tbody></table>` : '<div class="muted">No exceptions. Clean close.</div>';
  $("resBox").innerHTML = j.results.length ? `<table><thead><tr><th>Invoice</th><th>Supplier</th><th>Doc</th><th>Source</th><th>Status</th><th>Taxable ₹</th><th>Tax ₹</th><th>Total ₹</th></tr></thead><tbody>${
    j.results.map(r => `<tr><td>${r.invoice_no}</td><td>${r.supplier_name}<br><small class="muted">${r.supplier_gstin}</small></td><td>${r.doc_type || "INV"}</td><td>${r.source}</td>
      <td>${r.status === "MATCHED" ? '<span class="pill ok">MATCHED</span>' : `<span class="pill block">${r.status}</span>`}</td>
      <td>${r.taxable}</td><td>${r.tax}</td><td>${r.total}</td></tr>`).join("")}</tbody></table>` : "";
  $("docBox").innerHTML = j.documents.map(d => `<div>📄 <b>${d.filename}</b> <span class="muted">(${d.kind} v${d.version_no || 1}) sha:${(d.content_hash || "").slice(0, 8)}</span></div>`).join("") || '<div class="muted">None yet</div>';
  $("commBox").innerHTML = j.communications.map(c => `<div style="margin-bottom:8px"><b>${c.channel}</b> → ${c.to_addr} <span class="muted">${c.created_at}</span><pre style="max-height:160px">${c.body}</pre></div>`).join("") || '<div class="muted">No messages yet</div>';
  $("auditBox").textContent = j.audit.map(a => `[${a.created_at}] ${a.actor} — ${a.action}: ${a.detail}`).join("\n");
  const base = `/api/jobs/${id}/package`;
  for (const [el, fmt, ext] of [[$("pkgJson"), "json", "json"], [$("pkgCsv"), "csv", "csv"], [$("pkgHtml"), "html", "html"]]) {
    el.onclick = async (ev) => { ev.preventDefault();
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
    let msg = `Done — status: <b>${r.status || ""}</b>`;
    if (r.body) msg += `<br><br><b>${r.channel} draft queued for ${r.to} (provider sending not wired in MVP):</b><br>${r.body}`;
    if (r.summary) msg += `<br>Match ${r.summary.matched}/${r.summary.books_count} · potential ITC ${inr(r.summary.itc_eligible_recommended)}`;
    if (r.awaiting_verification != null) msg += `<br>${r.awaiting_verification} item(s) moved to <b>awaiting verification</b> - a client reply alone resolves nothing. Resolved: ${r.resolved}.`;
    if (r.package_hash) msg += `<br>Approval bound to package hash <code>${r.package_hash.slice(0, 16)}…</code>`;
    if (r.acknowledgement) msg += `<br>Filing acknowledgement recorded: <b>${r.acknowledgement}</b> (recording ≠ portal submission claim)`;
    notice(msg); await loadAll();
  } catch (e) { notice(e.message, true); }
}
async function processQueue() {
  try {
    const r = await api("POST", "/api/comms/process-queue", {limit: 10});
    notice(`Queue processed: ${r.delivered} delivered, ${r.dead_lettered} dead-lettered, ${r.skipped_no_provider} skipped (no provider configured - messages remain queued, not sent).`);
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
async function resolveExc(id) {
  const note = prompt("Resolution note (recorded in audit trail):", "Verified against supporting evidence.");
  if (note === null) return;
  const evidence_ref = prompt("Evidence reference (required for blocking financial exceptions):", "evidence://") || "";
  try { await api("POST", `/api/jobs/${currentJob}/resolve-exception/${id}`, {note, evidence_ref}); notice("Exception resolved with evidence recorded."); await loadAll(); }
  catch (e) { notice(e.message, true); }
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
  const text = await f.text();
  try {
    const r = await api("POST", `/api/jobs/${currentJob}/upload`, {kind, filename: f.name, content_text: text});
    notice(kind === "invoice_text"
      ? `Extracted: ${JSON.stringify(r.extracted)}<br>Inserted into books: ${r.inserted}${r.needs_verification ? "<br><b>Low confidence - held for human verification, NOT booked.</b>" : ""}`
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
    notice(`Client added (${r.client_id}); Nov 2026 GST job auto-created with the correct schedule.`); await loadAll();
  } catch (e) { notice(e.message, true); }
}

// boot: restore session if present
(async () => {
  try {
    const me = await api("GET", "/api/auth/me");
    CSRF = me.csrf_token; ME = me.user; showApp(); await loadAll();
  } catch (e) { showLogin(); }
})();
