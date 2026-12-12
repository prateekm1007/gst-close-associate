let USER = localStorage.getItem("gstUser") || "ca@sharmaca.in";
let currentJob = null;
const $ = id => document.getElementById(id);
const headers = () => ({"Content-Type": "application/json", "X-User-Email": USER});
const inr = v => v == null ? "—" : "₹" + Number(v).toLocaleString("en-IN", {minimumFractionDigits: 2});

async function api(method, path, body) {
  const r = await fetch(path, {method, headers: headers(), body: body ? JSON.stringify(body) : undefined});
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}
function notice(msg, err) {
  $("notice").innerHTML = `<div class="${err ? "msg err" : "msg"}" style="margin-bottom:12px">${msg.replace(/\n/g, "<br>")}</div>`;
}
function setUser(email) { USER = email; localStorage.setItem("gstUser", email); currentJob = null; $("workspace").style.display = "none"; loadAll(); }

function pill(status, blocking) {
  let cls = "pill";
  if (blocking > 0) cls += " block";
  else if (["approved", "filed", "closed"].includes(status)) cls += " ok";
  else if (["awaiting_client", "awaiting_review", "exceptions_open"].includes(status)) cls += " wait";
  return `<span class="${cls}">${status.replaceAll("_", " ")}</span>`;
}

async function loadAll() {
  $("userSel").value = USER;
  try {
    const me = await api("GET", "/api/me");
    $("firmName").textContent = me.firm.name;
    $("firmPlan").textContent = `${me.firm.plan} plan · up to ${me.firm.client_limit} clients · you: ${me.user.role}`;
    const clients = (await api("GET", "/api/clients")).clients;
    $("clientList").innerHTML = clients.map(c =>
      `<div class="client">${c.name}<small>${c.gstin || ""} · state ${c.state_code}</small></div>`).join("") || '<div class="tag">No clients yet</div>';
    const m = await api("GET", "/api/metrics");
    $("kpis").innerHTML = [
      [m.clients, "active clients"], [m.jobs, "jobs this period"],
      [(m.match_rate == null ? "—" : m.match_rate + "%"), "books invoices matched"],
      [m.open_exceptions + " (" + m.blocking + " blocking)", "open exceptions"],
      [m.interventions_per_client, "human interventions / client"],
      [m.reviewer_minutes_total + " min", "CA reviewer time total"],
    ].map(([v, l]) => `<div class="kpi"><b>${v}</b><span>${l}</span></div>`).join("");
    const jobs = (await api("GET", "/api/jobs?period=2026-11")).jobs;
    $("jobRows").innerHTML = jobs.map(j => {
      const s = j.summary || {};
      return `<tr class="job ${currentJob === j.id ? "selected" : ""}" onclick="openJob('${j.id}')">
        <td><b>${j.client_name}</b></td><td>${pill(j.status, j.blocking)}</td><td>${j.due_date}</td>
        <td>${s.match_rate != null ? s.match_rate + "%" : "—"}</td><td>${j.open_exceptions} / ${j.blocking}</td>
        <td>${s.itc_eligible_recommended ? inr(s.itc_eligible_recommended) : "—"}</td><td>${j.human_interventions}</td></tr>`;
    }).join("") || '<tr><td colspan="7">No jobs</td></tr>';
    if (currentJob) openJob(currentJob, true);
  } catch (e) { notice(e.message, true); }
}

async function openJob(id, keep) {
  currentJob = id;
  const j = await api("GET", "/api/jobs/" + id);
  $("workspace").style.display = "block";
  $("wsTitle").textContent = `${j.client_name} — ${j.period} GST close`;
  $("wsMeta").innerHTML = `${pill(j.status, (j.exceptions || []).filter(e => e.status === "open" && e.blocks_filing).length)}
    &nbsp; Due <b>${j.due_date}</b> · Contact ${j.contact.name} (${j.contact.email} / ${j.contact.phone}) ·
    Approved by: <b>${j.approved_by || "—"}</b> · Ack: <b>${j.filing_ack || "—"}</b>`;
  const s = j.summary;
  $("itcBox").innerHTML = s ? `<div class="itc">
    <div><b>${inr(s.itc_as_per_books)}</b><span>ITC as per books</span></div>
    <div><b>${inr(s.itc_as_per_gstr2b)}</b><span>ITC as per GSTR-2B</span></div>
    <div><b>${inr(s.itc_eligible_recommended)}</b><span>Recommended claim (matched only)</span></div>
    <div><b>${inr(s.itc_at_risk)}</b><span>ITC at risk</span></div></div>` : '<div class="muted">No reconciliation yet — upload books + GSTR-2B CSVs or the sample data is already loaded for Acme.</div>';
  $("excBox").innerHTML = j.exceptions.length ? `<table><thead><tr><th>Type</th><th>Invoice</th><th>Finding (evidence-linked)</th><th>Recommended action</th><th>Owner</th><th>Status</th><th></th></tr></thead><tbody>${
    j.exceptions.map(e => `<tr><td><b>${e.type}</b> ${e.blocks_filing ? '⛔' : ''}<br><small class="muted">${e.evidence}</small></td>
      <td>${e.invoice_no}<br><small class="muted">${e.supplier_name}</small></td><td>${e.explanation}</td><td>${e.recommended_action}</td>
      <td>${e.owner}</td><td>${e.status}${e.resolution_note ? `<br><small class="muted">${e.resolution_note}</small>` : ""}</td>
      <td>${e.status === "open" ? `<button class="secondary" onclick="resolveExc('${e.id}')">Resolve</button>` : ""}</td></tr>`).join("")
    }</tbody></table>` : '<div class="muted">No exceptions. Clean close.</div>';
  $("resBox").innerHTML = j.results.length ? `<table><thead><tr><th>Invoice</th><th>Supplier</th><th>Source</th><th>Status</th><th>Taxable ₹</th><th>Tax ₹</th><th>Total ₹</th></tr></thead><tbody>${
    j.results.map(r => `<tr><td>${r.invoice_no}</td><td>${r.supplier_name}<br><small class="muted">${r.supplier_gstin}</small></td><td>${r.source}</td>
      <td>${r.status === "MATCHED" ? '<span class="pill ok">MATCHED</span>' : `<span class="pill block">${r.status}</span>`}</td>
      <td>${r.taxable}</td><td>${r.tax}</td><td>${r.total}</td></tr>`).join("")}</tbody></table>` : "";
  $("docBox").innerHTML = j.documents.map(d => `<div>📄 <b>${d.filename}</b> <span class="muted">(${d.kind}) ${d.extracted}</span></div>`).join("") || '<div class="muted">None yet</div>';
  $("commBox").innerHTML = j.communications.map(c => `<div style="margin-bottom:8px"><b>${c.channel}</b> → ${c.to_addr} <span class="muted">${c.created_at}</span><pre style="max-height:160px">${c.body}</pre></div>`).join("") || '<div class="muted">No messages sent yet</div>';
  $("auditBox").textContent = j.audit.map(a => `[${a.created_at}] ${a.actor} — ${a.action}: ${a.detail}`).join("\n");
  const base = `/api/jobs/${id}/package`;
  $("pkgJson").href = base + "?format=json"; $("pkgCsv").href = base + "?format=csv"; $("pkgHtml").href = base + "?format=html";
  // package links need the demo-user header - fetch via blob instead
  for (const [el, fmt] of [[$("pkgJson"), "json"], [$("pkgCsv"), "csv"], [$("pkgHtml"), "html"]]) {
    el.onclick = async (ev) => { ev.preventDefault();
      const r = await fetch(base + "?format=" + fmt, {headers: headers()});
      const blob = await r.blob(); const a = document.createElement("a");
      a.href = URL.createObjectURL(blob); a.download = `package-${id}.${fmt === "json" ? "json" : fmt}`; a.click(); };
  }
  window.scrollTo({top: document.getElementById("workspace").offsetTop - 10, behavior: "smooth"});
}

async function act(action, body) {
  try {
    const r = await api("POST", `/api/jobs/${currentJob}/${action}`, body);
    let msg = `Done — status: <b>${r.status || ""}</b>`;
    if (r.body) msg += `<br><br><b>${r.channel} draft sent to ${r.to}:</b><br>${r.body}`;
    if (r.summary) msg += `<br>Match ${r.summary.matched}/${r.summary.books_count} · eligible ITC ${inr(r.summary.itc_eligible_recommended)} · at risk ${inr(r.summary.itc_at_risk)}`;
    if (r.resolved != null) msg += `<br>Resolved ${r.resolved} client-owned exception(s); workflow resumed automatically.`;
    if (r.acknowledgement) msg += `<br>Filing acknowledgement: <b>${r.acknowledgement}</b>`;
    notice(msg); await loadAll();
  } catch (e) { notice(e.message, true); }
}
async function clientReply() {
  const note = prompt("Client reply / clarification received:", "Supplier confirmed - will upload corrected invoice in GSTR-1; ITC to be claimed as per 2B for now.");
  if (note === null) return;
  act("client-reply", {note});
}
async function resolveExc(id) {
  const note = prompt("Resolution note (recorded in audit trail):", "Verified with supplier invoice copy; corrected in workpaper.");
  if (note === null) return;
  try { await api("POST", `/api/jobs/${currentJob}/resolve-exception/${id}`, {note}); notice("Exception resolved."); await loadAll(); }
  catch (e) { notice(e.message, true); }
}
async function approve(override) {
  const note = override ? prompt("Override reason (recorded permanently in audit trail):", "Blocking items reviewed; ITC claimed only as per 2B, client confirmed in writing.") : "";
  if (override && note === null) return;
  act("approve", {override, note: note || ""});
}
async function uploadFile(input, kind) {
  const f = input.files[0]; if (!f) return;
  const text = await f.text();
  try {
    const r = await api("POST", `/api/jobs/${currentJob}/upload`, {kind, filename: f.name, content_text: text});
    notice(kind === "invoice_text"
      ? `Extracted: ${JSON.stringify(r.extracted)}<br>Confidence: ${JSON.stringify(r.confidence)}<br>Inserted into books: ${r.inserted}`
      : `Ingested ${r.rows} rows (${kind}). Reconciliation re-run. Status: ${r.status}`);
    await loadAll();
  } catch (e) { notice(e.message, true); }
  input.value = "";
}
async function addClient(ev) {
  ev.preventDefault();
  try {
    const r = await api("POST", "/api/clients", {name: $("ncName").value, gstin: $("ncGstin").value,
      state_code: $("ncState").value, contact_email: $("ncEmail").value});
    notice(`Client added (${r.client_id}); Nov 2026 GST job auto-created.`); await loadAll();
  } catch (e) { notice(e.message, true); }
}
loadAll();
