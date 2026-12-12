"""R2 Rule 9 pilot evaluation harness.

Runs three SYNTHETIC client-period workflows end-to-end against a throwaway
server/DB and computes the directive's metrics from the system's own counters
(human interventions, reviewer minutes), exception precision/recall against
hand-derived ground truth, extraction accuracy, completion/failure/recovery
rates and wall-clock time.

The output is labelled SYNTHETIC everywhere and must never be quoted as
customer/Phase-7 results. Real pilot metrics require authorised CA datasets
(Rule 9/Phase 7 - not yet run).

  python pilot_harness.py [--out pilot/synthetic_report.json]
"""
import argparse, base64, http.cookiejar, json, os, sys, tempfile, threading, time, urllib.request, urllib.error
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import server
server.COOKIE_SECURE = False  # local harness transport only

ROOT = os.path.dirname(os.path.abspath(__file__))
DATASET_LABEL = "SYNTHETIC - generated fixtures only, NOT customer data"


def compute_metrics(tp, fp, fn, interventions, workflows, reviewer_minutes,
                    extraction_correct, extraction_total, completed, total_workflows,
                    failures, recoveries, total_seconds):
    return {
        "exception_precision": (tp / (tp + fp)) if (tp + fp) else 1.0,
        "exception_recall": (tp / (tp + fn)) if (tp + fn) else 1.0,
        "human_interventions_per_client_period": (interventions / workflows) if workflows else 0,
        "avg_reviewer_minutes_per_client_period": (reviewer_minutes / workflows) if workflows else 0,
        "extraction_accuracy": (extraction_correct / extraction_total) if extraction_total else 1.0,
        "workflow_completion_rate": (completed / total_workflows) if total_workflows else 0,
        "failure_rate": (failures / total_workflows) if total_workflows else 0,
        "recovery_rate": (recoveries / failures) if failures else 1.0,
        "avg_seconds_per_workflow": (total_seconds / total_workflows) if total_workflows else 0,
    }


class MiniClient:
    def __init__(self, port):
        self.port = port
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = None

    def call(self, method, path, body=None, csrf=True):
        h = {"Content-Type": "application/json"}
        if csrf and method != "GET" and self.csrf:
            h["X-CSRF-Token"] = self.csrf
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", method=method,
                                     data=json.dumps(body).encode() if body is not None else None, headers=h)
        try:
            with self.opener.open(req) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def login(self, email, pw):
        code, data = self.call("POST", "/api/auth/login", {"email": email, "password": pw}, csrf=False)
        assert code == 200, data
        if data.get("mfa_enrollment_required"):  # CA forced-MFA (R3): enroll in harness
            self.csrf = data["csrf_token"]
            code, enr = self.call("POST", "/api/auth/mfa/enroll", {})
            assert code == 200, enr
            totp = server._totp_code(enr["secret"], int(time.time() // 30))
            code, conf = self.call("POST", "/api/auth/mfa/confirm", {"code": totp})
            assert code == 200, conf
        self.csrf = self.call("GET", "/api/auth/me")[1]["csrf_token"]


def _read(name):
    with open(os.path.join(ROOT, "sample_data", name)) as f:
        return f.read()


def run_synthetic(out_path=None, workdir=None):
    workdir = workdir or tempfile.mkdtemp()
    server.DB_PATH = os.path.join(workdir, "pilot.db")
    c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
    srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    ca = MiniClient(port); ca.login("ca@sharmaca.in", "SharmaCA@123")
    ca2 = MiniClient(port); ca2.login("ca2@sharmaca.in", "SharmaCA2@123")
    staff = MiniClient(port); staff.login("staff@sharmaca.in", "Staff@12345")
    scenarios = []
    totals = {"tp": 0, "fp": 0, "fn": 0, "interventions": 0, "audit_gap_proxy_minutes": 0,
              "ext_correct": 0, "ext_total": 0, "completed": 0, "failures": 0, "recoveries": 0, "seconds": 0.0}

    def create_client(name, gstin_base, state, qrmp=False):
        code, data = ca.call("POST", "/api/clients",
                             {"name": name, "gstin": server.legal_gstin(gstin_base), "state_code": state,
                              "contact_email": "pilot@example.in", "is_qrmp": "Y" if qrmp else "N"})
        assert code == 201, data
        # assign harness staff to the pilot client (client-level access is enforced)
        _c = server.conn()
        _sid = _c.execute("SELECT id FROM users WHERE email='staff@sharmaca.in'").fetchone()["id"]
        _c.execute("INSERT OR IGNORE INTO user_clients VALUES(?,?)", (_sid, data["client_id"]))
        _c.commit(); _c.close()
        return data["client_id"], f"job-{data['client_id']}-{server.current_period()}"

    def upload(job, kind, fname, text):
        return ca.call("POST", f"/api/jobs/{job}/upload", {"kind": kind, "filename": fname, "content_text": text})

    def finish_scenario(name, job, expected_excs, t0, failures, recoveries):
        code, d = ca.call("GET", f"/api/jobs/{job}")
        # Predicted = FINAL reconciliation output (open/awaiting/resolved at end).
        # Transient exceptions from intermediate books-only reruns end 'cleared'
        # and are not final predictions - counting them would measure upload order.
        predicted_all = {(e["type"], e["invoice_no"]) for e in d["exceptions"]
                         if e["severity"] != "info" and e["status"] != "cleared"}
        tp = len(predicted_all & expected_excs); fp = len(predicted_all - expected_excs); fn = len(expected_excs - predicted_all)
        seconds = time.monotonic() - t0
        bd = d.get("interventions_breakdown") or {}
        by_kind = bd.get("measured_by_kind_seconds") or {}
        row = {"scenario": name, "seconds": round(seconds, 2),
               "human_interventions": bd.get("human_interventions_total", d["human_interventions"]),
               "measured_staff_active_seconds": by_kind.get("staff_work", 0),
               "measured_ca_review_seconds": by_kind.get("ca_review", 0),
               "client_wait_seconds": bd.get("client_wait_seconds", 0),
               "audit_gap_proxy_minutes": bd.get("reviewer_minutes_measured", 0),
               "status": d["status"],
               "exceptions_expected": sorted(list(x) for x in expected_excs),
               "exceptions_predicted": sorted(list(x) for x in predicted_all),
               "tp": tp, "fp": fp, "fn": fn, "failures_injected": failures, "recoveries": recoveries}
        scenarios.append(row)
        totals.update({"tp": totals["tp"] + tp, "fp": totals["fp"] + fp, "fn": totals["fn"] + fn,
                       "interventions": totals["interventions"] + row["human_interventions"],
                       "audit_gap_proxy_minutes": totals["audit_gap_proxy_minutes"] + row["audit_gap_proxy_minutes"],
                       "completed": totals["completed"] + (1 if d["status"] in ("filed", "closed") else 0),
                       "failures": totals["failures"] + failures, "recoveries": totals["recoveries"] + recoveries,
                       "seconds": totals["seconds"] + seconds})
        return d

    def resolve_all(job):
        staff.call("POST", f"/api/jobs/{job}/timing", {"kind": "staff_work", "event": "start"})
        _, d = ca.call("GET", f"/api/jobs/{job}")
        for e in d["exceptions"]:
            if e["status"] in ("open", "awaiting_verification"):
                # four-eyes: staff uploads, second CA verifies (different user; CA-owned OK)
                code, up = staff.call("POST", f"/api/jobs/{job}/exceptions/{e['id']}/upload-evidence",
                                      {"filename": "evidence.txt", "content_type": "text/plain",
                                       "content_base64": base64.b64encode(b"pilot synthetic evidence").decode()})
                assert code == 201, up
                code, vf = ca2.call("POST", f"/api/jobs/{job}/exceptions/{e['id']}/verify-evidence",
                                    {"evidence_id": up["evidence_id"]})
                assert code == 200, vf
                resolver = ca if e["owner"] == "ca" else staff
                code, rr = resolver.call("POST", f"/api/jobs/{job}/resolve-exception/{e['id']}",
                                         {"note": "pilot synthetic verification", "evidence_id": up["evidence_id"]})
                assert code == 200, rr
        staff.call("POST", f"/api/jobs/{job}/timing", {"kind": "staff_work", "event": "stop"})

    def approve_and_close(job, ack):
        ca.call("POST", f"/api/jobs/{job}/timing", {"kind": "ca_review", "event": "start"})
        code, data = ca.call("POST", f"/api/jobs/{job}/approve", {"note": "pilot synthetic review"})
        assert code == 200, data
        ca.call("POST", f"/api/jobs/{job}/timing", {"kind": "ca_review", "event": "stop"})
        code, data = ca.call("POST", f"/api/jobs/{job}/record-filing", {"acknowledgement": ack})
        assert code == 200, data
        ca.call("POST", f"/api/jobs/{job}/close", {})

    try:
        # S1: clean matched workflow + extraction accuracy probe (before CSV replaces books)
        t0 = time.monotonic(); failures = recoveries = 0
        _, job1 = create_client("Pilot Clean Retail", "27AABCP1111A1Z", "27")
        code, ext = upload(job1, "invoice_text", "inv.txt", _read("invoice_text.txt"))
        expected_ext = {"supplier_gstin": "27AAKCS1234A1ZS", "invoice_no": "SI-777", "taxable": "15000.00",
                        "cgst": "1350.00", "sgst": "1350.00", "igst": "0.00", "total": "17700.00"}
        got = ext.get("extracted", {})
        totals["ext_correct"] += sum(1 for k, v in expected_ext.items() if got.get(k) == v)
        totals["ext_total"] += len(expected_ext)
        code, _ = upload(job1, "books", "bad.csv", "nope,header\n1,2")
        failures += 1
        clean = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,ims_status,itc_category,ims_applicable,itc_category_applicable\n"
                 "C-1,2026-11-01,27AAKCS1234A1ZS,MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,accepted,available,Y,Y\n"
                 "C-2,2026-11-02,07AAECM5678B2ZF,DL Supplier,20000.00,0.00,0.00,3600.00,23600.00,18,27,accepted,available,Y,Y\n")
        code, _ = upload(job1, "books", "books.csv", clean); assert code == 200
        code, _ = upload(job1, "gstr2b", "2b.csv", clean); assert code == 200
        recoveries += 1
        approve_and_close(job1, "ACK-PILOT-S1")
        finish_scenario("clean_matched", job1, set(), t0, failures, recoveries)

        # S2: original sample story (hand-derived expected exceptions)
        t0 = time.monotonic(); failures = recoveries = 0
        _, job2 = create_client("Pilot Sample Co", "27AABCP2222B1Z", "27")
        code, _ = upload(job2, "books", "bad.csv", "x,y\n1,2"); failures += 1
        upload(job2, "books", "purchase_register.csv", _read("purchase_register.csv")); recoveries += 1
        upload(job2, "gstr2b", "gstr2b.csv", _read("gstr2b.csv"))
        expected2 = {("AMOUNT_MISMATCH", "GJ-55"), ("TAX_MISMATCH", "TN-19"), ("MISSING_IN_2B", "MH-900"),
                     ("DUPLICATE_INVOICE", "SI-001"), ("INVALID_GSTIN", "XX-500"), ("MISSING_IN_2B", "XX-500"),
                     ("TAX_HEAD_MISMATCH", "DL-103"), ("PER_HEAD_MISMATCH", "DL-103"), ("MISSING_IN_BOOKS", "TN-88")}
        resolve_all(job2)
        approve_and_close(job2, "ACK-PILOT-S2")
        finish_scenario("sample_story", job2, expected2, t0, failures, recoveries)

        # S3: golden dataset (hand-derived expected exceptions, incl. PX-1 secondary missing-in-2B)
        t0 = time.monotonic(); failures = recoveries = 0
        cid3, job3 = create_client("Pilot Golden Co", "27AABCA7788B1Z", "27")
        # prior period (Oct) containing PX-1, so the Nov cross-period duplicate is real
        code, data = ca.call("POST", "/api/jobs", {"client_id": cid3, "period": "2026-10"})
        prior_job = data["job_id"]
        px_csv = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply\n"
                  "PX-1,2026-10-05,27AAKCS1234A1ZS,MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27\n")
        upload(prior_job, "books", "oct_books.csv", px_csv)
        upload(job3, "books", "golden_books.csv", _read("golden_books.csv"))
        upload(job3, "gstr2b", "golden_gstr2b.csv", _read("golden_gstr2b.csv"))
        # R5 semantics: PX-1 prior job was books-only (never approved/filed) -> CROSS_PERIOD_BOOK_REPEAT,
        # not a claimed duplicate; import/ISD without verified evidence docs raise *_UNVERIFIED.
        expected3 = {("IMS_PENDING", "INV-A2"), ("ITC_UNAVAILABLE", "INV-A3"), ("RCM_ITC_CONDITIONAL", "RCM-1"),
                     ("CROSS_PERIOD_BOOK_REPEAT", "PX-1"), ("MISSING_IN_2B", "PX-1"),
                     ("IMPORT_EVIDENCE_UNVERIFIED", "INV-IMP"), ("ISD_EVIDENCE_UNVERIFIED", "ISD-1"),
                     ("TAX_HEAD_MISMATCH", "POS-1"), ("PER_HEAD_MISMATCH", "POS-1"),
                     ("TAX_HEAD_MISMATCH", "INV-R2"), ("PER_HEAD_MISMATCH", "INV-R2"),
                     ("RECIPIENT_MISMATCH", "REC-1"), ("ITC_REVERSAL", "INV-REV"), ("IMS_REJECTED", "INV-IMSR")}
        resolve_all(job3)
        approve_and_close(job3, "ACK-PILOT-S3")
        finish_scenario("golden_dataset", job3, expected3, t0, failures, recoveries)

        # R8 WS7: aggregates from explicit timing events ONLY. The audit-gap proxy is
        # reported separately and never feeds any reviewer-minutes metric.
        _staff_secs = sum(s["measured_staff_active_seconds"] for s in scenarios)
        _ca_secs = sum(s["measured_ca_review_seconds"] for s in scenarios)
        _wait_secs = sum(s["client_wait_seconds"] for s in scenarios)
        metrics = compute_metrics(totals["tp"], totals["fp"], totals["fn"], totals["interventions"],
                                  len(scenarios), _ca_secs / 60.0, totals["ext_correct"], totals["ext_total"],
                                  totals["completed"], len(scenarios), totals["failures"], totals["recoveries"],
                                  totals["seconds"])
        metrics.update({
            "measured_staff_active_seconds_total": _staff_secs,
            "measured_ca_review_seconds_total": _ca_secs,
            "measured_client_wait_seconds_total": _wait_secs,
            "avg_measured_ca_review_minutes_per_client_period": round((_ca_secs / 60.0) / len(scenarios), 3) if scenarios else 0,
        })
        metrics["avg_reviewer_minutes_per_client_period"] = metrics["avg_measured_ca_review_minutes_per_client_period"]
        report = {"dataset_label": DATASET_LABEL, "phase7_complete": False,
                  "estimated_time_saved": None,
                  "timing_basis": "explicit staff_work/ca_review timing events (measured active seconds) + client_wait from awaiting_client intervals; audit-gap proxy reported separately, never as measured time",
                  "reviewer_minutes_basis": "audit-gap proxy only (reviewer_minutes_measured in server metrics); pilot aggregates below use explicit timing events",
                  "note": "Synthetic harness measurements only. Phase 7 requires >=50 authorised real client-periods over two cycles; not run.",
                  "scenarios": scenarios, "aggregate": metrics,
                  "totals": {k: totals[k] for k in ("tp", "fp", "fn", "interventions", "audit_gap_proxy_minutes", "completed", "failures", "recoveries")}}
        if out_path:
            os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
            with open(out_path, "w") as f:
                json.dump(report, f, indent=2)
        return report
    finally:
        srv.shutdown(); srv.server_close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "pilot", "synthetic_report.json"))
    args = ap.parse_args()
    report = run_synthetic(out_path=args.out)
    print(f"dataset: {report['dataset_label']}")
    print(json.dumps(report["aggregate"], indent=2))
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
