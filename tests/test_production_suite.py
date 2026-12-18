import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from fastapi.testclient import TestClient
from src.api_server import app
from src.database import build_supabase_headers

client = TestClient(app)


def run_all_checks():
    print("=== RUNNING 13-SUBSYSTEM SUPER MASTER-GRADE VERIFICATION SUITE ===")

    # 1. Health, Dashboard Runtime Context & Multi-Algorithm Engine Availability
    r = client.get("/health")
    assert r.status_code == 200
    health_data = r.json()
    assert len(health_data["available_models"]) == 6
    assert health_data["storage_mode"] in ("supabase_cloud", "local_sqlite")
    ctx = health_data["runtime_context"]
    assert ctx["deployment_mode"] in ("LIVE_OPENFLOW", "SANDBOX_SIMULATOR")
    assert ctx["storage_mode"] == health_data["storage_mode"]
    assert "total_flows" in ctx and "active_quarantines" in ctx and "active_rate_limits" in ctx
    assert set(["10.10.10.1", "10.0.0.1", "10.0.0.4"]).issubset(set(ctx["protected_hosts"]))

    r_dash = client.get("/api/dashboard")
    assert r_dash.status_code == 200
    dash_data = r_dash.json()
    assert dash_data["storage_mode"] == health_data["storage_mode"]
    assert dash_data["runtime_context"]["deployment_mode"] == ctx["deployment_mode"]
    print(f"[PASS] 1/13 Health & Dashboard Runtime Context ({health_data['storage_mode']} | {ctx['deployment_mode']})")

    # 2. JWT Authentication (Admin & Analyst Login)
    r_adm = client.post("/api/auth/login", json={"username": "admin", "password": "Admin@SDN2026"})
    r_ana = client.post("/api/auth/login", json={"username": "analyst", "password": "Analyst@SDN2026"})
    assert r_adm.status_code == 200 and r_ana.status_code == 200
    admin_token = r_adm.json()["access_token"]
    analyst_token = r_ana.json()["access_token"]
    admin_hdr = {"Authorization": f"Bearer {admin_token}"}
    analyst_hdr = {"Authorization": f"Bearer {analyst_token}"}
    print("[PASS] 2/13 JWT Authentication Tokens Issued (Admin & Analyst)")

    # 3. Enforced JWT RBAC (Analyst Blocked on Destructive Route, Admin Allowed)
    r_forbidden = client.delete("/api/events/clear", headers=analyst_hdr)
    assert r_forbidden.status_code == 403
    r_allowed = client.delete("/api/events/clear", headers=admin_hdr)
    assert r_allowed.status_code == 200
    print("[PASS] 3/13 Strict JWT RBAC Enforced (Analyst=403 Forbidden | Admin=200 OK)")

    # 4. High-Volume Benign Traffic False-Positive Check
    r = client.post("/api/simulate", json={"scenario": "high_vol"})
    assert r.status_code == 200
    res = r.json()
    assert res["action"] == "allow" and res["threat_type"] in ("benign", "high_vol_benign")
    print(f"[PASS] 4/13 Zero False-Positive Check on High-Volume Burst ({res['threat_type']} | {res['inference_latency_ms']} ms)")

    # 5. Multi-Class Attack Detection & Mathematical XAI Attribution
    r = client.post("/api/simulate", json={"scenario": "kali_attack"})
    assert r.status_code == 200
    res = r.json()
    assert res["action"] == "quarantine" and "XAI weight" in res["explanation"]
    print(f"[PASS] 5/13 Kali Multi-Vector Quarantine & Mathematical XAI ({res['threat_type']} | Drift={res['drift_index']})")

    # 6. Binary .pcap Packet Capture Ingestion & Feature Extraction
    r_pcap = client.post("/api/pcap/analyze_samples")
    assert r_pcap.status_code == 200
    pcap_data = r_pcap.json()
    assert pcap_data["files_processed"] == 4 and pcap_data["flows_evaluated"] >= 4
    print(f"[PASS] 6/13 Real Binary .pcap Packet-to-Flow Extractor ({pcap_data['files_processed']} .pcap files parsed)")

    # 7. Surgical OpenFlow 1.3 Rate-Limiting Policy & Control-Plane Telemetry
    r = client.post(
        "/api/policies/enforce",
        headers=admin_hdr,
        json={"target_ip": "10.0.0.3", "rule_type": "rate_limit", "rate_kbps": 512, "protocol": "tcp", "reason": "Test OFPMeterMod"},
    )
    assert r.status_code == 200
    stats = client.get("/api/stats").json()
    assert "10.0.0.3" in stats["rate_limited_ips"]
    print(f"[PASS] 7/13 OpenFlow 1.3 Rate-Limit Policy & Control-Plane Telemetry (CPU={stats['control_plane']['controller_cpu_pct']}%)")

    # 8. Dynamic Host Unblock Verification
    client.post("/api/policies/unblock", headers=admin_hdr, json={"target_ip": "10.10.10.2"})
    client.post("/api/policies/unblock", headers=admin_hdr, json={"target_ip": "10.0.0.3"})
    stats = client.get("/api/stats").json()
    assert "10.10.10.2" not in stats["blocked_ips"] and "10.0.0.3" not in stats["rate_limited_ips"]
    print("[PASS] 8/13 Dynamic OpenFlow Policy Unblock Verified")

    # 9. Robustness & Evasion Suite Endpoint
    r = client.get("/api/robustness")
    assert r.status_code == 200 and r.json()["pass_rate_pct"] == 100.0
    print(f"[PASS] 9/13 Robustness & Evasion Suite Verified (9/9 Pass | {r.json()['max_throughput_flows_per_sec']:,} flows/s)")

    # 10. Prometheus Metrics & Executive Report Export
    r_prom = client.get("/metrics/prometheus")
    r_rep = client.get("/api/reports/executive")
    assert r_prom.status_code == 200 and "sdn_telemetry_windows_total" in r_prom.text
    assert r_rep.status_code == 200 and "Executive Security & Evaluation Report" in r_rep.text
    print("[PASS] 10/13 Prometheus Metrics & Executive Markdown Report Generator Verified")

    # 11. Persistent Flow History Lifecycle: Write -> Read/Filter -> Single-Row Delete -> Clear History
    r_benign = client.post("/api/simulate", json={"scenario": "benign"})
    r_attack = client.post("/api/simulate", json={"scenario": "kali_attack"})
    assert r_benign.status_code == 200 and r_attack.status_code == 200
    benign_id = r_benign.json()["id"]
    attack_id = r_attack.json()["id"]
    assert benign_id is not None and attack_id is not None

    r_hist = client.get("/api/history/flows?limit=50&offset=0&action=quarantine&search=10.10.10.2")
    assert r_hist.status_code == 200
    hist_data = r_hist.json()
    assert hist_data["total"] >= 1
    matched = [f for f in hist_data["flows"] if f["id"] == attack_id]
    assert len(matched) == 1
    assert matched[0]["live_rule_status"] == "QUARANTINE"
    assert isinstance(matched[0]["xai_json"], dict) and isinstance(matched[0]["votes_json"], dict)

    r_del_one = client.delete(f"/api/history/flows/{benign_id}", headers=admin_hdr)
    assert r_del_one.status_code == 200 and r_del_one.json()["deleted_id"] == benign_id
    r_del_missing = client.delete(f"/api/history/flows/{benign_id}", headers=admin_hdr)
    assert r_del_missing.status_code == 404

    r_hist_after = client.get("/api/history/flows?limit=100&offset=0")
    assert r_hist_after.status_code == 200
    ids_after = {f["id"] for f in r_hist_after.json()["flows"]}
    assert benign_id not in ids_after and attack_id in ids_after

    r_clear_flows = client.delete("/api/history/flows", headers=admin_hdr)
    assert r_clear_flows.status_code == 200 and r_clear_flows.json()["status"] == "cleared"
    r_hist_empty = client.get("/api/history/flows?limit=100&offset=0")
    assert r_hist_empty.status_code == 200 and r_hist_empty.json()["total"] == 0 and r_hist_empty.json()["flows"] == []
    client.delete("/api/firewall/rule/10.10.10.2", headers=admin_hdr)
    print("[PASS] 11/13 Persistent Flow Write -> Filter/Enrich -> Single Delete -> Clear History Verified")

    # 12. Manual Firewall Rules (QUARANTINE, RATE_LIMIT, WHITELIST) -> Unblock -> Protected Host 400
    test_ip = "10.0.0.99"
    for payload, expected_policy, expected_rate in [
        ({"target_ip": test_ip, "policy": "QUARANTINE", "reason": "Manual Quarantine Test"}, "QUARANTINE", None),
        ({"target_ip": test_ip, "policy": "RATE_LIMIT", "rate_limit_kbps": 256, "protocol_match": "TCP", "reason": "Manual QoS Test"}, "RATE_LIMIT", 256),
        ({"target_ip": test_ip, "policy": "WHITELIST", "reason": "Manual Whitelist Test"}, "WHITELIST", None),
    ]:
        r_rule = client.post("/api/firewall/rule", headers=admin_hdr, json=payload)
        assert r_rule.status_code == 200, r_rule.text
        rule_obj = r_rule.json()["rule"]
        assert rule_obj["target_ip"] == test_ip
        assert rule_obj["policy"] == expected_policy
        assert rule_obj["rate_limit_kbps"] == expected_rate

    r_unblock = client.delete(f"/api/firewall/rule/{test_ip}", headers=admin_hdr)
    assert r_unblock.status_code == 200 and r_unblock.json()["removed_count"] >= 1
    policies_after = client.get("/api/policies").json()
    assert all(p["target_ip"] != test_ip for p in policies_after)

    for protected_ip in ("10.0.0.1", "10.10.10.1", "10.0.0.4"):
        r_prot_post = client.post(
            "/api/firewall/rule",
            headers=admin_hdr,
            json={"target_ip": protected_ip, "policy": "QUARANTINE", "reason": "Should fail"},
        )
        assert r_prot_post.status_code == 400
        r_prot_del = client.delete(f"/api/firewall/rule/{protected_ip}", headers=admin_hdr)
        assert r_prot_del.status_code == 400
    print("[PASS] 12/13 Manual Firewall Rules (QUARANTINE/RATE_LIMIT/WHITELIST), Unblock & Protected-Host 400 Verified")

    # 13. Strict RBAC on New Mutations + Persistent Audit Trail + Supabase Header Format Check
    sb_secret_hdrs = build_supabase_headers("sb_secret_example_token")
    assert "Authorization" not in sb_secret_hdrs and sb_secret_hdrs["apikey"] == "sb_secret_example_token"
    jwt_hdrs = build_supabase_headers("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.sig")
    assert jwt_hdrs["Authorization"].startswith("Bearer eyJ") and "apikey" in jwt_hdrs

    rbac_calls = [
        ("POST", "/api/firewall/rule", {"target_ip": "10.0.0.88", "policy": "QUARANTINE"}),
        ("DELETE", "/api/firewall/rule/10.0.0.88", None),
        ("DELETE", "/api/history/flows/999999", None),
        ("DELETE", "/api/history/flows", None),
        ("DELETE", "/api/history/audit", None),
    ]
    for method, url, body in rbac_calls:
        r_unauth = client.request(method, url, json=body)
        assert r_unauth.status_code == 401, f"Expected 401 for unauthenticated {method} {url}, got {r_unauth.status_code}"
        r_ana_deny = client.request(method, url, headers=analyst_hdr, json=body)
        assert r_ana_deny.status_code == 403, f"Expected 403 for analyst {method} {url}, got {r_ana_deny.status_code}"

    r_audit_before = client.get("/api/history/audit?limit=100")
    assert r_audit_before.status_code == 200 and len(r_audit_before.json()["logs"]) >= 1

    r_audit_clear = client.delete("/api/history/audit", headers=admin_hdr)
    assert r_audit_clear.status_code == 200 and r_audit_clear.json()["audit_recorded"] is True
    r_audit_after = client.get("/api/history/audit?limit=100")
    assert r_audit_after.status_code == 200
    logs_after = r_audit_after.json()["logs"]
    assert len(logs_after) == 1 and logs_after[0]["action"] == "CLEAR_AUDIT_LOGS" and logs_after[0]["actor"] == "admin"
    print("[PASS] 13/13 Strict RBAC (Unauth=401, Analyst=403, Admin=200), Audit Trail & Key Headers Verified")

    print("\n[+] ALL 13 SUPER MASTER-GRADE SUBSYSTEMS VERIFIED WITH 0 ERRORS!")


if __name__ == "__main__":
    run_all_checks()
