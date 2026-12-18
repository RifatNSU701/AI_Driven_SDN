import os
import json
import sys
import time
from typing import Optional
from sqlalchemy.orm import Session
from src.database import db_store, format_iso_datetime

IS_VERCEL = bool(os.getenv("VERCEL"))
IS_FROZEN = getattr(sys, "frozen", False)
BASE_DIR = (
    sys._MEIPASS
    if IS_FROZEN and hasattr(sys, "_MEIPASS")
    else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
APP_DATA_DIR = os.path.join(os.path.expanduser("~"), ".ai_sdn_cybersoc")
MODEL_DIR = os.path.join(BASE_DIR, "models")
METRICS_FILE = os.path.join(MODEL_DIR, "evaluation_metrics.json")


def _resolve_robustness_file() -> str:
    if IS_VERCEL and os.path.exists("/tmp/robustness_report.json"):
        return "/tmp/robustness_report.json"
    if IS_FROZEN:
        frozen_path = os.path.join(APP_DATA_DIR, "robustness_report.json")
        if os.path.exists(frozen_path):
            return frozen_path
    return os.path.join(MODEL_DIR, "robustness_report.json")


def generate_prometheus_metrics(db: Optional[Session], active_model: str) -> str:
    """Generates Prometheus-compatible plain-text scrape metrics for Grafana/Prometheus."""
    summary = db_store.get_metrics_summary()
    total_events = summary["total_flows"]
    quarantines = summary["quarantines"]
    allowed = summary["allows"]
    active_blocks = summary["active_quarantines"]
    avg_latency = round(float(summary["avg_latency_ms"]), 4)

    lines = [
        "# HELP sdn_telemetry_windows_total Total OpenFlow 1.3 telemetry windows analyzed",
        "# TYPE sdn_telemetry_windows_total counter",
        f"sdn_telemetry_windows_total {total_events}",
        "# HELP sdn_quarantine_actions_total Total automated OpenFlow quarantine actions enforced",
        "# TYPE sdn_quarantine_actions_total counter",
        f"sdn_quarantine_actions_total {quarantines}",
        "# HELP sdn_allow_actions_total Total benign flows allowed",
        "# TYPE sdn_allow_actions_total counter",
        f"sdn_allow_actions_total {allowed}",
        "# HELP sdn_active_isolated_hosts Current number of hosts isolated on OVS switch s1",
        "# TYPE sdn_active_isolated_hosts gauge",
        f"sdn_active_isolated_hosts {active_blocks}",
        "# HELP sdn_ml_inference_latency_ms Mean ML anomaly detection latency in milliseconds",
        "# TYPE sdn_ml_inference_latency_ms gauge",
        f"sdn_ml_inference_latency_ms {avg_latency}",
    ]

    if os.path.exists(METRICS_FILE):
        try:
            with open(METRICS_FILE, "r", encoding="utf-8") as f:
                benchmarks = json.load(f)
            lines.append("# HELP sdn_model_f1_score Verified F1 score per anomaly detection model")
            lines.append("# TYPE sdn_model_f1_score gauge")
            for b in benchmarks:
                model_label = b["model"].replace('"', "")
                lines.append(f'sdn_model_f1_score{{model="{model_label}"}} {b["f1_score"]}')
        except Exception:
            pass

    return "\n".join(lines) + "\n"


def generate_executive_markdown_report(db: Optional[Session], active_model: str) -> str:
    """Generates a downloadable Markdown/Audit Security Evaluation Report."""
    summary = db_store.get_metrics_summary()
    total_events = summary["total_flows"]
    quarantines = summary["quarantines"]
    policies = db_store.list_firewall_rules()
    audits = db_store.list_audit_logs(limit=15)

    benchmarks = []
    if os.path.exists(METRICS_FILE):
        with open(METRICS_FILE, "r", encoding="utf-8") as f:
            benchmarks = json.load(f)

    robustness = {}
    rob_file = _resolve_robustness_file()
    if os.path.exists(rob_file):
        with open(rob_file, "r", encoding="utf-8") as f:
            robustness = json.load(f)

    now_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    md = [
        "# AI-Powered SDN Threat Protection — Executive Security & Evaluation Report",
        f"**Generated At:** {now_str}  ",
        f"**Persistence Storage Mode:** `{summary['storage_mode']}`  ",
        f"**Active Detection Engine:** {active_model}  ",
        f"**Total Telemetry Windows Analyzed:** {total_events}  ",
        f"**Total Automated Quarantines Enforced:** {quarantines}  ",
        "",
        "---",
        "",
        "## 1. Multi-Algorithm Benchmark Summary",
        "| Model | Precision | Recall | F1-Score | False-Positive Rate | Latency (ms) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]

    for b in benchmarks:
        md.append(
            f"| **{b['model']}** | {b['precision']:.4f} | {b['recall']:.4f} | "
            f"{b['f1_score']:.4f} | {b['false_positive_rate']:.4f} | {b['latency_ms_per_sample']:.4f} ms |"
        )

    if robustness and "scenarios" in robustness:
        md.extend([
            "",
            "## 2. Phase 5 & 6 Robustness, Evasion & Unseen Traffic Stress-Test",
            "| Scenario | Category | Expected | Model Decision | Result | Latency (ms) |",
            "| :--- | :--- | :---: | :---: | :---: | :---: |",
        ])
        for s in robustness["scenarios"]:
            status = "PASS" if s["passed"] else "FAIL"
            md.append(
                f"| {s['name']} | {s['category']} | {s['expected']} | "
                f"{s['actual']} | **{status}** | {s['latency_ms']} ms |"
            )

    md.extend([
        "",
        "## 3. Active OpenFlow 1.3 Policy Rules",
        "| Rule ID | Target IP | Policy | Priority | Protected | Reason |",
        "| :---: | :--- | :--- | :---: | :---: | :--- |",
    ])
    for p in policies:
        protected_label = "YES" if p.get("is_protected") else "NO"
        md.append(
            f"| #{p['id']} | `{p['target_ip']}` | `{p['policy']}` | {p['priority']} | {protected_label} | {p['reason']} |"
        )

    md.extend([
        "",
        "## 4. Recent SOC Operator Audit Trail",
        "| Timestamp | Actor | Role | Action | Target | Details |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ])
    for a in audits:
        ts = format_iso_datetime(a.get("timestamp", ""))
        md.append(
            f"| {ts} | `{a['actor']}` | `{a['role']}` | `{a['action']}` | `{a.get('target', 'system')}` | {a['details']} |"
        )

    return "\n".join(md) + "\n"
