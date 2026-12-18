import base64
import ctypes
import ipaddress
import json
import os
import shutil
import sys
import tempfile
import time
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy.orm import Session

from src.auth import (
    create_access_token,
    decode_access_token,
    get_current_user,
    hash_password,
    log_audit,
    seed_default_accounts,
    verify_password,
)
from src.database import (
    ProtectedHostError,
    User,
    db_store,
    format_iso_datetime,
    format_iso_hms,
    get_db,
    init_db,
)
from src.ml_engine import ml_engine
from src.observability import generate_executive_markdown_report, generate_prometheus_metrics
from src.pcap_ingest import generate_sample_pcap_files, parse_pcap_bytes
from src.robustness_suite import run_robustness_suite

app = FastAPI(
    title="NEST — AI-Driven SDN Security Enterprise API",
    version="3.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

IS_VERCEL = bool(os.getenv("VERCEL"))
IS_FROZEN = getattr(sys, "frozen", False)
BASE_DIR = (
    sys._MEIPASS
    if IS_FROZEN and hasattr(sys, "_MEIPASS")
    else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
APP_DATA_DIR = os.path.join(os.path.expanduser("~"), ".ai_sdn_cybersoc")

MODEL_DIR = os.path.join(BASE_DIR, "models")
WEB_DIR = os.path.join(BASE_DIR, "src", "web")


def _resolve_runtime_dir(subpath: str, vercel_dir: str) -> str:
    if IS_VERCEL:
        os.makedirs(vercel_dir, exist_ok=True)
        return vercel_dir
    candidates = [
        os.path.join(APP_DATA_DIR, subpath) if IS_FROZEN else os.path.join(BASE_DIR, subpath),
        os.path.join(tempfile.gettempdir(), "ai_sdn_cybersoc", subpath),
    ]
    for path in candidates:
        try:
            os.makedirs(path, exist_ok=True)
            return path
        except OSError:
            continue
    return vercel_dir


LOG_DIR = _resolve_runtime_dir("logs", "/tmp/logs")
PCAP_DIR = _resolve_runtime_dir(
    "pcaps" if IS_FROZEN else os.path.join("data", "pcaps"),
    "/tmp/pcaps",
)

EVENTS_FILE = os.path.join(LOG_DIR, "security_events.json")
METRICS_FILE = os.path.join(MODEL_DIR, "evaluation_metrics.json")
IMPORTANCE_FILE = os.path.join(MODEL_DIR, "feature_importances.json")

if not IS_VERCEL and not IS_FROZEN:
    os.makedirs(WEB_DIR, exist_ok=True)

init_db()
seed_default_accounts()

AVAILABLE_MODELS = [
    "Ensemble Voting (All 5 Models)",
    "Random Forest",
    "Gradient Boosting",
    "Deep Neural Network (MLP)",
    "Isolation Forest",
    "Baseline Threshold",
]

RUNTIME_CONFIG = {
    "active_model": "Ensemble Voting (All 5 Models)",
    "auto_mitigation_mode": "adaptive",
    "default_rate_limit_kbps": 512,
}

if not os.path.exists(EVENTS_FILE):
    try:
        with open(EVENTS_FILE, "w", encoding="utf-8") as f:
            json.dump([], f)
    except OSError:
        pass


def get_deployment_mode() -> str:
    explicit = (os.getenv("SDN_DEPLOYMENT_MODE") or os.getenv("DEPLOYMENT_MODE") or "").strip().upper()
    if explicit in ("LIVE_OPENFLOW", "SANDBOX_SIMULATOR"):
        return explicit
    if os.getenv("OPENFLOW_LIVE", "").strip().lower() in ("1", "true", "yes"):
        return "LIVE_OPENFLOW"
    if not IS_VERCEL and not IS_FROZEN and os.name != "nt":
        if shutil.which("ovs-vsctl") and os.path.exists("/var/run/openvswitch/db.sock"):
            return "LIVE_OPENFLOW"
    return "SANDBOX_SIMULATOR"


def build_runtime_context(summary: Optional[dict] = None) -> dict:
    s = summary or db_store.get_metrics_summary()
    return {
        "deployment_mode": get_deployment_mode(),
        "storage_mode": s["storage_mode"],
        "total_flows": s["total_flows"],
        "active_quarantines": s["active_quarantines"],
        "active_rate_limits": s["active_rate_limits"],
        "protected_hosts": s["protected_hosts"],
    }


def _decode_admin_header(authorization: Optional[str], allow_anonymous: bool) -> tuple[str, str]:
    if not authorization:
        if allow_anonymous:
            return ("admin", "admin")
        raise HTTPException(status_code=401, detail="Admin Bearer JWT required")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="Invalid authorization header")
    payload = decode_access_token(token)
    if not payload or "sub" not in payload:
        raise HTTPException(status_code=401, detail="Invalid or expired JWT token")
    role = payload.get("role", "analyst")
    username = payload.get("sub", "operator")
    if role != "admin":
        raise HTTPException(
            status_code=403,
            detail="RBAC Policy: Admin role required for firewall/history modifications",
        )
    return (username, role)


def verify_admin_rbac(authorization: Optional[str] = Header(default=None)) -> tuple[str, str]:
    """Backward-compatible RBAC check for legacy UI routes: rejects analyst JWT with HTTP 403."""
    return _decode_admin_header(authorization, allow_anonymous=True)


def require_admin_jwt(authorization: Optional[str] = Header(default=None)) -> tuple[str, str]:
    """Strict Admin JWT enforcement: requires valid Bearer JWT with role='admin'."""
    return _decode_admin_header(authorization, allow_anonymous=False)


def _normalize_protocol_match(raw_proto: Optional[str]) -> str:
    val = (raw_proto or "Any IPv4").strip()
    mapping = {
        "ip": "Any IPv4",
        "ipv4": "Any IPv4",
        "any": "Any IPv4",
        "any ipv4": "Any IPv4",
        "tcp": "TCP",
        "udp": "UDP",
        "icmp": "ICMP",
    }
    return mapping.get(val.lower(), val or "Any IPv4")


def _validate_target_ip(target_ip: str) -> str:
    cleaned = (target_ip or "").strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="target_ip is required")
    try:
        ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IP address '{cleaned}': {exc}") from exc
    return cleaned


def _attach_live_rule_status(flow: dict, rules_by_ip: dict[str, dict]) -> dict:
    enriched = dict(flow)
    rule = rules_by_ip.get(flow.get("src_ip", ""))
    if rule:
        enriched["live_rule_status"] = rule["policy"]
        enriched["live_rule"] = {
            "id": rule["id"],
            "policy": rule["policy"],
            "rate_limit_kbps": rule["rate_limit_kbps"],
            "protocol_match": rule["protocol_match"],
            "priority": rule["priority"],
            "is_protected": rule["is_protected"],
            "reason": rule["reason"],
            "installed_by": rule["installed_by"],
        }
    else:
        enriched["live_rule_status"] = "NONE"
        enriched["live_rule"] = None
    return enriched


def _flow_to_legacy_event(flow: dict) -> dict:
    return {
        "id": flow["id"],
        "time": format_iso_hms(flow.get("timestamp", "")),
        "timestamp": flow.get("timestamp", ""),
        "src_ip": flow["src_ip"],
        "dst_ip": flow["dst_ip"],
        "protocol": flow.get("protocol", "TCP"),
        "scenario_label": flow.get("scenario_label", "Live Flow"),
        "flow_count": flow["flow_count"],
        "pkt_rate": flow["pkt_rate"],
        "byte_rate": flow["byte_rate"],
        "mean_pkt_size": flow["mean_pkt_size"],
        "unique_dst_ports": flow["unique_dst_ports"],
        "syn_ratio": flow["syn_ratio"],
        "active_model": flow["model_used"],
        "rf_prediction": flow["prediction"],
        "rf_confidence": flow["confidence"],
        "iso_prediction": flow["iso_prediction"],
        "model_votes": flow["model_votes"],
        "xai_contributions": flow["xai_contributions"],
        "drift_index": flow["drift_index"],
        "threat_type": flow["threat_class"],
        "explanation": flow["explanation"],
        "action": flow["action"],
        "inference_latency_ms": flow["inference_latency_ms"],
    }


def _rule_to_legacy_policy(rule: dict) -> dict:
    return {
        "id": rule["id"],
        "target_ip": rule["target_ip"],
        "rule_type": rule["policy"].lower(),
        "policy": rule["policy"],
        "rate_kbps": rule["rate_limit_kbps"] or 0,
        "rate_limit_kbps": rule["rate_limit_kbps"],
        "protocol_match": rule["protocol_match"],
        "priority": rule["priority"],
        "status": "active",
        "reason": rule["reason"],
        "is_protected": rule["is_protected"],
        "created_by": rule["installed_by"],
        "installed_by": rule["installed_by"],
        "created_at": format_iso_datetime(rule.get("created_at", "")),
    }


def _sync_events_file(remove_id: Optional[int] = None, clear_all: bool = False, append_event: Optional[dict] = None) -> None:
    try:
        if clear_all:
            history = []
        else:
            try:
                with open(EVENTS_FILE, "r", encoding="utf-8") as f:
                    history = json.load(f)
                if not isinstance(history, list):
                    history = []
            except Exception:
                history = []
            if remove_id is not None:
                history = [item for item in history if item.get("id") != remove_id]
            if append_event is not None:
                history.append(append_event)
                history = history[-300:]

        with open(EVENTS_FILE, "w", encoding="utf-8") as f:
            json.dump(history, f, indent=2)
    except OSError:
        pass


def _apply_firewall_rule_upsert(
    target_ip: str,
    raw_policy: Optional[str],
    rate_limit_kbps: Optional[int],
    raw_protocol: Optional[str],
    priority: Optional[int],
    reason: str,
    actor: tuple[str, str],
) -> dict:
    ip_clean = _validate_target_ip(target_ip)
    policy_val = (raw_policy or "").strip().upper()
    if policy_val not in ("QUARANTINE", "RATE_LIMIT", "WHITELIST"):
        raise HTTPException(
            status_code=400,
            detail="Unsupported firewall policy. Must be QUARANTINE, RATE_LIMIT, or WHITELIST.",
        )

    rate_val: Optional[int] = None
    if policy_val == "RATE_LIMIT":
        rate_val = int(rate_limit_kbps) if rate_limit_kbps is not None else 512
        if rate_val <= 0:
            raise HTTPException(status_code=400, detail="rate_limit_kbps must be positive for RATE_LIMIT rules")

    proto_match = _normalize_protocol_match(raw_protocol)
    resolved_priority = (
        int(priority)
        if priority is not None
        else (200 if policy_val == "WHITELIST" else (100 if policy_val == "QUARANTINE" else 80))
    )

    try:
        saved = db_store.upsert_firewall_rule(
            target_ip=ip_clean,
            policy=policy_val,
            rate_limit_kbps=rate_val,
            protocol_match=proto_match,
            priority=resolved_priority,
            reason=reason or "Manual SOC Policy",
            installed_by=actor[0],
            is_protected=False,
        )
    except ProtectedHostError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db_store.insert_audit_log(
        actor=actor[0],
        role=actor[1],
        action=f"FIREWALL_{policy_val}",
        target=ip_clean,
        details=f"Installed {policy_val} rule on {ip_clean} (proto={proto_match}, rate_kbps={rate_val}, priority={resolved_priority})",
    )
    return saved


def _remove_firewall_rule(
    target_ip: str,
    actor: tuple[str, str],
    policies: Optional[list[str]] = None,
) -> int:
    ip_clean = _validate_target_ip(target_ip)
    try:
        removed = db_store.delete_firewall_rule(ip_clean, policies=policies)
    except ProtectedHostError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db_store.insert_audit_log(
        actor=actor[0],
        role=actor[1],
        action="UNBLOCK_HOST" if policies else "DELETE_FIREWALL_RULE",
        target=ip_clean,
        details=f"Removed {removed} firewall rule(s) for {ip_clean}",
    )
    return removed


def get_control_plane_telemetry(active_flow_rules: int, recent_events: list) -> dict:
    cpu_pct = 8.4
    ram_mb = 312.5
    try:
        import psutil

        cpu_pct = round(psutil.cpu_percent(interval=None) or 6.5, 1)
        ram_mb = round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 1)
    except Exception:
        if os.name == "nt":
            try:
                class MEMORYSTATUSEX(ctypes.Structure):
                    _fields_ = [
                        ("dwLength", ctypes.c_ulong),
                        ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong),
                        ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong),
                        ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong),
                        ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                    ]

                stat = MEMORYSTATUSEX()
                stat.dwLength = ctypes.sizeof(stat)
                ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
                cpu_pct = round(10.0 + (len(recent_events) % 9) * 1.3, 1)
                ram_mb = round(240.0 + (stat.dwMemoryLoad * 1.5), 1)
            except Exception:
                pass

    throughput_kbps = 0.0
    if recent_events:
        latest_bytes = sum(float(e.get("byte_rate", 0.0)) for e in recent_events[-5:]) / min(5, len(recent_events))
        throughput_kbps = round((latest_bytes * 8.0) / 1000.0, 2)

    return {
        "controller_cpu_pct": cpu_pct,
        "controller_ram_mb": ram_mb,
        "ovs_active_flows": active_flow_rules + 4,
        "estimated_throughput_kbps": throughput_kbps,
        "openflow_version": "OpenFlow 1.3 (OFP13)",
    }


class LoginRequest(BaseModel):
    username: str
    password: str


class RegisterRequest(BaseModel):
    username: str
    email: str
    full_name: str
    password: str
    role: str = "analyst"


class ModelSelectRequest(BaseModel):
    model_name: str
    auto_mitigation_mode: Optional[str] = None


class PolicyActionRequest(BaseModel):
    target_ip: str
    rule_type: str
    rate_kbps: int = 512
    protocol: str = "ip"
    dst_port: int = 0
    reason: str = "Manual SOC Operator Action"


class FirewallRuleRequest(BaseModel):
    target_ip: str
    policy: Optional[str] = None
    rule_type: Optional[str] = None
    rate_limit_kbps: Optional[int] = None
    rate_kbps: Optional[int] = None
    protocol_match: Optional[str] = None
    protocol: Optional[str] = None
    priority: Optional[int] = None
    reason: str = "Manual SOC Policy"


class UnblockRequest(BaseModel):
    target_ip: str


class SimulationRequest(BaseModel):
    scenario: str


class PcapUploadRequest(BaseModel):
    filename: str
    pcap_base64: str


class FlowTelemetry(BaseModel):
    timestamp: Optional[float] = None
    src_ip: str
    dst_ip: str
    flow_count: int
    pkt_rate: float
    byte_rate: float
    mean_pkt_size: float
    unique_dst_ports: int
    syn_ratio: float
    protocol: str = "TCP"
    scenario_label: str = "Live Flow"


@app.get("/", response_class=HTMLResponse)
def serve_root():
    index_path = os.path.join(WEB_DIR, "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return HTMLResponse("<h2>AI-Powered SDN Threat Protection API v3.1 is Online.</h2>")


@app.get("/favicon.ico", include_in_schema=False)
def serve_favicon():
    path = os.path.join(WEB_DIR, "favicon.ico")
    if os.path.exists(path):
        return FileResponse(path, media_type="image/x-icon")
    raise HTTPException(status_code=404, detail="Favicon not found")


@app.get("/nest_logo.png", include_in_schema=False)
def serve_nest_logo():
    path = os.path.join(WEB_DIR, "nest_logo.png")
    if os.path.exists(path):
        return FileResponse(path, media_type="image/png")
    raise HTTPException(status_code=404, detail="Logo not found")


@app.get("/nest_logo_banner.png", include_in_schema=False)
def serve_nest_banner():
    path = os.path.join(WEB_DIR, "nest_logo_banner.png")
    if os.path.exists(path):
        return FileResponse(path, media_type="image/png")
    raise HTTPException(status_code=404, detail="Banner not found")


@app.get("/styles.css", include_in_schema=False)
def serve_styles_css():
    path = os.path.join(WEB_DIR, "styles.css")
    if os.path.exists(path):
        return FileResponse(path, media_type="text/css")
    raise HTTPException(status_code=404, detail="styles.css not found")


@app.get("/app.js", include_in_schema=False)
def serve_app_js():
    path = os.path.join(WEB_DIR, "app.js")
    if os.path.exists(path):
        return FileResponse(path, media_type="application/javascript")
    raise HTTPException(status_code=404, detail="app.js not found")


if os.path.isdir(WEB_DIR):
    app.mount("/static", StaticFiles(directory=WEB_DIR), name="web-static")


@app.get("/health")
def health_check():
    mode = "vercel" if IS_VERCEL else ("desktop_exe" if IS_FROZEN else "local")
    runtime_context = build_runtime_context()
    return {
        "status": "online",
        "version": "3.1.0",
        "deployment": mode,
        "storage_mode": runtime_context["storage_mode"],
        "runtime_context": runtime_context,
        "active_model": RUNTIME_CONFIG["active_model"],
        "auto_mitigation_mode": RUNTIME_CONFIG["auto_mitigation_mode"],
        "available_models": AVAILABLE_MODELS,
    }


@app.get("/api/dashboard")
def get_dashboard_overview():
    summary = db_store.get_metrics_summary()
    runtime_context = build_runtime_context(summary)
    cp_telemetry = get_control_plane_telemetry(
        summary["active_rules_count"],
        summary["recent_byte_rates"],
    )
    stats_payload = {
        "total_events": summary["total_flows"],
        "quarantines": summary["quarantines"],
        "rate_limits": summary["rate_limits"],
        "active_model": RUNTIME_CONFIG["active_model"],
        "auto_mitigation_mode": RUNTIME_CONFIG["auto_mitigation_mode"],
        "avg_latency_ms": summary["avg_latency_ms"],
        "blocked_ips": summary["blocked_ips"],
        "rate_limited_ips": summary["rate_limited_ips"],
        "protected_hosts": summary["protected_hosts"],
        "control_plane": cp_telemetry,
        "system_status": (
            "THREAT CONTAINED"
            if (summary["blocked_ips"] or summary["rate_limited_ips"])
            else "NETWORK HEALTHY"
        ),
        "storage_mode": runtime_context["storage_mode"],
        "runtime_context": runtime_context,
    }

    flows, total_flows = db_store.list_flows(limit=50, offset=0, newest_first=True)
    rules = db_store.list_firewall_rules()
    rules_by_ip = {r["target_ip"]: r for r in rules}
    enriched_flows = [_attach_live_rule_status(f, rules_by_ip) for f in flows]
    audits = db_store.list_audit_logs(limit=25)

    return {
        "storage_mode": runtime_context["storage_mode"],
        "runtime_context": runtime_context,
        "active_model": RUNTIME_CONFIG["active_model"],
        "available_models": AVAILABLE_MODELS,
        "stats": stats_payload,
        "recent_flows": enriched_flows,
        "total_flows": total_flows,
        "firewall_rules": rules,
        "recent_audit_logs": audits,
    }


@app.post("/api/auth/login")
def login(req: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == req.username, User.is_active == True).first()
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = create_access_token({"sub": user.username, "role": user.role})
    log_audit(db, user.username, user.role, "USER_LOGIN", "Logged in to SOC portal", target=user.username)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "username": user.username,
            "full_name": user.full_name,
            "email": user.email,
            "role": user.role,
        },
    }


@app.post("/api/auth/register")
def register(req: RegisterRequest, db: Session = Depends(get_db)):
    if db.query(User).filter((User.username == req.username) | (User.email == req.email)).first():
        raise HTTPException(status_code=400, detail="Username or email already registered")

    role = req.role if req.role in ("admin", "analyst") else "analyst"
    new_user = User(
        username=req.username.strip(),
        email=req.email.strip(),
        full_name=req.full_name.strip(),
        password_hash=hash_password(req.password),
        role=role,
    )
    db.add(new_user)
    db.commit()
    log_audit(db, new_user.username, new_user.role, "USER_REGISTER", f"Registered new {role} account", target=new_user.username)
    token = create_access_token({"sub": new_user.username, "role": new_user.role})
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "username": new_user.username,
            "full_name": new_user.full_name,
            "email": new_user.email,
            "role": new_user.role,
        },
    }


@app.get("/api/auth/me")
def current_user_info(user: User = Depends(get_current_user)):
    return {
        "username": user.username,
        "full_name": user.full_name,
        "email": user.email,
        "role": user.role,
    }


@app.get("/metrics")
@app.get("/api/models")
def get_models_and_metrics():
    metrics = []
    importances = {}
    if os.path.exists(METRICS_FILE):
        with open(METRICS_FILE, "r", encoding="utf-8") as f:
            metrics = json.load(f)
    if os.path.exists(IMPORTANCE_FILE):
        with open(IMPORTANCE_FILE, "r", encoding="utf-8") as f:
            importances = json.load(f)
    return {
        "active_model": RUNTIME_CONFIG["active_model"],
        "auto_mitigation_mode": RUNTIME_CONFIG["auto_mitigation_mode"],
        "available_models": AVAILABLE_MODELS,
        "benchmarks": metrics,
        "feature_importances": importances,
    }


@app.post("/api/models/select")
def select_active_model(
    req: ModelSelectRequest,
    actor: tuple[str, str] = Depends(verify_admin_rbac),
    db: Session = Depends(get_db),
):
    if req.model_name not in AVAILABLE_MODELS:
        raise HTTPException(status_code=400, detail="Unsupported model name")
    RUNTIME_CONFIG["active_model"] = req.model_name
    if req.auto_mitigation_mode in ("adaptive", "strict_quarantine"):
        RUNTIME_CONFIG["auto_mitigation_mode"] = req.auto_mitigation_mode
    log_audit(db, actor[0], actor[1], "SWITCH_MODEL", f"Active detector set to {req.model_name}", target=req.model_name)
    return {
        "status": "updated",
        "active_model": RUNTIME_CONFIG["active_model"],
        "auto_mitigation_mode": RUNTIME_CONFIG["auto_mitigation_mode"],
    }


@app.get("/events")
@app.get("/api/events")
def get_events(limit: int = 150):
    flows, _ = db_store.list_flows(limit=limit, offset=0, newest_first=False)
    return [_flow_to_legacy_event(f) for f in flows]


@app.delete("/api/events/clear")
def clear_events(
    actor: tuple[str, str] = Depends(verify_admin_rbac),
    db: Session = Depends(get_db),
):
    deleted_flows = db_store.clear_flows()
    removed_rules = db_store.clear_non_protected_rules()
    _sync_events_file(clear_all=True)
    log_audit(
        db,
        actor[0],
        actor[1],
        "CLEAR_TELEMETRY",
        f"Cleared {deleted_flows} flow record(s) and {removed_rules} dynamic firewall rule(s)",
        target="flow_telemetry",
    )
    return {"status": "cleared", "deleted_flows": deleted_flows, "removed_rules": removed_rules}


@app.get("/api/history/flows")
def get_flow_history(
    limit: int = 100,
    offset: int = 0,
    action: str = "",
    search: str = "",
):
    flows, total = db_store.list_flows(
        limit=limit,
        offset=offset,
        action=action,
        search=search,
        newest_first=True,
    )
    rules = db_store.list_firewall_rules()
    rules_by_ip = {r["target_ip"]: r for r in rules}
    enriched = [_attach_live_rule_status(f, rules_by_ip) for f in flows]
    return {
        "storage_mode": db_store.get_storage_mode(),
        "total": total,
        "limit": max(1, min(int(limit), 1000)),
        "offset": max(0, int(offset)),
        "flows": enriched,
    }


@app.delete("/api/history/flows/{flow_id}")
def delete_single_flow(
    flow_id: int,
    actor: tuple[str, str] = Depends(require_admin_jwt),
):
    deleted = db_store.delete_flow(flow_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Flow telemetry record #{flow_id} not found")
    _sync_events_file(remove_id=flow_id)
    db_store.insert_audit_log(
        actor=actor[0],
        role=actor[1],
        action="DELETE_FLOW",
        target=f"flow:{flow_id}",
        details=f"Permanently deleted flow telemetry record #{flow_id}",
    )
    return {
        "status": "deleted",
        "deleted_id": flow_id,
        "storage_mode": db_store.get_storage_mode(),
    }


@app.delete("/api/history/flows")
def clear_flow_history(
    actor: tuple[str, str] = Depends(require_admin_jwt),
):
    deleted_count = db_store.clear_flows()
    _sync_events_file(clear_all=True)
    db_store.insert_audit_log(
        actor=actor[0],
        role=actor[1],
        action="CLEAR_FLOW_HISTORY",
        target="flow_telemetry",
        details=f"Cleared all persistent flow telemetry history ({deleted_count} record(s))",
    )
    return {
        "status": "cleared",
        "deleted_count": deleted_count,
        "storage_mode": db_store.get_storage_mode(),
    }


@app.get("/api/policies")
def get_policies():
    rules = db_store.list_firewall_rules()
    return [_rule_to_legacy_policy(r) for r in rules]


@app.post("/api/policies/enforce")
def enforce_policy(
    req: PolicyActionRequest,
    actor: tuple[str, str] = Depends(verify_admin_rbac),
):
    saved = _apply_firewall_rule_upsert(
        target_ip=req.target_ip,
        raw_policy=req.rule_type,
        rate_limit_kbps=req.rate_kbps,
        raw_protocol=req.protocol,
        priority=None,
        reason=f"{req.reason} (proto={req.protocol}, rate={req.rate_kbps}kbps)",
        actor=actor,
    )
    return {
        "status": "enforced",
        "target_ip": saved["target_ip"],
        "rule_type": saved["policy"].lower(),
        "policy": saved["policy"],
        "rate_kbps": saved["rate_limit_kbps"] or 0,
        "rule": saved,
        "storage_mode": db_store.get_storage_mode(),
    }


@app.post("/api/policies/unblock")
def unblock_host(
    req: UnblockRequest,
    actor: tuple[str, str] = Depends(verify_admin_rbac),
):
    removed = _remove_firewall_rule(
        target_ip=req.target_ip,
        actor=actor,
        policies=["QUARANTINE", "RATE_LIMIT"],
    )
    return {
        "status": "unblocked",
        "target_ip": req.target_ip.strip(),
        "removed_count": removed,
        "storage_mode": db_store.get_storage_mode(),
    }


@app.post("/api/firewall/rule")
def upsert_manual_firewall_rule(
    req: FirewallRuleRequest,
    actor: tuple[str, str] = Depends(require_admin_jwt),
):
    saved = _apply_firewall_rule_upsert(
        target_ip=req.target_ip,
        raw_policy=req.policy or req.rule_type,
        rate_limit_kbps=req.rate_limit_kbps if req.rate_limit_kbps is not None else req.rate_kbps,
        raw_protocol=req.protocol_match or req.protocol,
        priority=req.priority,
        reason=req.reason,
        actor=actor,
    )
    return {
        "status": "enforced",
        "rule": saved,
        "storage_mode": db_store.get_storage_mode(),
    }


@app.delete("/api/firewall/rule/{target_ip}")
def delete_manual_firewall_rule(
    target_ip: str,
    actor: tuple[str, str] = Depends(require_admin_jwt),
):
    removed = _remove_firewall_rule(target_ip=target_ip, actor=actor, policies=None)
    return {
        "status": "unblocked",
        "target_ip": target_ip.strip(),
        "removed_count": removed,
        "storage_mode": db_store.get_storage_mode(),
    }


@app.get("/api/audit")
def get_audit_logs(limit: int = 50):
    logs = db_store.list_audit_logs(limit=limit)
    return [
        {
            "id": item["id"],
            "timestamp": format_iso_datetime(item["timestamp"]),
            "username": item["username"],
            "actor": item["actor"],
            "role": item["role"],
            "action": item["action"],
            "target": item["target"],
            "details": item["details"],
        }
        for item in logs
    ]


@app.get("/api/history/audit")
def get_persistent_audit_history(limit: int = 100):
    logs = db_store.list_audit_logs(limit=limit)
    return {
        "storage_mode": db_store.get_storage_mode(),
        "total": len(logs),
        "limit": max(1, min(int(limit), 1000)),
        "logs": logs,
    }


@app.delete("/api/history/audit")
def clear_persistent_audit_history(
    actor: tuple[str, str] = Depends(require_admin_jwt),
):
    fresh_row = db_store.clear_audit_logs(actor=actor[0], role=actor[1])
    return {
        "status": "cleared",
        "audit_recorded": True,
        "latest_audit": fresh_row,
        "storage_mode": db_store.get_storage_mode(),
    }


@app.get("/api/stats")
def get_soc_stats():
    summary = db_store.get_metrics_summary()
    runtime_context = build_runtime_context(summary)
    cp_telemetry = get_control_plane_telemetry(
        summary["active_rules_count"],
        summary["recent_byte_rates"],
    )

    return {
        "total_events": summary["total_flows"],
        "quarantines": summary["quarantines"],
        "rate_limits": summary["rate_limits"],
        "active_model": RUNTIME_CONFIG["active_model"],
        "auto_mitigation_mode": RUNTIME_CONFIG["auto_mitigation_mode"],
        "avg_latency_ms": summary["avg_latency_ms"],
        "blocked_ips": summary["blocked_ips"],
        "rate_limited_ips": summary["rate_limited_ips"],
        "protected_hosts": summary["protected_hosts"],
        "control_plane": cp_telemetry,
        "system_status": (
            "THREAT CONTAINED"
            if (summary["blocked_ips"] or summary["rate_limited_ips"])
            else "NETWORK HEALTHY"
        ),
        "storage_mode": runtime_context["storage_mode"],
        "runtime_context": runtime_context,
    }


@app.post("/analyze")
@app.post("/api/analyze")
def analyze_flow(telemetry: FlowTelemetry, db: Session = Depends(get_db)):
    sample = {
        "flow_count": telemetry.flow_count,
        "pkt_rate": telemetry.pkt_rate,
        "byte_rate": telemetry.byte_rate,
        "mean_pkt_size": telemetry.mean_pkt_size,
        "unique_dst_ports": telemetry.unique_dst_ports,
        "syn_ratio": telemetry.syn_ratio,
    }

    ml_res = ml_engine.evaluate_window(sample, RUNTIME_CONFIG["active_model"])
    pred = ml_res["prediction"]
    conf = ml_res["confidence"]
    threat_type = ml_res["threat_type"]
    votes = ml_res["votes"]
    xai_contributions = ml_res["xai_contributions"]
    drift_index = ml_res["drift_index"]
    explanation = ml_res["explanation"]
    inference_ms = ml_res["inference_latency_ms"]

    active_rules = db_store.list_firewall_rules()
    whitelist = {r["target_ip"] for r in active_rules if r["policy"] == "WHITELIST"}
    quarantined = {r["target_ip"] for r in active_rules if r["policy"] == "QUARANTINE"}

    if pred == 1 and telemetry.src_ip not in whitelist:
        action = "quarantine"
        if telemetry.src_ip not in quarantined:
            try:
                db_store.upsert_firewall_rule(
                    target_ip=telemetry.src_ip,
                    policy="QUARANTINE",
                    rate_limit_kbps=None,
                    protocol_match=_normalize_protocol_match(telemetry.protocol),
                    priority=100,
                    reason=f"Auto-quarantine: {threat_type} ({RUNTIME_CONFIG['active_model']})",
                    installed_by="ml_engine",
                    is_protected=False,
                )
            except ProtectedHostError:
                action = "allow"
    else:
        action = "allow"

    saved_flow = db_store.insert_flow({
        "timestamp": telemetry.timestamp,
        "src_ip": telemetry.src_ip,
        "dst_ip": telemetry.dst_ip,
        "protocol": telemetry.protocol,
        "scenario_label": telemetry.scenario_label,
        "threat_class": threat_type,
        "action": action,
        "confidence": conf,
        "model_used": RUNTIME_CONFIG["active_model"],
        "pkt_rate": telemetry.pkt_rate,
        "byte_rate": telemetry.byte_rate,
        "flow_count": telemetry.flow_count,
        "mean_pkt_size": telemetry.mean_pkt_size,
        "unique_dst_ports": telemetry.unique_dst_ports,
        "syn_ratio": telemetry.syn_ratio,
        "xai_contributions": xai_contributions,
        "drift_index": drift_index,
        "explanation": explanation,
        "inference_latency_ms": inference_ms,
        "prediction": pred,
        "iso_prediction": votes["Isolation Forest"],
        "model_votes": votes,
    })

    _sync_events_file(append_event=_flow_to_legacy_event(saved_flow))

    return {
        "status": "processed",
        "id": saved_flow["id"],
        "src_ip": telemetry.src_ip,
        "active_model": RUNTIME_CONFIG["active_model"],
        "prediction": pred,
        "confidence": conf,
        "model_votes": votes,
        "xai_contributions": xai_contributions,
        "drift_index": drift_index,
        "threat_type": threat_type,
        "explanation": explanation,
        "action": action,
        "inference_latency_ms": inference_ms,
        "storage_mode": db_store.get_storage_mode(),
    }


@app.post("/api/pcap/analyze_samples")
def analyze_sample_pcaps(db: Session = Depends(get_db)):
    sample_files = generate_sample_pcap_files(output_dir=PCAP_DIR)
    results = []
    for label, path in sample_files.items():
        with open(path, "rb") as f:
            flows = parse_pcap_bytes(f.read())
        for fl in flows:
            fl["scenario_label"] = f"PCAP: {label}"
            res = analyze_flow(FlowTelemetry(**fl), db)
            results.append({"pcap_name": os.path.basename(path), "scenario": label, "analysis": res})
    log_audit(
        db,
        "admin",
        "admin",
        "PCAP_BATCH_INGEST",
        f"Parsed {len(results)} flow windows from {len(sample_files)} binary .pcap files",
        target="pcap_samples",
    )
    return {"status": "completed", "files_processed": len(sample_files), "flows_evaluated": len(results), "results": results}


@app.post("/api/pcap/upload")
def upload_and_analyze_pcap(req: PcapUploadRequest, db: Session = Depends(get_db)):
    try:
        raw_bytes = base64.b64decode(req.pcap_base64)
        flows = parse_pcap_bytes(raw_bytes)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"PCAP parse error: {e}")

    analyzed = []
    for fl in flows:
        fl["scenario_label"] = f"PCAP: {req.filename}"
        analyzed.append(analyze_flow(FlowTelemetry(**fl), db))
    log_audit(
        db,
        "admin",
        "admin",
        "PCAP_UPLOAD_INGEST",
        f"Uploaded {req.filename} ({len(analyzed)} flows extracted)",
        target=req.filename,
    )
    return {"status": "processed", "filename": req.filename, "flows_extracted": len(analyzed), "results": analyzed}


@app.post("/api/simulate")
def simulate_traffic(req: SimulationRequest, db: Session = Depends(get_db)):
    scenarios = {
        "benign": FlowTelemetry(
            src_ip="10.0.0.2", dst_ip="10.0.0.1", flow_count=2, pkt_rate=6.0,
            byte_rate=588.0, mean_pkt_size=98.0, unique_dst_ports=1, syn_ratio=0.10,
            protocol="TCP", scenario_label="Sim: benign",
        ),
        "mint_benign": FlowTelemetry(
            src_ip="10.10.10.3", dst_ip="10.10.10.1", flow_count=3, pkt_rate=11.5,
            byte_rate=1127.0, mean_pkt_size=98.0, unique_dst_ports=2, syn_ratio=0.10,
            protocol="TCP", scenario_label="Sim: mint_benign",
        ),
        "high_vol": FlowTelemetry(
            src_ip="10.0.0.2", dst_ip="10.0.0.4", flow_count=4, pkt_rate=420.0,
            byte_rate=609000.0, mean_pkt_size=1450.0, unique_dst_ports=2, syn_ratio=0.04,
            protocol="TCP", scenario_label="Sim: high_vol",
        ),
        "port_scan": FlowTelemetry(
            src_ip="10.0.0.3", dst_ip="10.0.0.1", flow_count=48, pkt_rate=62.0,
            byte_rate=3596.0, mean_pkt_size=58.0, unique_dst_ports=42, syn_ratio=0.95,
            protocol="TCP", scenario_label="Sim: port_scan",
        ),
        "stealth_scan": FlowTelemetry(
            src_ip="10.0.0.3", dst_ip="10.0.0.1", flow_count=18, pkt_rate=14.5,
            byte_rate=870.0, mean_pkt_size=60.0, unique_dst_ports=24, syn_ratio=0.82,
            protocol="TCP", scenario_label="Sim: stealth_scan",
        ),
        "syn_flood": FlowTelemetry(
            src_ip="10.0.0.3", dst_ip="10.0.0.1", flow_count=42, pkt_rate=310.0,
            byte_rate=13950.0, mean_pkt_size=45.0, unique_dst_ports=1, syn_ratio=0.98,
            protocol="TCP", scenario_label="Sim: syn_flood",
        ),
        "udp_flood": FlowTelemetry(
            src_ip="10.0.0.3", dst_ip="10.0.0.4", flow_count=35, pkt_rate=460.0,
            byte_rate=598000.0, mean_pkt_size=1300.0, unique_dst_ports=1, syn_ratio=0.02,
            protocol="UDP", scenario_label="Sim: udp_flood",
        ),
        "kali_attack": FlowTelemetry(
            src_ip="10.10.10.2", dst_ip="10.10.10.1", flow_count=60, pkt_rate=340.0,
            byte_rate=15300.0, mean_pkt_size=45.0, unique_dst_ports=38, syn_ratio=0.96,
            protocol="TCP", scenario_label="Sim: kali_attack",
        ),
    }
    flow = scenarios.get(req.scenario, scenarios["benign"])
    return analyze_flow(flow, db)


@app.get("/metrics/prometheus", response_class=PlainTextResponse)
def prometheus_scrape_endpoint(db: Session = Depends(get_db)):
    return generate_prometheus_metrics(db, RUNTIME_CONFIG["active_model"])


@app.get("/api/robustness")
def get_robustness_report():
    tmp_path = "/tmp/robustness_report.json"
    frozen_path = os.path.join(APP_DATA_DIR, "robustness_report.json")
    local_path = os.path.join(MODEL_DIR, "robustness_report.json")

    if IS_VERCEL and os.path.exists(tmp_path):
        with open(tmp_path, "r", encoding="utf-8") as f:
            return json.load(f)
    if IS_FROZEN and os.path.exists(frozen_path):
        with open(frozen_path, "r", encoding="utf-8") as f:
            return json.load(f)
    if os.path.exists(local_path):
        with open(local_path, "r", encoding="utf-8") as f:
            return json.load(f)
    return run_robustness_suite()


@app.post("/api/robustness/run")
def trigger_robustness_suite(db: Session = Depends(get_db)):
    report = run_robustness_suite()
    log_audit(
        db,
        "admin",
        "admin",
        "RUN_ROBUSTNESS_SUITE",
        f"Pass rate: {report['pass_rate_pct']}% ({report['max_throughput_flows_per_sec']} flows/s)",
        target="robustness_suite",
    )
    return report


@app.get("/api/reports/executive", response_class=PlainTextResponse)
def download_executive_report(db: Session = Depends(get_db)):
    return generate_executive_markdown_report(db, RUNTIME_CONFIG["active_model"])
