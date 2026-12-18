import json
import logging
import os
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from typing import Any, Optional

import httpx
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    Integer,
    String,
    Text,
    create_engine,
    inspect,
    or_,
    text,
)
from sqlalchemy.orm import declarative_base, sessionmaker

logger = logging.getLogger("nest.database")

IS_VERCEL = bool(os.getenv("VERCEL"))
IS_FROZEN = getattr(sys, "frozen", False)
BASE_DIR = (
    sys._MEIPASS
    if IS_FROZEN and hasattr(sys, "_MEIPASS")
    else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
APP_DATA_DIR = os.path.join(os.path.expanduser("~"), ".ai_sdn_cybersoc")


def load_env_file(env_path: Optional[str] = None, extra_dirs: Optional[list[str]] = None) -> None:
    """Load key=value pairs from .env without overriding existing OS/Vercel env vars.

    Search order when env_path is omitted:
      1. Frozen executable directory (sys.executable parent when frozen)
      2. Workspace root / current working directory (plus any extra_dirs)
      3. User app data directory (~/.ai_sdn_cybersoc/.env)
    """
    candidates: list[str] = []
    seen: set[str] = set()

    def _add_candidate(path_str: str) -> None:
        norm = os.path.abspath(path_str)
        if norm not in seen:
            seen.add(norm)
            candidates.append(norm)

    if env_path:
        _add_candidate(env_path)
    else:
        if IS_FROZEN:
            _add_candidate(os.path.join(os.path.dirname(os.path.abspath(sys.executable)), ".env"))
        if extra_dirs:
            for d in extra_dirs:
                if d:
                    _add_candidate(os.path.join(d, ".env"))
        _add_candidate(os.path.join(BASE_DIR, ".env"))
        _add_candidate(os.path.join(os.getcwd(), ".env"))
        _add_candidate(os.path.join(APP_DATA_DIR, ".env"))

    for path in candidates:
        try:
            if not os.path.isfile(path):
                continue
            with open(path, "r", encoding="utf-8") as handle:
                for raw_line in handle:
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.startswith("export "):
                        line = line[7:].strip()
                    if "=" not in line:
                        continue
                    key, value = line.split("=", 1)
                    key = key.strip()
                    value = value.strip()
                    if len(value) >= 2 and (
                        (value[0] == '"' and value[-1] == '"')
                        or (value[0] == "'" and value[-1] == "'")
                    ):
                        value = value[1:-1]
                    if key and key not in os.environ:
                        os.environ[key] = value
        except OSError:
            continue


# Load .env before resolving configuration
load_env_file()


def _resolve_sqlite_url() -> str:
    if os.getenv("DATABASE_URL"):
        return os.environ["DATABASE_URL"]
    if IS_VERCEL:
        return "sqlite:////tmp/sdn_soc.db"

    preferred_dirs = [
        APP_DATA_DIR,
        os.path.join(BASE_DIR, "data"),
        os.path.join(tempfile.gettempdir(), "ai_sdn_cybersoc"),
    ]
    for directory in preferred_dirs:
        try:
            os.makedirs(directory, exist_ok=True)
            probe_path = os.path.join(directory, ".write_test")
            with open(probe_path, "w", encoding="utf-8"):
                pass
            os.remove(probe_path)
            return f"sqlite:///{os.path.join(directory, 'sdn_soc.db')}"
        except OSError:
            continue

    return "sqlite:///:memory:"


DATABASE_URL = _resolve_sqlite_url()
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

PROTECTED_SEED_RULES = [
    {
        "target_ip": "10.10.10.1",
        "policy": "WHITELIST",
        "rate_limit_kbps": None,
        "protocol_match": "Any IPv4",
        "priority": 200,
        "reason": "Core SDN Controller (System Locked)",
        "is_protected": True,
        "installed_by": "system",
    },
    {
        "target_ip": "10.0.0.1",
        "policy": "WHITELIST",
        "rate_limit_kbps": None,
        "protocol_match": "Any IPv4",
        "priority": 200,
        "reason": "Primary Web Server h1 (System Locked)",
        "is_protected": True,
        "installed_by": "system",
    },
    {
        "target_ip": "10.0.0.4",
        "policy": "WHITELIST",
        "rate_limit_kbps": None,
        "protocol_match": "Any IPv4",
        "priority": 200,
        "reason": "Primary Database Server h4 (System Locked)",
        "is_protected": True,
        "installed_by": "system",
    },
]


class ProtectedHostError(Exception):
    """Raised when attempting to modify or remove a system-protected firewall host."""


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, index=True, nullable=False)
    email = Column(String(128), unique=True, index=True, nullable=False)
    full_name = Column(String(128), nullable=False)
    password_hash = Column(String(256), nullable=False)
    role = Column(String(32), default="analyst", nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class FlowTelemetry(Base):
    __tablename__ = "flow_telemetry"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(String(64), index=True, nullable=False)
    src_ip = Column(String(64), index=True, nullable=False)
    dst_ip = Column(String(64), nullable=False)
    protocol = Column(String(32), default="TCP", nullable=False)
    scenario_label = Column(String(128), default="Live Flow", nullable=False)
    threat_class = Column(String(64), default="benign", nullable=False)
    action = Column(String(32), default="allow", nullable=False)
    confidence = Column(Float, default=0.0, nullable=False)
    model_used = Column(String(128), default="ensemble", nullable=False)
    pkt_rate = Column(Float, default=0.0)
    byte_rate = Column(Float, default=0.0)
    flow_count = Column(Float, default=0.0)
    mean_pkt_size = Column(Float, default=0.0)
    unique_dst_ports = Column(Integer, default=0)
    syn_ratio = Column(Float, default=0.0)
    xai_json = Column(Text, default="{}")
    votes_json = Column(Text, default="{}")


class FirewallRule(Base):
    __tablename__ = "firewall_rules"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    target_ip = Column(String(64), index=True, nullable=False)
    policy = Column(String(32), nullable=False)
    rate_limit_kbps = Column(Integer, nullable=True)
    protocol_match = Column(String(32), default="Any IPv4")
    priority = Column(Integer, default=100, nullable=False)
    reason = Column(Text, default="Manual SOC Policy", nullable=False)
    is_protected = Column(Boolean, default=False, nullable=False)
    installed_by = Column(String(64), default="admin", nullable=False)
    created_at = Column(String(64), nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(String(64), index=True, nullable=False)
    actor = Column(String(64), nullable=False)
    role = Column(String(32), nullable=False)
    action = Column(String(64), nullable=False)
    target = Column(String(128), default="system", nullable=False)
    details = Column(Text, default="", nullable=False)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def epoch_to_iso(ts: Optional[float] = None) -> str:
    if ts is None:
        return utc_now_iso()
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()


def format_iso_hms(iso_str: str) -> str:
    if not iso_str:
        return ""
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone()
        return dt.strftime("%H:%M:%S")
    except Exception:
        return str(iso_str)[:8]


def format_iso_datetime(iso_str: str) -> str:
    if not iso_str:
        return ""
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone()
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return str(iso_str)


def _safe_json_dict(val: Any) -> dict[str, Any]:
    if isinstance(val, dict):
        return val
    if isinstance(val, str) and val.strip():
        try:
            parsed = json.loads(val)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}
    return {}


def build_supabase_headers(key: str, extra: Optional[dict[str, str]] = None) -> dict[str, str]:
    """Build PostgREST headers supporting both sb_secret_* and legacy eyJ* JWT keys."""
    headers = {
        "apikey": key,
        "Content-Type": "application/json",
    }
    if key.startswith("eyJ") or (not key.startswith("sb_secret_") and key.count(".") == 2):
        headers["Authorization"] = f"Bearer {key}"
    if extra:
        headers.update(extra)
    return headers


def _normalize_flow_row(row: dict[str, Any]) -> dict[str, Any]:
    xai_raw = _safe_json_dict(row.get("xai_json"))
    votes = _safe_json_dict(row.get("votes_json"))

    if "contributions" in xai_raw and isinstance(xai_raw["contributions"], dict):
        contributions = xai_raw["contributions"]
    else:
        contributions = {
            k: v
            for k, v in xai_raw.items()
            if k in ("flow_count", "pkt_rate", "byte_rate", "mean_pkt_size", "unique_dst_ports", "syn_ratio")
        }

    return {
        "id": row.get("id"),
        "timestamp": row.get("timestamp") or "",
        "src_ip": row.get("src_ip") or "",
        "dst_ip": row.get("dst_ip") or "",
        "protocol": row.get("protocol") or "TCP",
        "scenario_label": row.get("scenario_label") or "Live Flow",
        "threat_class": row.get("threat_class") or "benign",
        "action": (row.get("action") or "allow").lower(),
        "confidence": float(row.get("confidence") or 0.0),
        "model_used": row.get("model_used") or "ensemble",
        "pkt_rate": float(row.get("pkt_rate") or 0.0),
        "byte_rate": float(row.get("byte_rate") or 0.0),
        "flow_count": float(row.get("flow_count") or 0.0),
        "mean_pkt_size": float(row.get("mean_pkt_size") or 0.0),
        "unique_dst_ports": int(row.get("unique_dst_ports") or 0),
        "syn_ratio": float(row.get("syn_ratio") or 0.0),
        "xai_json": xai_raw,
        "votes_json": votes,
        "xai_contributions": contributions,
        "model_votes": votes,
        "drift_index": float(xai_raw.get("drift_index", 0.0)),
        "explanation": xai_raw.get("explanation", ""),
        "inference_latency_ms": float(xai_raw.get("inference_latency_ms", 0.0)),
        "prediction": int(xai_raw.get("prediction", 0 if (row.get("action") or "allow").lower() == "allow" else 1)),
        "iso_prediction": int(xai_raw.get("iso_prediction", votes.get("Isolation Forest", 0))),
    }


def _normalize_rule_row(row: dict[str, Any]) -> dict[str, Any]:
    rate = row.get("rate_limit_kbps")
    return {
        "id": row.get("id"),
        "target_ip": row.get("target_ip") or "",
        "policy": (row.get("policy") or "QUARANTINE").upper(),
        "rate_limit_kbps": int(rate) if rate is not None else None,
        "protocol_match": row.get("protocol_match") or "Any IPv4",
        "priority": int(row.get("priority") or 100),
        "reason": row.get("reason") or "",
        "is_protected": bool(row.get("is_protected", False)),
        "installed_by": row.get("installed_by") or "system",
        "created_at": row.get("created_at") or "",
    }


def _normalize_audit_row(row: dict[str, Any]) -> dict[str, Any]:
    actor = row.get("actor") or row.get("username") or "system"
    return {
        "id": row.get("id"),
        "timestamp": row.get("timestamp") or "",
        "actor": actor,
        "username": actor,
        "role": row.get("role") or "admin",
        "action": row.get("action") or "",
        "target": row.get("target") or "system",
        "details": row.get("details") or "",
    }


class DualPersistenceStore:
    """Dual-mode persistence: Supabase PostgREST primary with automatic local SQLite fallback."""

    HTTP_TIMEOUT_SEC = 8.0
    RETRY_STATUS_CODES = {429, 500, 502, 503, 504}
    OFFLINE_COOLDOWN_SEC = 30.0

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._client: Optional[httpx.Client] = None
        self._client_creds: tuple[str, str] = ("", "")
        self._cloud_online: Optional[bool] = None
        self._cloud_offline_until: float = 0.0

    def _get_creds(self) -> tuple[str, str]:
        url = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
        key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
        return url, key

    def _get_http_client(self, url: str, key: str) -> httpx.Client:
        with self._lock:
            if self._client is None or self._client_creds != (url, key):
                if self._client is not None:
                    try:
                        self._client.close()
                    except Exception:
                        pass
                self._client = httpx.Client(timeout=httpx.Timeout(self.HTTP_TIMEOUT_SEC))
                self._client_creds = (url, key)
                self._cloud_online = None
                self._cloud_offline_until = 0.0
            return self._client

    def _sync_creds_state(self) -> tuple[str, str]:
        url, key = self._get_creds()
        with self._lock:
            if self._client_creds != (url, key):
                if self._client is not None:
                    try:
                        self._client.close()
                    except Exception:
                        pass
                    self._client = None
                self._client_creds = (url, key)
                self._cloud_online = None
                self._cloud_offline_until = 0.0
        return url, key

    def _mark_offline(self, reason: str) -> None:
        logger.warning("Supabase unavailable (%s); falling back to local_sqlite.", reason)
        self._cloud_online = False
        self._cloud_offline_until = time.monotonic() + self.OFFLINE_COOLDOWN_SEC

    def _supabase_request(
        self,
        method: str,
        table: str,
        params: Optional[dict[str, Any]] = None,
        json_body: Any = None,
        extra_headers: Optional[dict[str, str]] = None,
    ) -> Optional[httpx.Response]:
        url, key = self._sync_creds_state()
        if not url or not key:
            return None
        if time.monotonic() < self._cloud_offline_until:
            return None

        endpoint = f"{url}/rest/v1/{table}"
        headers = build_supabase_headers(key, extra_headers)
        client = self._get_http_client(url, key)

        last_err: Optional[str] = None
        for attempt in range(2):
            try:
                resp = client.request(
                    method=method,
                    url=endpoint,
                    headers=headers,
                    params=params,
                    json=json_body,
                )
                if resp.status_code in self.RETRY_STATUS_CODES:
                    last_err = f"HTTP {resp.status_code}"
                    if attempt == 0:
                        time.sleep(0.2)
                        continue
                    self._mark_offline(last_err)
                    return None
                if resp.status_code in (401, 403):
                    self._mark_offline(f"HTTP {resp.status_code} auth rejected")
                    return None
                if resp.status_code >= 400:
                    logger.error("Supabase PostgREST error %s on %s %s: %s", resp.status_code, method, table, resp.text)
                    return resp
                self._cloud_online = True
                self._cloud_offline_until = 0.0
                return resp
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_err = str(exc) or exc.__class__.__name__
                if attempt == 0:
                    time.sleep(0.2)
                    continue

        self._mark_offline(last_err or "transport error")
        return None

    def probe_cloud(self, force: bool = False) -> bool:
        url, key = self._sync_creds_state()
        if not url or not key:
            self._cloud_online = False
            return False
        if force:
            self._cloud_offline_until = 0.0
            self._cloud_online = None
        elif time.monotonic() < self._cloud_offline_until:
            return False
        elif self._cloud_online is not None:
            return self._cloud_online

        resp = self._supabase_request(
            "GET",
            "firewall_rules",
            params={"select": "id", "limit": 1},
        )
        return resp is not None and 200 <= resp.status_code < 300

    def get_storage_mode(self) -> str:
        url, key = self._sync_creds_state()
        if not url or not key:
            return "local_sqlite"
        if self._cloud_online is None and time.monotonic() >= self._cloud_offline_until:
            self.probe_cloud()
        return "supabase_cloud" if self._cloud_online and time.monotonic() >= self._cloud_offline_until else "local_sqlite"

    def _should_use_cloud(self) -> bool:
        url, key = self._sync_creds_state()
        if not url or not key:
            return False
        if time.monotonic() < self._cloud_offline_until:
            return False
        return True

    @staticmethod
    def _parse_content_range_total(resp: httpx.Response, fallback_len: int) -> int:
        cr = resp.headers.get("Content-Range") or resp.headers.get("content-range") or ""
        if "/" in cr:
            total_part = cr.rsplit("/", 1)[-1].strip()
            if total_part.isdigit():
                return int(total_part)
        return fallback_len

    # ------------------------------------------------------------------
    # Flow Telemetry Operations
    # ------------------------------------------------------------------
    def insert_flow(self, flow: dict[str, Any]) -> dict[str, Any]:
        ts = flow.get("timestamp")
        if isinstance(ts, (int, float)):
            ts_iso = epoch_to_iso(ts)
        elif isinstance(ts, str) and ts.strip():
            ts_iso = ts.strip()
        else:
            ts_iso = utc_now_iso()

        xai_payload = flow.get("xai_json")
        if xai_payload is None:
            xai_payload = {
                "contributions": flow.get("xai_contributions", {}),
                "drift_index": float(flow.get("drift_index", 0.0)),
                "explanation": flow.get("explanation", ""),
                "inference_latency_ms": float(flow.get("inference_latency_ms", 0.0)),
                "prediction": int(flow.get("prediction", 0)),
                "iso_prediction": int(flow.get("iso_prediction", 0)),
            }
        votes_payload = flow.get("votes_json")
        if votes_payload is None:
            votes_payload = flow.get("model_votes", {})

        record = {
            "timestamp": ts_iso,
            "src_ip": str(flow["src_ip"]),
            "dst_ip": str(flow["dst_ip"]),
            "protocol": str(flow.get("protocol") or "TCP"),
            "scenario_label": str(flow.get("scenario_label") or "Live Flow"),
            "threat_class": str(flow.get("threat_class") or "benign"),
            "action": str(flow.get("action") or "allow").lower(),
            "confidence": float(flow.get("confidence") or 0.0),
            "model_used": str(flow.get("model_used") or "ensemble"),
            "pkt_rate": float(flow.get("pkt_rate") or 0.0),
            "byte_rate": float(flow.get("byte_rate") or 0.0),
            "flow_count": float(flow.get("flow_count") or 0.0),
            "mean_pkt_size": float(flow.get("mean_pkt_size") or 0.0),
            "unique_dst_ports": int(flow.get("unique_dst_ports") or 0),
            "syn_ratio": float(flow.get("syn_ratio") or 0.0),
            "xai_json": xai_payload,
            "votes_json": votes_payload,
        }

        if self._should_use_cloud():
            resp = self._supabase_request(
                "POST",
                "flow_telemetry",
                json_body=record,
                extra_headers={"Prefer": "return=representation"},
            )
            if resp is not None and 200 <= resp.status_code < 300:
                rows = resp.json()
                if isinstance(rows, list) and rows:
                    return _normalize_flow_row(rows[0])

        db = SessionLocal()
        try:
            row = FlowTelemetry(
                timestamp=record["timestamp"],
                src_ip=record["src_ip"],
                dst_ip=record["dst_ip"],
                protocol=record["protocol"],
                scenario_label=record["scenario_label"],
                threat_class=record["threat_class"],
                action=record["action"],
                confidence=record["confidence"],
                model_used=record["model_used"],
                pkt_rate=record["pkt_rate"],
                byte_rate=record["byte_rate"],
                flow_count=record["flow_count"],
                mean_pkt_size=record["mean_pkt_size"],
                unique_dst_ports=record["unique_dst_ports"],
                syn_ratio=record["syn_ratio"],
                xai_json=json.dumps(xai_payload),
                votes_json=json.dumps(votes_payload),
            )
            db.add(row)
            db.commit()
            db.refresh(row)
            return _normalize_flow_row({
                "id": row.id,
                "timestamp": row.timestamp,
                "src_ip": row.src_ip,
                "dst_ip": row.dst_ip,
                "protocol": row.protocol,
                "scenario_label": row.scenario_label,
                "threat_class": row.threat_class,
                "action": row.action,
                "confidence": row.confidence,
                "model_used": row.model_used,
                "pkt_rate": row.pkt_rate,
                "byte_rate": row.byte_rate,
                "flow_count": row.flow_count,
                "mean_pkt_size": row.mean_pkt_size,
                "unique_dst_ports": row.unique_dst_ports,
                "syn_ratio": row.syn_ratio,
                "xai_json": row.xai_json,
                "votes_json": row.votes_json,
            })
        finally:
            db.close()

    def list_flows(
        self,
        limit: int = 100,
        offset: int = 0,
        action: str = "",
        search: str = "",
        newest_first: bool = True,
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        action_clean = (action or "").strip()
        search_clean = (search or "").strip()

        if self._should_use_cloud():
            params: dict[str, Any] = {
                "select": "*",
                "order": "id.desc",
                "limit": limit,
                "offset": offset,
            }
            if action_clean:
                params["action"] = f"ilike.{action_clean}"
            if search_clean:
                safe_q = search_clean.replace("(", "").replace(")", "").replace(",", "").replace("*", "")
                if safe_q:
                    params["or"] = (
                        f"(src_ip.ilike.*{safe_q}*,"
                        f"dst_ip.ilike.*{safe_q}*,"
                        f"threat_class.ilike.*{safe_q}*,"
                        f"protocol.ilike.*{safe_q}*,"
                        f"scenario_label.ilike.*{safe_q}*,"
                        f"model_used.ilike.*{safe_q}*,"
                        f"action.ilike.*{safe_q}*)"
                    )
            resp = self._supabase_request(
                "GET",
                "flow_telemetry",
                params=params,
                extra_headers={"Prefer": "count=exact"},
            )
            if resp is not None and 200 <= resp.status_code < 300:
                rows = [_normalize_flow_row(r) for r in (resp.json() or [])]
                total = self._parse_content_range_total(resp, len(rows))
                if not newest_first:
                    rows.reverse()
                return rows, total

        db = SessionLocal()
        try:
            query = db.query(FlowTelemetry)
            if action_clean:
                query = query.filter(FlowTelemetry.action.ilike(action_clean))
            if search_clean:
                pattern = f"%{search_clean}%"
                query = query.filter(
                    or_(
                        FlowTelemetry.src_ip.ilike(pattern),
                        FlowTelemetry.dst_ip.ilike(pattern),
                        FlowTelemetry.threat_class.ilike(pattern),
                        FlowTelemetry.protocol.ilike(pattern),
                        FlowTelemetry.scenario_label.ilike(pattern),
                        FlowTelemetry.model_used.ilike(pattern),
                        FlowTelemetry.action.ilike(pattern),
                    )
                )
            total = query.count()
            rows_orm = query.order_by(FlowTelemetry.id.desc()).offset(offset).limit(limit).all()
            items = [
                _normalize_flow_row({
                    "id": e.id,
                    "timestamp": e.timestamp,
                    "src_ip": e.src_ip,
                    "dst_ip": e.dst_ip,
                    "protocol": e.protocol,
                    "scenario_label": e.scenario_label,
                    "threat_class": e.threat_class,
                    "action": e.action,
                    "confidence": e.confidence,
                    "model_used": e.model_used,
                    "pkt_rate": e.pkt_rate,
                    "byte_rate": e.byte_rate,
                    "flow_count": e.flow_count,
                    "mean_pkt_size": e.mean_pkt_size,
                    "unique_dst_ports": e.unique_dst_ports,
                    "syn_ratio": e.syn_ratio,
                    "xai_json": e.xai_json,
                    "votes_json": e.votes_json,
                })
                for e in rows_orm
            ]
            if not newest_first:
                items.reverse()
            return items, total
        finally:
            db.close()

    def delete_flow(self, flow_id: int) -> bool:
        if self._should_use_cloud():
            resp = self._supabase_request(
                "DELETE",
                "flow_telemetry",
                params={"id": f"eq.{int(flow_id)}"},
                extra_headers={"Prefer": "return=representation"},
            )
            if resp is not None and 200 <= resp.status_code < 300:
                deleted = resp.json() or []
                return len(deleted) > 0

        db = SessionLocal()
        try:
            row = db.query(FlowTelemetry).filter(FlowTelemetry.id == int(flow_id)).first()
            if not row:
                return False
            db.delete(row)
            db.commit()
            return True
        finally:
            db.close()

    def clear_flows(self) -> int:
        if self._should_use_cloud():
            resp = self._supabase_request(
                "DELETE",
                "flow_telemetry",
                params={"id": "gt.0"},
                extra_headers={"Prefer": "return=representation"},
            )
            if resp is not None and 200 <= resp.status_code < 300:
                return len(resp.json() or [])

        db = SessionLocal()
        try:
            count = db.query(FlowTelemetry).delete()
            db.commit()
            return int(count or 0)
        finally:
            db.close()

    # ------------------------------------------------------------------
    # Firewall Rules Operations
    # ------------------------------------------------------------------
    def list_firewall_rules(self) -> list[dict[str, Any]]:
        if self._should_use_cloud():
            resp = self._supabase_request(
                "GET",
                "firewall_rules",
                params={"select": "*", "order": "id.desc"},
            )
            if resp is not None and 200 <= resp.status_code < 300:
                return [_normalize_rule_row(r) for r in (resp.json() or [])]

        db = SessionLocal()
        try:
            rules = db.query(FirewallRule).order_by(FirewallRule.id.desc()).all()
            return [
                _normalize_rule_row({
                    "id": r.id,
                    "target_ip": r.target_ip,
                    "policy": r.policy,
                    "rate_limit_kbps": r.rate_limit_kbps,
                    "protocol_match": r.protocol_match,
                    "priority": r.priority,
                    "reason": r.reason,
                    "is_protected": r.is_protected,
                    "installed_by": r.installed_by,
                    "created_at": r.created_at,
                })
                for r in rules
            ]
        finally:
            db.close()

    def get_rules_by_ip(self, target_ip: str) -> list[dict[str, Any]]:
        if self._should_use_cloud():
            resp = self._supabase_request(
                "GET",
                "firewall_rules",
                params={"target_ip": f"eq.{target_ip}", "select": "*"},
            )
            if resp is not None and 200 <= resp.status_code < 300:
                return [_normalize_rule_row(r) for r in (resp.json() or [])]

        db = SessionLocal()
        try:
            rows = db.query(FirewallRule).filter(FirewallRule.target_ip == target_ip).all()
            return [
                _normalize_rule_row({
                    "id": r.id,
                    "target_ip": r.target_ip,
                    "policy": r.policy,
                    "rate_limit_kbps": r.rate_limit_kbps,
                    "protocol_match": r.protocol_match,
                    "priority": r.priority,
                    "reason": r.reason,
                    "is_protected": r.is_protected,
                    "installed_by": r.installed_by,
                    "created_at": r.created_at,
                })
                for r in rows
            ]
        finally:
            db.close()

    def upsert_firewall_rule(
        self,
        target_ip: str,
        policy: str,
        rate_limit_kbps: Optional[int] = None,
        protocol_match: str = "Any IPv4",
        priority: Optional[int] = None,
        reason: str = "Manual SOC Policy",
        installed_by: str = "admin",
        is_protected: bool = False,
    ) -> dict[str, Any]:
        policy_upper = policy.strip().upper()
        if priority is None:
            priority = 200 if policy_upper == "WHITELIST" else (100 if policy_upper == "QUARANTINE" else 80)

        rate_val = int(rate_limit_kbps) if (policy_upper == "RATE_LIMIT" and rate_limit_kbps is not None) else None
        now_iso = utc_now_iso()
        payload = {
            "target_ip": target_ip,
            "policy": policy_upper,
            "rate_limit_kbps": rate_val,
            "protocol_match": protocol_match,
            "priority": int(priority),
            "reason": reason,
            "is_protected": bool(is_protected),
            "installed_by": installed_by,
            "created_at": now_iso,
        }

        if self._should_use_cloud():
            check_resp = self._supabase_request(
                "GET",
                "firewall_rules",
                params={"target_ip": f"eq.{target_ip}", "select": "*"},
            )
            if check_resp is not None and 200 <= check_resp.status_code < 300:
                existing = check_resp.json() or []
                if any(bool(r.get("is_protected")) for r in existing):
                    raise ProtectedHostError(
                        f"Host {target_ip} is system-protected (is_protected=True) and cannot be modified."
                    )
                if existing:
                    patch_body = dict(payload)
                    patch_body.pop("target_ip", None)
                    patch_resp = self._supabase_request(
                        "PATCH",
                        "firewall_rules",
                        params={"target_ip": f"eq.{target_ip}"},
                        json_body=patch_body,
                        extra_headers={"Prefer": "return=representation"},
                    )
                    if patch_resp is not None and 200 <= patch_resp.status_code < 300:
                        rows = patch_resp.json() or []
                        if rows:
                            return _normalize_rule_row(rows[0])
                else:
                    post_resp = self._supabase_request(
                        "POST",
                        "firewall_rules",
                        json_body=payload,
                        extra_headers={"Prefer": "return=representation"},
                    )
                    if post_resp is not None and 200 <= post_resp.status_code < 300:
                        rows = post_resp.json() or []
                        if rows:
                            return _normalize_rule_row(rows[0])

        db = SessionLocal()
        try:
            existing_rows = db.query(FirewallRule).filter(FirewallRule.target_ip == target_ip).all()
            if any(r.is_protected for r in existing_rows):
                raise ProtectedHostError(
                    f"Host {target_ip} is system-protected (is_protected=True) and cannot be modified."
                )
            if existing_rows:
                row = existing_rows[0]
                row.policy = policy_upper
                row.rate_limit_kbps = rate_val
                row.protocol_match = protocol_match
                row.priority = int(priority)
                row.reason = reason
                row.is_protected = bool(is_protected)
                row.installed_by = installed_by
                row.created_at = now_iso
                for extra_row in existing_rows[1:]:
                    db.delete(extra_row)
            else:
                row = FirewallRule(**payload)
                db.add(row)
            db.commit()
            db.refresh(row)
            return _normalize_rule_row({
                "id": row.id,
                "target_ip": row.target_ip,
                "policy": row.policy,
                "rate_limit_kbps": row.rate_limit_kbps,
                "protocol_match": row.protocol_match,
                "priority": row.priority,
                "reason": row.reason,
                "is_protected": row.is_protected,
                "installed_by": row.installed_by,
                "created_at": row.created_at,
            })
        finally:
            db.close()

    def delete_firewall_rule(self, target_ip: str, policies: Optional[list[str]] = None) -> int:
        policies_upper = [p.strip().upper() for p in policies] if policies else None

        if self._should_use_cloud():
            check_resp = self._supabase_request(
                "GET",
                "firewall_rules",
                params={"target_ip": f"eq.{target_ip}", "select": "*"},
            )
            if check_resp is not None and 200 <= check_resp.status_code < 300:
                existing = check_resp.json() or []
                if any(bool(r.get("is_protected")) for r in existing):
                    raise ProtectedHostError(
                        f"Host {target_ip} is system-protected (is_protected=True) and cannot be removed or unblocked."
                    )
                if not existing:
                    return 0
                del_params: dict[str, Any] = {
                    "target_ip": f"eq.{target_ip}",
                    "is_protected": "eq.false",
                }
                if policies_upper:
                    del_params["policy"] = f"in.({','.join(policies_upper)})"
                del_resp = self._supabase_request(
                    "DELETE",
                    "firewall_rules",
                    params=del_params,
                    extra_headers={"Prefer": "return=representation"},
                )
                if del_resp is not None and 200 <= del_resp.status_code < 300:
                    return len(del_resp.json() or [])

        db = SessionLocal()
        try:
            existing_rows = db.query(FirewallRule).filter(FirewallRule.target_ip == target_ip).all()
            if any(r.is_protected for r in existing_rows):
                raise ProtectedHostError(
                    f"Host {target_ip} is system-protected (is_protected=True) and cannot be removed or unblocked."
                )
            removed = 0
            for r in existing_rows:
                if policies_upper and r.policy.upper() not in policies_upper:
                    continue
                db.delete(r)
                removed += 1
            db.commit()
            return removed
        finally:
            db.close()

    def clear_non_protected_rules(self) -> int:
        if self._should_use_cloud():
            resp = self._supabase_request(
                "DELETE",
                "firewall_rules",
                params={"is_protected": "eq.false", "policy": "neq.WHITELIST"},
                extra_headers={"Prefer": "return=representation"},
            )
            if resp is not None and 200 <= resp.status_code < 300:
                return len(resp.json() or [])

        db = SessionLocal()
        try:
            count = (
                db.query(FirewallRule)
                .filter(FirewallRule.is_protected == False, FirewallRule.policy != "WHITELIST")  # noqa: E712
                .delete()
            )
            db.commit()
            return int(count or 0)
        finally:
            db.close()

    # ------------------------------------------------------------------
    # Audit Logs Operations
    # ------------------------------------------------------------------
    def insert_audit_log(
        self,
        actor: str,
        role: str,
        action: str,
        target: str = "system",
        details: str = "",
    ) -> dict[str, Any]:
        payload = {
            "timestamp": utc_now_iso(),
            "actor": actor or "system",
            "role": role or "admin",
            "action": action,
            "target": target or "system",
            "details": details or "",
        }

        if self._should_use_cloud():
            resp = self._supabase_request(
                "POST",
                "audit_logs",
                json_body=payload,
                extra_headers={"Prefer": "return=representation"},
            )
            if resp is not None and 200 <= resp.status_code < 300:
                rows = resp.json() or []
                if rows:
                    return _normalize_audit_row(rows[0])

        db = SessionLocal()
        try:
            row = AuditLog(**payload)
            db.add(row)
            db.commit()
            db.refresh(row)
            return _normalize_audit_row({
                "id": row.id,
                "timestamp": row.timestamp,
                "actor": row.actor,
                "role": row.role,
                "action": row.action,
                "target": row.target,
                "details": row.details,
            })
        finally:
            db.close()

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 1000))
        if self._should_use_cloud():
            resp = self._supabase_request(
                "GET",
                "audit_logs",
                params={"select": "*", "order": "id.desc", "limit": limit},
            )
            if resp is not None and 200 <= resp.status_code < 300:
                return [_normalize_audit_row(r) for r in (resp.json() or [])]

        db = SessionLocal()
        try:
            rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(limit).all()
            return [
                _normalize_audit_row({
                    "id": r.id,
                    "timestamp": r.timestamp,
                    "actor": r.actor,
                    "role": r.role,
                    "action": r.action,
                    "target": r.target,
                    "details": r.details,
                })
                for r in rows
            ]
        finally:
            db.close()

    def clear_audit_logs(self, actor: str, role: str) -> dict[str, Any]:
        if self._should_use_cloud():
            resp = self._supabase_request(
                "DELETE",
                "audit_logs",
                params={"id": "gt.0"},
                extra_headers={"Prefer": "return=representation"},
            )
            if resp is not None and 200 <= resp.status_code < 300:
                return self.insert_audit_log(
                    actor=actor,
                    role=role,
                    action="CLEAR_AUDIT_LOGS",
                    target="audit_logs",
                    details="Cleared persistent audit trail history",
                )

        db = SessionLocal()
        try:
            db.query(AuditLog).delete()
            db.commit()
        finally:
            db.close()

        return self.insert_audit_log(
            actor=actor,
            role=role,
            action="CLEAR_AUDIT_LOGS",
            target="audit_logs",
            details="Cleared persistent audit trail history",
        )

    # ------------------------------------------------------------------
    # Aggregated Metrics & Runtime Context
    # ------------------------------------------------------------------
    def _cloud_count(self, table: str, filters: Optional[dict[str, str]] = None) -> Optional[int]:
        params: dict[str, Any] = {"select": "id", "limit": 1}
        if filters:
            params.update(filters)
        resp = self._supabase_request(
            "GET",
            table,
            params=params,
            extra_headers={"Prefer": "count=exact"},
        )
        if resp is not None and 200 <= resp.status_code < 300:
            return self._parse_content_range_total(resp, len(resp.json() or []))
        return None

    def get_metrics_summary(self) -> dict[str, Any]:
        storage_mode = self.get_storage_mode()
        rules = self.list_firewall_rules()

        blocked_ips = sorted({r["target_ip"] for r in rules if r["policy"] == "QUARANTINE"})
        rate_limited_ips = sorted({r["target_ip"] for r in rules if r["policy"] == "RATE_LIMIT"})
        protected_hosts = sorted({r["target_ip"] for r in rules if r["is_protected"]})

        if storage_mode == "supabase_cloud":
            total_flows = self._cloud_count("flow_telemetry")
            quarantines = self._cloud_count("flow_telemetry", {"action": "ilike.quarantine"})
            rate_limits = self._cloud_count("flow_telemetry", {"action": "ilike.rate_limit"})
            allows = self._cloud_count("flow_telemetry", {"action": "ilike.allow"})
            recent_resp = self._supabase_request(
                "GET",
                "flow_telemetry",
                params={"select": "byte_rate,xai_json", "order": "id.desc", "limit": 30},
            )
            if (
                total_flows is not None
                and quarantines is not None
                and rate_limits is not None
                and allows is not None
                and recent_resp is not None
                and 200 <= recent_resp.status_code < 300
            ):
                recent_rows = recent_resp.json() or []
                latencies = []
                recent_byte_rates = []
                for rr in recent_rows:
                    recent_byte_rates.append({"byte_rate": float(rr.get("byte_rate") or 0.0)})
                    xj = _safe_json_dict(rr.get("xai_json"))
                    if "inference_latency_ms" in xj:
                        latencies.append(float(xj["inference_latency_ms"]))
                avg_latency_ms = round(sum(latencies) / len(latencies), 3) if latencies else 0.111
                return {
                    "storage_mode": "supabase_cloud",
                    "total_flows": total_flows,
                    "quarantines": quarantines,
                    "rate_limits": rate_limits,
                    "allows": allows,
                    "avg_latency_ms": avg_latency_ms,
                    "blocked_ips": blocked_ips,
                    "rate_limited_ips": rate_limited_ips,
                    "protected_hosts": protected_hosts,
                    "active_quarantines": len(blocked_ips),
                    "active_rate_limits": len(rate_limited_ips),
                    "active_rules_count": len(rules),
                    "recent_byte_rates": recent_byte_rates,
                }

        db = SessionLocal()
        try:
            total_flows = db.query(FlowTelemetry).count()
            quarantines = db.query(FlowTelemetry).filter(FlowTelemetry.action.ilike("quarantine")).count()
            rate_limits = db.query(FlowTelemetry).filter(FlowTelemetry.action.ilike("rate_limit")).count()
            allows = db.query(FlowTelemetry).filter(FlowTelemetry.action.ilike("allow")).count()
            recent_rows = db.query(FlowTelemetry).order_by(FlowTelemetry.id.desc()).limit(30).all()

            latencies = []
            recent_byte_rates = []
            for rr in recent_rows:
                recent_byte_rates.append({"byte_rate": float(rr.byte_rate or 0.0)})
                xj = _safe_json_dict(rr.xai_json)
                if "inference_latency_ms" in xj:
                    latencies.append(float(xj["inference_latency_ms"]))
            avg_latency_ms = round(sum(latencies) / len(latencies), 3) if latencies else 0.111

            return {
                "storage_mode": self.get_storage_mode(),
                "total_flows": total_flows,
                "quarantines": quarantines,
                "rate_limits": rate_limits,
                "allows": allows,
                "avg_latency_ms": avg_latency_ms,
                "blocked_ips": blocked_ips,
                "rate_limited_ips": rate_limited_ips,
                "protected_hosts": protected_hosts,
                "active_quarantines": len(blocked_ips),
                "active_rate_limits": len(rate_limited_ips),
                "active_rules_count": len(rules),
                "recent_byte_rates": recent_byte_rates,
            }
        finally:
            db.close()


db_store = DualPersistenceStore()


def _migrate_legacy_sqlite_tables() -> None:
    """Upgrade pre-existing SQLite audit_logs/firewall_rules schemas without losing data."""
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())

    if "audit_logs" in tables:
        cols = {col["name"] for col in inspector.get_columns("audit_logs")}
        if "actor" not in cols or "target" not in cols:
            with engine.begin() as conn:
                old_rows = conn.execute(
                    text("SELECT id, timestamp, username, role, action, details FROM audit_logs")
                ).fetchall()
                conn.execute(text("DROP TABLE audit_logs"))
                conn.execute(
                    text(
                        "CREATE TABLE audit_logs ("
                        "id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, "
                        "timestamp VARCHAR(64) NOT NULL, "
                        "actor VARCHAR(64) NOT NULL, "
                        "role VARCHAR(32) NOT NULL, "
                        "action VARCHAR(64) NOT NULL, "
                        "target VARCHAR(128) NOT NULL, "
                        "details TEXT NOT NULL)"
                    )
                )
                for r in old_rows:
                    ts_val = str(r[1]) if r[1] is not None else utc_now_iso()
                    conn.execute(
                        text(
                            "INSERT INTO audit_logs (id, timestamp, actor, role, action, target, details) "
                            "VALUES (:id, :ts, :actor, :role, :action, :target, :details)"
                        ),
                        {
                            "id": r[0],
                            "ts": ts_val,
                            "actor": r[2] or "system",
                            "role": r[3] or "admin",
                            "action": r[4] or "LEGACY_AUDIT",
                            "target": "system",
                            "details": r[5] or "",
                        },
                    )


def _seed_sqlite_protected_rules() -> None:
    db = SessionLocal()
    try:
        for seed in PROTECTED_SEED_RULES:
            exists = (
                db.query(FirewallRule)
                .filter(FirewallRule.target_ip == seed["target_ip"])
                .first()
            )
            if not exists:
                db.add(
                    FirewallRule(
                        target_ip=seed["target_ip"],
                        policy=seed["policy"],
                        rate_limit_kbps=seed["rate_limit_kbps"],
                        protocol_match=seed["protocol_match"],
                        priority=seed["priority"],
                        reason=seed["reason"],
                        is_protected=seed["is_protected"],
                        installed_by=seed["installed_by"],
                        created_at=utc_now_iso(),
                    )
                )
        db.commit()
    finally:
        db.close()


def init_db() -> None:
    _migrate_legacy_sqlite_tables()
    Base.metadata.create_all(bind=engine)
    _seed_sqlite_protected_rules()
    db_store.probe_cloud()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


init_db()
