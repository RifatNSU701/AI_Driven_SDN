import os
from datetime import datetime, timedelta, timezone
from typing import Optional
import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from src.database import SessionLocal, User, db_store, get_db, init_db

SECRET_KEY = os.environ.get("SDN_JWT_SECRET", "rifat-sdn-enterprise-secret-key-2026-nsu")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 24

security_scheme = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_access_token(token: str) -> Optional[dict]:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except Exception:
        return None


def log_audit(
    db: Optional[Session],
    username: str,
    role: str,
    action: str,
    details: str = "",
    target: str = "system",
):
    return db_store.insert_audit_log(
        actor=username,
        role=role,
        action=action,
        target=target,
        details=details,
    )


def seed_default_accounts():
    init_db()
    db = SessionLocal()
    try:
        if not db.query(User).filter(User.username == "admin").first():
            admin_user = User(
                username="admin",
                email="rifat.admin@sdnlab.local",
                full_name="Rifat Khan (SOC Admin)",
                password_hash=hash_password("Admin@SDN2026"),
                role="admin",
            )
            db.add(admin_user)

        if not db.query(User).filter(User.username == "analyst").first():
            analyst_user = User(
                username="analyst",
                email="analyst@sdnlab.local",
                full_name="SOC Security Analyst",
                password_hash=hash_password("Analyst@SDN2026"),
                role="analyst",
            )
            db.add(analyst_user)

        db.commit()
    finally:
        db.close()


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    payload = decode_access_token(credentials.credentials)
    if not payload or "sub" not in payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")
    user = db.query(User).filter(User.username == payload["sub"], User.is_active == True).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")
    return user


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator privileges required")
    return current_user


if __name__ == "__main__":
    seed_default_accounts()
    db = SessionLocal()
    try:
        users = db.query(User).all()
        rules = db_store.list_firewall_rules()
        tkn = create_access_token({"sub": "admin", "role": "admin"})
        decoded = decode_access_token(tkn)
        print(f"[+] Persistence initialized (storage_mode={db_store.get_storage_mode()})")
        print(f"[+] Seeded Users ({len(users)}): " + ", ".join([f"{u.username} ({u.role})" for u in users]))
        print(f"[+] Active Firewall Rules ({len(rules)}): " + ", ".join([f"{r['target_ip']} [{r['policy']}]" for r in rules]))
        print(f"[+] JWT Self-Test Verified: user={decoded['sub']} | role={decoded['role']}")
    finally:
        db.close()
