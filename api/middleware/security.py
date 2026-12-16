"""
UEBA-VELOX: Authentication, RBAC Authorization, Rate Limiting, and Audit Logging.

All tokens are read from environment configuration and compared using
constant-time `hmac.compare_digest`. Secrets and tokens are never logged.
"""

from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hmac
from pathlib import Path
import sqlite3
import threading
import time
from typing import Callable, Iterator, Optional
import uuid

from fastapi import Depends, HTTPException, Request, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse


ROLE_RANK = {
    "viewer": 1,
    "analyst": 2,
    "admin": 3,
}


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    actor: str
    role: str


class TokenAuthenticator:
    """Validates Bearer / X-API-Key tokens against configured role tokens."""

    def __init__(
        self,
        viewer_token: str = "",
        analyst_token: str = "",
        admin_token: str = "",
    ):
        self._tokens: list[tuple[str, str, str]] = []
        if admin_token:
            self._tokens.append((admin_token, "admin", "api_admin"))
        if analyst_token:
            self._tokens.append((analyst_token, "analyst", "api_analyst"))
        if viewer_token:
            self._tokens.append((viewer_token, "viewer", "api_viewer"))

    def is_configured(self) -> bool:
        return bool(self._tokens)

    def authenticate(self, provided_token: Optional[str]) -> Optional[AuthenticatedPrincipal]:
        if not provided_token or not self._tokens:
            return None

        candidate = provided_token.strip()
        for expected, role, actor in self._tokens:
            if hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8")):
                return AuthenticatedPrincipal(actor=actor, role=role)
        return None


def extract_token_from_request(request: Request) -> Optional[str]:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    api_key = request.headers.get("X-API-Key")
    if api_key:
        return api_key.strip()
    return None


def make_rbac_dependency(
    authenticator: TokenAuthenticator,
    min_role: str,
) -> Callable[[Request], AuthenticatedPrincipal]:
    """Create a FastAPI dependency enforcing authentication and minimum RBAC role."""

    required_rank = ROLE_RANK[min_role]

    def _dependency(request: Request) -> AuthenticatedPrincipal:
        if not authenticator.is_configured():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="API authentication tokens are not configured.",
            )

        token = extract_token_from_request(request)
        principal = authenticator.authenticate(token)
        if principal is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        request.state.actor = principal.actor
        request.state.role = principal.role

        if ROLE_RANK.get(principal.role, 0) < required_rank:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this operation.",
            )

        return principal

    return _dependency


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-client sliding-window rate limiter."""

    def __init__(self, max_requests_per_minute: int = 120):
        self.max_requests = max(1, max_requests_per_minute)
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, client_key: str) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            q = self._buckets.setdefault(client_key, deque())
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                return False
            q.append(now)
            return True


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Applies sliding-window request rate limits across API routes."""

    def __init__(self, app, limiter: SlidingWindowRateLimiter):
        super().__init__(app)
        self.limiter = limiter

    async def dispatch(self, request: Request, call_next):
        client_host = request.client.host if request.client else "unknown"
        if not self.limiter.allow(client_host):
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded. Retry shortly."},
            )
        return await call_next(request)


class ApiAuditLogger:
    """SQLite audit logger recording API access without storing secrets or tokens."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_db()

    @contextmanager
    def _db_session(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _initialize_db(self) -> None:
        with self._db_session() as conn:
            if str(self.db_path) != ":memory:":
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS api_audit_log (
                    audit_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    client_ip TEXT NOT NULL
                )
            """)

    def record(
        self,
        actor: str,
        role: str,
        method: str,
        path: str,
        status_code: int,
        client_ip: str,
    ) -> None:
        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("""
                INSERT INTO api_audit_log (
                    audit_id, timestamp, actor, role, method, path, status_code, client_ip
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                str(uuid.uuid4()),
                datetime.now(timezone.utc).isoformat(),
                actor,
                role,
                method,
                path[:200],
                int(status_code),
                client_ip[:64],
            ))


class AuditMiddleware(BaseHTTPMiddleware):
    """Records API request audit metadata after response completion."""

    def __init__(self, app, audit_logger: ApiAuditLogger):
        super().__init__(app)
        self.audit_logger = audit_logger

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        actor = getattr(request.state, "actor", "anonymous")
        role = getattr(request.state, "role", "none")
        client_ip = request.client.host if request.client else "unknown"
        try:
            self.audit_logger.record(
                actor=actor,
                role=role,
                method=request.method,
                path=request.url.path,
                status_code=response.status_code,
                client_ip=client_ip,
            )
        except Exception:
            pass
        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach non-breaking HTTP hardening headers on API responses."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
