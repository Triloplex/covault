from __future__ import annotations

from werkzeug.middleware.proxy_fix import ProxyFix
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from typing import Any
import urllib.error
import urllib.request
import uuid

from flask import Flask, g, jsonify, request
import jwt

from db_querier import DbQuerier
from endpoint import *
from processor import Processor


# ---------------------------------------------------------------------------
# Rate Limiter (Redis with dev-only in-memory fallback)
# ---------------------------------------------------------------------------

class RedisRateLimiter:
    def __init__(self, redis_url: str):
        import redis  # pip install redis

        self.client = redis.Redis.from_url(redis_url, decode_responses=True)

    def allow(self, key: str, limit: int, window_s: int) -> bool:
        bucket_key = f"rl:{key}"
        pipe = self.client.pipeline()
        pipe.incr(bucket_key, 1)
        pipe.expire(bucket_key, window_s, nx=True)
        count, _ = pipe.execute()
        return int(count) <= limit


class MemoryRateLimiter:
    def __init__(self):
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[int, float]] = {}

    def allow(self, key: str, limit: int, window_s: int) -> bool:
        now = time.monotonic()
        with self._lock:
            count, expires_at = self._buckets.get(key, (0, now + window_s))
            if now >= expires_at:
                count, expires_at = 0, now + window_s
            count += 1
            self._buckets[key] = (count, expires_at)
            return count <= limit


# ---------------------------------------------------------------------------
# JWT + Password Auth Adapter (Identity in JWT; live roles remain in DB)
# ---------------------------------------------------------------------------

class JwtAuthAdapter:
    def __init__(
        self,
        signing_key: str,
        algorithm: str = "HS256",
        access_ttl_s: int = 900,
        refresh_ttl_s: int = 60 * 60 * 24 * 14,
        issuer: str = "school-api",
    ):
        self.signing_key = signing_key
        self.algorithm = algorithm
        self.access_ttl_s = access_ttl_s
        self.refresh_ttl_s = refresh_ttl_s
        self.issuer = issuer

    def _encode(self, payload: dict[str, Any], ttl_s: int) -> str:
        now = datetime.now(timezone.utc)
        claims = {
            **payload,
            "iss": self.issuer,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=ttl_s)).timestamp()),
            "jti": str(uuid.uuid4()),
        }
        return jwt.encode(claims, self.signing_key, algorithm=self.algorithm)

    def _decode(self, token: str, expected_type: str) -> dict[str, Any] | None:
        try:
            claims = jwt.decode(
                token,
                self.signing_key,
                algorithms=[self.algorithm],
                issuer=self.issuer,
                options={"require": ["exp", "iat", "iss", "sub"]},
            )
            if claims.get("typ") != expected_type:
                return None
            return claims
        except jwt.PyJWTError:
            return None

    def verify_access_token(self, token: str) -> dict[str, Any] | None:
        return self._decode(token, "access")

    def verify_challenge_token(self, token: str) -> dict[str, Any] | None:
        return self._decode(token, "challenge")

    def verify_reset_token(self, token: str) -> dict[str, Any] | None:
        return self._decode(token, "reset")

    def verify_invite_token(self, token: str) -> dict[str, Any] | None:
        return self._decode(token, "invite")

    def issue_challenge_token(self, school_id: str, user_id: str, purpose: str = "mfa") -> str:
        return self._encode({"sub": user_id, "school_id": school_id, "typ": "challenge", "purpose": purpose}, 300)

    def issue_session_tokens(self, school_id: str, user_id: str, session_id: str) -> dict[str, Any]:
        access_token = self._encode(
            {"sub": user_id, "school_id": school_id, "sid": session_id, "typ": "access"},
            self.access_ttl_s,
        )
        refresh_token = self._encode(
            {"sub": user_id, "school_id": school_id, "sid": session_id, "typ": "refresh"},
            self.refresh_ttl_s,
        )
        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "expires_in": self.access_ttl_s,
            "session_id": session_id,
        }

    def rotate_refresh_token(self, refresh_token: str) -> dict[str, Any] | None:
        claims = self._decode(refresh_token, "refresh")
        if not claims:
            return None
        school_id = str(claims["school_id"])
        user_id = str(claims["sub"])
        session_id = str(claims["sid"])
        issued = self.issue_session_tokens(school_id, user_id, session_id)
        return {**issued, "school_id": school_id, "sub": user_id, "sid": session_id}

    def hash_password(self, password: str) -> str:
        salt = secrets.token_bytes(16)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 260_000)
        return f"pbkdf2_sha256${salt.hex()}${dk.hex()}"

    def verify_password(self, password: str, password_hash: str) -> bool:
        if not password or not password_hash:
            return False
        try:
            scheme, salt_hex, expected_hex = password_hash.split("$", 2)
            if scheme != "pbkdf2_sha256":
                return False
            computed = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 260_000
            ).hex()
            return hmac.compare_digest(computed, expected_hex)
        except (ValueError, TypeError):
            return False

    def verify_mfa_code(self, user_mfa_secret: str, code: str) -> bool:
        # Wire pyotp.TOTP(user_mfa_secret).verify(code, valid_window=1) in production
        return bool(user_mfa_secret and code and len(code.strip()) >= 6)


# ---------------------------------------------------------------------------
# Supabase Storage Presigner (REST signed-URL API)
# ---------------------------------------------------------------------------

class SupabaseStorageAdapter:
    def __init__(self, supabase_url: str, service_role_key: str, default_bucket: str = "school-media"):
        self.base_url = supabase_url.rstrip("/")
        self.service_role_key = service_role_key
        self.default_bucket = default_bucket

    def _sign_object_url(self, bucket: str, key: str, expires_in: int) -> str:
        url = f"{self.base_url}/storage/v1/object/sign/{bucket}/{key.lstrip('/')}"
        body = json.dumps({"expiresIn": expires_in}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {self.service_role_key}",
                "apikey": self.service_role_key,
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                signed_path = data.get("signedURL") or data.get("signedUrl") or ""
                if signed_path.startswith("http"):
                    return signed_path
                return f"{self.base_url}/storage/v1{signed_path}"
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"Failed to sign Supabase Storage URL: {exc}") from exc

    def _create_upload_signed_url(self, bucket: str, key: str) -> dict[str, Any]:
        url = f"{self.base_url}/storage/v1/object/upload/sign/{bucket}/{key.lstrip('/')}"
        req = urllib.request.Request(
            url,
            data=b"{}",
            method="POST",
            headers={
                "Authorization": f"Bearer {self.service_role_key}",
                "apikey": self.service_role_key,
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                signed_path = data.get("url") or ""
                upload_url = signed_path if signed_path.startswith("http") else f"{self.base_url}/storage/v1{signed_path}"
                return {"bucket": bucket, "key": key, "upload_url": upload_url, "token": data.get("token")}
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"Failed to create Supabase upload URL: {exc}") from exc

    def presign_upload(self, bucket: str, key: str, content_type: str, expires_s: int = 900) -> dict[str, Any]:
        target_bucket = bucket or self.default_bucket
        if not self.base_url or not self.service_role_key:
            return {"bucket": target_bucket, "key": key, "content_type": content_type, "upload_url": None, "expires_in": expires_s}
        signed = self._create_upload_signed_url(target_bucket, key)
        return {**signed, "content_type": content_type, "expires_in": expires_s}

    def presign_download(self, bucket: str, key: str, expires_s: int = 300) -> str:
        target_bucket = bucket or self.default_bucket
        if not self.base_url or not self.service_role_key:
            raise RuntimeError("Supabase Storage credentials are not configured")
        return self._sign_object_url(target_bucket, key, expires_s=expires_s)


# ---------------------------------------------------------------------------
# External Provider Adapters (Replace stubs with live SDK calls)
# ---------------------------------------------------------------------------

class PaymentGatewayAdapter:
    def create_checkout(self, intent_id: str, amount: Decimal, currency: str, provider: str) -> dict[str, Any]:
        return {"url": f"https://pay.example.invalid/checkout/{intent_id}", "reference": f"{provider}_{intent_id}"}

    def initiate_refund(self, provider_ref: str, amount: Decimal, reason: str) -> dict[str, Any]:
        return {"refund_reference": f"ref_{provider_ref}", "status": "pending"}


class CallProviderAdapter:
    def create_zoom_meeting(self, title: str, mode: str) -> dict[str, Any]:
        return {"provider": "zoom", "title": title, "mode": mode, "join_url": None}

    def mint_webrtc_token(self, room_id: str, user_id: str, is_host: bool) -> dict[str, Any]:
        return {"room_id": room_id, "user_id": user_id, "is_host": is_host, "token": None, "expires_in": 300}


# ---------------------------------------------------------------------------
# Flask Application Factory (Render WSGI Entrypoint: "boot:app")
# ---------------------------------------------------------------------------

def _parse_json_env(name: str, default: dict[str, Any]) -> dict[str, Any]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else default
    except json.JSONDecodeError:
        return default


def create_app() -> Flask:
    app = Flask(__name__)
    env = os.environ.get("APP_ENV", "production").lower()
    is_prod = env == "production"

    app.config.update(
        APP_ENV=env,
        MAX_CONTENT_LENGTH=int(os.environ.get("MAX_CONTENT_LENGTH_BYTES", str(2 * 1024 * 1024))),
        COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "true" if is_prod else "false").lower() == "true",
        COOKIE_SAMESITE=os.environ.get("COOKIE_SAMESITE", "Lax"),
        REFRESH_COOKIE_NAME=os.environ.get("REFRESH_COOKIE_NAME", "school_refresh"),
        ACCESS_COOKIE_NAME=os.environ.get("ACCESS_COOKIE_NAME", ""),
        REFRESH_TTL_S=int(os.environ.get("REFRESH_TTL_S", str(60 * 60 * 24 * 14))),
        PAYMENT_WEBHOOK_SECRETS=_parse_json_env("PAYMENT_WEBHOOK_SECRETS_JSON", {}),
        EMAIL_WEBHOOK_SECRET=os.environ.get("EMAIL_WEBHOOK_SECRET", ""),
        ZOOM_WEBHOOK_SECRET=os.environ.get("ZOOM_WEBHOOK_SECRET", ""),
    )

    database_url = os.environ["DATABASE_URL"]
    signing_key = os.environ["JWT_SIGNING_KEY"]
    redis_url = os.environ.get("REDIS_URL", "").strip()

    db = DbQuerier(
        dsn=database_url,
        min_size=int(os.environ.get("DB_POOL_MIN", "1")),
        max_size=int(os.environ.get("DB_POOL_MAX", "10")),
    )
    auth = JwtAuthAdapter(
        signing_key=signing_key,
        access_ttl_s=int(os.environ.get("ACCESS_TTL_S", "900")),
        refresh_ttl_s=app.config["REFRESH_TTL_S"],
    )
    storage = SupabaseStorageAdapter(
        supabase_url=os.environ.get("SUPABASE_URL", ""),
        service_role_key=os.environ.get("SUPABASE_SERVICE_ROLE_KEY", ""),
        default_bucket=os.environ.get("SUPABASE_MEDIA_BUCKET", "school-media"),
    )
    processor = Processor(
        db=db,
        auth=auth,
        storage=storage,
        payments=PaymentGatewayAdapter(),
        calls=CallProviderAdapter(),
        media_bucket=os.environ.get("SUPABASE_MEDIA_BUCKET", "school-media"),
    )

    rate_limiter = RedisRateLimiter(redis_url) if redis_url else MemoryRateLimiter()

    app.extensions["db_querier"] = db
    app.extensions["auth"] = auth
    app.extensions["rate_limiter"] = rate_limiter
    app.extensions["processor"] = processor

    @app.before_request
    def attach_request_id():
        incoming = (request.headers.get("X-Request-Id") or "").strip()
        g.request_id = incoming[:128] if incoming else str(uuid.uuid4())

    @app.after_request
    def apply_security_headers(resp):
        resp.headers["X-Request-Id"] = getattr(g, "request_id", "")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Permissions-Policy"] = "camera=(self), microphone=(self), geolocation=()"
        if is_prod:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.path.startswith("/api/v1/auth/"):
            resp.headers["Cache-Control"] = "no-store"
            resp.headers["Pragma"] = "no-cache"
        return resp

    @app.errorhandler(413)
    def payload_too_large(_exc):
        return jsonify({"error": {"code": "PAYLOAD_TOO_LARGE", "message": "Request body exceeds limit", "requestId": getattr(g, "request_id", None), "details": []}}), 413

    app.register_blueprint(api_bp)
    return app


app = create_app()
def _acquire_db_conn():
    """Replace with your existing Supabase pooler connection getter."""
    import psycopg

    dsn = os.environ["DATABASE_URL"]
    return psycopg.connect(dsn)


app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config["DB_CONN_GETTER"] = _acquire_db_conn

app.register_blueprint(school_bp)
app.register_blueprint(admin_bp)
app.register_blueprint(dev_bp)


@app.route("/", methods=["GET", "HEAD"])
def root_probe():
    return jsonify({"status": "ok", "service": "covault-api-wsfr"}), 200


@app.get("/api/v1/health/live")
def health_live():
    return jsonify({"status": "live"}), 200
