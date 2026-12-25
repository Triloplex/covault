from __future__ import annotations

from datetime import datetime
from decimal import Decimal
import hashlib
import hmac
import time
from typing import Any, Literal,Callable
import uuid
import os
import sys
import db_querier
import processor
from functools import wraps
from flask import Blueprint, current_app, g, jsonify, make_response, request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

api_bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")

STAFF_ROLES = frozenset({"teacher", "tutor", "facilitator", "management", "admin"})
GRADER_ROLES = frozenset({"teacher", "tutor", "facilitator", "admin"})
FINANCE_STAFF_ROLES = frozenset({"management", "admin"})
MOD_ROLES = frozenset({"teacher", "management", "admin"})


# ---------------------------------------------------------------------------
# Helpers & Security Guards
# ---------------------------------------------------------------------------

def _error_response(code: str, message: str, status: int, details: list[Any] | None = None):
    req_id = getattr(g, "request_id", None)
    return (
        jsonify(
            {
                "error": {
                    "code": code,
                    "message": message,
                    "requestId": req_id,
                    "details": details or [],
                }
            }
        ),
        status,
    )


def _processor():
    return current_app.extensions["processor"]


def _auth_adapter():
    # Expected on app.extensions["auth"]:
    #   verify_access_token(token: str) -> dict | None  (returns {"sub", "school_id", "sid"})
    #   verify_challenge_token(token: str) -> dict | None
    #   verify_reset_token(token: str) -> dict | None
    #   verify_invite_token(token: str) -> dict | None
    #   issue_session_tokens(school_id, user_id, session_id) -> dict
    #   rotate_refresh_token(refresh_token: str) -> dict | None
    return current_app.extensions["auth"]


def _rate_limit(bucket: str, key: str, limit: int, window_s: int) -> bool:
    """Returns True if allowed, False if rate-limited."""
    limiter = current_app.extensions.get("rate_limiter")
    if limiter is None:
        return True
    return bool(limiter.allow(f"{bucket}:{key}", limit=limit, window_s=window_s))


def _client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def _extract_bearer_token() -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header.removeprefix("Bearer ").strip()
    return current_app.config.get("ACCESS_COOKIE_NAME") and request.cookies.get(
        current_app.config["ACCESS_COOKIE_NAME"]
    )


def _parse_model(model_cls: type[BaseModel], source: dict[str, Any] | None = None):
    payload = source if source is not None else (request.get_json(silent=True) or {})
    try:
        return model_cls.model_validate(payload)
    except ValidationError as exc:
        raise _RequestValidationError(exc.errors()) from exc


class _RequestValidationError(Exception):
    def __init__(self, errors: list[Any]):
        super().__init__("Invalid request payload")
        self.errors = errors


def _require_idempotency_key() -> str:
    key = (request.headers.get("Idempotency-Key") or "").strip()
    if not key or len(key) > 128:
        raise _RequestValidationError([{"loc": ["header", "Idempotency-Key"], "msg": "Required"}])
    return key


def auth_required(fn):
    from functools import wraps

    @wraps(fn)
    def wrapper(*args, **kwargs):
        token = _extract_bearer_token()
        if not token:
            return _error_response("UNAUTHORIZED", "Missing authentication token", 401)

        claims = _auth_adapter().verify_access_token(token)
        if not claims:
            return _error_response("UNAUTHORIZED", "Invalid or expired token", 401)

        # Authoritative role & session lookup keyed by user_id + school_id (never trusting JWT roles)
        ctx = _processor().build_request_context(
            school_id=str(claims["school_id"]),
            user_id=str(claims["sub"]),
            session_id=str(claims["sid"]),
            request_id=getattr(g, "request_id", str(uuid.uuid4())),
        )
        if not ctx or ctx.get("session_revoked"):
            return _error_response("UNAUTHORIZED", "Session is revoked or inactive", 401)

        g.ctx = ctx
        return fn(*args, **kwargs)

    return wrapper


def roles_required(*allowed_roles: str):
    allowed = frozenset(allowed_roles)

    def decorator(fn):
        from functools import wraps

        @wraps(fn)
        @auth_required
        def wrapper(*args, **kwargs):
            live_roles = frozenset(g.ctx.get("roles", ()))
            if not (live_roles & allowed):
                return _error_response("FORBIDDEN", "Insufficient permissions for this action", 403)
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def verify_hmac_webhook(
    raw_body: bytes,
    signature_header: str,
    timestamp_header: str,
    secret: str,
    max_age_s: int = 300,
) -> bool:
    if not signature_header or not timestamp_header or not secret:
        return False
    try:
        ts = int(timestamp_header)
    except ValueError:
        return False
    if abs(int(time.time()) - ts) > max_age_s:
        return False
    signed_payload = f"{ts}.".encode("utf-8") + raw_body
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    provided = signature_header.removeprefix("sha256=").strip()
    return hmac.compare_digest(expected, provided)


def _set_auth_cookies(resp, tokens: dict[str, Any]):
    secure = bool(current_app.config.get("COOKIE_SECURE", True))
    samesite = current_app.config.get("COOKIE_SAMESITE", "Lax")
    if tokens.get("refresh_token"):
        resp.set_cookie(
            current_app.config.get("REFRESH_COOKIE_NAME", "school_refresh"),
            tokens["refresh_token"],
            httponly=True,
            secure=secure,
            samesite=samesite,
            path="/api/v1/auth",
            max_age=int(current_app.config.get("REFRESH_TTL_S", 60 * 60 * 24 * 14)),
        )
    return resp


def _clear_auth_cookies(resp):
    resp.delete_cookie(current_app.config.get("REFRESH_COOKIE_NAME", "school_refresh"), path="/api/v1/auth")
    return resp


# ---------------------------------------------------------------------------
# Blueprint Error Handlers (register on app in boot.py or via blueprint)
# ---------------------------------------------------------------------------

@api_bp.errorhandler(_RequestValidationError)
def handle_validation_error(exc: _RequestValidationError):
    return _error_response("VALIDATION_ERROR", "Request validation failed", 400, exc.errors)


@api_bp.errorhandler(Exception)
def handle_domain_or_unexpected_error(exc: Exception):
    # Map Processor DomainError subclasses cleanly without leaking internals
    code = getattr(exc, "code", None)
    status = getattr(exc, "status_code", None)
    if isinstance(code, str) and isinstance(status, int):
        return _error_response(code, str(exc) or code, status)
    current_app.logger.exception("Unhandled error in endpoint layer: %s", exc)
    return _error_response("INTERNAL_ERROR", "An unexpected error occurred", 500)


# ---------------------------------------------------------------------------
# Pydantic Schemas (compact, strict)
# ---------------------------------------------------------------------------

class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SignInSchema(StrictModel):
    school_slug: str = Field(min_length=2, max_length=80)
    identifier: str = Field(min_length=3, max_length=180)
    password: str = Field(min_length=8, max_length=256)


class MfaVerifySchema(StrictModel):
    challenge_token: str = Field(min_length=10)
    code: str = Field(min_length=4, max_length=12)


class InviteAcceptSchema(StrictModel):
    token: str = Field(min_length=10)
    password: str = Field(min_length=8, max_length=256)


class PasswordForgotSchema(StrictModel):
    school_slug: str = Field(min_length=2, max_length=80)
    email: str = Field(min_length=5, max_length=180)


class PasswordResetSchema(StrictModel):
    token: str = Field(min_length=10)
    new_password: str = Field(min_length=8, max_length=256)


class PasswordChangeSchema(StrictModel):
    current_password: str = Field(min_length=8, max_length=256)
    new_password: str = Field(min_length=8, max_length=256)


class UserCreateSchema(StrictModel):
    email: str = Field(min_length=5, max_length=180)
    full_name: str = Field(min_length=2, max_length=140)
    roles: list[str] = Field(min_length=1)


class UserPatchSchema(StrictModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=140)
    status: Literal["active", "suspended", "inactive"] | None = None
    roles: list[str] | None = None


class GuardianLinkRequestSchema(StrictModel):
    student_id: str
    relationship: str = Field(min_length=2, max_length=40)


class GuardianVerifySchema(StrictModel):
    decision: Literal["approve", "reject"]


class ClassCreateSchema(StrictModel):
    name: str = Field(min_length=2, max_length=100)
    section: str | None = Field(default=None, max_length=40)
    academic_year: str = Field(min_length=4, max_length=24)


class EnrollmentSchema(StrictModel):
    user_id: str
    role_in_class: Literal["student", "teacher", "tutor", "facilitator"]


class SubjectCreateSchema(StrictModel):
    code: str = Field(min_length=2, max_length=32)
    name: str = Field(min_length=2, max_length=120)


class AssignmentCreateSchema(StrictModel):
    class_id: str
    subject_id: str
    title: str = Field(min_length=2, max_length=200)
    instructions: str = Field(default="", max_length=10000)
    max_score: Decimal = Field(gt=0, le=10000)
    due_at: datetime | None = None
    allow_late: bool = False
    status: Literal["draft", "published"] = "draft"


class AssignmentPatchSchema(StrictModel):
    title: str | None = Field(default=None, min_length=2, max_length=200)
    instructions: str | None = Field(default=None, max_length=10000)
    due_at: datetime | None = None
    allow_late: bool | None = None
    status: Literal["draft", "published", "closed"] | None = None


class SubmissionCreateSchema(StrictModel):
    notes: str | None = Field(default=None, max_length=5000)
    attachment_keys: list[str] = Field(default_factory=list, max_length=20)


class PresignSchema(StrictModel):
    filename: str = Field(min_length=1, max_length=255)
    content_type: str = Field(min_length=3, max_length=120)
    purpose: Literal["submission", "library", "message_media", "avatar"]


class GradeSchema(StrictModel):
    score: Decimal = Field(ge=0)
    feedback: str | None = Field(default=None, max_length=5000)


class PublishResultsSchema(StrictModel):
    class_id: str
    term_code: str = Field(min_length=2, max_length=40)


class AttendanceSessionCreateSchema(StrictModel):
    class_id: str
    session_date: str = Field(min_length=8, max_length=20)
    topic: str | None = Field(default=None, max_length=200)


class AttendanceBulkUpdateSchema(StrictModel):
    records: list[dict[str, str]] = Field(min_length=1)  # [{"student_id": "...", "status": "present|absent|late|excused"}]


class AttendanceAppealSchema(StrictModel):
    session_id: str
    student_id: str
    reason: str = Field(min_length=5, max_length=2000)


class AttendanceAppealDecisionSchema(StrictModel):
    decision: Literal["approved", "rejected"]
    note: str | None = Field(default=None, max_length=500)


class LessonCreateSchema(StrictModel):
    class_id: str
    subject_id: str
    title: str = Field(min_length=2, max_length=200)
    content: str = Field(default="", max_length=50000)
    position: int = Field(default=0, ge=0)


class LessonPatchSchema(StrictModel):
    title: str | None = Field(default=None, min_length=2, max_length=200)
    content: str | None = Field(default=None, max_length=50000)
    position: int | None = Field(default=None, ge=0)


class LessonProgressSchema(StrictModel):
    completed: bool = True


class CalendarEventSchema(StrictModel):
    title: str = Field(min_length=2, max_length=200)
    kind: Literal["exam", "deadline", "holiday", "meeting", "event"]
    starts_at: datetime
    ends_at: datetime | None = None
    class_id: str | None = None
    description: str | None = Field(default=None, max_length=5000)


class ConversationCreateSchema(StrictModel):
    kind: Literal["direct", "group", "class_thread", "parent_teacher"]
    participant_ids: list[str] = Field(min_length=1, max_length=200)
    title: str | None = Field(default=None, max_length=120)


class MessageCreateSchema(StrictModel):
    body: str = Field(default="", max_length=8000)
    attachment_keys: list[str] = Field(default_factory=list, max_length=10)


class MessagePatchSchema(StrictModel):
    body: str | None = Field(default=None, max_length=8000)
    deleted: bool | None = None


class ReactionSchema(StrictModel):
    emoji: str = Field(min_length=1, max_length=16)


class ReadCursorSchema(StrictModel):
    last_read_message_id: str


class ParticipantAddSchema(StrictModel):
    user_id: str


class ReportSchema(StrictModel):
    reason: str = Field(min_length=3, max_length=1000)
    target_id: str | None = None


class EmailSendSchema(StrictModel):
    to: list[str] = Field(min_length=1, max_length=500)
    subject: str = Field(min_length=1, max_length=250)
    body_text: str = Field(min_length=1, max_length=50000)
    template_id: str | None = None


class CallCreateSchema(StrictModel):
    provider: Literal["webrtc", "zoom"]
    mode: Literal["audio", "video"] = "video"
    title: str = Field(min_length=2, max_length=200)
    conversation_id: str | None = None
    class_id: str | None = None


class CallMuteSchema(StrictModel):
    user_id: str
    muted: bool = True


class RecordingConsentSchema(StrictModel):
    consented: bool


class InvoiceCreateSchema(StrictModel):
    student_id: str
    title: str = Field(min_length=2, max_length=200)
    amount: Decimal = Field(gt=0)
    currency: str = Field(min_length=3, max_length=6)
    due_at: datetime | None = None


class PaymentInitiateSchema(StrictModel):
    invoice_id: str
    provider: str = Field(min_length=2, max_length=40)
    amount: Decimal = Field(gt=0)
    currency: str = Field(min_length=3, max_length=6)


class RefundSchema(StrictModel):
    transaction_id: str
    amount: Decimal = Field(gt=0)
    reason: str = Field(min_length=3, max_length=500)


class CommunityPostSchema(StrictModel):
    title: str | None = Field(default=None, max_length=200)
    body: str = Field(min_length=1, max_length=20000)


class CommunityReplySchema(StrictModel):
    body: str = Field(min_length=1, max_length=8000)


class CommunityBanSchema(StrictModel):
    reason: str = Field(min_length=3, max_length=500)


class LibraryCreateSchema(StrictModel):
    title: str = Field(min_length=2, max_length=250)
    media_type: Literal["book", "pdf", "video", "audio", "link"]
    storage_key: str = Field(min_length=1, max_length=512)
    visibility: Literal["public", "code_protected"] = "public"
    access_code: str | None = Field(default=None, min_length=4, max_length=64)
    description: str | None = Field(default=None, max_length=4000)


class LibraryPatchSchema(StrictModel):
    title: str | None = Field(default=None, min_length=2, max_length=250)
    visibility: Literal["public", "code_protected"] | None = None
    description: str | None = Field(default=None, max_length=4000)


class LibraryAccessSchema(StrictModel):
    access_code: str | None = Field(default=None, max_length=64)


class LibraryRotateCodeSchema(StrictModel):
    access_code: str = Field(min_length=4, max_length=64)


# ---------------------------------------------------------------------------
# 1. Auth, Sessions & Account Security
# ---------------------------------------------------------------------------

@api_bp.post("/auth/signin")
def auth_signin():
    ip = _client_ip()
    if not _rate_limit("signin_ip", ip, limit=20, window_s=60):
        return _error_response("RATE_LIMITED", "Too many sign-in attempts", 429)

    data = _parse_model(SignInSchema)
    if not _rate_limit("signin_acct", f"{data.school_slug}:{data.identifier.lower()}", limit=10, window_s=300):
        return _error_response("RATE_LIMITED", "Account temporarily locked due to attempts", 429)

    result = _processor().signin(
        school_slug=data.school_slug,
        identifier=data.identifier,
        password=data.password,
        ip=ip,
        user_agent=request.headers.get("User-Agent", ""),
        request_id=g.request_id,
    )
    if result.get("mfa_required"):
        return jsonify({"data": {"mfa_required": True, "challenge_token": result["challenge_token"]}}), 200

    resp = make_response(jsonify({"data": {"access_token": result["access_token"], "expires_in": result["expires_in"]}}), 200)
    return _set_auth_cookies(resp, result)


@api_bp.post("/auth/mfa/verify")
def auth_mfa_verify():
    data = _parse_model(MfaVerifySchema)
    result = _processor().verify_mfa(
        challenge_token=data.challenge_token,
        code=data.code,
        ip=_client_ip(),
        user_agent=request.headers.get("User-Agent", ""),
        request_id=g.request_id,
    )
    resp = make_response(jsonify({"data": {"access_token": result["access_token"], "expires_in": result["expires_in"]}}), 200)
    return _set_auth_cookies(resp, result)


@api_bp.post("/auth/refresh")
def auth_refresh():
    cookie_name = current_app.config.get("REFRESH_COOKIE_NAME", "school_refresh")
    refresh_token = request.cookies.get(cookie_name) or (request.get_json(silent=True) or {}).get("refresh_token")
    if not refresh_token:
        return _error_response("UNAUTHORIZED", "Missing refresh token", 401)
    result = _processor().refresh_session(refresh_token=refresh_token, ip=_client_ip(), request_id=g.request_id)
    resp = make_response(jsonify({"data": {"access_token": result["access_token"], "expires_in": result["expires_in"]}}), 200)
    return _set_auth_cookies(resp, result)


@api_bp.post("/auth/signout")
@auth_required
def auth_signout():
    _processor().signout_session(g.ctx)
    resp = make_response(jsonify({"data": {"signed_out": True}}), 200)
    return _clear_auth_cookies(resp)


@api_bp.post("/auth/signout-all")
@auth_required
def auth_signout_all():
    _processor().signout_all_sessions(g.ctx)
    resp = make_response(jsonify({"data": {"signed_out_all": True}}), 200)
    return _clear_auth_cookies(resp)


@api_bp.get("/auth/me")
@auth_required
def auth_me():
    me = _processor().get_me(g.ctx)
    return jsonify({"data": me}), 200


@api_bp.get("/auth/sessions")
@auth_required
def auth_sessions():
    sessions = _processor().list_sessions(g.ctx)
    return jsonify({"data": sessions}), 200


@api_bp.delete("/auth/sessions/<session_id>")
@auth_required
def auth_revoke_session(session_id: str):
    _processor().revoke_session(g.ctx, session_id=session_id)
    return jsonify({"data": {"revoked": True}}), 200


@api_bp.post("/auth/invitations/accept")
def auth_accept_invitation():
    data = _parse_model(InviteAcceptSchema)
    result = _processor().accept_invitation(token=data.token, password=data.password, request_id=g.request_id)
    return jsonify({"data": result}), 200


@api_bp.post("/auth/password/forgot")
def auth_password_forgot():
    data = _parse_model(PasswordForgotSchema)
    _rate_limit("pw_forgot", f"{_client_ip()}:{data.email.lower()}", limit=5, window_s=900)
    _processor().request_password_reset(school_slug=data.school_slug, email=data.email, request_id=g.request_id)
    # Always generic 202 to avoid account enumeration
    return jsonify({"data": {"accepted": True}}), 202


@api_bp.post("/auth/password/reset")
def auth_password_reset():
    data = _parse_model(PasswordResetSchema)
    _processor().reset_password(token=data.token, new_password=data.new_password, request_id=g.request_id)
    return jsonify({"data": {"reset": True}}), 200


@api_bp.post("/auth/password/change")
@auth_required
def auth_password_change():
    data = _parse_model(PasswordChangeSchema)
    _processor().change_password(g.ctx, current_password=data.current_password, new_password=data.new_password)
    return jsonify({"data": {"changed": True}}), 200


# ---------------------------------------------------------------------------
# 2. Users, Roles & Guardian Links
# ---------------------------------------------------------------------------

@api_bp.get("/users")
@roles_required("admin", "management")
def list_users():
    data = _processor().list_users(g.ctx, query=request.args.get("q"), cursor=request.args.get("cursor"), limit=int(request.args.get("limit", 25)))
    return jsonify({"data": data}), 200


@api_bp.post("/users")
@roles_required("admin")
def create_user():
    payload = _parse_model(UserCreateSchema)
    user = _processor().create_user(g.ctx, payload.model_dump())
    return jsonify({"data": user}), 201


@api_bp.get("/users/<user_id>")
@auth_required
def get_user(user_id: str):
    user = _processor().get_user(g.ctx, target_user_id=user_id)
    return jsonify({"data": user}), 200


@api_bp.patch("/users/<user_id>")
@auth_required
def patch_user(user_id: str):
    payload = _parse_model(UserPatchSchema)
    user = _processor().patch_user(g.ctx, target_user_id=user_id, patch=payload.model_dump(exclude_none=True))
    return jsonify({"data": user}), 200


@api_bp.get("/guardians/links")
@auth_required
def list_guardian_links():
    links = _processor().list_guardian_links(g.ctx)
    return jsonify({"data": links}), 200


@api_bp.post("/guardians/links")
@roles_required("parent", "admin")
def request_guardian_link():
    payload = _parse_model(GuardianLinkRequestSchema)
    link = _processor().request_guardian_link(g.ctx, payload.model_dump())
    return jsonify({"data": link}), 201


@api_bp.post("/guardians/links/<link_id>/verify")
@roles_required("admin", "management")
def verify_guardian_link(link_id: str):
    payload = _parse_model(GuardianVerifySchema)
    link = _processor().verify_guardian_link(g.ctx, link_id=link_id, decision=payload.decision)
    return jsonify({"data": link}), 200


@api_bp.delete("/guardians/links/<link_id>")
@roles_required("admin", "management")
def revoke_guardian_link(link_id: str):
    _processor().revoke_guardian_link(g.ctx, link_id=link_id)
    return jsonify({"data": {"revoked": True}}), 200


# ---------------------------------------------------------------------------
# 3. Classes, Subjects & Timetables
# ---------------------------------------------------------------------------

@api_bp.get("/classes")
@auth_required
def list_classes():
    items = _processor().list_classes(g.ctx)
    return jsonify({"data": items}), 200


@api_bp.post("/classes")
@roles_required("admin", "management")
def create_class():
    payload = _parse_model(ClassCreateSchema)
    item = _processor().create_class(g.ctx, payload.model_dump())
    return jsonify({"data": item}), 201


@api_bp.get("/classes/<class_id>")
@auth_required
def get_class(class_id: str):
    item = _processor().get_class(g.ctx, class_id=class_id)
    return jsonify({"data": item}), 200


@api_bp.post("/classes/<class_id>/enrollments")
@roles_required("admin", "management")
def enroll_class(class_id: str):
    payload = _parse_model(EnrollmentSchema)
    item = _processor().enroll_in_class(g.ctx, class_id=class_id, payload=payload.model_dump())
    return jsonify({"data": item}), 201


@api_bp.get("/subjects")
@auth_required
def list_subjects():
    return jsonify({"data": _processor().list_subjects(g.ctx)}), 200


@api_bp.post("/subjects")
@roles_required("admin", "management")
def create_subject():
    payload = _parse_model(SubjectCreateSchema)
    return jsonify({"data": _processor().create_subject(g.ctx, payload.model_dump())}), 201


@api_bp.get("/timetable")
@auth_required
def get_timetable():
    return jsonify({"data": _processor().get_timetable(g.ctx, student_id=request.args.get("studentId"))}), 200


# ---------------------------------------------------------------------------
# 4. Assignments, Submissions & Results
# ---------------------------------------------------------------------------

@api_bp.post("/assignments")
@roles_required(*GRADER_ROLES)
def create_assignment():
    payload = _parse_model(AssignmentCreateSchema)
    return jsonify({"data": _processor().create_assignment(g.ctx, payload.model_dump())}), 201


@api_bp.get("/assignments")
@auth_required
def list_assignments():
    return jsonify({"data": _processor().list_assignments(g.ctx, class_id=request.args.get("classId"))}), 200


@api_bp.get("/assignments/<assignment_id>")
@auth_required
def get_assignment(assignment_id: str):
    return jsonify({"data": _processor().get_assignment(g.ctx, assignment_id=assignment_id)}), 200


@api_bp.patch("/assignments/<assignment_id>")
@roles_required(*GRADER_ROLES)
def patch_assignment(assignment_id: str):
    payload = _parse_model(AssignmentPatchSchema)
    return jsonify({"data": _processor().patch_assignment(g.ctx, assignment_id=assignment_id, patch=payload.model_dump(exclude_none=True))}), 200


@api_bp.delete("/assignments/<assignment_id>")
@roles_required(*GRADER_ROLES)
def delete_assignment(assignment_id: str):
    _processor().delete_assignment(g.ctx, assignment_id=assignment_id)
    return jsonify({"data": {"deleted": True}}), 200


@api_bp.post("/assignments/<assignment_id>/submissions")
@roles_required("student")
def submit_assignment(assignment_id: str):
    payload = _parse_model(SubmissionCreateSchema)
    return jsonify({"data": _processor().submit_assignment(g.ctx, assignment_id=assignment_id, payload=payload.model_dump())}), 201


@api_bp.get("/assignments/<assignment_id>/submissions")
@roles_required(*GRADER_ROLES)
def list_submissions(assignment_id: str):
    return jsonify({"data": _processor().list_submissions(g.ctx, assignment_id=assignment_id)}), 200


@api_bp.get("/submissions/<submission_id>")
@auth_required
def get_submission(submission_id: str):
    return jsonify({"data": _processor().get_submission(g.ctx, submission_id=submission_id)}), 200


@api_bp.post("/submissions/<submission_id>/attachments/presign")
@roles_required("student")
def presign_submission_attachment(submission_id: str):
    payload = _parse_model(PresignSchema)
    return jsonify({"data": _processor().presign_submission_attachment(g.ctx, submission_id=submission_id, payload=payload.model_dump())}), 200


@api_bp.post("/submissions/<submission_id>/grade")
@roles_required(*GRADER_ROLES)
def grade_submission(submission_id: str):
    payload = _parse_model(GradeSchema)
    return jsonify({"data": _processor().grade_submission(g.ctx, submission_id=submission_id, score=payload.score, feedback=payload.feedback)}), 200


@api_bp.get("/academics/results")
@auth_required
def get_results():
    return jsonify({"data": _processor().get_results(g.ctx, student_id=request.args.get("studentId"))}), 200


@api_bp.post("/results/publish")
@roles_required("admin", "management", "teacher")
def publish_results():
    payload = _parse_model(PublishResultsSchema)
    return jsonify({"data": _processor().publish_results(g.ctx, payload.model_dump())}), 200


# ---------------------------------------------------------------------------
# 5. Attendance
# ---------------------------------------------------------------------------

@api_bp.post("/attendance/sessions")
@roles_required("teacher", "facilitator", "admin")
def create_attendance_session():
    payload = _parse_model(AttendanceSessionCreateSchema)
    return jsonify({"data": _processor().create_attendance_session(g.ctx, payload.model_dump())}), 201


@api_bp.get("/attendance/sessions/<session_id>")
@roles_required(*STAFF_ROLES)
def get_attendance_session(session_id: str):
    return jsonify({"data": _processor().get_attendance_session(g.ctx, session_id=session_id)}), 200


@api_bp.put("/attendance/sessions/<session_id>")
@roles_required("teacher", "facilitator", "admin")
def update_attendance_session(session_id: str):
    payload = _parse_model(AttendanceBulkUpdateSchema)
    return jsonify({"data": _processor().update_attendance_session(g.ctx, session_id=session_id, records=payload.records)}), 200


@api_bp.get("/attendance/summary")
@auth_required
def attendance_summary():
    return jsonify({"data": _processor().get_attendance_summary(g.ctx, student_id=request.args.get("studentId"))}), 200


@api_bp.post("/attendance/appeals")
@roles_required("student", "parent")
def create_attendance_appeal():
    payload = _parse_model(AttendanceAppealSchema)
    return jsonify({"data": _processor().create_attendance_appeal(g.ctx, payload.model_dump())}), 201


@api_bp.patch("/attendance/appeals/<appeal_id>")
@roles_required("teacher", "facilitator", "admin")
def decide_attendance_appeal(appeal_id: str):
    payload = _parse_model(AttendanceAppealDecisionSchema)
    return jsonify({"data": _processor().decide_attendance_appeal(g.ctx, appeal_id=appeal_id, payload=payload.model_dump())}), 200


# ---------------------------------------------------------------------------
# 6. Lessons & Calendar
# ---------------------------------------------------------------------------

@api_bp.get("/lessons")
@auth_required
def list_lessons():
    return jsonify({"data": _processor().list_lessons(g.ctx, class_id=request.args.get("classId"))}), 200


@api_bp.post("/lessons")
@roles_required(*GRADER_ROLES)
def create_lesson():
    payload = _parse_model(LessonCreateSchema)
    return jsonify({"data": _processor().create_lesson(g.ctx, payload.model_dump())}), 201


@api_bp.patch("/lessons/<lesson_id>")
@roles_required(*GRADER_ROLES)
def patch_lesson(lesson_id: str):
    payload = _parse_model(LessonPatchSchema)
    return jsonify({"data": _processor().patch_lesson(g.ctx, lesson_id=lesson_id, patch=payload.model_dump(exclude_none=True))}), 200


@api_bp.post("/lessons/<lesson_id>/progress")
@roles_required("student")
def update_lesson_progress(lesson_id: str):
    payload = _parse_model(LessonProgressSchema)
    return jsonify({"data": _processor().update_lesson_progress(g.ctx, lesson_id=lesson_id, completed=payload.completed)}), 200


@api_bp.get("/calendar")
@auth_required
def get_calendar():
    return jsonify({"data": _processor().get_calendar(g.ctx, start=request.args.get("from"), end=request.args.get("to"))}), 200


@api_bp.post("/calendar/events")
@roles_required(*MOD_ROLES)
def create_calendar_event():
    payload = _parse_model(CalendarEventSchema)
    return jsonify({"data": _processor().create_calendar_event(g.ctx, payload.model_dump())}), 201


@api_bp.patch("/calendar/events/<event_id>")
@roles_required(*MOD_ROLES)
def patch_calendar_event(event_id: str):
    payload = _parse_model(CalendarEventSchema)
    return jsonify({"data": _processor().patch_calendar_event(g.ctx, event_id=event_id, patch=payload.model_dump())}), 200


@api_bp.delete("/calendar/events/<event_id>")
@roles_required(*MOD_ROLES)
def delete_calendar_event(event_id: str):
    _processor().delete_calendar_event(g.ctx, event_id=event_id)
    return jsonify({"data": {"deleted": True}}), 200


# ---------------------------------------------------------------------------
# 7. Messaging & Email
# ---------------------------------------------------------------------------

@api_bp.get("/conversations")
@auth_required
def list_conversations():
    return jsonify({"data": _processor().list_conversations(g.ctx)}), 200


@api_bp.post("/conversations")
@auth_required
def create_conversation():
    payload = _parse_model(ConversationCreateSchema)
    return jsonify({"data": _processor().create_conversation(g.ctx, payload.model_dump())}), 201


@api_bp.get("/conversations/<conversation_id>/messages")
@auth_required
def list_messages(conversation_id: str):
    return jsonify({"data": _processor().list_messages(g.ctx, conversation_id=conversation_id, cursor=request.args.get("cursor"), limit=int(request.args.get("limit", 30)))}), 200


@api_bp.post("/conversations/<conversation_id>/messages")
@auth_required
def send_message(conversation_id: str):
    payload = _parse_model(MessageCreateSchema)
    return jsonify({"data": _processor().send_message(g.ctx, conversation_id=conversation_id, payload=payload.model_dump())}), 201


@api_bp.patch("/conversations/<conversation_id>/messages/<message_id>")
@auth_required
def patch_message(conversation_id: str, message_id: str):
    payload = _parse_model(MessagePatchSchema)
    return jsonify({"data": _processor().patch_message(g.ctx, conversation_id=conversation_id, message_id=message_id, patch=payload.model_dump(exclude_none=True))}), 200


@api_bp.post("/conversations/<conversation_id>/messages/<message_id>/reactions")
@auth_required
def react_message(conversation_id: str, message_id: str):
    payload = _parse_model(ReactionSchema)
    return jsonify({"data": _processor().toggle_reaction(g.ctx, conversation_id=conversation_id, message_id=message_id, emoji=payload.emoji)}), 200


@api_bp.post("/conversations/<conversation_id>/read")
@auth_required
def mark_conversation_read(conversation_id: str):
    payload = _parse_model(ReadCursorSchema)
    return jsonify({"data": _processor().mark_read(g.ctx, conversation_id=conversation_id, last_read_message_id=payload.last_read_message_id)}), 200


@api_bp.post("/conversations/<conversation_id>/participants")
@auth_required
def add_participant(conversation_id: str):
    payload = _parse_model(ParticipantAddSchema)
    return jsonify({"data": _processor().add_participant(g.ctx, conversation_id=conversation_id, user_id=payload.user_id)}), 201


@api_bp.delete("/conversations/<conversation_id>/participants/<user_id>")
@auth_required
def remove_participant(conversation_id: str, user_id: str):
    _processor().remove_participant(g.ctx, conversation_id=conversation_id, user_id=user_id)
    return jsonify({"data": {"removed": True}}), 200


@api_bp.post("/conversations/<conversation_id>/report")
@auth_required
def report_conversation(conversation_id: str):
    payload = _parse_model(ReportSchema)
    return jsonify({"data": _processor().report_conversation(g.ctx, conversation_id=conversation_id, payload=payload.model_dump())}), 201


@api_bp.post("/emails/send")
@roles_required(*MOD_ROLES)
def send_email():
    idem_key = _require_idempotency_key()
    payload = _parse_model(EmailSendSchema)
    return jsonify({"data": _processor().queue_email(g.ctx, idempotency_key=idem_key, payload=payload.model_dump())}), 202


@api_bp.get("/emails/<email_id>/status")
@roles_required(*MOD_ROLES)
def email_status(email_id: str):
    return jsonify({"data": _processor().get_email_status(g.ctx, email_id=email_id)}), 200


@api_bp.post("/webhooks/email")
def webhook_email():
    raw_body = request.get_data(cache=False)
    secret = current_app.config.get("EMAIL_WEBHOOK_SECRET", "")
    if not verify_hmac_webhook(raw_body, request.headers.get("X-Signature-256", ""), request.headers.get("X-Timestamp", ""), secret):
        return _error_response("INVALID_SIGNATURE", "Invalid email webhook signature", 401)
    event = request.get_json(silent=True) or {}
    _processor().ingest_email_webhook(event=event, raw_body=raw_body, request_id=g.request_id)
    return jsonify({"status": "accepted"}), 202


# ---------------------------------------------------------------------------
# 8. Calls (Audio, Video & Zoom)
# ---------------------------------------------------------------------------

@api_bp.post("/calls/rooms")
@roles_required(*STAFF_ROLES)
def create_call_room():
    payload = _parse_model(CallCreateSchema)
    return jsonify({"data": _processor().create_call_room(g.ctx, payload.model_dump())}), 201


@api_bp.get("/calls/<call_id>")
@auth_required
def get_call_room(call_id: str):
    return jsonify({"data": _processor().get_call_room(g.ctx, call_id=call_id)}), 200


@api_bp.post("/calls/<call_id>/token")
@auth_required
def mint_call_token(call_id: str):
    return jsonify({"data": _processor().mint_call_token(g.ctx, call_id=call_id)}), 200


@api_bp.post("/calls/<call_id>/end")
@auth_required
def end_call_room(call_id: str):
    return jsonify({"data": _processor().end_call_room(g.ctx, call_id=call_id)}), 200


@api_bp.post("/calls/<call_id>/participants/mute")
@auth_required
def mute_call_participant(call_id: str):
    payload = _parse_model(CallMuteSchema)
    return jsonify({"data": _processor().mute_call_participant(g.ctx, call_id=call_id, user_id=payload.user_id, muted=payload.muted)}), 200


@api_bp.post("/calls/<call_id>/recordings/consent")
@auth_required
def recording_consent(call_id: str):
    payload = _parse_model(RecordingConsentSchema)
    return jsonify({"data": _processor().record_call_consent(g.ctx, call_id=call_id, consented=payload.consented)}), 200


@api_bp.get("/calls/<call_id>/recordings")
@auth_required
def list_call_recordings(call_id: str):
    return jsonify({"data": _processor().list_call_recordings(g.ctx, call_id=call_id)}), 200


@api_bp.post("/webhooks/zoom")
def webhook_zoom():
    raw_body = request.get_data(cache=False)
    secret = current_app.config.get("ZOOM_WEBHOOK_SECRET", "")
    if not verify_hmac_webhook(raw_body, request.headers.get("X-Signature-256", ""), request.headers.get("X-Timestamp", ""), secret):
        return _error_response("INVALID_SIGNATURE", "Invalid Zoom webhook signature", 401)
    event = request.get_json(silent=True) or {}
    _processor().ingest_zoom_webhook(event=event, raw_body=raw_body, request_id=g.request_id)
    return jsonify({"status": "accepted"}), 202


# ---------------------------------------------------------------------------
# 9. Finance (Fees, Mobile Money / PK Money & Ledger)
# ---------------------------------------------------------------------------

@api_bp.get("/finance/invoices")
@auth_required
def list_invoices():
    return jsonify({"data": _processor().list_invoices(g.ctx, student_id=request.args.get("studentId"))}), 200


@api_bp.post("/finance/invoices")
@roles_required(*FINANCE_STAFF_ROLES)
def create_invoice():
    payload = _parse_model(InvoiceCreateSchema)
    return jsonify({"data": _processor().create_invoice(g.ctx, payload.model_dump())}), 201


@api_bp.post("/finance/invoices/<invoice_id>/void")
@roles_required(*FINANCE_STAFF_ROLES)
def void_invoice(invoice_id: str):
    return jsonify({"data": _processor().void_invoice(g.ctx, invoice_id=invoice_id)}), 200


@api_bp.get("/finance/transactions")
@auth_required
def list_transactions():
    return jsonify({"data": _processor().list_transactions(g.ctx, student_id=request.args.get("studentId"))}), 200


@api_bp.get("/finance/receipts/<transaction_id>")
@auth_required
def get_receipt(transaction_id: str):
    return jsonify({"data": _processor().get_receipt(g.ctx, transaction_id=transaction_id)}), 200


@api_bp.post("/finance/payments/initiate")
@auth_required
def initiate_payment():
    idem_key = _require_idempotency_key()
    payload = _parse_model(PaymentInitiateSchema)
    return jsonify({"data": _processor().initiate_payment(g.ctx, idempotency_key=idem_key, payload=payload.model_dump())}), 201


@api_bp.post("/finance/refunds")
@roles_required(*FINANCE_STAFF_ROLES)
def create_refund():
    idem_key = _require_idempotency_key()
    payload = _parse_model(RefundSchema)
    return jsonify({"data": _processor().initiate_refund(g.ctx, idempotency_key=idem_key, payload=payload.model_dump())}), 201


@api_bp.get("/finance/summary")
@roles_required(*FINANCE_STAFF_ROLES)
def finance_summary():
    return jsonify({"data": _processor().get_finance_summary(g.ctx)}), 200


@api_bp.post("/webhooks/payments/<provider>")
def webhook_payment(provider: str):
    raw_body = request.get_data(cache=False)
    secrets = current_app.config.get("PAYMENT_WEBHOOK_SECRETS", {})
    secret = secrets.get(provider, "")
    if not verify_hmac_webhook(raw_body, request.headers.get("X-Signature-256", ""), request.headers.get("X-Timestamp", ""), secret):
        return _error_response("INVALID_SIGNATURE", "Invalid payment webhook signature", 401)
    event = request.get_json(silent=True) or {}
    result = _processor().ingest_payment_webhook(provider=provider, event=event, raw_body=raw_body, request_id=g.request_id)
    status = 200 if result.get("duplicate") else 202
    return jsonify({"status": "duplicate_ignored" if result.get("duplicate") else "accepted"}), status


# ---------------------------------------------------------------------------
# 10. Communities, Forums & Clubs
# ---------------------------------------------------------------------------

@api_bp.get("/communities")
@auth_required
def list_communities():
    return jsonify({"data": _processor().list_communities(g.ctx)}), 200


@api_bp.post("/communities/<community_id>/join")
@auth_required
def join_community(community_id: str):
    return jsonify({"data": _processor().join_community(g.ctx, community_id=community_id)}), 200


@api_bp.get("/communities/<community_id>/posts")
@auth_required
def list_community_posts(community_id: str):
    return jsonify({"data": _processor().list_community_posts(g.ctx, community_id=community_id, cursor=request.args.get("cursor"), limit=int(request.args.get("limit", 25)))}), 200


@api_bp.post("/communities/<community_id>/posts")
@auth_required
def create_community_post(community_id: str):
    payload = _parse_model(CommunityPostSchema)
    return jsonify({"data": _processor().create_community_post(g.ctx, community_id=community_id, payload=payload.model_dump())}), 201


@api_bp.patch("/communities/<community_id>/posts/<post_id>")
@auth_required
def patch_community_post(community_id: str, post_id: str):
    payload = _parse_model(CommunityPostSchema)
    return jsonify({"data": _processor().patch_community_post(g.ctx, community_id=community_id, post_id=post_id, payload=payload.model_dump())}), 200


@api_bp.delete("/communities/<community_id>/posts/<post_id>")
@auth_required
def delete_community_post(community_id: str, post_id: str):
    _processor().delete_community_post(g.ctx, community_id=community_id, post_id=post_id)
    return jsonify({"data": {"deleted": True}}), 200


@api_bp.post("/communities/<community_id>/posts/<post_id>/pin")
@auth_required
def pin_community_post(community_id: str, post_id: str):
    return jsonify({"data": _processor().toggle_pin_community_post(g.ctx, community_id=community_id, post_id=post_id)}), 200


@api_bp.post("/communities/<community_id>/posts/<post_id>/replies")
@auth_required
def reply_community_post(community_id: str, post_id: str):
    payload = _parse_model(CommunityReplySchema)
    return jsonify({"data": _processor().reply_community_post(g.ctx, community_id=community_id, post_id=post_id, payload=payload.model_dump())}), 201


@api_bp.post("/communities/<community_id>/reports")
@auth_required
def report_community_content(community_id: str):
    payload = _parse_model(ReportSchema)
    return jsonify({"data": _processor().report_community_content(g.ctx, community_id=community_id, payload=payload.model_dump())}), 201


@api_bp.post("/communities/<community_id>/members/<user_id>/ban")
@auth_required
def ban_community_member(community_id: str, user_id: str):
    payload = _parse_model(CommunityBanSchema)
    return jsonify({"data": _processor().ban_community_member(g.ctx, community_id=community_id, user_id=user_id, reason=payload.reason)}), 200


# ---------------------------------------------------------------------------
# 11. Library & Uploads
# ---------------------------------------------------------------------------

@api_bp.post("/uploads/presign")
@auth_required
def presign_upload():
    payload = _parse_model(PresignSchema)
    return jsonify({"data": _processor().presign_upload(g.ctx, payload.model_dump())}), 200


@api_bp.get("/library/items")
@auth_required
def list_library_items():
    return jsonify({"data": _processor().list_library_items(g.ctx, q=request.args.get("q"), media_type=request.args.get("type"))}), 200


@api_bp.post("/library/items")
@roles_required(*GRADER_ROLES)
def create_library_item():
    payload = _parse_model(LibraryCreateSchema)
    return jsonify({"data": _processor().create_library_item(g.ctx, payload.model_dump())}), 201


@api_bp.patch("/library/items/<item_id>")
@auth_required
def patch_library_item(item_id: str):
    payload = _parse_model(LibraryPatchSchema)
    return jsonify({"data": _processor().patch_library_item(g.ctx, item_id=item_id, patch=payload.model_dump(exclude_none=True))}), 200


@api_bp.delete("/library/items/<item_id>")
@auth_required
def delete_library_item(item_id: str):
    _processor().delete_library_item(g.ctx, item_id=item_id)
    return jsonify({"data": {"deleted": True}}), 200


@api_bp.get("/library/share/<slug>")
def library_share_metadata(slug: str):
    if not _rate_limit("lib_share_ip", _client_ip(), limit=60, window_s=60):
        return _error_response("RATE_LIMITED", "Too many share link requests", 429)
    return jsonify({"data": _processor().get_library_share_metadata(slug=slug)}), 200


@api_bp.post("/library/items/<item_id>/access")
def unlock_library_item(item_id: str):
    if not _rate_limit("lib_code_ip", f"{_client_ip()}:{item_id}", limit=10, window_s=300):
        return _error_response("RATE_LIMITED", "Too many access code attempts", 429)
    payload = _parse_model(LibraryAccessSchema)
    token_claim = _extract_bearer_token()
    claims = _auth_adapter().verify_access_token(token_claim) if token_claim else None
    return jsonify({"data": _processor().unlock_library_item(item_id=item_id, access_code=payload.access_code, claims=claims, request_id=g.request_id)}), 200


@api_bp.post("/library/items/<item_id>/codes/rotate")
@auth_required
def rotate_library_code(item_id: str):
    payload = _parse_model(LibraryRotateCodeSchema)
    return jsonify({"data": _processor().rotate_library_code(g.ctx, item_id=item_id, new_code=payload.access_code)}), 200


@api_bp.get("/library/items/<item_id>/analytics")
@auth_required
def library_analytics(item_id: str):
    return jsonify({"data": _processor().get_library_analytics(g.ctx, item_id=item_id)}), 200


# ---------------------------------------------------------------------------
# 12. Audit Logs & Health Probes
# ---------------------------------------------------------------------------

@api_bp.get("/audit-logs")
@roles_required("admin")
def list_audit_logs():
    return jsonify({"data": _processor().list_audit_logs(g.ctx, cursor=request.args.get("cursor"), limit=int(request.args.get("limit", 50)))}), 200


@api_bp.get("/health/live")
def health_live():
    return jsonify({"status": "ok"}), 200


@api_bp.get("/health/ready")
def health_ready():
    if not _processor().health_ready():
        return _error_response("SERVICE_UNAVAILABLE", "Dependencies not ready", 503)
    return jsonify({"status": "ready"}), 200
school_bp = Blueprint("schools", __name__, url_prefix="/api/v1/schools")
admin_bp = Blueprint("admin", __name__, url_prefix="/api/v1/admin")
dev_bp = Blueprint("dev", __name__, url_prefix="/api/v1/dev")


def _get_conn() -> Any:
    getter: Callable[[], Any] = current_app.config["DB_CONN_GETTER"]
    return getter()


def _require_role(expected_role: str):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            header_name = "X-Dev-Key" if expected_role == "developer" else "X-Admin-Key"
            env_name = "DEV_PORTAL_KEY" if expected_role == "developer" else "ADMIN_PORTAL_KEY"
            expected_secret = os.getenv(env_name, "")
            provided = request.headers.get(header_name, "")

            if not expected_secret or not hmac.compare_digest(provided, expected_secret):
                return jsonify({"error": "forbidden", "role_required": expected_role}), 403

            request.environ["PORTAL_ACTOR"] = request.headers.get("X-Actor-Id", f"{expected_role}:api")
            return fn(*args, **kwargs)

        return wrapper

    return decorator


@school_bp.post("/register")
def register_school_endpoint():
    body = request.get_json(silent=True) or {}
    idem_key = request.headers.get("Idempotency-Key") or f"reg:{body.get('name', '').lower()}"
    try:
        school = processor.register_school(
            _get_conn,
            name=str(body.get("name", "")),
            contact_email=str(body.get("contact_email", "")),
            country_code=str(body.get("country_code", "UG")),
            idempotency_key=idem_key,
        )
        return jsonify({"school": school}), 201
    except processor.PortalError as exc:
        return jsonify({"error": str(exc)}), exc.status_code


@school_bp.get("/<slug>/status")
def school_status_endpoint(slug: str):
    with _get_conn() as conn:
        record = db_querier.get_school_status_by_slug(conn, slug)
    if not record:
        return jsonify({"error": "not_found"}), 404
    return jsonify({"school": record}), 200


@admin_bp.get("/schools")
@_require_role("admin")
def admin_list_schools():
    status_filter = request.args.get("status")
    limit = min(int(request.args.get("limit", 50)), 200)
    offset = max(int(request.args.get("offset", 0)), 0)
    with _get_conn() as conn:
        schools = db_querier.list_schools_for_admin(conn, status=status_filter, limit=limit, offset=offset)
    return jsonify({"schools": schools}), 200


@admin_bp.post("/schools/<school_id>/transition")
@_require_role("admin")
def admin_transition_school(school_id: str):
    body = request.get_json(silent=True) or {}
    idem_key = request.headers.get("Idempotency-Key", f"tx:{school_id}:{body.get('status', '')}")
    try:
        updated = processor.transition_school_status(
            _get_conn,
            school_id=school_id,
            next_status=str(body.get("status", "")),
            reason=body.get("reason"),
            actor_id=request.environ["PORTAL_ACTOR"],
            role="admin",
            idempotency_key=idem_key,
        )
        return jsonify({"school": updated}), 200
    except processor.PortalError as exc:
        return jsonify({"error": str(exc)}), exc.status_code


@admin_bp.get("/audit-logs")
@_require_role("admin")
def admin_audit_logs():
    limit = min(int(request.args.get("limit", 100)), 500)
    with _get_conn() as conn:
        logs = db_querier.list_audit_logs(conn, limit=limit)
    return jsonify({"audit_logs": logs}), 200


@dev_bp.get("/status")
@_require_role("developer")
def dev_status():
    db_ok = False
    outbox = {}
    try:
        with _get_conn() as conn:
            outbox = db_querier.get_outbox_metrics(conn)
            db_ok = True
    except Exception as exc:
        outbox = {"error": type(exc).__name__}

    return jsonify(
        {
            "service": "covault-api-wsfr",
            "python_version": sys.version.split()[0],
            "db_reachable": db_ok,
            "outbox": outbox,
            "env_flags": {
                "database_url_set": bool(os.getenv("DATABASE_URL")),
                "redis_url_set": bool(os.getenv("REDIS_URL") or os.getenv("UPSTASH_REDIS_REST_URL")),
                "admin_key_set": bool(os.getenv("ADMIN_PORTAL_KEY")),
                "dev_key_set": bool(os.getenv("DEV_PORTAL_KEY")),
            },
        }
    ), 200


@dev_bp.post("/outbox/<event_id>/retry")
@_require_role("developer")
def dev_retry_outbox(event_id: str):
    try:
        processor.retry_outbox_event(
            _get_conn,
            event_id=event_id,
            actor_id=request.environ["PORTAL_ACTOR"],
        )
        return jsonify({"requeued": True, "event_id": event_id}), 200
    except processor.PortalError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
