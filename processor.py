from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import hmac
import secrets
from typing import Any, Callable, Protocol
import uuid
import re
from contextlib import contextmanager
import db_querier

# ---------------------------------------------------------------------------
# Domain Errors (mapped to HTTP status codes in endpoint.py)
# ---------------------------------------------------------------------------

class DomainError(Exception):
    code = "DOMAIN_ERROR"
    status_code = 400

    def __init__(self, message: str = ""):
        super().__init__(message or self.code)


class UnauthorizedError(DomainError):
    code = "UNAUTHORIZED"
    status_code = 401


class ForbiddenError(DomainError):
    code = "FORBIDDEN"
    status_code = 403


class NotFoundError(DomainError):
    code = "NOT_FOUND"
    status_code = 404


class ConflictError(DomainError):
    code = "CONFLICT"
    status_code = 409


# ---------------------------------------------------------------------------
# Security & Crypto Helpers
# ---------------------------------------------------------------------------

def _hash_secret(secret: str, salt: bytes | None = None) -> str:
    """Salted PBKDF2-HMAC-SHA256 hash formatted as 'salt_hex$hash_hex'."""
    raw_salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), raw_salt, 200_000)
    return f"{raw_salt.hex()}${dk.hex()}"


def _verify_secret(secret: str, stored: str) -> bool:
    """Constant-time verification against a stored PBKDF2 hash."""
    if not secret or not stored or "$" not in stored:
        return False
    try:
        salt_hex, expected_hex = stored.split("$", 1)
        computed = hashlib.pbkdf2_hmac(
            "sha256", secret.encode("utf-8"), bytes.fromhex(salt_hex), 200_000
        ).hex()
        return hmac.compare_digest(computed, expected_hex)
    except (ValueError, TypeError):
        return False


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _new_id() -> str:
    return str(uuid.uuid4())


# ---------------------------------------------------------------------------
# Adapters / Protocols
# ---------------------------------------------------------------------------

class AuthAdapter(Protocol):
    def issue_session_tokens(self, school_id: str, user_id: str, session_id: str) -> dict[str, Any]: ...
    def issue_challenge_token(self, school_id: str, user_id: str, purpose: str = "mfa") -> str: ...
    def verify_challenge_token(self, token: str) -> dict[str, Any] | None: ...
    def verify_reset_token(self, token: str) -> dict[str, Any] | None: ...
    def verify_invite_token(self, token: str) -> dict[str, Any] | None: ...
    def verify_mfa_code(self, user_mfa_secret: str, code: str) -> bool: ...
    def hash_password(self, password: str) -> str: ...
    def verify_password(self, password: str, password_hash: str) -> bool: ...


class StorageAdapter(Protocol):
    def presign_upload(self, bucket: str, key: str, content_type: str, expires_s: int = 900) -> dict[str, Any]: ...
    def presign_download(self, bucket: str, key: str, expires_s: int = 300) -> str: ...


class PaymentGatewayAdapter(Protocol):
    def create_checkout(self, intent_id: str, amount: Decimal, currency: str, provider: str) -> dict[str, Any]: ...
    def initiate_refund(self, provider_ref: str, amount: Decimal, reason: str) -> dict[str, Any]: ...


class CallProviderAdapter(Protocol):
    def create_zoom_meeting(self, title: str, mode: str) -> dict[str, Any]: ...
    def mint_webrtc_token(self, room_id: str, user_id: str, is_host: bool) -> dict[str, Any]: ...


@dataclass(frozen=True)
class LedgerLine:
    account_code: str
    direction: str  # "debit" | "credit"
    amount: Decimal
    student_id: str | None = None


# ---------------------------------------------------------------------------
# Central Access Policy (Authoritative RBAC & Guardian Scoping)
# ---------------------------------------------------------------------------

class AccessPolicy:
    STAFF_ROLES = frozenset({"teacher", "tutor", "facilitator", "management", "admin"})
    GRADER_ROLES = frozenset({"teacher", "tutor", "facilitator", "admin"})
    FINANCE_ROLES = frozenset({"management", "admin"})
    MOD_ROLES = frozenset({"teacher", "management", "admin"})

    def __init__(self, db):
        self.db = db

    @staticmethod
    def roles(ctx: dict[str, Any]) -> frozenset[str]:
        return frozenset(ctx.get("roles", ()))

    def assert_any_role(self, ctx: dict[str, Any], allowed: frozenset[str], message: str = "Insufficient permissions") -> None:
        if not (self.roles(ctx) & allowed):
            raise ForbiddenError(message)

    def resolve_and_assert_student_access(self, ctx: dict[str, Any], student_id: str | None) -> str:
        """Resolves target student_id (defaulting to self for students) and enforces verified access."""
        target_id = student_id or ctx["user_id"]
        user_roles = self.roles(ctx)

        if target_id == ctx["user_id"] and "student" in user_roles:
            return target_id
        if "admin" in user_roles or "management" in user_roles:
            return target_id
        if user_roles & self.STAFF_ROLES:
            if self.db.is_staff_assigned_to_student(ctx["school_id"], ctx["user_id"], target_id):
                return target_id
        if "parent" in user_roles:
            if self.db.has_verified_guardian_link(ctx["school_id"], guardian_id=ctx["user_id"], student_id=target_id):
                return target_id
        raise ForbiddenError("Not authorized to access this student's records")


# ---------------------------------------------------------------------------
# Unified Processor (matches every call made by endpoint.py)
# ---------------------------------------------------------------------------

class Processor:
    def __init__(
        self,
        db,
        auth: AuthAdapter,
        storage: StorageAdapter,
        payments: PaymentGatewayAdapter,
        calls: CallProviderAdapter,
        media_bucket: str = "school-media",
    ):
        self.db = db
        self.auth = auth
        self.storage = storage
        self.payments = payments
        self.calls = calls
        self.media_bucket = media_bucket
        self.policy = AccessPolicy(db)

    def _audit(self, tx, ctx: dict[str, Any] | None, school_id: str, actor_id: str, action: str, target_type: str, target_id: str, request_id: str = "") -> None:
        tx.insert_audit_log(
            school_id=school_id,
            actor_id=actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            request_id=(ctx or {}).get("request_id", request_id),
        )

    def _outbox(self, tx, school_id: str, event_type: str, payload: dict[str, Any], dedupe_key: str | None = None) -> None:
        tx.insert_outbox_event(
            school_id=school_id,
            event_type=event_type,
            dedupe_key=dedupe_key or f"{event_type}:{_new_id()}",
            payload=payload,
        )

    def health_ready(self) -> bool:
        return bool(self.db.ping())

    # -----------------------------------------------------------------------
    # 1. Auth, Sessions & Account Security
    # -----------------------------------------------------------------------

    def build_request_context(self, school_id: str, user_id: str, session_id: str, request_id: str) -> dict[str, Any] | None:
        record = self.db.get_active_auth_context(school_id=school_id, user_id=user_id, session_id=session_id)
        if not record or record.get("session_revoked"):
            return None
        return {
            "school_id": record["school_id"],
            "user_id": record["user_id"],
            "roles": frozenset(record["roles"]),
            "session_id": session_id,
            "request_id": request_id,
            "session_revoked": False,
        }

    def signin(self, school_slug: str, identifier: str, password: str, ip: str, user_agent: str, request_id: str) -> dict[str, Any]:
        user = self.db.get_user_for_signin(school_slug=school_slug, identifier=identifier.strip().lower())
        # Constant generic error to avoid user enumeration
        if not user or user["status"] != "active" or not self.auth.verify_password(password, user["password_hash"]):
            raise UnauthorizedError("Invalid credentials")

        if user.get("mfa_enabled"):
            challenge = self.auth.issue_challenge_token(user["school_id"], user["user_id"], purpose="mfa")
            return {"mfa_required": True, "challenge_token": challenge}

        session_id = _new_id()
        tokens = self.auth.issue_session_tokens(user["school_id"], user["user_id"], session_id)

        def tx_work(tx):
            tx.create_session(
                session_id=session_id,
                school_id=user["school_id"],
                user_id=user["user_id"],
                refresh_token_hash=_hash_secret(tokens["refresh_token"]),
                ip=ip,
                user_agent=user_agent[:255],
            )
            self._audit(tx, None, user["school_id"], user["user_id"], "AUTH_SIGNIN", "session", session_id, request_id)

        self.db.run_in_tx(user["school_id"], tx_work)
        return tokens

    def verify_mfa(self, challenge_token: str, code: str, ip: str, user_agent: str, request_id: str) -> dict[str, Any]:
        claims = self.auth.verify_challenge_token(challenge_token)
        if not claims:
            raise UnauthorizedError("Invalid or expired MFA challenge")
        user = self.db.get_user_security_record(claims["school_id"], claims["sub"])
        if not user or not self.auth.verify_mfa_code(user.get("mfa_secret", ""), code):
            raise UnauthorizedError("Invalid MFA code")

        session_id = _new_id()
        tokens = self.auth.issue_session_tokens(user["school_id"], user["user_id"], session_id)

        def tx_work(tx):
            tx.create_session(
                session_id=session_id,
                school_id=user["school_id"],
                user_id=user["user_id"],
                refresh_token_hash=_hash_secret(tokens["refresh_token"]),
                ip=ip,
                user_agent=user_agent[:255],
            )
            self._audit(tx, None, user["school_id"], user["user_id"], "AUTH_MFA_VERIFIED", "session", session_id, request_id)

        self.db.run_in_tx(user["school_id"], tx_work)
        return tokens

    def refresh_session(self, refresh_token: str, ip: str, request_id: str) -> dict[str, Any]:
        rotated = self.auth.rotate_refresh_token(refresh_token)
        if not rotated:
            raise UnauthorizedError("Invalid or expired refresh token")
        school_id, user_id, session_id = rotated["school_id"], rotated["sub"], rotated["sid"]

        def tx_work(tx):
            session = tx.lock_session(school_id, user_id, session_id)
            if not session or session["revoked_at"] is not None:
                raise UnauthorizedError("Session revoked")
            if not _verify_secret(refresh_token, session["refresh_token_hash"]):
                # Refresh token reuse detected -> revoke entire session family
                tx.revoke_all_user_sessions(school_id, user_id)
                self._audit(tx, None, school_id, user_id, "AUTH_REFRESH_REUSE_DETECTED", "user", user_id, request_id)
                raise UnauthorizedError("Session compromised and revoked")
            tx.update_session_refresh_hash(session_id, _hash_secret(rotated["refresh_token"]))

        self.db.run_in_tx(school_id, tx_work)
        return rotated

    def signout_session(self, ctx: dict[str, Any]) -> None:
        def tx_work(tx):
            tx.revoke_session(ctx["school_id"], ctx["user_id"], ctx["session_id"])
            self._audit(tx, ctx, ctx["school_id"], ctx["user_id"], "AUTH_SIGNOUT", "session", ctx["session_id"])

        self.db.run_in_tx(ctx["school_id"], tx_work)

    def signout_all_sessions(self, ctx: dict[str, Any]) -> None:
        def tx_work(tx):
            tx.revoke_all_user_sessions(ctx["school_id"], ctx["user_id"])
            self._audit(tx, ctx, ctx["school_id"], ctx["user_id"], "AUTH_SIGNOUT_ALL", "user", ctx["user_id"])

        self.db.run_in_tx(ctx["school_id"], tx_work)

    def get_me(self, ctx: dict[str, Any]) -> dict[str, Any]:
        profile = self.db.get_user_profile(ctx["school_id"], ctx["user_id"])
        if not profile:
            raise NotFoundError("User not found")
        profile["roles"] = sorted(ctx["roles"])
        return profile

    def list_sessions(self, ctx: dict[str, Any]) -> list[dict[str, Any]]:
        return self.db.list_active_sessions(ctx["school_id"], ctx["user_id"])

    def revoke_session(self, ctx: dict[str, Any], session_id: str) -> None:
        self.db.run_in_tx(ctx["school_id"], lambda tx: tx.revoke_session(ctx["school_id"], ctx["user_id"], session_id))

    def accept_invitation(self, token: str, password: str, request_id: str) -> dict[str, Any]:
        claims = self.auth.verify_invite_token(token)
        if not claims:
            raise UnauthorizedError("Invalid or expired invitation token")
        pw_hash = self.auth.hash_password(password)

        def tx_work(tx):
            user = tx.activate_invited_user(claims["school_id"], claims["sub"], pw_hash)
            self._audit(tx, None, claims["school_id"], claims["sub"], "AUTH_INVITE_ACCEPTED", "user", claims["sub"], request_id)
            return user

        return self.db.run_in_tx(claims["school_id"], tx_work)

    def request_password_reset(self, school_slug: str, email: str, request_id: str) -> None:
        user = self.db.get_user_for_signin(school_slug=school_slug, identifier=email.strip().lower())
        if not user:
            return  # Silent to prevent email enumeration

        def tx_work(tx):
            self._outbox(
                tx,
                user["school_id"],
                "EMAIL_PASSWORD_RESET",
                {"user_id": user["user_id"], "email": email.strip().lower(), "request_id": request_id},
                dedupe_key=f"pw_reset:{user['user_id']}:{request_id}",
            )

        self.db.run_in_tx(user["school_id"], tx_work)

    def reset_password(self, token: str, new_password: str, request_id: str) -> None:
        claims = self.auth.verify_reset_token(token)
        if not claims:
            raise UnauthorizedError("Invalid or expired reset token")
        pw_hash = self.auth.hash_password(new_password)

        def tx_work(tx):
            tx.update_password_hash(claims["school_id"], claims["sub"], pw_hash)
            tx.revoke_all_user_sessions(claims["school_id"], claims["sub"])
            self._audit(tx, None, claims["school_id"], claims["sub"], "AUTH_PASSWORD_RESET", "user", claims["sub"], request_id)

        self.db.run_in_tx(claims["school_id"], tx_work)

    def change_password(self, ctx: dict[str, Any], current_password: str, new_password: str) -> None:
        user = self.db.get_user_security_record(ctx["school_id"], ctx["user_id"])
        if not user or not self.auth.verify_password(current_password, user["password_hash"]):
            raise UnauthorizedError("Current password is incorrect")
        pw_hash = self.auth.hash_password(new_password)

        def tx_work(tx):
            tx.update_password_hash(ctx["school_id"], ctx["user_id"], pw_hash)
            tx.revoke_other_sessions(ctx["school_id"], ctx["user_id"], keep_session_id=ctx["session_id"])
            self._audit(tx, ctx, ctx["school_id"], ctx["user_id"], "AUTH_PASSWORD_CHANGED", "user", ctx["user_id"])

        self.db.run_in_tx(ctx["school_id"], tx_work)

    # -----------------------------------------------------------------------
    # 2. Users, Roles & Guardian Links
    # -----------------------------------------------------------------------

    def list_users(self, ctx: dict[str, Any], query: str | None, cursor: str | None, limit: int) -> list[dict[str, Any]]:
        self.policy.assert_any_role(ctx, frozenset({"admin", "management"}))
        return self.db.list_users(ctx["school_id"], query=query, cursor=cursor, limit=min(max(limit, 1), 100))

    def create_user(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, frozenset({"admin"}))

        def tx_work(tx):
            user = tx.create_user(ctx["school_id"], payload)
            self._audit(tx, ctx, ctx["school_id"], ctx["user_id"], "USER_CREATED", "user", user["id"])
            return user

        return self.db.run_in_tx(ctx["school_id"], tx_work)

    def get_user(self, ctx: dict[str, Any], target_user_id: str) -> dict[str, Any]:
        if target_user_id != ctx["user_id"]:
            self.policy.assert_any_role(ctx, self.policy.STAFF_ROLES)
        user = self.db.get_user_profile(ctx["school_id"], target_user_id)
        if not user:
            raise NotFoundError("User not found")
        return user

    def patch_user(self, ctx: dict[str, Any], target_user_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        is_admin = "admin" in self.policy.roles(ctx)
        if not is_admin:
            if target_user_id != ctx["user_id"]:
                raise ForbiddenError("Cannot modify another user")
            # Prevent privilege escalation: non-admins can never alter roles or status
            patch = {k: v for k, v in patch.items() if k not in {"roles", "status"}}

        def tx_work(tx):
            updated = tx.update_user(ctx["school_id"], target_user_id, patch)
            if patch.get("status") == "suspended":
                tx.revoke_all_user_sessions(ctx["school_id"], target_user_id)
            self._audit(tx, ctx, ctx["school_id"], ctx["user_id"], "USER_UPDATED", "user", target_user_id)
            return updated

        return self.db.run_in_tx(ctx["school_id"], tx_work)

    def list_guardian_links(self, ctx: dict[str, Any]) -> list[dict[str, Any]]:
        return self.db.list_guardian_links(ctx["school_id"], ctx["user_id"], self.policy.roles(ctx))

    def request_guardian_link(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, frozenset({"parent", "admin"}))
        return self.db.run_in_tx(
            ctx["school_id"],
            lambda tx: tx.create_guardian_link(ctx["school_id"], guardian_id=ctx["user_id"], student_id=payload["student_id"], relationship=payload["relationship"]),
        )

    def verify_guardian_link(self, ctx: dict[str, Any], link_id: str, decision: str) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, frozenset({"admin", "management"}))

        def tx_work(tx):
            link = tx.set_guardian_link_status(ctx["school_id"], link_id, "verified" if decision == "approve" else "rejected", verified_by=ctx["user_id"])
            self._audit(tx, ctx, ctx["school_id"], ctx["user_id"], f"GUARDIAN_LINK_{decision.upper()}", "guardian_link", link_id)
            return link

        return self.db.run_in_tx(ctx["school_id"], tx_work)

    def revoke_guardian_link(self, ctx: dict[str, Any], link_id: str) -> None:
        self.policy.assert_any_role(ctx, frozenset({"admin", "management"}))

        def tx_work(tx):
            tx.set_guardian_link_status(ctx["school_id"], link_id, "revoked", verified_by=ctx["user_id"])
            self._audit(tx, ctx, ctx["school_id"], ctx["user_id"], "GUARDIAN_LINK_REVOKED", "guardian_link", link_id)

        self.db.run_in_tx(ctx["school_id"], tx_work)

    # -----------------------------------------------------------------------
    # 3. Classes, Subjects & Timetables
    # -----------------------------------------------------------------------

    def list_classes(self, ctx: dict[str, Any]) -> list[dict[str, Any]]:
        return self.db.list_classes(ctx["school_id"], ctx["user_id"], self.policy.roles(ctx))

    def create_class(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, frozenset({"admin", "management"}))
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.create_class(ctx["school_id"], payload))

    def get_class(self, ctx: dict[str, Any], class_id: str) -> dict[str, Any]:
        cls = self.db.get_class(ctx["school_id"], class_id)
        if not cls:
            raise NotFoundError("Class not found")
        return cls

    def enroll_in_class(self, ctx: dict[str, Any], class_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, frozenset({"admin", "management"}))
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.enroll_in_class(ctx["school_id"], class_id, payload["user_id"], payload["role_in_class"]))

    def list_subjects(self, ctx: dict[str, Any]) -> list[dict[str, Any]]:
        return self.db.list_subjects(ctx["school_id"])

    def create_subject(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, frozenset({"admin", "management"}))
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.create_subject(ctx["school_id"], payload))

    def get_timetable(self, ctx: dict[str, Any], student_id: str | None) -> list[dict[str, Any]]:
        target = self.policy.resolve_and_assert_student_access(ctx, student_id) if (student_id or "parent" in self.policy.roles(ctx)) else ctx["user_id"]
        return self.db.get_timetable(ctx["school_id"], target)

    # -----------------------------------------------------------------------
    # 4. Assignments, Submissions & Results
    # -----------------------------------------------------------------------

    def create_assignment(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.GRADER_ROLES)

        def tx_work(tx):
            assignment = tx.create_assignment(ctx["school_id"], ctx["user_id"], payload)
            self._audit(tx, ctx, ctx["school_id"], ctx["user_id"], "ASSIGNMENT_CREATED", "assignment", assignment["id"])
            return assignment

        return self.db.run_in_tx(ctx["school_id"], tx_work)

    def list_assignments(self, ctx: dict[str, Any], class_id: str | None) -> list[dict[str, Any]]:
        return self.db.list_assignments(ctx["school_id"], ctx["user_id"], self.policy.roles(ctx), class_id=class_id)

    def get_assignment(self, ctx: dict[str, Any], assignment_id: str) -> dict[str, Any]:
        assignment = self.db.get_assignment(ctx["school_id"], assignment_id)
        if not assignment:
            raise NotFoundError("Assignment not found")
        return assignment

    def patch_assignment(self, ctx: dict[str, Any], assignment_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.GRADER_ROLES)
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.update_assignment(ctx["school_id"], assignment_id, patch))

    def delete_assignment(self, ctx: dict[str, Any], assignment_id: str) -> None:
        self.policy.assert_any_role(ctx, self.policy.GRADER_ROLES)
        self.db.run_in_tx(ctx["school_id"], lambda tx: tx.delete_assignment(ctx["school_id"], assignment_id))

    def submit_assignment(self, ctx: dict[str, Any], assignment_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, frozenset({"student"}))

        def tx_work(tx):
            assignment = tx.get_assignment(ctx["school_id"], assignment_id)
            if not assignment:
                raise NotFoundError("Assignment not found")
            if assignment["status"] != "published":
                raise ConflictError("Assignment is not open for submissions")
            if assignment.get("is_past_due") and not assignment.get("allow_late"):
                raise ConflictError("Submission deadline has passed")
            if not tx.is_student_enrolled(ctx["school_id"], assignment["class_id"], ctx["user_id"]):
                raise ForbiddenError("Not enrolled in this class")

            sub = tx.upsert_submission(
                school_id=ctx["school_id"],
                assignment_id=assignment_id,
                student_id=ctx["user_id"],
                notes=payload.get("notes"),
                attachment_keys=payload.get("attachment_keys", []),
                status="submitted_late" if assignment.get("is_past_due") else "submitted",
            )
            self._outbox(tx, ctx["school_id"], "ASSIGNMENT_SUBMITTED", {"submission_id": sub["id"], "assignment_id": assignment_id})
            return sub

        return self.db.run_in_tx(ctx["school_id"], tx_work)

    def list_submissions(self, ctx: dict[str, Any], assignment_id: str) -> list[dict[str, Any]]:
        self.policy.assert_any_role(ctx, self.policy.GRADER_ROLES)
        return self.db.list_submissions(ctx["school_id"], assignment_id)

    def get_submission(self, ctx: dict[str, Any], submission_id: str) -> dict[str, Any]:
        sub = self.db.get_submission_with_assignment(ctx["school_id"], submission_id)
        if not sub:
            raise NotFoundError("Submission not found")
        if sub["student_id"] != ctx["user_id"]:
            self.policy.assert_any_role(ctx, self.policy.GRADER_ROLES)
        return sub

    def presign_submission_attachment(self, ctx: dict[str, Any], submission_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        safe_name = payload["filename"].replace("/", "_").replace("..", "_")
        key = f"{ctx['school_id']}/submissions/{submission_id}/{_new_id()}_{safe_name}"
        return self.storage.presign_upload(self.media_bucket, key, payload["content_type"])

    def grade_submission(self, ctx: dict[str, Any], submission_id: str, score: Decimal, feedback: str | None) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.GRADER_ROLES)

        def tx_work(tx):
            sub = tx.get_submission_with_assignment(ctx["school_id"], submission_id)
            if not sub:
                raise NotFoundError("Submission not found")
            if "admin" not in self.policy.roles(ctx) and not tx.can_user_grade_class(ctx["school_id"], ctx["user_id"], sub["class_id"]):
                raise ForbiddenError("You are not assigned to grade this class")
            if score < Decimal("0") or score > Decimal(str(sub["max_score"])):
                raise DomainError("Score out of allowed range")

            graded = tx.record_grade(ctx["school_id"], submission_id, ctx["user_id"], score, feedback)
            self._audit(tx, ctx, ctx["school_id"], ctx["user_id"], "SUBMISSION_GRADED", "submission", submission_id)
            self._outbox(tx, ctx["school_id"], "GRADE_PUBLISHED", {"submission_id": submission_id, "student_id": sub["student_id"]})
            return graded

        return self.db.run_in_tx(ctx["school_id"], tx_work)

    def get_results(self, ctx: dict[str, Any], student_id: str | None) -> list[dict[str, Any]]:
        target_id = self.policy.resolve_and_assert_student_access(ctx, student_id)
        return self.db.get_student_results(ctx["school_id"], target_id)

    def publish_results(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, frozenset({"admin", "management", "teacher"}))

        def tx_work(tx):
            res = tx.publish_term_results(ctx["school_id"], payload["class_id"], payload["term_code"], ctx["user_id"])
            self._audit(tx, ctx, ctx["school_id"], ctx["user_id"], "RESULTS_PUBLISHED", "class", payload["class_id"])
            return res

        return self.db.run_in_tx(ctx["school_id"], tx_work)

    # -----------------------------------------------------------------------
    # 5. Attendance
    # -----------------------------------------------------------------------

    def create_attendance_session(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, frozenset({"teacher", "facilitator", "admin"}))
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.create_attendance_session(ctx["school_id"], ctx["user_id"], payload))

    def get_attendance_session(self, ctx: dict[str, Any], session_id: str) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.STAFF_ROLES)
        data = self.db.get_attendance_session(ctx["school_id"], session_id)
        if not data:
            raise NotFoundError("Attendance session not found")
        return data

    def update_attendance_session(self, ctx: dict[str, Any], session_id: str, records: list[dict[str, str]]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, frozenset({"teacher", "facilitator", "admin"}))
        allowed_statuses = {"present", "absent", "late", "excused"}
        for rec in records:
            if rec.get("status") not in allowed_statuses:
                raise DomainError(f"Invalid attendance status: {rec.get('status')}")

        def tx_work(tx):
            updated = tx.upsert_attendance_records(ctx["school_id"], session_id, ctx["user_id"], records)
            self._audit(tx, ctx, ctx["school_id"], ctx["user_id"], "ATTENDANCE_UPDATED", "attendance_session", session_id)
            return updated

        return self.db.run_in_tx(ctx["school_id"], tx_work)

    def get_attendance_summary(self, ctx: dict[str, Any], student_id: str | None) -> dict[str, Any]:
        target_id = self.policy.resolve_and_assert_student_access(ctx, student_id)
        return self.db.get_attendance_summary(ctx["school_id"], target_id)

    def create_attendance_appeal(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.resolve_and_assert_student_access(ctx, payload["student_id"])
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.create_attendance_appeal(ctx["school_id"], ctx["user_id"], payload))

    def decide_attendance_appeal(self, ctx: dict[str, Any], appeal_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, frozenset({"teacher", "facilitator", "admin"}))

        def tx_work(tx):
            res = tx.decide_attendance_appeal(ctx["school_id"], appeal_id, ctx["user_id"], payload["decision"], payload.get("note"))
            self._audit(tx, ctx, ctx["school_id"], ctx["user_id"], "ATTENDANCE_APPEAL_DECIDED", "attendance_appeal", appeal_id)
            return res

        return self.db.run_in_tx(ctx["school_id"], tx_work)

    # -----------------------------------------------------------------------
    # 6. Lessons & Calendar
    # -----------------------------------------------------------------------

    def list_lessons(self, ctx: dict[str, Any], class_id: str | None) -> list[dict[str, Any]]:
        return self.db.list_lessons(ctx["school_id"], ctx["user_id"], class_id=class_id)

    def create_lesson(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.GRADER_ROLES)
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.create_lesson(ctx["school_id"], ctx["user_id"], payload))

    def patch_lesson(self, ctx: dict[str, Any], lesson_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.GRADER_ROLES)
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.update_lesson(ctx["school_id"], lesson_id, patch))

    def update_lesson_progress(self, ctx: dict[str, Any], lesson_id: str, completed: bool) -> dict[str, Any]:
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.upsert_lesson_progress(ctx["school_id"], lesson_id, ctx["user_id"], completed))

    def get_calendar(self, ctx: dict[str, Any], start: str | None, end: str | None) -> list[dict[str, Any]]:
        return self.db.get_calendar_events(ctx["school_id"], ctx["user_id"], start=start, end=end)

    def create_calendar_event(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.MOD_ROLES)
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.create_calendar_event(ctx["school_id"], ctx["user_id"], payload))

    def patch_calendar_event(self, ctx: dict[str, Any], event_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.MOD_ROLES)
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.update_calendar_event(ctx["school_id"], event_id, patch))

    def delete_calendar_event(self, ctx: dict[str, Any], event_id: str) -> None:
        self.policy.assert_any_role(ctx, self.policy.MOD_ROLES)
        self.db.run_in_tx(ctx["school_id"], lambda tx: tx.delete_calendar_event(ctx["school_id"], event_id))

    # -----------------------------------------------------------------------
    # 7. Messaging & Email
    # -----------------------------------------------------------------------

    def list_conversations(self, ctx: dict[str, Any]) -> list[dict[str, Any]]:
        return self.db.list_conversations(ctx["school_id"], ctx["user_id"])

    def create_conversation(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        unique_ids = sorted(set(payload["participant_ids"]) | {ctx["user_id"]})
        if payload["kind"] == "direct":
            if len(unique_ids) != 2:
                raise DomainError("Direct conversations require exactly two participants")
            other_id = next(uid for uid in unique_ids if uid != ctx["user_id"])
            if self.db.is_messaging_blocked(ctx["school_id"], ctx["user_id"], other_id):
                raise ForbiddenError("Messaging is restricted between these accounts")
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.create_conversation(ctx["school_id"], payload["kind"], payload.get("title"), ctx["user_id"], unique_ids))

    def list_messages(self, ctx: dict[str, Any], conversation_id: str, cursor: str | None, limit: int) -> list[dict[str, Any]]:
        if not self.db.is_conversation_member(ctx["school_id"], conversation_id, ctx["user_id"]):
            raise ForbiddenError("Not a member of this conversation")
        return self.db.list_messages(ctx["school_id"], conversation_id, cursor=cursor, limit=min(max(limit, 1), 100))

    def send_message(self, ctx: dict[str, Any], conversation_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        def tx_work(tx):
            if not tx.is_conversation_member(ctx["school_id"], conversation_id, ctx["user_id"]):
                raise ForbiddenError("Not a member of this conversation")
            msg = tx.create_message(ctx["school_id"], conversation_id, ctx["user_id"], payload.get("body", ""), payload.get("attachment_keys", []))
            self._outbox(
                tx,
                ctx["school_id"],
                "CHAT_MESSAGE_CREATED",
                {"conversation_id": conversation_id, "message_id": msg["id"], "sender_id": ctx["user_id"]},
            )
            return msg

        return self.db.run_in_tx(ctx["school_id"], tx_work)

    def patch_message(self, ctx: dict[str, Any], conversation_id: str, message_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.update_message(ctx["school_id"], conversation_id, message_id, ctx["user_id"], patch))

    def toggle_reaction(self, ctx: dict[str, Any], conversation_id: str, message_id: str, emoji: str) -> dict[str, Any]:
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.toggle_message_reaction(ctx["school_id"], conversation_id, message_id, ctx["user_id"], emoji))

    def mark_read(self, ctx: dict[str, Any], conversation_id: str, last_read_message_id: str) -> dict[str, Any]:
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.update_read_cursor(ctx["school_id"], conversation_id, ctx["user_id"], last_read_message_id))

    def add_participant(self, ctx: dict[str, Any], conversation_id: str, user_id: str) -> dict[str, Any]:
        if not self.db.is_conversation_member(ctx["school_id"], conversation_id, ctx["user_id"]):
            raise ForbiddenError("Not a member of this conversation")
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.add_conversation_participant(ctx["school_id"], conversation_id, user_id))

    def remove_participant(self, ctx: dict[str, Any], conversation_id: str, user_id: str) -> None:
        if user_id != ctx["user_id"]:
            self.policy.assert_any_role(ctx, self.policy.MOD_ROLES)
        self.db.run_in_tx(ctx["school_id"], lambda tx: tx.remove_conversation_participant(ctx["school_id"], conversation_id, user_id))

    def report_conversation(self, ctx: dict[str, Any], conversation_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.create_report(ctx["school_id"], ctx["user_id"], "conversation", conversation_id, payload["reason"]))

    def queue_email(self, ctx: dict[str, Any], idempotency_key: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.MOD_ROLES)

        def tx_work(tx):
            email_id = _new_id()
            self._outbox(
                tx,
                ctx["school_id"],
                "EMAIL_SEND",
                {"email_id": email_id, "sender_id": ctx["user_id"], **payload},
                dedupe_key=f"email:{idempotency_key}",
            )
            return {"email_id": email_id, "status": "queued"}

        return self.db.run_in_tx(ctx["school_id"], tx_work)

    def get_email_status(self, ctx: dict[str, Any], email_id: str) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.MOD_ROLES)
        return self.db.get_email_status(ctx["school_id"], email_id)

    def ingest_email_webhook(self, event: dict[str, Any], raw_body: bytes, request_id: str) -> None:
        self.db.run_in_tx(str(event.get("school_id", "")), lambda tx: tx.record_webhook_receipt_if_new("email", str(event.get("event_id", request_id)), str(event.get("school_id", "")), raw_body.decode("utf-8", errors="replace")))

    # -----------------------------------------------------------------------
    # 8. Calls (Audio, Video & Zoom)
    # -----------------------------------------------------------------------

    def create_call_room(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.STAFF_ROLES)
        provider_meta = self.calls.create_zoom_meeting(payload["title"], payload["mode"]) if payload["provider"] == "zoom" else {}
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.create_call_room(ctx["school_id"], ctx["user_id"], payload, provider_meta))

    def get_call_room(self, ctx: dict[str, Any], call_id: str) -> dict[str, Any]:
        room = self.db.get_call_room(ctx["school_id"], call_id)
        if not room:
            raise NotFoundError("Call room not found")
        return room

    def mint_call_token(self, ctx: dict[str, Any], call_id: str) -> dict[str, Any]:
        room = self.get_call_room(ctx, call_id)
        is_host = room.get("host_id") == ctx["user_id"] or "admin" in self.policy.roles(ctx)
        return self.calls.mint_webrtc_token(call_id, ctx["user_id"], is_host=is_host)

    def end_call_room(self, ctx: dict[str, Any], call_id: str) -> dict[str, Any]:
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.end_call_room(ctx["school_id"], call_id, ctx["user_id"]))

    def mute_call_participant(self, ctx: dict[str, Any], call_id: str, user_id: str, muted: bool) -> dict[str, Any]:
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.set_call_participant_mute(ctx["school_id"], call_id, user_id, muted))

    def record_call_consent(self, ctx: dict[str, Any], call_id: str, consented: bool) -> dict[str, Any]:
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.record_call_consent(ctx["school_id"], call_id, ctx["user_id"], consented))

    def list_call_recordings(self, ctx: dict[str, Any], call_id: str) -> list[dict[str, Any]]:
        return self.db.list_call_recordings(ctx["school_id"], call_id)

    def ingest_zoom_webhook(self, event: dict[str, Any], raw_body: bytes, request_id: str) -> None:
        self.db.run_in_tx(str(event.get("school_id", "")), lambda tx: tx.record_webhook_receipt_if_new("zoom", str(event.get("event_id", request_id)), str(event.get("school_id", "")), raw_body.decode("utf-8", errors="replace")))

    # -----------------------------------------------------------------------
    # 9. Finance (Double-Entry Ledger & Idempotent Webhooks)
    # -----------------------------------------------------------------------

    def list_invoices(self, ctx: dict[str, Any], student_id: str | None) -> list[dict[str, Any]]:
        target_id = self.policy.resolve_and_assert_student_access(ctx, student_id)
        return self.db.list_invoices(ctx["school_id"], target_id)

    def create_invoice(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.FINANCE_ROLES)

        def tx_work(tx):
            inv = tx.create_invoice(ctx["school_id"], payload)
            self._audit(tx, ctx, ctx["school_id"], ctx["user_id"], "INVOICE_CREATED", "invoice", inv["id"])
            return inv

        return self.db.run_in_tx(ctx["school_id"], tx_work)

    def void_invoice(self, ctx: dict[str, Any], invoice_id: str) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.FINANCE_ROLES)
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.void_invoice(ctx["school_id"], invoice_id))

    def list_transactions(self, ctx: dict[str, Any], student_id: str | None) -> list[dict[str, Any]]:
        target_id = self.policy.resolve_and_assert_student_access(ctx, student_id)
        return self.db.list_transactions(ctx["school_id"], target_id)

    def get_receipt(self, ctx: dict[str, Any], transaction_id: str) -> dict[str, Any]:
        receipt = self.db.get_receipt(ctx["school_id"], transaction_id)
        if not receipt:
            raise NotFoundError("Receipt not found")
        self.policy.resolve_and_assert_student_access(ctx, receipt["student_id"])
        return receipt

    def initiate_payment(self, ctx: dict[str, Any], idempotency_key: str, payload: dict[str, Any]) -> dict[str, Any]:
        amount = Decimal(str(payload["amount"]))
        if amount <= Decimal("0"):
            raise DomainError("Payment amount must be positive")

        def tx_work(tx):
            existing = tx.get_payment_intent_by_key(ctx["school_id"], idempotency_key)
            if existing:
                return existing
            invoice = tx.get_invoice(ctx["school_id"], payload["invoice_id"])
            if not invoice:
                raise NotFoundError("Invoice not found")
            self.policy.resolve_and_assert_student_access(ctx, invoice["student_id"])
            if invoice["status"] in {"void", "paid"} or amount > Decimal(str(invoice["balance_due"])):
                raise ConflictError("Invoice cannot accept this payment amount")
            return tx.create_payment_intent(
                school_id=ctx["school_id"],
                idempotency_key=idempotency_key,
                invoice_id=payload["invoice_id"],
                student_id=invoice["student_id"],
                provider=payload["provider"],
                amount=amount,
                currency=payload["currency"],
                status="pending",
            )

        intent = self.db.run_in_tx(ctx["school_id"], tx_work)
        checkout = self.payments.create_checkout(intent["id"], amount, payload["currency"], payload["provider"])
        return {**intent, "checkout_url": checkout["url"], "provider_ref": checkout["reference"]}

    def initiate_refund(self, ctx: dict[str, Any], idempotency_key: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.FINANCE_ROLES)

        def tx_work(tx):
            refund = tx.create_refund_record(ctx["school_id"], idempotency_key, payload, ctx["user_id"])
            self._audit(tx, ctx, ctx["school_id"], ctx["user_id"], "REFUND_INITIATED", "refund", refund["id"])
            return refund

        return self.db.run_in_tx(ctx["school_id"], tx_work)

    def get_finance_summary(self, ctx: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.FINANCE_ROLES)
        return self.db.get_finance_summary(ctx["school_id"])

    def ingest_payment_webhook(self, provider: str, event: dict[str, Any], raw_body: bytes, request_id: str) -> dict[str, Any]:
        school_id = str(event.get("school_id", ""))
        event_id = str(event.get("event_id", ""))
        if not school_id or not event_id:
            raise DomainError("Webhook missing school_id or event_id")

        def tx_work(tx):
            inserted = tx.record_webhook_receipt_if_new(provider, event_id, school_id, raw_body.decode("utf-8", errors="replace"))
            if not inserted:
                return {"duplicate": True}

            if event.get("status") == "settled":
                intent = tx.lock_payment_intent_by_ref(school_id, provider, str(event["provider_ref"]))
                if intent and intent["status"] != "settled":
                    amount = Decimal(str(event["amount"]))
                    lines = [
                        LedgerLine("1010_CASH_CLEARING", "debit", amount, intent["student_id"]),
                        LedgerLine("1100_ACCOUNTS_RECEIVABLE", "credit", amount, intent["student_id"]),
                    ]
                    debits = sum((l.amount for l in lines if l.direction == "debit"), Decimal("0"))
                    credits = sum((l.amount for l in lines if l.direction == "credit"), Decimal("0"))
                    if debits != credits:
                        raise DomainError("Unbalanced ledger entry")

                    journal_id = tx.post_journal_entry(school_id, "FEE_SETTLEMENT", "payment_intent", intent["id"], str(event["currency"]), lines)
                    tx.mark_payment_intent_settled(school_id, intent["id"], journal_id)
                    tx.apply_invoice_payment(school_id, intent["invoice_id"], amount)
                    self._audit(tx, None, school_id, "system:webhook", "PAYMENT_SETTLED", "payment_intent", intent["id"], request_id)
                    self._outbox(tx, school_id, "PAYMENT_RECEIPT_READY", {"intent_id": intent["id"], "student_id": intent["student_id"]})
            return {"duplicate": False}

        return self.db.run_in_tx(school_id, tx_work)

    # -----------------------------------------------------------------------
    # 10. Communities, Forums & Clubs
    # -----------------------------------------------------------------------

    def list_communities(self, ctx: dict[str, Any]) -> list[dict[str, Any]]:
        return self.db.list_communities(ctx["school_id"], ctx["user_id"])

    def join_community(self, ctx: dict[str, Any], community_id: str) -> dict[str, Any]:
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.join_community(ctx["school_id"], community_id, ctx["user_id"]))

    def list_community_posts(self, ctx: dict[str, Any], community_id: str, cursor: str | None, limit: int) -> list[dict[str, Any]]:
        return self.db.list_community_posts(ctx["school_id"], community_id, cursor=cursor, limit=min(max(limit, 1), 100))

    def create_community_post(self, ctx: dict[str, Any], community_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.create_community_post(ctx["school_id"], community_id, ctx["user_id"], payload))

    def patch_community_post(self, ctx: dict[str, Any], community_id: str, post_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.update_community_post(ctx["school_id"], community_id, post_id, ctx["user_id"], payload))

    def delete_community_post(self, ctx: dict[str, Any], community_id: str, post_id: str) -> None:
        self.db.run_in_tx(ctx["school_id"], lambda tx: tx.delete_community_post(ctx["school_id"], community_id, post_id, ctx["user_id"]))

    def toggle_pin_community_post(self, ctx: dict[str, Any], community_id: str, post_id: str) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.MOD_ROLES)
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.toggle_pin_community_post(ctx["school_id"], community_id, post_id))

    def reply_community_post(self, ctx: dict[str, Any], community_id: str, post_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.create_community_reply(ctx["school_id"], community_id, post_id, ctx["user_id"], payload["body"]))

    def report_community_content(self, ctx: dict[str, Any], community_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.create_report(ctx["school_id"], ctx["user_id"], "community", community_id, payload["reason"]))

    def ban_community_member(self, ctx: dict[str, Any], community_id: str, user_id: str, reason: str) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.MOD_ROLES)
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.ban_community_member(ctx["school_id"], community_id, user_id, ctx["user_id"], reason))

    # -----------------------------------------------------------------------
    # 11. Library & Uploads (Salted Access Codes + Short-Lived Signed URLs)
    # -----------------------------------------------------------------------

    def presign_upload(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        safe_name = payload["filename"].replace("/", "_").replace("..", "_")
        key = f"{ctx['school_id']}/{payload['purpose']}/{_new_id()}_{safe_name}"
        return self.storage.presign_upload(self.media_bucket, key, payload["content_type"])

    def list_library_items(self, ctx: dict[str, Any], q: str | None, media_type: str | None) -> list[dict[str, Any]]:
        return self.db.list_library_items(ctx["school_id"], q=q, media_type=media_type)

    def create_library_item(self, ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        self.policy.assert_any_role(ctx, self.policy.GRADER_ROLES)
        code_hash = None
        if payload["visibility"] == "code_protected":
            if not payload.get("access_code"):
                raise DomainError("access_code is required for code_protected items")
            code_hash = _hash_secret(payload["access_code"])
        slug = secrets.token_urlsafe(8)
        return self.db.run_in_tx(
            ctx["school_id"],
            lambda tx: tx.create_library_item(ctx["school_id"], ctx["user_id"], slug, {**payload, "access_code_hash": code_hash}),
        )

    def patch_library_item(self, ctx: dict[str, Any], item_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.update_library_item(ctx["school_id"], item_id, ctx["user_id"], patch))

    def delete_library_item(self, ctx: dict[str, Any], item_id: str) -> None:
        self.db.run_in_tx(ctx["school_id"], lambda tx: tx.delete_library_item(ctx["school_id"], item_id, ctx["user_id"]))

    def get_library_share_metadata(self, slug: str) -> dict[str, Any]:
        item = self.db.get_library_item_by_slug(slug)
        if not item:
            raise NotFoundError("Library item not found")
        return {
            "id": item["id"],
            "title": item["title"],
            "media_type": item["media_type"],
            "visibility": item["visibility"],
            "requires_code": item["visibility"] == "code_protected",
        }

    def unlock_library_item(self, item_id: str, access_code: str | None, claims: dict[str, Any] | None, request_id: str) -> dict[str, Any]:
        item = self.db.get_library_item_by_id(item_id)
        if not item:
            raise NotFoundError("Library item not found")

        if item["visibility"] == "code_protected":
            if not access_code or not _verify_secret(access_code, item.get("access_code_hash") or ""):
                raise ForbiddenError("Invalid access code")

        signed_url = self.storage.presign_download(self.media_bucket, item["storage_key"], expires_s=300)
        actor = claims["sub"] if claims else "anonymous"
        self.db.run_in_tx(
            item["school_id"],
            lambda tx: self._audit(tx, None, item["school_id"], str(actor), "LIBRARY_ITEM_ACCESSED", "library_item", item_id, request_id),
        )
        return {"id": item["id"], "title": item["title"], "download_url": signed_url, "expires_in": 300}

    def rotate_library_code(self, ctx: dict[str, Any], item_id: str, new_code: str) -> dict[str, Any]:
        new_hash = _hash_secret(new_code)
        return self.db.run_in_tx(ctx["school_id"], lambda tx: tx.rotate_library_code(ctx["school_id"], item_id, ctx["user_id"], new_hash))

    def get_library_analytics(self, ctx: dict[str, Any], item_id: str) -> dict[str, Any]:
        return self.db.get_library_analytics(ctx["school_id"], item_id, ctx["user_id"])

    # -----------------------------------------------------------------------
    # 12. Audit Logs
    # -----------------------------------------------------------------------

    def list_audit_logs(self, ctx: dict[str, Any], cursor: str | None, limit: int) -> list[dict[str, Any]]:
        self.policy.assert_any_role(ctx, frozenset({"admin"}))
        return self.db.list_audit_logs(ctx["school_id"], cursor=cursor, limit=min(max(limit, 1), 200))
ALLOWED_SCHOOL_TRANSITIONS: dict[str, set[str]] = {
    "pending_review": {"active", "rejected"},
    "active": {"suspended"},
    "suspended": {"active"},
    "rejected": {"pending_review"},
}


class PortalError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    if len(slug) < 3:
        raise PortalError("School name must produce a valid slug.", 422)
    return slug[:64]


@contextmanager
def _tx(get_conn: Callable[[], Any]):
    conn = get_conn()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def register_school(
    get_conn: Callable[[], Any],
    *,
    name: str,
    contact_email: str,
    idempotency_key: str,
    country_code: str = "UG",
) -> dict[str, Any]:
    if not name.strip() or "@" not in contact_email:
        raise PortalError("Valid school name and contact_email are required.", 422)
    slug = _slugify(name)

    with _tx(get_conn) as conn:
        existing = db_querier.get_school_status_by_slug(conn, slug)
        if existing:
            raise PortalError("A school with this slug already exists.", 409)

        school = db_querier.insert_school_registration(
            conn,
            name=name.strip(),
            slug=slug,
            contact_email=contact_email.strip().lower(),
            country_code=country_code.upper(),
        )
        db_querier.insert_audit_log(
            conn,
            actor_id=f"portal:{contact_email.strip().lower()}",
            role="school_applicant",
            action="school.registered",
            target_type="school",
            target_id=school["id"],
            metadata={"slug": slug},
        )
        db_querier.insert_outbox_event(
            conn,
            event_type="school.registered",
            aggregate_id=school["id"],
            payload={"school_id": school["id"], "slug": slug, "email": contact_email.strip().lower()},
            idempotency_key=idempotency_key,
        )
        return school


def transition_school_status(
    get_conn: Callable[[], Any],
    *,
    school_id: str,
    next_status: str,
    actor_id: str,
    role: str,
    idempotency_key: str,
    reason: str | None = None,
) -> dict[str, Any]:
    if next_status not in {"active", "suspended", "rejected", "pending_review"}:
        raise PortalError("Invalid target status.", 422)

    with _tx(get_conn) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT status FROM schools WHERE id = %s FOR UPDATE", (school_id,))
            row = cur.fetchone()
        if not row:
            raise PortalError("School not found.", 404)

        current_status = row[0]
        if next_status not in ALLOWED_SCHOOL_TRANSITIONS.get(current_status, set()):
            raise PortalError(
                f"Cannot transition school from '{current_status}' to '{next_status}'.",
                409,
            )

        updated = db_querier.update_school_status(
            conn,
            school_id=school_id,
            next_status=next_status,
            reason=reason,
        )
        db_querier.insert_audit_log(
            conn,
            actor_id=actor_id,
            role=role,
            action=f"school.{next_status}",
            target_type="school",
            target_id=school_id,
            metadata={"from": current_status, "to": next_status, "reason": reason},
        )
        db_querier.insert_outbox_event(
            conn,
            event_type=f"school.{next_status}",
            aggregate_id=school_id,
            payload={"school_id": school_id, "status": next_status, "reason": reason},
            idempotency_key=idempotency_key,
        )
        return updated


def retry_outbox_event(
    get_conn: Callable[[], Any],
    *,
    event_id: str,
    actor_id: str,
) -> None:
    with _tx(get_conn) as conn:
        ok = db_querier.requeue_failed_outbox_event(conn, event_id)
        if not ok:
            raise PortalError("Outbox event not found or not in failed/dead_letter state.", 409)
        db_querier.insert_audit_log(
            conn,
            actor_id=actor_id,
            role="developer",
            action="outbox.requeued",
            target_type="outbox_event",
            target_id=event_id,
            metadata={},
        )
