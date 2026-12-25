from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal
import json
from typing import Any, Callable, TypeVar
import uuid

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

T = TypeVar("T")


def _uuid_or_none(value: str | None) -> str | None:
    return str(value) if value else None


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


class TxQuerier:
    """Transaction-scoped persistence operations used inside DbQuerier.run_in_tx."""

    def __init__(self, conn: psycopg.Connection, school_id: str):
        self.conn = conn
        self.school_id = school_id

    def _rows(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self.conn.cursor(row_factory=dict_row) as cur:
            cur.execute(sql, params)
            return list(cur.fetchall())

    def _one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self.conn.cursor(row_factory=dict_row) as cur:
            cur.execute(sql, params)
            return cur.fetchone()

    def _exec(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self.conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.rowcount

    # --- Audit & Outbox ---

    def insert_audit_log(
        self,
        school_id: str,
        actor_id: str,
        action: str,
        target_type: str,
        target_id: str,
        request_id: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self._exec(
            """
            INSERT INTO audit_logs (id, school_id, actor_id, action, target_type, target_id, request_id, metadata)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                str(uuid.uuid4()),
                school_id or self.school_id,
                actor_id,
                action,
                target_type,
                target_id,
                request_id,
                Jsonb(metadata or {}),
            ),
        )

    def insert_outbox_event(
        self,
        school_id: str,
        event_type: str,
        dedupe_key: str,
        payload: dict[str, Any],
    ) -> None:
        self._exec(
            """
            INSERT INTO outbox_events (id, school_id, event_type, dedupe_key, payload_json, status)
            VALUES (%s, %s, %s, %s, %s, 'pending')
            ON CONFLICT (school_id, dedupe_key) DO NOTHING
            """,
            (str(uuid.uuid4()), school_id or self.school_id, event_type, dedupe_key, Jsonb(payload)),
        )

    def record_webhook_receipt_if_new(
        self,
        provider: str,
        event_id: str,
        school_id: str,
        payload_raw: str,
    ) -> bool:
        row = self._one(
            """
            INSERT INTO webhook_receipts (id, provider, event_id, school_id, payload_raw)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (provider, event_id) DO NOTHING
            RETURNING id
            """,
            (str(uuid.uuid4()), provider, event_id, _uuid_or_none(school_id), payload_raw),
        )
        return row is not None

    # --- Auth & Sessions ---

    def create_session(
        self,
        session_id: str,
        school_id: str,
        user_id: str,
        refresh_token_hash: str,
        ip: str,
        user_agent: str,
    ) -> None:
        self._exec(
            """
            INSERT INTO user_sessions (id, school_id, user_id, refresh_token_hash, ip_address, user_agent)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (session_id, school_id, user_id, refresh_token_hash, ip, user_agent),
        )

    def lock_session(self, school_id: str, user_id: str, session_id: str) -> dict[str, Any] | None:
        return self._one(
            """
            SELECT id, school_id, user_id, refresh_token_hash, revoked_at
            FROM user_sessions
            WHERE id = %s AND school_id = %s AND user_id = %s
            FOR UPDATE
            """,
            (session_id, school_id, user_id),
        )

    def update_session_refresh_hash(self, session_id: str, new_hash: str) -> None:
        self._exec(
            "UPDATE user_sessions SET refresh_token_hash = %s, last_used_at = NOW() WHERE id = %s",
            (new_hash, session_id),
        )

    def revoke_session(self, school_id: str, user_id: str, session_id: str) -> None:
        self._exec(
            "UPDATE user_sessions SET revoked_at = NOW() WHERE id = %s AND school_id = %s AND user_id = %s AND revoked_at IS NULL",
            (session_id, school_id, user_id),
        )

    def revoke_all_user_sessions(self, school_id: str, user_id: str) -> None:
        self._exec(
            "UPDATE user_sessions SET revoked_at = NOW() WHERE school_id = %s AND user_id = %s AND revoked_at IS NULL",
            (school_id, user_id),
        )

    def revoke_other_sessions(self, school_id: str, user_id: str, keep_session_id: str) -> None:
        self._exec(
            "UPDATE user_sessions SET revoked_at = NOW() WHERE school_id = %s AND user_id = %s AND id <> %s AND revoked_at IS NULL",
            (school_id, user_id, keep_session_id),
        )

    def activate_invited_user(self, school_id: str, user_id: str, password_hash: str) -> dict[str, Any]:
        row = self._one(
            """
            UPDATE users
            SET password_hash = %s, status = 'active', updated_at = NOW()
            WHERE id = %s AND school_id = %s
            RETURNING id, school_id, email, full_name, status
            """,
            (password_hash, user_id, school_id),
        )
        return row or {}

    def update_password_hash(self, school_id: str, user_id: str, password_hash: str) -> None:
        self._exec(
            "UPDATE users SET password_hash = %s, updated_at = NOW() WHERE id = %s AND school_id = %s",
            (password_hash, user_id, school_id),
        )

    # --- Users & Guardian Links ---

    def create_user(self, school_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        user_id = str(uuid.uuid4())
        user = self._one(
            """
            INSERT INTO users (id, school_id, email, full_name, status)
            VALUES (%s, %s, %s, %s, 'invited')
            RETURNING id, school_id, email, full_name, status
            """,
            (user_id, school_id, payload["email"].strip().lower(), payload["full_name"]),
        )
        self._exec(
            """
            INSERT INTO memberships (id, school_id, user_id, roles, status)
            VALUES (%s, %s, %s, %s, 'active')
            ON CONFLICT (school_id, user_id) DO UPDATE SET roles = EXCLUDED.roles, status = 'active'
            """,
            (str(uuid.uuid4()), school_id, user_id, list(payload["roles"])),
        )
        return user or {"id": user_id}

    def update_user(self, school_id: str, target_user_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        if "full_name" in patch:
            self._exec(
                "UPDATE users SET full_name = %s, updated_at = NOW() WHERE id = %s AND school_id = %s",
                (patch["full_name"], target_user_id, school_id),
            )
        if "status" in patch:
            self._exec(
                "UPDATE users SET status = %s, updated_at = NOW() WHERE id = %s AND school_id = %s",
                (patch["status"], target_user_id, school_id),
            )
        if "roles" in patch:
            self._exec(
                "UPDATE memberships SET roles = %s WHERE school_id = %s AND user_id = %s",
                (list(patch["roles"]), school_id, target_user_id),
            )
        return self._one(
            "SELECT id, school_id, email, full_name, status FROM users WHERE id = %s AND school_id = %s",
            (target_user_id, school_id),
        ) or {}

    def create_guardian_link(self, school_id: str, guardian_id: str, student_id: str, relationship: str) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO guardian_links (id, school_id, guardian_id, student_id, relationship, status)
            VALUES (%s, %s, %s, %s, %s, 'pending')
            RETURNING id, school_id, guardian_id, student_id, relationship, status
            """,
            (str(uuid.uuid4()), school_id, guardian_id, student_id, relationship),
        )
        return row or {}

    def set_guardian_link_status(self, school_id: str, link_id: str, status: str, verified_by: str) -> dict[str, Any]:
        row = self._one(
            """
            UPDATE guardian_links
            SET status = %s, verified_by = %s, verified_at = NOW()
            WHERE id = %s AND school_id = %s
            RETURNING id, school_id, guardian_id, student_id, status
            """,
            (status, verified_by, link_id, school_id),
        )
        return row or {}

    # --- Classes & Subjects ---

    def create_class(self, school_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO classes (id, school_id, name, section, academic_year)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id, school_id, name, section, academic_year
            """,
            (str(uuid.uuid4()), school_id, payload["name"], payload.get("section"), payload["academic_year"]),
        )
        return row or {}

    def enroll_in_class(self, school_id: str, class_id: str, user_id: str, role_in_class: str) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO class_enrollments (id, school_id, class_id, user_id, role_in_class)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (class_id, user_id) DO UPDATE SET role_in_class = EXCLUDED.role_in_class
            RETURNING id, class_id, user_id, role_in_class
            """,
            (str(uuid.uuid4()), school_id, class_id, user_id, role_in_class),
        )
        return row or {}

    def create_subject(self, school_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO subjects (id, school_id, code, name)
            VALUES (%s, %s, %s, %s)
            RETURNING id, school_id, code, name
            """,
            (str(uuid.uuid4()), school_id, payload["code"], payload["name"]),
        )
        return row or {}

    # --- Assignments & Submissions ---

    def get_assignment(self, school_id: str, assignment_id: str) -> dict[str, Any] | None:
        return self._one(
            """
            SELECT id, school_id, class_id, subject_id, title, instructions, max_score,
                   due_at, allow_late, status,
                   (due_at IS NOT NULL AND due_at < NOW()) AS is_past_due
            FROM assignments
            WHERE id = %s AND school_id = %s AND deleted_at IS NULL
            """,
            (assignment_id, school_id),
        )

    def create_assignment(self, school_id: str, creator_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO assignments (
                id, school_id, class_id, subject_id, created_by, title, instructions,
                max_score, due_at, allow_late, status
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id, school_id, class_id, subject_id, title, max_score, due_at, allow_late, status
            """,
            (
                str(uuid.uuid4()),
                school_id,
                payload["class_id"],
                payload["subject_id"],
                creator_id,
                payload["title"],
                payload.get("instructions", ""),
                payload["max_score"],
                payload.get("due_at"),
                payload.get("allow_late", False),
                payload.get("status", "draft"),
            ),
        )
        return row or {}

    def update_assignment(self, school_id: str, assignment_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        allowed = {"title", "instructions", "due_at", "allow_late", "status"}
        sets = []
        params: list[Any] = []
        for k, v in patch.items():
            if k in allowed:
                sets.append(f"{k} = %s")
                params.append(v)
        if sets:
            params.extend([assignment_id, school_id])
            self._exec(f"UPDATE assignments SET {', '.join(sets)}, updated_at = NOW() WHERE id = %s AND school_id = %s", tuple(params))
        return self.get_assignment(school_id, assignment_id) or {}

    def delete_assignment(self, school_id: str, assignment_id: str) -> None:
        self._exec("UPDATE assignments SET deleted_at = NOW() WHERE id = %s AND school_id = %s", (assignment_id, school_id))

    def is_student_enrolled(self, school_id: str, class_id: str, user_id: str) -> bool:
        row = self._one(
            "SELECT 1 FROM class_enrollments WHERE school_id = %s AND class_id = %s AND user_id = %s AND role_in_class = 'student'",
            (school_id, class_id, user_id),
        )
        return row is not None

    def can_user_grade_class(self, school_id: str, user_id: str, class_id: str) -> bool:
        row = self._one(
            """
            SELECT 1 FROM class_enrollments
            WHERE school_id = %s AND class_id = %s AND user_id = %s
              AND role_in_class IN ('teacher', 'tutor', 'facilitator')
            """,
            (school_id, class_id, user_id),
        )
        return row is not None

    def upsert_submission(
        self,
        school_id: str,
        assignment_id: str,
        student_id: str,
        notes: str | None,
        attachment_keys: list[str],
        status: str,
    ) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO submissions (id, school_id, assignment_id, student_id, notes, attachment_keys, status, submitted_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())
            ON CONFLICT (assignment_id, student_id)
            DO UPDATE SET notes = EXCLUDED.notes, attachment_keys = EXCLUDED.attachment_keys, status = EXCLUDED.status, submitted_at = NOW()
            RETURNING id, assignment_id, student_id, status, submitted_at
            """,
            (str(uuid.uuid4()), school_id, assignment_id, student_id, notes, list(attachment_keys), status),
        )
        return row or {}

    def get_submission_with_assignment(self, school_id: str, submission_id: str) -> dict[str, Any] | None:
        return self._one(
            """
            SELECT s.id, s.assignment_id, s.student_id, s.notes, s.attachment_keys, s.status,
                   s.score, s.feedback, s.graded_by, s.graded_at,
                   a.class_id, a.max_score
            FROM submissions s
            JOIN assignments a ON a.id = s.assignment_id
            WHERE s.id = %s AND s.school_id = %s
            """,
            (submission_id, school_id),
        )

    def record_grade(
        self,
        school_id: str,
        submission_id: str,
        grader_id: str,
        score: Decimal,
        feedback: str | None,
    ) -> dict[str, Any]:
        row = self._one(
            """
            UPDATE submissions
            SET score = %s, feedback = %s, graded_by = %s, graded_at = NOW(), status = 'graded'
            WHERE id = %s AND school_id = %s
            RETURNING id, assignment_id, student_id, score, feedback, status, graded_at
            """,
            (score, feedback, grader_id, submission_id, school_id),
        )
        return row or {}

    def publish_term_results(self, school_id: str, class_id: str, term_code: str, publisher_id: str) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO result_publications (id, school_id, class_id, term_code, published_by, published_at)
            VALUES (%s, %s, %s, %s, %s, NOW())
            ON CONFLICT (school_id, class_id, term_code)
            DO UPDATE SET published_by = EXCLUDED.published_by, published_at = NOW()
            RETURNING id, class_id, term_code, published_at
            """,
            (str(uuid.uuid4()), school_id, class_id, term_code, publisher_id),
        )
        return row or {}

    # --- Attendance, Lessons & Calendar ---

    def create_attendance_session(self, school_id: str, creator_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO attendance_sessions (id, school_id, class_id, session_date, topic, created_by)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING id, class_id, session_date, topic
            """,
            (str(uuid.uuid4()), school_id, payload["class_id"], payload["session_date"], payload.get("topic"), creator_id),
        )
        return row or {}

    def upsert_attendance_records(
        self,
        school_id: str,
        session_id: str,
        actor_id: str,
        records: list[dict[str, str]],
    ) -> dict[str, Any]:
        count = 0
        for rec in records:
            self._exec(
                """
                INSERT INTO attendance_records (id, school_id, session_id, student_id, status, marked_by, marked_at)
                VALUES (%s, %s, %s, %s, %s, %s, NOW())
                ON CONFLICT (session_id, student_id)
                DO UPDATE SET status = EXCLUDED.status, marked_by = EXCLUDED.marked_by, marked_at = NOW()
                """,
                (str(uuid.uuid4()), school_id, session_id, rec["student_id"], rec["status"], actor_id),
            )
            count += 1
        return {"session_id": session_id, "updated_count": count}

    def create_attendance_appeal(self, school_id: str, actor_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO attendance_appeals (id, school_id, session_id, student_id, submitted_by, reason, status)
            VALUES (%s, %s, %s, %s, %s, %s, 'pending')
            RETURNING id, session_id, student_id, status
            """,
            (str(uuid.uuid4()), school_id, payload["session_id"], payload["student_id"], actor_id, payload["reason"]),
        )
        return row or {}

    def decide_attendance_appeal(self, school_id: str, appeal_id: str, reviewer_id: str, decision: str, note: str | None) -> dict[str, Any]:
        row = self._one(
            """
            UPDATE attendance_appeals
            SET status = %s, reviewer_id = %s, review_note = %s, reviewed_at = NOW()
            WHERE id = %s AND school_id = %s
            RETURNING id, status, reviewed_at
            """,
            (decision, reviewer_id, note, appeal_id, school_id),
        )
        return row or {}

    def create_lesson(self, school_id: str, creator_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO lessons (id, school_id, class_id, subject_id, created_by, title, content, position)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id, class_id, subject_id, title, position
            """,
            (str(uuid.uuid4()), school_id, payload["class_id"], payload["subject_id"], creator_id, payload["title"], payload.get("content", ""), payload.get("position", 0)),
        )
        return row or {}

    def update_lesson(self, school_id: str, lesson_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        sets = []
        params: list[Any] = []
        for k in ("title", "content", "position"):
            if k in patch:
                sets.append(f"{k} = %s")
                params.append(patch[k])
        if sets:
            params.extend([lesson_id, school_id])
            self._exec(f"UPDATE lessons SET {', '.join(sets)}, updated_at = NOW() WHERE id = %s AND school_id = %s", tuple(params))
        return self._one("SELECT id, title, position FROM lessons WHERE id = %s AND school_id = %s", (lesson_id, school_id)) or {}

    def upsert_lesson_progress(self, school_id: str, lesson_id: str, student_id: str, completed: bool) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO lesson_progress (id, school_id, lesson_id, student_id, completed, completed_at)
            VALUES (%s, %s, %s, %s, %s, CASE WHEN %s THEN NOW() ELSE NULL END)
            ON CONFLICT (lesson_id, student_id)
            DO UPDATE SET completed = EXCLUDED.completed, completed_at = CASE WHEN EXCLUDED.completed THEN NOW() ELSE NULL END
            RETURNING lesson_id, student_id, completed
            """,
            (str(uuid.uuid4()), school_id, lesson_id, student_id, completed, completed),
        )
        return row or {}

    def create_calendar_event(self, school_id: str, creator_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO calendar_events (id, school_id, class_id, created_by, title, kind, description, starts_at, ends_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id, title, kind, starts_at, ends_at
            """,
            (str(uuid.uuid4()), school_id, payload.get("class_id"), creator_id, payload["title"], payload["kind"], payload.get("description"), payload["starts_at"], payload.get("ends_at")),
        )
        return row or {}

    def update_calendar_event(self, school_id: str, event_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        row = self._one(
            """
            UPDATE calendar_events
            SET title = %s, kind = %s, description = %s, starts_at = %s, ends_at = %s, class_id = %s
            WHERE id = %s AND school_id = %s
            RETURNING id, title, kind, starts_at, ends_at
            """,
            (patch["title"], patch["kind"], patch.get("description"), patch["starts_at"], patch.get("ends_at"), patch.get("class_id"), event_id, school_id),
        )
        return row or {}

    def delete_calendar_event(self, school_id: str, event_id: str) -> None:
        self._exec("DELETE FROM calendar_events WHERE id = %s AND school_id = %s", (event_id, school_id))

    # --- Messaging & Communities ---

    def is_conversation_member(self, school_id: str, conversation_id: str, user_id: str) -> bool:
        return self._one(
            "SELECT 1 FROM conversation_participants WHERE school_id = %s AND conversation_id = %s AND user_id = %s AND left_at IS NULL",
            (school_id, conversation_id, user_id),
        ) is not None

    def create_conversation(self, school_id: str, kind: str, title: str | None, creator_id: str, participant_ids: list[str]) -> dict[str, Any]:
        conv_id = str(uuid.uuid4())
        conv = self._one(
            """
            INSERT INTO conversations (id, school_id, kind, title, created_by)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id, kind, title, created_at
            """,
            (conv_id, school_id, kind, title, creator_id),
        ) or {"id": conv_id}
        for uid in participant_ids:
            self._exec(
                """
                INSERT INTO conversation_participants (conversation_id, school_id, user_id)
                VALUES (%s, %s, %s)
                ON CONFLICT (conversation_id, user_id) DO UPDATE SET left_at = NULL
                """,
                (conv_id, school_id, uid),
            )
        return conv

    def create_message(self, school_id: str, conversation_id: str, sender_id: str, body: str, attachment_keys: list[str]) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO messages (id, school_id, conversation_id, sender_id, body, attachment_keys)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING id, conversation_id, sender_id, body, attachment_keys, created_at
            """,
            (str(uuid.uuid4()), school_id, conversation_id, sender_id, body, list(attachment_keys)),
        )
        return row or {}

    def update_message(self, school_id: str, conversation_id: str, message_id: str, actor_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        if patch.get("deleted"):
            row = self._one(
                """
                UPDATE messages SET deleted_at = NOW(), body = ''
                WHERE id = %s AND conversation_id = %s AND school_id = %s AND sender_id = %s
                RETURNING id, deleted_at
                """,
                (message_id, conversation_id, school_id, actor_id),
            )
            return row or {}
        row = self._one(
            """
            UPDATE messages SET body = %s, edited_at = NOW()
            WHERE id = %s AND conversation_id = %s AND school_id = %s AND sender_id = %s AND deleted_at IS NULL
            RETURNING id, body, edited_at
            """,
            (patch.get("body", ""), message_id, conversation_id, school_id, actor_id),
        )
        return row or {}

    def toggle_message_reaction(self, school_id: str, conversation_id: str, message_id: str, user_id: str, emoji: str) -> dict[str, Any]:
        existing = self._one(
            "SELECT 1 FROM message_reactions WHERE message_id = %s AND user_id = %s AND emoji = %s",
            (message_id, user_id, emoji),
        )
        if existing:
            self._exec("DELETE FROM message_reactions WHERE message_id = %s AND user_id = %s AND emoji = %s", (message_id, user_id, emoji))
            return {"message_id": message_id, "emoji": emoji, "active": False}
        self._exec(
            "INSERT INTO message_reactions (school_id, message_id, user_id, emoji) VALUES (%s, %s, %s, %s)",
            (school_id, message_id, user_id, emoji),
        )
        return {"message_id": message_id, "emoji": emoji, "active": True}

    def update_read_cursor(self, school_id: str, conversation_id: str, user_id: str, message_id: str) -> dict[str, Any]:
        self._exec(
            """
            UPDATE conversation_participants
            SET last_read_message_id = %s, last_read_at = NOW()
            WHERE school_id = %s AND conversation_id = %s AND user_id = %s
            """,
            (message_id, school_id, conversation_id, user_id),
        )
        return {"conversation_id": conversation_id, "last_read_message_id": message_id}

    def add_conversation_participant(self, school_id: str, conversation_id: str, user_id: str) -> dict[str, Any]:
        self._exec(
            """
            INSERT INTO conversation_participants (conversation_id, school_id, user_id)
            VALUES (%s, %s, %s)
            ON CONFLICT (conversation_id, user_id) DO UPDATE SET left_at = NULL
            """,
            (conversation_id, school_id, user_id),
        )
        return {"conversation_id": conversation_id, "user_id": user_id}

    def remove_conversation_participant(self, school_id: str, conversation_id: str, user_id: str) -> None:
        self._exec(
            "UPDATE conversation_participants SET left_at = NOW() WHERE school_id = %s AND conversation_id = %s AND user_id = %s",
            (school_id, conversation_id, user_id),
        )

    def create_report(self, school_id: str, reporter_id: str, target_type: str, target_id: str, reason: str) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO moderation_reports (id, school_id, reporter_id, target_type, target_id, reason, status)
            VALUES (%s, %s, %s, %s, %s, %s, 'open')
            RETURNING id, target_type, target_id, status
            """,
            (str(uuid.uuid4()), school_id, reporter_id, target_type, target_id, reason),
        )
        return row or {}

    def join_community(self, school_id: str, community_id: str, user_id: str) -> dict[str, Any]:
        self._exec(
            """
            INSERT INTO community_members (community_id, school_id, user_id, role)
            VALUES (%s, %s, %s, 'member')
            ON CONFLICT (community_id, user_id) DO NOTHING
            """,
            (community_id, school_id, user_id),
        )
        return {"community_id": community_id, "user_id": user_id}

    def create_community_post(self, school_id: str, community_id: str, author_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO community_posts (id, school_id, community_id, author_id, title, body)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING id, community_id, author_id, title, created_at
            """,
            (str(uuid.uuid4()), school_id, community_id, author_id, payload.get("title"), payload["body"]),
        )
        return row or {}

    def update_community_post(self, school_id: str, community_id: str, post_id: str, author_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        row = self._one(
            """
            UPDATE community_posts SET title = %s, body = %s, updated_at = NOW()
            WHERE id = %s AND community_id = %s AND school_id = %s AND author_id = %s
            RETURNING id, title, updated_at
            """,
            (payload.get("title"), payload["body"], post_id, community_id, school_id, author_id),
        )
        return row or {}

    def delete_community_post(self, school_id: str, community_id: str, post_id: str, author_id: str) -> None:
        self._exec(
            "DELETE FROM community_posts WHERE id = %s AND community_id = %s AND school_id = %s AND author_id = %s",
            (post_id, community_id, school_id, author_id),
        )

    def toggle_pin_community_post(self, school_id: str, community_id: str, post_id: str) -> dict[str, Any]:
        row = self._one(
            """
            UPDATE community_posts SET pinned = NOT pinned
            WHERE id = %s AND community_id = %s AND school_id = %s
            RETURNING id, pinned
            """,
            (post_id, community_id, school_id),
        )
        return row or {}

    def create_community_reply(self, school_id: str, community_id: str, post_id: str, author_id: str, body: str) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO community_replies (id, school_id, post_id, author_id, body)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id, post_id, author_id, created_at
            """,
            (str(uuid.uuid4()), school_id, post_id, author_id, body),
        )
        return row or {}

    def ban_community_member(self, school_id: str, community_id: str, user_id: str, banned_by: str, reason: str) -> dict[str, Any]:
        self._exec(
            """
            INSERT INTO community_bans (community_id, school_id, user_id, banned_by, reason)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (community_id, user_id) DO UPDATE SET reason = EXCLUDED.reason
            """,
            (community_id, school_id, user_id, banned_by, reason),
        )
        return {"community_id": community_id, "user_id": user_id, "banned": True}

    # --- Calls ---

    def create_call_room(self, school_id: str, host_id: str, payload: dict[str, Any], provider_meta: dict[str, Any]) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO call_rooms (id, school_id, host_id, provider, mode, title, conversation_id, class_id, provider_meta, status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'active')
            RETURNING id, provider, mode, title, status, provider_meta
            """,
            (str(uuid.uuid4()), school_id, host_id, payload["provider"], payload["mode"], payload["title"], payload.get("conversation_id"), payload.get("class_id"), Jsonb(provider_meta)),
        )
        return row or {}

    def end_call_room(self, school_id: str, call_id: str, actor_id: str) -> dict[str, Any]:
        row = self._one(
            "UPDATE call_rooms SET status = 'ended', ended_at = NOW() WHERE id = %s AND school_id = %s RETURNING id, status, ended_at",
            (call_id, school_id),
        )
        return row or {}

    def set_call_participant_mute(self, school_id: str, call_id: str, user_id: str, muted: bool) -> dict[str, Any]:
        self._exec(
            """
            INSERT INTO call_participants (call_id, school_id, user_id, muted)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT (call_id, user_id) DO UPDATE SET muted = EXCLUDED.muted
            """,
            (call_id, school_id, user_id, muted),
        )
        return {"call_id": call_id, "user_id": user_id, "muted": muted}

    def record_call_consent(self, school_id: str, call_id: str, user_id: str, consented: bool) -> dict[str, Any]:
        self._exec(
            """
            INSERT INTO call_participants (call_id, school_id, user_id, recording_consent)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT (call_id, user_id) DO UPDATE SET recording_consent = EXCLUDED.recording_consent
            """,
            (call_id, school_id, user_id, consented),
        )
        return {"call_id": call_id, "user_id": user_id, "consented": consented}

    # --- Finance & Double-Entry Ledger ---

    def create_invoice(self, school_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        amount = Decimal(str(payload["amount"]))
        row = self._one(
            """
            INSERT INTO invoices (id, school_id, student_id, title, total_amount, balance_due, currency, status, due_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, 'open', %s)
            RETURNING id, student_id, title, total_amount, balance_due, currency, status
            """,
            (str(uuid.uuid4()), school_id, payload["student_id"], payload["title"], amount, amount, payload["currency"], payload.get("due_at")),
        )
        return row or {}

    def void_invoice(self, school_id: str, invoice_id: str) -> dict[str, Any]:
        row = self._one(
            "UPDATE invoices SET status = 'void', balance_due = 0 WHERE id = %s AND school_id = %s AND status = 'open' RETURNING id, status",
            (invoice_id, school_id),
        )
        return row or {}

    def get_invoice(self, school_id: str, invoice_id: str) -> dict[str, Any] | None:
        return self._one(
            "SELECT id, school_id, student_id, total_amount, balance_due, currency, status FROM invoices WHERE id = %s AND school_id = %s",
            (invoice_id, school_id),
        )

    def get_payment_intent_by_key(self, school_id: str, idempotency_key: str) -> dict[str, Any] | None:
        return self._one(
            "SELECT id, school_id, invoice_id, student_id, provider, amount, currency, status FROM payment_intents WHERE school_id = %s AND idempotency_key = %s",
            (school_id, idempotency_key),
        )

    def create_payment_intent(
        self,
        school_id: str,
        idempotency_key: str,
        invoice_id: str,
        student_id: str,
        provider: str,
        amount: Decimal,
        currency: str,
        status: str,
    ) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO payment_intents (id, school_id, idempotency_key, invoice_id, student_id, provider, amount, currency, status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id, school_id, invoice_id, student_id, provider, amount, currency, status
            """,
            (str(uuid.uuid4()), school_id, idempotency_key, invoice_id, student_id, provider, amount, currency, status),
        )
        return row or {}

    def lock_payment_intent_by_ref(self, school_id: str, provider: str, provider_ref: str) -> dict[str, Any] | None:
        return self._one(
            """
            SELECT id, school_id, invoice_id, student_id, provider, amount, currency, status
            FROM payment_intents
            WHERE school_id = %s AND provider = %s AND provider_ref = %s
            FOR UPDATE
            """,
            (school_id, provider, provider_ref),
        )

    def post_journal_entry(
        self,
        school_id: str,
        entry_type: str,
        reference_type: str,
        reference_id: str,
        currency: str,
        lines: list[Any],
    ) -> str:
        journal_id = str(uuid.uuid4())
        self._exec(
            """
            INSERT INTO journal_entries (id, school_id, entry_type, reference_type, reference_id, currency)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (journal_id, school_id, entry_type, reference_type, reference_id, currency),
        )
        for line in lines:
            debit = line.amount if line.direction == "debit" else Decimal("0")
            credit = line.amount if line.direction == "credit" else Decimal("0")
            self._exec(
                """
                INSERT INTO ledger_lines (id, journal_id, school_id, account_code, student_id, debit, credit)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (str(uuid.uuid4()), journal_id, school_id, line.account_code, line.student_id, debit, credit),
            )
        return journal_id

    def mark_payment_intent_settled(self, school_id: str, intent_id: str, journal_id: str) -> None:
        self._exec(
            "UPDATE payment_intents SET status = 'settled', journal_id = %s, settled_at = NOW() WHERE id = %s AND school_id = %s",
            (journal_id, intent_id, school_id),
        )

    def apply_invoice_payment(self, school_id: str, invoice_id: str, amount: Decimal) -> None:
        self._exec(
            """
            UPDATE invoices
            SET balance_due = GREATEST(balance_due - %s, 0),
                status = CASE WHEN balance_due - %s <= 0 THEN 'paid' ELSE status END
            WHERE id = %s AND school_id = %s
            """,
            (amount, amount, invoice_id, school_id),
        )

    def create_refund_record(self, school_id: str, idempotency_key: str, payload: dict[str, Any], actor_id: str) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO refunds (id, school_id, idempotency_key, transaction_id, amount, reason, requested_by, status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, 'pending')
            ON CONFLICT (school_id, idempotency_key) DO UPDATE SET reason = EXCLUDED.reason
            RETURNING id, transaction_id, amount, status
            """,
            (str(uuid.uuid4()), school_id, idempotency_key, payload["transaction_id"], payload["amount"], payload["reason"], actor_id),
        )
        return row or {}

    # --- Library ---

    def create_library_item(self, school_id: str, creator_id: str, slug: str, payload: dict[str, Any]) -> dict[str, Any]:
        row = self._one(
            """
            INSERT INTO library_items (
                id, school_id, owner_id, slug, title, media_type, storage_key,
                visibility, access_code_hash, description
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id, slug, title, media_type, visibility, created_at
            """,
            (
                str(uuid.uuid4()),
                school_id,
                creator_id,
                slug,
                payload["title"],
                payload["media_type"],
                payload["storage_key"],
                payload["visibility"],
                payload.get("access_code_hash"),
                payload.get("description"),
            ),
        )
        return row or {}

    def update_library_item(self, school_id: str, item_id: str, actor_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        sets = []
        params: list[Any] = []
        for k in ("title", "visibility", "description"):
            if k in patch:
                sets.append(f"{k} = %s")
                params.append(patch[k])
        if sets:
            params.extend([item_id, school_id, actor_id])
            self._exec(
                f"UPDATE library_items SET {', '.join(sets)}, updated_at = NOW() WHERE id = %s AND school_id = %s AND owner_id = %s",
                tuple(params),
            )
        return self._one("SELECT id, title, visibility FROM library_items WHERE id = %s AND school_id = %s", (item_id, school_id)) or {}

    def delete_library_item(self, school_id: str, item_id: str, actor_id: str) -> None:
        self._exec(
            "UPDATE library_items SET deleted_at = NOW() WHERE id = %s AND school_id = %s AND owner_id = %s",
            (item_id, school_id, actor_id),
        )

    def rotate_library_code(self, school_id: str, item_id: str, actor_id: str, new_hash: str) -> dict[str, Any]:
        row = self._one(
            """
            UPDATE library_items SET access_code_hash = %s, visibility = 'code_protected', updated_at = NOW()
            WHERE id = %s AND school_id = %s AND owner_id = %s
            RETURNING id, visibility
            """,
            (new_hash, item_id, school_id, actor_id),
        )
        return row or {}


class DbQuerier:
    """Supabase-compatible psycopg3 pool + RLS-safe transactions + read queries."""

    def __init__(self, dsn: str, min_size: int = 1, max_size: int = 10):
        self.dsn = dsn
        self.pool = ConnectionPool(
            conninfo=dsn,
            min_size=min_size,
            max_size=max_size,
            open=True,
            kwargs={
                "autocommit": False,
                "prepare_threshold": None,  # Required for Supavisor transaction pooling
            },
        )

    def close(self) -> None:
        self.pool.close()

    def ping(self) -> bool:
        try:
            with self.pool.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    return cur.fetchone() is not None
        except Exception:
            return False

    @contextmanager
    def _scoped_connection(self, school_id: str):
        with self.pool.connection() as conn:
            try:
                if school_id:
                    with conn.cursor() as cur:
                        # Transaction-local RLS setting (safe across pooled connections)
                        cur.execute("SELECT set_config('app.current_school_id', %s, true)", (school_id,))
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    def run_in_tx(self, school_id: str, fn: Callable[[TxQuerier], T]) -> T:
        with self._scoped_connection(school_id) as conn:
            return fn(TxQuerier(conn, school_id))

    def _query_all(self, school_id: str, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._scoped_connection(school_id) as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute(sql, params)
                return list(cur.fetchall())

    def _query_one(self, school_id: str, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self._scoped_connection(school_id) as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute(sql, params)
                return cur.fetchone()

    # --- Auth & Policy Lookups ---

    def get_active_auth_context(self, school_id: str, user_id: str, session_id: str) -> dict[str, Any] | None:
        row = self._query_one(
            school_id,
            """
            SELECT m.school_id, m.user_id, m.roles,
                   (s.id IS NULL OR s.revoked_at IS NOT NULL) AS session_revoked
            FROM memberships m
            LEFT JOIN user_sessions s ON s.id = %s AND s.user_id = m.user_id AND s.school_id = m.school_id
            WHERE m.school_id = %s AND m.user_id = %s AND m.status = 'active'
            """,
            (session_id, school_id, user_id),
        )
        if not row:
            return None
        return {
            "school_id": str(row["school_id"]),
            "user_id": str(row["user_id"]),
            "roles": list(row["roles"] or []),
            "session_revoked": bool(row["session_revoked"]),
        }

    def get_user_for_signin(self, school_slug: str, identifier: str) -> dict[str, Any] | None:
        return self._query_one(
            "",
            """
            SELECT u.id AS user_id, u.school_id, u.email, u.password_hash, u.status,
                   u.mfa_enabled, u.mfa_secret
            FROM users u
            JOIN schools sc ON sc.id = u.school_id
            WHERE sc.slug = %s AND LOWER(u.email) = %s
            """,
            (school_slug, identifier),
        )

    def get_user_security_record(self, school_id: str, user_id: str) -> dict[str, Any] | None:
        return self._query_one(
            school_id,
            "SELECT id AS user_id, school_id, password_hash, mfa_enabled, mfa_secret FROM users WHERE id = %s AND school_id = %s",
            (user_id, school_id),
        )

    def get_user_profile(self, school_id: str, user_id: str) -> dict[str, Any] | None:
        return self._query_one(
            school_id,
            "SELECT id, school_id, email, full_name, status, created_at FROM users WHERE id = %s AND school_id = %s",
            (user_id, school_id),
        )

    def list_active_sessions(self, school_id: str, user_id: str) -> list[dict[str, Any]]:
        return self._query_all(
            school_id,
            """
            SELECT id, ip_address, user_agent, created_at, last_used_at
            FROM user_sessions
            WHERE school_id = %s AND user_id = %s AND revoked_at IS NULL
            ORDER BY created_at DESC
            """,
            (school_id, user_id),
        )

    def has_verified_guardian_link(self, school_id: str, guardian_id: str, student_id: str) -> bool:
        return self._query_one(
            school_id,
            """
            SELECT 1 FROM guardian_links
            WHERE school_id = %s AND guardian_id = %s AND student_id = %s AND status = 'verified'
            """,
            (school_id, guardian_id, student_id),
        ) is not None

    def is_staff_assigned_to_student(self, school_id: str, staff_id: str, student_id: str) -> bool:
        return self._query_one(
            school_id,
            """
            SELECT 1
            FROM class_enrollments ce_staff
            JOIN class_enrollments ce_stu ON ce_stu.class_id = ce_staff.class_id
            WHERE ce_staff.school_id = %s AND ce_staff.user_id = %s
              AND ce_staff.role_in_class IN ('teacher', 'tutor', 'facilitator')
              AND ce_stu.user_id = %s AND ce_stu.role_in_class = 'student'
            """,
            (school_id, staff_id, student_id),
        ) is not None

    # --- Read Endpoints Backing Queries ---

    def list_users(self, school_id: str, query: str | None, cursor: str | None, limit: int) -> list[dict[str, Any]]:
        if query:
            return self._query_all(
                school_id,
                """
                SELECT id, email, full_name, status FROM users
                WHERE school_id = %s AND (email ILIKE %s OR full_name ILIKE %s)
                ORDER BY created_at DESC LIMIT %s
                """,
                (school_id, f"%{query}%", f"%{query}%", limit),
            )
        return self._query_all(
            school_id,
            "SELECT id, email, full_name, status FROM users WHERE school_id = %s ORDER BY created_at DESC LIMIT %s",
            (school_id, limit),
        )

    def list_guardian_links(self, school_id: str, user_id: str, roles: frozenset[str]) -> list[dict[str, Any]]:
        if roles & {"admin", "management"}:
            return self._query_all(school_id, "SELECT * FROM guardian_links WHERE school_id = %s", (school_id,))
        return self._query_all(
            school_id,
            "SELECT * FROM guardian_links WHERE school_id = %s AND (guardian_id = %s OR student_id = %s)",
            (school_id, user_id, user_id),
        )

    def list_classes(self, school_id: str, user_id: str, roles: frozenset[str]) -> list[dict[str, Any]]:
        if roles & {"admin", "management"}:
            return self._query_all(school_id, "SELECT id, name, section, academic_year FROM classes WHERE school_id = %s", (school_id,))
        return self._query_all(
            school_id,
            """
            SELECT c.id, c.name, c.section, c.academic_year
            FROM classes c JOIN class_enrollments ce ON ce.class_id = c.id
            WHERE c.school_id = %s AND ce.user_id = %s
            """,
            (school_id, user_id),
        )

    def get_class(self, school_id: str, class_id: str) -> dict[str, Any] | None:
        return self._query_one(school_id, "SELECT id, name, section, academic_year FROM classes WHERE id = %s AND school_id = %s", (class_id, school_id))

    def list_subjects(self, school_id: str) -> list[dict[str, Any]]:
        return self._query_all(school_id, "SELECT id, code, name FROM subjects WHERE school_id = %s ORDER BY name", (school_id,))

    def get_timetable(self, school_id: str, user_id: str) -> list[dict[str, Any]]:
        return self._query_all(
            school_id,
            """
            SELECT t.id, t.class_id, t.subject_id, t.day_of_week, t.starts_at, t.ends_at, t.room
            FROM timetable_slots t JOIN class_enrollments ce ON ce.class_id = t.class_id
            WHERE t.school_id = %s AND ce.user_id = %s
            ORDER BY t.day_of_week, t.starts_at
            """,
            (school_id, user_id),
        )

    def list_assignments(self, school_id: str, user_id: str, roles: frozenset[str], class_id: str | None) -> list[dict[str, Any]]:
        if class_id:
            return self._query_all(
                school_id,
                "SELECT id, class_id, subject_id, title, max_score, due_at, status FROM assignments WHERE school_id = %s AND class_id = %s AND deleted_at IS NULL",
                (school_id, class_id),
            )
        return self._query_all(
            school_id,
            """
            SELECT a.id, a.class_id, a.subject_id, a.title, a.max_score, a.due_at, a.status
            FROM assignments a JOIN class_enrollments ce ON ce.class_id = a.class_id
            WHERE a.school_id = %s AND ce.user_id = %s AND a.deleted_at IS NULL
            """,
            (school_id, user_id),
        )

    def get_assignment(self, school_id: str, assignment_id: str) -> dict[str, Any] | None:
        return self._query_one(
            "SELECT id, class_id, subject_id, title, instructions, max_score, due_at, allow_late, status FROM assignments WHERE id = %s AND school_id = %s AND deleted_at IS NULL",
            (assignment_id, school_id),
        )

    def list_submissions(self, school_id: str, assignment_id: str) -> list[dict[str, Any]]:
        return self._query_all(
            "SELECT id, assignment_id, student_id, status, score, submitted_at, graded_at FROM submissions WHERE school_id = %s AND assignment_id = %s",
            (school_id, assignment_id),
        )

    def get_submission_with_assignment(self, school_id: str, submission_id: str) -> dict[str, Any] | None:
        return self._query_one(
            """
            SELECT s.id, s.assignment_id, s.student_id, s.notes, s.attachment_keys, s.status,
                   s.score, s.feedback, s.graded_by, s.graded_at, a.class_id, a.max_score
            FROM submissions s JOIN assignments a ON a.id = s.assignment_id
            WHERE s.id = %s AND s.school_id = %s
            """,
            (submission_id, school_id),
        )

    def get_student_results(self, school_id: str, student_id: str) -> list[dict[str, Any]]:
        return self._query_all(
            """
            SELECT s.id AS submission_id, a.title, a.subject_id, s.score, a.max_score, s.feedback, s.graded_at
            FROM submissions s JOIN assignments a ON a.id = s.assignment_id
            WHERE s.school_id = %s AND s.student_id = %s AND s.status = 'graded'
            """,
            (school_id, student_id),
        )

    def get_attendance_session(self, school_id: str, session_id: str) -> dict[str, Any] | None:
        sess = self._query_one("SELECT id, class_id, session_date, topic FROM attendance_sessions WHERE id = %s AND school_id = %s", (session_id, school_id))
        if not sess:
            return None
        sess["records"] = self._query_all(
            "SELECT student_id, status, marked_at FROM attendance_records WHERE school_id = %s AND session_id = %s",
            (school_id, session_id),
        )
        return sess

    def get_attendance_summary(self, school_id: str, student_id: str) -> dict[str, Any]:
        rows = self._query_all(
            "SELECT status, COUNT(*)::int AS cnt FROM attendance_records WHERE school_id = %s AND student_id = %s GROUP BY status",
            (school_id, student_id),
        )
        return {"student_id": student_id, "breakdown": rows}

    def list_lessons(self, school_id: str, user_id: str, class_id: str | None) -> list[dict[str, Any]]:
        if class_id:
            return self._query_all(
                "SELECT id, class_id, subject_id, title, position FROM lessons WHERE school_id = %s AND class_id = %s ORDER BY position",
                (school_id, class_id),
            )
        return self._query_all(
            """
            SELECT l.id, l.class_id, l.subject_id, l.title, l.position
            FROM lessons l JOIN class_enrollments ce ON ce.class_id = l.class_id
            WHERE l.school_id = %s AND ce.user_id = %s ORDER BY l.position
            """,
            (school_id, user_id),
        )

    def get_calendar_events(self, school_id: str, user_id: str, start: str | None, end: str | None) -> list[dict[str, Any]]:
        return self._query_all(
            """
            SELECT id, class_id, title, kind, description, starts_at, ends_at
            FROM calendar_events
            WHERE school_id = %s
              AND (%s::timestamptz IS NULL OR starts_at >= %s::timestamptz)
              AND (%s::timestamptz IS NULL OR starts_at <= %s::timestamptz)
            ORDER BY starts_at
            """,
            (school_id, start, start, end, end),
        )

    def is_messaging_blocked(self, school_id: str, user_a: str, user_b: str) -> bool:
        return self._query_one(
            """
            SELECT 1 FROM messaging_blocks
            WHERE school_id = %s AND ((blocker_id = %s AND blocked_id = %s) OR (blocker_id = %s AND blocked_id = %s))
            """,
            (school_id, user_a, user_b, user_b, user_a),
        ) is not None

    def is_conversation_member(self, school_id: str, conversation_id: str, user_id: str) -> bool:
        return self._query_one(
            "SELECT 1 FROM conversation_participants WHERE school_id = %s AND conversation_id = %s AND user_id = %s AND left_at IS NULL",
            (school_id, conversation_id, user_id),
        ) is not None

    def list_conversations(self, school_id: str, user_id: str) -> list[dict[str, Any]]:
        return self._query_all(
            """
            SELECT c.id, c.kind, c.title, c.created_at
            FROM conversations c JOIN conversation_participants cp ON cp.conversation_id = c.id
            WHERE c.school_id = %s AND cp.user_id = %s AND cp.left_at IS NULL
            ORDER BY c.created_at DESC
            """,
            (school_id, user_id),
        )

    def list_messages(self, school_id: str, conversation_id: str, cursor: str | None, limit: int) -> list[dict[str, Any]]:
        return self._query_all(
            """
            SELECT id, sender_id, body, attachment_keys, created_at, edited_at, deleted_at
            FROM messages
            WHERE school_id = %s AND conversation_id = %s
              AND (%s::timestamptz IS NULL OR created_at < %s::timestamptz)
            ORDER BY created_at DESC LIMIT %s
            """,
            (school_id, conversation_id, cursor, cursor, limit),
        )

    def get_email_status(self, school_id: str, email_id: str) -> dict[str, Any]:
        return self._query_one(
            "SELECT id, status, updated_at FROM email_deliveries WHERE school_id = %s AND id = %s",
            (school_id, email_id),
        ) or {"id": email_id, "status": "queued"}

    def get_call_room(self, school_id: str, call_id: str) -> dict[str, Any] | None:
        return self._query_one(
            "SELECT id, host_id, provider, mode, title, status, provider_meta, started_at, ended_at FROM call_rooms WHERE id = %s AND school_id = %s",
            (call_id, school_id),
        )

    def list_call_recordings(self, school_id: str, call_id: str) -> list[dict[str, Any]]:
        return self._query_all(
            "SELECT id, storage_key, duration_s, created_at FROM call_recordings WHERE school_id = %s AND call_id = %s",
            (school_id, call_id),
        )

    def list_invoices(self, school_id: str, student_id: str) -> list[dict[str, Any]]:
        return self._query_all(
            "SELECT id, title, total_amount, balance_due, currency, status, due_at FROM invoices WHERE school_id = %s AND student_id = %s ORDER BY created_at DESC",
            (school_id, student_id),
        )

    def list_transactions(self, school_id: str, student_id: str) -> list[dict[str, Any]]:
        return self._query_all(
            """
            SELECT je.id, je.entry_type, je.currency, je.created_at, ll.account_code, ll.debit, ll.credit
            FROM journal_entries je JOIN ledger_lines ll ON ll.journal_id = je.id
            WHERE je.school_id = %s AND ll.student_id = %s
            ORDER BY je.created_at DESC
            """,
            (school_id, student_id),
        )

    def get_receipt(self, school_id: str, transaction_id: str) -> dict[str, Any] | None:
        return self._query_one(
            """
            SELECT pi.id AS transaction_id, pi.student_id, pi.invoice_id, pi.provider, pi.amount, pi.currency, pi.settled_at
            FROM payment_intents pi
            WHERE pi.school_id = %s AND (pi.id::text = %s OR pi.journal_id::text = %s) AND pi.status = 'settled'
            """,
            (school_id, transaction_id, transaction_id),
        )

    def get_finance_summary(self, school_id: str) -> dict[str, Any]:
        rows = self._query_all(
            """
            SELECT account_code, COALESCE(SUM(debit), 0) AS debits, COALESCE(SUM(credit), 0) AS credits
            FROM ledger_lines WHERE school_id = %s GROUP BY account_code
            """,
            (school_id,),
        )
        return {"accounts": rows}

    def list_communities(self, school_id: str, user_id: str) -> list[dict[str, Any]]:
        return self._query_all(
            "SELECT id, name, kind, description FROM communities WHERE school_id = %s ORDER BY name",
            (school_id,),
        )

    def list_community_posts(self, school_id: str, community_id: str, cursor: str | None, limit: int) -> list[dict[str, Any]]:
        return self._query_all(
            """
            SELECT id, author_id, title, body, pinned, created_at
            FROM community_posts
            WHERE school_id = %s AND community_id = %s
              AND (%s::timestamptz IS NULL OR created_at < %s::timestamptz)
            ORDER BY pinned DESC, created_at DESC LIMIT %s
            """,
            (school_id, community_id, cursor, cursor, limit),
        )

    def list_library_items(self, school_id: str, q: str | None, media_type: str | None) -> list[dict[str, Any]]:
        return self._query_all(
            """
            SELECT id, slug, title, media_type, visibility, description, created_at
            FROM library_items
            WHERE school_id = %s AND deleted_at IS NULL
              AND (%s::text IS NULL OR title ILIKE %s)
              AND (%s::text IS NULL OR media_type = %s)
            ORDER BY created_at DESC
            """,
            (school_id, q, f"%{q}%" if q else None, media_type, media_type),
        )

    def get_library_item_by_slug(self, slug: str) -> dict[str, Any] | None:
        return self._query_one(
            "",
            "SELECT id, school_id, slug, title, media_type, visibility, storage_key, access_code_hash FROM library_items WHERE slug = %s AND deleted_at IS NULL",
            (slug,),
        )

    def get_library_item_by_id(self, item_id: str) -> dict[str, Any] | None:
        return self._query_one(
            "",
            "SELECT id, school_id, slug, title, media_type, visibility, storage_key, access_code_hash FROM library_items WHERE id = %s AND deleted_at IS NULL",
            (item_id,),
        )

    def get_library_analytics(self, school_id: str, item_id: str, actor_id: str) -> dict[str, Any]:
        row = self._query_one(
            """
            SELECT COUNT(*)::int AS access_count
            FROM audit_logs
            WHERE school_id = %s AND target_type = 'library_item' AND target_id = %s AND action = 'LIBRARY_ITEM_ACCESSED'
            """,
            (school_id, item_id),
        )
        return {"item_id": item_id, "access_count": (row or {}).get("access_count", 0)}

    def list_audit_logs(self, school_id: str, cursor: str | None, limit: int) -> list[dict[str, Any]]:
        return self._query_all(
            """
            SELECT id, actor_id, action, target_type, target_id, request_id, created_at
            FROM audit_logs
            WHERE school_id = %s AND (%s::timestamptz IS NULL OR created_at < %s::timestamptz)
            ORDER BY created_at DESC LIMIT %s
            """,
            (school_id, cursor, cursor, limit),
        )

    # --- Outbox Worker Claims (SKIP LOCKED) ---

    def claim_outbox_batch(self, worker_id: str, limit: int = 50, lease_seconds: int = 60) -> list[dict[str, Any]]:
        with self._scoped_connection("") as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute(
                    """
                    WITH cte AS (
                        SELECT id
                        FROM outbox_events
                        WHERE available_at <= NOW()
                          AND (
                              status = 'pending'
                              OR (status = 'processing' AND locked_at < NOW() - make_interval(secs => %s))
                          )
                        ORDER BY created_at ASC
                        LIMIT %s
                        FOR UPDATE SKIP LOCKED
                    )
                    UPDATE outbox_events o
                    SET status = 'processing', locked_by = %s, locked_at = NOW()
                    FROM cte
                    WHERE o.id = cte.id
                    RETURNING o.id, o.school_id, o.event_type, o.dedupe_key, o.payload_json, o.attempts, o.max_attempts
                    """,
                    (lease_seconds, limit, worker_id),
                )
                rows = list(cur.fetchall())
                for r in rows:
                    if isinstance(r.get("payload_json"), str):
                        r["payload_json"] = json.loads(r["payload_json"])
                return rows

    def mark_outbox_completed(self, event_id: str) -> None:
        with self._scoped_connection("") as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE outbox_events SET status = 'completed', locked_by = NULL, locked_at = NULL WHERE id = %s",
                    (event_id,),
                )

    def mark_outbox_retry(self, event_id: str, attempts: int, next_run_at: datetime, error: str) -> None:
        with self._scoped_connection("") as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE outbox_events
                    SET status = 'pending', attempts = %s, available_at = %s, last_error = %s, locked_by = NULL, locked_at = NULL
                    WHERE id = %s
                    """,
                    (attempts, next_run_at, error[:500], event_id),
                )

    def mark_outbox_dead_letter(self, event_id: str, error: str) -> None:
        with self._scoped_connection("") as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE outbox_events
                    SET status = 'dead_letter', last_error = %s, locked_by = NULL, locked_at = NULL
                    WHERE id = %s
                    """,
                    (error[:500], event_id),
                )
def insert_school_registration(
    conn: Any,
    *,
    name: str,
    slug: str,
    contact_email: str,
    country_code: str = "UG",
) -> dict[str, Any]:
    sql = """
        INSERT INTO schools (name, slug, contact_email, country_code, status)
        VALUES (%s, %s, %s, %s, 'pending_review')
        RETURNING id, name, slug, status, created_at
    """
    with conn.cursor() as cur:
        cur.execute(sql, (name, slug, contact_email, country_code))
        row = cur.fetchone()
    return {
        "id": str(row[0]),
        "name": row[1],
        "slug": row[2],
        "status": row[3],
        "created_at": row[4].isoformat() if hasattr(row[4], "isoformat") else str(row[4]),
    }


def get_school_status_by_slug(conn: Any, slug: str) -> dict[str, Any] | None:
    sql = """
        SELECT id, name, slug, status, verified_at, rejection_reason
        FROM schools
        WHERE slug = %s
    """
    with conn.cursor() as cur:
        cur.execute(sql, (slug,))
        row = cur.fetchone()
    if not row:
        return None
    return {
        "id": str(row[0]),
        "name": row[1],
        "slug": row[2],
        "status": row[3],
        "verified_at": row[4].isoformat() if row[4] and hasattr(row[4], "isoformat") else row[4],
        "rejection_reason": row[5],
    }


def list_schools_for_admin(
    conn: Any,
    *,
    status: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    if status:
        sql = """
            SELECT id, name, slug, contact_email, status, created_at
            FROM schools
            WHERE status = %s
            ORDER BY created_at DESC
            LIMIT %s OFFSET %s
        """
        params = (status, limit, offset)
    else:
        sql = """
            SELECT id, name, slug, contact_email, status, created_at
            FROM schools
            ORDER BY created_at DESC
            LIMIT %s OFFSET %s
        """
        params = (limit, offset)

    with conn.cursor() as cur:
        cur.execute(sql, params)
        rows = cur.fetchall()
    return [
        {
            "id": str(r[0]),
            "name": r[1],
            "slug": r[2],
            "contact_email": r[3],
            "status": r[4],
            "created_at": r[5].isoformat() if hasattr(r[5], "isoformat") else str(r[5]),
        }
        for r in rows
    ]


def update_school_status(
    conn: Any,
    *,
    school_id: str,
    next_status: str,
    reason: str | None = None,
) -> dict[str, Any] | None:
    sql = """
        UPDATE schools
        SET
            status = %s,
            verified_at = CASE WHEN %s = 'active' THEN NOW() ELSE verified_at END,
            rejection_reason = %s,
            updated_at = NOW()
        WHERE id = %s
        RETURNING id, slug, status, verified_at, rejection_reason
    """
    with conn.cursor() as cur:
        cur.execute(sql, (next_status, next_status, reason, school_id))
        row = cur.fetchone()
    if not row:
        return None
    return {
        "id": str(row[0]),
        "slug": row[1],
        "status": row[2],
        "verified_at": row[3].isoformat() if row[3] and hasattr(row[3], "isoformat") else row[3],
        "rejection_reason": row[4],
    }


def insert_audit_log(
    conn: Any,
    *,
    actor_id: str,
    role: str,
    action: str,
    target_type: str,
    target_id: str,
    metadata: dict[str, Any],
) -> None:
    sql = """
        INSERT INTO audit_logs (actor_id, role, action, target_type, target_id, metadata_json)
        VALUES (%s, %s, %s, %s, %s, %s)
    """
    with conn.cursor() as cur:
        cur.execute(
            sql,
            (actor_id, role, action, target_type, target_id, json.dumps(metadata)),
        )


def list_audit_logs(conn: Any, *, limit: int = 100) -> list[dict[str, Any]]:
    sql = """
        SELECT id, actor_id, role, action, target_type, target_id, metadata_json, created_at
        FROM audit_logs
        ORDER BY created_at DESC
        LIMIT %s
    """
    with conn.cursor() as cur:
        cur.execute(sql, (limit,))
        rows = cur.fetchall()
    return [
        {
            "id": str(r[0]),
            "actor_id": r[1],
            "role": r[2],
            "action": r[3],
            "target_type": r[4],
            "target_id": r[5],
            "metadata": r[6],
            "created_at": r[7].isoformat() if hasattr(r[7], "isoformat") else str(r[7]),
        }
        for r in rows
    ]


def insert_outbox_event(
    conn: Any,
    *,
    event_type: str,
    aggregate_id: str,
    payload: dict[str, Any],
    idempotency_key: str,
) -> None:
    sql = """
        INSERT INTO outbox_events (event_type, aggregate_id, payload_json, idempotency_key, status)
        VALUES (%s, %s, %s, %s, 'pending')
        ON CONFLICT (idempotency_key) DO NOTHING
    """
    with conn.cursor() as cur:
        cur.execute(
            sql,
            (event_type, aggregate_id, json.dumps(payload), idempotency_key),
        )


def get_outbox_metrics(conn: Any) -> dict[str, Any]:
    sql = """
        SELECT
            COUNT(*) FILTER (WHERE status = 'pending') AS pending_count,
            COUNT(*) FILTER (WHERE status = 'processing') AS processing_count,
            COUNT(*) FILTER (WHERE status IN ('failed', 'dead_letter')) AS failed_count,
            EXTRACT(EPOCH FROM (NOW() - MIN(created_at) FILTER (WHERE status = 'pending')))::INT AS oldest_pending_sec
        FROM outbox_events
    """
    with conn.cursor() as cur:
        cur.execute(sql)
        row = cur.fetchone()
    return {
        "pending": int(row[0] or 0),
        "processing": int(row[1] or 0),
        "failed": int(row[2] or 0),
        "oldest_pending_seconds": int(row[3] or 0),
    }


def requeue_failed_outbox_event(conn: Any, event_id: str) -> bool:
    sql = """
        UPDATE outbox_events
        SET status = 'pending', attempts = 0, last_error = NULL, updated_at = NOW()
        WHERE id = %s AND status IN ('failed', 'dead_letter')
        RETURNING id
    """
    with conn.cursor() as cur:
        cur.execute(sql, (event_id,))
        return cur.fetchone() is not None



dddddddddddddddddddddddddddd
