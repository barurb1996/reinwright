"""Offline regression tests for v2.1 WebhookCall body redaction and SQLOracle rollback_on_retry."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from typing import Any

import httpx

from reinwright.harness.oracles import SQLOracle, WebhookCaptureServer, expect_sql_row


class TestWebhookBodyRedactionWithHmacPreservation:
    def test_redacts_json_body_and_raw_body_while_preserving_hmac_verification(self) -> None:
        signing_secret = "whsec_live_signing_key_12345"
        raw_payload_dict = {
            "event": "user.created",
            "user_id": 42,
            "password": "super-secret-password-999",
            "access_token": "tok-secret-access-888",
            "nested": {
                "api_key": "sk-nested-key-777",
                "note": "Authorization: Bearer inline-jwt-666 aws=AKIAIOSFODNN7EXAMPLE",
                "region": "eu-west-1",
            },
        }
        raw_bytes = json.dumps(raw_payload_dict).encode("utf-8")
        signature = (
            "sha256="
            + hmac.new(signing_secret.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest()
        )

        with WebhookCaptureServer() as server:
            resp = httpx.post(
                server.url_for("/hooks/users"),
                content=raw_bytes,
                headers={
                    "Content-Type": "application/json",
                    "X-Hub-Signature-256": signature,
                    "Authorization": "Bearer header-secret-555",
                },
                timeout=5.0,
            )
            assert resp.status_code == 200
            calls = server.calls

        assert len(calls) == 1
        call = calls[0]

        # Non-sensitive fields preserved; sensitive keys and inline secrets redacted
        assert call.body["event"] == "user.created"
        assert call.body["user_id"] == 42
        assert call.body["password"] == "[REDACTED]"
        assert call.body["access_token"] == "[REDACTED]"
        assert call.body["nested"]["api_key"] == "[REDACTED]"
        assert call.body["nested"]["region"] == "eu-west-1"
        assert "inline-jwt-666" not in call.body["nested"]["note"]
        assert "AKIAIOSFODNN7EXAMPLE" not in call.body["nested"]["note"]

        # Serialized WebhookCall (including raw_body and headers) leaks zero secrets
        dumped = call.model_dump_json()
        for secret in (
            "super-secret-password-999",
            "tok-secret-access-888",
            "sk-nested-key-777",
            "inline-jwt-666",
            "AKIAIOSFODNN7EXAMPLE",
            "header-secret-555",
        ):
            assert secret not in dumped
            assert secret not in call.raw_body

        # HMAC verification still succeeds against unmodified _raw_body_bytes
        assert call.verify_hmac(signing_secret) is True
        assert call.verify_hmac("wrong-secret") is False

    def test_redacts_form_and_plaintext_webhook_bodies_while_preserving_hmac(self) -> None:
        signing_secret = "whsec_form_secret"
        form_bytes = b"user=alice&password=form-pw-123&token=form-tok-456"
        form_sig = (
            "sha256="
            + hmac.new(signing_secret.encode("utf-8"), form_bytes, hashlib.sha256).hexdigest()
        )
        text_bytes = b"webhook failed: Bearer plain-bearer-789"
        text_sig = (
            "sha256="
            + hmac.new(signing_secret.encode("utf-8"), text_bytes, hashlib.sha256).hexdigest()
        )

        with WebhookCaptureServer() as server:
            httpx.post(
                server.url_for("/hooks/form"),
                content=form_bytes,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "X-Hub-Signature-256": form_sig,
                },
                timeout=5.0,
            )
            httpx.post(
                server.url_for("/hooks/text"),
                content=text_bytes,
                headers={
                    "Content-Type": "text/plain",
                    "X-Hub-Signature-256": text_sig,
                },
                timeout=5.0,
            )
            calls = server.calls

        assert len(calls) == 2
        form_call, text_call = calls
        assert "form-pw-123" not in form_call.raw_body
        assert "form-tok-456" not in form_call.raw_body
        assert "user=alice" in form_call.raw_body
        assert form_call.verify_hmac(signing_secret) is True

        assert "plain-bearer-789" not in text_call.raw_body
        assert "plain-bearer-789" not in str(text_call.body)
        assert text_call.verify_hmac(signing_secret) is True


class TestSQLOracleRollbackOnRetryAutoDefault:
    def test_auto_enables_rollback_for_non_sqlite_repeatable_read_connections(self) -> None:
        class _RepeatableReadCursor:
            def __init__(self, conn: Any) -> None:
                self._conn = conn
                self.description = [("status",)]

            def execute(self, query: str, *args: Any) -> None:
                self._conn.queries += 1

            def fetchall(self) -> list[tuple[Any, ...]]:
                # Simulates Postgres/MySQL REPEATABLE READ: stays stale until rollback() starts a fresh snapshot
                if self._conn.rollbacks >= 1:
                    return [("committed",)]
                return [("pending",)]

            def close(self) -> None:
                return None

        class _PostgresLikeConn:
            def __init__(self) -> None:
                self.queries = 0
                self.rollbacks = 0

            def cursor(self) -> _RepeatableReadCursor:
                return _RepeatableReadCursor(self)

            def rollback(self) -> None:
                self.rollbacks += 1

        # Default rollback_on_retry=False preserves caller transactions (no implicit rollback)
        pg_default = _PostgresLikeConn()
        res_default = expect_sql_row(
            pg_default,
            "SELECT status FROM orders WHERE id = 1",
            expected={"status": "committed"},
            timeout_s=0.06,
            poll_interval_ms=10,
        )
        assert res_default.passed is False
        assert pg_default.rollbacks == 0

        # Explicit rollback_on_retry=True refreshes REPEATABLE READ snapshots and passes
        pg_opt_in = _PostgresLikeConn()
        res_opt_in = SQLOracle.expect_row(
            pg_opt_in,
            "SELECT status FROM orders WHERE id = 1",
            expected={"status": "committed"},
            timeout_s=0.5,
            poll_interval_ms=10,
            rollback_on_retry=True,
        )
        assert res_opt_in.passed is True
        assert pg_opt_in.rollbacks >= 1

    def test_defaults_to_no_rollback_for_sqlite3_and_honors_explicit_true(self) -> None:
        class _TrackingSQLiteConn(sqlite3.Connection):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                self.rollback_calls = 0

            def rollback(self) -> None:
                self.rollback_calls += 1
                super().rollback()

        conn = sqlite3.connect(":memory:", factory=_TrackingSQLiteConn)
        try:
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, status TEXT)")
            conn.execute("INSERT INTO items (id, status) VALUES (1, 'pending')")
            # Intentionally uncommitted in-memory transaction

            # Default rollback_on_retry=None MUST NOT rollback sqlite3 (preserves uncommitted state)
            res_default = SQLOracle.expect_row(
                conn,
                "SELECT status FROM items WHERE id = 1",
                expected={"status": "never"},
                timeout_s=0.05,
                poll_interval_ms=10,
            )
            assert res_default.passed is False
            assert conn.rollback_calls == 0
            # Uncommitted row is still intact
            assert SQLOracle.query_rows(conn, "SELECT status FROM items WHERE id = 1") == [
                {"status": "pending"}
            ]

            # Explicit rollback_on_retry=True overrides the sqlite3 default
            res_explicit = expect_sql_row(
                conn,
                "SELECT status FROM items WHERE id = 1",
                expected={"status": "never"},
                timeout_s=0.05,
                poll_interval_ms=10,
                rollback_on_retry=True,
            )
            assert res_explicit.passed is False
            assert conn.rollback_calls >= 1
        finally:
            conn.close()
