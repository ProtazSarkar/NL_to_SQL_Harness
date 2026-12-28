"""Single-use, expiring, SQL-hash-bound HITL approval token store."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Literal


class ApprovalError(ValueError):
    """Raised when an approval token is invalid, expired, reused, or tampered."""


@dataclass
class ApprovalRecord:
    """Server-side approval record bound to exact SQL, test suite, and policy version."""

    approval_id: str
    token_hash: str
    session_id: str
    connection_id: str
    run_id: str
    sql_hash: str
    suite_hash: str
    policy_version: int
    created_at: float
    expires_at: float
    status: Literal["pending", "consumed", "rejected", "expired", "revoked"] = "pending"


class ApprovalStore:
    """Thread-safe store ensuring approval tokens are single-use and tamper-evident."""

    def __init__(self, default_ttl_seconds: int = 300) -> None:
        self._default_ttl = default_ttl_seconds
        self._records: dict[str, ApprovalRecord] = {}
        self._by_run: dict[str, str] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _hash_token(raw_token: str) -> str:
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    def mint(
        self,
        *,
        session_id: str,
        connection_id: str,
        run_id: str,
        sql_hash: str,
        suite_hash: str,
        policy_version: int,
        ttl_seconds: int | None = None,
    ) -> tuple[ApprovalRecord, str]:
        """Mint a fresh single-use approval token and revoke any prior token for the run."""
        now = time.time()
        ttl = ttl_seconds if ttl_seconds is not None else self._default_ttl
        raw_token = secrets.token_urlsafe(32)
        approval_id = secrets.token_hex(12)
        record = ApprovalRecord(
            approval_id=approval_id,
            token_hash=self._hash_token(raw_token),
            session_id=session_id,
            connection_id=connection_id,
            run_id=run_id,
            sql_hash=sql_hash,
            suite_hash=suite_hash,
            policy_version=policy_version,
            created_at=now,
            expires_at=now + ttl,
        )
        with self._lock:
            old_id = self._by_run.get(run_id)
            if old_id and old_id in self._records and self._records[old_id].status == "pending":
                self._records[old_id].status = "revoked"
            self._records[approval_id] = record
            self._by_run[run_id] = approval_id
        return record, raw_token

    def verify_and_consume(
        self,
        *,
        session_id: str,
        connection_id: str,
        run_id: str,
        raw_token: str,
        sql_hash: str,
        suite_hash: str,
        policy_version: int,
    ) -> ApprovalRecord:
        """Atomically verify every binding and consume the token on success."""
        if not raw_token:
            raise ApprovalError("Approval token is required.")

        candidate_hash = self._hash_token(raw_token)
        now = time.time()
        with self._lock:
            approval_id = self._by_run.get(run_id)
            if not approval_id or approval_id not in self._records:
                raise ApprovalError("No approval record found for this run.")
            record = self._records[approval_id]
            if record.session_id != session_id or record.connection_id != connection_id:
                raise ApprovalError("Approval record does not belong to this session or connection.")
            if record.status != "pending":
                raise ApprovalError(f"Approval token is no longer valid (status={record.status}).")
            if now > record.expires_at:
                record.status = "expired"
                raise ApprovalError("Approval token has expired. Please re-run verification.")
            if not hmac.compare_digest(record.token_hash, candidate_hash):
                raise ApprovalError("Invalid approval token.")
            if not hmac.compare_digest(record.sql_hash, sql_hash):
                raise ApprovalError("SQL changed after sandbox verification. Re-verification required.")
            if not hmac.compare_digest(record.suite_hash, suite_hash):
                raise ApprovalError("Approved test suite hash mismatch. Re-verification required.")
            if record.policy_version != policy_version:
                raise ApprovalError(
                    "Operation policy changed after verification. Please re-verify before applying."
                )
            record.status = "consumed"
            return record

    def reject(self, *, session_id: str, run_id: str) -> None:
        with self._lock:
            approval_id = self._by_run.get(run_id)
            if not approval_id:
                return
            record = self._records.get(approval_id)
            if record and record.session_id == session_id and record.status == "pending":
                record.status = "rejected"

    def revoke_for_connection(self, connection_id: str) -> int:
        revoked = 0
        with self._lock:
            for record in self._records.values():
                if record.connection_id == connection_id and record.status == "pending":
                    record.status = "revoked"
                    revoked += 1
        return revoked

    def purge_expired(self) -> int:
        now = time.time()
        count = 0
        with self._lock:
            for record in self._records.values():
                if record.status == "pending" and now > record.expires_at:
                    record.status = "expired"
                    count += 1
        return count

    def get_for_run(self, run_id: str) -> ApprovalRecord | None:
        with self._lock:
            approval_id = self._by_run.get(run_id)
            return self._records.get(approval_id) if approval_id else None
