# -*- coding: utf-8 -*-
"""W10/W11 · 独立蒸馏剧本存储（SQLite/PG16 双后端 + 不可变版本 JSON）：防篡改、双部分唯一索引、源轨迹 TTL 与审计对账。"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Callable, Mapping, Protocol

from sqlalchemy import text
from sqlalchemy.engine import Engine

from core.audit_chain_store import AuditChainStore
from core.db_engine import (
    create_db_engine,
    ensure_schema_exists,
    is_postgres_url,
    resolve_database_url,
)
from core.executor_models import FieldExpectation
from core.script_models import (
    DistilledScriptVersion,
    ScriptVersionStatus,
    TaskSourceTraceRecord,
    deserialize_step_trace,
    serialize_step_trace,
)
from core.settings import AppSettings


class ScriptIntegrityTamperedError(RuntimeError):
    """盘上不可变剧本文件或核心内容哈希校验失败时抛出。"""


class ScriptTenantViolationError(PermissionError):
    """跨租户读取或操作剧本资源时抛出。"""


class ScriptVersionConflictError(ValueError):
    """剧本状态流转非法或版本不存在时抛出。"""


def _safe_seg(raw: str) -> str:
    cleaned = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "_" for ch in str(raw or "").strip())
    if not cleaned or cleaned in {".", ".."}:
        return "default"
    return cleaned


def _compute_file_sha256(raw_bytes: bytes) -> str:
    return hashlib.sha256(raw_bytes).hexdigest()


def _parse_utc_dt(raw: str | datetime) -> datetime:
    dt = raw if isinstance(raw, datetime) else datetime.fromisoformat(str(raw))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _iso_str(raw: Any) -> str:
    if isinstance(raw, datetime):
        return _parse_utc_dt(raw).isoformat()
    return str(raw)


def _norm_row_mapping(raw: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(raw)
    for key in ("created_at_iso", "updated_at_iso"):
        if key in out and out[key] is not None:
            out[key] = _iso_str(out[key])
    return out


class ScriptStoreBackend(Protocol):
    """剧本与源轨迹持久化双后端协议（SQLite / PostgreSQL 16）。"""

    lock: threading.Lock

    def close(self) -> None: ...
    def save_task_source_trace(self, rec: TaskSourceTraceRecord, expected_json: str, trace_json: str) -> None: ...
    def get_task_source_trace_row(self, task_id: str) -> dict[str, Any] | None: ...
    def prune_expired_source_traces(self, ttl_days: int, now_dt: datetime) -> int: ...
    def save_draft(
        self,
        draft: DistilledScriptVersion,
        write_immutable_fn: Callable[[DistilledScriptVersion], tuple[str, str]],
    ) -> DistilledScriptVersion: ...
    def save_or_deduplicate_proposal(
        self,
        proposal: DistilledScriptVersion,
        write_immutable_fn: Callable[[DistilledScriptVersion], tuple[str, str]],
        verify_row_fn: Callable[[Mapping[str, Any]], DistilledScriptVersion],
    ) -> tuple[DistilledScriptVersion, DistilledScriptVersion | None, bool]: ...
    def fetch_version_rows(self, script_id: str, version: int) -> list[dict[str, Any]]: ...
    def fetch_published_rows(self, script_id: str) -> list[dict[str, Any]]: ...
    def fetch_script_tenant_rows(self, script_id: str) -> list[dict[str, Any]]: ...
    def list_pending_proposal_versions(self, tenant_id: str, script_id: str) -> list[int]: ...
    def get_active_published_meta(self, tenant_id: str, script_id: str) -> tuple[int, str] | None: ...
    def apply_publish_transition(
        self, tenant_id: str, script_id: str, version: int, now_dt: datetime
    ) -> tuple[int | None, list[int]]: ...
    def apply_reject_transition(self, tenant_id: str, script_id: str, version: int, now_dt: datetime) -> None: ...
    def apply_rollback_transition(
        self, tenant_id: str, script_id: str, to_version: int, now_dt: datetime
    ) -> tuple[int | None, list[int]]: ...
    def list_script_rows(
        self, tenant_id: str, profile_id: str | None, include_archived: bool = False
    ) -> list[dict[str, Any]]: ...
    def list_script_versions_rows(self, script_id: str) -> list[dict[str, Any]]: ...
    def is_script_archived(self, tenant_id: str, script_id: str) -> bool: ...
    def rename_script(self, tenant_id: str, script_id: str, new_name: str, now_dt: datetime) -> str: ...
    def archive_script(self, tenant_id: str, script_id: str, now_dt: datetime) -> bool: ...
    def reconcile_script_states(
        self,
        ordered_items: list[tuple[tuple[str, str, int], ScriptVersionStatus]],
        latest_ts: dict[tuple[str, str, int], str],
        renamed: Mapping[tuple[str, str], tuple[str, str]] | None = None,
        archived: Mapping[tuple[str, str], str] | None = None,
    ) -> int: ...
    def count_replay_source_traces(
        self,
        tenant_id: str,
        from_dt: datetime,
        to_dt: datetime,
        allowed_task_ids: set[str] | None = None,
    ) -> int: ...
    def backfill_script_owners_from_tasks(self, task_owner_map: Mapping[str, str]) -> int: ...


class SQLiteScriptBackend:
    """保留原生 sqlite3 WAL 实现（向后兼容 _conn / _lock 裸检断言）。"""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        with self.lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS task_source_traces (
                    task_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    profile_id TEXT NOT NULL,
                    credential_id TEXT,
                    origin_script_id TEXT,
                    origin_script_version INTEGER,
                    has_replay_steps INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    security_reason TEXT NOT NULL,
                    amount_columns_json TEXT NOT NULL,
                    quantity_columns_json TEXT NOT NULL,
                    expected_fields_json TEXT NOT NULL,
                    attachments_meta_json TEXT NOT NULL,
                    trace_json TEXT NOT NULL,
                    created_at_iso TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_source_traces_tenant_created
                    ON task_source_traces(tenant_id, created_at_iso);

                CREATE TABLE IF NOT EXISTS script_versions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    script_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    profile_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    parent_version INTEGER,
                    source_task_id TEXT NOT NULL,
                    last_seen_task_id TEXT NOT NULL,
                    occurrence_count INTEGER NOT NULL DEFAULT 1,
                    allow_business_vault_fields INTEGER NOT NULL DEFAULT 0,
                    content_sha256 TEXT NOT NULL,
                    file_sha256 TEXT NOT NULL,
                    file_rel_path TEXT NOT NULL,
                    created_by_user_id TEXT,
                    archived INTEGER NOT NULL DEFAULT 0,
                    created_at_iso TEXT NOT NULL,
                    updated_at_iso TEXT NOT NULL,
                    UNIQUE(tenant_id, script_id, version)
                );

                CREATE UNIQUE INDEX IF NOT EXISTS uq_one_published_version
                    ON script_versions(tenant_id, script_id)
                    WHERE status = 'PUBLISHED';

                CREATE UNIQUE INDEX IF NOT EXISTS uq_one_pending_proposal
                    ON script_versions(tenant_id, script_id, parent_version)
                    WHERE status = 'PROPOSAL_PENDING';
                """
            )
            cols = {
                str(r["name"])
                for r in self.conn.execute("PRAGMA table_info(script_versions)").fetchall()
            }
            if "created_by_user_id" not in cols:
                self.conn.execute("ALTER TABLE script_versions ADD COLUMN created_by_user_id TEXT")
            if "archived" not in cols:
                self.conn.execute("ALTER TABLE script_versions ADD COLUMN archived INTEGER NOT NULL DEFAULT 0")
            self.conn.commit()

    def close(self) -> None:
        with self.lock:
            self.conn.close()

    def save_task_source_trace(self, rec: TaskSourceTraceRecord, expected_json: str, trace_json: str) -> None:
        with self.lock:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO task_source_traces (
                    task_id, tenant_id, profile_id, credential_id,
                    origin_script_id, origin_script_version, has_replay_steps,
                    status, security_reason, amount_columns_json, quantity_columns_json,
                    expected_fields_json, attachments_meta_json, trace_json, created_at_iso
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.task_id,
                    rec.tenant_id,
                    rec.profile_id,
                    rec.credential_id,
                    rec.origin_script_id,
                    rec.origin_script_version,
                    1 if rec.has_replay_steps else 0,
                    rec.status,
                    rec.security_reason,
                    json.dumps(list(rec.amount_columns), ensure_ascii=False),
                    json.dumps(list(rec.quantity_columns), ensure_ascii=False),
                    expected_json,
                    json.dumps(list(rec.attachments_meta), ensure_ascii=False),
                    trace_json,
                    rec.created_at_iso,
                ),
            )
            self.conn.commit()

    def get_task_source_trace_row(self, task_id: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.conn.execute("SELECT * FROM task_source_traces WHERE task_id = ?", (task_id,)).fetchone()
        return dict(row) if row is not None else None

    def prune_expired_source_traces(self, ttl_days: int, now_dt: datetime) -> int:
        cutoff = now_dt - timedelta(days=ttl_days)
        deleted = 0
        with self.lock:
            rows = self.conn.execute("SELECT task_id, created_at_iso FROM task_source_traces").fetchall()
            expired_ids: list[str] = []
            for r in rows:
                try:
                    dt = _parse_utc_dt(r["created_at_iso"])
                    if dt <= cutoff:
                        expired_ids.append(r["task_id"])
                except Exception:
                    continue
            if expired_ids:
                placeholders = ",".join("?" for _ in expired_ids)
                cur = self.conn.execute(
                    f"DELETE FROM task_source_traces WHERE task_id IN ({placeholders})",
                    expired_ids,
                )
                deleted = int(cur.rowcount or 0)
                self.conn.commit()
        return deleted

    def _allocate_next_version_locked(self, tenant_id: str, script_id: str) -> int:
        row = self.conn.execute(
            "SELECT COALESCE(MAX(version), 0) AS max_ver FROM script_versions WHERE tenant_id = ? AND script_id = ?",
            (tenant_id, script_id),
        ).fetchone()
        return int(row["max_ver"]) + 1

    def _insert_version_row_locked(self, script: DistilledScriptVersion, rel_path: str, file_sha256: str) -> None:
        self.conn.execute(
            """
            INSERT INTO script_versions (
                tenant_id, script_id, name, profile_id, version, status, parent_version,
                source_task_id, last_seen_task_id, occurrence_count,
                allow_business_vault_fields, content_sha256, file_sha256, file_rel_path,
                created_by_user_id, created_at_iso, updated_at_iso
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                script.tenant_id,
                script.script_id,
                script.name,
                script.profile_id,
                script.version,
                script.status,
                script.parent_version,
                script.source_task_id,
                script.last_seen_task_id,
                script.occurrence_count,
                1 if script.allow_business_vault_fields else 0,
                script.content_sha256,
                file_sha256,
                rel_path,
                script.created_by_user_id,
                script.created_at_iso,
                script.updated_at_iso,
            ),
        )

    def _resolve_inherited_owner_locked(self, tenant_id: str, script_id: str, candidate: str | None) -> str | None:
        if candidate and candidate.strip():
            return candidate.strip()
        row = self.conn.execute(
            """
            SELECT created_by_user_id FROM script_versions
            WHERE tenant_id = ? AND script_id = ?
              AND created_by_user_id IS NOT NULL AND TRIM(created_by_user_id) != ''
            ORDER BY version ASC LIMIT 1
            """,
            (tenant_id, script_id),
        ).fetchone()
        if row is not None and row["created_by_user_id"]:
            return str(row["created_by_user_id"]).strip()
        return None

    def save_draft(
        self,
        draft: DistilledScriptVersion,
        write_immutable_fn: Callable[[DistilledScriptVersion], tuple[str, str]],
    ) -> DistilledScriptVersion:
        with self.lock:
            next_ver = self._allocate_next_version_locked(draft.tenant_id, draft.script_id)
            assigned = DistilledScriptVersion(
                **{
                    **draft.__dict__,
                    "version": next_ver,
                    "status": "DRAFT",
                    "occurrence_count": 1,
                }
            )
            rel, file_sha = write_immutable_fn(assigned)
            self._insert_version_row_locked(assigned, rel, file_sha)
            self.conn.commit()
            return assigned

    def save_or_deduplicate_proposal(
        self,
        proposal: DistilledScriptVersion,
        write_immutable_fn: Callable[[DistilledScriptVersion], tuple[str, str]],
        verify_row_fn: Callable[[Mapping[str, Any]], DistilledScriptVersion],
    ) -> tuple[DistilledScriptVersion, DistilledScriptVersion | None, bool]:
        with self.lock:
            existing = self.conn.execute(
                """
                SELECT * FROM script_versions
                WHERE tenant_id = ? AND script_id = ? AND parent_version = ? AND status = 'PROPOSAL_PENDING'
                """,
                (proposal.tenant_id, proposal.script_id, proposal.parent_version),
            ).fetchone()

            now_iso = proposal.updated_at_iso or datetime.now(UTC).isoformat()
            if existing is not None:
                existing_ver_obj = verify_row_fn(dict(existing))
                if existing["content_sha256"] == proposal.content_sha256:
                    new_count = int(existing["occurrence_count"]) + 1
                    self.conn.execute(
                        """
                        UPDATE script_versions
                        SET occurrence_count = ?, last_seen_task_id = ?, updated_at_iso = ?
                        WHERE id = ?
                        """,
                        (new_count, proposal.last_seen_task_id, now_iso, existing["id"]),
                    )
                    self.conn.commit()
                    updated_row = self.conn.execute(
                        "SELECT * FROM script_versions WHERE id = ?",
                        (existing["id"],),
                    ).fetchone()
                    return verify_row_fn(dict(updated_row)), None, True

                inherited_count = int(existing["occurrence_count"]) + 1
                self.conn.execute(
                    "UPDATE script_versions SET status = 'REJECTED', updated_at_iso = ? WHERE id = ?",
                    (now_iso, existing["id"]),
                )
                next_ver = self._allocate_next_version_locked(proposal.tenant_id, proposal.script_id)
                owner_id = self._resolve_inherited_owner_locked(
                    proposal.tenant_id, proposal.script_id, proposal.created_by_user_id
                )
                new_prop = DistilledScriptVersion(
                    **{
                        **proposal.__dict__,
                        "version": next_ver,
                        "status": "PROPOSAL_PENDING",
                        "occurrence_count": inherited_count,
                        "created_by_user_id": owner_id,
                    }
                )
                rel, file_sha = write_immutable_fn(new_prop)
                self._insert_version_row_locked(new_prop, rel, file_sha)
                self.conn.commit()
                superseded = DistilledScriptVersion(
                    **{**existing_ver_obj.__dict__, "status": "REJECTED", "updated_at_iso": now_iso}
                )
                return new_prop, superseded, False

            next_ver = self._allocate_next_version_locked(proposal.tenant_id, proposal.script_id)
            owner_id = self._resolve_inherited_owner_locked(
                proposal.tenant_id, proposal.script_id, proposal.created_by_user_id
            )
            new_prop = DistilledScriptVersion(
                **{
                    **proposal.__dict__,
                    "version": next_ver,
                    "status": "PROPOSAL_PENDING",
                    "occurrence_count": 1,
                    "created_by_user_id": owner_id,
                }
            )
            rel, file_sha = write_immutable_fn(new_prop)
            self._insert_version_row_locked(new_prop, rel, file_sha)
            self.conn.commit()
            return new_prop, None, False

    def fetch_version_rows(self, script_id: str, version: int) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM script_versions WHERE script_id = ? AND version = ?",
                (script_id, version),
            ).fetchall()
        return [dict(r) for r in rows]

    def fetch_published_rows(self, script_id: str) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM script_versions WHERE script_id = ? AND status = 'PUBLISHED' AND archived = 0",
                (script_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def fetch_script_tenant_rows(self, script_id: str) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT tenant_id FROM script_versions WHERE script_id = ?",
                (script_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def list_pending_proposal_versions(self, tenant_id: str, script_id: str) -> list[int]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT version FROM script_versions WHERE tenant_id = ? AND script_id = ? AND status = 'PROPOSAL_PENDING' ORDER BY version",
                (tenant_id, script_id),
            ).fetchall()
        return [int(r["version"]) for r in rows]

    def get_active_published_meta(self, tenant_id: str, script_id: str) -> tuple[int, str] | None:
        with self.lock:
            row = self.conn.execute(
                "SELECT version, content_sha256 FROM script_versions WHERE tenant_id = ? AND script_id = ? AND status = 'PUBLISHED' AND archived = 0",
                (tenant_id, script_id),
            ).fetchone()
        if row is None:
            return None
        return int(row["version"]), str(row["content_sha256"])

    def apply_publish_transition(
        self, tenant_id: str, script_id: str, version: int, now_dt: datetime
    ) -> tuple[int | None, list[int]]:
        now_iso = now_dt.astimezone(UTC).isoformat()
        with self.lock:
            prev_pub = self.conn.execute(
                "SELECT version FROM script_versions WHERE tenant_id = ? AND script_id = ? AND status = 'PUBLISHED'",
                (tenant_id, script_id),
            ).fetchone()
            prev_ver = int(prev_pub["version"]) if prev_pub is not None else None
            pending_rows = self.conn.execute(
                """
                SELECT version FROM script_versions
                WHERE tenant_id = ? AND script_id = ? AND status = 'PROPOSAL_PENDING' AND version != ?
                """,
                (tenant_id, script_id, version),
            ).fetchall()
            swept = [int(r["version"]) for r in pending_rows]

            self.conn.execute(
                "UPDATE script_versions SET status = 'SUPERSEDED', updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND status = 'PUBLISHED'",
                (now_iso, tenant_id, script_id),
            )
            self.conn.execute(
                """
                UPDATE script_versions SET status = 'REJECTED', updated_at_iso = ?
                WHERE tenant_id = ? AND script_id = ? AND status = 'PROPOSAL_PENDING' AND version != ?
                """,
                (now_iso, tenant_id, script_id, version),
            )
            self.conn.execute(
                "UPDATE script_versions SET status = 'PUBLISHED', updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND version = ?",
                (now_iso, tenant_id, script_id, version),
            )
            self.conn.commit()
        return prev_ver, swept

    def apply_reject_transition(self, tenant_id: str, script_id: str, version: int, now_dt: datetime) -> None:
        now_iso = now_dt.astimezone(UTC).isoformat()
        with self.lock:
            self.conn.execute(
                "UPDATE script_versions SET status = 'REJECTED', updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND version = ?",
                (now_iso, tenant_id, script_id, version),
            )
            self.conn.commit()

    def apply_rollback_transition(
        self, tenant_id: str, script_id: str, to_version: int, now_dt: datetime
    ) -> tuple[int | None, list[int]]:
        now_iso = now_dt.astimezone(UTC).isoformat()
        with self.lock:
            prev_pub = self.conn.execute(
                "SELECT version FROM script_versions WHERE tenant_id = ? AND script_id = ? AND status = 'PUBLISHED'",
                (tenant_id, script_id),
            ).fetchone()
            prev_ver = int(prev_pub["version"]) if prev_pub is not None else None
            pending_rows = self.conn.execute(
                """
                SELECT version FROM script_versions
                WHERE tenant_id = ? AND script_id = ? AND status = 'PROPOSAL_PENDING' AND version != ?
                """,
                (tenant_id, script_id, to_version),
            ).fetchall()
            swept = [int(r["version"]) for r in pending_rows]

            self.conn.execute(
                "UPDATE script_versions SET status = 'ROLLED_BACK', updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND status = 'PUBLISHED'",
                (now_iso, tenant_id, script_id),
            )
            self.conn.execute(
                """
                UPDATE script_versions SET status = 'REJECTED', updated_at_iso = ?
                WHERE tenant_id = ? AND script_id = ? AND status = 'PROPOSAL_PENDING' AND version != ?
                """,
                (now_iso, tenant_id, script_id, to_version),
            )
            self.conn.execute(
                "UPDATE script_versions SET status = 'PUBLISHED', updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND version = ?",
                (now_iso, tenant_id, script_id, to_version),
            )
            self.conn.commit()
        return prev_ver, swept

    def list_script_rows(
        self, tenant_id: str, profile_id: str | None, include_archived: bool = False
    ) -> list[dict[str, Any]]:
        arch_clause = "" if include_archived else " AND archived = 0"
        with self.lock:
            if profile_id is not None:
                rows = self.conn.execute(
                    f"""
                    SELECT * FROM script_versions
                    WHERE tenant_id = ? AND profile_id = ?{arch_clause}
                    ORDER BY script_id ASC, version ASC
                    """,
                    (tenant_id, profile_id),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    f"""
                    SELECT * FROM script_versions
                    WHERE tenant_id = ?{arch_clause}
                    ORDER BY script_id ASC, version ASC
                    """,
                    (tenant_id,),
                ).fetchall()
        return [dict(r) for r in rows]

    def list_script_versions_rows(self, script_id: str) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM script_versions WHERE script_id = ? ORDER BY version ASC",
                (script_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def is_script_archived(self, tenant_id: str, script_id: str) -> bool:
        with self.lock:
            row = self.conn.execute(
                "SELECT 1 FROM script_versions WHERE tenant_id = ? AND script_id = ? AND archived != 0 LIMIT 1",
                (tenant_id, script_id),
            ).fetchone()
        return row is not None

    def rename_script(self, tenant_id: str, script_id: str, new_name: str, now_dt: datetime) -> str:
        now_iso = now_dt.astimezone(UTC).isoformat()
        with self.lock:
            row = self.conn.execute(
                "SELECT name FROM script_versions WHERE tenant_id = ? AND script_id = ? ORDER BY version DESC LIMIT 1",
                (tenant_id, script_id),
            ).fetchone()
            prev_name = str(row["name"]) if row is not None else ""
            self.conn.execute(
                "UPDATE script_versions SET name = ?, updated_at_iso = ? WHERE tenant_id = ? AND script_id = ?",
                (new_name, now_iso, tenant_id, script_id),
            )
            self.conn.commit()
        return prev_name

    def archive_script(self, tenant_id: str, script_id: str, now_dt: datetime) -> bool:
        now_iso = now_dt.astimezone(UTC).isoformat()
        with self.lock:
            cur = self.conn.execute(
                "UPDATE script_versions SET archived = 1, updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND archived = 0",
                (now_iso, tenant_id, script_id),
            )
            self.conn.commit()
        return int(cur.rowcount or 0) > 0

    def reconcile_script_states(
        self,
        ordered_items: list[tuple[tuple[str, str, int], ScriptVersionStatus]],
        latest_ts: dict[tuple[str, str, int], str],
        renamed: Mapping[tuple[str, str], tuple[str, str]] | None = None,
        archived: Mapping[tuple[str, str], str] | None = None,
    ) -> int:
        fixed = 0
        with self.lock:
            for (tid, sid, ver), target_status in ordered_items:
                row = self.conn.execute(
                    "SELECT id, status FROM script_versions WHERE tenant_id = ? AND script_id = ? AND version = ?",
                    (tid, sid, ver),
                ).fetchone()
                if row is None or row["status"] == target_status:
                    continue
                ts = latest_ts.get((tid, sid, ver)) or datetime.now(UTC).isoformat()
                if target_status == "PUBLISHED":
                    self.conn.execute(
                        "UPDATE script_versions SET status = 'SUPERSEDED', updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND status = 'PUBLISHED'",
                        (ts, tid, sid),
                    )
                self.conn.execute(
                    "UPDATE script_versions SET status = ?, updated_at_iso = ? WHERE id = ?",
                    (target_status, ts, row["id"]),
                )
                fixed += 1
            for (tid, sid), (target_name, ts_raw) in (renamed or {}).items():
                ts = ts_raw or datetime.now(UTC).isoformat()
                cur = self.conn.execute(
                    "UPDATE script_versions SET name = ?, updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND name != ?",
                    (target_name, ts, tid, sid, target_name),
                )
                if int(cur.rowcount or 0) > 0:
                    fixed += 1
            for (tid, sid), ts_raw in (archived or {}).items():
                ts = ts_raw or datetime.now(UTC).isoformat()
                cur = self.conn.execute(
                    "UPDATE script_versions SET archived = 1, updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND archived = 0",
                    (ts, tid, sid),
                )
                if int(cur.rowcount or 0) > 0:
                    fixed += 1
            if fixed > 0:
                self.conn.commit()
        return fixed

    def count_replay_source_traces(
        self,
        tenant_id: str,
        from_dt: datetime,
        to_dt: datetime,
        allowed_task_ids: set[str] | None = None,
    ) -> int:
        from_utc = _parse_utc_dt(from_dt)
        to_utc = _parse_utc_dt(to_dt)
        with self.lock:
            rows = self.conn.execute(
                """
                SELECT task_id, created_at_iso FROM task_source_traces
                WHERE tenant_id = ?
                  AND origin_script_id IS NOT NULL
                  AND TRIM(origin_script_id) != ''
                """,
                (tenant_id,),
            ).fetchall()
        count = 0
        for row in rows:
            if allowed_task_ids is not None and str(row["task_id"]) not in allowed_task_ids:
                continue
            try:
                dt = _parse_utc_dt(row["created_at_iso"])
            except Exception:
                continue
            if from_utc <= dt < to_utc:
                count += 1
        return count

    def backfill_script_owners_from_tasks(self, task_owner_map: Mapping[str, str]) -> int:
        if not task_owner_map:
            return 0
        updated = 0
        with self.lock:
            rows = self.conn.execute(
                """
                SELECT id, source_task_id FROM script_versions
                WHERE created_by_user_id IS NULL OR TRIM(created_by_user_id) = ''
                """
            ).fetchall()
            for r in rows:
                owner = str(task_owner_map.get(str(r["source_task_id"])) or "").strip()
                if not owner:
                    continue
                self.conn.execute(
                    "UPDATE script_versions SET created_by_user_id = ? WHERE id = ?",
                    (owner, int(r["id"])),
                )
                updated += 1
            if updated > 0:
                self.conn.commit()
        return updated


class PostgresScriptBackend:
    """PostgreSQL 16 双后端实现（scripts schema + IDENTITY + ON CONFLICT + 部分唯一索引）。"""

    def __init__(self, *, database_url: str, settings: AppSettings | None = None) -> None:
        self.lock = threading.Lock()
        self.engine: Engine = create_db_engine(database_url=database_url, settings=settings)
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        ensure_schema_exists(self.engine, "scripts")
        with self.lock, self.engine.begin() as conn:
            conn.execute(
                text(
                    """
                    CREATE TABLE IF NOT EXISTS scripts.task_source_traces (
                        task_id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        profile_id TEXT NOT NULL,
                        credential_id TEXT,
                        origin_script_id TEXT,
                        origin_script_version INTEGER,
                        has_replay_steps BOOLEAN NOT NULL,
                        status TEXT NOT NULL,
                        security_reason TEXT NOT NULL,
                        amount_columns_json TEXT NOT NULL,
                        quantity_columns_json TEXT NOT NULL,
                        expected_fields_json TEXT NOT NULL,
                        attachments_meta_json TEXT NOT NULL,
                        trace_json TEXT NOT NULL,
                        created_at_iso TIMESTAMPTZ NOT NULL
                    )
                    """
                )
            )
            conn.execute(
                text(
                    """
                    CREATE INDEX IF NOT EXISTS idx_source_traces_tenant_created
                        ON scripts.task_source_traces(tenant_id, created_at_iso)
                    """
                )
            )
            conn.execute(
                text(
                    """
                    CREATE TABLE IF NOT EXISTS scripts.script_versions (
                        id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        script_id TEXT NOT NULL,
                        name TEXT NOT NULL,
                        profile_id TEXT NOT NULL,
                        version INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        parent_version INTEGER,
                        source_task_id TEXT NOT NULL,
                        last_seen_task_id TEXT NOT NULL,
                        occurrence_count INTEGER NOT NULL DEFAULT 1,
                        allow_business_vault_fields BOOLEAN NOT NULL DEFAULT FALSE,
                        content_sha256 TEXT NOT NULL,
                        file_sha256 TEXT NOT NULL,
                        file_rel_path TEXT NOT NULL,
                        created_by_user_id TEXT,
                        archived BOOLEAN NOT NULL DEFAULT FALSE,
                        created_at_iso TIMESTAMPTZ NOT NULL,
                        updated_at_iso TIMESTAMPTZ NOT NULL,
                        UNIQUE(tenant_id, script_id, version)
                    )
                    """
                )
            )
            conn.execute(
                text(
                    "ALTER TABLE scripts.script_versions ADD COLUMN IF NOT EXISTS created_by_user_id TEXT"
                )
            )
            conn.execute(
                text(
                    "ALTER TABLE scripts.script_versions ADD COLUMN IF NOT EXISTS archived BOOLEAN NOT NULL DEFAULT FALSE"
                )
            )
            conn.execute(
                text(
                    """
                    CREATE UNIQUE INDEX IF NOT EXISTS uq_one_published_version
                        ON scripts.script_versions(tenant_id, script_id)
                        WHERE status = 'PUBLISHED'
                    """
                )
            )
            conn.execute(
                text(
                    """
                    CREATE UNIQUE INDEX IF NOT EXISTS uq_one_pending_proposal
                        ON scripts.script_versions(tenant_id, script_id, parent_version)
                        WHERE status = 'PROPOSAL_PENDING'
                    """
                )
            )

    def close(self) -> None:
        self.engine.dispose()

    def save_task_source_trace(self, rec: TaskSourceTraceRecord, expected_json: str, trace_json: str) -> None:
        with self.lock, self.engine.begin() as conn:
            conn.execute(
                text(
                    """
                    INSERT INTO scripts.task_source_traces (
                        task_id, tenant_id, profile_id, credential_id,
                        origin_script_id, origin_script_version, has_replay_steps,
                        status, security_reason, amount_columns_json, quantity_columns_json,
                        expected_fields_json, attachments_meta_json, trace_json, created_at_iso
                    ) VALUES (
                        :task_id, :tenant_id, :profile_id, :credential_id,
                        :origin_script_id, :origin_script_version, :has_replay_steps,
                        :status, :security_reason, :amount_columns_json, :quantity_columns_json,
                        :expected_fields_json, :attachments_meta_json, :trace_json, :created_at_iso
                    )
                    ON CONFLICT (task_id) DO UPDATE SET
                        tenant_id = EXCLUDED.tenant_id,
                        profile_id = EXCLUDED.profile_id,
                        credential_id = EXCLUDED.credential_id,
                        origin_script_id = EXCLUDED.origin_script_id,
                        origin_script_version = EXCLUDED.origin_script_version,
                        has_replay_steps = EXCLUDED.has_replay_steps,
                        status = EXCLUDED.status,
                        security_reason = EXCLUDED.security_reason,
                        amount_columns_json = EXCLUDED.amount_columns_json,
                        quantity_columns_json = EXCLUDED.quantity_columns_json,
                        expected_fields_json = EXCLUDED.expected_fields_json,
                        attachments_meta_json = EXCLUDED.attachments_meta_json,
                        trace_json = EXCLUDED.trace_json,
                        created_at_iso = EXCLUDED.created_at_iso
                    """
                ),
                {
                    "task_id": rec.task_id,
                    "tenant_id": rec.tenant_id,
                    "profile_id": rec.profile_id,
                    "credential_id": rec.credential_id,
                    "origin_script_id": rec.origin_script_id,
                    "origin_script_version": rec.origin_script_version,
                    "has_replay_steps": bool(rec.has_replay_steps),
                    "status": rec.status,
                    "security_reason": rec.security_reason,
                    "amount_columns_json": json.dumps(list(rec.amount_columns), ensure_ascii=False),
                    "quantity_columns_json": json.dumps(list(rec.quantity_columns), ensure_ascii=False),
                    "expected_fields_json": expected_json,
                    "attachments_meta_json": json.dumps(list(rec.attachments_meta), ensure_ascii=False),
                    "trace_json": trace_json,
                    "created_at_iso": _parse_utc_dt(rec.created_at_iso),
                },
            )

    def get_task_source_trace_row(self, task_id: str) -> dict[str, Any] | None:
        with self.lock, self.engine.connect() as conn:
            row = conn.execute(
                text("SELECT * FROM scripts.task_source_traces WHERE task_id = :task_id"),
                {"task_id": task_id},
            ).mappings().fetchone()
        return _norm_row_mapping(row) if row is not None else None

    def prune_expired_source_traces(self, ttl_days: int, now_dt: datetime) -> int:
        cutoff = now_dt - timedelta(days=ttl_days)
        with self.lock, self.engine.begin() as conn:
            res = conn.execute(
                text("DELETE FROM scripts.task_source_traces WHERE created_at_iso <= :cutoff"),
                {"cutoff": cutoff},
            )
            return int(res.rowcount or 0)

    def _allocate_next_version_conn(self, conn: Any, tenant_id: str, script_id: str) -> int:
        row = conn.execute(
            text(
                "SELECT COALESCE(MAX(version), 0) AS max_ver FROM scripts.script_versions WHERE tenant_id = :tid AND script_id = :sid"
            ),
            {"tid": tenant_id, "sid": script_id},
        ).mappings().fetchone()
        return int(row["max_ver"]) + 1

    def _insert_version_row_conn(
        self, conn: Any, script: DistilledScriptVersion, rel_path: str, file_sha256: str
    ) -> None:
        conn.execute(
            text(
                """
                INSERT INTO scripts.script_versions (
                    tenant_id, script_id, name, profile_id, version, status, parent_version,
                    source_task_id, last_seen_task_id, occurrence_count,
                    allow_business_vault_fields, content_sha256, file_sha256, file_rel_path,
                    created_by_user_id, created_at_iso, updated_at_iso
                ) VALUES (
                    :tenant_id, :script_id, :name, :profile_id, :version, :status, :parent_version,
                    :source_task_id, :last_seen_task_id, :occurrence_count,
                    :allow_business_vault_fields, :content_sha256, :file_sha256, :file_rel_path,
                    :created_by_user_id, :created_at_iso, :updated_at_iso
                )
                """
            ),
            {
                "tenant_id": script.tenant_id,
                "script_id": script.script_id,
                "name": script.name,
                "profile_id": script.profile_id,
                "version": script.version,
                "status": script.status,
                "parent_version": script.parent_version,
                "source_task_id": script.source_task_id,
                "last_seen_task_id": script.last_seen_task_id,
                "occurrence_count": script.occurrence_count,
                "allow_business_vault_fields": bool(script.allow_business_vault_fields),
                "content_sha256": script.content_sha256,
                "file_sha256": file_sha256,
                "file_rel_path": rel_path,
                "created_by_user_id": script.created_by_user_id,
                "created_at_iso": _parse_utc_dt(script.created_at_iso),
                "updated_at_iso": _parse_utc_dt(script.updated_at_iso),
            },
        )

    def _resolve_inherited_owner_conn(
        self, conn: Any, tenant_id: str, script_id: str, candidate: str | None
    ) -> str | None:
        if candidate and candidate.strip():
            return candidate.strip()
        row = conn.execute(
            text(
                """
                SELECT created_by_user_id FROM scripts.script_versions
                WHERE tenant_id = :tid AND script_id = :sid
                  AND created_by_user_id IS NOT NULL AND BTRIM(created_by_user_id) != ''
                ORDER BY version ASC LIMIT 1
                """
            ),
            {"tid": tenant_id, "sid": script_id},
        ).mappings().fetchone()
        if row is not None and row["created_by_user_id"]:
            return str(row["created_by_user_id"]).strip()
        return None

    def save_draft(
        self,
        draft: DistilledScriptVersion,
        write_immutable_fn: Callable[[DistilledScriptVersion], tuple[str, str]],
    ) -> DistilledScriptVersion:
        with self.lock, self.engine.begin() as conn:
            next_ver = self._allocate_next_version_conn(conn, draft.tenant_id, draft.script_id)
            assigned = DistilledScriptVersion(
                **{
                    **draft.__dict__,
                    "version": next_ver,
                    "status": "DRAFT",
                    "occurrence_count": 1,
                }
            )
            rel, file_sha = write_immutable_fn(assigned)
            self._insert_version_row_conn(conn, assigned, rel, file_sha)
            return assigned

    def save_or_deduplicate_proposal(
        self,
        proposal: DistilledScriptVersion,
        write_immutable_fn: Callable[[DistilledScriptVersion], tuple[str, str]],
        verify_row_fn: Callable[[Mapping[str, Any]], DistilledScriptVersion],
    ) -> tuple[DistilledScriptVersion, DistilledScriptVersion | None, bool]:
        with self.lock, self.engine.begin() as conn:
            existing = conn.execute(
                text(
                    """
                    SELECT * FROM scripts.script_versions
                    WHERE tenant_id = :tid AND script_id = :sid
                      AND parent_version = :pv AND status = 'PROPOSAL_PENDING'
                    """
                ),
                {"tid": proposal.tenant_id, "sid": proposal.script_id, "pv": proposal.parent_version},
            ).mappings().fetchone()

            now_dt = _parse_utc_dt(proposal.updated_at_iso or datetime.now(UTC))
            now_iso = now_dt.isoformat()
            if existing is not None:
                existing_ver_obj = verify_row_fn(_norm_row_mapping(existing))
                if existing["content_sha256"] == proposal.content_sha256:
                    new_count = int(existing["occurrence_count"]) + 1
                    conn.execute(
                        text(
                            """
                            UPDATE scripts.script_versions
                            SET occurrence_count = :cnt, last_seen_task_id = :last_tid, updated_at_iso = :ts
                            WHERE id = :row_id
                            """
                        ),
                        {
                            "cnt": new_count,
                            "last_tid": proposal.last_seen_task_id,
                            "ts": now_dt,
                            "row_id": existing["id"],
                        },
                    )
                    updated_row = conn.execute(
                        text("SELECT * FROM scripts.script_versions WHERE id = :row_id"),
                        {"row_id": existing["id"]},
                    ).mappings().fetchone()
                    assert updated_row is not None
                    return verify_row_fn(_norm_row_mapping(updated_row)), None, True

                inherited_count = int(existing["occurrence_count"]) + 1
                conn.execute(
                    text("UPDATE scripts.script_versions SET status = 'REJECTED', updated_at_iso = :ts WHERE id = :row_id"),
                    {"ts": now_dt, "row_id": existing["id"]},
                )
                next_ver = self._allocate_next_version_conn(conn, proposal.tenant_id, proposal.script_id)
                owner_id = self._resolve_inherited_owner_conn(
                    conn, proposal.tenant_id, proposal.script_id, proposal.created_by_user_id
                )
                new_prop = DistilledScriptVersion(
                    **{
                        **proposal.__dict__,
                        "version": next_ver,
                        "status": "PROPOSAL_PENDING",
                        "occurrence_count": inherited_count,
                        "created_by_user_id": owner_id,
                    }
                )
                rel, file_sha = write_immutable_fn(new_prop)
                self._insert_version_row_conn(conn, new_prop, rel, file_sha)
                superseded = DistilledScriptVersion(
                    **{**existing_ver_obj.__dict__, "status": "REJECTED", "updated_at_iso": now_iso}
                )
                return new_prop, superseded, False

            next_ver = self._allocate_next_version_conn(conn, proposal.tenant_id, proposal.script_id)
            owner_id = self._resolve_inherited_owner_conn(
                conn, proposal.tenant_id, proposal.script_id, proposal.created_by_user_id
            )
            new_prop = DistilledScriptVersion(
                **{
                    **proposal.__dict__,
                    "version": next_ver,
                    "status": "PROPOSAL_PENDING",
                    "occurrence_count": 1,
                    "created_by_user_id": owner_id,
                }
            )
            rel, file_sha = write_immutable_fn(new_prop)
            self._insert_version_row_conn(conn, new_prop, rel, file_sha)
            return new_prop, None, False

    def fetch_version_rows(self, script_id: str, version: int) -> list[dict[str, Any]]:
        with self.lock, self.engine.connect() as conn:
            rows = conn.execute(
                text("SELECT * FROM scripts.script_versions WHERE script_id = :sid AND version = :ver"),
                {"sid": script_id, "ver": version},
            ).mappings().fetchall()
        return [_norm_row_mapping(r) for r in rows]

    def fetch_published_rows(self, script_id: str) -> list[dict[str, Any]]:
        with self.lock, self.engine.connect() as conn:
            rows = conn.execute(
                text("SELECT * FROM scripts.script_versions WHERE script_id = :sid AND status = 'PUBLISHED' AND archived = FALSE"),
                {"sid": script_id},
            ).mappings().fetchall()
        return [_norm_row_mapping(r) for r in rows]

    def fetch_script_tenant_rows(self, script_id: str) -> list[dict[str, Any]]:
        with self.lock, self.engine.connect() as conn:
            rows = conn.execute(
                text("SELECT tenant_id FROM scripts.script_versions WHERE script_id = :sid"),
                {"sid": script_id},
            ).mappings().fetchall()
        return [dict(r) for r in rows]

    def list_pending_proposal_versions(self, tenant_id: str, script_id: str) -> list[int]:
        with self.lock, self.engine.connect() as conn:
            rows = conn.execute(
                text(
                    """
                    SELECT version FROM scripts.script_versions
                    WHERE tenant_id = :tid AND script_id = :sid AND status = 'PROPOSAL_PENDING'
                    ORDER BY version
                    """
                ),
                {"tid": tenant_id, "sid": script_id},
            ).mappings().fetchall()
        return [int(r["version"]) for r in rows]

    def get_active_published_meta(self, tenant_id: str, script_id: str) -> tuple[int, str] | None:
        with self.lock, self.engine.connect() as conn:
            row = conn.execute(
                text(
                    """
                    SELECT version, content_sha256 FROM scripts.script_versions
                    WHERE tenant_id = :tid AND script_id = :sid AND status = 'PUBLISHED' AND archived = FALSE
                    """
                ),
                {"tid": tenant_id, "sid": script_id},
            ).mappings().fetchone()
        if row is None:
            return None
        return int(row["version"]), str(row["content_sha256"])

    def apply_publish_transition(
        self, tenant_id: str, script_id: str, version: int, now_dt: datetime
    ) -> tuple[int | None, list[int]]:
        eff_dt = _parse_utc_dt(now_dt)
        with self.lock, self.engine.begin() as conn:
            prev_pub = conn.execute(
                text(
                    "SELECT version FROM scripts.script_versions WHERE tenant_id = :tid AND script_id = :sid AND status = 'PUBLISHED'"
                ),
                {"tid": tenant_id, "sid": script_id},
            ).mappings().fetchone()
            prev_ver = int(prev_pub["version"]) if prev_pub is not None else None
            pending_rows = conn.execute(
                text(
                    """
                    SELECT version FROM scripts.script_versions
                    WHERE tenant_id = :tid AND script_id = :sid AND status = 'PROPOSAL_PENDING' AND version != :ver
                    """
                ),
                {"tid": tenant_id, "sid": script_id, "ver": version},
            ).mappings().fetchall()
            swept = [int(r["version"]) for r in pending_rows]

            conn.execute(
                text(
                    """
                    UPDATE scripts.script_versions SET status = 'SUPERSEDED', updated_at_iso = :ts
                    WHERE tenant_id = :tid AND script_id = :sid AND status = 'PUBLISHED'
                    """
                ),
                {"ts": eff_dt, "tid": tenant_id, "sid": script_id},
            )
            conn.execute(
                text(
                    """
                    UPDATE scripts.script_versions SET status = 'REJECTED', updated_at_iso = :ts
                    WHERE tenant_id = :tid AND script_id = :sid AND status = 'PROPOSAL_PENDING' AND version != :ver
                    """
                ),
                {"ts": eff_dt, "tid": tenant_id, "sid": script_id, "ver": version},
            )
            conn.execute(
                text(
                    """
                    UPDATE scripts.script_versions SET status = 'PUBLISHED', updated_at_iso = :ts
                    WHERE tenant_id = :tid AND script_id = :sid AND version = :ver
                    """
                ),
                {"ts": eff_dt, "tid": tenant_id, "sid": script_id, "ver": version},
            )
        return prev_ver, swept

    def apply_reject_transition(self, tenant_id: str, script_id: str, version: int, now_dt: datetime) -> None:
        eff_dt = _parse_utc_dt(now_dt)
        with self.lock, self.engine.begin() as conn:
            conn.execute(
                text(
                    """
                    UPDATE scripts.script_versions SET status = 'REJECTED', updated_at_iso = :ts
                    WHERE tenant_id = :tid AND script_id = :sid AND version = :ver
                    """
                ),
                {"ts": eff_dt, "tid": tenant_id, "sid": script_id, "ver": version},
            )

    def apply_rollback_transition(
        self, tenant_id: str, script_id: str, to_version: int, now_dt: datetime
    ) -> tuple[int | None, list[int]]:
        eff_dt = _parse_utc_dt(now_dt)
        with self.lock, self.engine.begin() as conn:
            prev_pub = conn.execute(
                text(
                    "SELECT version FROM scripts.script_versions WHERE tenant_id = :tid AND script_id = :sid AND status = 'PUBLISHED'"
                ),
                {"tid": tenant_id, "sid": script_id},
            ).mappings().fetchone()
            prev_ver = int(prev_pub["version"]) if prev_pub is not None else None
            pending_rows = conn.execute(
                text(
                    """
                    SELECT version FROM scripts.script_versions
                    WHERE tenant_id = :tid AND script_id = :sid AND status = 'PROPOSAL_PENDING' AND version != :ver
                    """
                ),
                {"tid": tenant_id, "sid": script_id, "ver": to_version},
            ).mappings().fetchall()
            swept = [int(r["version"]) for r in pending_rows]

            conn.execute(
                text(
                    """
                    UPDATE scripts.script_versions SET status = 'ROLLED_BACK', updated_at_iso = :ts
                    WHERE tenant_id = :tid AND script_id = :sid AND status = 'PUBLISHED'
                    """
                ),
                {"ts": eff_dt, "tid": tenant_id, "sid": script_id},
            )
            conn.execute(
                text(
                    """
                    UPDATE scripts.script_versions SET status = 'REJECTED', updated_at_iso = :ts
                    WHERE tenant_id = :tid AND script_id = :sid AND status = 'PROPOSAL_PENDING' AND version != :ver
                    """
                ),
                {"ts": eff_dt, "tid": tenant_id, "sid": script_id, "ver": to_version},
            )
            conn.execute(
                text(
                    """
                    UPDATE scripts.script_versions SET status = 'PUBLISHED', updated_at_iso = :ts
                    WHERE tenant_id = :tid AND script_id = :sid AND version = :ver
                    """
                ),
                {"ts": eff_dt, "tid": tenant_id, "sid": script_id, "ver": to_version},
            )
        return prev_ver, swept

    def list_script_rows(
        self, tenant_id: str, profile_id: str | None, include_archived: bool = False
    ) -> list[dict[str, Any]]:
        arch_clause = "" if include_archived else " AND archived = FALSE"
        with self.lock, self.engine.connect() as conn:
            if profile_id is not None:
                rows = conn.execute(
                    text(
                        f"""
                        SELECT * FROM scripts.script_versions
                        WHERE tenant_id = :tid AND profile_id = :pid{arch_clause}
                        ORDER BY script_id ASC, version ASC
                        """
                    ),
                    {"tid": tenant_id, "pid": profile_id},
                ).mappings().fetchall()
            else:
                rows = conn.execute(
                    text(
                        f"""
                        SELECT * FROM scripts.script_versions
                        WHERE tenant_id = :tid{arch_clause}
                        ORDER BY script_id ASC, version ASC
                        """
                    ),
                    {"tid": tenant_id},
                ).mappings().fetchall()
        return [_norm_row_mapping(r) for r in rows]

    def list_script_versions_rows(self, script_id: str) -> list[dict[str, Any]]:
        with self.lock, self.engine.connect() as conn:
            rows = conn.execute(
                text("SELECT * FROM scripts.script_versions WHERE script_id = :sid ORDER BY version ASC"),
                {"sid": script_id},
            ).mappings().fetchall()
        return [_norm_row_mapping(r) for r in rows]

    def is_script_archived(self, tenant_id: str, script_id: str) -> bool:
        with self.lock, self.engine.connect() as conn:
            row = conn.execute(
                text(
                    "SELECT 1 FROM scripts.script_versions WHERE tenant_id = :tid AND script_id = :sid AND archived = TRUE LIMIT 1"
                ),
                {"tid": tenant_id, "sid": script_id},
            ).fetchone()
        return row is not None

    def rename_script(self, tenant_id: str, script_id: str, new_name: str, now_dt: datetime) -> str:
        eff_dt = _parse_utc_dt(now_dt)
        with self.lock, self.engine.begin() as conn:
            row = conn.execute(
                text(
                    "SELECT name FROM scripts.script_versions WHERE tenant_id = :tid AND script_id = :sid ORDER BY version DESC LIMIT 1"
                ),
                {"tid": tenant_id, "sid": script_id},
            ).mappings().fetchone()
            prev_name = str(row["name"]) if row is not None else ""
            conn.execute(
                text(
                    "UPDATE scripts.script_versions SET name = :nm, updated_at_iso = :ts WHERE tenant_id = :tid AND script_id = :sid"
                ),
                {"nm": new_name, "ts": eff_dt, "tid": tenant_id, "sid": script_id},
            )
        return prev_name

    def archive_script(self, tenant_id: str, script_id: str, now_dt: datetime) -> bool:
        eff_dt = _parse_utc_dt(now_dt)
        with self.lock, self.engine.begin() as conn:
            res = conn.execute(
                text(
                    "UPDATE scripts.script_versions SET archived = TRUE, updated_at_iso = :ts WHERE tenant_id = :tid AND script_id = :sid AND archived = FALSE"
                ),
                {"ts": eff_dt, "tid": tenant_id, "sid": script_id},
            )
        return int(res.rowcount or 0) > 0

    def reconcile_script_states(
        self,
        ordered_items: list[tuple[tuple[str, str, int], ScriptVersionStatus]],
        latest_ts: dict[tuple[str, str, int], str],
        renamed: Mapping[tuple[str, str], tuple[str, str]] | None = None,
        archived: Mapping[tuple[str, str], str] | None = None,
    ) -> int:
        fixed = 0
        with self.lock, self.engine.begin() as conn:
            for (tid, sid, ver), target_status in ordered_items:
                row = conn.execute(
                    text(
                        "SELECT id, status FROM scripts.script_versions WHERE tenant_id = :tid AND script_id = :sid AND version = :ver"
                    ),
                    {"tid": tid, "sid": sid, "ver": ver},
                ).mappings().fetchone()
                if row is None or row["status"] == target_status:
                    continue
                ts_dt = _parse_utc_dt(latest_ts.get((tid, sid, ver)) or datetime.now(UTC))
                if target_status == "PUBLISHED":
                    conn.execute(
                        text(
                            "UPDATE scripts.script_versions SET status = 'SUPERSEDED', updated_at_iso = :ts WHERE tenant_id = :tid AND script_id = :sid AND status = 'PUBLISHED'"
                        ),
                        {"ts": ts_dt, "tid": tid, "sid": sid},
                    )
                conn.execute(
                    text("UPDATE scripts.script_versions SET status = :st, updated_at_iso = :ts WHERE id = :row_id"),
                    {"st": target_status, "ts": ts_dt, "row_id": row["id"]},
                )
                fixed += 1
            for (tid, sid), (target_name, ts_raw) in (renamed or {}).items():
                ts_dt = _parse_utc_dt(ts_raw or datetime.now(UTC))
                res = conn.execute(
                    text(
                        "UPDATE scripts.script_versions SET name = :nm, updated_at_iso = :ts WHERE tenant_id = :tid AND script_id = :sid AND name != :nm"
                    ),
                    {"nm": target_name, "ts": ts_dt, "tid": tid, "sid": sid},
                )
                if int(res.rowcount or 0) > 0:
                    fixed += 1
            for (tid, sid), ts_raw in (archived or {}).items():
                ts_dt = _parse_utc_dt(ts_raw or datetime.now(UTC))
                res = conn.execute(
                    text(
                        "UPDATE scripts.script_versions SET archived = TRUE, updated_at_iso = :ts WHERE tenant_id = :tid AND script_id = :sid AND archived = FALSE"
                    ),
                    {"ts": ts_dt, "tid": tid, "sid": sid},
                )
                if int(res.rowcount or 0) > 0:
                    fixed += 1
        return fixed

    def count_replay_source_traces(
        self,
        tenant_id: str,
        from_dt: datetime,
        to_dt: datetime,
        allowed_task_ids: set[str] | None = None,
    ) -> int:
        from_utc = _parse_utc_dt(from_dt)
        to_utc = _parse_utc_dt(to_dt)
        with self.lock, self.engine.connect() as conn:
            rows = conn.execute(
                text(
                    """
                    SELECT task_id FROM scripts.task_source_traces
                    WHERE tenant_id = :tid
                      AND origin_script_id IS NOT NULL
                      AND BTRIM(origin_script_id) != ''
                      AND created_at_iso >= :from_dt
                      AND created_at_iso < :to_dt
                    """
                ),
                {"tid": tenant_id, "from_dt": from_utc, "to_dt": to_utc},
            ).mappings().fetchall()
        if allowed_task_ids is None:
            return len(rows)
        return sum(1 for r in rows if str(r["task_id"]) in allowed_task_ids)

    def backfill_script_owners_from_tasks(self, task_owner_map: Mapping[str, str]) -> int:
        if not task_owner_map:
            return 0
        updated = 0
        with self.lock, self.engine.begin() as conn:
            rows = conn.execute(
                text(
                    """
                    SELECT id, source_task_id FROM scripts.script_versions
                    WHERE created_by_user_id IS NULL OR BTRIM(created_by_user_id) = ''
                    """
                )
            ).mappings().fetchall()
            for r in rows:
                owner = str(task_owner_map.get(str(r["source_task_id"])) or "").strip()
                if not owner:
                    continue
                conn.execute(
                    text("UPDATE scripts.script_versions SET created_by_user_id = :owner WHERE id = :row_id"),
                    {"owner": owner, "row_id": int(r["id"])},
                )
                updated += 1
        return updated


class DistilledScriptStore:
    """独立剧本索引库（PG16 / SQLite 双后端）+ 不可变 JSON 版本持久化（不参与跨库分布式事务）。"""

    def __init__(
        self,
        base_dir: Path | str | None = None,
        *,
        settings: AppSettings | None = None,
        database_url: str | None = None,
    ) -> None:
        cfg = settings or AppSettings.from_env()
        self.base_dir = Path(base_dir) if base_dir is not None else Path(cfg.distilled_scripts_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = (self.base_dir / "scripts.db").resolve()

        eff_url = resolve_database_url(
            database_url=database_url,
            sqlite_path=base_dir,
            settings=settings,
        )
        if eff_url and is_postgres_url(eff_url):
            pg_backend = PostgresScriptBackend(database_url=eff_url, settings=cfg)
            self._backend: ScriptStoreBackend = pg_backend
            self._lock = pg_backend.lock
            self._engine: Engine | None = pg_backend.engine
            self._conn: sqlite3.Connection | None = None
        else:
            sq_backend = SQLiteScriptBackend(self.db_path)
            self._backend = sq_backend
            self._lock = sq_backend.lock
            self._engine = None
            self._conn = sq_backend.conn

    @property
    def engine(self) -> Engine | None:
        return self._engine

    def close(self) -> None:
        self._backend.close()

    # ---------- 持久化源轨迹管理 ----------

    def save_task_source_trace(self, rec: TaskSourceTraceRecord) -> None:
        expected_json = json.dumps(
            [
                {
                    "field_key": f.field_key,
                    "label": f.label,
                    "expected_value": f.expected_value,
                    "kind": f.kind,
                }
                for f in rec.expected_fields
            ],
            ensure_ascii=False,
        )
        trace_json = json.dumps([serialize_step_trace(r) for r in rec.trace], ensure_ascii=False)
        self._backend.save_task_source_trace(rec, expected_json, trace_json)

    def get_task_source_trace(self, task_id: str, *, tenant_id: str) -> TaskSourceTraceRecord:
        row = self._backend.get_task_source_trace_row(task_id)
        if row is None:
            raise KeyError(f"任务 {task_id!r} 的源轨迹不存在或已过期清理")
        if row["tenant_id"] != tenant_id:
            raise ScriptTenantViolationError(f"跨租户读取源轨迹 {task_id!r}")
        expected = tuple(
            FieldExpectation(
                field_key=str(item["field_key"]),
                label=str(item.get("label") or item["field_key"]),
                expected_value=str(item.get("expected_value") or ""),
                kind=str(item.get("kind") or "text"),  # type: ignore[arg-type]
            )
            for item in json.loads(row["expected_fields_json"])
        )
        trace = tuple(deserialize_step_trace(item) for item in json.loads(row["trace_json"]))
        return TaskSourceTraceRecord(
            task_id=str(row["task_id"]),
            tenant_id=str(row["tenant_id"]),
            profile_id=str(row["profile_id"]),
            credential_id=str(row["credential_id"]) if row["credential_id"] is not None else None,
            origin_script_id=str(row["origin_script_id"]) if row["origin_script_id"] is not None else None,
            origin_script_version=(
                int(row["origin_script_version"]) if row["origin_script_version"] is not None else None
            ),
            has_replay_steps=bool(row["has_replay_steps"]),
            status=str(row["status"]),  # type: ignore[arg-type]
            security_reason=str(row["security_reason"]),
            amount_columns=tuple(json.loads(row["amount_columns_json"])),
            quantity_columns=tuple(json.loads(row["quantity_columns_json"])),
            expected_fields=expected,
            attachments_meta=tuple(json.loads(row["attachments_meta_json"])),
            trace=trace,
            created_at_iso=_iso_str(row["created_at_iso"]),
        )

    def prune_expired_source_traces(self, ttl_days: int, *, now: datetime | None = None) -> int:
        if ttl_days < 1:
            return 0
        now_dt = (now or datetime.now(UTC)).astimezone(UTC)
        return self._backend.prune_expired_source_traces(ttl_days, now_dt)

    # ---------- 不可变版本落盘与校验 ----------

    def _resolve_script_rel_path(self, tenant_id: str, script_id: str, version: int) -> Path:
        return Path(_safe_seg(tenant_id)) / _safe_seg(script_id) / f"v{int(version)}.json"

    def resolve_version_abs_path(self, rel_path: str) -> Path:
        base_res = self.base_dir.resolve()
        cand = (base_res / rel_path).resolve()
        if cand != base_res and base_res not in cand.parents:
            raise ValueError(f"非法剧本文件路径越界: {rel_path}")
        return cand

    def _write_immutable_file(self, script: DistilledScriptVersion) -> tuple[str, str]:
        rel = self._resolve_script_rel_path(script.tenant_id, script.script_id, script.version)
        abs_path = self.resolve_version_abs_path(rel.as_posix())
        abs_path.parent.mkdir(parents=True, exist_ok=True)
        payload_bytes = (
            json.dumps(script.to_dict(), sort_keys=True, ensure_ascii=False, indent=2) + "\n"
        ).encode("utf-8")
        abs_path.write_bytes(payload_bytes)
        return rel.as_posix(), _compute_file_sha256(payload_bytes)

    def _row_to_verified_version(self, row: Mapping[str, Any]) -> DistilledScriptVersion:
        abs_path = self.resolve_version_abs_path(str(row["file_rel_path"]))
        if not abs_path.is_file():
            raise ScriptIntegrityTamperedError(
                f"剧本版本文件缺失: {row['script_id']} v{row['version']}"
            )
        raw_bytes = abs_path.read_bytes()
        actual_file_sha = _compute_file_sha256(raw_bytes)
        if actual_file_sha != row["file_sha256"]:
            raise ScriptIntegrityTamperedError(
                f"剧本文件盘上字节被篡改: {row['script_id']} v{row['version']} (file_sha256 mismatch)"
            )
        try:
            parsed = DistilledScriptVersion.from_dict(json.loads(raw_bytes.decode("utf-8")))
        except Exception as exc:
            raise ScriptIntegrityTamperedError(
                f"剧本文件 JSON 解析损坏: {row['script_id']} v{row['version']}: {exc}"
            ) from exc

        recomputed_content_sha = parsed.recompute_canonical_sha256()
        if recomputed_content_sha != row["content_sha256"] or parsed.content_sha256 != row["content_sha256"]:
            raise ScriptIntegrityTamperedError(
                f"剧本内容规范哈希校验失败: {row['script_id']} v{row['version']}"
            )

        raw_owner = row.get("created_by_user_id")
        eff_owner = str(raw_owner).strip() if raw_owner not in (None, "") else parsed.created_by_user_id
        return DistilledScriptVersion(
            script_id=parsed.script_id,
            tenant_id=parsed.tenant_id,
            name=str(row["name"] or parsed.name),
            profile_id=parsed.profile_id,
            version=parsed.version,
            status=str(row["status"]),  # type: ignore[arg-type]
            parent_version=parsed.parent_version,
            source_task_id=parsed.source_task_id,
            last_seen_task_id=str(row["last_seen_task_id"]),
            occurrence_count=int(row["occurrence_count"]),
            required_params=parsed.required_params,
            amount_columns=parsed.amount_columns,
            quantity_columns=parsed.quantity_columns,
            allow_business_vault_fields=parsed.allow_business_vault_fields,
            steps=parsed.steps,
            expected_field_templates=parsed.expected_field_templates,
            diff_summary=parsed.diff_summary,
            content_sha256=parsed.content_sha256,
            created_at_iso=parsed.created_at_iso,
            updated_at_iso=_iso_str(row["updated_at_iso"]),
            created_by_user_id=eff_owner,
        )

    def save_draft(self, draft: DistilledScriptVersion) -> DistilledScriptVersion:
        return self._backend.save_draft(draft, self._write_immutable_file)

    def save_or_deduplicate_proposal(
        self,
        proposal: DistilledScriptVersion,
    ) -> tuple[DistilledScriptVersion, DistilledScriptVersion | None, bool]:
        """同一 (tenant_id, script_id, parent_version) 至多 1 个 PROPOSAL_PENDING；返回 (活跃提案, 被替代旧提案, 是否同结构累计)。"""
        if proposal.parent_version is None:
            raise ScriptVersionConflictError("vNext 提案必须指定 parent_version")
        return self._backend.save_or_deduplicate_proposal(
            proposal,
            self._write_immutable_file,
            self._row_to_verified_version,
        )

    def load_version_verified(
        self,
        tenant_id: str,
        script_id: str,
        version: int,
    ) -> DistilledScriptVersion:
        rows = self._backend.fetch_version_rows(script_id, version)
        if not rows:
            raise KeyError(f"剧本 {script_id!r} 版本 v{version} 不存在")
        matching = [r for r in rows if r["tenant_id"] == tenant_id]
        if not matching:
            raise ScriptTenantViolationError(f"跨租户访问剧本 {script_id!r} v{version}")
        return self._row_to_verified_version(matching[0])

    def get_published_version_verified(
        self,
        tenant_id: str,
        script_id: str,
    ) -> DistilledScriptVersion | None:
        rows = self._backend.fetch_published_rows(script_id)
        if not rows:
            any_rows = self._backend.fetch_script_tenant_rows(script_id)
            if any_rows and all(r["tenant_id"] != tenant_id for r in any_rows):
                raise ScriptTenantViolationError(f"跨租户访问剧本 {script_id!r}")
            return None
        own_rows = [r for r in rows if r["tenant_id"] == tenant_id]
        if not own_rows:
            raise ScriptTenantViolationError(f"跨租户访问剧本 {script_id!r}")
        return self._row_to_verified_version(own_rows[0])

    def list_pending_proposal_versions(self, tenant_id: str, script_id: str) -> list[int]:
        return self._backend.list_pending_proposal_versions(tenant_id, script_id)

    def get_active_published_meta(self, tenant_id: str, script_id: str) -> tuple[int, str] | None:
        return self._backend.get_active_published_meta(tenant_id, script_id)

    def apply_publish_transition(
        self,
        tenant_id: str,
        script_id: str,
        version: int,
        *,
        now: datetime | None = None,
    ) -> tuple[DistilledScriptVersion, int | None, list[int]]:
        """原子发布目标版本为 PUBLISHED（须已先写入 audit.db），旧生效转 SUPERSEDED，清扫全部其余 PROPOSAL_PENDING。"""
        now_dt = (now or datetime.now(UTC)).astimezone(UTC)
        if self.is_script_archived(tenant_id, script_id):
            raise ScriptVersionConflictError(f"操作模板 {script_id!r} 已归档，禁止发布版本")
        verified = self.load_version_verified(tenant_id, script_id, version)
        if verified.status not in ("DRAFT", "PROPOSAL_PENDING", "SUPERSEDED", "ROLLED_BACK"):
            if verified.status == "PUBLISHED":
                raise ScriptVersionConflictError(f"剧本 {script_id!r} v{version} 已经是 PUBLISHED 状态")
            raise ScriptVersionConflictError(
                f"剧本 {script_id!r} v{version} 状态为 {verified.status}，不允许发布"
            )
        prev_ver, swept = self._backend.apply_publish_transition(tenant_id, script_id, version, now_dt)
        return self.load_version_verified(tenant_id, script_id, version), prev_ver, swept

    def apply_reject_transition(
        self,
        tenant_id: str,
        script_id: str,
        version: int,
        *,
        now: datetime | None = None,
    ) -> DistilledScriptVersion:
        now_dt = (now or datetime.now(UTC)).astimezone(UTC)
        if self.is_script_archived(tenant_id, script_id):
            raise ScriptVersionConflictError(f"操作模板 {script_id!r} 已归档，禁止驳回提案")
        verified = self.load_version_verified(tenant_id, script_id, version)
        if verified.status != "PROPOSAL_PENDING":
            raise ScriptVersionConflictError(
                f"仅允许驳回 PROPOSAL_PENDING 提案，当前状态为 {verified.status!r}"
            )
        self._backend.apply_reject_transition(tenant_id, script_id, version, now_dt)
        return self.load_version_verified(tenant_id, script_id, version)

    def apply_rollback_transition(
        self,
        tenant_id: str,
        script_id: str,
        to_version: int,
        *,
        now: datetime | None = None,
    ) -> tuple[DistilledScriptVersion, int | None, list[int]]:
        """回滚激活目标历史版本：当前 PUBLISHED -> ROLLED_BACK，其余 PROPOSAL_PENDING -> REJECTED，目标 -> PUBLISHED。"""
        now_dt = (now or datetime.now(UTC)).astimezone(UTC)
        if self.is_script_archived(tenant_id, script_id):
            raise ScriptVersionConflictError(f"操作模板 {script_id!r} 已归档，禁止回滚版本")
        target = self.load_version_verified(tenant_id, script_id, to_version)
        if target.status == "PUBLISHED":
            raise ScriptVersionConflictError(f"版本 v{to_version} 当前已是 PUBLISHED，无需回滚")
        if target.status not in ("SUPERSEDED", "ROLLED_BACK", "DRAFT"):
            raise ScriptVersionConflictError(f"状态为 {target.status!r} 的版本不可作为回滚目标")
        prev_ver, swept = self._backend.apply_rollback_transition(tenant_id, script_id, to_version, now_dt)
        return self.load_version_verified(tenant_id, script_id, to_version), prev_ver, swept

    def _fetch_owned_script_rows(self, tenant_id: str, script_id: str) -> list[dict[str, Any]]:
        rows = self._backend.list_script_versions_rows(script_id)
        if not rows:
            raise KeyError(f"剧本 {script_id!r} 不存在")
        own = [r for r in rows if r["tenant_id"] == tenant_id]
        if not own:
            raise ScriptTenantViolationError(f"跨租户访问剧本 {script_id!r}")
        return own

    def is_script_archived(self, tenant_id: str, script_id: str) -> bool:
        return self._backend.is_script_archived(tenant_id, script_id)

    def rename_script(
        self,
        tenant_id: str,
        script_id: str,
        new_name: str,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """重命名操作模板（仅更新 DB 投影列，不动只读 version_json 与 content_sha256）。"""
        clean_name = str(new_name or "").strip()
        if not clean_name or len(clean_name) > 120:
            raise ScriptVersionConflictError("操作模板名称不能为空且长度不能超过 120 个字符")
        own = self._fetch_owned_script_rows(tenant_id, script_id)
        if any(bool(r.get("archived", False)) for r in own):
            raise ScriptVersionConflictError(f"操作模板 {script_id!r} 已归档，禁止重命名")
        now_dt = (now or datetime.now(UTC)).astimezone(UTC)
        before_name = self._backend.rename_script(tenant_id, script_id, clean_name, now_dt)
        return {
            "script_id": script_id,
            "tenant_id": tenant_id,
            "before_name": before_name,
            "name": clean_name,
            "updated_at_iso": now_dt.isoformat(),
        }

    def archive_script(
        self,
        tenant_id: str,
        script_id: str,
        *,
        now: datetime | None = None,
    ) -> bool:
        """归档操作模板（将全部版本 archived 置为 True，保留历史版本审计只读行）。"""
        own = self._fetch_owned_script_rows(tenant_id, script_id)
        if all(bool(r.get("archived", False)) for r in own):
            return False
        now_dt = (now or datetime.now(UTC)).astimezone(UTC)
        return self._backend.archive_script(tenant_id, script_id, now_dt)

    def backfill_script_owners_from_tasks(self, task_owner_map: Mapping[str, str]) -> int:
        """按 source_task_id -> initiator_id 幂等回填缺失 created_by_user_id 的历史剧本行。"""
        return self._backend.backfill_script_owners_from_tasks(task_owner_map)

    def get_script_owner(self, tenant_id: str, script_id: str) -> str | None:
        """返回剧本归属 user_id；无归属历史剧本返回 None（仅 ADMIN 可见）；不存在或跨租户抛相应异常。"""
        own = self._fetch_owned_script_rows(tenant_id, script_id)
        for r in own:
            raw = r.get("created_by_user_id")
            if raw not in (None, "") and str(raw).strip():
                return str(raw).strip()
        return None

    def get_script_summary(
        self,
        tenant_id: str,
        script_id: str,
        *,
        include_archived: bool = True,
    ) -> dict[str, Any] | None:
        items = self.list_scripts(tenant_id, include_archived=include_archived)
        for item in items:
            if item["script_id"] == script_id:
                return item
        return None

    def list_scripts(
        self,
        tenant_id: str,
        *,
        profile_id: str | None = None,
        created_by_user_id: str | None = None,
        include_archived: bool = False,
    ) -> list[dict[str, Any]]:
        rows = self._backend.list_script_rows(tenant_id, profile_id, include_archived=include_archived)
        grouped: dict[str, dict[str, Any]] = {}
        for r in rows:
            sid = str(r["script_id"])
            raw_owner = r.get("created_by_user_id")
            row_owner = str(raw_owner).strip() if raw_owner not in (None, "") and str(raw_owner).strip() else None
            entry = grouped.get(sid)
            if entry is None:
                entry = {
                    "script_id": sid,
                    "tenant_id": str(r["tenant_id"]),
                    "name": str(r["name"]),
                    "profile_id": str(r["profile_id"]),
                    "created_by_user_id": row_owner,
                    "published_version": None,
                    "latest_version": 0,
                    "pending_proposal_version": None,
                    "pending_occurrence_count": 0,
                    "required_params": [],
                    "amount_columns": [],
                    "quantity_columns": [],
                    "archived": bool(r.get("archived", False)),
                    "updated_at_iso": _iso_str(r["updated_at_iso"]),
                }
                grouped[sid] = entry
            elif entry["created_by_user_id"] is None and row_owner is not None:
                entry["created_by_user_id"] = row_owner
            ver = int(r["version"])
            entry["name"] = str(r["name"])
            entry["archived"] = bool(entry["archived"]) or bool(r.get("archived", False))
            entry["latest_version"] = max(entry["latest_version"], ver)
            entry["updated_at_iso"] = _iso_str(r["updated_at_iso"])
            if r["status"] == "PUBLISHED":
                entry["published_version"] = ver
                try:
                    ver_obj = self._row_to_verified_version(r)
                    entry["required_params"] = [p.to_dict() for p in ver_obj.required_params]
                    entry["amount_columns"] = list(ver_obj.amount_columns)
                    entry["quantity_columns"] = list(ver_obj.quantity_columns)
                except Exception:
                    pass
            elif r["status"] == "PROPOSAL_PENDING":
                entry["pending_proposal_version"] = ver
                entry["pending_occurrence_count"] = int(r["occurrence_count"])

        all_items = list(grouped.values())
        if created_by_user_id is not None:
            return [it for it in all_items if it.get("created_by_user_id") == created_by_user_id]
        return all_items

    def list_script_versions(self, tenant_id: str, script_id: str) -> list[DistilledScriptVersion]:
        own = self._fetch_owned_script_rows(tenant_id, script_id)
        return [self._row_to_verified_version(r) for r in own]

    def reconcile_script_states_from_audit(self, chain_store: AuditChainStore) -> int:
        """以 audit.db 治理链为事实源，启动对账修正 scripts 状态投影偏差。"""
        entries = chain_store.list_entries()
        desired: dict[tuple[str, str, int], ScriptVersionStatus] = {}
        latest_ts: dict[tuple[str, str, int], str] = {}
        renamed: dict[tuple[str, str], tuple[str, str]] = {}
        archived: dict[tuple[str, str], str] = {}

        for ent in entries:
            if not ent.task_id.startswith("script-gov:"):
                continue
            try:
                payload = json.loads(ent.payload_json) if ent.payload_json else {}
            except Exception:
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
            tid = str(payload.get("tenant_id") or "")
            sid = str(payload.get("script_id") or "")
            sevt = str(payload.get("script_event") or "")
            if not tid or not sid:
                continue

            if sevt == "SCRIPT_DISTILLED":
                ver = int(payload.get("script_version") or 0)
                if ver > 0 and (tid, sid, ver) not in desired:
                    desired[(tid, sid, ver)] = "DRAFT"
                    latest_ts[(tid, sid, ver)] = ent.created_at
            elif sevt == "SCRIPT_PROPOSAL_CREATED":
                ver = int(payload.get("script_version") or 0)
                if ver > 0:
                    desired[(tid, sid, ver)] = "PROPOSAL_PENDING"
                    latest_ts[(tid, sid, ver)] = ent.created_at
            elif sevt == "SCRIPT_PROPOSAL_REJECTED":
                ver = int(payload.get("script_version") or 0)
                if ver > 0:
                    desired[(tid, sid, ver)] = "REJECTED"
                    latest_ts[(tid, sid, ver)] = ent.created_at
            elif sevt == "SCRIPT_PUBLISHED":
                ver = int(payload.get("script_version") or 0)
                prev = payload.get("previous_published_version")
                if prev is not None:
                    pver = int(prev)
                    desired[(tid, sid, pver)] = "SUPERSEDED"
                    latest_ts[(tid, sid, pver)] = ent.created_at
                if ver > 0:
                    desired[(tid, sid, ver)] = "PUBLISHED"
                    latest_ts[(tid, sid, ver)] = ent.created_at
            elif sevt == "SCRIPT_ROLLED_BACK":
                fver = payload.get("from_version")
                tver = payload.get("to_version")
                if fver is not None:
                    fv = int(fver)
                    desired[(tid, sid, fv)] = "ROLLED_BACK"
                    latest_ts[(tid, sid, fv)] = ent.created_at
                if tver is not None:
                    tv = int(tver)
                    desired[(tid, sid, tv)] = "PUBLISHED"
                    latest_ts[(tid, sid, tv)] = ent.created_at
            elif sevt == "SCRIPT_RENAMED":
                after_name = str(payload.get("after_name") or "").strip()
                if after_name:
                    renamed[(tid, sid)] = (after_name, ent.created_at)
            elif sevt == "SCRIPT_ARCHIVED":
                archived[(tid, sid)] = ent.created_at

        _status_order: dict[str, int] = {
            "REJECTED": 0,
            "SUPERSEDED": 1,
            "ROLLED_BACK": 2,
            "DRAFT": 3,
            "PROPOSAL_PENDING": 4,
            "PUBLISHED": 5,
        }
        ordered_items = sorted(desired.items(), key=lambda kv: _status_order.get(kv[1], 99))
        return self._backend.reconcile_script_states(
            ordered_items,
            latest_ts,
            renamed=renamed,
            archived=archived,
        )

    def count_replay_source_traces(
        self,
        tenant_id: str,
        *,
        from_dt: datetime,
        to_dt: datetime,
        allowed_task_ids: set[str] | None = None,
    ) -> int:
        """只读统计指定租户（及可选归属任务集）在 [from_dt, to_dt) UTC 窗口内 origin_script_id 非空的回放任务源轨迹数。"""
        return self._backend.count_replay_source_traces(
            tenant_id,
            from_dt,
            to_dt,
            allowed_task_ids=allowed_task_ids,
        )
