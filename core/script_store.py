# -*- coding: utf-8 -*-
"""W10 · 独立蒸馏剧本存储（scripts.db + 不可变版本 JSON）：防篡改、双部分唯一索引、源轨迹 TTL 与审计对账。"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Mapping, Sequence

from core.audit_chain_store import AuditChainStore
from core.audit_models import AuditEventKind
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


class DistilledScriptStore:
    """独立 SQLite WAL 索引库 + 不可变 JSON 版本持久化（不参与跨库事务，预留 PG16 迁移口径）。"""

    def __init__(
        self,
        base_dir: Path | str | None = None,
        *,
        settings: AppSettings | None = None,
    ) -> None:
        cfg = settings or AppSettings.from_env()
        self.base_dir = Path(base_dir) if base_dir is not None else Path(cfg.distilled_scripts_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = (self.base_dir / "scripts.db").resolve()
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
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
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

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
        with self._lock:
            self._conn.execute(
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
            self._conn.commit()

    def get_task_source_trace(self, task_id: str, *, tenant_id: str) -> TaskSourceTraceRecord:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM task_source_traces WHERE task_id = ?",
                (task_id,),
            ).fetchone()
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
            task_id=row["task_id"],
            tenant_id=row["tenant_id"],
            profile_id=row["profile_id"],
            credential_id=row["credential_id"],
            origin_script_id=row["origin_script_id"],
            origin_script_version=row["origin_script_version"],
            has_replay_steps=bool(row["has_replay_steps"]),
            status=row["status"],
            security_reason=row["security_reason"],
            amount_columns=tuple(json.loads(row["amount_columns_json"])),
            quantity_columns=tuple(json.loads(row["quantity_columns_json"])),
            expected_fields=expected,
            attachments_meta=tuple(json.loads(row["attachments_meta_json"])),
            trace=trace,
            created_at_iso=row["created_at_iso"],
        )

    def prune_expired_source_traces(self, ttl_days: int, *, now: datetime | None = None) -> int:
        if ttl_days < 1:
            return 0
        now_dt = (now or datetime.now(UTC)).astimezone(UTC)
        cutoff = now_dt - timedelta(days=ttl_days)
        deleted = 0
        with self._lock:
            rows = self._conn.execute("SELECT task_id, created_at_iso FROM task_source_traces").fetchall()
            expired_ids: list[str] = []
            for r in rows:
                try:
                    dt = datetime.fromisoformat(r["created_at_iso"])
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=UTC)
                    if dt <= cutoff:
                        expired_ids.append(r["task_id"])
                except Exception:
                    continue
            if expired_ids:
                placeholders = ",".join("?" for _ in expired_ids)
                cur = self._conn.execute(
                    f"DELETE FROM task_source_traces WHERE task_id IN ({placeholders})",
                    expired_ids,
                )
                deleted = int(cur.rowcount or 0)
                self._conn.commit()
        return deleted

    # ---------- 不可变版本落盘与校验 ----------

    def _resolve_script_rel_path(self, tenant_id: str, script_id: str, version: int) -> Path:
        return Path(_safe_seg(tenant_id)) / _safe_seg(script_id) / f"v{int(version)}.json"

    def resolve_version_abs_path(self, rel_path: str) -> Path:
        base_res = self.base_dir.resolve()
        cand = (base_res / rel_path).resolve()
        if cand != base_res and base_res not in cand.parents:
            raise ValueError(f"非法剧本文件路径越界: {rel_path}")
        return cand

    def _allocate_next_version_locked(self, tenant_id: str, script_id: str) -> int:
        row = self._conn.execute(
            "SELECT COALESCE(MAX(version), 0) AS max_ver FROM script_versions WHERE tenant_id = ? AND script_id = ?",
            (tenant_id, script_id),
        ).fetchone()
        return int(row["max_ver"]) + 1

    def _write_immutable_file(self, script: DistilledScriptVersion) -> tuple[str, str]:
        rel = self._resolve_script_rel_path(script.tenant_id, script.script_id, script.version)
        abs_path = self.resolve_version_abs_path(rel.as_posix())
        abs_path.parent.mkdir(parents=True, exist_ok=True)
        payload_bytes = (
            json.dumps(script.to_dict(), sort_keys=True, ensure_ascii=False, indent=2) + "\n"
        ).encode("utf-8")
        abs_path.write_bytes(payload_bytes)
        return rel.as_posix(), _compute_file_sha256(payload_bytes)

    def _insert_version_row_locked(
        self,
        script: DistilledScriptVersion,
        rel_path: str,
        file_sha256: str,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO script_versions (
                tenant_id, script_id, name, profile_id, version, status, parent_version,
                source_task_id, last_seen_task_id, occurrence_count,
                allow_business_vault_fields, content_sha256, file_sha256, file_rel_path,
                created_at_iso, updated_at_iso
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                script.created_at_iso,
                script.updated_at_iso,
            ),
        )

    def _row_to_verified_version(self, row: sqlite3.Row) -> DistilledScriptVersion:
        abs_path = self.resolve_version_abs_path(row["file_rel_path"])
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

        # 状态、频次与最后一次命中的任务 ID 由索引投影权威维护，不篡改不可变文件
        return DistilledScriptVersion(
            script_id=parsed.script_id,
            tenant_id=parsed.tenant_id,
            name=parsed.name,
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
            updated_at_iso=str(row["updated_at_iso"]),
        )

    def save_draft(self, draft: DistilledScriptVersion) -> DistilledScriptVersion:
        with self._lock:
            next_ver = self._allocate_next_version_locked(draft.tenant_id, draft.script_id)
            assigned = DistilledScriptVersion(
                **{
                    **draft.__dict__,
                    "version": next_ver,
                    "status": "DRAFT",
                    "occurrence_count": 1,
                }
            )
            rel, file_sha = self._write_immutable_file(assigned)
            self._insert_version_row_locked(assigned, rel, file_sha)
            self._conn.commit()
            return assigned

    def save_or_deduplicate_proposal(
        self,
        proposal: DistilledScriptVersion,
    ) -> tuple[DistilledScriptVersion, DistilledScriptVersion | None, bool]:
        """同一 (tenant_id, script_id, parent_version) 至多 1 个 PROPOSAL_PENDING；返回 (活跃提案, 被替代旧提案, 是否同结构累计)。"""
        if proposal.parent_version is None:
            raise ScriptVersionConflictError("vNext 提案必须指定 parent_version")

        with self._lock:
            existing = self._conn.execute(
                """
                SELECT * FROM script_versions
                WHERE tenant_id = ? AND script_id = ? AND parent_version = ? AND status = 'PROPOSAL_PENDING'
                """,
                (proposal.tenant_id, proposal.script_id, proposal.parent_version),
            ).fetchone()

            now_iso = proposal.updated_at_iso or datetime.now(UTC).isoformat()
            if existing is not None:
                existing_ver_obj = self._row_to_verified_version(existing)
                if existing["content_sha256"] == proposal.content_sha256:
                    new_count = int(existing["occurrence_count"]) + 1
                    self._conn.execute(
                        """
                        UPDATE script_versions
                        SET occurrence_count = ?, last_seen_task_id = ?, updated_at_iso = ?
                        WHERE id = ?
                        """,
                        (new_count, proposal.last_seen_task_id, now_iso, existing["id"]),
                    )
                    self._conn.commit()
                    updated_row = self._conn.execute(
                        "SELECT * FROM script_versions WHERE id = ?",
                        (existing["id"],),
                    ).fetchone()
                    return self._row_to_verified_version(updated_row), None, True

                # 不同 diff：旧提案转 REJECTED，继承累计频次新建提案
                inherited_count = int(existing["occurrence_count"]) + 1
                self._conn.execute(
                    "UPDATE script_versions SET status = 'REJECTED', updated_at_iso = ? WHERE id = ?",
                    (now_iso, existing["id"]),
                )
                next_ver = self._allocate_next_version_locked(proposal.tenant_id, proposal.script_id)
                new_prop = DistilledScriptVersion(
                    **{
                        **proposal.__dict__,
                        "version": next_ver,
                        "status": "PROPOSAL_PENDING",
                        "occurrence_count": inherited_count,
                    }
                )
                rel, file_sha = self._write_immutable_file(new_prop)
                self._insert_version_row_locked(new_prop, rel, file_sha)
                self._conn.commit()
                superseded = DistilledScriptVersion(
                    **{**existing_ver_obj.__dict__, "status": "REJECTED", "updated_at_iso": now_iso}
                )
                return new_prop, superseded, False

            next_ver = self._allocate_next_version_locked(proposal.tenant_id, proposal.script_id)
            new_prop = DistilledScriptVersion(
                **{
                    **proposal.__dict__,
                    "version": next_ver,
                    "status": "PROPOSAL_PENDING",
                    "occurrence_count": 1,
                }
            )
            rel, file_sha = self._write_immutable_file(new_prop)
            self._insert_version_row_locked(new_prop, rel, file_sha)
            self._conn.commit()
            return new_prop, None, False

    def load_version_verified(
        self,
        tenant_id: str,
        script_id: str,
        version: int,
    ) -> DistilledScriptVersion:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM script_versions WHERE script_id = ? AND version = ?",
                (script_id, version),
            ).fetchall()
        if not row:
            raise KeyError(f"剧本 {script_id!r} 版本 v{version} 不存在")
        matching = [r for r in row if r["tenant_id"] == tenant_id]
        if not matching:
            raise ScriptTenantViolationError(f"跨租户访问剧本 {script_id!r} v{version}")
        return self._row_to_verified_version(matching[0])

    def get_published_version_verified(
        self,
        tenant_id: str,
        script_id: str,
    ) -> DistilledScriptVersion | None:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM script_versions WHERE script_id = ? AND status = 'PUBLISHED'",
                (script_id,),
            ).fetchall()
        if not rows:
            # 确认 script_id 是否存在但属于其他租户或仅含未发布版
            with self._lock:
                any_rows = self._conn.execute(
                    "SELECT tenant_id FROM script_versions WHERE script_id = ?",
                    (script_id,),
                ).fetchall()
            if any_rows and all(r["tenant_id"] != tenant_id for r in any_rows):
                raise ScriptTenantViolationError(f"跨租户访问剧本 {script_id!r}")
            return None
        own_rows = [r for r in rows if r["tenant_id"] == tenant_id]
        if not own_rows:
            raise ScriptTenantViolationError(f"跨租户访问剧本 {script_id!r}")
        return self._row_to_verified_version(own_rows[0])

    def list_pending_proposal_versions(self, tenant_id: str, script_id: str) -> list[int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT version FROM script_versions WHERE tenant_id = ? AND script_id = ? AND status = 'PROPOSAL_PENDING' ORDER BY version",
                (tenant_id, script_id),
            ).fetchall()
        return [int(r["version"]) for r in rows]

    def get_active_published_meta(self, tenant_id: str, script_id: str) -> tuple[int, str] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT version, content_sha256 FROM script_versions WHERE tenant_id = ? AND script_id = ? AND status = 'PUBLISHED'",
                (tenant_id, script_id),
            ).fetchone()
        if row is None:
            return None
        return int(row["version"]), str(row["content_sha256"])

    def apply_publish_transition(
        self,
        tenant_id: str,
        script_id: str,
        version: int,
        *,
        now: datetime | None = None,
    ) -> tuple[DistilledScriptVersion, int | None, list[int]]:
        """原子发布目标版本为 PUBLISHED（须已先写入 audit.db），旧生效转 SUPERSEDED，清扫全部其余 PROPOSAL_PENDING。"""
        now_iso = (now or datetime.now(UTC)).astimezone(UTC).isoformat()
        verified = self.load_version_verified(tenant_id, script_id, version)
        if verified.status not in ("DRAFT", "PROPOSAL_PENDING", "SUPERSEDED", "ROLLED_BACK"):
            if verified.status == "PUBLISHED":
                raise ScriptVersionConflictError(f"剧本 {script_id!r} v{version} 已经是 PUBLISHED 状态")
            raise ScriptVersionConflictError(
                f"剧本 {script_id!r} v{version} 状态为 {verified.status}，不允许发布"
            )

        with self._lock:
            prev_pub = self._conn.execute(
                "SELECT version FROM script_versions WHERE tenant_id = ? AND script_id = ? AND status = 'PUBLISHED'",
                (tenant_id, script_id),
            ).fetchone()
            prev_ver = int(prev_pub["version"]) if prev_pub is not None else None
            pending_rows = self._conn.execute(
                """
                SELECT version FROM script_versions
                WHERE tenant_id = ? AND script_id = ? AND status = 'PROPOSAL_PENDING' AND version != ?
                """,
                (tenant_id, script_id, version),
            ).fetchall()
            swept = [int(r["version"]) for r in pending_rows]

            self._conn.execute(
                "UPDATE script_versions SET status = 'SUPERSEDED', updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND status = 'PUBLISHED'",
                (now_iso, tenant_id, script_id),
            )
            self._conn.execute(
                """
                UPDATE script_versions SET status = 'REJECTED', updated_at_iso = ?
                WHERE tenant_id = ? AND script_id = ? AND status = 'PROPOSAL_PENDING' AND version != ?
                """,
                (now_iso, tenant_id, script_id, version),
            )
            self._conn.execute(
                "UPDATE script_versions SET status = 'PUBLISHED', updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND version = ?",
                (now_iso, tenant_id, script_id, version),
            )
            self._conn.commit()
        return self.load_version_verified(tenant_id, script_id, version), prev_ver, swept

    def apply_reject_transition(
        self,
        tenant_id: str,
        script_id: str,
        version: int,
        *,
        now: datetime | None = None,
    ) -> DistilledScriptVersion:
        now_iso = (now or datetime.now(UTC)).astimezone(UTC).isoformat()
        verified = self.load_version_verified(tenant_id, script_id, version)
        if verified.status != "PROPOSAL_PENDING":
            raise ScriptVersionConflictError(
                f"仅允许驳回 PROPOSAL_PENDING 提案，当前状态为 {verified.status!r}"
            )
        with self._lock:
            self._conn.execute(
                "UPDATE script_versions SET status = 'REJECTED', updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND version = ?",
                (now_iso, tenant_id, script_id, version),
            )
            self._conn.commit()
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
        now_iso = (now or datetime.now(UTC)).astimezone(UTC).isoformat()
        target = self.load_version_verified(tenant_id, script_id, to_version)
        if target.status == "PUBLISHED":
            raise ScriptVersionConflictError(f"版本 v{to_version} 当前已是 PUBLISHED，无需回滚")
        if target.status not in ("SUPERSEDED", "ROLLED_BACK", "DRAFT"):
            raise ScriptVersionConflictError(f"状态为 {target.status!r} 的版本不可作为回滚目标")

        with self._lock:
            prev_pub = self._conn.execute(
                "SELECT version FROM script_versions WHERE tenant_id = ? AND script_id = ? AND status = 'PUBLISHED'",
                (tenant_id, script_id),
            ).fetchone()
            prev_ver = int(prev_pub["version"]) if prev_pub is not None else None
            pending_rows = self._conn.execute(
                """
                SELECT version FROM script_versions
                WHERE tenant_id = ? AND script_id = ? AND status = 'PROPOSAL_PENDING' AND version != ?
                """,
                (tenant_id, script_id, to_version),
            ).fetchall()
            swept = [int(r["version"]) for r in pending_rows]

            self._conn.execute(
                "UPDATE script_versions SET status = 'ROLLED_BACK', updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND status = 'PUBLISHED'",
                (now_iso, tenant_id, script_id),
            )
            self._conn.execute(
                """
                UPDATE script_versions SET status = 'REJECTED', updated_at_iso = ?
                WHERE tenant_id = ? AND script_id = ? AND status = 'PROPOSAL_PENDING' AND version != ?
                """,
                (now_iso, tenant_id, script_id, to_version),
            )
            self._conn.execute(
                "UPDATE script_versions SET status = 'PUBLISHED', updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND version = ?",
                (now_iso, tenant_id, script_id, to_version),
            )
            self._conn.commit()
        return self.load_version_verified(tenant_id, script_id, to_version), prev_ver, swept

    def list_scripts(
        self,
        tenant_id: str,
        *,
        profile_id: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            if profile_id is not None:
                rows = self._conn.execute(
                    """
                    SELECT * FROM script_versions
                    WHERE tenant_id = ? AND profile_id = ?
                    ORDER BY script_id ASC, version ASC
                    """,
                    (tenant_id, profile_id),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM script_versions
                    WHERE tenant_id = ?
                    ORDER BY script_id ASC, version ASC
                    """,
                    (tenant_id,),
                ).fetchall()

        grouped: dict[str, dict[str, Any]] = {}
        for r in rows:
            sid = str(r["script_id"])
            entry = grouped.get(sid)
            if entry is None:
                entry = {
                    "script_id": sid,
                    "tenant_id": str(r["tenant_id"]),
                    "name": str(r["name"]),
                    "profile_id": str(r["profile_id"]),
                    "published_version": None,
                    "latest_version": 0,
                    "pending_proposal_version": None,
                    "pending_occurrence_count": 0,
                    "required_params": [],
                    "amount_columns": [],
                    "quantity_columns": [],
                    "updated_at_iso": str(r["updated_at_iso"]),
                }
                grouped[sid] = entry
            ver = int(r["version"])
            entry["latest_version"] = max(entry["latest_version"], ver)
            entry["updated_at_iso"] = str(r["updated_at_iso"])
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

        return list(grouped.values())

    def list_script_versions(self, tenant_id: str, script_id: str) -> list[DistilledScriptVersion]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM script_versions WHERE script_id = ? ORDER BY version ASC",
                (script_id,),
            ).fetchall()
        if not rows:
            raise KeyError(f"剧本 {script_id!r} 不存在")
        own = [r for r in rows if r["tenant_id"] == tenant_id]
        if not own:
            raise ScriptTenantViolationError(f"跨租户读取剧本 {script_id!r}")
        return [self._row_to_verified_version(r) for r in own]

    def reconcile_script_states_from_audit(self, chain_store: AuditChainStore) -> int:
        """以 audit.db 治理链为事实源，启动对账修正 scripts.db 状态投影偏差。"""
        entries = chain_store.list_entries()
        desired: dict[tuple[str, str, int], ScriptVersionStatus] = {}
        latest_ts: dict[tuple[str, str, int], str] = {}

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

        _status_order: dict[str, int] = {
            "REJECTED": 0,
            "SUPERSEDED": 1,
            "ROLLED_BACK": 2,
            "DRAFT": 3,
            "PROPOSAL_PENDING": 4,
            "PUBLISHED": 5,
        }
        ordered_items = sorted(desired.items(), key=lambda kv: _status_order.get(kv[1], 99))

        fixed = 0
        with self._lock:
            for (tid, sid, ver), target_status in ordered_items:
                row = self._conn.execute(
                    "SELECT id, status FROM script_versions WHERE tenant_id = ? AND script_id = ? AND version = ?",
                    (tid, sid, ver),
                ).fetchone()
                if row is None or row["status"] == target_status:
                    continue
                ts = latest_ts.get((tid, sid, ver)) or datetime.now(UTC).isoformat()
                if target_status == "PUBLISHED":
                    self._conn.execute(
                        "UPDATE script_versions SET status = 'SUPERSEDED', updated_at_iso = ? WHERE tenant_id = ? AND script_id = ? AND status = 'PUBLISHED'",
                        (ts, tid, sid),
                    )
                self._conn.execute(
                    "UPDATE script_versions SET status = ?, updated_at_iso = ? WHERE id = ?",
                    (target_status, ts, row["id"]),
                )
                fixed += 1
            if fixed > 0:
                self._conn.commit()
        return fixed
