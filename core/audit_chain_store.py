"""W07 SQLite 不可篡改审计哈希链存储与取证核验。"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Mapping, Sequence
from uuid import uuid4

from sqlalchemy import DateTime, Integer, String, Text, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from core.audit_frame_store import AuditFrameStore
from core.audit_models import (
    AuditChainEntry,
    AuditEventKind,
    ChainVerificationReport,
    FrameRetentionStatus,
    FrameStatusKind,
    ReclaimReason,
    TaskAuditBundle,
)
from core.db_engine import (
    create_db_engine,
    ensure_schema_exists,
    is_postgres_engine,
    qualified_table_name,
)
from core.privacy_sanitizer import sanitize_text
from core.settings import AppSettings

GENESIS_HASH: str = "0" * 64
_PG_AUDIT_LOCK_KEY: int = 728190341001
_MAX_LOCK_RETRIES: int = 6
_BASE_BACKOFF_SECONDS: float = 0.02

_PHONE_MASK_RE = re.compile(r"(?<!\d)(1[3-9]\d)(\d{4})(\d{4})(?!\d)")
_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|api_?key|access_?token|private_?key|credential_?secret)",
    re.IGNORECASE,
)


class Base(DeclarativeBase):
    """审计账本 SQLAlchemy ORM 基类。"""


class AuditChainEntryModel(Base):
    """审计哈希链持久化行表（created_at 保持 String(64)、payload_json 保持 Text）。"""

    __tablename__ = "audit_chain_entries"
    __table_args__ = {"schema": "audit"}

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    task_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    step_index: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    actor_role: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    event_kind: Mapped[str] = mapped_column(String(64), nullable=False)
    target_url: Mapped[str] = mapped_column(Text, nullable=False, default="")
    payload_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    frame_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    frame_rel_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    frame_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at_ts: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)


def ensure_append_only_triggers(engine: Engine) -> None:
    """无条件补齐 BEFORE UPDATE / BEFORE DELETE 触发器（PG plpgsql / SQLite），重建表后必须再次调用。"""
    if is_postgres_engine(engine):
        with engine.begin() as conn:
            conn.execute(
                text(
                    """
                    CREATE OR REPLACE FUNCTION audit.fn_audit_chain_append_only()
                    RETURNS trigger AS $$
                    BEGIN
                        RAISE EXCEPTION 'audit_chain_entries is append-only: % forbidden', TG_OP;
                    END;
                    $$ LANGUAGE plpgsql;
                    """
                )
            )
            conn.execute(text("DROP TRIGGER IF EXISTS trg_audit_chain_no_update ON audit.audit_chain_entries;"))
            conn.execute(
                text(
                    """
                    CREATE TRIGGER trg_audit_chain_no_update
                    BEFORE UPDATE ON audit.audit_chain_entries
                    FOR EACH ROW EXECUTE FUNCTION audit.fn_audit_chain_append_only();
                    """
                )
            )
            conn.execute(text("DROP TRIGGER IF EXISTS trg_audit_chain_no_delete ON audit.audit_chain_entries;"))
            conn.execute(
                text(
                    """
                    CREATE TRIGGER trg_audit_chain_no_delete
                    BEFORE DELETE ON audit.audit_chain_entries
                    FOR EACH ROW EXECUTE FUNCTION audit.fn_audit_chain_append_only();
                    """
                )
            )
        return

    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TRIGGER IF NOT EXISTS trg_audit_chain_no_update
                BEFORE UPDATE ON audit_chain_entries
                BEGIN
                    SELECT RAISE(ABORT, 'audit_chain_entries is append-only: UPDATE forbidden');
                END;
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TRIGGER IF NOT EXISTS trg_audit_chain_no_delete
                BEFORE DELETE ON audit_chain_entries
                BEGIN
                    SELECT RAISE(ABORT, 'audit_chain_entries is append-only: DELETE forbidden');
                END;
                """
            )
        )


def compute_entry_hash(
    *,
    seq: int,
    event_id: str,
    task_id: str,
    step_index: int,
    actor_role: str,
    actor_id: str,
    event_kind: str,
    target_url: str,
    payload_json: str,
    frame_id: str | None,
    frame_rel_path: str | None,
    frame_sha256: str | None,
    prev_hash: str,
    created_at: str,
) -> str:
    """计算单条审计记录的规范化 SHA-256 哈希。"""
    canonical_obj = {
        "seq": seq,
        "event_id": event_id,
        "task_id": task_id,
        "step_index": step_index,
        "actor_role": actor_role,
        "actor_id": actor_id,
        "event_kind": event_kind,
        "target_url": target_url,
        "payload_json": payload_json,
        "frame_id": frame_id,
        "frame_rel_path": frame_rel_path,
        "frame_sha256": frame_sha256,
        "prev_hash": prev_hash,
        "created_at": created_at,
    }
    raw = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _sanitize_str(value: str, *, forbidden_secrets: Sequence[str]) -> str:
    sanitized, _ = sanitize_text(value, forbidden_secrets=forbidden_secrets)
    return _PHONE_MASK_RE.sub(r"\1****\3", sanitized)


def _sanitize_payload(value: Any, *, forbidden_secrets: Sequence[str], key_hint: str = "") -> Any:
    if isinstance(value, Mapping):
        return {
            str(k): _sanitize_payload(v, forbidden_secrets=forbidden_secrets, key_hint=str(k))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [
            _sanitize_payload(item, forbidden_secrets=forbidden_secrets, key_hint=key_hint)
            for item in value
        ]
    if isinstance(value, str):
        cleaned = _sanitize_str(value, forbidden_secrets=forbidden_secrets)
        if key_hint and _SENSITIVE_KEY_RE.search(key_hint) and cleaned:
            return "[REDACTED_SECRET]"
        return cleaned
    return value


def _is_sqlite_lock_error(exc: OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _parse_optional_utc_dt(raw: Any) -> datetime | None:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        dt = raw
    else:
        clean = str(raw).strip()
        if not clean:
            return None
        if clean.endswith("Z"):
            clean = clean[:-1] + "+00:00"
        dt = datetime.fromisoformat(clean)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class AuditChainStore:
    """只追加审计哈希链存储（支持 PG16 advisory lock 与 SQLite WAL 双驱动）。"""

    def __init__(
        self,
        *,
        settings: AppSettings | None = None,
        db_path: Path | str | None = None,
        database_url: str | None = None,
    ) -> None:
        cfg = settings or AppSettings.from_env()
        self.db_path = Path(db_path) if db_path is not None else Path(cfg.audit_db_path)
        self._lock = threading.Lock()
        self._engine = create_db_engine(
            database_url=database_url,
            sqlite_path=self.db_path,
            settings=settings,
            enable_sqlite_wal=True,
        )
        ensure_schema_exists(self._engine, "audit")
        Base.metadata.create_all(self._engine)
        self._ensure_sqlite_created_at_ts_column()
        ensure_append_only_triggers(self._engine)

    def _ensure_sqlite_created_at_ts_column(self) -> None:
        if is_postgres_engine(self._engine):
            return
        with self._engine.begin() as conn:
            cols = {str(r[1]) for r in conn.execute(text("PRAGMA table_info(audit_chain_entries)")).fetchall()}
            if "created_at_ts" not in cols:
                conn.execute(text("ALTER TABLE audit_chain_entries ADD COLUMN created_at_ts DATETIME"))

    @property
    def engine(self) -> Engine:
        """暴露底层 SQLAlchemy Engine 供核验触发器与连接测试使用。"""
        return self._engine

    def recreate_schema(self) -> None:
        """显式建 schema/表并重挂载不可修改触发器。"""
        ensure_schema_exists(self._engine, "audit")
        Base.metadata.create_all(self._engine)
        ensure_append_only_triggers(self._engine)

    def append_event(
        self,
        *,
        task_id: str,
        step_index: int = 0,
        actor_role: str = "SYSTEM",
        actor_id: str = "weboperon",
        event_kind: AuditEventKind,
        target_url: str = "",
        payload: Mapping[str, Any] | None = None,
        frame_id: str | None = None,
        frame_rel_path: str | None = None,
        frame_sha256: str | None = None,
        forbidden_secrets: Sequence[str] = (),
        created_at: datetime | None = None,
    ) -> AuditChainEntry:
        """在互斥锁与方言串行事务（PG advisory lock / SQLite BEGIN IMMEDIATE）下追加一条脱敏哈希链记录。"""
        safe_url = _sanitize_str(target_url, forbidden_secrets=forbidden_secrets)
        safe_payload = _sanitize_payload(dict(payload or {}), forbidden_secrets=forbidden_secrets)
        payload_json = json.dumps(safe_payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        eff_event_id = f"evt_{uuid4().hex}"
        eff_time = created_at or datetime.now(UTC)
        if eff_time.tzinfo is None:
            eff_time = eff_time.replace(tzinfo=UTC)
        else:
            eff_time = eff_time.astimezone(UTC)
        created_iso = eff_time.isoformat()
        kind_str = event_kind.value if isinstance(event_kind, AuditEventKind) else str(event_kind)

        with self._lock:
            if is_postgres_engine(self._engine):
                return self._insert_in_pg_advisory_tx(
                    event_id=eff_event_id,
                    task_id=task_id,
                    step_index=step_index,
                    actor_role=actor_role,
                    actor_id=actor_id,
                    event_kind=kind_str,
                    target_url=safe_url,
                    payload_json=payload_json,
                    frame_id=frame_id,
                    frame_rel_path=frame_rel_path,
                    frame_sha256=frame_sha256,
                    created_at=created_iso,
                    created_at_ts=eff_time,
                )

            for attempt in range(_MAX_LOCK_RETRIES):
                try:
                    return self._insert_in_immediate_tx(
                        event_id=eff_event_id,
                        task_id=task_id,
                        step_index=step_index,
                        actor_role=actor_role,
                        actor_id=actor_id,
                        event_kind=kind_str,
                        target_url=safe_url,
                        payload_json=payload_json,
                        frame_id=frame_id,
                        frame_rel_path=frame_rel_path,
                        frame_sha256=frame_sha256,
                        created_at=created_iso,
                        created_at_ts=eff_time,
                    )
                except OperationalError as exc:
                    if not _is_sqlite_lock_error(exc) or attempt == _MAX_LOCK_RETRIES - 1:
                        raise
                    time.sleep(_BASE_BACKOFF_SECONDS * (2**attempt))

        raise RuntimeError("审计链写入重试耗尽")

    def _insert_in_pg_advisory_tx(
        self,
        *,
        event_id: str,
        task_id: str,
        step_index: int,
        actor_role: str,
        actor_id: str,
        event_kind: str,
        target_url: str,
        payload_json: str,
        frame_id: str | None,
        frame_rel_path: str | None,
        frame_sha256: str | None,
        created_at: str,
        created_at_ts: datetime,
    ) -> AuditChainEntry:
        with self._engine.begin() as conn:
            conn.execute(text("SELECT pg_advisory_xact_lock(:lock_key)"), {"lock_key": _PG_AUDIT_LOCK_KEY})
            tail = conn.execute(
                text("SELECT seq, entry_hash FROM audit.audit_chain_entries ORDER BY seq DESC LIMIT 1")
            ).fetchone()
            next_seq = (int(tail[0]) + 1) if tail is not None else 1
            prev_hash = str(tail[1]) if tail is not None else GENESIS_HASH
            entry_hash = compute_entry_hash(
                seq=next_seq,
                event_id=event_id,
                task_id=task_id,
                step_index=step_index,
                actor_role=actor_role,
                actor_id=actor_id,
                event_kind=event_kind,
                target_url=target_url,
                payload_json=payload_json,
                frame_id=frame_id,
                frame_rel_path=frame_rel_path,
                frame_sha256=frame_sha256,
                prev_hash=prev_hash,
                created_at=created_at,
            )
            conn.execute(
                text(
                    """
                    INSERT INTO audit.audit_chain_entries (
                        seq, event_id, task_id, step_index, actor_role, actor_id,
                        event_kind, target_url, payload_json,
                        frame_id, frame_rel_path, frame_sha256,
                        prev_hash, entry_hash, created_at, created_at_ts
                    ) VALUES (
                        :seq, :event_id, :task_id, :step_index, :actor_role, :actor_id,
                        :event_kind, :target_url, :payload_json,
                        :frame_id, :frame_rel_path, :frame_sha256,
                        :prev_hash, :entry_hash, :created_at, :created_at_ts
                    )
                    """
                ),
                {
                    "seq": next_seq,
                    "event_id": event_id,
                    "task_id": task_id,
                    "step_index": step_index,
                    "actor_role": actor_role,
                    "actor_id": actor_id,
                    "event_kind": event_kind,
                    "target_url": target_url,
                    "payload_json": payload_json,
                    "frame_id": frame_id,
                    "frame_rel_path": frame_rel_path,
                    "frame_sha256": frame_sha256,
                    "prev_hash": prev_hash,
                    "entry_hash": entry_hash,
                    "created_at": created_at,
                    "created_at_ts": created_at_ts,
                },
            )

        return AuditChainEntry(
            seq=next_seq,
            event_id=event_id,
            task_id=task_id,
            step_index=step_index,
            actor_role=actor_role,
            actor_id=actor_id,
            event_kind=AuditEventKind(event_kind),
            target_url=target_url,
            payload_json=payload_json,
            frame_id=frame_id,
            frame_rel_path=frame_rel_path,
            frame_sha256=frame_sha256,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            created_at=created_at,
            created_at_ts=_parse_optional_utc_dt(created_at_ts),
        )

    def _insert_in_immediate_tx(
        self,
        *,
        event_id: str,
        task_id: str,
        step_index: int,
        actor_role: str,
        actor_id: str,
        event_kind: str,
        target_url: str,
        payload_json: str,
        frame_id: str | None,
        frame_rel_path: str | None,
        frame_sha256: str | None,
        created_at: str,
        created_at_ts: datetime | None = None,
    ) -> AuditChainEntry:
        with self._engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            conn.execute(text("BEGIN IMMEDIATE"))
            try:
                tail = conn.execute(
                    text("SELECT seq, entry_hash FROM audit_chain_entries ORDER BY seq DESC LIMIT 1")
                ).fetchone()
                next_seq = (int(tail[0]) + 1) if tail is not None else 1
                prev_hash = str(tail[1]) if tail is not None else GENESIS_HASH
                entry_hash = compute_entry_hash(
                    seq=next_seq,
                    event_id=event_id,
                    task_id=task_id,
                    step_index=step_index,
                    actor_role=actor_role,
                    actor_id=actor_id,
                    event_kind=event_kind,
                    target_url=target_url,
                    payload_json=payload_json,
                    frame_id=frame_id,
                    frame_rel_path=frame_rel_path,
                    frame_sha256=frame_sha256,
                    prev_hash=prev_hash,
                    created_at=created_at,
                )
                conn.execute(
                    text(
                        """
                        INSERT INTO audit_chain_entries (
                            seq, event_id, task_id, step_index, actor_role, actor_id,
                            event_kind, target_url, payload_json,
                            frame_id, frame_rel_path, frame_sha256,
                            prev_hash, entry_hash, created_at, created_at_ts
                        ) VALUES (
                            :seq, :event_id, :task_id, :step_index, :actor_role, :actor_id,
                            :event_kind, :target_url, :payload_json,
                            :frame_id, :frame_rel_path, :frame_sha256,
                            :prev_hash, :entry_hash, :created_at, :created_at_ts
                        )
                        """
                    ),
                    {
                        "seq": next_seq,
                        "event_id": event_id,
                        "task_id": task_id,
                        "step_index": step_index,
                        "actor_role": actor_role,
                        "actor_id": actor_id,
                        "event_kind": event_kind,
                        "target_url": target_url,
                        "payload_json": payload_json,
                        "frame_id": frame_id,
                        "frame_rel_path": frame_rel_path,
                        "frame_sha256": frame_sha256,
                        "prev_hash": prev_hash,
                        "entry_hash": entry_hash,
                        "created_at": created_at,
                        "created_at_ts": created_at_ts.isoformat() if created_at_ts is not None else None,
                    },
                )
                conn.execute(text("COMMIT"))
            except Exception:
                try:
                    conn.execute(text("ROLLBACK"))
                except Exception:
                    pass
                raise

        return AuditChainEntry(
            seq=next_seq,
            event_id=event_id,
            task_id=task_id,
            step_index=step_index,
            actor_role=actor_role,
            actor_id=actor_id,
            event_kind=AuditEventKind(event_kind),
            target_url=target_url,
            payload_json=payload_json,
            frame_id=frame_id,
            frame_rel_path=frame_rel_path,
            frame_sha256=frame_sha256,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            created_at=created_at,
            created_at_ts=_parse_optional_utc_dt(created_at_ts),
        )

    def _row_to_entry(self, row: Any) -> AuditChainEntry:
        return AuditChainEntry(
            seq=int(row.seq),
            event_id=str(row.event_id),
            task_id=str(row.task_id),
            step_index=int(row.step_index),
            actor_role=str(row.actor_role),
            actor_id=str(row.actor_id),
            event_kind=AuditEventKind(str(row.event_kind)),
            target_url=str(row.target_url),
            payload_json=str(row.payload_json),
            frame_id=str(row.frame_id) if row.frame_id is not None else None,
            frame_rel_path=str(row.frame_rel_path) if row.frame_rel_path is not None else None,
            frame_sha256=str(row.frame_sha256) if row.frame_sha256 is not None else None,
            prev_hash=str(row.prev_hash),
            entry_hash=str(row.entry_hash),
            created_at=str(row.created_at),
            created_at_ts=_parse_optional_utc_dt(getattr(row, "created_at_ts", None)),
        )

    def list_entries(self, *, task_id: str | None = None) -> tuple[AuditChainEntry, ...]:
        """按 seq 顺序读取全量或指定任务的审计记录。"""
        tbl = qualified_table_name(self._engine, "audit", "audit_chain_entries")
        with self._engine.connect() as conn:
            if task_id is None:
                rows = conn.execute(
                    text(f"SELECT * FROM {tbl} ORDER BY seq ASC")
                ).fetchall()
            else:
                rows = conn.execute(
                    text(f"SELECT * FROM {tbl} WHERE task_id = :task_id ORDER BY seq ASC"),
                    {"task_id": task_id},
                ).fetchall()
        return tuple(self._row_to_entry(row) for row in rows)

    def list_entries_desc(
        self,
        *,
        before_seq: int | None = None,
        from_ts: datetime | None = None,
        to_ts: datetime | None = None,
        task_id: str | None = None,
        event_kind: str | None = None,
        limit: int | None = None,
    ) -> tuple[AuditChainEntry, ...]:
        """按 seq 倒序只读分页查询审计记录；时间过滤仅使用 created_at_ts（禁止使用 created_at 字符串）。"""
        if limit is not None and limit <= 0:
            return ()
        from_utc = _parse_optional_utc_dt(from_ts)
        to_utc = _parse_optional_utc_dt(to_ts)
        has_time_filter = (from_utc is not None) or (to_utc is not None)
        tbl = qualified_table_name(self._engine, "audit", "audit_chain_entries")

        base_clauses: list[str] = []
        params: dict[str, Any] = {}
        if task_id is not None:
            base_clauses.append("task_id = :task_id")
            params["task_id"] = task_id
        if event_kind is not None:
            base_clauses.append("event_kind = :event_kind")
            params["event_kind"] = event_kind

        if is_postgres_engine(self._engine):
            pg_clauses = list(base_clauses)
            pg_params = dict(params)
            if before_seq is not None:
                pg_clauses.append("seq < :before_seq")
                pg_params["before_seq"] = int(before_seq)
            if has_time_filter:
                pg_clauses.append("created_at_ts IS NOT NULL")
                if from_utc is not None:
                    pg_clauses.append("created_at_ts >= :from_ts")
                    pg_params["from_ts"] = from_utc
                if to_utc is not None:
                    pg_clauses.append("created_at_ts < :to_ts")
                    pg_params["to_ts"] = to_utc
            where_sql = f" WHERE {' AND '.join(pg_clauses)}" if pg_clauses else ""
            limit_sql = " LIMIT :limit" if limit is not None else ""
            if limit is not None:
                pg_params["limit"] = int(limit)
            with self._engine.connect() as conn:
                rows = conn.execute(
                    text(f"SELECT * FROM {tbl}{where_sql} ORDER BY seq DESC{limit_sql}"),
                    pg_params,
                ).fetchall()
            return tuple(self._row_to_entry(row) for row in rows)

        if not has_time_filter:
            sq_clauses = list(base_clauses)
            sq_params = dict(params)
            if before_seq is not None:
                sq_clauses.append("seq < :before_seq")
                sq_params["before_seq"] = int(before_seq)
            where_sql = f" WHERE {' AND '.join(sq_clauses)}" if sq_clauses else ""
            limit_sql = " LIMIT :limit" if limit is not None else ""
            if limit is not None:
                sq_params["limit"] = int(limit)
            with self._engine.connect() as conn:
                rows = conn.execute(
                    text(f"SELECT * FROM {tbl}{where_sql} ORDER BY seq DESC{limit_sql}"),
                    sq_params,
                ).fetchall()
            return tuple(self._row_to_entry(row) for row in rows)

        base_clauses.append("created_at_ts IS NOT NULL")
        cursor_seq = int(before_seq) if before_seq is not None else None
        chunk_size = max(int(limit) * 2, 200) if limit is not None else None
        matched: list[AuditChainEntry] = []
        with self._engine.connect() as conn:
            while True:
                sq_clauses = list(base_clauses)
                sq_params = dict(params)
                if cursor_seq is not None:
                    sq_clauses.append("seq < :cursor_seq")
                    sq_params["cursor_seq"] = cursor_seq
                where_sql = f" WHERE {' AND '.join(sq_clauses)}"
                limit_sql = " LIMIT :chunk_size" if chunk_size is not None else ""
                if chunk_size is not None:
                    sq_params["chunk_size"] = chunk_size
                rows = conn.execute(
                    text(f"SELECT * FROM {tbl}{where_sql} ORDER BY seq DESC{limit_sql}"),
                    sq_params,
                ).fetchall()
                if not rows:
                    break
                for row in rows:
                    entry = self._row_to_entry(row)
                    ts = entry.created_at_ts
                    if ts is None:
                        continue
                    if from_utc is not None and ts < from_utc:
                        continue
                    if to_utc is not None and ts >= to_utc:
                        continue
                    matched.append(entry)
                    if limit is not None and len(matched) >= limit:
                        return tuple(matched[:limit])
                if chunk_size is None or len(rows) < chunk_size:
                    break
                cursor_seq = int(rows[-1].seq)
        return tuple(matched)

    def verify_chain(self) -> ChainVerificationReport:
        """全量重算哈希链、序号连续性与 prev_hash 衔接关系。"""
        entries = self.list_entries()
        if not entries:
            return ChainVerificationReport(
                valid=True,
                total_entries=0,
                tip_hash=GENESIS_HASH,
            )

        expected_seq = 1
        expected_prev = GENESIS_HASH
        for entry in entries:
            if entry.seq != expected_seq:
                return ChainVerificationReport(
                    valid=False,
                    total_entries=len(entries),
                    first_broken_seq=expected_seq,
                    reason=f"序号断档：期望 seq={expected_seq}，实际 seq={entry.seq}",
                    tip_hash=expected_prev,
                )
            if entry.prev_hash != expected_prev:
                return ChainVerificationReport(
                    valid=False,
                    total_entries=len(entries),
                    first_broken_seq=entry.seq,
                    reason=f"前驱哈希断裂：seq={entry.seq}",
                    tip_hash=expected_prev,
                )
            expected_hash = compute_entry_hash(
                seq=entry.seq,
                event_id=entry.event_id,
                task_id=entry.task_id,
                step_index=entry.step_index,
                actor_role=entry.actor_role,
                actor_id=entry.actor_id,
                event_kind=entry.event_kind.value,
                target_url=entry.target_url,
                payload_json=entry.payload_json,
                frame_id=entry.frame_id,
                frame_rel_path=entry.frame_rel_path,
                frame_sha256=entry.frame_sha256,
                prev_hash=entry.prev_hash,
                created_at=entry.created_at,
            )
            if entry.entry_hash != expected_hash:
                return ChainVerificationReport(
                    valid=False,
                    total_entries=len(entries),
                    first_broken_seq=entry.seq,
                    reason=f"记录哈希校验失败（内容可能被篡改）：seq={entry.seq}",
                    tip_hash=expected_prev,
                )
            expected_seq += 1
            expected_prev = entry.entry_hash

        return ChainVerificationReport(
            valid=True,
            total_entries=len(entries),
            tip_hash=expected_prev,
        )

    def get_task_audit_bundle(
        self,
        task_id: str,
        *,
        frame_store: AuditFrameStore | None = None,
    ) -> TaskAuditBundle:
        """导出单任务完整审计取证包，并校验盘上录像帧 SHA-256 与策略回收依据。"""
        entries = self.list_entries(task_id=task_id)
        verification = self.verify_chain()

        reclaim_entries: dict[str, AuditChainEntry] = {}
        captured_frames: dict[str, AuditChainEntry] = {}
        for entry in entries:
            if entry.event_kind == AuditEventKind.FRAME_RECLAIMED and entry.frame_id:
                reclaim_entries[entry.frame_id] = entry
            elif entry.frame_id and entry.frame_rel_path:
                captured_frames.setdefault(entry.frame_id, entry)

        store = frame_store or AuditFrameStore()
        frame_statuses: list[FrameRetentionStatus] = []
        for frame_id, cap in captured_frames.items():
            assert cap.frame_rel_path is not None
            try:
                frame_path = store.resolve_frame_path(cap.frame_rel_path)
            except ValueError:
                frame_path = Path(cap.frame_rel_path)

            if frame_path.exists() and frame_path.is_file():
                actual_sha = hashlib.sha256(frame_path.read_bytes()).hexdigest()
                if cap.frame_sha256 and actual_sha == cap.frame_sha256:
                    status = FrameStatusKind.ON_DISK
                else:
                    status = FrameStatusKind.TAMPERED
                frame_statuses.append(
                    FrameRetentionStatus(
                        frame_id=frame_id,
                        frame_rel_path=cap.frame_rel_path,
                        recorded_sha256=cap.frame_sha256,
                        actual_sha256=actual_sha,
                        status=status,
                    )
                )
                continue

            reclaim_entry = reclaim_entries.get(frame_id)
            if reclaim_entry is not None:
                reason_val: ReclaimReason | None = None
                reclaimed_at = reclaim_entry.created_at
                try:
                    payload_obj = json.loads(reclaim_entry.payload_json)
                    raw_reason = payload_obj.get("reason")
                    if raw_reason:
                        reason_val = ReclaimReason(str(raw_reason))
                    if payload_obj.get("reclaimed_at"):
                        reclaimed_at = str(payload_obj["reclaimed_at"])
                except Exception:
                    pass
                frame_statuses.append(
                    FrameRetentionStatus(
                        frame_id=frame_id,
                        frame_rel_path=cap.frame_rel_path,
                        recorded_sha256=cap.frame_sha256,
                        actual_sha256=None,
                        status=FrameStatusKind.RECLAIMED_BY_POLICY,
                        reclaim_reason=reason_val,
                        reclaimed_at=reclaimed_at,
                    )
                )
            else:
                frame_statuses.append(
                    FrameRetentionStatus(
                        frame_id=frame_id,
                        frame_rel_path=cap.frame_rel_path,
                        recorded_sha256=cap.frame_sha256,
                        actual_sha256=None,
                        status=FrameStatusKind.MISSING_UNEXPLAINED,
                    )
                )

        return TaskAuditBundle(
            task_id=task_id,
            entries=entries,
            frame_statuses=tuple(frame_statuses),
            chain_verification=verification,
        )

    def close(self) -> None:
        """释放底层 SQLAlchemy 连接池（Windows 下清理临时库前调用）。"""
        self._engine.dispose()
