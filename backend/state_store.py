# -*- coding: utf-8 -*-
"""W08 · 后端多租户业务投影库（backend.db）、Vault 租户隔离过滤与审计链统一出口网关。"""
from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from decimal import Decimal, ROUND_HALF_UP
import json
import logging
from pathlib import Path
import secrets
import threading
from typing import Any, Mapping, Sequence

from sqlalchemy import Boolean, Integer, String, Text, UniqueConstraint, case, delete, func, select, text, update
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from backend.models import LEGACY_ROLE_MAP, ApprovalRecordStatus, BackendTaskStatus
from core.audit_chain_store import AuditChainStore
from core.audit_frame_store import AuditFrameStore
from core.audit_models import (
    AuditChainEntry,
    AuditEventKind,
    FrameRetentionStatus,
    FrameStatusKind,
    TaskAuditBundle,
)
from core.credential_vault import AuthorizationSpec, VaultAuditEntry
from core.db_engine import (
    PgNumericDecimalStr,
    PgTimestamptzIsoStr,
    create_db_engine,
    ensure_schema_exists,
)
from core.settings import AppSettings


class AuditTenantMissingError(ValueError):
    """写链时缺少有效 tenant_id 即物理拒写（fail-closed）。"""


class TenantIsolationViolationError(PermissionError):
    """跨租户访问任务、审批单、取证包或未隔离审计数据时抛出。"""


class AuditPersistenceError(RuntimeError):
    """审计链写入失败或防篡改入链受阻时抛出（fail-closed 中止任务）。"""


_LOGGER = logging.getLogger(__name__)


class _StateBase(DeclarativeBase):
    pass


class BackendTaskModel(_StateBase):
    """任务运行态投影表（以 audit.db 为唯一权威账本的可重建投影，支持 PG16 与 SQLite）。"""

    __tablename__ = "backend_tasks"
    __table_args__ = {"schema": "backend"}

    task_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    initiator_id: Mapped[str] = mapped_column(String(64), nullable=False)
    initiator_role: Mapped[str] = mapped_column(String(32), nullable=False)
    profile_id: Mapped[str] = mapped_column(String(64), nullable=False)
    credential_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tier: Mapped[str] = mapped_column(String(32), nullable=False)
    category_code: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True, default=None)
    instruction: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    circuit_break_reason: Mapped[str] = mapped_column(String(32), nullable=False, default="NONE")
    steps_used: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    vision_calls_used: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_cost_rmb: Mapped[str] = mapped_column(PgNumericDecimalStr(scale=4), nullable=False, default="0.0000")
    amount_columns_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    quantity_columns_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    attachment_paths_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    expected_fields_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    clarification_questions_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    receipt_summary_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    pending_approval_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    active_session_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    suspended_since_iso: Mapped[str | None] = mapped_column(PgTimestamptzIsoStr(), nullable=True)
    error_message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    security_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    orchestration_mode: Mapped[str] = mapped_column(String(24), nullable=False, default="SINGLE")
    parent_task_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True, default=None)
    subtask_key: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
    depends_on_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    updated_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)


class BackendApprovalModel(_StateBase):
    """L3 高危拦截审批单投影表（支持单审与租户双人复核会签 + 语义指纹重定位）。"""

    __tablename__ = "backend_approvals"
    __table_args__ = {"schema": "backend"}

    approval_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    task_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    profile_id: Mapped[str] = mapped_column(String(64), nullable=False)
    initiator_id: Mapped[str] = mapped_column(String(64), nullable=False)
    initiator_role: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    dual_review_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    approval_stage: Mapped[str] = mapped_column(String(32), nullable=False, default="AWAITING_FIRST")
    first_approver_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    first_approver_role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    first_comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    first_signed_at_iso: Mapped[str | None] = mapped_column(PgTimestamptzIsoStr(), nullable=True)
    second_approver_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    second_decision: Mapped[str | None] = mapped_column(String(16), nullable=True)
    second_comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    second_signed_at_iso: Mapped[str | None] = mapped_column(PgTimestamptzIsoStr(), nullable=True)
    target_label: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    page_url: Mapped[str] = mapped_column(Text, nullable=False, default="")
    target_semantic_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    challenge_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    reconciliation_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    roi_image_base64: Mapped[str] = mapped_column(Text, nullable=False, default="")
    pending_action_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    reissued_from: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    expires_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    updated_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)


class TenantVaultBindingModel(_StateBase):
    """凭证/电子授权与租户归属映射表（供 /api/v1/audit/vault 执行 default-deny 过滤）。"""

    __tablename__ = "tenant_vault_bindings"
    __table_args__ = (
        UniqueConstraint("resource_type", "resource_id", name="uq_vault_res_binding"),
        {"schema": "backend"},
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    resource_type: Mapped[str] = mapped_column(String(32), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)


class FrameTaskBindingModel(_StateBase):
    """审计帧 frame_id -> (task_id, tenant_id) 反查索引，服务 FRAME_RECLAIMED 唯一豁免归属核验。"""

    __tablename__ = "frame_task_bindings"
    __table_args__ = {"schema": "backend"}

    frame_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    task_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    frame_rel_path: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)


class BackendAuthorizationModel(_StateBase):
    """租户电子授权书投影表（避免越过 W03 接口直接读 vault 私有表，并绑定 tenant_id）。"""

    __tablename__ = "backend_authorizations"
    __table_args__ = {"schema": "backend"}

    authorization_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    grantor_name: Mapped[str] = mapped_column(String(128), nullable=False)
    grantee_role: Mapped[str] = mapped_column(String(32), nullable=False)
    allowlist_profile_id: Mapped[str] = mapped_column(String(64), nullable=False)
    allowed_actions_json: Mapped[str] = mapped_column(Text, nullable=False)
    max_single_amount_yuan: Mapped[str | None] = mapped_column(PgNumericDecimalStr(scale=2), nullable=True)
    valid_from_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    valid_until_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)


class BackendAllowlistProfileModel(_StateBase):
    """W16 · 租户级域名白名单模板（内置 YAML 模板仍由全局 guard 承载）。"""

    __tablename__ = "backend_allowlist_profiles"
    __table_args__ = {"schema": "backend"}

    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    profile_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    track: Mapped[str] = mapped_column(String(32), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    authorization_id: Mapped[str] = mapped_column(String(64), nullable=False)
    valid_until: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    allowed_hosts_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    auth_redirect_hosts_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    path_prefixes_json: Mapped[str] = mapped_column(Text, nullable=False, default='["/"]')
    default_start_url: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    updated_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    updated_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)


class TaskCostLedgerModel(_StateBase):
    """任务级两列成本与视觉路由来源增量投影表（归属 _StateBase，与 W11 15 表独立并存）。"""

    __tablename__ = "task_cost_ledgers"
    __table_args__ = {"schema": "backend"}

    task_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    model_source: Mapped[str] = mapped_column(String(16), nullable=False, default="CATALOG")
    has_byok_usage: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    tenant_cost_rmb: Mapped[str | None] = mapped_column(String(32), nullable=True)
    tenant_cost_status: Mapped[str] = mapped_column(String(16), nullable=False, default="UNKNOWN")
    vision_route_sources_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    updated_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)


class BatchJobModel(_StateBase):
    """批量任务主表（归属 _StateBase，PG16/SQLite 双驱动持久化，不引入 Redis）。"""

    __tablename__ = "batch_jobs"
    __table_args__ = {"schema": "backend"}

    batch_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_role: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    execution_mode: Mapped[str] = mapped_column(String(16), nullable=False)
    schedule_mode: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    profile_id: Mapped[str] = mapped_column(String(64), nullable=False)
    credential_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    script_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    script_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tier: Mapped[str] = mapped_column(String(16), nullable=False)
    start_url: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source_filename: Mapped[str] = mapped_column(String(256), nullable=False)
    source_file_format: Mapped[str] = mapped_column(String(16), nullable=False)
    source_encoding: Mapped[str] = mapped_column(String(32), nullable=False)
    source_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    column_mapping_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    instruction_template: Mapped[str] = mapped_column(Text, nullable=False, default="")
    instruction_column: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    amount_columns_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    quantity_columns_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    total_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    pending_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    running_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    suspended_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    completed_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cancelled_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    expired_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    max_cost_rmb: Mapped[str | None] = mapped_column(PgNumericDecimalStr(scale=4), nullable=True)
    platform_cost_rmb: Mapped[str] = mapped_column(PgNumericDecimalStr(scale=4), nullable=False, default="0.0000")
    tenant_cost_rmb: Mapped[str | None] = mapped_column(String(32), nullable=True)
    tenant_cost_status: Mapped[str] = mapped_column(String(16), nullable=False, default="UNKNOWN")
    started_at_iso: Mapped[str | None] = mapped_column(PgTimestamptzIsoStr(), nullable=True)
    finished_at_iso: Mapped[str | None] = mapped_column(PgTimestamptzIsoStr(), nullable=True)
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    updated_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)


class BatchItemModel(_StateBase):
    """批量任务行级队列明细表（(batch_id, row_index) 唯一幂等约束）。"""

    __tablename__ = "batch_items"
    __table_args__ = (
        UniqueConstraint("batch_id", "row_index", name="uq_batch_item_row"),
        {"schema": "backend"},
    )

    item_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    batch_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    row_index: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    suspended_kind: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    task_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    parked_approval_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_retries: Mapped[int] = mapped_column(Integer, nullable=False, default=2)
    error_retryable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    row_payload_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    error_code: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    error_message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    receipt_summary_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    platform_cost_rmb: Mapped[str] = mapped_column(PgNumericDecimalStr(scale=4), nullable=False, default="0.0000")
    tenant_cost_rmb: Mapped[str | None] = mapped_column(String(32), nullable=True)
    tenant_cost_status: Mapped[str] = mapped_column(String(16), nullable=False, default="UNKNOWN")
    is_offpeak_routed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    updated_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)


class HttpTrafficLogModel(_StateBase):
    """W22 · HTTP 接口流量脱敏日志表（按租户隔离，支持 FIFO 裁剪）。"""

    __tablename__ = "http_traffic_logs"
    __table_args__ = {"schema": "backend"}

    log_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False, default="")
    user_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    actor_role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    method: Mapped[str] = mapped_column(String(12), nullable=False)
    path: Mapped[str] = mapped_column(String(256), index=True, nullable=False)
    query_redacted: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    status_code: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    client_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    request_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    response_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), index=True, nullable=False)


class UserNotificationModel(_StateBase):
    """W23 · 全局站内个人通知表（按 tenant_id + user_id 严格隔离，PG 第 23 表）。"""

    __tablename__ = "user_notifications"
    __table_args__ = {"schema": "backend"}

    notification_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    user_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    category: Mapped[str] = mapped_column(String(24), nullable=False)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False, default="")
    related_type: Mapped[str] = mapped_column(String(32), nullable=False, default="task")
    related_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_read: Mapped[bool] = mapped_column(Boolean, index=True, nullable=False, default=False)
    read_at_iso: Mapped[str | None] = mapped_column(PgTimestamptzIsoStr(), nullable=True)
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), index=True, nullable=False)


class TenantDictionaryModel(_StateBase):
    """W23 · 租户数据字典表（task_category / department / position，PG 第 24 表）。"""

    __tablename__ = "tenant_dictionaries"
    __table_args__ = (
        UniqueConstraint("tenant_id", "dict_type", "code", name="uq_tenant_dict_code"),
        {"schema": "backend"},
    )

    dict_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    dict_type: Mapped[str] = mapped_column(String(32), nullable=False)
    code: Mapped[str] = mapped_column(String(64), nullable=False)
    label: Mapped[str] = mapped_column(String(64), nullable=False)
    sort_order: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)
    updated_at_iso: Mapped[str] = mapped_column(PgTimestamptzIsoStr(), nullable=False)


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(UTC)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _to_optional_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class BackendStateStore:
    """多租户任务、审批、Vault 归属与帧索引持久化存储。"""

    def __init__(
        self,
        *,
        db_path: Path | str | None = None,
        engine: Engine | None = None,
        database_url: str | None = None,
        settings: AppSettings | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._audit_gateway: Any | None = None
        if engine is not None:
            self._engine = engine
            self._owns_engine = False
        else:
            self._engine = create_db_engine(
                database_url=database_url,
                sqlite_path=db_path or "data/backend/backend.db",
                settings=settings,
                enable_sqlite_wal=True,
            )
            self._owns_engine = True

        ensure_schema_exists(self._engine, "backend")
        _StateBase.metadata.create_all(self._engine)
        self._ensure_w19_columns()
        self._migrate_legacy_roles()
        self._session_factory = sessionmaker(bind=self._engine, expire_on_commit=False, future=True)

    def _ensure_w19_columns(self) -> None:
        with self._lock, self._engine.begin() as conn:
            if conn.dialect.name == "sqlite":
                cols = {
                    str(r[1])
                    for r in conn.execute(text("PRAGMA table_info(backend_allowlist_profiles)")).fetchall()
                }
                if "default_start_url" not in cols:
                    conn.execute(
                        text("ALTER TABLE backend_allowlist_profiles ADD COLUMN default_start_url TEXT NOT NULL DEFAULT ''")
                    )
                task_cols = {
                    str(r[1])
                    for r in conn.execute(text("PRAGMA table_info(backend_tasks)")).fetchall()
                }
                if task_cols and "total_tokens" not in task_cols:
                    conn.execute(
                        text("ALTER TABLE backend_tasks ADD COLUMN total_tokens INTEGER NOT NULL DEFAULT 0")
                    )
                if task_cols and "category_code" not in task_cols:
                    conn.execute(
                        text("ALTER TABLE backend_tasks ADD COLUMN category_code VARCHAR(64)")
                    )
                if task_cols and "orchestration_mode" not in task_cols:
                    conn.execute(
                        text("ALTER TABLE backend_tasks ADD COLUMN orchestration_mode VARCHAR(24) NOT NULL DEFAULT 'SINGLE'")
                    )
                if task_cols and "parent_task_id" not in task_cols:
                    conn.execute(
                        text("ALTER TABLE backend_tasks ADD COLUMN parent_task_id VARCHAR(64)")
                    )
                if task_cols and "subtask_key" not in task_cols:
                    conn.execute(
                        text("ALTER TABLE backend_tasks ADD COLUMN subtask_key VARCHAR(64)")
                    )
                if task_cols and "depends_on_json" not in task_cols:
                    conn.execute(
                        text("ALTER TABLE backend_tasks ADD COLUMN depends_on_json TEXT NOT NULL DEFAULT '[]'")
                    )
                if task_cols:
                    conn.execute(
                        text("CREATE INDEX IF NOT EXISTS ix_backend_tasks_parent_task_id ON backend_tasks (parent_task_id)")
                    )
            else:
                conn.execute(
                    text(
                        "ALTER TABLE backend.backend_allowlist_profiles ADD COLUMN IF NOT EXISTS default_start_url TEXT NOT NULL DEFAULT ''"
                    )
                )
                conn.execute(
                    text(
                        "ALTER TABLE backend.backend_tasks ADD COLUMN IF NOT EXISTS total_tokens INTEGER NOT NULL DEFAULT 0"
                    )
                )
                conn.execute(
                    text(
                        "ALTER TABLE backend.backend_tasks ADD COLUMN IF NOT EXISTS category_code VARCHAR(64)"
                    )
                )
                conn.execute(
                    text(
                        "ALTER TABLE backend.backend_tasks ADD COLUMN IF NOT EXISTS orchestration_mode VARCHAR(24) NOT NULL DEFAULT 'SINGLE'"
                    )
                )
                conn.execute(
                    text(
                        "ALTER TABLE backend.backend_tasks ADD COLUMN IF NOT EXISTS parent_task_id VARCHAR(64)"
                    )
                )
                conn.execute(
                    text(
                        "ALTER TABLE backend.backend_tasks ADD COLUMN IF NOT EXISTS subtask_key VARCHAR(64)"
                    )
                )
                conn.execute(
                    text(
                        "ALTER TABLE backend.backend_tasks ADD COLUMN IF NOT EXISTS depends_on_json TEXT NOT NULL DEFAULT '[]'"
                    )
                )
                conn.execute(
                    text(
                        "CREATE INDEX IF NOT EXISTS ix_backend_backend_tasks_parent_task_id ON backend.backend_tasks (parent_task_id)"
                    )
                )

    def _migrate_legacy_roles(self) -> None:
        with self._lock, self._engine.begin() as conn:
            for old_role, new_role in LEGACY_ROLE_MAP.items():
                conn.execute(
                    update(BackendTaskModel)
                    .where(BackendTaskModel.initiator_role == old_role)
                    .values(initiator_role=new_role)
                )
                conn.execute(
                    update(BackendApprovalModel)
                    .where(BackendApprovalModel.initiator_role == old_role)
                    .values(initiator_role=new_role)
                )
                conn.execute(
                    update(BackendApprovalModel)
                    .where(BackendApprovalModel.first_approver_role == old_role)
                    .values(first_approver_role=new_role)
                )
                conn.execute(
                    update(BatchJobModel)
                    .where(BatchJobModel.created_by_role == old_role)
                    .values(created_by_role=new_role)
                )
                conn.execute(
                    update(BackendAuthorizationModel)
                    .where(BackendAuthorizationModel.grantee_role == old_role)
                    .values(grantee_role=new_role)
                )

    def close(self) -> None:
        if self._owns_engine:
            self._engine.dispose()

    def bind_vault_resource(
        self,
        *,
        resource_type: str,
        resource_id: str,
        tenant_id: str,
        now: datetime | None = None,
    ) -> None:
        clean_tid = tenant_id.strip()
        clean_rid = resource_id.strip()
        if not clean_tid or not clean_rid or clean_rid == "*":
            raise ValueError("绑定 Vault 资源归属禁止空值或通配符 '*'")
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            existing = db.scalar(
                select(TenantVaultBindingModel).where(
                    TenantVaultBindingModel.resource_type == resource_type,
                    TenantVaultBindingModel.resource_id == clean_rid,
                )
            )
            if existing is not None:
                if existing.tenant_id != clean_tid:
                    raise TenantIsolationViolationError(
                        f"Vault {resource_type}={clean_rid!r} 已绑定至其他租户"
                    )
                return
            db.add(
                TenantVaultBindingModel(
                    resource_type=resource_type,
                    resource_id=clean_rid,
                    tenant_id=clean_tid,
                    created_at_iso=now_iso,
                )
            )
            db.commit()

    def get_resource_tenant(self, resource_type: str, resource_id: str) -> str | None:
        clean_rid = (resource_id or "").strip()
        if not clean_rid or clean_rid == "*":
            return None
        with self._lock, self._session_factory() as db:
            row = db.scalar(
                select(TenantVaultBindingModel).where(
                    TenantVaultBindingModel.resource_type == resource_type,
                    TenantVaultBindingModel.resource_id == clean_rid,
                )
            )
            return row.tenant_id if row is not None else None

    def delete_vault_resource_binding(self, *, resource_type: str, resource_id: str, tenant_id: str) -> bool:
        """审计失败回滚时移除本次自动创建资源的租户绑定（严格校验归属）。"""
        clean_type = (resource_type or "").strip()
        clean_rid = (resource_id or "").strip()
        clean_tid = (tenant_id or "").strip()
        if not clean_type or not clean_rid or clean_rid == "*" or not clean_tid:
            return False
        with self._lock, self._session_factory() as db:
            row = db.scalar(
                select(TenantVaultBindingModel).where(
                    TenantVaultBindingModel.resource_type == clean_type,
                    TenantVaultBindingModel.resource_id == clean_rid,
                )
            )
            if row is None:
                return False
            if row.tenant_id != clean_tid:
                raise TenantIsolationViolationError(
                    f"Vault {clean_type}={clean_rid!r} 绑定归属其他租户"
                )
            db.delete(row)
            db.commit()
            return True

    def list_vault_resource_ids_for_tenant(self, tenant_id: str) -> tuple[set[str], set[str]]:
        """只读查询租户名下已绑定的凭证与授权 ID 集合（default-deny）。"""
        clean_tid = tenant_id.strip()
        if not clean_tid:
            return set(), set()
        with self._lock, self._session_factory() as db:
            rows = list(
                db.scalars(
                    select(TenantVaultBindingModel).where(TenantVaultBindingModel.tenant_id == clean_tid)
                ).all()
            )
        owned_creds = {r.resource_id for r in rows if r.resource_type == "credential"}
        owned_auths = {r.resource_id for r in rows if r.resource_type == "authorization"}
        return owned_creds, owned_auths

    def list_tenant_authorizations_map_readonly(
        self,
        tenant_id: str,
        authorization_ids: Sequence[str] | None = None,
    ) -> dict[str, BackendAuthorizationModel]:
        """只读查询当前租户已绑定授权记录（default-deny，供 Vault 摘要复用）。"""
        clean_tid = tenant_id.strip()
        if not clean_tid:
            return {}
        _, owned_auths = self.list_vault_resource_ids_for_tenant(clean_tid)
        if not owned_auths:
            return {}
        if authorization_ids is not None:
            requested = {str(aid).strip() for aid in authorization_ids if str(aid).strip()}
            target_ids = owned_auths & requested
        else:
            target_ids = owned_auths
        if not target_ids:
            return {}
        with self._lock, self._session_factory() as db:
            stmt = select(BackendAuthorizationModel).where(
                BackendAuthorizationModel.tenant_id == clean_tid,
                BackendAuthorizationModel.authorization_id.in_(sorted(target_ids)),
            )
            rows = list(db.scalars(stmt).all())
        return {row.authorization_id: row for row in rows}

    def save_authorization_projection(self, tenant_id: str, spec: AuthorizationSpec) -> None:
        with self._lock, self._session_factory() as db:
            existing = db.get(BackendAuthorizationModel, spec.authorization_id)
            if existing is None:
                db.add(
                    BackendAuthorizationModel(
                        authorization_id=spec.authorization_id,
                        tenant_id=tenant_id.strip(),
                        grantor_name=spec.grantor_name,
                        grantee_role=spec.grantee_role,
                        allowlist_profile_id=spec.allowlist_profile_id,
                        allowed_actions_json=json.dumps(list(spec.allowed_actions), ensure_ascii=False),
                        max_single_amount_yuan=(
                            f"{spec.max_single_amount_yuan:.2f}" if spec.max_single_amount_yuan is not None else None
                        ),
                        valid_from_iso=_ensure_utc(spec.valid_from).isoformat(),
                        valid_until_iso=_ensure_utc(spec.valid_until).isoformat(),
                        revoked=spec.revoked,
                        created_at_iso=_ensure_utc(spec.created_at).isoformat(),
                    )
                )
            else:
                if existing.tenant_id != tenant_id.strip():
                    raise TenantIsolationViolationError(
                        f"Authorization {spec.authorization_id!r} 归属其他租户"
                    )
                existing.revoked = spec.revoked
            db.commit()

    def list_allowlist_profiles(
        self,
        tenant_id: str,
        *,
        include_disabled: bool = True,
    ) -> list[BackendAllowlistProfileModel]:
        clean_tid = tenant_id.strip()
        if not clean_tid:
            return []
        with self._lock, self._session_factory() as db:
            rows = list(
                db.scalars(
                    select(BackendAllowlistProfileModel)
                    .where(BackendAllowlistProfileModel.tenant_id == clean_tid)
                    .order_by(BackendAllowlistProfileModel.created_at_iso, BackendAllowlistProfileModel.profile_id)
                ).all()
            )
        if include_disabled:
            return rows
        return [r for r in rows if r.enabled]

    def get_allowlist_profile(self, tenant_id: str, profile_id: str) -> BackendAllowlistProfileModel | None:
        clean_tid = tenant_id.strip()
        clean_pid = profile_id.strip()
        if not clean_tid or not clean_pid:
            return None
        with self._lock, self._session_factory() as db:
            return db.get(BackendAllowlistProfileModel, (clean_tid, clean_pid))

    def delete_allowlist_profile(self, tenant_id: str, profile_id: str) -> bool:
        """删除本租户模板（仅用于审计失败回滚；不存在时返回 False）。"""
        clean_tid = tenant_id.strip()
        clean_pid = profile_id.strip()
        if not clean_tid or not clean_pid:
            return False
        with self._lock, self._session_factory() as db:
            row = db.get(BackendAllowlistProfileModel, (clean_tid, clean_pid))
            if row is None:
                return False
            db.delete(row)
            db.commit()
            return True

    def get_allowlist_profile_any_tenant(self, profile_id: str) -> BackendAllowlistProfileModel | None:
        clean_pid = profile_id.strip()
        if not clean_pid:
            return None
        with self._lock, self._session_factory() as db:
            return db.scalar(
                select(BackendAllowlistProfileModel)
                .where(BackendAllowlistProfileModel.profile_id == clean_pid)
                .limit(1)
            )

    def upsert_allowlist_profile(
        self,
        *,
        tenant_id: str,
        profile_id: str,
        name: str,
        track: str,
        enabled: bool,
        authorization_id: str,
        valid_until: datetime,
        allowed_hosts: Sequence[Mapping[str, Any]],
        auth_redirect_hosts: Sequence[Mapping[str, Any]],
        path_prefixes: Sequence[str],
        default_start_url: str = "",
        actor_user_id: str,
        now: datetime | None = None,
    ) -> BackendAllowlistProfileModel:
        clean_tid = tenant_id.strip()
        clean_pid = profile_id.strip()
        if not clean_tid or not clean_pid:
            raise ValueError("tenant_id 与 profile_id 不能为空")
        now_iso = _ensure_utc(now).isoformat()
        valid_until_iso = _ensure_utc(valid_until).isoformat()
        allowed_json = json.dumps([dict(x) for x in allowed_hosts], ensure_ascii=False)
        redirect_json = json.dumps([dict(x) for x in auth_redirect_hosts], ensure_ascii=False)
        path_json = json.dumps([str(x) for x in path_prefixes], ensure_ascii=False)
        clean_start_url = (default_start_url or "").strip()
        with self._lock, self._session_factory() as db:
            row = db.get(BackendAllowlistProfileModel, (clean_tid, clean_pid))
            if row is None:
                row = BackendAllowlistProfileModel(
                    tenant_id=clean_tid,
                    profile_id=clean_pid,
                    name=name.strip(),
                    track=track.strip(),
                    enabled=bool(enabled),
                    authorization_id=authorization_id.strip(),
                    valid_until=valid_until_iso,
                    allowed_hosts_json=allowed_json,
                    auth_redirect_hosts_json=redirect_json,
                    path_prefixes_json=path_json,
                    default_start_url=clean_start_url,
                    created_by=actor_user_id.strip(),
                    updated_by=actor_user_id.strip(),
                    created_at_iso=now_iso,
                    updated_at_iso=now_iso,
                )
                db.add(row)
            else:
                row.name = name.strip()
                row.track = track.strip()
                row.enabled = bool(enabled)
                row.authorization_id = authorization_id.strip()
                row.valid_until = valid_until_iso
                row.allowed_hosts_json = allowed_json
                row.auth_redirect_hosts_json = redirect_json
                row.path_prefixes_json = path_json
                row.default_start_url = clean_start_url
                row.updated_by = actor_user_id.strip()
                row.updated_at_iso = now_iso
            db.commit()
            db.refresh(row)
            return row

    def set_allowlist_profile_enabled(
        self,
        *,
        tenant_id: str,
        profile_id: str,
        enabled: bool,
        actor_user_id: str,
        now: datetime | None = None,
    ) -> BackendAllowlistProfileModel | None:
        clean_tid = tenant_id.strip()
        clean_pid = profile_id.strip()
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            row = db.get(BackendAllowlistProfileModel, (clean_tid, clean_pid))
            if row is None:
                return None
            row.enabled = bool(enabled)
            row.updated_by = actor_user_id.strip()
            row.updated_at_iso = now_iso
            db.commit()
            db.refresh(row)
            return row

    def mark_authorization_revoked(self, authorization_id: str, *, tenant_id: str) -> None:
        with self._lock, self._session_factory() as db:
            row = db.get(BackendAuthorizationModel, authorization_id)
            if row is None or row.tenant_id != tenant_id:
                raise TenantIsolationViolationError(f"无权吊销非本租户授权 {authorization_id!r}")
            row.revoked = True
            db.commit()

    def get_authorization_for_tenant(self, authorization_id: str, *, tenant_id: str) -> AuthorizationSpec | None:
        with self._lock, self._session_factory() as db:
            row = db.get(BackendAuthorizationModel, authorization_id)
        if row is None:
            return None
        if row.tenant_id != tenant_id:
            raise TenantIsolationViolationError(f"跨租户越权读取授权 {authorization_id!r}")
        return AuthorizationSpec(
            authorization_id=row.authorization_id,
            grantor_name=row.grantor_name,
            grantee_role=row.grantee_role,
            allowlist_profile_id=row.allowlist_profile_id,
            allowed_actions=tuple(json.loads(row.allowed_actions_json)),
            max_single_amount_yuan=Decimal(row.max_single_amount_yuan) if row.max_single_amount_yuan else None,
            valid_from=_ensure_utc(datetime.fromisoformat(row.valid_from_iso)),
            valid_until=_ensure_utc(datetime.fromisoformat(row.valid_until_iso)),
            revoked=bool(row.revoked),
            created_at=_ensure_utc(datetime.fromisoformat(row.created_at_iso)),
        )

    def list_authorizations_for_tenant(self, tenant_id: str) -> list[BackendAuthorizationModel]:
        with self._lock, self._session_factory() as db:
            stmt = (
                select(BackendAuthorizationModel)
                .where(BackendAuthorizationModel.tenant_id == tenant_id.strip())
                .order_by(BackendAuthorizationModel.created_at_iso.asc())
            )
            return list(db.scalars(stmt).all())

    def list_active_authorizations_for_profile(
        self,
        tenant_id: str,
        allowlist_profile_id: str,
        *,
        now: datetime | None = None,
    ) -> list[BackendAuthorizationModel]:
        now_dt = _ensure_utc(now)
        clean_pid = allowlist_profile_id.strip()
        rows = self.list_authorizations_for_tenant(tenant_id)
        active_rows: list[BackendAuthorizationModel] = []
        for r in reversed(rows):
            if r.allowlist_profile_id != clean_pid or bool(r.revoked):
                continue
            vf = _ensure_utc(datetime.fromisoformat(str(r.valid_from_iso)))
            vu = _ensure_utc(datetime.fromisoformat(str(r.valid_until_iso)))
            if vf <= now_dt <= vu:
                active_rows.append(r)
        return active_rows

    def filter_vault_audit_logs_for_tenant(
        self,
        tenant_id: str,
        entries: Sequence[VaultAuditEntry],
    ) -> list[dict[str, Any]]:
        """对无 tenant_id 的底层 Vault 日志执行 default-deny 过滤，拦截通配符 '*' 与无主记录。"""
        clean_tid = tenant_id.strip()
        out: list[dict[str, Any]] = []
        with self._lock, self._session_factory() as db:
            rows = list(db.scalars(select(TenantVaultBindingModel).where(TenantVaultBindingModel.tenant_id == clean_tid)).all())
        owned_creds = {r.resource_id for r in rows if r.resource_type == "credential"}
        owned_auths = {r.resource_id for r in rows if r.resource_type == "authorization"}

        for e in entries:
            if e.credential_id == "*":
                continue
            cred_ok = bool(e.credential_id and e.credential_id in owned_creds)
            auth_ok = bool(e.authorization_id and e.authorization_id in owned_auths)
            if not cred_ok:
                continue
            if e.authorization_id and e.authorization_id != "*" and not auth_ok:
                continue
            out.append(
                {
                    "audit_id": e.audit_id,
                    "timestamp_iso": e.timestamp_iso,
                    "task_id": e.task_id,
                    "actor_role": e.actor_role,
                    "credential_id": e.credential_id,
                    "authorization_id": e.authorization_id,
                    "target_url": e.target_url,
                    "action": e.action,
                    "outcome": e.outcome,
                    "reason": e.reason,
                    "tenant_id": clean_tid,
                }
            )
        return out

    def bind_frame_task(
        self,
        *,
        frame_id: str,
        task_id: str,
        tenant_id: str,
        frame_rel_path: str = "",
        now: datetime | None = None,
    ) -> None:
        if not frame_id or not task_id or not tenant_id:
            return
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            if db.get(FrameTaskBindingModel, frame_id) is None:
                db.add(
                    FrameTaskBindingModel(
                        frame_id=frame_id,
                        task_id=task_id,
                        tenant_id=tenant_id,
                        frame_rel_path=frame_rel_path,
                        created_at_iso=now_iso,
                    )
                )
                db.commit()

    def _resolve_frame_binding(
        self,
        frame_id: str | None,
        task_id: str,
        *,
        expected_tenant_id: str | None = None,
    ) -> tuple[str | None, dict[str, Any] | None]:
        """严格三分支核验录像帧归属，返回 (tenant_id, alert_payload_or_none)。"""
        clean_fid = str(frame_id or "").strip()
        if not clean_fid:
            return None, None
        with self._lock, self._session_factory() as db:
            fb = db.get(FrameTaskBindingModel, clean_fid)
            task = db.get(BackendTaskModel, task_id)

        if fb is None:
            return None, None

        task_tid = task.tenant_id if task is not None else ""
        if (
            fb.task_id == task_id
            and task is not None
            and fb.tenant_id == task.tenant_id
            and (expected_tenant_id is None or fb.tenant_id == expected_tenant_id)
        ):
            return fb.tenant_id, None

        alert_tid = (expected_tenant_id or task_tid or fb.tenant_id).strip()
        if not alert_tid:
            return None, None
        return None, {
            "alert_tenant_id": alert_tid,
            "payload": {
                "reason": "TENANT_ISOLATION_VIOLATION",
                "frame_id": clean_fid,
                "task_id": task_id,
                "bound_task_id": fb.task_id,
                "bound_tenant_id": fb.tenant_id,
                "expected_tenant_id": expected_tenant_id or task_tid,
            },
        }

    def resolve_frame_tenant(
        self,
        frame_id: str | None,
        task_id: str,
        *,
        expected_tenant_id: str | None = None,
        audit_gateway: Any | None = None,
    ) -> str | None:
        """严格三分支反查录像帧真实归属租户（严禁使用 task.tenant_id 兜底）。"""
        owner_tid, alert_info = self._resolve_frame_binding(
            frame_id,
            task_id,
            expected_tenant_id=expected_tenant_id,
        )
        if alert_info is not None:
            gw = audit_gateway or self._audit_gateway
            alert_tid = str(alert_info.get("alert_tenant_id") or "").strip()
            if gw is not None and alert_tid:
                gw.append_tenant_event(
                    tenant_id=alert_tid,
                    task_id=task_id,
                    actor_role="SYSTEM",
                    actor_id="audit-guard",
                    event_kind=AuditEventKind.SECURITY_ALERT,
                    payload=alert_info["payload"],
                )
        return owner_tid

    def resolve_frame_tenant_readonly(
        self,
        frame_id: str | None,
        task_id: str,
        *,
        expected_tenant_id: str | None = None,
    ) -> str | None:
        """只读三分支反查录像帧真实归属租户（不写 SECURITY_ALERT，仅记无标识 warning）。"""
        owner_tid, alert_info = self._resolve_frame_binding(
            frame_id,
            task_id,
            expected_tenant_id=expected_tenant_id,
        )
        if alert_info is not None:
            _LOGGER.warning("timeline cross-tenant frame suppressed")
        return owner_tid

    def create_task(
        self,
        *,
        task_id: str,
        tenant_id: str,
        initiator_id: str,
        initiator_role: str,
        profile_id: str,
        credential_id: str | None,
        tier: str,
        instruction: str,
        category_code: str | None = None,
        amount_columns: Sequence[str] = (),
        quantity_columns: Sequence[str] = (),
        attachment_paths: Sequence[str] = (),
        expected_fields: Sequence[dict[str, Any]] = (),
        orchestration_mode: str = "SINGLE",
        parent_task_id: str | None = None,
        subtask_key: str | None = None,
        depends_on: Sequence[str] = (),
        now: datetime | None = None,
    ) -> BackendTaskModel:
        now_iso = _ensure_utc(now).isoformat()
        clean_mode = str(orchestration_mode or "SINGLE").strip().upper()
        if clean_mode not in ("SINGLE", "PARENT_DAG", "CHILD_SUBTASK"):
            raise ValueError(f"不支持的 orchestration_mode: {orchestration_mode!r}")
        row = BackendTaskModel(
            task_id=task_id,
            tenant_id=tenant_id.strip(),
            initiator_id=initiator_id.strip(),
            initiator_role=initiator_role.strip(),
            profile_id=profile_id.strip(),
            credential_id=credential_id,
            tier=tier,
            category_code=(category_code or "").strip()[:64] or None,
            instruction=instruction,
            status="QUEUED",
            circuit_break_reason="NONE",
            steps_used=0,
            vision_calls_used=0,
            total_tokens=0,
            total_cost_rmb="0.0000",
            amount_columns_json=json.dumps(list(amount_columns), ensure_ascii=False),
            quantity_columns_json=json.dumps(list(quantity_columns), ensure_ascii=False),
            attachment_paths_json=json.dumps(list(attachment_paths), ensure_ascii=False),
            expected_fields_json=json.dumps(list(expected_fields), ensure_ascii=False),
            clarification_questions_json="[]",
            receipt_summary_json="{}",
            pending_approval_id=None,
            active_session_id=None,
            suspended_since_iso=None,
            error_message="",
            security_reason="",
            orchestration_mode=clean_mode,
            parent_task_id=(str(parent_task_id).strip()[:64] or None) if parent_task_id is not None else None,
            subtask_key=(str(subtask_key).strip()[:64] or None) if subtask_key is not None else None,
            depends_on_json=json.dumps([str(k) for k in depends_on if str(k).strip()], ensure_ascii=False),
            created_at_iso=now_iso,
            updated_at_iso=now_iso,
        )
        with self._lock, self._session_factory() as db:
            db.add(row)
            db.commit()
            db.refresh(row)
            return row

    def get_task(self, task_id: str) -> BackendTaskModel | None:
        with self._lock, self._session_factory() as db:
            return db.get(BackendTaskModel, task_id)

    def get_task_for_tenant(self, task_id: str, *, tenant_id: str) -> BackendTaskModel:
        task = self.get_task(task_id)
        if task is None:
            raise KeyError(f"Task {task_id!r} not found")
        if task.tenant_id != tenant_id:
            raise TenantIsolationViolationError(
                f"跨租户越权访问任务 {task_id!r}"
            )
        return task

    def list_tasks(
        self,
        tenant_id: str,
        *,
        status_filter: str | None = None,
        initiator_id: str | None = None,
        q: str | None = None,
        category_code: str | None = None,
        sort_by: str = "created_at",
        sort_order: str = "desc",
        include_children: bool = True,
    ) -> list[BackendTaskModel]:
        clean_status = str(status_filter or "").strip() or None
        clean_cat = str(category_code or "").strip() or None
        clean_q = str(q or "").strip().lower()
        eff_sort_by = str(sort_by or "created_at").strip()
        eff_order = str(sort_order or "desc").strip().lower()
        reverse = eff_order == "desc"

        with self._lock, self._session_factory() as db:
            stmt = select(BackendTaskModel).where(BackendTaskModel.tenant_id == tenant_id.strip())
            if not include_children:
                stmt = stmt.where(BackendTaskModel.orchestration_mode != "CHILD_SUBTASK")
            if clean_status:
                stmt = stmt.where(BackendTaskModel.status == clean_status)
            if initiator_id is not None:
                stmt = stmt.where(BackendTaskModel.initiator_id == initiator_id.strip())
            if clean_cat:
                stmt = stmt.where(BackendTaskModel.category_code == clean_cat)
            if eff_sort_by == "updated_at":
                order_col = (
                    BackendTaskModel.updated_at_iso.desc()
                    if reverse
                    else BackendTaskModel.updated_at_iso.asc()
                )
                stmt = stmt.order_by(order_col, BackendTaskModel.task_id.desc())
            elif eff_sort_by == "steps_used":
                order_col = (
                    BackendTaskModel.steps_used.desc()
                    if reverse
                    else BackendTaskModel.steps_used.asc()
                )
                stmt = stmt.order_by(order_col, BackendTaskModel.created_at_iso.desc())
            elif eff_sort_by == "total_tokens":
                order_col = (
                    BackendTaskModel.total_tokens.desc()
                    if reverse
                    else BackendTaskModel.total_tokens.asc()
                )
                stmt = stmt.order_by(order_col, BackendTaskModel.created_at_iso.desc())
            else:
                order_col = (
                    BackendTaskModel.created_at_iso.desc()
                    if reverse
                    else BackendTaskModel.created_at_iso.asc()
                )
                stmt = stmt.order_by(order_col, BackendTaskModel.task_id.desc())
            rows = list(db.scalars(stmt).all())

        if clean_q:
            rows = [
                r
                for r in rows
                if clean_q in str(r.task_id or "").lower()
                or clean_q in str(r.instruction or "").lower()
                or clean_q in str(r.profile_id or "").lower()
                or clean_q in str(r.category_code or "").lower()
            ]

        if eff_sort_by == "total_cost_rmb":
            rows.sort(
                key=lambda r: (
                    Decimal(str(r.total_cost_rmb or "0")),
                    str(r.created_at_iso or ""),
                    str(r.task_id or ""),
                ),
                reverse=reverse,
            )
        return rows

    def list_subtasks_for_parent(
        self,
        parent_task_id: str,
        *,
        tenant_id: str,
    ) -> list[BackendTaskModel]:
        """按租户与父任务 ID 列出全部子任务（跨租户父任务按 fail-closed 拒绝）。"""
        clean_pid = str(parent_task_id or "").strip()
        clean_tid = str(tenant_id or "").strip()
        if not clean_pid or not clean_tid:
            return []
        with self._lock, self._session_factory() as db:
            parent_row = db.get(BackendTaskModel, clean_pid)
            if parent_row is not None and parent_row.tenant_id != clean_tid:
                raise TenantIsolationViolationError(
                    f"跨租户越权访问父任务子任务列表 {clean_pid!r}"
                )
            stmt = (
                select(BackendTaskModel)
                .where(
                    BackendTaskModel.tenant_id == clean_tid,
                    BackendTaskModel.parent_task_id == clean_pid,
                    BackendTaskModel.orchestration_mode == "CHILD_SUBTASK",
                )
                .order_by(BackendTaskModel.created_at_iso.asc(), BackendTaskModel.task_id.asc())
            )
            return list(db.scalars(stmt).all())

    def list_suspended_tasks(self) -> list[BackendTaskModel]:
        with self._lock, self._session_factory() as db:
            stmt = select(BackendTaskModel).where(
                BackendTaskModel.status.in_(("WAITING_HUMAN_TAKEOVER", "PENDING_HUMAN_APPROVAL"))
            )
            return list(db.scalars(stmt).all())

    def list_all_tasks(self) -> list[BackendTaskModel]:
        with self._lock, self._session_factory() as db:
            stmt = select(BackendTaskModel).order_by(BackendTaskModel.created_at_iso.asc())
            return list(db.scalars(stmt).all())

    def update_task(
        self,
        task_id: str,
        *,
        status: BackendTaskStatus | None = None,
        circuit_break_reason: str | None = None,
        steps_used: int | None = None,
        vision_calls_used: int | None = None,
        total_tokens: int | None = None,
        total_cost_rmb: Decimal | str | None = None,
        attachment_paths: Sequence[str] | None = None,
        clarification_questions: Sequence[str] | None = None,
        receipt_summary: Mapping[str, Any] | None = None,
        pending_approval_id: str | None = "__KEEP__",
        active_session_id: str | None = "__KEEP__",
        suspended_since_iso: str | None = "__KEEP__",
        error_message: str | None = None,
        security_reason: str | None = None,
        orchestration_mode: str | None = None,
        parent_task_id: str | None = "__KEEP__",
        subtask_key: str | None = "__KEEP__",
        depends_on: Sequence[str] | None = None,
        now: datetime | None = None,
    ) -> BackendTaskModel:
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            row = db.get(BackendTaskModel, task_id)
            if row is None:
                raise KeyError(f"Task {task_id!r} not found")
            if status is not None:
                row.status = status
            if circuit_break_reason is not None:
                row.circuit_break_reason = circuit_break_reason
            if steps_used is not None:
                row.steps_used = steps_used
            if vision_calls_used is not None:
                row.vision_calls_used = vision_calls_used
            if total_tokens is not None:
                row.total_tokens = max(0, int(total_tokens))
            if total_cost_rmb is not None:
                dec = total_cost_rmb if isinstance(total_cost_rmb, Decimal) else Decimal(str(total_cost_rmb))
                row.total_cost_rmb = f"{dec:.4f}"
            if attachment_paths is not None:
                row.attachment_paths_json = json.dumps(list(attachment_paths), ensure_ascii=False)
            if clarification_questions is not None:
                row.clarification_questions_json = json.dumps(list(clarification_questions), ensure_ascii=False)
            if receipt_summary is not None:
                row.receipt_summary_json = json.dumps(dict(receipt_summary), ensure_ascii=False)
            if pending_approval_id != "__KEEP__":
                row.pending_approval_id = pending_approval_id
            if active_session_id != "__KEEP__":
                row.active_session_id = active_session_id
            if suspended_since_iso != "__KEEP__":
                row.suspended_since_iso = suspended_since_iso
            if error_message is not None:
                row.error_message = error_message
            if security_reason is not None:
                row.security_reason = security_reason
            if orchestration_mode is not None:
                clean_mode = str(orchestration_mode).strip().upper()
                if clean_mode not in ("SINGLE", "PARENT_DAG", "CHILD_SUBTASK"):
                    raise ValueError(f"不支持的 orchestration_mode: {orchestration_mode!r}")
                row.orchestration_mode = clean_mode
            if parent_task_id != "__KEEP__":
                row.parent_task_id = (str(parent_task_id).strip()[:64] or None) if parent_task_id is not None else None
            if subtask_key != "__KEEP__":
                row.subtask_key = (str(subtask_key).strip()[:64] or None) if subtask_key is not None else None
            if depends_on is not None:
                row.depends_on_json = json.dumps([str(k) for k in depends_on if str(k).strip()], ensure_ascii=False)
            row.updated_at_iso = now_iso
            db.commit()
            db.refresh(row)
            return row

    def create_approval(
        self,
        *,
        approval_id: str,
        task_id: str,
        tenant_id: str,
        profile_id: str,
        initiator_id: str,
        initiator_role: str,
        dual_review_required: bool,
        target_label: str,
        page_url: str,
        target_semantic: Mapping[str, Any],
        challenge_dict: Mapping[str, Any],
        reconciliation_dict: Mapping[str, Any],
        roi_image_base64: str,
        pending_action_dict: Mapping[str, Any],
        expires_at_iso: str,
        reissued_from: str | None = None,
        now: datetime | None = None,
    ) -> BackendApprovalModel:
        now_iso = _ensure_utc(now).isoformat()
        row = BackendApprovalModel(
            approval_id=approval_id,
            task_id=task_id,
            tenant_id=tenant_id,
            profile_id=profile_id,
            initiator_id=initiator_id,
            initiator_role=initiator_role,
            status="PENDING",
            dual_review_required=dual_review_required,
            approval_stage="AWAITING_FIRST",
            first_approver_id=None,
            first_approver_role=None,
            first_comment="",
            first_signed_at_iso=None,
            second_approver_id=None,
            second_decision=None,
            second_comment="",
            second_signed_at_iso=None,
            target_label=target_label,
            page_url=page_url,
            target_semantic_json=json.dumps(dict(target_semantic), ensure_ascii=False),
            challenge_json=json.dumps(dict(challenge_dict), ensure_ascii=False),
            reconciliation_json=json.dumps(dict(reconciliation_dict), ensure_ascii=False),
            roi_image_base64=roi_image_base64,
            pending_action_json=json.dumps(dict(pending_action_dict), ensure_ascii=False),
            reissued_from=reissued_from,
            created_at_iso=now_iso,
            expires_at_iso=expires_at_iso,
            updated_at_iso=now_iso,
        )
        with self._lock, self._session_factory() as db:
            db.add(row)
            db.commit()
            db.refresh(row)
            return row

    def get_approval_for_tenant(self, approval_id: str, *, tenant_id: str) -> BackendApprovalModel:
        with self._lock, self._session_factory() as db:
            row = db.get(BackendApprovalModel, approval_id)
        if row is None:
            raise KeyError(f"Approval {approval_id!r} not found")
        if row.tenant_id != tenant_id:
            raise TenantIsolationViolationError(
                f"跨租户越权访问审批单 {approval_id!r}"
            )
        return row

    def list_pending_approvals(self, tenant_id: str) -> list[BackendApprovalModel]:
        with self._lock, self._session_factory() as db:
            stmt = (
                select(BackendApprovalModel)
                .where(
                    BackendApprovalModel.tenant_id == tenant_id,
                    BackendApprovalModel.status.in_(("PENDING", "AWAITING_SECOND_APPROVER")),
                )
                .order_by(BackendApprovalModel.created_at_iso.asc())
            )
            return list(db.scalars(stmt).all())

    def mark_approval_first_approved(
        self,
        approval_id: str,
        *,
        approver_id: str,
        approver_role: str,
        comment: str,
        now: datetime | None = None,
    ) -> BackendApprovalModel:
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            row = db.get(BackendApprovalModel, approval_id)
            if row is None:
                raise KeyError(f"Approval {approval_id!r} not found")
            if row.status != "PENDING":
                raise ValueError(f"Approval {approval_id!r} status is {row.status!r}, expected 'PENDING'")
            row.status = "AWAITING_SECOND_APPROVER"
            row.approval_stage = "AWAITING_SECOND_APPROVER"
            row.first_approver_id = approver_id
            row.first_approver_role = approver_role
            row.first_comment = comment
            row.first_signed_at_iso = now_iso
            row.updated_at_iso = now_iso
            db.commit()
            db.refresh(row)
            return row

    def mark_approval_resolved(
        self,
        approval_id: str,
        *,
        status: ApprovalRecordStatus,
        approver_id: str | None = None,
        decision: str | None = None,
        comment: str = "",
        is_second_stage: bool = False,
        expected_statuses: Sequence[ApprovalRecordStatus] | None = ("PENDING", "AWAITING_SECOND_APPROVER"),
        now: datetime | None = None,
    ) -> BackendApprovalModel:
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            row = db.get(BackendApprovalModel, approval_id)
            if row is None:
                raise KeyError(f"Approval {approval_id!r} not found")
            if expected_statuses is not None and row.status not in expected_statuses:
                raise ValueError(
                    f"Approval {approval_id!r} status is {row.status!r}, expected one of {tuple(expected_statuses)}"
                )
            row.status = status
            row.approval_stage = "RESOLVED"
            if approver_id:
                if is_second_stage or row.first_approver_id is not None:
                    row.second_approver_id = approver_id
                    row.second_decision = decision
                    row.second_comment = comment
                    row.second_signed_at_iso = now_iso
                else:
                    row.first_approver_id = approver_id
                    row.first_comment = comment
                    row.first_signed_at_iso = now_iso
            row.updated_at_iso = now_iso
            db.commit()
            db.refresh(row)
            return row

    def upsert_task_cost_ledger(
        self,
        *,
        task_id: str,
        tenant_id: str,
        model_source: str,
        has_byok_usage: bool,
        tenant_cost_rmb: Decimal | str | None,
        tenant_cost_status: str,
        vision_route_sources: Sequence[str] = (),
        now: datetime | None = None,
    ) -> TaskCostLedgerModel:
        now_iso = _ensure_utc(now).isoformat()
        clean_tid = tenant_id.strip()
        tc_str: str | None = None
        if tenant_cost_rmb is not None:
            dec = tenant_cost_rmb if isinstance(tenant_cost_rmb, Decimal) else Decimal(str(tenant_cost_rmb).strip())
            tc_str = f"{dec:.4f}"
        vis_json = json.dumps([str(v) for v in vision_route_sources], ensure_ascii=False)
        with self._lock, self._session_factory() as db:
            row = db.get(TaskCostLedgerModel, task_id)
            if row is None:
                row = TaskCostLedgerModel(
                    task_id=task_id,
                    tenant_id=clean_tid,
                    model_source=str(model_source),
                    has_byok_usage=bool(has_byok_usage),
                    tenant_cost_rmb=tc_str,
                    tenant_cost_status=str(tenant_cost_status),
                    vision_route_sources_json=vis_json,
                    created_at_iso=now_iso,
                    updated_at_iso=now_iso,
                )
                db.add(row)
            else:
                if row.tenant_id != clean_tid:
                    raise TenantIsolationViolationError(
                        f"TaskCostLedger {task_id!r} 归属其他租户"
                    )
                row.model_source = str(model_source)
                row.has_byok_usage = bool(has_byok_usage)
                row.tenant_cost_rmb = tc_str
                row.tenant_cost_status = str(tenant_cost_status)
                row.vision_route_sources_json = vis_json
                row.updated_at_iso = now_iso
            db.commit()
            db.refresh(row)
            return row

    def get_task_cost_ledger(self, task_id: str) -> TaskCostLedgerModel | None:
        with self._lock, self._session_factory() as db:
            return db.get(TaskCostLedgerModel, task_id)

    def list_task_cost_ledgers_map(
        self,
        tenant_id: str,
        task_ids: Sequence[str] | None = None,
    ) -> dict[str, TaskCostLedgerModel]:
        clean_tid = tenant_id.strip()
        if not clean_tid:
            return {}
        with self._lock, self._session_factory() as db:
            stmt = select(TaskCostLedgerModel).where(TaskCostLedgerModel.tenant_id == clean_tid)
            if task_ids is not None:
                clean_ids = [str(tid).strip() for tid in task_ids if str(tid).strip()]
                if not clean_ids:
                    return {}
                stmt = stmt.where(TaskCostLedgerModel.task_id.in_(clean_ids))
            rows = list(db.scalars(stmt).all())
        return {row.task_id: row for row in rows}

    def list_approvals_for_task(self, task_id: str, *, tenant_id: str) -> list[BackendApprovalModel]:
        """按租户与任务 ID 列出全部 L3 审批记录（含已过期与重签历史）。"""
        clean_tid = tenant_id.strip()
        with self._lock, self._session_factory() as db:
            stmt = (
                select(BackendApprovalModel)
                .where(
                    BackendApprovalModel.tenant_id == clean_tid,
                    BackendApprovalModel.task_id == task_id,
                )
                .order_by(BackendApprovalModel.created_at_iso.asc())
            )
            return list(db.scalars(stmt).all())

    # ---------- W13 批量作业与行级队列存储 ----------

    @staticmethod
    def _quant_cost_str(val: Decimal | str | None) -> str:
        if val is None or val == "":
            return "0.0000"
        dec = val if isinstance(val, Decimal) else Decimal(str(val).strip())
        return f"{dec.quantize(Decimal('0.0001'), rounding=ROUND_HALF_UP):.4f}"

    def _recompute_batch_job_locked(
        self,
        db: Any,
        job: BatchJobModel,
        *,
        now_iso: str,
    ) -> BatchJobModel:
        stmt = (
            select(BatchItemModel)
            .where(BatchItemModel.batch_id == job.batch_id)
            .order_by(BatchItemModel.row_index.asc())
        )
        items = list(db.scalars(stmt).all())
        counts = {
            "PENDING": 0,
            "RUNNING": 0,
            "SUSPENDED": 0,
            "COMPLETED": 0,
            "FAILED": 0,
            "CANCELLED": 0,
            "EXPIRED": 0,
        }
        plat_total = Decimal("0.0000")
        executed_items: list[BatchItemModel] = []
        for it in items:
            if it.status in counts:
                counts[it.status] += 1
            plat_total += Decimal(str(it.platform_cost_rmb or "0.0000"))
            if it.task_id or it.status in ("COMPLETED", "FAILED", "SUSPENDED", "EXPIRED"):
                executed_items.append(it)

        if not executed_items:
            agg_tenant_status = "UNKNOWN"
            agg_tenant_cost: str | None = None
        else:
            statuses = {str(it.tenant_cost_status or "UNKNOWN") for it in executed_items}
            if "UNKNOWN" in statuses:
                agg_tenant_status = "UNKNOWN"
                agg_tenant_cost = None
            elif "UNMETERED" in statuses:
                agg_tenant_status = "UNMETERED"
                agg_tenant_cost = None
            else:
                all_measured = all(
                    it.tenant_cost_status == "MEASURED" and it.tenant_cost_rmb is not None
                    for it in executed_items
                )
                if all_measured:
                    t_sum = sum(
                        (Decimal(str(it.tenant_cost_rmb)) for it in executed_items if it.tenant_cost_rmb is not None),
                        Decimal("0.0000"),
                    )
                    agg_tenant_status = "MEASURED"
                    agg_tenant_cost = f"{t_sum.quantize(Decimal('0.0001'), rounding=ROUND_HALF_UP):.4f}"
                else:
                    agg_tenant_status = "UNMETERED"
                    agg_tenant_cost = None

        job.total_rows = len(items)
        job.pending_rows = counts["PENDING"]
        job.running_rows = counts["RUNNING"]
        job.suspended_rows = counts["SUSPENDED"]
        job.completed_rows = counts["COMPLETED"]
        job.failed_rows = counts["FAILED"]
        job.cancelled_rows = counts["CANCELLED"]
        job.expired_rows = counts["EXPIRED"]
        job.platform_cost_rmb = f"{plat_total.quantize(Decimal('0.0001'), rounding=ROUND_HALF_UP):.4f}"
        job.tenant_cost_status = agg_tenant_status
        job.tenant_cost_rmb = agg_tenant_cost

        all_terminal = (counts["PENDING"] == 0 and counts["RUNNING"] == 0 and counts["SUSPENDED"] == 0)
        if job.cancel_requested:
            if counts["RUNNING"] == 0:
                job.status = "CANCELLED"
                if not job.finished_at_iso:
                    job.finished_at_iso = now_iso
        elif job.status == "PENDING_BUDGET":
            if all_terminal:
                if not job.finished_at_iso:
                    job.finished_at_iso = now_iso
        elif job.status == "WAITING_OFFPEAK":
            if not all_terminal and (counts["RUNNING"] > 0 or counts["COMPLETED"] > 0 or counts["FAILED"] > 0):
                job.status = "RUNNING"
        elif all_terminal:
            if not job.finished_at_iso:
                job.finished_at_iso = now_iso
            if counts["FAILED"] == 0 and counts["EXPIRED"] == 0 and counts["CANCELLED"] == 0:
                job.status = "COMPLETED"
            elif counts["COMPLETED"] == 0 and counts["CANCELLED"] == 0 and counts["SUSPENDED"] == 0:
                job.status = "FAILED"
            elif counts["COMPLETED"] == 0 and counts["FAILED"] == 0 and counts["EXPIRED"] == 0 and counts["CANCELLED"] > 0:
                job.status = "CANCELLED"
            else:
                job.status = "PARTIAL_FAILED"
        elif counts["RUNNING"] > 0:
            job.status = "RUNNING"
            job.finished_at_iso = None
            if not job.started_at_iso:
                job.started_at_iso = now_iso
        elif job.status in ("COMPLETED", "FAILED", "PARTIAL_FAILED", "CANCELLED"):
            job.status = "RUNNING" if counts["PENDING"] > 0 else "PENDING"
            job.finished_at_iso = None

        job.updated_at_iso = now_iso
        return job

    def create_batch_job_with_items(
        self,
        *,
        batch_id: str,
        tenant_id: str,
        created_by: str,
        created_by_role: str,
        title: str,
        execution_mode: str,
        schedule_mode: str,
        initial_status: str,
        profile_id: str,
        credential_id: str | None,
        script_id: str | None,
        script_version: int | None,
        tier: str,
        start_url: str,
        source_filename: str,
        source_file_format: str,
        source_encoding: str,
        source_sha256: str,
        column_mapping: Mapping[str, str],
        instruction_template: str,
        instruction_column: str,
        amount_columns: Sequence[str],
        quantity_columns: Sequence[str],
        max_cost_rmb: Decimal | str | None,
        items_specs: Sequence[Mapping[str, Any]],
        now: datetime | None = None,
    ) -> BatchJobModel:
        now_iso = _ensure_utc(now).isoformat()
        clean_tid = tenant_id.strip()
        job = BatchJobModel(
            batch_id=batch_id,
            tenant_id=clean_tid,
            created_by=created_by,
            created_by_role=created_by_role,
            title=title,
            execution_mode=execution_mode,
            schedule_mode=schedule_mode,
            status=initial_status,
            profile_id=profile_id,
            credential_id=credential_id,
            script_id=script_id,
            script_version=script_version,
            tier=tier,
            start_url=start_url,
            source_filename=source_filename,
            source_file_format=source_file_format,
            source_encoding=source_encoding,
            source_sha256=source_sha256,
            column_mapping_json=json.dumps(dict(column_mapping), ensure_ascii=False),
            instruction_template=instruction_template,
            instruction_column=instruction_column,
            amount_columns_json=json.dumps(list(amount_columns), ensure_ascii=False),
            quantity_columns_json=json.dumps(list(quantity_columns), ensure_ascii=False),
            total_rows=len(items_specs),
            pending_rows=len(items_specs),
            max_cost_rmb=self._quant_cost_str(max_cost_rmb) if max_cost_rmb is not None else None,
            platform_cost_rmb="0.0000",
            tenant_cost_rmb=None,
            tenant_cost_status="UNKNOWN",
            started_at_iso=now_iso if initial_status == "RUNNING" else None,
            finished_at_iso=None,
            created_at_iso=now_iso,
            updated_at_iso=now_iso,
        )
        with self._lock, self._session_factory() as db:
            db.add(job)
            for spec in items_specs:
                db.add(
                    BatchItemModel(
                        item_id=str(spec["item_id"]),
                        batch_id=batch_id,
                        tenant_id=clean_tid,
                        row_index=int(spec["row_index"]),
                        status="PENDING",
                        suspended_kind="",
                        task_id=None,
                        parked_approval_id=None,
                        attempts=0,
                        max_retries=int(spec["max_retries"]),
                        error_retryable=False,
                        row_payload_json=str(spec["row_payload_json"]),
                        error_code="",
                        error_message="",
                        receipt_summary_json="{}",
                        platform_cost_rmb="0.0000",
                        tenant_cost_rmb=None,
                        tenant_cost_status="UNKNOWN",
                        is_offpeak_routed=False,
                        created_at_iso=now_iso,
                        updated_at_iso=now_iso,
                    )
                )
            db.commit()
            db.refresh(job)
            return job

    def get_batch_job(self, batch_id: str) -> BatchJobModel | None:
        with self._lock, self._session_factory() as db:
            return db.get(BatchJobModel, batch_id)

    def get_batch_job_for_tenant(self, batch_id: str, *, tenant_id: str) -> BatchJobModel:
        with self._lock, self._session_factory() as db:
            row = db.get(BatchJobModel, batch_id)
        if row is None:
            raise KeyError(f"BatchJob {batch_id!r} not found")
        if row.tenant_id != tenant_id:
            raise TenantIsolationViolationError(f"跨租户越权访问批量任务 {batch_id!r}")
        return row

    def list_batch_jobs(
        self,
        tenant_id: str,
        *,
        created_by: str | None = None,
        q: str | None = None,
        status_filter: str | None = None,
        sort_by: str = "created_at",
        sort_order: str = "desc",
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[BatchJobModel], int]:
        clean_tid = tenant_id.strip()
        clean_status = str(status_filter or "").strip() or None
        clean_q = str(q or "").strip().lower()
        eff_sort_by = str(sort_by or "created_at").strip()
        eff_order = str(sort_order or "desc").strip().lower()
        reverse = eff_order == "desc"
        eff_limit = max(1, min(int(limit), 200))
        eff_offset = max(0, int(offset))

        with self._lock, self._session_factory() as db:
            filters: list[Any] = [BatchJobModel.tenant_id == clean_tid]
            if created_by is not None:
                filters.append(BatchJobModel.created_by == created_by)
            if clean_status:
                filters.append(BatchJobModel.status == clean_status)
            if eff_sort_by == "total_rows":
                order_col = BatchJobModel.total_rows.desc() if reverse else BatchJobModel.total_rows.asc()
                stmt = (
                    select(BatchJobModel)
                    .where(*filters)
                    .order_by(order_col, BatchJobModel.created_at_iso.desc())
                )
            elif eff_sort_by == "status":
                order_col = BatchJobModel.status.desc() if reverse else BatchJobModel.status.asc()
                stmt = (
                    select(BatchJobModel)
                    .where(*filters)
                    .order_by(order_col, BatchJobModel.created_at_iso.desc())
                )
            else:
                order_col = (
                    BatchJobModel.created_at_iso.desc()
                    if reverse
                    else BatchJobModel.created_at_iso.asc()
                )
                stmt = select(BatchJobModel).where(*filters).order_by(order_col)

            if clean_q:
                all_rows = list(db.scalars(stmt).all())
                filtered = [
                    r
                    for r in all_rows
                    if clean_q in str(r.batch_id or "").lower()
                    or clean_q in str(r.title or "").lower()
                    or clean_q in str(r.source_filename or "").lower()
                ]
                total = len(filtered)
                rows = filtered[eff_offset : eff_offset + eff_limit]
            else:
                total = int(db.scalar(select(func.count()).select_from(BatchJobModel).where(*filters)) or 0)
                rows = list(db.scalars(stmt.limit(eff_limit).offset(eff_offset)).all())
        return rows, total

    def list_batch_items(
        self,
        batch_id: str,
        *,
        tenant_id: str,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[BatchItemModel], int]:
        self.get_batch_job_for_tenant(batch_id, tenant_id=tenant_id)
        eff_limit = max(1, min(int(limit), 500))
        eff_offset = max(0, int(offset))
        with self._lock, self._session_factory() as db:
            total = int(
                db.scalar(
                    select(func.count()).select_from(BatchItemModel).where(BatchItemModel.batch_id == batch_id)
                )
                or 0
            )
            stmt = (
                select(BatchItemModel)
                .where(BatchItemModel.batch_id == batch_id)
                .order_by(BatchItemModel.row_index.asc())
                .limit(eff_limit)
                .offset(eff_offset)
            )
            rows = list(db.scalars(stmt).all())
        return rows, total

    def list_all_batch_items(self, batch_id: str, *, tenant_id: str) -> list[BatchItemModel]:
        self.get_batch_job_for_tenant(batch_id, tenant_id=tenant_id)
        with self._lock, self._session_factory() as db:
            stmt = (
                select(BatchItemModel)
                .where(BatchItemModel.batch_id == batch_id)
                .order_by(BatchItemModel.row_index.asc())
            )
            return list(db.scalars(stmt).all())

    def get_batch_item_by_row(self, batch_id: str, row_index: int, *, tenant_id: str) -> BatchItemModel:
        self.get_batch_job_for_tenant(batch_id, tenant_id=tenant_id)
        with self._lock, self._session_factory() as db:
            stmt = select(BatchItemModel).where(
                BatchItemModel.batch_id == batch_id,
                BatchItemModel.row_index == int(row_index),
            )
            item = db.scalar(stmt)
        if item is None:
            raise KeyError(f"BatchItem {batch_id!r} row {row_index} not found")
        return item

    def find_batch_item_by_task_id(self, task_id: str) -> BatchItemModel | None:
        clean_tid = str(task_id or "").strip()
        if not clean_tid:
            return None
        with self._lock, self._session_factory() as db:
            stmt = select(BatchItemModel).where(BatchItemModel.task_id == clean_tid)
            return db.scalar(stmt)

    def find_batch_job_for_task(self, task_id: str, *, tenant_id: str) -> BatchJobModel | None:
        item = self.find_batch_item_by_task_id(task_id)
        if item is None:
            return None
        if item.tenant_id != tenant_id:
            raise TenantIsolationViolationError(f"跨租户访问批量任务关联 {task_id!r}")
        return self.get_batch_job_for_tenant(item.batch_id, tenant_id=tenant_id)

    def list_schedulable_batch_jobs(self, *, include_offpeak: bool) -> list[BatchJobModel]:
        statuses = ["PENDING", "RUNNING"]
        if include_offpeak:
            statuses.append("WAITING_OFFPEAK")
        with self._lock, self._session_factory() as db:
            stmt = (
                select(BatchJobModel)
                .where(
                    BatchJobModel.status.in_(tuple(statuses)),
                    BatchJobModel.cancel_requested.is_(False),
                )
                .order_by(BatchJobModel.created_at_iso.asc())
            )
            return list(db.scalars(stmt).all())

    def claim_next_pending_batch_item(
        self,
        batch_id: str,
        *,
        now: datetime | None = None,
    ) -> BatchItemModel | None:
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            job = db.get(BatchJobModel, batch_id)
            if job is None or job.cancel_requested or job.status == "PENDING_BUDGET":
                return None
            stmt = (
                select(BatchItemModel)
                .where(
                    BatchItemModel.batch_id == batch_id,
                    BatchItemModel.status == "PENDING",
                )
                .order_by(BatchItemModel.row_index.asc())
                .limit(1)
            )
            item = db.scalar(stmt)
            if item is None:
                self._recompute_batch_job_locked(db, job, now_iso=now_iso)
                db.commit()
                return None
            item.status = "RUNNING"
            item.suspended_kind = ""
            item.error_code = ""
            item.error_message = ""
            item.error_retryable = False
            item.attempts = int(item.attempts) + 1
            item.updated_at_iso = now_iso
            if not job.started_at_iso:
                job.started_at_iso = now_iso
            job.status = "RUNNING"
            self._recompute_batch_job_locked(db, job, now_iso=now_iso)
            db.commit()
            db.refresh(item)
            return item

    def update_batch_job(
        self,
        batch_id: str,
        *,
        status: str | None = None,
        max_cost_rmb: Decimal | str | None = None,
        cancel_requested: bool | None = None,
        started_at_iso: str | None = None,
        finished_at_iso: str | None = None,
        now: datetime | None = None,
    ) -> BatchJobModel:
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            job = db.get(BatchJobModel, batch_id)
            if job is None:
                raise KeyError(f"BatchJob {batch_id!r} not found")
            if status is not None:
                job.status = status
            if max_cost_rmb is not None:
                job.max_cost_rmb = self._quant_cost_str(max_cost_rmb)
            if cancel_requested is not None:
                job.cancel_requested = bool(cancel_requested)
            if started_at_iso is not None:
                job.started_at_iso = started_at_iso
            if finished_at_iso is not None:
                job.finished_at_iso = finished_at_iso
            job.updated_at_iso = now_iso
            db.commit()
            db.refresh(job)
            return job

    def update_batch_item_and_recompute(
        self,
        item_id: str,
        *,
        status: str | None = None,
        suspended_kind: str | None = None,
        task_id: str | None = None,
        parked_approval_id: str | None = None,
        attempts: int | None = None,
        error_retryable: bool | None = None,
        error_code: str | None = None,
        error_message: str | None = None,
        receipt_summary: Mapping[str, Any] | None = None,
        platform_cost_rmb: Decimal | str | None = None,
        tenant_cost_rmb: Decimal | str | None = None,
        tenant_cost_status: str | None = None,
        clear_tenant_cost: bool = False,
        is_offpeak_routed: bool | None = None,
        now: datetime | None = None,
    ) -> tuple[BatchItemModel, BatchJobModel]:
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            item = db.get(BatchItemModel, item_id)
            if item is None:
                raise KeyError(f"BatchItem {item_id!r} not found")
            job = db.get(BatchJobModel, item.batch_id)
            if job is None:
                raise KeyError(f"BatchJob {item.batch_id!r} not found")

            if status is not None:
                item.status = status
            if suspended_kind is not None:
                item.suspended_kind = suspended_kind
            if task_id is not None:
                item.task_id = task_id
            if parked_approval_id is not None:
                item.parked_approval_id = parked_approval_id
            elif status in ("RUNNING", "COMPLETED", "PENDING", "CANCELLED"):
                if parked_approval_id is None and status != "SUSPENDED":
                    pass
            if attempts is not None:
                item.attempts = int(attempts)
            if error_retryable is not None:
                item.error_retryable = bool(error_retryable)
            if error_code is not None:
                item.error_code = error_code
            if error_message is not None:
                item.error_message = error_message
            if receipt_summary is not None:
                item.receipt_summary_json = json.dumps(dict(receipt_summary), ensure_ascii=False)
            if platform_cost_rmb is not None:
                item.platform_cost_rmb = self._quant_cost_str(platform_cost_rmb)
            if clear_tenant_cost:
                item.tenant_cost_rmb = None
            elif tenant_cost_rmb is not None:
                item.tenant_cost_rmb = self._quant_cost_str(tenant_cost_rmb)
            if tenant_cost_status is not None:
                item.tenant_cost_status = tenant_cost_status
            if is_offpeak_routed is not None:
                item.is_offpeak_routed = bool(is_offpeak_routed)
            item.updated_at_iso = now_iso

            self._recompute_batch_job_locked(db, job, now_iso=now_iso)
            db.commit()
            db.refresh(item)
            db.refresh(job)
            return item, job

    def recompute_batch_job_aggregates(
        self,
        batch_id: str,
        *,
        force_status: str | None = None,
        now: datetime | None = None,
    ) -> BatchJobModel:
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            job = db.get(BatchJobModel, batch_id)
            if job is None:
                raise KeyError(f"BatchJob {batch_id!r} not found")
            if force_status is not None:
                job.status = force_status
            self._recompute_batch_job_locked(db, job, now_iso=now_iso)
            db.commit()
            db.refresh(job)
            return job

    def reconcile_interrupted_batch_items(self, *, now: datetime | None = None) -> list[str]:
        """进程重启恢复：将遗留 RUNNING 行回退 PENDING（attempts+1），超限（attempts > max_retries + 1）落 FAILED 并刷新父批次计数。"""
        now_iso = _ensure_utc(now).isoformat()
        affected_batches: set[str] = set()
        reconciled_ids: list[str] = []
        with self._lock, self._session_factory() as db:
            stmt = select(BatchItemModel).where(BatchItemModel.status == "RUNNING")
            running_items = list(db.scalars(stmt).all())
            for item in running_items:
                next_attempts = int(item.attempts) + 1
                item.attempts = next_attempts
                item.suspended_kind = ""
                if next_attempts > int(item.max_retries) + 1:
                    item.status = "FAILED"
                    item.error_code = "SERVER_RESTART_RETRIES_EXHAUSTED"
                    item.error_message = "服务重启时在途行超过最大重试次数"
                    item.error_retryable = False
                else:
                    item.status = "PENDING"
                    item.error_code = ""
                    item.error_message = ""
                    item.error_retryable = False
                item.updated_at_iso = now_iso
                affected_batches.add(item.batch_id)
                reconciled_ids.append(item.item_id)

            for bid in sorted(affected_batches):
                job = db.get(BatchJobModel, bid)
                if job is not None:
                    self._recompute_batch_job_locked(db, job, now_iso=now_iso)
            db.commit()
        return reconciled_ids

    def expire_parked_batch_items(
        self,
        *,
        parked_ttl_sec: int,
        now: datetime | None = None,
    ) -> list[str]:
        eff_now = _ensure_utc(now)
        now_iso = eff_now.isoformat()
        expired_ids: list[str] = []
        affected_batches: set[str] = set()
        with self._lock, self._session_factory() as db:
            stmt = select(BatchItemModel).where(
                BatchItemModel.status == "SUSPENDED",
                BatchItemModel.suspended_kind == "L3_PARKED",
                BatchItemModel.error_code != "PENDING_FRESH_L3_APPROVAL",
            )
            parked = list(db.scalars(stmt).all())
            for item in parked:
                updated_dt = _ensure_utc(datetime.fromisoformat(item.updated_at_iso))
                if (eff_now - updated_dt).total_seconds() >= parked_ttl_sec:
                    item.status = "EXPIRED"
                    item.error_code = "PARKED_TTL_EXPIRED"
                    item.error_message = "停靠 L3 行超过最长保留期已自动过期"
                    item.error_retryable = False
                    item.updated_at_iso = now_iso
                    affected_batches.add(item.batch_id)
                    expired_ids.append(item.item_id)

            for bid in sorted(affected_batches):
                job = db.get(BatchJobModel, bid)
                if job is not None:
                    self._recompute_batch_job_locked(db, job, now_iso=now_iso)
            db.commit()
        return expired_ids

    def cancel_batch_job(
        self,
        batch_id: str,
        *,
        tenant_id: str,
        now: datetime | None = None,
    ) -> BatchJobModel:
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            job = db.get(BatchJobModel, batch_id)
            if job is None:
                raise KeyError(f"BatchJob {batch_id!r} not found")
            if job.tenant_id != tenant_id:
                raise TenantIsolationViolationError(f"跨租户越权取消批量任务 {batch_id!r}")
            job.cancel_requested = True
            stmt = select(BatchItemModel).where(
                BatchItemModel.batch_id == batch_id,
                BatchItemModel.status == "PENDING",
            )
            for item in db.scalars(stmt).all():
                item.status = "CANCELLED"
                item.error_code = "BATCH_CANCELLED"
                item.error_message = "批量任务已取消，未开始行跳过执行"
                item.error_retryable = False
                item.updated_at_iso = now_iso
            self._recompute_batch_job_locked(db, job, now_iso=now_iso)
            db.commit()
            db.refresh(job)
            return job

    def prepare_resume_batch_job(
        self,
        batch_id: str,
        *,
        tenant_id: str,
        retry_failed: bool,
        max_cost_rmb: Decimal | None = None,
        now: datetime | None = None,
    ) -> tuple[BatchJobModel, int]:
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            job = db.get(BatchJobModel, batch_id)
            if job is None:
                raise KeyError(f"BatchJob {batch_id!r} not found")
            if job.tenant_id != tenant_id:
                raise TenantIsolationViolationError(f"跨租户越权续跑批量任务 {batch_id!r}")
            if job.cancel_requested or job.status == "CANCELLED":
                raise ValueError("已取消的批量任务不允许续跑")

            if max_cost_rmb is not None:
                job.max_cost_rmb = self._quant_cost_str(max_cost_rmb)

            reset_count = 0
            stmt = select(BatchItemModel).where(BatchItemModel.batch_id == batch_id)
            for item in db.scalars(stmt).all():
                if item.status == "COMPLETED" or item.status == "SUSPENDED":
                    continue
                if item.status == "FAILED" and (retry_failed or item.error_retryable):
                    item.status = "PENDING"
                    item.suspended_kind = ""
                    item.error_code = ""
                    item.error_message = ""
                    item.error_retryable = False
                    item.updated_at_iso = now_iso
                    reset_count += 1

            if job.status in ("PENDING_BUDGET", "PARTIAL_FAILED", "FAILED"):
                job.status = "PENDING"
                job.finished_at_iso = None
            self._recompute_batch_job_locked(db, job, now_iso=now_iso)
            db.commit()
            db.refresh(job)
            return job, reset_count

    def record_http_traffic_log(
        self,
        *,
        tenant_id: str,
        user_id: str | None,
        actor_role: str | None,
        method: str,
        path: str,
        query_redacted: str,
        status_code: int,
        latency_ms: int,
        client_ip: str,
        request_bytes: int,
        response_bytes: int,
        max_rows: int = 50000,
        now: datetime | None = None,
    ) -> str:
        log_id = f"tlog_{secrets.token_hex(12)}"
        now_iso = _ensure_utc(now).isoformat()
        cap = max(1, int(max_rows))
        row = HttpTrafficLogModel(
            log_id=log_id,
            tenant_id=str(tenant_id or "").strip()[:64],
            user_id=(str(user_id).strip()[:64] if user_id else None),
            actor_role=(str(actor_role).strip()[:32] if actor_role else None),
            method=str(method or "GET").upper()[:12],
            path=str(path or "/")[:256],
            query_redacted=str(query_redacted or "")[:512],
            status_code=int(status_code),
            latency_ms=max(0, int(latency_ms)),
            client_ip=str(client_ip or "")[:64],
            request_bytes=max(0, int(request_bytes)),
            response_bytes=max(0, int(response_bytes)),
            created_at_iso=now_iso,
        )
        with self._lock, self._session_factory() as db:
            db.add(row)
            db.flush()
            total_cnt = int(db.scalar(select(func.count()).select_from(HttpTrafficLogModel)) or 0)
            if total_cnt > cap:
                excess = total_cnt - cap
                old_ids = list(
                    db.scalars(
                        select(HttpTrafficLogModel.log_id)
                        .order_by(
                            HttpTrafficLogModel.created_at_iso.asc(),
                            HttpTrafficLogModel.log_id.asc(),
                        )
                        .limit(excess)
                    ).all()
                )
                if old_ids:
                    db.execute(
                        delete(HttpTrafficLogModel).where(HttpTrafficLogModel.log_id.in_(old_ids))
                    )
            db.commit()
        return log_id

    def query_http_traffic_logs(
        self,
        *,
        tenant_id: str,
        path_prefix: str | None = None,
        method: str | None = None,
        status_code: int | None = None,
        from_dt: datetime | None = None,
        to_dt: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        clean_tid = str(tenant_id or "").strip()
        if not clean_tid:
            return {
                "total": 0,
                "items": [],
                "summary": {
                    "total_requests": 0,
                    "error_requests": 0,
                    "avg_latency_ms": 0.0,
                    "total_response_bytes": 0,
                },
            }
        conditions: list[Any] = [HttpTrafficLogModel.tenant_id == clean_tid]
        clean_prefix = str(path_prefix or "").strip()
        if clean_prefix:
            conditions.append(HttpTrafficLogModel.path.startswith(clean_prefix, autoescape=True))
        clean_method = str(method or "").strip().upper()
        if clean_method:
            conditions.append(HttpTrafficLogModel.method == clean_method)
        if status_code is not None:
            conditions.append(HttpTrafficLogModel.status_code == int(status_code))
        if from_dt is not None:
            conditions.append(HttpTrafficLogModel.created_at_iso >= _ensure_utc(from_dt))  # type: ignore[arg-type]
        if to_dt is not None:
            conditions.append(HttpTrafficLogModel.created_at_iso <= _ensure_utc(to_dt))  # type: ignore[arg-type]

        eff_limit = max(1, min(200, int(limit)))
        eff_offset = max(0, int(offset))

        with self._lock, self._session_factory() as db:
            agg_row = db.execute(
                select(
                    func.count(HttpTrafficLogModel.log_id),
                    func.coalesce(func.avg(HttpTrafficLogModel.latency_ms), 0.0),
                    func.coalesce(func.sum(HttpTrafficLogModel.response_bytes), 0),
                    func.sum(case((HttpTrafficLogModel.status_code >= 400, 1), else_=0)),
                ).where(*conditions)
            ).one()
            total_requests = int(agg_row[0] or 0)
            avg_latency_ms = round(float(agg_row[1] or 0.0), 1)
            total_response_bytes = int(agg_row[2] or 0)
            error_requests = int(agg_row[3] or 0)

            rows = list(
                db.scalars(
                    select(HttpTrafficLogModel)
                    .where(*conditions)
                    .order_by(
                        HttpTrafficLogModel.created_at_iso.desc(),
                        HttpTrafficLogModel.log_id.desc(),
                    )
                    .offset(eff_offset)
                    .limit(eff_limit)
                ).all()
            )

        return {
            "total": total_requests,
            "items": [
                {
                    "log_id": r.log_id,
                    "tenant_id": r.tenant_id,
                    "user_id": r.user_id,
                    "actor_role": r.actor_role,
                    "method": r.method,
                    "path": r.path,
                    "query_redacted": r.query_redacted,
                    "status_code": int(r.status_code),
                    "latency_ms": int(r.latency_ms),
                    "client_ip": r.client_ip,
                    "request_bytes": int(r.request_bytes),
                    "response_bytes": int(r.response_bytes),
                    "created_at_iso": str(r.created_at_iso),
                }
                for r in rows
            ],
            "summary": {
                "total_requests": total_requests,
                "error_requests": error_requests,
                "avg_latency_ms": avg_latency_ms,
                "total_response_bytes": total_response_bytes,
            },
        }

    # ---------- W23 · 全局站内通知与数据字典 ----------

    def create_notification(
        self,
        *,
        tenant_id: str,
        user_id: str,
        category: str,
        title: str,
        content: str,
        related_type: str = "task",
        related_id: str | None = None,
        now: datetime | None = None,
    ) -> UserNotificationModel:
        now_iso = _ensure_utc(now).isoformat()
        row = UserNotificationModel(
            notification_id=f"ntf_{secrets.token_hex(12)}",
            tenant_id=tenant_id.strip()[:64],
            user_id=user_id.strip()[:64],
            category=category.strip()[:24],
            title=str(title or "")[:160],
            content=str(content or ""),
            related_type=str(related_type or "task")[:32],
            related_id=(str(related_id).strip()[:64] if related_id else None),
            is_read=False,
            read_at_iso=None,
            created_at_iso=now_iso,
        )
        with self._lock, self._session_factory() as db:
            db.add(row)
            db.commit()
            db.refresh(row)
            return row

    def create_notifications_bulk(
        self,
        *,
        tenant_id: str,
        user_ids: Sequence[str],
        category: str,
        title: str,
        content: str,
        related_type: str = "task",
        related_id: str | None = None,
        now: datetime | None = None,
    ) -> int:
        clean_tid = tenant_id.strip()[:64]
        unique_uids = list(dict.fromkeys(str(uid).strip()[:64] for uid in user_ids if str(uid).strip()))
        if not clean_tid or not unique_uids:
            return 0
        now_iso = _ensure_utc(now).isoformat()
        rows = [
            UserNotificationModel(
                notification_id=f"ntf_{secrets.token_hex(12)}",
                tenant_id=clean_tid,
                user_id=uid,
                category=category.strip()[:24],
                title=str(title or "")[:160],
                content=str(content or ""),
                related_type=str(related_type or "task")[:32],
                related_id=(str(related_id).strip()[:64] if related_id else None),
                is_read=False,
                read_at_iso=None,
                created_at_iso=now_iso,
            )
            for uid in unique_uids
        ]
        with self._lock, self._session_factory() as db:
            db.add_all(rows)
            db.commit()
        return len(rows)

    def list_notifications(
        self,
        *,
        tenant_id: str,
        user_id: str,
        category: str | None = None,
        unread_only: bool = False,
        limit: int = 30,
        offset: int = 0,
    ) -> dict[str, Any]:
        clean_tid = tenant_id.strip()
        clean_uid = user_id.strip()
        clean_cat = str(category or "").strip() or None
        eff_limit = max(1, min(100, int(limit)))
        eff_offset = max(0, int(offset))

        with self._lock, self._session_factory() as db:
            base_conds: list[Any] = [
                UserNotificationModel.tenant_id == clean_tid,
                UserNotificationModel.user_id == clean_uid,
            ]
            unread_count = int(
                db.scalar(
                    select(func.count())
                    .select_from(UserNotificationModel)
                    .where(*base_conds, UserNotificationModel.is_read.is_(False))
                )
                or 0
            )
            query_conds = list(base_conds)
            if clean_cat:
                query_conds.append(UserNotificationModel.category == clean_cat)
            if unread_only:
                query_conds.append(UserNotificationModel.is_read.is_(False))
            total = int(
                db.scalar(select(func.count()).select_from(UserNotificationModel).where(*query_conds)) or 0
            )
            rows = list(
                db.scalars(
                    select(UserNotificationModel)
                    .where(*query_conds)
                    .order_by(
                        UserNotificationModel.created_at_iso.desc(),
                        UserNotificationModel.notification_id.desc(),
                    )
                    .offset(eff_offset)
                    .limit(eff_limit)
                ).all()
            )
        return {
            "unread_count": unread_count,
            "total": total,
            "items": [
                {
                    "notification_id": r.notification_id,
                    "tenant_id": r.tenant_id,
                    "user_id": r.user_id,
                    "category": r.category,
                    "title": r.title,
                    "content": r.content,
                    "related_type": r.related_type,
                    "related_id": r.related_id,
                    "is_read": bool(r.is_read),
                    "read_at_iso": str(r.read_at_iso) if r.read_at_iso else None,
                    "created_at_iso": str(r.created_at_iso),
                }
                for r in rows
            ],
        }

    def mark_notification_read(
        self,
        *,
        tenant_id: str,
        user_id: str,
        notification_id: str,
        now: datetime | None = None,
    ) -> UserNotificationModel:
        clean_tid = tenant_id.strip()
        clean_uid = user_id.strip()
        clean_nid = notification_id.strip()
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            row = db.get(UserNotificationModel, clean_nid)
            if row is None or row.tenant_id != clean_tid or row.user_id != clean_uid:
                raise KeyError(f"Notification {clean_nid!r} not found")
            if not row.is_read:
                row.is_read = True
                row.read_at_iso = now_iso
                db.commit()
                db.refresh(row)
            return row

    def mark_all_notifications_read(
        self,
        *,
        tenant_id: str,
        user_id: str,
        category: str | None = None,
        now: datetime | None = None,
    ) -> int:
        clean_tid = tenant_id.strip()
        clean_uid = user_id.strip()
        clean_cat = str(category or "").strip() or None
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            conds: list[Any] = [
                UserNotificationModel.tenant_id == clean_tid,
                UserNotificationModel.user_id == clean_uid,
                UserNotificationModel.is_read.is_(False),
            ]
            if clean_cat:
                conds.append(UserNotificationModel.category == clean_cat)
            res = db.execute(
                update(UserNotificationModel)
                .where(*conds)
                .values(is_read=True, read_at_iso=now_iso)
            )
            db.commit()
            return int(res.rowcount or 0)

    def list_dictionaries(
        self,
        tenant_id: str,
        *,
        dict_type: str | None = None,
        include_disabled: bool = False,
    ) -> list[TenantDictionaryModel]:
        clean_tid = tenant_id.strip()
        clean_type = str(dict_type or "").strip() or None
        with self._lock, self._session_factory() as db:
            conds: list[Any] = [TenantDictionaryModel.tenant_id == clean_tid]
            if clean_type:
                conds.append(TenantDictionaryModel.dict_type == clean_type)
            if not include_disabled:
                conds.append(TenantDictionaryModel.enabled.is_(True))
            return list(
                db.scalars(
                    select(TenantDictionaryModel)
                    .where(*conds)
                    .order_by(
                        TenantDictionaryModel.sort_order.asc(),
                        TenantDictionaryModel.code.asc(),
                    )
                ).all()
            )

    def create_dictionary(
        self,
        *,
        tenant_id: str,
        dict_type: str,
        code: str,
        label: str,
        sort_order: int = 0,
        enabled: bool = True,
        created_by: str = "",
        now: datetime | None = None,
    ) -> TenantDictionaryModel:
        clean_tid = tenant_id.strip()
        clean_type = dict_type.strip()
        clean_code = code.strip()
        clean_label = label.strip()
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            dup = db.scalar(
                select(TenantDictionaryModel).where(
                    TenantDictionaryModel.tenant_id == clean_tid,
                    TenantDictionaryModel.dict_type == clean_type,
                    TenantDictionaryModel.code == clean_code,
                )
            )
            if dup is not None:
                raise ValueError(f"字典编码 {clean_code!r} 在分类 {clean_type!r} 下已存在")
            row = TenantDictionaryModel(
                dict_id=f"dict_{secrets.token_hex(10)}",
                tenant_id=clean_tid,
                dict_type=clean_type,
                code=clean_code,
                label=clean_label,
                sort_order=int(sort_order),
                enabled=bool(enabled),
                created_by=created_by.strip()[:64],
                created_at_iso=now_iso,
                updated_at_iso=now_iso,
            )
            db.add(row)
            db.commit()
            db.refresh(row)
            return row

    def update_dictionary(
        self,
        *,
        tenant_id: str,
        dict_id: str,
        label: str | None = None,
        sort_order: int | None = None,
        enabled: bool | None = None,
        now: datetime | None = None,
    ) -> TenantDictionaryModel:
        clean_tid = tenant_id.strip()
        clean_did = dict_id.strip()
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            row = db.get(TenantDictionaryModel, clean_did)
            if row is None or row.tenant_id != clean_tid:
                raise KeyError(f"Dictionary {clean_did!r} not found")
            if label is not None:
                row.label = label.strip()[:64]
            if sort_order is not None:
                row.sort_order = int(sort_order)
            if enabled is not None:
                row.enabled = bool(enabled)
            row.updated_at_iso = now_iso
            db.commit()
            db.refresh(row)
            return row

    def toggle_dictionary(
        self,
        *,
        tenant_id: str,
        dict_id: str,
        enabled: bool | None = None,
        now: datetime | None = None,
    ) -> TenantDictionaryModel:
        clean_tid = tenant_id.strip()
        clean_did = dict_id.strip()
        now_iso = _ensure_utc(now).isoformat()
        with self._lock, self._session_factory() as db:
            row = db.get(TenantDictionaryModel, clean_did)
            if row is None or row.tenant_id != clean_tid:
                raise KeyError(f"Dictionary {clean_did!r} not found")
            row.enabled = (not bool(row.enabled)) if enabled is None else bool(enabled)
            row.updated_at_iso = now_iso
            db.commit()
            db.refresh(row)
            return row

    def has_enabled_dictionary_code(
        self,
        *,
        tenant_id: str,
        dict_type: str,
        code: str,
    ) -> bool:
        clean_tid = tenant_id.strip()
        clean_type = dict_type.strip()
        clean_code = code.strip()
        if not clean_tid or not clean_type or not clean_code:
            return False
        with self._lock, self._session_factory() as db:
            row = db.scalar(
                select(TenantDictionaryModel).where(
                    TenantDictionaryModel.tenant_id == clean_tid,
                    TenantDictionaryModel.dict_type == clean_type,
                    TenantDictionaryModel.code == clean_code,
                    TenantDictionaryModel.enabled.is_(True),
                )
            )
            return row is not None


class TenantAuditGateway:
    """强制绑定 tenant_id 的审计写链/读链与三库事实源投影回填统一网关。"""

    def __init__(self, chain_store: AuditChainStore, state_store: BackendStateStore) -> None:
        self.chain_store = chain_store
        self.state_store = state_store
        state_store._audit_gateway = self

    def append_tenant_event(
        self,
        *,
        tenant_id: str | None,
        task_id: str,
        step_index: int = 0,
        actor_role: str = "SYSTEM",
        actor_id: str = "backend",
        event_kind: AuditEventKind,
        target_url: str = "",
        payload: Mapping[str, Any] | None = None,
        frame_id: str | None = None,
        frame_rel_path: str | None = None,
        frame_sha256: str | None = None,
        forbidden_secrets: Sequence[str] = (),
        created_at: datetime | None = None,
    ) -> AuditChainEntry:
        clean_tid = str(tenant_id or "").strip()
        if not clean_tid:
            raise AuditTenantMissingError("审计写链强制要求非空 tenant_id（fail-closed）")

        enriched = dict(payload or {})
        enriched["tenant_id"] = clean_tid
        entry = self.chain_store.append_event(
            task_id=task_id,
            step_index=step_index,
            actor_role=actor_role,
            actor_id=actor_id,
            event_kind=event_kind,
            target_url=target_url,
            payload=enriched,
            frame_id=frame_id,
            frame_rel_path=frame_rel_path,
            frame_sha256=frame_sha256,
            forbidden_secrets=forbidden_secrets,
            created_at=created_at,
        )
        if frame_id:
            self.state_store.bind_frame_task(
                frame_id=frame_id,
                task_id=task_id,
                tenant_id=clean_tid,
                frame_rel_path=frame_rel_path or "",
                now=created_at,
            )
        return entry

    def get_tenant_task_audit_bundle(
        self,
        *,
        tenant_id: str,
        task_id: str,
        frame_store: AuditFrameStore,
    ) -> TaskAuditBundle:
        """导出单租户单任务取证包，严格按 tenant_id 双重校核（FRAME_RECLAIMED 走唯一豁免反查）。"""
        self.state_store.get_task_for_tenant(task_id, tenant_id=tenant_id)
        raw_bundle = self.chain_store.get_task_audit_bundle(task_id, frame_store=frame_store)

        verified_entries: list[AuditChainEntry] = []
        owned_frame_ids: set[str] = set()
        for entry in raw_bundle.entries:
            if entry.event_kind == AuditEventKind.FRAME_RECLAIMED:
                owner_tid = self.state_store.resolve_frame_tenant(
                    entry.frame_id,
                    entry.task_id,
                    expected_tenant_id=tenant_id,
                    audit_gateway=self,
                )
                if owner_tid == tenant_id:
                    verified_entries.append(entry)
                    if entry.frame_id:
                        owned_frame_ids.add(entry.frame_id)
                continue

            try:
                payload_obj = json.loads(entry.payload_json)
            except Exception:
                payload_obj = {}
            entry_tid = str(payload_obj.get("tenant_id") or "").strip()
            if entry_tid != tenant_id:
                raise TenantIsolationViolationError(
                    f"审计链记录 seq={entry.seq} 缺少或不匹配当前租户 tenant_id={tenant_id!r}"
                )
            verified_entries.append(entry)
            if entry.frame_id:
                owned_frame_ids.add(entry.frame_id)

        filtered_statuses: list[FrameRetentionStatus] = [
            st for st in raw_bundle.frame_statuses if st.frame_id in owned_frame_ids
        ]
        return TaskAuditBundle(
            task_id=task_id,
            entries=tuple(verified_entries),
            frame_statuses=tuple(filtered_statuses),
            chain_verification=raw_bundle.chain_verification,
        )

    def resolve_frame_path_for_tenant(
        self,
        *,
        tenant_id: str,
        task_id: str,
        frame_id: str,
        frame_store: AuditFrameStore,
    ) -> tuple[Path, FrameStatusKind]:
        """核验帧文件归属当前租户并检查盘上 SHA-256 完整性。"""
        bundle = self.get_tenant_task_audit_bundle(
            tenant_id=tenant_id,
            task_id=task_id,
            frame_store=frame_store,
        )
        for st in bundle.frame_statuses:
            if st.frame_id == frame_id:
                return frame_store.resolve_frame_path(st.frame_rel_path), st.status
        raise KeyError(f"Frame {frame_id!r} not found in task {task_id!r}")

    def reconcile_task_projection_from_chain(
        self,
        *,
        task_id: str,
        tenant_id: str,
    ) -> BackendTaskStatus | None:
        """三库一致性口径：以 audit.db 审计链权威事实源重建/回填 backend.db 任务投影态。"""
        task = self.state_store.get_task_for_tenant(task_id, tenant_id=tenant_id)
        entries = self.chain_store.list_entries(task_id=task_id)
        inferred: BackendTaskStatus | None = None
        inferred_total_tokens: int | None = None
        step_tokens_sum = 0
        for entry in entries:
            if entry.event_kind == AuditEventKind.FRAME_RECLAIMED:
                continue
            try:
                pay = json.loads(entry.payload_json)
            except Exception:
                pay = {}
            if pay.get("tenant_id") != tenant_id:
                continue
            if entry.event_kind == AuditEventKind.ACTION_EXECUTED and pay.get("total_tokens") is not None:
                try:
                    step_tokens_sum += max(0, int(pay["total_tokens"]))
                except (TypeError, ValueError):
                    pass
            if entry.event_kind == AuditEventKind.TASK_STARTED:
                inferred = "RUNNING"
            elif entry.event_kind == AuditEventKind.ACTION_PLANNED:
                if pay.get("plan_status") == "NEEDS_CLARIFICATION":
                    inferred = "NEEDS_CLARIFICATION"
                elif pay.get("plan_status") == "READY":
                    inferred = "RUNNING"
            elif entry.event_kind == AuditEventKind.HUMAN_TAKEOVER:
                stage = pay.get("takeover_stage")
                if stage == "SUSPENDED":
                    inferred = "WAITING_HUMAN_TAKEOVER"
                elif stage == "RESUMED":
                    inferred = "RUNNING"
            elif entry.event_kind == AuditEventKind.L3_APPROVAL_REQUESTED:
                inferred = "PENDING_HUMAN_APPROVAL"
            elif entry.event_kind in (AuditEventKind.L3_APPROVAL_DECISION, AuditEventKind.SELF_APPROVAL):
                if pay.get("decision") == "REJECT" or pay.get("approval_stage") in ("SINGLE", "SECOND"):
                    inferred = "RUNNING"
            elif entry.event_kind == AuditEventKind.SECURITY_ALERT and pay.get("reason") == "TERMINATED_SECURITY":
                inferred = "TERMINATED_SECURITY"
                if pay.get("total_tokens") is not None:
                    try:
                        inferred_total_tokens = max(inferred_total_tokens or 0, int(pay["total_tokens"]))
                    except (TypeError, ValueError):
                        pass
            elif entry.event_kind == AuditEventKind.TASK_COMPLETED:
                inferred = "COMPLETED"
                if pay.get("total_tokens") is not None:
                    try:
                        inferred_total_tokens = max(inferred_total_tokens or 0, int(pay["total_tokens"]))
                    except (TypeError, ValueError):
                        pass
            elif entry.event_kind == AuditEventKind.TASK_FAILED:
                r = str(pay.get("reason") or "")
                if r == "CIRCUIT_BROKEN":
                    inferred = "CIRCUIT_BROKEN"
                elif r == "SUSPEND_TIMEOUT_REQUIRES_RERUN":
                    inferred = "NEEDS_RERUN"
                elif r == "CANCELLED":
                    inferred = "CANCELLED"
                else:
                    inferred = "FAILED"
                if pay.get("total_tokens") is not None:
                    try:
                        inferred_total_tokens = max(inferred_total_tokens or 0, int(pay["total_tokens"]))
                    except (TypeError, ValueError):
                        pass

        best_tokens = (
            inferred_total_tokens
            if inferred_total_tokens is not None
            else (step_tokens_sum if step_tokens_sum > 0 else None)
        )
        cur_tokens = max(0, int(getattr(task, "total_tokens", 0) or 0))
        tok_kwargs: dict[str, Any] = {}
        if best_tokens is not None and best_tokens > cur_tokens:
            tok_kwargs["total_tokens"] = best_tokens

        if (
            str(getattr(task, "orchestration_mode", "SINGLE") or "SINGLE") == "PARENT_DAG"
            and task.status
            in ("COMPLETED", "FAILED", "CANCELLED", "CIRCUIT_BROKEN", "TERMINATED_SECURITY", "NEEDS_RERUN")
        ):
            if tok_kwargs:
                updated = self.state_store.update_task(task_id, **tok_kwargs)
                return updated.status  # type: ignore[return-value]
            return task.status  # type: ignore[return-value]

        if inferred is not None and inferred != task.status:
            if inferred in ("COMPLETED", "FAILED", "CANCELLED", "CIRCUIT_BROKEN", "TERMINATED_SECURITY", "NEEDS_RERUN"):
                updated = self.state_store.update_task(
                    task_id,
                    status=inferred,
                    pending_approval_id=None,
                    suspended_since_iso=None,
                    **tok_kwargs,
                )
            else:
                updated = self.state_store.update_task(task_id, status=inferred, **tok_kwargs)
            return updated.status  # type: ignore[return-value]
        if tok_kwargs:
            updated = self.state_store.update_task(task_id, **tok_kwargs)
            return updated.status  # type: ignore[return-value]
        return task.status  # type: ignore[return-value]

    def reconcile_all_task_projections(self) -> int:
        """启动或巡检时遍历 backend_tasks，以 audit.db 权威链回填不一致投影，返回修正条数。"""
        fixed = 0
        for task in self.state_store.list_all_tasks():
            prev_status = task.status
            cur_status = self.reconcile_task_projection_from_chain(
                task_id=task.task_id,
                tenant_id=task.tenant_id,
            )
            if cur_status is not None and cur_status != prev_status:
                fixed += 1
        return fixed

    def list_tenant_audit_entries(
        self,
        *,
        tenant_id: str,
        limit: int = 50,
        before_seq: int | None = None,
        from_dt: datetime | None = None,
        to_dt: datetime | None = None,
        task_id: str | None = None,
        event_kind: str | None = None,
        q: str | None = None,
        allowed_task_ids: set[str] | None = None,
        exclude_security_alerts: bool = False,
    ) -> tuple[tuple[AuditChainEntry, ...], int | None, bool]:
        """按租户与 created_at_ts 窗口只读分页查询审计时间轴（支持个人任务归属过滤 + 全局链布尔校验）。"""
        clean_tid = str(tenant_id or "").strip()
        if not clean_tid:
            raise AuditTenantMissingError("审计读链强制要求非空 tenant_id（fail-closed）")

        eff_limit = max(1, min(int(limit), 100))
        from_utc = _to_optional_utc(from_dt)
        to_utc = _to_optional_utc(to_dt)
        has_time_filter = (from_utc is not None) or (to_utc is not None)
        eff_task_id = task_id.strip() if task_id and task_id.strip() else None
        eff_event_kind = event_kind.strip() if event_kind and event_kind.strip() else None
        clean_q = str(q or "").strip().lower()

        # W13.4：own 模式下显式探测「不属于本人发起」的任务（含他租户任务）时，沿用 W12 跨租户探测口径——
        # 返回 200 空且不写 SECURITY_ALERT，但必须留一条「无标识」warning（绝不输出被探测的 task_id / tenant_id）。
        if allowed_task_ids is not None and eff_task_id is not None and eff_task_id not in allowed_task_ids:
            _LOGGER.warning("audit timeline owner-scoped probe suppressed")
        if exclude_security_alerts and eff_event_kind == AuditEventKind.SECURITY_ALERT.value:
            chain_valid = bool(self.chain_store.verify_chain().valid)
            return (), None, chain_valid
        if allowed_task_ids is not None and not allowed_task_ids:
            chain_valid = bool(self.chain_store.verify_chain().valid)
            return (), None, chain_valid

        chunk_size = max(eff_limit * 2, 100)
        cursor_seq = int(before_seq) if before_seq is not None else None
        matched: list[AuditChainEntry] = []

        while True:
            chunk = self.chain_store.list_entries_desc(
                before_seq=cursor_seq,
                from_ts=from_utc,
                to_ts=to_utc,
                task_id=eff_task_id,
                event_kind=eff_event_kind,
                limit=chunk_size,
            )
            if not chunk:
                break

            for entry in chunk:
                if exclude_security_alerts and entry.event_kind == AuditEventKind.SECURITY_ALERT:
                    continue
                if allowed_task_ids is not None and entry.task_id not in allowed_task_ids:
                    continue
                if has_time_filter:
                    if entry.created_at_ts is None:
                        continue
                    if from_utc is not None and entry.created_at_ts < from_utc:
                        continue
                    if to_utc is not None and entry.created_at_ts >= to_utc:
                        continue

                if entry.event_kind == AuditEventKind.FRAME_RECLAIMED:
                    owner_tid = self.state_store.resolve_frame_tenant_readonly(
                        entry.frame_id,
                        entry.task_id,
                        expected_tenant_id=clean_tid,
                    )
                    if owner_tid != clean_tid:
                        continue
                else:
                    try:
                        payload_obj = json.loads(entry.payload_json) if entry.payload_json else {}
                    except Exception:
                        payload_obj = {}
                    if not isinstance(payload_obj, Mapping):
                        continue
                    if str(payload_obj.get("tenant_id") or "").strip() != clean_tid:
                        continue

                if clean_q:
                    hay = f"{entry.task_id} {entry.target_url} {entry.event_kind.value} {entry.actor_id}".lower()
                    if clean_q not in hay:
                        continue

                matched.append(entry)
                if len(matched) > eff_limit:
                    break

            if len(matched) > eff_limit or len(chunk) < chunk_size:
                break
            cursor_seq = chunk[-1].seq

        has_more = len(matched) > eff_limit
        page = tuple(matched[:eff_limit])
        next_before_seq = page[-1].seq if (has_more and page) else None
        chain_valid = bool(self.chain_store.verify_chain().valid)
        return page, next_before_seq, chain_valid
