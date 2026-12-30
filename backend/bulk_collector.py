# -*- coding: utf-8 -*-
"""W35 · 确定性批量直采通道后端服务与 REST 接口（0 大模型、无实时画面）。"""
from __future__ import annotations

import asyncio
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hmac
import inspect
import json
import logging
import mimetypes
import os
import re
from pathlib import Path
import secrets
import shutil
import tempfile
from typing import Any, Awaitable, Callable, Literal, Mapping, Sequence
from urllib.parse import quote
import zipfile

from fastapi import Body, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

from backend.rbac import (
    PERM_TASK_CANCEL,
    PERM_TASK_CREATE,
    PERM_TASK_READ,
    assert_permission,
    assert_roles,
    authenticate_bearer_request,
)
from core.browser_pool import (
    ensure_no_symlink_escape,
    resolve_downloads_root,
    validate_download_subdir,
)
from core.credential_vault import CredentialVault, is_vault_role_allowed
from core.direct_collector import (
    AREA_CODE_TO_REGION_NAME,
    BEIJING_TZ,
    CATALOG_BY_KEY,
    DEFAULT_AREA_CODE,
    REPORT_CATALOG,
    SYSTEM_LABELS,
    build_manifest,
    compute_duration_ms,
    new_item_state,
    parse_retry_delays_sec,
    resolve_batch_dir,
    resolve_collection_period,
    resolve_region_name,
    run_collect_batch,
    write_manifest_atomic,
)

_LOGGER = logging.getLogger(__name__)
_JOB_ID_RE = ("bc_",)
_READ_API_KEY_USER_ID = "apikey:bulk_collect_read"
_READ_API_KEY_ROLE = "API_KEY_READ"


@dataclass(frozen=True)
class BulkCollectReadCaller:
    """W35.10 · 批量直采 6 个只读接口的统一调用主体（兼容 Bearer JWT 与跨机只读 X-API-Key）。"""

    tenant_id: str
    user_id: str
    role: str
    auth_method: Literal["bearer", "api_key"]
    can_view_tenant_jobs: bool


def _resolve_configured_read_api_key(settings: Any) -> str:
    raw = getattr(settings, "bulk_collect_read_api_key", "")
    if isinstance(raw, SecretStr):
        return raw.get_secret_value().strip()
    if raw is None:
        return ""
    return str(raw).strip()


def _resolve_configured_read_api_tenant_id(settings: Any) -> str:
    raw = getattr(settings, "bulk_collect_read_api_tenant_id", "tenant_a")
    clean = str(raw or "").strip()
    return clean or "tenant_a"


def authenticate_bulk_collect_read_request(
    request: Request,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> BulkCollectReadCaller:
    """仅限批量直采 6 个只读路由：兼容 Bearer JWT 与跨机只读 X-API-Key（恒定时间比对，零明文回显）。"""
    if authorization is not None and authorization.strip():
        user = authenticate_bearer_request(request, authorization=authorization)
        assert_permission(user, PERM_TASK_READ)
        request.state.traffic_tenant_id = user.tenant_id
        request.state.traffic_user_id = user.user_id
        request.state.traffic_actor_role = user.role
        return BulkCollectReadCaller(
            tenant_id=user.tenant_id,
            user_id=user.user_id,
            role=user.role,
            auth_method="bearer",
            can_view_tenant_jobs=(user.role == "ADMIN"),
        )

    if x_api_key is not None:
        settings = request.app.state.backend_ctx.settings
        configured_key = _resolve_configured_read_api_key(settings)
        provided_key = x_api_key.strip()
        if (
            not configured_key
            or not provided_key
            or not hmac.compare_digest(
                provided_key.encode("utf-8"),
                configured_key.encode("utf-8"),
            )
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="无效或未启用的只读 API Key",
            )
        tenant_id = _resolve_configured_read_api_tenant_id(settings)
        request.state.traffic_tenant_id = tenant_id
        request.state.traffic_user_id = _READ_API_KEY_USER_ID
        request.state.traffic_actor_role = _READ_API_KEY_ROLE
        return BulkCollectReadCaller(
            tenant_id=tenant_id,
            user_id=_READ_API_KEY_USER_ID,
            role=_READ_API_KEY_ROLE,
            auth_method="api_key",
            can_view_tenant_jobs=True,
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="缺少 Bearer Token 或 X-API-Key",
    )


class BulkCredentialsPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bi: str = Field(min_length=1, max_length=128)
    pos: str = Field(min_length=1, max_length=128)
    ec: str = Field(min_length=1, max_length=128)


class BulkCollectCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_month: str | None = Field(default=None, max_length=7)
    area_code: str = Field(default=DEFAULT_AREA_CODE, max_length=32)
    subdir: str = Field(default="", max_length=128)
    credentials: BulkCredentialsPayload


class BulkCollectRetryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["failed_only", "all", "missing_catalog"] = "failed_only"
    report_keys: list[str] | None = None
    credentials: BulkCredentialsPayload | None = None

    @field_validator("report_keys")
    @classmethod
    def _validate_report_keys(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw in value:
            key = str(raw or "").strip()
            if not key or key not in CATALOG_BY_KEY:
                raise ValueError(f"未知报表标识: {raw!r}")
            if key not in seen:
                seen.add(key)
                cleaned.append(key)
        if not cleaned:
            raise ValueError("report_keys 不能为空列表")
        return cleaned


class BulkCollectCleanupRequest(BaseModel):
    """W35.13 · 批量直采手动预览/执行保留策略清理请求模型（extra='forbid'）。"""

    model_config = ConfigDict(extra="forbid")

    dry_run: bool = True


class BulkCollectBackfillAllRequest(BaseModel):
    """W35.17 · 一键串行补采全部缺失月请求模型（extra='forbid'）。"""

    model_config = ConfigDict(extra="forbid")

    credentials: BulkCredentialsPayload | None = None


@dataclass
class BackfillQueueItem:
    job_id: str
    target_month: str
    area_code: str
    missing_keys: list[str]
    status: str = "pending"  # pending | running | completed | failed | cancelled
    error: str | None = None
    started_at: str | None = None
    finished_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "target_month": self.target_month,
            "area_code": self.area_code,
            "missing_keys": list(self.missing_keys),
            "status": self.status,
            "error": self.error,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }


@dataclass
class BackfillBatchState:
    batch_id: str
    tenant_id: str
    owner_user_id: str
    actor_role: str
    running: bool = False
    cancel_requested: bool = False
    started_at: str | None = None
    finished_at: str | None = None
    current_index: int = -1
    current_month: str | None = None
    current_job_id: str | None = None
    items: list[BackfillQueueItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        completed_count = sum(1 for it in self.items if it.status == "completed")
        failed_count = sum(1 for it in self.items if it.status == "failed")
        cancelled_count = sum(1 for it in self.items if it.status == "cancelled")
        pending_count = sum(1 for it in self.items if it.status in ("pending", "running"))
        return {
            "batch_id": self.batch_id,
            "tenant_id": self.tenant_id,
            "owner_user_id": self.owner_user_id,
            "running": self.running,
            "cancel_requested": self.cancel_requested,
            "total": len(self.items),
            "completed_count": completed_count,
            "failed_count": failed_count,
            "cancelled_count": cancelled_count,
            "pending_count": pending_count,
            "current_month": self.current_month,
            "current_job_id": self.current_job_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "items": [it.to_dict() for it in self.items],
        }


_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _parse_iso_utc(raw: str | None) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _compute_dir_size_bytes(directory: Path) -> int:
    """安全统计目录内非符号链接常规文件总字节数。"""
    if not directory.exists() or not directory.is_dir():
        return 0
    total = 0
    for item in directory.rglob("*"):
        try:
            if item.is_symlink():
                continue
            if item.is_file():
                total += item.stat().st_size
        except OSError:
            continue
    return total


DEFAULT_SCHEDULE_RUN_TIMES: tuple[str, ...] = ("09:30", "16:30")
ScheduleMonthStrategy = Literal["auto_t_minus_1"]
_SCHEDULE_HHMM_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
_SCHEDULE_AREA_RE = re.compile(r"^[A-Za-z0-9_-]{2,32}$")
_SCHEDULE_TENANT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _to_beijing_dt(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(BEIJING_TZ)
    if now.tzinfo is None:
        return now.replace(tzinfo=BEIJING_TZ)
    return now.astimezone(BEIJING_TZ)


def resolve_scheduled_target_month(
    now: datetime | None = None,
    *,
    strategy: ScheduleMonthStrategy = "auto_t_minus_1",
) -> str:
    """W35.11 · 按北京时间推导定时采集目标月份：每月 1 号推上月（完整月结），2 号至月底推当月（月初至昨日 T-1）。"""
    if strategy != "auto_t_minus_1":
        raise ValueError(f"不支持的定时月份策略: {strategy!r}")
    now_bj = _to_beijing_dt(now)
    if now_bj.day == 1:
        if now_bj.month == 1:
            return f"{now_bj.year - 1:04d}-12"
        return f"{now_bj.year:04d}-{now_bj.month - 1:02d}"
    return f"{now_bj.year:04d}-{now_bj.month:02d}"


def normalize_schedule_run_times(raw_times: Sequence[str]) -> list[str]:
    """校验并去重排序每日北京时间执行时刻（限制 1-4 个，严格 HH:MM 24 小时制）。"""
    if not isinstance(raw_times, (list, tuple)):
        raise ValueError("执行时刻必须为字符串列表")
    cleaned: list[str] = []
    for item in raw_times:
        if not isinstance(item, str):
            raise ValueError(f"执行时刻格式非法: {item!r}，须为 HH:MM 字符串")
        val = item.strip()
        if not _SCHEDULE_HHMM_RE.match(val):
            raise ValueError(f"执行时刻 {item!r} 格式非法，须为 24 小时制 HH:MM（如 09:30）")
        cleaned.append(val)
    deduped = sorted(set(cleaned))
    if not deduped:
        raise ValueError("至少需要配置 1 个执行时刻")
    if len(deduped) > 4:
        raise ValueError("每日最多配置 4 个执行时刻")
    return deduped


def compute_next_run_at(
    run_times: Sequence[str],
    *,
    enabled: bool,
    last_slot_key: str | None = None,
    now: datetime | None = None,
) -> str | None:
    """计算下一次预计触发的北京时间 ISO-8601 字符串；未启用时返回 None。"""
    if not enabled or not run_times:
        return None
    normalized = normalize_schedule_run_times(list(run_times))
    now_bj = _to_beijing_dt(now)
    minute_floor = now_bj.replace(second=0, microsecond=0)
    today_str = now_bj.strftime("%Y-%m-%d")
    for hhmm in normalized:
        hh, mm = (int(part) for part in hhmm.split(":", 1))
        cand = minute_floor.replace(hour=hh, minute=mm)
        slot_key = f"{today_str} {hhmm}"
        if slot_key == last_slot_key:
            continue
        if cand >= minute_floor:
            return cand.isoformat()
    tomorrow = (minute_floor + timedelta(days=1)).replace(second=0, microsecond=0)
    first_hh, first_mm = (int(part) for part in normalized[0].split(":", 1))
    return tomorrow.replace(hour=first_hh, minute=first_mm).isoformat()


class BulkScheduleCredentialsPayload(BaseModel):
    """定时配置中的托管账号 ID 引用（严禁存明文密码；停用态允许留空，启用态强制三项非空）。"""

    model_config = ConfigDict(extra="forbid")

    bi: str = Field(default="", max_length=128)
    pos: str = Field(default="", max_length=128)
    ec: str = Field(default="", max_length=128)


class BulkCollectScheduleUpdateRequest(BaseModel):
    """W35.11 · 租户级定时自动采集配置请求模型（extra='forbid'）。"""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    run_times: list[str] = Field(default_factory=lambda: list(DEFAULT_SCHEDULE_RUN_TIMES))
    area_code: str = Field(default=DEFAULT_AREA_CODE, max_length=32)
    credentials: BulkScheduleCredentialsPayload = Field(default_factory=BulkScheduleCredentialsPayload)
    month_strategy: ScheduleMonthStrategy = "auto_t_minus_1"

    @field_validator("run_times")
    @classmethod
    def _validate_run_times(cls, value: list[str]) -> list[str]:
        return normalize_schedule_run_times(value)

    @field_validator("area_code")
    @classmethod
    def _validate_area_code(cls, value: str) -> str:
        clean = str(value or DEFAULT_AREA_CODE).strip() or DEFAULT_AREA_CODE
        if not _SCHEDULE_AREA_RE.match(clean):
            raise ValueError("区域编码仅允许字母、数字、下划线与连字符（2-32 位）")
        resolve_region_name(clean)
        return clean

    @model_validator(mode="after")
    def _validate_enabled_credentials(self) -> "BulkCollectScheduleUpdateRequest":
        self.credentials = BulkScheduleCredentialsPayload(
            bi=self.credentials.bi.strip(),
            pos=self.credentials.pos.strip(),
            ec=self.credentials.ec.strip(),
        )
        if self.enabled:
            # 启用态强制满足 BulkCredentialsPayload 三项非空约束
            BulkCredentialsPayload(
                bi=self.credentials.bi,
                pos=self.credentials.pos,
                ec=self.credentials.ec,
            )
        return self


@dataclass(frozen=True)
class _ScheduledActor:
    tenant_id: str
    user_id: str
    role: str = "ADMIN"


@dataclass
class BulkCollectScheduleRecord:
    """租户级定时自动采集持久化记录（配置 + 运行状态；仅含托管账号 ID 引用，零明文）。"""

    tenant_id: str
    enabled: bool = False
    run_times: list[str] = field(default_factory=lambda: list(DEFAULT_SCHEDULE_RUN_TIMES))
    area_code: str = DEFAULT_AREA_CODE
    credentials: dict[str, str] = field(default_factory=lambda: {"bi": "", "pos": "", "ec": ""})
    month_strategy: ScheduleMonthStrategy = "auto_t_minus_1"
    last_triggered_at: str | None = None
    last_slot_key: str | None = None
    last_status: str | None = None
    last_job_id: str | None = None
    last_message: str | None = None
    updated_at: str | None = None
    updated_by_user_id: str | None = None

    def to_dict(
        self,
        *,
        now: datetime | None = None,
        scheduler_enabled: bool = False,
    ) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "enabled": bool(self.enabled),
            "run_times": list(self.run_times),
            "area_code": self.area_code,
            "credentials": {
                "bi": str(self.credentials.get("bi") or ""),
                "pos": str(self.credentials.get("pos") or ""),
                "ec": str(self.credentials.get("ec") or ""),
            },
            "month_strategy": self.month_strategy,
            "last_triggered_at": self.last_triggered_at,
            "last_slot_key": self.last_slot_key,
            "last_status": self.last_status,
            "last_job_id": self.last_job_id,
            "last_message": self.last_message,
            "next_run_at": compute_next_run_at(
                self.run_times,
                enabled=bool(self.enabled),
                last_slot_key=self.last_slot_key,
                now=now,
            ),
            "updated_at": self.updated_at,
            "updated_by_user_id": self.updated_by_user_id,
            "scheduler_enabled": bool(scheduler_enabled),
        }


def _compute_summary(reports: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    success = sum(1 for r in reports if r.get("status") == "success")
    failed = sum(1 for r in reports if r.get("status") == "failed")
    cancelled = sum(1 for r in reports if r.get("status") == "cancelled")
    pending = sum(1 for r in reports if r.get("status") not in ("success", "failed", "cancelled"))
    out: dict[str, int] = {
        "total": len(reports),
        "success": success,
        "failed": failed,
        "pending": pending,
    }
    if cancelled > 0:
        out["cancelled"] = cancelled
    return out


def _default_target_month(now: datetime | None = None) -> str:
    """W35.14 · 默认目标月份复用跨月规则：每月 1 号（含元旦）默认上月，2 号起默认当月。"""
    return resolve_scheduled_target_month(now, strategy="auto_t_minus_1")


def _parse_beijing_dt(raw: str | None) -> datetime | None:
    dt_utc = _parse_iso_utc(raw)
    if dt_utc is None:
        return None
    return dt_utc.astimezone(BEIJING_TZ)


def _attachment_disposition(filename: str) -> str:
    clean_name = filename.replace("\r", "_").replace("\n", "_").replace('"', "_")
    ascii_fallback = "".join(ch if 32 <= ord(ch) < 127 and ch not in '\\/"' else "_" for ch in clean_name) or "download"
    encoded = quote(clean_name, safe="")
    return f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"


def build_archive_filename(job: "BulkJob") -> str:
    """生成可读中文 ZIP 压缩包文件名，含目标月份、区域、时间戳与作业短编号。"""
    m = re.match(r"^bc_(\d{8,14})_([A-Za-z0-9]+)$", str(job.job_id or ""))
    if m:
        ts_part = m.group(1)
        short_id = m.group(2)[-6:]
    else:
        ts_part = ""
        if job.created_at:
            try:
                dt = datetime.fromisoformat(str(job.created_at).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                ts_part = dt.astimezone(BEIJING_TZ).strftime("%Y%m%d%H%M%S")
            except Exception:
                ts_part = ""
        if not ts_part:
            ts_part = datetime.now(BEIJING_TZ).strftime("%Y%m%d%H%M%S")
        tail = str(job.job_id or "").rsplit("_", 1)[-1]
        short_id = re.sub(r"[^A-Za-z0-9]", "", tail)[-6:] or "batch"
    area = str(job.area_code or DEFAULT_AREA_CODE).strip() or DEFAULT_AREA_CODE
    month = str(job.target_month or "").strip() or _default_target_month()
    return f"零售经营数据采集_{month}_{area}_{ts_part}_{short_id}.zip"


@dataclass
class BulkJob:
    job_id: str
    tenant_id: str
    owner_user_id: str
    actor_role: str
    target_month: str
    area_code: str
    subdir: str
    download_dir: str
    batch_dir: Path
    status: str = "queued"
    created_at: str = ""
    started_at: str | None = None
    finished_at: str | None = None
    total_duration_ms: int = 0
    prior_duration_ms: int = 0
    error: str | None = None
    reports: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, int] = field(
        default_factory=lambda: {"total": len(REPORT_CATALOG), "success": 0, "failed": 0, "pending": len(REPORT_CATALOG)}
    )
    # 仅保留原作业所用 credential_id 引用（不含任何明文密码），支持重启后单表/失败项重采
    credential_ids: dict[str, str] = field(default_factory=dict, repr=False)
    cancel_requested: bool = False
    auto_retry_count: int = 0
    auto_retry_max: int = 0
    auto_retry_scheduled_at: str | None = None
    period_anchor_at: str | None = None
    period_window: dict[str, str] | None = None

    def effective_duration_ms(self, *, now: datetime | None = None) -> int:
        prior = max(0, int(self.prior_duration_ms or 0))
        if self.status in ("queued", "running"):
            cur = compute_duration_ms(self.started_at, None, now=now) if self.started_at else 0
            return prior + cur
        if self.total_duration_ms > 0:
            return int(self.total_duration_ms)
        return prior + compute_duration_ms(self.started_at or self.created_at, self.finished_at, now=now)

    def missing_catalog_keys(self) -> list[str]:
        """动态计算当前作业缺失的最新标准目录报表键列表（未来目录扩展自动识别）。"""
        existing_keys = {
            str(r.get("report_key") or "").strip()
            for r in self.reports
            if isinstance(r, Mapping) and str(r.get("report_key") or "").strip()
        }
        return [spec.report_key for spec in REPORT_CATALOG if spec.report_key not in existing_keys]

    def empty_data_report_names(self) -> list[str]:
        """W35.17 · 统计 status=='success' 且仅表头无数据行（EMPTY_DATA_ROWS 或 row_count <= 1）的报表中文名。"""
        names: list[str] = []
        for rec in self.reports:
            if not isinstance(rec, Mapping):
                continue
            if rec.get("status") != "success":
                continue
            warn = str(rec.get("data_warning") or "").strip()
            raw_rc = rec.get("row_count")
            is_empty = warn == "EMPTY_DATA_ROWS" or (
                isinstance(raw_rc, (int, float))
                and not isinstance(raw_rc, bool)
                and int(raw_rc) <= 1
            )
            if not is_empty:
                continue
            rk = str(rec.get("report_key") or "").strip()
            label = str(rec.get("name") or "").strip()
            if not label and rk in CATALOG_BY_KEY:
                label = CATALOG_BY_KEY[rk].name
            names.append(label or rk)
        return names

    def to_dict(self) -> dict[str, Any]:
        success = int(self.summary.get("success", 0))
        total = int(self.summary.get("total", len(self.reports)))
        empty_names = self.empty_data_report_names()
        return {
            "job_id": self.job_id,
            "tenant_id": self.tenant_id,
            "owner_user_id": self.owner_user_id,
            "target_month": self.target_month,
            "area_code": self.area_code,
            "subdir": self.subdir,
            "download_dir": self.download_dir,
            "status": self.status,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "total_duration_ms": self.effective_duration_ms(),
            "error": self.error,
            "summary": dict(self.summary),
            "reports": [dict(r) for r in self.reports],
            "total": total,
            "success_count": success,
            "failed_count": int(self.summary.get("failed", 0)),
            "cancelled_count": int(self.summary.get("cancelled", 0)),
            "auto_retry_count": int(self.auto_retry_count or 0),
            "auto_retry_max": int(self.auto_retry_max or 0),
            "auto_retry_scheduled_at": self.auto_retry_scheduled_at,
            "period_anchor_at": self.period_anchor_at,
            "period_window": dict(self.period_window) if isinstance(self.period_window, Mapping) else None,
            "missing_catalog_keys": self.missing_catalog_keys(),
            "empty_data_count": len(empty_names),
            "empty_data_reports": empty_names,
            "archive_ready": success > 0,
            "manifest_url": f"/api/v1/bulk-collect/jobs/{self.job_id}/manifest",
            "archive_url": f"/api/v1/bulk-collect/jobs/{self.job_id}/archive.zip",
        }


RunnerFn = Callable[..., Awaitable[dict[str, Any]]]


class BulkCollectorService:
    """租户隔离的批量直采作业注册表与执行编排（内存态作业 + 磁盘 manifest.json 事实源）。"""

    def __init__(
        self,
        *,
        settings: Any,
        vault: CredentialVault,
        allowlist_guard: Any,
        state_store: Any,
        runner: RunnerFn | None = None,
        max_jobs: int = 200,
        allowlist_guard_resolver: Callable[[str], Any] | None = None,
    ) -> None:
        self.settings = settings
        self.vault = vault
        self.allowlist_guard = allowlist_guard
        self.allowlist_guard_resolver = allowlist_guard_resolver
        self.state_store = state_store
        self.runner: RunnerFn = runner or run_collect_batch
        self.max_jobs = max_jobs
        self._jobs: dict[str, BulkJob] = {}
        self._tasks: dict[str, asyncio.Task[Any]] = {}
        self._auto_retry_tasks: dict[str, asyncio.Task[Any]] = {}
        self._backfill_batches: dict[str, BackfillBatchState] = {}
        self._backfill_tasks: dict[str, asyncio.Task[Any]] = {}
        self._schedules: dict[str, BulkCollectScheduleRecord] = {}
        self._scheduler_task: asyncio.Task[Any] | None = None
        self._scheduler_stop_event: asyncio.Event | None = None
        self.reload_from_disk()
        self.reload_schedules_from_disk()

    def has_active_backfill_batch(self, tenant_id: str) -> bool:
        state = self._backfill_batches.get(tenant_id)
        task = self._backfill_tasks.get(tenant_id)
        return bool((state is not None and state.running) or (task is not None and not task.done()))

    def _active_backfill_job_ids(self, tenant_id: str) -> set[str]:
        if not self.has_active_backfill_batch(tenant_id):
            return set()
        state = self._backfill_batches.get(tenant_id)
        if state is None:
            return set()
        return {it.job_id for it in state.items if it.status in ("pending", "running")}

    def _is_auto_cleanup_enabled(self) -> bool:
        return bool(getattr(self.settings, "bulk_collect_auto_cleanup_enabled", False))

    def _effective_retention_policy(self) -> tuple[int, int, int]:
        keep_cur = max(1, int(getattr(self.settings, "bulk_collect_keep_current_month", 3)))
        keep_hist = max(1, int(getattr(self.settings, "bulk_collect_keep_history_month", 1)))
        ttl_days = max(0, int(getattr(self.settings, "bulk_collect_incomplete_ttl_days", 3)))
        return keep_cur, keep_hist, ttl_days

    @staticmethod
    def _is_job_complete(job: BulkJob) -> bool:
        """判断批次是否为完整成功批次（按批次自身 summary.total 动态判定，兼容历史 24/24 与当前全量批次）。"""
        total_cnt = int(job.summary.get("total", len(job.reports)))
        success_cnt = int(job.summary.get("success", 0))
        return job.status == "completed" and total_cnt > 0 and success_cnt == total_cnt

    # 向后兼容别名（避免外部调用方破坏）
    _is_job_complete_24 = _is_job_complete

    def _is_job_protected_active(self, job: BulkJob) -> bool:
        return (
            job.status in ("queued", "running")
            or self._has_active_run_task(job.job_id)
            or self._has_active_auto_retry_timer(job.job_id)
            or job.auto_retry_scheduled_at is not None
        )

    @staticmethod
    def _job_sort_key(job: BulkJob) -> tuple[datetime, datetime, str]:
        fin_dt = _parse_iso_utc(job.finished_at)
        cre_dt = _parse_iso_utc(job.created_at)
        return (fin_dt or cre_dt or _EPOCH_UTC, cre_dt or _EPOCH_UTC, job.job_id)

    def _resolve_safe_batch_dir_for_cleanup(self, job: BulkJob) -> Path:
        root = Path(os.path.abspath(str(resolve_downloads_root(self.settings))))
        tenant_dir = root / job.tenant_id
        ensure_no_symlink_escape(root, tenant_dir)
        resolved_batch = ensure_no_symlink_escape(tenant_dir, job.batch_dir)
        tenant_resolved = tenant_dir.resolve()
        root_resolved = root.resolve()
        if (
            resolved_batch == tenant_resolved
            or resolved_batch == root_resolved
            or tenant_resolved not in resolved_batch.parents
        ):
            raise ValueError("采集目录路径安全校验未通过")
        return resolved_batch

    def _plan_retention_internal(
        self,
        *,
        tenant_id: str,
        user_id: str | None = None,
        role: str = "ADMIN",
        now: datetime | None = None,
        protect_job_ids: set[str] | frozenset[str] | None = None,
    ) -> tuple[dict[str, Any], list[tuple[BulkJob, Path, bool, int, str]]]:
        now_bj = _to_beijing_dt(now)
        now_utc = now_bj.astimezone(timezone.utc)
        current_month = now_bj.strftime("%Y-%m")
        keep_cur, keep_hist, ttl_days = self._effective_retention_policy()
        protected_ids = set(protect_job_ids or ()) | self._active_backfill_job_ids(tenant_id)

        scoped_jobs: list[BulkJob] = []
        out_of_scope_jobs: list[BulkJob] = []
        for job in self._jobs.values():
            if job.tenant_id != tenant_id:
                continue
            if role != "ADMIN" and user_id is not None and job.owner_user_id != user_id:
                out_of_scope_jobs.append(job)
                continue
            scoped_jobs.append(job)

        kept_jobs: list[BulkJob] = []
        complete_by_month_area: dict[tuple[str, str], list[BulkJob]] = {}
        incomplete_jobs: list[BulkJob] = []

        for job in scoped_jobs:
            month_key = str(job.target_month or "").strip() or "__unknown__"
            area_key = str(job.area_code or DEFAULT_AREA_CODE).strip() or DEFAULT_AREA_CODE
            # 刚完成的完整批次计入所属 (月, 区域) 完整批次配额，同时确保永不被删
            if job.job_id in protected_ids and self._is_job_complete(job):
                complete_by_month_area.setdefault((month_key, area_key), []).append(job)
                continue
            # 红线 ①：运行中/排队中/等待自动补采中/显式受保护批次绝不删除
            if self._is_job_protected_active(job) or job.job_id in protected_ids:
                kept_jobs.append(job)
                continue
            if self._is_job_complete(job):
                complete_by_month_area.setdefault((month_key, area_key), []).append(job)
            else:
                incomplete_jobs.append(job)

        raw_candidates: list[tuple[BulkJob, str]] = []

        # 按 (target_month, area_code) 双维分组：当月滚动保留最新 keep_cur 份，历史月按月+区域留锚点
        for month_key, area_key in sorted(complete_by_month_area.keys()):
            group = sorted(
                complete_by_month_area[(month_key, area_key)],
                key=lambda j: (1 if j.job_id in protected_ids else 0, self._job_sort_key(j)),
                reverse=True,
            )
            # 红线 ② & ③：每 (自然月, 区域) 最后仅存 1 份完整批次绝不删，且至少保留策略份数
            keep_n = max(1, keep_cur) if month_key == current_month else max(1, keep_hist)
            if len(group) <= keep_n:
                kept_jobs.extend(group)
                continue
            kept_jobs.extend(group[:keep_n])
            reason = (
                f"当月（{month_key}/{area_key}）超出滚动窗口保留（保留最新 {keep_n} 份完整批次）"
                if month_key == current_month
                else f"历史月（{month_key}/{area_key}）超出按月锚点保留（保留最新 {keep_n} 份完整批次）"
            )
            for old_job in group[keep_n:]:
                if old_job.job_id in protected_ids:
                    kept_jobs.append(old_job)
                else:
                    raw_candidates.append((old_job, reason))

        # 非完整终态批次超期清理
        ttl_delta = timedelta(days=ttl_days)
        for job in incomplete_jobs:
            ref_dt = _parse_iso_utc(job.finished_at) or _parse_iso_utc(job.created_at)
            if ref_dt is None:
                manifest_path = job.batch_dir / "manifest.json"
                try:
                    if manifest_path.is_file() and not manifest_path.is_symlink():
                        ref_dt = datetime.fromtimestamp(manifest_path.stat().st_mtime, tz=timezone.utc)
                except OSError:
                    ref_dt = None
            if ref_dt is None:
                kept_jobs.append(job)
                continue
            if (now_utc - ref_dt) >= ttl_delta:
                raw_candidates.append(
                    (job, f"非完整终态批次（{job.status}）已超过 {ttl_days} 天保留期")
                )
            else:
                kept_jobs.append(job)

        # 红线 ④：防符号链接逃逸校验 + 防止清理与保留批次共享的同目录
        protected_dirs: list[Path] = []
        for pj in (*kept_jobs, *out_of_scope_jobs):
            try:
                protected_dirs.append(self._resolve_safe_batch_dir_for_cleanup(pj))
            except Exception:
                continue

        planned: list[tuple[BulkJob, Path, bool, int, str]] = []
        candidates_payload: list[dict[str, Any]] = []
        reclaimable_bytes = 0

        raw_candidates.sort(key=lambda pair: (pair[0].target_month or "", self._job_sort_key(pair[0])))
        for job, reason in raw_candidates:
            try:
                resolved_batch = self._resolve_safe_batch_dir_for_cleanup(job)
            except Exception as exc:
                _LOGGER.warning("跳过批量采集清理候选 %s（路径安全校验未通过: %s）", job.job_id, type(exc).__name__)
                kept_jobs.append(job)
                continue
            collides_kept = any(
                resolved_batch == pdir or resolved_batch in pdir.parents
                for pdir in protected_dirs
            )
            can_delete_dir = not collides_kept
            size_bytes = _compute_dir_size_bytes(resolved_batch) if can_delete_dir else 0
            reclaimable_bytes += size_bytes
            planned.append((job, resolved_batch, can_delete_dir, size_bytes, reason))
            candidates_payload.append(
                {
                    "job_id": job.job_id,
                    "target_month": job.target_month,
                    "area_code": job.area_code,
                    "status": job.status,
                    "created_at": job.created_at,
                    "finished_at": job.finished_at,
                    "size_bytes": size_bytes,
                    "reason": reason,
                }
            )

        summary_result = {
            "dry_run": True,
            "current_month": current_month,
            "policy": {
                "keep_current_month": keep_cur,
                "keep_history_month": keep_hist,
                "incomplete_ttl_days": ttl_days,
            },
            "candidates": candidates_payload,
            "kept_count": len(kept_jobs),
            "reclaimable_bytes": reclaimable_bytes,
            "deleted_count": 0,
            "deleted_job_ids": [],
            "freed_bytes": 0,
        }
        return summary_result, planned

    def plan_retention_cleanup(
        self,
        *,
        tenant_id: str,
        user_id: str | None = None,
        role: str = "ADMIN",
        now: datetime | None = None,
        protect_job_ids: set[str] | frozenset[str] | None = None,
    ) -> dict[str, Any]:
        """W35.13 · 计算按月留锚点 + 当月滚动窗口的待清理批次清单（零副作用干跑）。"""
        summary_result, _ = self._plan_retention_internal(
            tenant_id=tenant_id,
            user_id=user_id,
            role=role,
            now=now,
            protect_job_ids=protect_job_ids,
        )
        return summary_result

    def execute_retention_cleanup(
        self,
        *,
        tenant_id: str,
        dry_run: bool = True,
        user_id: str | None = None,
        role: str = "ADMIN",
        now: datetime | None = None,
        protect_job_ids: set[str] | frozenset[str] | None = None,
    ) -> dict[str, Any]:
        """W35.13 · 预览（dry_run=True）或执行（dry_run=False）冗余批量采集目录与注册表清理。"""
        summary_result, planned = self._plan_retention_internal(
            tenant_id=tenant_id,
            user_id=user_id,
            role=role,
            now=now,
            protect_job_ids=protect_job_ids,
        )
        if dry_run:
            return summary_result

        deleted_ids: list[str] = []
        freed_bytes = 0
        for job, _planned_dir, can_delete_dir, planned_bytes, _reason in planned:
            cur = self._jobs.get(job.job_id)
            if cur is None or cur.tenant_id != tenant_id:
                continue
            if self._is_job_protected_active(cur):
                continue
            try:
                resolved_batch = self._resolve_safe_batch_dir_for_cleanup(cur)
            except Exception as exc:
                _LOGGER.warning("拒绝删除批量采集目录 %s（路径校验失败: %s）", cur.job_id, type(exc).__name__)
                continue
            if can_delete_dir and resolved_batch.exists() and resolved_batch.is_dir():
                actual_bytes = _compute_dir_size_bytes(resolved_batch)
                shutil.rmtree(resolved_batch)
                freed_bytes += actual_bytes if actual_bytes > 0 else planned_bytes
            self._jobs.pop(cur.job_id, None)
            deleted_ids.append(cur.job_id)

        summary_result["dry_run"] = False
        summary_result["deleted_count"] = len(deleted_ids)
        summary_result["deleted_job_ids"] = deleted_ids
        summary_result["freed_bytes"] = freed_bytes
        return summary_result

    async def execute_retention_cleanup_async(
        self,
        *,
        tenant_id: str,
        dry_run: bool = True,
        user_id: str | None = None,
        role: str = "ADMIN",
        now: datetime | None = None,
        protect_job_ids: set[str] | frozenset[str] | None = None,
    ) -> dict[str, Any]:
        """W35.14 · 异步路由专用清理：主循环线程内完成内存规划与隔离，磁盘统计/删除卸载至工作线程。"""
        summary_result, planned = self._plan_retention_internal(
            tenant_id=tenant_id,
            user_id=user_id,
            role=role,
            now=now,
            protect_job_ids=protect_job_ids,
        )
        # 在工作线程中重新精确核算各候选目录字节数，避免阻塞事件循环
        recalculated_total = 0
        for idx, (_job, resolved_batch, can_delete_dir, _size_bytes, _reason) in enumerate(planned):
            if can_delete_dir and resolved_batch.exists():
                sz = await asyncio.to_thread(_compute_dir_size_bytes, resolved_batch)
            else:
                sz = 0
            summary_result["candidates"][idx]["size_bytes"] = sz
            recalculated_total += sz
        summary_result["reclaimable_bytes"] = recalculated_total
        if dry_run:
            return summary_result

        # 先在主事件循环内完成内存状态隔离（校验活跃态并从 _jobs 移除），再卸载 shutil.rmtree
        to_delete_dirs: list[tuple[str, Path, int]] = []
        deleted_ids: list[str] = []
        for idx, (job, _planned_dir, can_delete_dir, _planned_bytes, _reason) in enumerate(planned):
            cur = self._jobs.get(job.job_id)
            if cur is None or cur.tenant_id != tenant_id:
                continue
            if self._is_job_protected_active(cur):
                continue
            try:
                resolved_batch = self._resolve_safe_batch_dir_for_cleanup(cur)
            except Exception as exc:
                _LOGGER.warning("拒绝删除批量采集目录 %s（路径校验失败: %s）", cur.job_id, type(exc).__name__)
                continue
            self._jobs.pop(cur.job_id, None)
            deleted_ids.append(cur.job_id)
            if can_delete_dir:
                to_delete_dirs.append((cur.job_id, resolved_batch, int(summary_result["candidates"][idx]["size_bytes"])))

        def _rmtree_dirs(items: list[tuple[str, Path, int]]) -> int:
            freed = 0
            for _jid, path, fallback_bytes in items:
                if path.exists() and path.is_dir():
                    actual = _compute_dir_size_bytes(path)
                    shutil.rmtree(path)
                    freed += actual if actual > 0 else fallback_bytes
            return freed

        freed_bytes = await asyncio.to_thread(_rmtree_dirs, to_delete_dirs) if to_delete_dirs else 0
        summary_result["dry_run"] = False
        summary_result["deleted_count"] = len(deleted_ids)
        summary_result["deleted_job_ids"] = deleted_ids
        summary_result["freed_bytes"] = freed_bytes
        return summary_result

    def _effective_auto_retry_rounds(self) -> int:
        return max(0, int(getattr(self.settings, "bulk_collect_auto_retry_rounds", 0)))

    def _effective_auto_retry_delays(self) -> tuple[float, ...]:
        raw = getattr(self.settings, "bulk_collect_auto_retry_delays_sec", "60,180")
        try:
            return parse_retry_delays_sec(raw, default=(60.0, 180.0))
        except ValueError:
            return (60.0, 180.0)

    def _has_active_auto_retry_timer(self, job_id: str) -> bool:
        timer = self._auto_retry_tasks.get(job_id)
        return timer is not None and not timer.done()

    def _has_active_run_task(self, job_id: str) -> bool:
        task = self._tasks.get(job_id)
        return task is not None and not task.done()

    def _cancel_auto_retry_timer(self, job_id: str) -> bool:
        timer = self._auto_retry_tasks.pop(job_id, None)
        cancelled_any = False
        if timer is not None and not timer.done():
            timer.cancel()
            cancelled_any = True
        job = self._jobs.get(job_id)
        if job is not None and job.auto_retry_scheduled_at is not None:
            job.auto_retry_scheduled_at = None
            cancelled_any = True
        return cancelled_any

    async def _cancel_auto_retry_timer_async(self, job_id: str) -> bool:
        timer = self._auto_retry_tasks.pop(job_id, None)
        cancelled_any = False
        if timer is not None and not timer.done():
            timer.cancel()
            cancelled_any = True
            try:
                await asyncio.wait_for(asyncio.gather(timer, return_exceptions=True), timeout=5.0)
            except asyncio.TimeoutError:
                pass
        job = self._jobs.get(job_id)
        if job is not None and job.auto_retry_scheduled_at is not None:
            job.auto_retry_scheduled_at = None
            cancelled_any = True
        return cancelled_any

    def _manifest_extra(self, job: BulkJob) -> dict[str, Any]:
        safe_cred_ids = {
            slot: str(job.credential_ids.get(slot) or "").strip()
            for slot in ("bi", "pos", "ec")
            if str(job.credential_ids.get(slot) or "").strip()
        }
        extra: dict[str, Any] = {
            "owner_user_id": job.owner_user_id,
            "subdir": job.subdir,
            "status": job.status,
            "created_at": job.created_at,
            "started_at": job.started_at,
            "finished_at": job.finished_at,
            "total_duration_ms": job.effective_duration_ms(),
            "auto_retry_count": int(job.auto_retry_count or 0),
            "auto_retry_max": int(job.auto_retry_max or 0),
            "auto_retry_scheduled_at": job.auto_retry_scheduled_at,
            "period_anchor_at": job.period_anchor_at,
            "period_window": dict(job.period_window) if isinstance(job.period_window, Mapping) else None,
            "credential_ids": safe_cred_ids,
        }
        if job.error:
            extra["error"] = job.error
        return extra

    def _write_job_manifest(self, job: BulkJob) -> None:
        try:
            write_manifest_atomic(
                job.batch_dir,
                build_manifest(
                    job_id=job.job_id,
                    tenant_id=job.tenant_id,
                    target_month=job.target_month,
                    area_code=job.area_code,
                    download_dir=job.download_dir,
                    items=job.reports,
                    extra=self._manifest_extra(job),
                ),
            )
        except Exception:
            pass

    def reload_from_disk(self) -> int:
        """启动时扫描受控下载目录，将已落盘的终态 manifest.json 安全重载进内存注册表。"""
        try:
            root = Path(os.path.abspath(str(resolve_downloads_root(self.settings))))
        except Exception:
            return 0
        if not root.is_dir():
            return 0

        loaded = 0
        for tenant_dir in sorted(root.iterdir()):
            try:
                if tenant_dir.is_symlink() or not tenant_dir.is_dir():
                    continue
                tenant_id = tenant_dir.name
                if not re.match(r"^[A-Za-z0-9_-]+$", tenant_id):
                    continue
                ensure_no_symlink_escape(root, tenant_dir)
            except Exception:
                continue

            for manifest_path in tenant_dir.rglob("manifest.json"):
                try:
                    if manifest_path.is_symlink():
                        continue
                    rel_parts = manifest_path.relative_to(tenant_dir).parts
                    # 允许最多 5 级 subdir + 1 级 batch_id + manifest.json = 7 段
                    if len(rel_parts) > 7 or len(rel_parts) < 2:
                        continue
                    batch_dir = manifest_path.parent
                    resolved_batch = ensure_no_symlink_escape(tenant_dir, batch_dir)
                    if resolved_batch == tenant_dir.resolve():
                        continue
                    data = json.loads(manifest_path.read_text(encoding="utf-8"))
                    if not isinstance(data, dict):
                        continue
                    if not str(data.get("schema_version") or "").startswith("w35.manifest."):
                        continue
                    job_id = str(data.get("job_id") or "").strip()
                    if not re.match(r"^bc_[A-Za-z0-9_-]+$", job_id):
                        continue
                    if job_id in self._jobs:
                        continue
                    if str(data.get("tenant_id") or "").strip() != tenant_id:
                        continue
                    raw_reports = data.get("reports")
                    if not isinstance(raw_reports, list) or not raw_reports:
                        continue
                    reports = [dict(r) for r in raw_reports if isinstance(r, Mapping)]
                    if not reports:
                        continue
                    mtime_iso = datetime.fromtimestamp(
                        manifest_path.stat().st_mtime, tz=timezone.utc
                    ).isoformat()
                    summary = _compute_summary(reports)
                    finished_at_raw = data.get("finished_at")
                    finished_at = str(finished_at_raw) if finished_at_raw else None
                    raw_status = str(data.get("status") or "").strip()
                    recovered_unfinished = False
                    error_msg = str(data["error"]) if data.get("error") else None
                    if raw_status in ("completed", "partial_failed", "failed", "cancelled"):
                        status_val = raw_status
                    elif summary["total"] > 0 and summary["success"] == summary["total"]:
                        status_val = "completed"
                    elif summary.get("cancelled", 0) > 0:
                        status_val = "cancelled"
                    elif summary["success"] > 0 and (finished_at or summary["pending"] == 0):
                        status_val = "partial_failed"
                    elif finished_at or (summary["failed"] > 0 and summary["pending"] == 0):
                        status_val = "failed"
                    else:
                        # W35.14：未终态孤儿清单重启后转为 failed("服务重启中断") 载入，便于可见并按 3 天残缺规则回收
                        recovered_unfinished = True
                        status_val = "failed"
                        error_msg = "服务重启中断"
                        for rec in reports:
                            if rec.get("status") not in ("success", "failed", "cancelled"):
                                rec["status"] = "failed"
                                rec["error"] = "服务重启中断"
                                rec["finished_at"] = rec.get("finished_at") or mtime_iso
                        summary = _compute_summary(reports)
                        finished_at = finished_at or mtime_iso
                    created_at = str(
                        data.get("created_at")
                        or data.get("generated_at")
                        or finished_at
                        or mtime_iso
                    )
                    started_at_raw = data.get("started_at")
                    started_at = str(started_at_raw) if started_at_raw else None
                    eff_finished = finished_at or created_at
                    raw_dur = data.get("total_duration_ms")
                    parsed_dur = int(raw_dur) if isinstance(raw_dur, (int, float)) and int(raw_dur) > 0 else 0
                    total_dur_ms = (
                        parsed_dur
                        if parsed_dur > 0
                        else compute_duration_ms(started_at or created_at, eff_finished)
                    )
                    rel_leaf = resolved_batch.relative_to(tenant_dir.resolve()).as_posix()
                    download_dir = str(data.get("download_dir") or f"downloads/{tenant_id}/{rel_leaf}")
                    default_subdir = (
                        ""
                        if rel_leaf == job_id
                        else (rel_leaf[: -(len(job_id) + 1)] if rel_leaf.endswith(f"/{job_id}") else rel_leaf)
                    )
                    subdir = str(data.get("subdir") if data.get("subdir") is not None else default_subdir)
                    raw_ar_cnt = data.get("auto_retry_count")
                    raw_ar_max = data.get("auto_retry_max")
                    auto_retry_count = max(0, int(raw_ar_cnt)) if isinstance(raw_ar_cnt, (int, float)) else 0
                    auto_retry_max = max(0, int(raw_ar_max)) if isinstance(raw_ar_max, (int, float)) else 0
                    raw_creds = data.get("credential_ids")
                    restored_creds: dict[str, str] = {}
                    if isinstance(raw_creds, Mapping):
                        for slot in ("bi", "pos", "ec"):
                            val = str(raw_creds.get(slot) or "").strip()
                            if val:
                                restored_creds[slot] = val
                    raw_anchor = str(data.get("period_anchor_at") or "").strip() or None
                    raw_window = data.get("period_window")
                    restored_window = (
                        {str(k): str(v) for k, v in raw_window.items()}
                        if isinstance(raw_window, Mapping)
                        else None
                    )
                    job = BulkJob(
                        job_id=job_id,
                        tenant_id=tenant_id,
                        owner_user_id=str(data.get("owner_user_id") or ""),
                        actor_role="USER",
                        target_month=str(data.get("target_month") or ""),
                        area_code=str(data.get("area_code") or DEFAULT_AREA_CODE),
                        subdir=subdir,
                        download_dir=download_dir,
                        batch_dir=resolved_batch,
                        status=status_val,
                        created_at=created_at,
                        started_at=started_at,
                        finished_at=eff_finished,
                        total_duration_ms=total_dur_ms,
                        error=error_msg,
                        reports=reports,
                        summary=summary,
                        credential_ids=restored_creds,
                        auto_retry_count=auto_retry_count,
                        auto_retry_max=auto_retry_max,
                        auto_retry_scheduled_at=None,
                        period_anchor_at=raw_anchor,
                        period_window=restored_window,
                    )
                    if recovered_unfinished:
                        self._write_job_manifest(job)
                    self._jobs[job_id] = job
                    loaded += 1
                except Exception:
                    continue

        self._trim_jobs()
        return loaded

    def _resolve_allowlist_guard(self, tenant_id: str) -> Any:
        """优先按租户动态构建白名单守卫（含租户「安全与记录」自定义网站规则），失败时回退静态守卫。"""
        resolver = self.allowlist_guard_resolver
        if resolver is not None:
            try:
                guard = resolver(tenant_id)
            except Exception:
                _LOGGER.warning("按租户解析域名白名单失败，回退静态白名单守卫")
                guard = None
            if guard is not None:
                return guard
        return self.allowlist_guard

    # ------------------------------------------------------------------
    # 校验与创建
    # ------------------------------------------------------------------
    def _validate_credential(self, credential_id: str, tenant_id: str, role: str) -> None:
        clean = str(credential_id or "").strip()
        if not clean:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="托管账号不能为空")
        try:
            summary = self.vault.get_credential_summary(clean)
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="所选托管账号不存在") from None
        if bool(getattr(summary, "revoked", False)):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="所选托管账号已吊销")
        if self.state_store.get_resource_tenant("credential", clean) != tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="所选托管账号不存在")
        if not is_vault_role_allowed(role, summary.allowed_roles):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="当前账号无权使用所选托管账号")
        if not self.vault.has_active_authorization(summary.authorization_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="所选托管账号授权已失效")

    def create_job(
        self,
        *,
        user: Any,
        payload: BulkCollectCreateRequest,
        now: datetime | None = None,
    ) -> BulkJob:
        anchor_bj = _to_beijing_dt(now)
        raw_month = (payload.target_month or "").strip() or _default_target_month(anchor_bj)
        try:
            period = resolve_collection_period(raw_month, now=anchor_bj)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
        area_code = str(payload.area_code or DEFAULT_AREA_CODE).strip() or DEFAULT_AREA_CODE
        if not re.match(r"^[A-Za-z0-9_-]{2,32}$", area_code):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="区域编码仅允许字母、数字、下划线与连字符（2-32 位）",
            )
        try:
            resolve_region_name(area_code)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
        try:
            subdir = validate_download_subdir(payload.subdir)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None

        running = self.find_running_job(user.tenant_id, include_auto_retry_waiting=False)
        if running is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"当前租户已有正在运行的批量采集作业（{running.job_id}），请等待完成或先中断",
            )
        if self.has_active_backfill_batch(user.tenant_id):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="当前租户已有正在运行的批量补采队列，请等待完成或先中止",
            )

        self._validate_credential(payload.credentials.bi, user.tenant_id, user.role)
        self._validate_credential(payload.credentials.pos, user.tenant_id, user.role)
        self._validate_credential(payload.credentials.ec, user.tenant_id, user.role)

        now_utc = datetime.now(timezone.utc)
        job_id = f"bc_{datetime.now(BEIJING_TZ).strftime('%Y%m%d%H%M%S')}_{secrets.token_hex(3)}"
        try:
            batch_dir, rel_dir = resolve_batch_dir(
                self.settings,
                tenant_id=user.tenant_id,
                batch_id=job_id,
                subdir=subdir,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None

        reports = [new_item_state(spec, period.target_month, area_code) for spec in REPORT_CATALOG]
        cred_ids = {
            "bi": payload.credentials.bi.strip(),
            "pos": payload.credentials.pos.strip(),
            "ec": payload.credentials.ec.strip(),
        }
        job = BulkJob(
            job_id=job_id,
            tenant_id=user.tenant_id,
            owner_user_id=user.user_id,
            actor_role=user.role,
            target_month=period.target_month,
            area_code=area_code,
            subdir=subdir,
            download_dir=rel_dir,
            batch_dir=batch_dir,
            status="queued",
            created_at=now_utc.isoformat(),
            reports=reports,
            credential_ids=cred_ids,
            auto_retry_count=0,
            auto_retry_max=self._effective_auto_retry_rounds(),
            auto_retry_scheduled_at=None,
            period_anchor_at=anchor_bj.isoformat(),
            period_window=period.to_window_dict(),
        )
        initial_manifest = build_manifest(
            job_id=job_id,
            tenant_id=user.tenant_id,
            target_month=period.target_month,
            area_code=area_code,
            download_dir=rel_dir,
            items=reports,
            extra=self._manifest_extra(job),
        )
        write_manifest_atomic(batch_dir, initial_manifest)
        self._jobs[job_id] = job
        self._trim_jobs()
        return job

    def start_job(
        self,
        job_id: str,
        credential_ids: Mapping[str, str],
        *,
        only_report_keys: Sequence[str] | None = None,
        now: datetime | None = None,
    ) -> None:
        job = self._jobs[job_id]
        if credential_ids:
            job.credential_ids = {str(k): str(v).strip() for k, v in credential_ids.items()}
        loop = asyncio.get_running_loop()
        task = loop.create_task(
            self._run_job(job, dict(credential_ids), only_report_keys=only_report_keys, now=now)
        )
        self._tasks[job_id] = task

        def _cleanup(done_task: asyncio.Task[Any]) -> None:
            if self._tasks.get(job_id) is done_task:
                self._tasks.pop(job_id, None)

        task.add_done_callback(_cleanup)

    def _mark_job_cancelled(self, job: BulkJob) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        for r in job.reports:
            if r.get("status") not in ("success", "failed", "cancelled"):
                r["status"] = "cancelled"
                if not r.get("error"):
                    r["error"] = "已由用户中断"
                r["finished_at"] = now_iso
        job.summary = _compute_summary(job.reports)
        job.status = "cancelled"
        job.auto_retry_scheduled_at = None
        job.finished_at = job.finished_at or now_iso
        round_ms = compute_duration_ms(job.started_at, job.finished_at) if job.started_at else 0
        job.total_duration_ms = max(0, int(job.prior_duration_ms or 0)) + round_ms
        job.error = None
        self._write_job_manifest(job)
        self._sync_schedule_job_terminal(job)

    def _schedule_auto_retry_if_needed(self, job: BulkJob) -> bool:
        """非人工中断且部分失败时，若未达自动补采上限且内存中仍持有托管账号引用，则排程后台延迟补采。"""
        eff_rounds = self._effective_auto_retry_rounds()
        job.auto_retry_max = eff_rounds
        job.auto_retry_scheduled_at = None
        if job.cancel_requested or job.status != "partial_failed" or job.job_id not in self._jobs:
            return False
        if eff_rounds <= 0 or job.auto_retry_count >= eff_rounds:
            return False
        unsuccessful_keys = [str(r["report_key"]) for r in job.reports if r.get("status") != "success"]
        if not unsuccessful_keys:
            return False
        bi_id = str(job.credential_ids.get("bi") or "").strip()
        pos_id = str(job.credential_ids.get("pos") or "").strip()
        ec_id = str(job.credential_ids.get("ec") or "").strip()
        if not (bi_id and pos_id and ec_id):
            return False

        self._cancel_auto_retry_timer(job.job_id)
        delays = self._effective_auto_retry_delays()
        delay_sec = delays[min(job.auto_retry_count, len(delays) - 1)] if delays else 60.0
        scheduled_dt = datetime.now(timezone.utc) + timedelta(seconds=delay_sec)
        job.auto_retry_scheduled_at = scheduled_dt.isoformat()
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            job.auto_retry_scheduled_at = None
            return False

        timer_task = loop.create_task(self._delayed_auto_retry(job.job_id, delay_sec))
        self._auto_retry_tasks[job.job_id] = timer_task

        def _cleanup_timer(done_task: asyncio.Task[Any]) -> None:
            if self._auto_retry_tasks.get(job.job_id) is done_task:
                self._auto_retry_tasks.pop(job.job_id, None)

        timer_task.add_done_callback(_cleanup_timer)
        return True

    async def _delayed_auto_retry(self, job_id: str, delay_sec: float) -> None:
        current_task = asyncio.current_task()
        try:
            await asyncio.sleep(max(0.0, float(delay_sec)))
        except asyncio.CancelledError:
            return

        if self._auto_retry_tasks.get(job_id) is not current_task:
            return
        self._auto_retry_tasks.pop(job_id, None)

        job = self._jobs.get(job_id)
        if job is None:
            return
        if job.cancel_requested or job.status != "partial_failed" or self._has_active_run_task(job_id):
            job.auto_retry_scheduled_at = None
            return
        if self.find_running_job(job.tenant_id, include_auto_retry_waiting=False, exclude_job_id=job_id) is not None:
            job.auto_retry_scheduled_at = None
            self._write_job_manifest(job)
            _LOGGER.warning("批量采集作业 %s 自动补采跳过：当前租户已有运行中的采集作业", job.job_id)
            return

        eff_rounds = self._effective_auto_retry_rounds()
        job.auto_retry_max = eff_rounds
        if eff_rounds <= 0 or job.auto_retry_count >= eff_rounds:
            job.auto_retry_scheduled_at = None
            self._write_job_manifest(job)
            return

        bi_id = str(job.credential_ids.get("bi") or "").strip()
        pos_id = str(job.credential_ids.get("pos") or "").strip()
        ec_id = str(job.credential_ids.get("ec") or "").strip()
        if not (bi_id and pos_id and ec_id):
            job.auto_retry_scheduled_at = None
            self._write_job_manifest(job)
            return

        retry_keys = [str(r["report_key"]) for r in job.reports if r.get("status") != "success"]
        if not retry_keys:
            job.auto_retry_scheduled_at = None
            self._write_job_manifest(job)
            return

        try:
            self._validate_credential(bi_id, job.tenant_id, job.actor_role)
            self._validate_credential(pos_id, job.tenant_id, job.actor_role)
            self._validate_credential(ec_id, job.tenant_id, job.actor_role)
        except HTTPException:
            job.auto_retry_scheduled_at = None
            self._write_job_manifest(job)
            self._sync_schedule_job_terminal(job)
            _LOGGER.warning("批量采集作业 %s 自动补采取消：托管账号校验未通过", job.job_id)
            return

        retry_set = set(retry_keys)
        for r in job.reports:
            if r.get("report_key") in retry_set:
                r.update(
                    {
                        "filename": None,
                        "size_bytes": 0,
                        "sha256": None,
                        "row_count": None,
                        "status": "pending",
                        "attempts": 0,
                        "duration_ms": 0,
                        "error": None,
                        "note": None,
                        "started_at": None,
                        "finished_at": None,
                    }
                )
        accumulated_ms = job.effective_duration_ms()
        job.prior_duration_ms = accumulated_ms
        job.auto_retry_count += 1
        job.auto_retry_scheduled_at = None
        job.status = "queued"
        job.started_at = None
        job.finished_at = None
        job.total_duration_ms = accumulated_ms
        job.error = None
        job.cancel_requested = False
        job.summary = _compute_summary(job.reports)
        self._write_job_manifest(job)
        anchor_dt = _parse_beijing_dt(job.period_anchor_at)
        self.start_job(job.job_id, job.credential_ids, only_report_keys=retry_keys, now=anchor_dt)

    async def _run_job(
        self,
        job: BulkJob,
        credential_ids: Mapping[str, str],
        *,
        only_report_keys: Sequence[str] | None = None,
        now: datetime | None = None,
    ) -> None:
        if job.cancel_requested:
            self._mark_job_cancelled(job)
            return
        job.status = "running"
        job.started_at = datetime.now(timezone.utc).isoformat()
        index = {r["report_key"]: i for i, r in enumerate(job.reports)}
        retry_set = set(only_report_keys) if only_report_keys is not None else None
        preserved_success = (
            {
                str(r["report_key"]): dict(r)
                for r in job.reports
                if r.get("status") == "success" and (retry_set is None or r.get("report_key") not in retry_set)
            }
            if retry_set is not None
            else {}
        )

        def _progress(updated: Mapping[str, Any]) -> None:
            if job.cancel_requested or job.status == "cancelled":
                return
            key = str(updated.get("report_key") or "")
            if key in index:
                if retry_set is not None and key not in retry_set and key in preserved_success:
                    return
                job.reports[index[key]].update(dict(updated))
            job.summary = _compute_summary(job.reports)

        try:
            tenant_guard = self._resolve_allowlist_guard(job.tenant_id)
            eff_now = now if now is not None else _parse_beijing_dt(job.period_anchor_at)
            runner_kwargs: dict[str, Any] = {
                "settings": self.settings,
                "vault": self.vault,
                "allowlist_guard": tenant_guard,
                "tenant_id": job.tenant_id,
                "actor_role": job.actor_role,
                "job_id": job.job_id,
                "target_month": job.target_month,
                "area_code": job.area_code,
                "credentials": dict(credential_ids),
                "batch_dir": job.batch_dir,
                "download_dir": job.download_dir,
                "progress_cb": _progress,
            }
            if retry_set is not None:
                runner_kwargs["only_report_keys"] = list(only_report_keys or ())
                runner_kwargs["initial_items"] = [dict(r) for r in job.reports]
            if eff_now is not None:
                runner_kwargs["now"] = eff_now
            if self._runner_accepts_kwarg("manifest_extra"):
                runner_kwargs["manifest_extra"] = self._manifest_extra(job)

            max_dur_sec = max(30, int(getattr(self.settings, "bulk_collect_job_max_duration_sec", 3600)))
            manifest = await asyncio.wait_for(self.runner(**runner_kwargs), timeout=float(max_dur_sec))
            if job.cancel_requested:
                self._mark_job_cancelled(job)
                return
            if isinstance(manifest, Mapping):
                final_reports = manifest.get("reports")
                if isinstance(final_reports, list) and len(final_reports) == len(job.reports):
                    merged_reports: list[dict[str, Any]] = []
                    for rec in final_reports:
                        rk = str(rec.get("report_key") or "")
                        if retry_set is not None and rk not in retry_set and rk in preserved_success:
                            merged_reports.append(dict(preserved_success[rk]))
                        else:
                            merged_reports.append(dict(rec))
                    job.reports = merged_reports
                elif isinstance(final_reports, list) and final_reports:
                    for rec in final_reports:
                        rk = str(rec.get("report_key") or "")
                        if rk in index and (retry_set is None or rk in retry_set):
                            job.reports[index[rk]].update(dict(rec))
                if isinstance(manifest.get("period_window"), Mapping) and not job.period_window:
                    job.period_window = {str(k): str(v) for k, v in manifest["period_window"].items()}
                job.summary = _compute_summary(job.reports)
            success = job.summary.get("success", 0)
            if success == len(job.reports):
                job.status = "completed"
            elif success > 0:
                job.status = "partial_failed"
            else:
                job.status = "failed"
            job.finished_at = datetime.now(timezone.utc).isoformat()
            round_ms = compute_duration_ms(job.started_at or job.created_at, job.finished_at)
            job.total_duration_ms = max(0, int(job.prior_duration_ms or 0)) + round_ms
            self._schedule_auto_retry_if_needed(job)
            self._write_job_manifest(job)
            self._sync_schedule_job_terminal(job)
            if self._is_job_complete(job) and self._is_auto_cleanup_enabled():
                try:
                    cleanup_res = self.execute_retention_cleanup(
                        tenant_id=job.tenant_id,
                        dry_run=False,
                        user_id=job.owner_user_id,
                        role=job.actor_role,
                        now=eff_now,
                        protect_job_ids={job.job_id},
                    )
                    if cleanup_res.get("deleted_count", 0) > 0:
                        _LOGGER.info(
                            "租户 %s 批量直采自动清理完成: 删除 %d 笔冗余批次，释放 %d 字节",
                            job.tenant_id,
                            cleanup_res["deleted_count"],
                            cleanup_res["freed_bytes"],
                        )
                except Exception as cleanup_exc:
                    _LOGGER.warning(
                        "批量直采自动保留清理异常（不影响主采集结果）: %s",
                        type(cleanup_exc).__name__,
                    )
        except asyncio.CancelledError:
            self._mark_job_cancelled(job)
            raise
        except asyncio.TimeoutError:
            max_dur_sec = max(30, int(getattr(self.settings, "bulk_collect_job_max_duration_sec", 3600)))
            job.auto_retry_scheduled_at = None
            job.error = f"批量采集超过单批最大时长上限（{max_dur_sec} 秒）"
            for r in job.reports:
                if r.get("status") not in ("success", "failed", "cancelled"):
                    r["status"] = "failed"
                    r["error"] = job.error
            job.summary = _compute_summary(job.reports)
            job.status = "partial_failed" if job.summary.get("success", 0) > 0 else "failed"
            job.finished_at = datetime.now(timezone.utc).isoformat()
            round_ms = compute_duration_ms(job.started_at or job.created_at, job.finished_at)
            job.total_duration_ms = max(0, int(job.prior_duration_ms or 0)) + round_ms
            self._write_job_manifest(job)
            self._sync_schedule_job_terminal(job)
            _LOGGER.warning("批量采集作业 %s 超过单批总超时上限（%ds）", job.job_id, max_dur_sec)
        except Exception as exc:
            job.auto_retry_scheduled_at = None
            job.error = f"批量采集执行异常: {type(exc).__name__}"
            for r in job.reports:
                if r.get("status") not in ("success", "failed", "cancelled"):
                    r["status"] = "failed"
                    r["error"] = job.error
            job.summary = _compute_summary(job.reports)
            job.status = "partial_failed" if job.summary.get("success", 0) > 0 else "failed"
            job.finished_at = datetime.now(timezone.utc).isoformat()
            round_ms = compute_duration_ms(job.started_at or job.created_at, job.finished_at)
            job.total_duration_ms = max(0, int(job.prior_duration_ms or 0)) + round_ms
            self._write_job_manifest(job)
            self._sync_schedule_job_terminal(job)
            _LOGGER.warning("批量采集作业 %s 异常终止: %s", job.job_id, type(exc).__name__)

    async def cancel_job(self, job_id: str, *, tenant_id: str, user_id: str, role: str) -> BulkJob:
        job = self.get_job(job_id, tenant_id=tenant_id, user_id=user_id, role=role)
        is_running = job.status in ("queued", "running") or self._has_active_run_task(job.job_id)
        has_pending_auto_retry = self._has_active_auto_retry_timer(job.job_id) or (
            job.status == "partial_failed" and job.auto_retry_scheduled_at is not None
        )
        if not is_running and not has_pending_auto_retry:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="仅排队中、采集中或等待自动补采的作业可中断",
            )
        job.cancel_requested = True
        await self._cancel_auto_retry_timer_async(job.job_id)
        job.auto_retry_scheduled_at = None
        if is_running:
            task = self._tasks.get(job.job_id)
            if task is not None and not task.done():
                task.cancel()
                try:
                    await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), timeout=5.0)
                except asyncio.TimeoutError:
                    _LOGGER.warning("等待中断批量采集作业 %s 收尾超时", job.job_id)
            self._mark_job_cancelled(job)
        else:
            # 仅取消等待中的自动补采定时器，保留 partial_failed 与已有报表结果
            self._write_job_manifest(job)
            self._sync_schedule_job_terminal(job)
        return job

    def _runner_accepts_kwarg(self, name: str) -> bool:
        try:
            sig = inspect.signature(self.runner)
        except (TypeError, ValueError):
            return False
        for param in sig.parameters.values():
            if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == name:
                return True
        return False

    def retry_job(
        self,
        job_id: str,
        *,
        user: Any,
        mode: Literal["failed_only", "all", "missing_catalog"] = "failed_only",
        report_keys: Sequence[str] | None = None,
        credentials: BulkCredentialsPayload | None = None,
        _allow_during_backfill_batch: bool = False,
    ) -> BulkJob:
        job = self.get_job(job_id, tenant_id=user.tenant_id, user_id=user.user_id, role=user.role)
        if job.status in ("queued", "running") or self._has_active_run_task(job.job_id):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="采集作业正在运行中，请先中断后再重采",
            )
        if not _allow_during_backfill_batch and self.has_active_backfill_batch(user.tenant_id):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="当前租户已有正在运行的批量补采队列，请等待完成或先中止",
            )
        running_other = self.find_running_job(
            user.tenant_id,
            include_auto_retry_waiting=False,
            exclude_job_id=job.job_id,
        )
        if running_other is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"当前租户已有正在运行的批量采集作业（{running_other.job_id}），请等待完成或先中断",
            )

        missing_keys: list[str] = []
        if mode == "missing_catalog":
            missing_keys = job.missing_catalog_keys()
            if not missing_keys:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="当前批次已包含全部最新目录报表",
                )

        # 凭据引用解析优先级：请求体显式补填 -> 作业持久化/内存 credential_ids -> 本租户定时配置账号兜底
        if credentials is not None:
            bi_id = credentials.bi.strip()
            pos_id = credentials.pos.strip()
            ec_id = credentials.ec.strip()
        else:
            bi_id = str(job.credential_ids.get("bi") or "").strip()
            pos_id = str(job.credential_ids.get("pos") or "").strip()
            ec_id = str(job.credential_ids.get("ec") or "").strip()
            if not (bi_id and pos_id and ec_id):
                sched = self._schedules.get(user.tenant_id)
                if sched is not None:
                    bi_id = bi_id or str(sched.credentials.get("bi") or "").strip()
                    pos_id = pos_id or str(sched.credentials.get("pos") or "").strip()
                    ec_id = ec_id or str(sched.credentials.get("ec") or "").strip()

        if not (bi_id and pos_id and ec_id):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="原作业缺少托管账号引用，请补填托管账号或重新创建采集作业",
            )
        self._validate_credential(bi_id, user.tenant_id, user.role)
        self._validate_credential(pos_id, user.tenant_id, user.role)
        self._validate_credential(ec_id, user.tenant_id, user.role)

        resolved_creds = {"bi": bi_id, "pos": pos_id, "ec": ec_id}

        if mode == "missing_catalog":
            self._cancel_auto_retry_timer(job.job_id)
            job.auto_retry_scheduled_at = None
            job.credential_ids = resolved_creds
            # 为缺失的最新目录表生成初始状态并追加进原作业，仅采集新增表，保留已有成功报表
            for rk in missing_keys:
                spec = CATALOG_BY_KEY[rk]
                job.reports.append(new_item_state(spec, job.target_month, job.area_code))
            accumulated_ms = job.effective_duration_ms()
            job.prior_duration_ms = accumulated_ms
            job.status = "queued"
            job.started_at = None
            job.finished_at = None
            job.total_duration_ms = accumulated_ms
            job.error = None
            job.cancel_requested = False
            job.summary = _compute_summary(job.reports)
            self._write_job_manifest(job)
            anchor_dt = _parse_beijing_dt(job.period_anchor_at)
            self.start_job(job.job_id, job.credential_ids, only_report_keys=missing_keys, now=anchor_dt)
            return job

        if mode == "all" and not report_keys:
            if self._cancel_auto_retry_timer(job.job_id):
                self._write_job_manifest(job)
            new_payload = BulkCollectCreateRequest(
                target_month=job.target_month,
                area_code=job.area_code,
                subdir=job.subdir,
                credentials=BulkCredentialsPayload(bi=bi_id, pos=pos_id, ec=ec_id),
            )
            new_job = self.create_job(user=user, payload=new_payload)
            self.start_job(new_job.job_id, new_job.credential_ids)
            return new_job

        if report_keys:
            retry_keys = [str(k).strip() for k in report_keys if str(k).strip() in CATALOG_BY_KEY]
        else:
            # 兜底覆盖终态下所有非 success 报表（包含 failed / cancelled 以及异常残留 pending）
            retry_keys = [
                str(r["report_key"])
                for r in job.reports
                if r.get("status") != "success"
            ]
        if not retry_keys:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="当前作业没有未成功的报表可重试",
            )
        self._cancel_auto_retry_timer(job.job_id)
        job.auto_retry_scheduled_at = None
        job.credential_ids = resolved_creds
        retry_set = set(retry_keys)
        for r in job.reports:
            if r.get("report_key") in retry_set:
                r.update(
                    {
                        "filename": None,
                        "size_bytes": 0,
                        "sha256": None,
                        "row_count": None,
                        "status": "pending",
                        "attempts": 0,
                        "duration_ms": 0,
                        "error": None,
                        "note": None,
                        "data_warning": None,
                        "started_at": None,
                        "finished_at": None,
                    }
                )
        # 保留此前已累计的真实采集耗时，不将两次人工操作间的空闲等待计入总耗时
        accumulated_ms = job.effective_duration_ms()
        job.prior_duration_ms = accumulated_ms
        job.status = "queued"
        job.started_at = None
        job.finished_at = None
        job.total_duration_ms = accumulated_ms
        job.error = None
        job.cancel_requested = False
        job.summary = _compute_summary(job.reports)
        self._write_job_manifest(job)
        anchor_dt = _parse_beijing_dt(job.period_anchor_at)
        self.start_job(job.job_id, job.credential_ids, only_report_keys=retry_keys, now=anchor_dt)
        return job

    # ------------------------------------------------------------------
    # W35.17 · 原生串行「一键补采全部缺失月」队列
    # ------------------------------------------------------------------
    def _plan_backfill_missing_all_items(self, *, user: Any) -> list[BackfillQueueItem]:
        """按 (target_month, area_code) 去重：跳过已有 completed 且无缺失表的月份，其余各取最新一条按月倒序。"""
        by_group: dict[tuple[str, str], list[BulkJob]] = {}
        for job in self._jobs.values():
            if job.tenant_id != user.tenant_id:
                continue
            if user.role != "ADMIN" and job.owner_user_id != user.user_id:
                continue
            if job.status not in ("completed", "partial_failed", "failed", "cancelled"):
                continue
            month_key = str(job.target_month or "").strip()
            if not month_key:
                continue
            area_key = str(job.area_code or DEFAULT_AREA_CODE).strip() or DEFAULT_AREA_CODE
            by_group.setdefault((month_key, area_key), []).append(job)

        selected: list[BackfillQueueItem] = []
        for (month_key, area_key), group in by_group.items():
            # 跳过已有 completed 且已满最新目录表的 (月, 区域)
            if any(self._is_job_complete(j) and not j.missing_catalog_keys() for j in group):
                continue
            with_missing = [j for j in group if j.missing_catalog_keys()]
            if not with_missing:
                continue
            latest = max(with_missing, key=self._job_sort_key)
            selected.append(
                BackfillQueueItem(
                    job_id=latest.job_id,
                    target_month=month_key,
                    area_code=area_key,
                    missing_keys=latest.missing_catalog_keys(),
                )
            )
        selected.sort(key=lambda it: (it.target_month, it.area_code), reverse=True)
        return selected

    def _has_resolvable_credentials_for_job(self, job: BulkJob, tenant_id: str) -> bool:
        bi_id = str(job.credential_ids.get("bi") or "").strip()
        pos_id = str(job.credential_ids.get("pos") or "").strip()
        ec_id = str(job.credential_ids.get("ec") or "").strip()
        if not (bi_id and pos_id and ec_id):
            sched = self._schedules.get(tenant_id)
            if sched is not None:
                bi_id = bi_id or str(sched.credentials.get("bi") or "").strip()
                pos_id = pos_id or str(sched.credentials.get("pos") or "").strip()
                ec_id = ec_id or str(sched.credentials.get("ec") or "").strip()
        return bool(bi_id and pos_id and ec_id)

    def start_backfill_missing_all(
        self,
        *,
        user: Any,
        credentials: BulkCredentialsPayload | None = None,
    ) -> dict[str, Any]:
        if self.has_active_backfill_batch(user.tenant_id):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="当前租户已有正在运行的批量补采队列，请等待完成或先中止",
            )
        running = self.find_running_job(user.tenant_id, include_auto_retry_waiting=False)
        if running is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"当前租户已有正在运行的批量采集作业（{running.job_id}），请等待完成或先中断",
            )

        items = self._plan_backfill_missing_all_items(user=user)
        if not items:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="当前所有月份均已包含最新目录报表",
            )

        if credentials is not None:
            self._validate_credential(credentials.bi.strip(), user.tenant_id, user.role)
            self._validate_credential(credentials.pos.strip(), user.tenant_id, user.role)
            self._validate_credential(credentials.ec.strip(), user.tenant_id, user.role)
        else:
            any_resolvable = any(
                (j := self._jobs.get(it.job_id)) is not None
                and self._has_resolvable_credentials_for_job(j, user.tenant_id)
                for it in items
            )
            if not any_resolvable:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="待补采历史批次缺少托管账号引用，请补填托管账号或先配置定时采集账号",
                )

        batch_id = f"bf_{datetime.now(BEIJING_TZ).strftime('%Y%m%d%H%M%S')}_{secrets.token_hex(3)}"
        state = BackfillBatchState(
            batch_id=batch_id,
            tenant_id=user.tenant_id,
            owner_user_id=user.user_id,
            actor_role=user.role,
            running=True,
            cancel_requested=False,
            started_at=datetime.now(timezone.utc).isoformat(),
            finished_at=None,
            current_index=0,
            current_month=items[0].target_month,
            current_job_id=items[0].job_id,
            items=items,
        )
        self._backfill_batches[user.tenant_id] = state
        actor = _ScheduledActor(
            tenant_id=user.tenant_id,
            user_id=user.user_id,
            role=user.role,
        )
        loop = asyncio.get_running_loop()
        task = loop.create_task(
            self._run_backfill_missing_all(state, actor=actor, credentials=credentials)
        )
        self._backfill_tasks[user.tenant_id] = task

        def _cleanup(done_task: asyncio.Task[Any]) -> None:
            if self._backfill_tasks.get(user.tenant_id) is done_task:
                self._backfill_tasks.pop(user.tenant_id, None)

        task.add_done_callback(_cleanup)
        return state.to_dict()

    async def _run_backfill_missing_all(
        self,
        state: BackfillBatchState,
        *,
        actor: Any,
        credentials: BulkCredentialsPayload | None,
    ) -> None:
        """严格串行逐月补采缺失目录表，上一月跑至终态后才启动下一月，保护 2GB browser-farm 不 OOM。"""
        try:
            for idx, item in enumerate(state.items):
                if state.cancel_requested:
                    item.status = "cancelled"
                    item.error = "已由用户中止队列"
                    item.finished_at = item.finished_at or datetime.now(timezone.utc).isoformat()
                    continue

                state.current_index = idx
                state.current_month = item.target_month
                state.current_job_id = item.job_id
                item.status = "running"
                item.started_at = datetime.now(timezone.utc).isoformat()

                try:
                    job = self.retry_job(
                        item.job_id,
                        user=actor,
                        mode="missing_catalog",
                        credentials=credentials,
                        _allow_during_backfill_batch=True,
                    )
                except HTTPException as exc:
                    item.status = "failed"
                    item.error = str(exc.detail)
                    item.finished_at = datetime.now(timezone.utc).isoformat()
                    continue
                except Exception as exc:
                    item.status = "failed"
                    item.error = f"启动补采失败: {type(exc).__name__}"
                    item.finished_at = datetime.now(timezone.utc).isoformat()
                    continue

                run_task = self._tasks.get(job.job_id)
                if run_task is not None:
                    try:
                        await asyncio.shield(run_task)
                    except asyncio.CancelledError:
                        state.cancel_requested = True
                        try:
                            await self.cancel_job(
                                job.job_id,
                                tenant_id=actor.tenant_id,
                                user_id=actor.user_id,
                                role=actor.role,
                            )
                        except Exception:
                            pass
                        item.status = "cancelled"
                        item.error = "已由用户中止队列"
                        item.finished_at = datetime.now(timezone.utc).isoformat()
                        for rest in state.items[idx + 1 :]:
                            if rest.status == "pending":
                                rest.status = "cancelled"
                                rest.error = "已由用户中止队列"
                                rest.finished_at = item.finished_at
                        raise
                    except Exception:
                        pass

                # 取消单月可能排程的延迟自动补采定时器，避免与后续月份串行队列并发冲突
                self._cancel_auto_retry_timer(job.job_id)
                if job.auto_retry_scheduled_at is not None:
                    job.auto_retry_scheduled_at = None
                    self._write_job_manifest(job)

                item.finished_at = datetime.now(timezone.utc).isoformat()
                if state.cancel_requested or job.status == "cancelled":
                    item.status = "cancelled"
                    item.error = "已由用户中止队列"
                    for rest in state.items[idx + 1 :]:
                        if rest.status == "pending":
                            rest.status = "cancelled"
                            rest.error = "已由用户中止队列"
                            rest.finished_at = item.finished_at
                    break
                if job.status == "completed" and not job.missing_catalog_keys():
                    item.status = "completed"
                    item.error = None
                else:
                    missing_set = set(item.missing_keys)
                    failed_names = [
                        str(r.get("name") or r.get("report_key") or "")
                        for r in job.reports
                        if r.get("report_key") in missing_set and r.get("status") != "success"
                    ]
                    item.status = "failed"
                    item.error = (
                        job.error
                        or (
                            f"补采未全部成功（{'、'.join(failed_names)}）"
                            if failed_names
                            else f"作业终态为 {job.status}"
                        )
                    )
        except asyncio.CancelledError:
            state.cancel_requested = True
            now_iso = datetime.now(timezone.utc).isoformat()
            for it in state.items:
                if it.status in ("pending", "running"):
                    it.status = "cancelled"
                    it.error = "已由用户中止队列"
                    it.finished_at = it.finished_at or now_iso
            raise
        finally:
            state.running = False
            state.current_month = None
            state.current_job_id = None
            state.finished_at = datetime.now(timezone.utc).isoformat()

    def get_backfill_missing_all_status(self, *, user: Any) -> dict[str, Any]:
        state = self._backfill_batches.get(user.tenant_id)
        if state is None or (user.role != "ADMIN" and state.owner_user_id != user.user_id):
            return {
                "batch_id": None,
                "tenant_id": user.tenant_id,
                "owner_user_id": user.user_id,
                "running": False,
                "cancel_requested": False,
                "total": 0,
                "completed_count": 0,
                "failed_count": 0,
                "cancelled_count": 0,
                "pending_count": 0,
                "current_month": None,
                "current_job_id": None,
                "started_at": None,
                "finished_at": None,
                "items": [],
            }
        return state.to_dict()

    async def cancel_backfill_missing_all(self, *, user: Any) -> dict[str, Any]:
        state = self._backfill_batches.get(user.tenant_id)
        if state is None or not self.has_active_backfill_batch(user.tenant_id):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="当前没有正在运行的批量补采队列",
            )
        if user.role != "ADMIN" and state.owner_user_id != user.user_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="当前账号无权中止他人的批量补采队列",
            )
        state.cancel_requested = True
        now_iso = datetime.now(timezone.utc).isoformat()
        for it in state.items:
            if it.status == "pending":
                it.status = "cancelled"
                it.error = "已由用户中止队列"
                it.finished_at = now_iso

        current_job_id = state.current_job_id
        if current_job_id:
            try:
                await self.cancel_job(
                    current_job_id,
                    tenant_id=user.tenant_id,
                    user_id=user.user_id,
                    role=user.role,
                )
            except HTTPException:
                pass

        task = self._backfill_tasks.get(user.tenant_id)
        if task is not None and not task.done():
            task.cancel()
            try:
                await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), timeout=5.0)
            except asyncio.TimeoutError:
                _LOGGER.warning("等待中止租户 %s 批量补采队列收尾超时", user.tenant_id)
        state.running = False
        state.current_month = None
        state.current_job_id = None
        state.finished_at = state.finished_at or datetime.now(timezone.utc).isoformat()
        return state.to_dict()

    def _prepare_job_delete(
        self,
        job_id: str,
        *,
        tenant_id: str,
        user_id: str,
        role: str,
        delete_files: bool = False,
    ) -> tuple[BulkJob, Path | None, str | None]:
        job = self.get_job(job_id, tenant_id=tenant_id, user_id=user_id, role=role)
        if (
            job.status in ("queued", "running")
            or self._has_active_run_task(job.job_id)
            or job.job_id in self._active_backfill_job_ids(job.tenant_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="采集作业仍在运行或处于补采队列中，无法删除，请先中断",
            )
        # 删除前先取消待触发的自动补采定时器，避免竞态冲突
        job.cancel_requested = True
        self._cancel_auto_retry_timer(job.job_id)

        dir_to_delete: Path | None = None
        warning_msg: str | None = None
        if delete_files:
            root = Path(os.path.abspath(str(resolve_downloads_root(self.settings))))
            tenant_dir = root / job.tenant_id
            ensure_no_symlink_escape(root, tenant_dir)
            resolved_batch = ensure_no_symlink_escape(tenant_dir, job.batch_dir)
            tenant_resolved = tenant_dir.resolve()
            root_resolved = root.resolve()
            if (
                resolved_batch == tenant_resolved
                or resolved_batch == root_resolved
                or tenant_resolved not in resolved_batch.parents
            ):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="采集目录路径安全校验未通过，拒绝删除文件",
                )
            # 校验不与同租户其他现存作业共享物理目录（含父子目录关系）
            shared_with_other = False
            for other in self._jobs.values():
                if other.job_id == job.job_id or other.tenant_id != job.tenant_id:
                    continue
                try:
                    other_resolved = self._resolve_safe_batch_dir_for_cleanup(other)
                except Exception:
                    continue
                if resolved_batch == other_resolved or resolved_batch in other_resolved.parents:
                    shared_with_other = True
                    break
            if shared_with_other:
                warning_msg = "采集目录与其他现存作业共享，已仅删除记录并保留磁盘文件以防误删"
            elif resolved_batch.exists() and resolved_batch.is_dir():
                dir_to_delete = resolved_batch

        # 先从内存注册表隔离，再执行磁盘清理
        self._jobs.pop(job.job_id, None)
        return job, dir_to_delete, warning_msg

    def delete_job(
        self,
        job_id: str,
        *,
        tenant_id: str,
        user_id: str,
        role: str,
        delete_files: bool = False,
    ) -> dict[str, Any]:
        job, dir_to_delete, warning_msg = self._prepare_job_delete(
            job_id,
            tenant_id=tenant_id,
            user_id=user_id,
            role=role,
            delete_files=delete_files,
        )
        files_deleted = False
        if dir_to_delete is not None and dir_to_delete.exists() and dir_to_delete.is_dir():
            shutil.rmtree(dir_to_delete)
            files_deleted = True
        out: dict[str, Any] = {"deleted": True, "job_id": job.job_id, "files_deleted": files_deleted}
        if warning_msg:
            out["warning"] = warning_msg
        return out

    async def delete_job_async(
        self,
        job_id: str,
        *,
        tenant_id: str,
        user_id: str,
        role: str,
        delete_files: bool = False,
    ) -> dict[str, Any]:
        """W35.14 · 异步路由专用删除：主循环线程内隔离内存状态，shutil.rmtree 卸载至工作线程。"""
        job, dir_to_delete, warning_msg = self._prepare_job_delete(
            job_id,
            tenant_id=tenant_id,
            user_id=user_id,
            role=role,
            delete_files=delete_files,
        )
        files_deleted = False
        if dir_to_delete is not None and dir_to_delete.exists() and dir_to_delete.is_dir():
            await asyncio.to_thread(shutil.rmtree, dir_to_delete)
            files_deleted = True
        out: dict[str, Any] = {"deleted": True, "job_id": job.job_id, "files_deleted": files_deleted}
        if warning_msg:
            out["warning"] = warning_msg
        return out

    def _trim_jobs(self) -> None:
        if len(self._jobs) <= self.max_jobs:
            return
        # 保留每个 (tenant_id, target_month, area_code) 最新完整批次锚点不被淘汰
        anchors: dict[tuple[str, str, str], BulkJob] = {}
        for job in self._jobs.values():
            if not self._is_job_complete(job):
                continue
            key = (
                job.tenant_id,
                str(job.target_month or "").strip(),
                str(job.area_code or DEFAULT_AREA_CODE).strip() or DEFAULT_AREA_CODE,
            )
            prev = anchors.get(key)
            if prev is None or self._job_sort_key(job) > self._job_sort_key(prev):
                anchors[key] = job
        protected_anchor_ids = {j.job_id for j in anchors.values()}

        terminal = sorted(
            (
                job
                for job in self._jobs.values()
                if job.status in ("completed", "partial_failed", "failed", "cancelled")
                and not self._has_active_auto_retry_timer(job.job_id)
                and job.job_id not in protected_anchor_ids
            ),
            key=lambda j: (j.created_at or "", j.job_id),
        )
        for job in terminal:
            if len(self._jobs) <= self.max_jobs:
                break
            self._jobs.pop(job.job_id, None)

    def _all_report_files_present(self, job: BulkJob) -> bool:
        """核验完整批次的每张报表文件均在受控磁盘目录中真实存在。"""
        if not job.reports:
            return False
        for rec in job.reports:
            rk = str(rec.get("report_key") or "").strip()
            if not rk:
                return False
            try:
                _item, resolved = self.resolve_job_file(job, rk)
            except (FileNotFoundError, ValueError):
                return False
            if not resolved.is_file():
                return False
        return True

    def get_latest_job(
        self,
        *,
        tenant_id: str,
        user_id: str,
        role: str,
        target_month: str | None = None,
        area_code: str | None = None,
        complete_only: bool = False,
        allow_tenant_read: bool = False,
    ) -> BulkJob:
        month_filter = str(target_month or "").strip()
        area_filter = str(area_code or "").strip()
        candidates: list[BulkJob] = []
        for job in self._jobs.values():
            if job.tenant_id != tenant_id:
                continue
            if not allow_tenant_read and role != "ADMIN" and job.owner_user_id != user_id:
                continue
            if complete_only:
                total_cnt = int(job.summary.get("total", len(job.reports)))
                success_cnt = int(job.summary.get("success", 0))
                if (
                    job.status != "completed"
                    or total_cnt <= 0
                    or success_cnt != total_cnt
                    or job.auto_retry_scheduled_at is not None
                    or self._has_active_auto_retry_timer(job.job_id)
                ):
                    continue
            else:
                if job.status not in ("completed", "partial_failed"):
                    continue
            if month_filter and job.target_month != month_filter:
                continue
            if area_filter and job.area_code != area_filter:
                continue
            candidates.append(job)
        candidates.sort(
            key=lambda j: (j.finished_at or j.created_at or "", j.created_at or "", j.job_id),
            reverse=True,
        )
        if complete_only:
            for cand in candidates:
                if self._all_report_files_present(cand):
                    return cand
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="未找到符合条件的已完成采集批次",
            )
        if not candidates:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="未找到符合条件的已完成采集批次",
            )
        return candidates[0]

    # ------------------------------------------------------------------
    # 查询
    # ------------------------------------------------------------------
    def list_jobs(
        self,
        *,
        tenant_id: str,
        user_id: str,
        role: str,
        limit: int = 20,
        allow_tenant_read: bool = False,
    ) -> list[dict[str, Any]]:
        jobs = []
        for job in self._jobs.values():
            if job.tenant_id != tenant_id:
                continue
            if not allow_tenant_read and role != "ADMIN" and job.owner_user_id != user_id:
                continue
            jobs.append(job)
        jobs.sort(key=lambda j: j.created_at, reverse=True)
        return [j.to_dict() for j in jobs[: max(1, min(limit, 100))]]

    def get_job(
        self,
        job_id: str,
        *,
        tenant_id: str,
        user_id: str,
        role: str,
        allow_tenant_read: bool = False,
    ) -> BulkJob:
        job = self._jobs.get(str(job_id or ""))
        if job is None or job.tenant_id != tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="采集作业不存在")
        if not allow_tenant_read and role != "ADMIN" and job.owner_user_id != user_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="当前账号无权访问该采集作业")
        return job

    def read_manifest(self, job: BulkJob) -> dict[str, Any]:
        path = job.batch_dir / "manifest.json"
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return build_manifest(
            job_id=job.job_id,
            tenant_id=job.tenant_id,
            target_month=job.target_month,
            area_code=job.area_code,
            download_dir=job.download_dir,
            items=job.reports,
        )

    def resolve_job_file(self, job: BulkJob, report_key: str) -> tuple[dict[str, Any], Path]:
        item = next((r for r in job.reports if r.get("report_key") == report_key), None)
        if item is None or item.get("status") != "success" or not item.get("filename"):
            raise FileNotFoundError("采集文件尚未就绪")
        raw_name = str(item["filename"])
        if "/" in raw_name or "\\" in raw_name or ".." in raw_name:
            raise ValueError("非法文件名")
        candidate = job.batch_dir / raw_name
        resolved = ensure_no_symlink_escape(job.batch_dir, candidate)
        if not resolved.is_file():
            raise FileNotFoundError("采集文件不存在")
        return item, resolved

    # ------------------------------------------------------------------
    # W35.11 · 租户级定时自动采集配置持久化与后台调度循环
    # ------------------------------------------------------------------
    def _schedules_dir(self) -> Path:
        downloads_root = Path(os.path.abspath(str(resolve_downloads_root(self.settings))))
        return downloads_root.parent / "bulk_collect_schedules"

    def _schedule_file_path(self, tenant_id: str) -> Path:
        clean_tid = str(tenant_id or "").strip()
        if not _SCHEDULE_TENANT_RE.match(clean_tid):
            raise ValueError(f"非法租户 ID: {tenant_id!r}")
        base_dir = self._schedules_dir()
        base_dir.mkdir(parents=True, exist_ok=True)
        return ensure_no_symlink_escape(base_dir, base_dir / f"{clean_tid}.json")

    def _is_scheduler_enabled(self) -> bool:
        return bool(getattr(self.settings, "bulk_collect_scheduler_enabled", False))

    def _persist_schedule(self, record: BulkCollectScheduleRecord) -> None:
        target = self._schedule_file_path(record.tenant_id)
        payload = {
            "schema_version": "w35.11.schedule.v1",
            "tenant_id": record.tenant_id,
            "enabled": bool(record.enabled),
            "run_times": list(record.run_times),
            "area_code": record.area_code,
            "credentials": {
                "bi": str(record.credentials.get("bi") or ""),
                "pos": str(record.credentials.get("pos") or ""),
                "ec": str(record.credentials.get("ec") or ""),
            },
            "month_strategy": record.month_strategy,
            "last_triggered_at": record.last_triggered_at,
            "last_slot_key": record.last_slot_key,
            "last_status": record.last_status,
            "last_job_id": record.last_job_id,
            "last_message": record.last_message,
            "updated_at": record.updated_at,
            "updated_by_user_id": record.updated_by_user_id,
        }
        tmp_path = target.parent / f".{target.name}.{secrets.token_hex(6)}.tmp"
        try:
            tmp_path.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            os.replace(tmp_path, target)
        finally:
            if tmp_path.exists():
                with suppress(OSError):
                    tmp_path.unlink()

    def reload_schedules_from_disk(self) -> int:
        """启动时从受控数据目录安全重载全部租户定时采集配置与最近触发状态。"""
        try:
            base_dir = self._schedules_dir()
        except Exception:
            return 0
        if not base_dir.is_dir():
            return 0
        loaded = 0
        for path in sorted(base_dir.glob("*.json")):
            try:
                if path.is_symlink():
                    continue
                resolved = ensure_no_symlink_escape(base_dir, path)
                data = json.loads(resolved.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    continue
                if not str(data.get("schema_version") or "").startswith("w35.11.schedule."):
                    continue
                tenant_id = str(data.get("tenant_id") or "").strip()
                if not tenant_id or tenant_id != path.stem or not _SCHEDULE_TENANT_RE.match(tenant_id):
                    continue
                run_times = normalize_schedule_run_times(data.get("run_times") or list(DEFAULT_SCHEDULE_RUN_TIMES))
                area_code = str(data.get("area_code") or DEFAULT_AREA_CODE).strip() or DEFAULT_AREA_CODE
                if not _SCHEDULE_AREA_RE.match(area_code):
                    area_code = DEFAULT_AREA_CODE
                raw_creds = data.get("credentials") if isinstance(data.get("credentials"), Mapping) else {}
                creds = {
                    "bi": str(raw_creds.get("bi") or "").strip(),
                    "pos": str(raw_creds.get("pos") or "").strip(),
                    "ec": str(raw_creds.get("ec") or "").strip(),
                }
                strategy_raw = str(data.get("month_strategy") or "auto_t_minus_1").strip()
                month_strategy: ScheduleMonthStrategy = (
                    "auto_t_minus_1" if strategy_raw == "auto_t_minus_1" else "auto_t_minus_1"
                )
                record = BulkCollectScheduleRecord(
                    tenant_id=tenant_id,
                    enabled=bool(data.get("enabled", False)),
                    run_times=run_times,
                    area_code=area_code,
                    credentials=creds,
                    month_strategy=month_strategy,
                    last_triggered_at=(str(data["last_triggered_at"]) if data.get("last_triggered_at") else None),
                    last_slot_key=(str(data["last_slot_key"]) if data.get("last_slot_key") else None),
                    last_status=(str(data["last_status"]) if data.get("last_status") else None),
                    last_job_id=(str(data["last_job_id"]) if data.get("last_job_id") else None),
                    last_message=(str(data["last_message"]) if data.get("last_message") else None),
                    updated_at=(str(data["updated_at"]) if data.get("updated_at") else None),
                    updated_by_user_id=(str(data["updated_by_user_id"]) if data.get("updated_by_user_id") else None),
                )
                self._schedules[tenant_id] = record
                loaded += 1
            except Exception:
                continue
        return loaded

    def get_schedule_record(self, tenant_id: str) -> BulkCollectScheduleRecord:
        existing = self._schedules.get(tenant_id)
        if existing is not None:
            return existing
        return BulkCollectScheduleRecord(tenant_id=tenant_id)

    def get_schedule_dict(
        self,
        tenant_id: str,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        record = self.get_schedule_record(tenant_id)
        return record.to_dict(now=now, scheduler_enabled=self._is_scheduler_enabled())

    def save_schedule(
        self,
        *,
        user: Any,
        payload: BulkCollectScheduleUpdateRequest,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        creds = {
            "bi": payload.credentials.bi.strip(),
            "pos": payload.credentials.pos.strip(),
            "ec": payload.credentials.ec.strip(),
        }
        if payload.enabled:
            for slot in ("bi", "pos", "ec"):
                self._validate_credential(creds[slot], user.tenant_id, user.role)
        else:
            # 停用态允许清空或保留已过期本租户账号以便停用，但仍禁止保存他租户账号引用
            for slot in ("bi", "pos", "ec"):
                cid = creds[slot]
                if cid and self.state_store.get_resource_tenant("credential", cid) != user.tenant_id:
                    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="所选托管账号不存在")

        prev = self._schedules.get(user.tenant_id)
        now_bj = _to_beijing_dt(now)
        record = BulkCollectScheduleRecord(
            tenant_id=user.tenant_id,
            enabled=bool(payload.enabled),
            run_times=list(payload.run_times),
            area_code=payload.area_code,
            credentials=creds,
            month_strategy=payload.month_strategy,
            last_triggered_at=prev.last_triggered_at if prev else None,
            last_slot_key=prev.last_slot_key if prev else None,
            last_status=prev.last_status if prev else None,
            last_job_id=prev.last_job_id if prev else None,
            last_message=prev.last_message if prev else None,
            updated_at=now_bj.isoformat(),
            updated_by_user_id=user.user_id,
        )
        self._persist_schedule(record)
        self._schedules[user.tenant_id] = record
        return record.to_dict(now=now_bj, scheduler_enabled=self._is_scheduler_enabled())

    def find_running_job(
        self,
        tenant_id: str,
        *,
        include_auto_retry_waiting: bool = True,
        exclude_job_id: str | None = None,
    ) -> BulkJob | None:
        for job in self._jobs.values():
            if job.tenant_id != tenant_id:
                continue
            if exclude_job_id and job.job_id == exclude_job_id:
                continue
            if job.status in ("queued", "running") or self._has_active_run_task(job.job_id):
                return job
            if include_auto_retry_waiting and self._has_active_auto_retry_timer(job.job_id):
                return job
        return None

    def _sync_schedule_job_terminal(self, job: BulkJob) -> None:
        sched = self._schedules.get(job.tenant_id)
        if sched is None or sched.last_job_id != job.job_id:
            return
        sched.last_status = job.status
        success = int(job.summary.get("success", 0))
        total = int(job.summary.get("total", len(job.reports)))
        if job.status == "completed":
            sched.last_message = f"采集完成（{job.target_month}，成功 {success}/{total}）"
        elif job.status == "partial_failed":
            failed = int(job.summary.get("failed", 0))
            if job.auto_retry_scheduled_at and job.auto_retry_max > 0:
                next_round = int(job.auto_retry_count or 0) + 1
                sched.last_message = (
                    f"部分成功（{job.target_month}，成功 {success}/{total}，失败 {failed}，"
                    f"已排程第 {next_round}/{job.auto_retry_max} 轮自动补采）"
                )
            else:
                sched.last_message = f"部分成功（{job.target_month}，成功 {success}/{total}，失败 {failed}）"
        elif job.status == "cancelled":
            sched.last_message = f"作业已中断（{job.target_month}，成功 {success}/{total}）"
        else:
            sched.last_message = f"采集失败（{job.target_month}，成功 {success}/{total}）"
        try:
            self._persist_schedule(sched)
        except Exception:
            pass

    def trigger_schedule_run_now(
        self,
        *,
        user: Any,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        sched = self.get_schedule_record(user.tenant_id)
        bi_id = str(sched.credentials.get("bi") or "").strip()
        pos_id = str(sched.credentials.get("pos") or "").strip()
        ec_id = str(sched.credentials.get("ec") or "").strip()
        if not (bi_id and pos_id and ec_id):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="请先配置并保存 BI / POS / EC 托管账号后再试跑",
            )
        self._validate_credential(bi_id, user.tenant_id, user.role)
        self._validate_credential(pos_id, user.tenant_id, user.role)
        self._validate_credential(ec_id, user.tenant_id, user.role)

        running = self.find_running_job(user.tenant_id)
        if running is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"当前租户已有正在运行的批量采集作业（{running.job_id}），请等待完成或先中断",
            )

        now_bj = _to_beijing_dt(now)
        target_month = resolve_scheduled_target_month(now_bj, strategy=sched.month_strategy)
        payload = BulkCollectCreateRequest(
            target_month=target_month,
            area_code=sched.area_code,
            subdir="",
            credentials=BulkCredentialsPayload(bi=bi_id, pos=pos_id, ec=ec_id),
        )
        job = self.create_job(user=user, payload=payload, now=now_bj)
        self.start_job(job.job_id, job.credential_ids, now=now_bj)

        sched.last_triggered_at = now_bj.isoformat()
        sched.last_status = "triggered"
        sched.last_job_id = job.job_id
        sched.last_message = f"手动试跑触发 {target_month} 采集（作业 {job.job_id}）"
        self._schedules[user.tenant_id] = sched
        self._persist_schedule(sched)
        return {
            "target_month": target_month,
            "job": job.to_dict(),
            "schedule": sched.to_dict(now=now_bj, scheduler_enabled=self._is_scheduler_enabled()),
        }

    def tick_schedules(self, *, now: datetime | None = None) -> list[dict[str, Any]]:
        """检查所有启用定时的租户：同一天同一 HH:MM 槽位仅触发一次，运行中防重入跳过并落盘状态。"""
        now_bj = _to_beijing_dt(now)
        cur_hhmm = now_bj.strftime("%H:%M")
        slot_key = f"{now_bj.strftime('%Y-%m-%d')} {cur_hhmm}"
        events: list[dict[str, Any]] = []

        for sched in list(self._schedules.values()):
            if not sched.enabled:
                continue
            if cur_hhmm not in sched.run_times:
                continue
            if sched.last_slot_key == slot_key:
                continue

            sched.last_slot_key = slot_key
            sched.last_triggered_at = now_bj.isoformat()
            running = self.find_running_job(sched.tenant_id)
            if running is not None or self.has_active_backfill_batch(sched.tenant_id):
                sched.last_status = "skipped_running"
                if running is not None:
                    sched.last_message = f"检测到运行中作业 {running.job_id}，已跳过定时槽位 {slot_key}"
                else:
                    sched.last_message = f"检测到批量补采队列运行中，已跳过定时槽位 {slot_key}"
                try:
                    self._persist_schedule(sched)
                except Exception:
                    pass
                events.append(
                    {
                        "tenant_id": sched.tenant_id,
                        "slot_key": slot_key,
                        "action": "skipped_running",
                        "running_job_id": running.job_id if running is not None else None,
                    }
                )
                continue

            target_month = resolve_scheduled_target_month(now_bj, strategy=sched.month_strategy)
            try:
                bi_id = str(sched.credentials.get("bi") or "").strip()
                pos_id = str(sched.credentials.get("pos") or "").strip()
                ec_id = str(sched.credentials.get("ec") or "").strip()
                if not (bi_id and pos_id and ec_id):
                    raise ValueError("定时配置缺少托管账号引用")
                actor = _ScheduledActor(
                    tenant_id=sched.tenant_id,
                    user_id=sched.updated_by_user_id or f"scheduler:{sched.tenant_id}",
                    role="ADMIN",
                )
                payload = BulkCollectCreateRequest(
                    target_month=target_month,
                    area_code=sched.area_code,
                    subdir="",
                    credentials=BulkCredentialsPayload(bi=bi_id, pos=pos_id, ec=ec_id),
                )
                job = self.create_job(user=actor, payload=payload, now=now_bj)
                self.start_job(job.job_id, job.credential_ids, now=now_bj)
                sched.last_status = "triggered"
                sched.last_job_id = job.job_id
                sched.last_message = f"定时触发 {target_month} 采集（槽位 {slot_key}，作业 {job.job_id}）"
                try:
                    self._persist_schedule(sched)
                except Exception:
                    pass
                events.append(
                    {
                        "tenant_id": sched.tenant_id,
                        "slot_key": slot_key,
                        "action": "triggered",
                        "target_month": target_month,
                        "job_id": job.job_id,
                    }
                )
            except Exception as exc:
                detail = getattr(exc, "detail", None) or f"{type(exc).__name__}"
                sched.last_status = "failed"
                sched.last_message = f"定时触发失败（{slot_key}）: {detail}"
                try:
                    self._persist_schedule(sched)
                except Exception:
                    pass
                _LOGGER.warning("租户 %s 定时批量采集触发失败: %s", sched.tenant_id, type(exc).__name__)
                events.append(
                    {
                        "tenant_id": sched.tenant_id,
                        "slot_key": slot_key,
                        "action": "failed",
                        "target_month": target_month,
                    }
                )
        return events

    async def start_scheduler(self, *, poll_interval_sec: float = 20.0) -> None:
        """启动后台轻量级定时调度循环（幂等）。"""
        if self._scheduler_task is not None and not self._scheduler_task.done():
            return
        interval = max(0.05, float(poll_interval_sec))
        stop_ev = asyncio.Event()
        self._scheduler_stop_event = stop_ev

        async def _loop() -> None:
            while not stop_ev.is_set():
                try:
                    self.tick_schedules()
                except Exception as exc:
                    _LOGGER.warning("批量直采定时调度轮询异常: %s", type(exc).__name__)
                try:
                    await asyncio.wait_for(stop_ev.wait(), timeout=interval)
                except asyncio.TimeoutError:
                    continue

        self._scheduler_task = asyncio.get_running_loop().create_task(_loop())

    async def stop_scheduler(self) -> None:
        """优雅停止后台定时调度循环、待触发自动补采定时器及正在运行的采集作业任务。"""
        if self._scheduler_stop_event is not None:
            self._scheduler_stop_event.set()
        task = self._scheduler_task
        self._scheduler_task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), timeout=5.0)
            except asyncio.TimeoutError:
                pass
        pending_timers = list(self._auto_retry_tasks.items())
        self._auto_retry_tasks.clear()
        to_await: list[asyncio.Task[Any]] = []
        for jid, timer in pending_timers:
            job = self._jobs.get(jid)
            if job is not None:
                job.auto_retry_scheduled_at = None
            if not timer.done():
                timer.cancel()
                to_await.append(timer)
        if to_await:
            try:
                await asyncio.wait_for(asyncio.gather(*to_await, return_exceptions=True), timeout=5.0)
            except asyncio.TimeoutError:
                pass
        # W35.17：停机时同步取消所有正在运行的批量补采串行队列
        backfill_tasks = list(self._backfill_tasks.items())
        self._backfill_tasks.clear()
        backfill_to_await: list[asyncio.Task[Any]] = []
        for tid, btask in backfill_tasks:
            bstate = self._backfill_batches.get(tid)
            if bstate is not None:
                bstate.cancel_requested = True
            if not btask.done():
                btask.cancel()
                backfill_to_await.append(btask)
        if backfill_to_await:
            try:
                await asyncio.wait_for(asyncio.gather(*backfill_to_await, return_exceptions=True), timeout=5.0)
            except asyncio.TimeoutError:
                pass
        for bstate in self._backfill_batches.values():
            if bstate.running:
                bstate.running = False
                bstate.current_month = None
                bstate.current_job_id = None
                bstate.finished_at = bstate.finished_at or datetime.now(timezone.utc).isoformat()
        # W35.14：停机时取消并限时等待所有运行中的批量采集作业任务，超时或未收尾者标 cancelled 落盘
        running_tasks = list(self._tasks.items())
        running_to_await: list[asyncio.Task[Any]] = []
        for jid, run_task in running_tasks:
            job = self._jobs.get(jid)
            if job is not None:
                job.cancel_requested = True
            if not run_task.done():
                run_task.cancel()
                running_to_await.append(run_task)
        if running_to_await:
            try:
                await asyncio.wait_for(asyncio.gather(*running_to_await, return_exceptions=True), timeout=5.0)
            except asyncio.TimeoutError:
                _LOGGER.warning("停机收口等待运行中批量采集任务超时（5s），强制标为 cancelled 落盘")
        for jid, _run_task in running_tasks:
            self._tasks.pop(jid, None)
            job = self._jobs.get(jid)
            if job is not None and job.status in ("queued", "running"):
                self._mark_job_cancelled(job)


def register_bulk_collect_routes(app: Any, ctx: Any) -> BulkCollectorService:
    """在 FastAPI 应用上挂载 W35 批量直采 REST 接口并返回服务实例。"""
    service = BulkCollectorService(
        settings=ctx.settings,
        vault=ctx.vault,
        allowlist_guard=ctx.browser_pool.allowlist_guard,
        state_store=ctx.state_store,
        allowlist_guard_resolver=lambda tid: ctx.task_manager.build_tenant_allowlist_guard(
            tid, include_disabled=True
        ),
    )
    ctx.bulk_collector = service

    @app.get("/api/v1/bulk-collect/catalog")
    def get_bulk_collect_catalog(
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_READ)
        return {
            "target_month_default": _default_target_month(),
            "area_code_default": DEFAULT_AREA_CODE,
            "total": len(REPORT_CATALOG),
            "systems": [
                {"key": key, "label": label}
                for key, label in (
                    ("bi_finereport", "BI 普通报表"),
                    ("bi_finebi", "BI 仪表板"),
                    ("pos", "POS 系统"),
                    ("ec", "EC 报表"),
                )
            ],
            "reports": [
                {
                    "report_key": spec.report_key,
                    "name": spec.name,
                    "system": spec.system,
                    "system_label": SYSTEM_LABELS.get(spec.system, spec.system),
                    "period": spec.period,
                    "area_policy": spec.area_policy,
                    "date_mode": spec.date_mode,
                }
                for spec in REPORT_CATALOG
            ],
        }

    @app.get("/api/v1/bulk-collect/schedule")
    async def get_bulk_collect_schedule(
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_READ)
        return service.get_schedule_dict(user.tenant_id)

    @app.put("/api/v1/bulk-collect/schedule")
    async def update_bulk_collect_schedule(
        payload: BulkCollectScheduleUpdateRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_roles(user, ("ADMIN",))
        return service.save_schedule(user=user, payload=payload)

    @app.post("/api/v1/bulk-collect/schedule/run-now")
    async def run_bulk_collect_schedule_now(
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_roles(user, ("ADMIN",))
        return service.trigger_schedule_run_now(user=user)

    @app.post("/api/v1/bulk-collect/jobs", status_code=status.HTTP_201_CREATED)
    async def create_bulk_collect_job(
        payload: BulkCollectCreateRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_CREATE)
        job = service.create_job(user=user, payload=payload)
        cred_ids = {
            "bi": payload.credentials.bi.strip(),
            "pos": payload.credentials.pos.strip(),
            "ec": payload.credentials.ec.strip(),
        }
        service.start_job(job.job_id, cred_ids)
        return job.to_dict()

    @app.get("/api/v1/bulk-collect/latest")
    async def get_bulk_collect_latest(
        request: Request,
        target_month: str | None = Query(default=None, max_length=7),
        area_code: str | None = Query(default=None, max_length=32),
        complete_only: bool = Query(default=False),
        caller: BulkCollectReadCaller = Depends(authenticate_bulk_collect_read_request),
    ) -> dict[str, Any]:
        job = service.get_latest_job(
            tenant_id=caller.tenant_id,
            user_id=caller.user_id,
            role=caller.role,
            target_month=target_month,
            area_code=area_code,
            complete_only=complete_only,
            allow_tenant_read=caller.can_view_tenant_jobs,
        )
        return job.to_dict()

    @app.get("/api/v1/bulk-collect/jobs")
    async def list_bulk_collect_jobs(
        request: Request,
        limit: int = 20,
        caller: BulkCollectReadCaller = Depends(authenticate_bulk_collect_read_request),
    ) -> dict[str, Any]:
        items = service.list_jobs(
            tenant_id=caller.tenant_id,
            user_id=caller.user_id,
            role=caller.role,
            limit=limit,
            allow_tenant_read=caller.can_view_tenant_jobs,
        )
        return {"jobs": items}

    @app.get("/api/v1/bulk-collect/jobs/{job_id}")
    async def get_bulk_collect_job(
        job_id: str,
        request: Request,
        caller: BulkCollectReadCaller = Depends(authenticate_bulk_collect_read_request),
    ) -> dict[str, Any]:
        job = service.get_job(
            job_id,
            tenant_id=caller.tenant_id,
            user_id=caller.user_id,
            role=caller.role,
            allow_tenant_read=caller.can_view_tenant_jobs,
        )
        return job.to_dict()

    @app.post("/api/v1/bulk-collect/cleanup")
    async def cleanup_bulk_collect_jobs(
        request: Request,
        payload: BulkCollectCleanupRequest = Body(default_factory=BulkCollectCleanupRequest),
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_CANCEL)
        return await service.execute_retention_cleanup_async(
            tenant_id=user.tenant_id,
            dry_run=payload.dry_run,
            user_id=user.user_id,
            role=user.role,
        )

    @app.post("/api/v1/bulk-collect/backfill-missing-all")
    async def start_bulk_collect_backfill_missing_all(
        request: Request,
        payload: BulkCollectBackfillAllRequest = Body(default_factory=BulkCollectBackfillAllRequest),
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_CREATE)
        return service.start_backfill_missing_all(
            user=user,
            credentials=payload.credentials,
        )

    @app.get("/api/v1/bulk-collect/backfill-missing-all/status")
    async def get_bulk_collect_backfill_missing_all_status(
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_CREATE)
        return service.get_backfill_missing_all_status(user=user)

    @app.post("/api/v1/bulk-collect/backfill-missing-all/cancel")
    async def cancel_bulk_collect_backfill_missing_all(
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_CREATE)
        return await service.cancel_backfill_missing_all(user=user)

    @app.post("/api/v1/bulk-collect/jobs/{job_id}/cancel")
    async def cancel_bulk_collect_job(
        job_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_CANCEL)
        job = await service.cancel_job(
            job_id,
            tenant_id=user.tenant_id,
            user_id=user.user_id,
            role=user.role,
        )
        return job.to_dict()

    @app.post("/api/v1/bulk-collect/jobs/{job_id}/retry")
    async def retry_bulk_collect_job(
        job_id: str,
        request: Request,
        payload: BulkCollectRetryRequest = Body(default_factory=BulkCollectRetryRequest),
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_CREATE)
        job = service.retry_job(
            job_id,
            user=user,
            mode=payload.mode,
            report_keys=payload.report_keys,
            credentials=payload.credentials,
        )
        return job.to_dict()

    @app.delete("/api/v1/bulk-collect/jobs/{job_id}")
    async def delete_bulk_collect_job(
        job_id: str,
        request: Request,
        delete_files: bool = Query(default=False),
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_CANCEL)
        return await service.delete_job_async(
            job_id,
            tenant_id=user.tenant_id,
            user_id=user.user_id,
            role=user.role,
            delete_files=delete_files,
        )

    @app.get("/api/v1/bulk-collect/jobs/{job_id}/manifest")
    async def get_bulk_collect_manifest(
        job_id: str,
        request: Request,
        caller: BulkCollectReadCaller = Depends(authenticate_bulk_collect_read_request),
    ) -> dict[str, Any]:
        job = service.get_job(
            job_id,
            tenant_id=caller.tenant_id,
            user_id=caller.user_id,
            role=caller.role,
            allow_tenant_read=caller.can_view_tenant_jobs,
        )
        return service.read_manifest(job)

    @app.get("/api/v1/bulk-collect/jobs/{job_id}/archive.zip")
    def download_bulk_collect_archive(
        job_id: str,
        request: Request,
        caller: BulkCollectReadCaller = Depends(authenticate_bulk_collect_read_request),
    ) -> Any:
        job = service.get_job(
            job_id,
            tenant_id=caller.tenant_id,
            user_id=caller.user_id,
            role=caller.role,
            allow_tenant_read=caller.can_view_tenant_jobs,
        )
        ready = [r for r in job.reports if r.get("status") == "success" and r.get("filename")]
        if not ready:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="当前采集作业尚无可下载文件")
        spool = tempfile.SpooledTemporaryFile(max_size=32 * 1024 * 1024)
        included: list[dict[str, Any]] = []
        try:
            with zipfile.ZipFile(spool, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
                for item in ready:
                    try:
                        rec, abs_path = service.resolve_job_file(job, str(item["report_key"]))
                    except (FileNotFoundError, ValueError):
                        continue
                    zf.write(abs_path, arcname=str(rec["filename"]))
                    included.append(rec)
                if not included:
                    spool.close()
                    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="采集文件均已不存在")
                manifest_payload = service.read_manifest(job)
                manifest_payload["archive_files"] = included
                zf.writestr(
                    "manifest.json",
                    (json.dumps(manifest_payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                )
            spool.seek(0)
        except HTTPException:
            raise
        except Exception:
            spool.close()
            raise

        def _iter_zip():
            try:
                while True:
                    chunk = spool.read(65536)
                    if not chunk:
                        break
                    yield chunk
            finally:
                spool.close()

        zip_name = build_archive_filename(job)
        return StreamingResponse(
            _iter_zip(),
            media_type="application/zip",
            headers={"Content-Disposition": _attachment_disposition(zip_name)},
        )

    @app.get("/api/v1/bulk-collect/jobs/{job_id}/files/{report_key}")
    def download_bulk_collect_file(
        job_id: str,
        report_key: str,
        request: Request,
        caller: BulkCollectReadCaller = Depends(authenticate_bulk_collect_read_request),
    ) -> Any:
        job = service.get_job(
            job_id,
            tenant_id=caller.tenant_id,
            user_id=caller.user_id,
            role=caller.role,
            allow_tenant_read=caller.can_view_tenant_jobs,
        )
        try:
            rec, abs_path = service.resolve_job_file(job, report_key)
        except FileNotFoundError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="采集文件不存在") from None
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
        dl_name = str(rec.get("filename") or abs_path.name)
        guessed, _ = mimetypes.guess_type(dl_name)
        media_type = guessed or "application/octet-stream"

        def _iter_file():
            with abs_path.open("rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    yield chunk

        return StreamingResponse(
            _iter_file(),
            media_type=media_type,
            headers={"Content-Disposition": _attachment_disposition(dl_name)},
        )

    return service
