# -*- coding: utf-8 -*-
"""W35 · 确定性批量直采通道后端服务与 REST 接口（0 大模型、无实时画面）。"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hmac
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
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from backend.rbac import (
    PERM_TASK_CANCEL,
    PERM_TASK_CREATE,
    PERM_TASK_READ,
    assert_permission,
    authenticate_bearer_request,
)
from core.browser_pool import (
    ensure_no_symlink_escape,
    resolve_downloads_root,
    validate_download_subdir,
)
from core.credential_vault import CredentialVault, is_vault_role_allowed
from core.direct_collector import (
    BEIJING_TZ,
    DEFAULT_AREA_CODE,
    REPORT_CATALOG,
    SYSTEM_LABELS,
    build_manifest,
    compute_duration_ms,
    new_item_state,
    resolve_batch_dir,
    resolve_collection_period,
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

    mode: Literal["failed_only", "all"] = "failed_only"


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


def _default_target_month() -> str:
    return datetime.now(BEIJING_TZ).strftime("%Y-%m")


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
    # 仅内存保留原作业所用 credential_id 引用用于重试，严禁序列化或落盘明文
    credential_ids: dict[str, str] = field(default_factory=dict, repr=False)
    cancel_requested: bool = False

    def effective_duration_ms(self, *, now: datetime | None = None) -> int:
        prior = max(0, int(self.prior_duration_ms or 0))
        if self.status in ("queued", "running"):
            cur = compute_duration_ms(self.started_at, None, now=now) if self.started_at else 0
            return prior + cur
        if self.total_duration_ms > 0:
            return int(self.total_duration_ms)
        return prior + compute_duration_ms(self.started_at or self.created_at, self.finished_at, now=now)

    def to_dict(self) -> dict[str, Any]:
        success = int(self.summary.get("success", 0))
        total = int(self.summary.get("total", len(self.reports)))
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
        self.reload_from_disk()

    def _manifest_extra(self, job: BulkJob) -> dict[str, Any]:
        extra: dict[str, Any] = {
            "owner_user_id": job.owner_user_id,
            "subdir": job.subdir,
            "status": job.status,
            "created_at": job.created_at,
            "started_at": job.started_at,
            "finished_at": job.finished_at,
            "total_duration_ms": job.effective_duration_ms(),
        }
        if job.error:
            extra["error"] = job.error
        return extra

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
                    if len(rel_parts) > 6 or len(rel_parts) < 2:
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
                    summary = _compute_summary(reports)
                    finished_at_raw = data.get("finished_at")
                    finished_at = str(finished_at_raw) if finished_at_raw else None
                    raw_status = str(data.get("status") or "").strip()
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
                        # 未进入终态的初始清单不重载
                        continue
                    mtime_iso = datetime.fromtimestamp(
                        manifest_path.stat().st_mtime, tz=timezone.utc
                    ).isoformat()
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
                    subdir = str(data.get("subdir") or ("" if rel_leaf == job_id else rel_leaf))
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
                        error=str(data["error"]) if data.get("error") else None,
                        reports=reports,
                        summary=summary,
                    )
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
    ) -> BulkJob:
        raw_month = (payload.target_month or "").strip() or _default_target_month()
        try:
            period = resolve_collection_period(raw_month)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
        area_code = str(payload.area_code or DEFAULT_AREA_CODE).strip() or DEFAULT_AREA_CODE
        if not re.match(r"^[A-Za-z0-9_-]{2,32}$", area_code):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="区域编码仅允许字母、数字、下划线与连字符（2-32 位）",
            )
        try:
            subdir = validate_download_subdir(payload.subdir)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None

        self._validate_credential(payload.credentials.bi, user.tenant_id, user.role)
        self._validate_credential(payload.credentials.pos, user.tenant_id, user.role)
        self._validate_credential(payload.credentials.ec, user.tenant_id, user.role)

        now = datetime.now(timezone.utc)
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
            created_at=now.isoformat(),
            reports=reports,
            credential_ids=cred_ids,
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
    ) -> None:
        job = self._jobs[job_id]
        if credential_ids:
            job.credential_ids = {str(k): str(v).strip() for k, v in credential_ids.items()}
        loop = asyncio.get_running_loop()
        task = loop.create_task(
            self._run_job(job, dict(credential_ids), only_report_keys=only_report_keys)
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
        job.finished_at = job.finished_at or now_iso
        round_ms = compute_duration_ms(job.started_at, job.finished_at) if job.started_at else 0
        job.total_duration_ms = max(0, int(job.prior_duration_ms or 0)) + round_ms
        job.error = None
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

    async def _run_job(
        self,
        job: BulkJob,
        credential_ids: Mapping[str, str],
        *,
        only_report_keys: Sequence[str] | None = None,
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
            manifest = await self.runner(**runner_kwargs)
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
        except asyncio.CancelledError:
            self._mark_job_cancelled(job)
            raise
        except Exception as exc:
            job.status = "failed"
            job.error = f"批量采集执行异常: {type(exc).__name__}"
            for r in job.reports:
                if r.get("status") not in ("success", "failed", "cancelled"):
                    r["status"] = "failed"
                    r["error"] = job.error
            job.summary = _compute_summary(job.reports)
            job.finished_at = datetime.now(timezone.utc).isoformat()
            round_ms = compute_duration_ms(job.started_at or job.created_at, job.finished_at)
            job.total_duration_ms = max(0, int(job.prior_duration_ms or 0)) + round_ms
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
            _LOGGER.warning("批量采集作业 %s 异常终止: %s", job.job_id, type(exc).__name__)

    async def cancel_job(self, job_id: str, *, tenant_id: str, user_id: str, role: str) -> BulkJob:
        job = self.get_job(job_id, tenant_id=tenant_id, user_id=user_id, role=role)
        if job.status not in ("queued", "running"):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="仅排队中或采集中的作业可中断",
            )
        job.cancel_requested = True
        task = self._tasks.get(job.job_id)
        if task is not None and not task.done():
            task.cancel()
            try:
                await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), timeout=5.0)
            except asyncio.TimeoutError:
                _LOGGER.warning("等待中断批量采集作业 %s 收尾超时", job.job_id)
        self._mark_job_cancelled(job)
        return job

    def retry_job(
        self,
        job_id: str,
        *,
        user: Any,
        mode: Literal["failed_only", "all"] = "failed_only",
    ) -> BulkJob:
        job = self.get_job(job_id, tenant_id=user.tenant_id, user_id=user.user_id, role=user.role)
        if job.status in ("queued", "running") or job.job_id in self._tasks:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="采集作业正在运行中，请先中断后再重采",
            )
        bi_id = str(job.credential_ids.get("bi") or "").strip()
        pos_id = str(job.credential_ids.get("pos") or "").strip()
        ec_id = str(job.credential_ids.get("ec") or "").strip()
        if not (bi_id and pos_id and ec_id):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="原作业缺少托管账号引用，请重新创建采集作业",
            )
        self._validate_credential(bi_id, user.tenant_id, user.role)
        self._validate_credential(pos_id, user.tenant_id, user.role)
        self._validate_credential(ec_id, user.tenant_id, user.role)

        if mode == "all":
            new_payload = BulkCollectCreateRequest(
                target_month=job.target_month,
                area_code=job.area_code,
                subdir=job.subdir,
                credentials=BulkCredentialsPayload(bi=bi_id, pos=pos_id, ec=ec_id),
            )
            new_job = self.create_job(user=user, payload=new_payload)
            self.start_job(new_job.job_id, new_job.credential_ids)
            return new_job

        retry_keys = [
            str(r["report_key"])
            for r in job.reports
            if r.get("status") in ("failed", "cancelled")
        ]
        if not retry_keys:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="当前作业没有失败或已中断的报表可重试",
            )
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
        self.start_job(job.job_id, job.credential_ids, only_report_keys=retry_keys)
        return job

    def delete_job(
        self,
        job_id: str,
        *,
        tenant_id: str,
        user_id: str,
        role: str,
        delete_files: bool = False,
    ) -> dict[str, Any]:
        job = self.get_job(job_id, tenant_id=tenant_id, user_id=user_id, role=role)
        if job.status in ("queued", "running") or job.job_id in self._tasks:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="采集作业仍在运行中，无法删除，请先中断",
            )
        files_deleted = False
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
            if resolved_batch.exists() and resolved_batch.is_dir():
                shutil.rmtree(resolved_batch)
                files_deleted = True
        self._jobs.pop(job.job_id, None)
        return {"deleted": True, "job_id": job.job_id, "files_deleted": files_deleted}

    def _trim_jobs(self) -> None:
        if len(self._jobs) <= self.max_jobs:
            return
        terminal = sorted(
            (
                job
                for job in self._jobs.values()
                if job.status in ("completed", "partial_failed", "failed", "cancelled")
            ),
            key=lambda j: (j.created_at or "", j.job_id),
        )
        for job in terminal:
            if len(self._jobs) <= self.max_jobs:
                break
            self._jobs.pop(job.job_id, None)

    def get_latest_job(
        self,
        *,
        tenant_id: str,
        user_id: str,
        role: str,
        target_month: str | None = None,
        area_code: str | None = None,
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
            if job.status not in ("completed", "partial_failed"):
                continue
            if month_filter and job.target_month != month_filter:
                continue
            if area_filter and job.area_code != area_filter:
                continue
            candidates.append(job)
        if not candidates:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="未找到符合条件的已完成采集批次",
            )
        candidates.sort(
            key=lambda j: (j.finished_at or j.created_at or "", j.created_at or "", j.job_id),
            reverse=True,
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
    def get_bulk_collect_latest(
        request: Request,
        target_month: str | None = Query(default=None, max_length=7),
        area_code: str | None = Query(default=None, max_length=32),
        caller: BulkCollectReadCaller = Depends(authenticate_bulk_collect_read_request),
    ) -> dict[str, Any]:
        job = service.get_latest_job(
            tenant_id=caller.tenant_id,
            user_id=caller.user_id,
            role=caller.role,
            target_month=target_month,
            area_code=area_code,
            allow_tenant_read=caller.can_view_tenant_jobs,
        )
        return job.to_dict()

    @app.get("/api/v1/bulk-collect/jobs")
    def list_bulk_collect_jobs(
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
    def get_bulk_collect_job(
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
        job = service.retry_job(job_id, user=user, mode=payload.mode)
        return job.to_dict()

    @app.delete("/api/v1/bulk-collect/jobs/{job_id}")
    def delete_bulk_collect_job(
        job_id: str,
        request: Request,
        delete_files: bool = Query(default=False),
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_CANCEL)
        return service.delete_job(
            job_id,
            tenant_id=user.tenant_id,
            user_id=user.user_id,
            role=user.role,
            delete_files=delete_files,
        )

    @app.get("/api/v1/bulk-collect/jobs/{job_id}/manifest")
    def get_bulk_collect_manifest(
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
