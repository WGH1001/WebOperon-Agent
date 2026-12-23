# -*- coding: utf-8 -*-
"""W35 · 确定性批量直采通道后端服务与 REST 接口（0 大模型、无实时画面）。"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
import logging
import mimetypes
import os
import re
from pathlib import Path
import secrets
import tempfile
from typing import Any, Awaitable, Callable, Mapping
from urllib.parse import quote
import zipfile

from fastapi import Body, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from backend.rbac import (
    PERM_TASK_CREATE,
    PERM_TASK_READ,
    assert_permission,
    authenticate_bearer_request,
)
from core.browser_pool import ensure_no_symlink_escape, validate_download_subdir
from core.credential_vault import CredentialVault, is_vault_role_allowed
from core.direct_collector import (
    BEIJING_TZ,
    DEFAULT_AREA_CODE,
    REPORT_CATALOG,
    SYSTEM_LABELS,
    build_manifest,
    new_item_state,
    resolve_batch_dir,
    resolve_collection_period,
    run_collect_batch,
    write_manifest_atomic,
)

_LOGGER = logging.getLogger(__name__)
_JOB_ID_RE = ("bc_",)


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


def _default_target_month() -> str:
    return datetime.now(BEIJING_TZ).strftime("%Y-%m")


def _attachment_disposition(filename: str) -> str:
    clean_name = filename.replace("\r", "_").replace("\n", "_").replace('"', "_")
    ascii_fallback = "".join(ch if 32 <= ord(ch) < 127 and ch not in '\\/"' else "_" for ch in clean_name) or "download"
    encoded = quote(clean_name, safe="")
    return f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"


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
    error: str | None = None
    reports: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, int] = field(
        default_factory=lambda: {"total": len(REPORT_CATALOG), "success": 0, "failed": 0, "pending": len(REPORT_CATALOG)}
    )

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
            "error": self.error,
            "summary": dict(self.summary),
            "reports": [dict(r) for r in self.reports],
            "total": total,
            "success_count": success,
            "failed_count": int(self.summary.get("failed", 0)),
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
        )
        initial_manifest = build_manifest(
            job_id=job_id,
            tenant_id=user.tenant_id,
            target_month=period.target_month,
            area_code=area_code,
            download_dir=rel_dir,
            items=reports,
        )
        write_manifest_atomic(batch_dir, initial_manifest)
        self._jobs[job_id] = job
        self._trim_jobs()
        return job

    def start_job(self, job_id: str, credential_ids: Mapping[str, str]) -> None:
        job = self._jobs[job_id]
        loop = asyncio.get_running_loop()
        task = loop.create_task(self._run_job(job, credential_ids))
        self._tasks[job_id] = task
        task.add_done_callback(lambda _t: self._tasks.pop(job_id, None))

    async def _run_job(self, job: BulkJob, credential_ids: Mapping[str, str]) -> None:
        job.status = "running"
        job.started_at = datetime.now(timezone.utc).isoformat()
        index = {r["report_key"]: i for i, r in enumerate(job.reports)}

        def _progress(updated: Mapping[str, Any]) -> None:
            key = str(updated.get("report_key") or "")
            if key in index:
                job.reports[index[key]].update(dict(updated))
            job.summary = {
                "total": len(job.reports),
                "success": sum(1 for r in job.reports if r.get("status") == "success"),
                "failed": sum(1 for r in job.reports if r.get("status") == "failed"),
                "pending": sum(1 for r in job.reports if r.get("status") in ("pending", "running")),
            }

        try:
            tenant_guard = self._resolve_allowlist_guard(job.tenant_id)
            manifest = await self.runner(
                settings=self.settings,
                vault=self.vault,
                allowlist_guard=tenant_guard,
                tenant_id=job.tenant_id,
                actor_role=job.actor_role,
                job_id=job.job_id,
                target_month=job.target_month,
                area_code=job.area_code,
                credentials=dict(credential_ids),
                batch_dir=job.batch_dir,
                download_dir=job.download_dir,
                progress_cb=_progress,
            )
            if isinstance(manifest, Mapping):
                final_reports = manifest.get("reports")
                if isinstance(final_reports, list) and len(final_reports) == len(job.reports):
                    job.reports = [dict(r) for r in final_reports]
                job.summary = {
                    "total": len(job.reports),
                    "success": sum(1 for r in job.reports if r.get("status") == "success"),
                    "failed": sum(1 for r in job.reports if r.get("status") == "failed"),
                    "pending": sum(1 for r in job.reports if r.get("status") not in ("success", "failed")),
                }
                manifest_path = job.batch_dir / "manifest.json"
                if not manifest_path.exists():
                    write_manifest_atomic(job.batch_dir, manifest)
            success = job.summary.get("success", 0)
            failed = job.summary.get("failed", 0)
            if success == len(job.reports):
                job.status = "completed"
            elif success > 0:
                job.status = "partial_failed"
            else:
                job.status = "failed"
            job.finished_at = datetime.now(timezone.utc).isoformat()
        except Exception as exc:
            job.status = "failed"
            job.error = f"批量采集执行异常: {type(exc).__name__}"
            for r in job.reports:
                if r.get("status") not in ("success", "failed"):
                    r["status"] = "failed"
                    r["error"] = job.error
            job.summary = {
                "total": len(job.reports),
                "success": sum(1 for r in job.reports if r.get("status") == "success"),
                "failed": sum(1 for r in job.reports if r.get("status") == "failed"),
                "pending": 0,
            }
            job.finished_at = datetime.now(timezone.utc).isoformat()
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
                        extra={"error": job.error, "finished_at": job.finished_at},
                    ),
                )
            except Exception:
                pass
            _LOGGER.warning("批量采集作业 %s 异常终止: %s", job.job_id, type(exc).__name__)

    def _trim_jobs(self) -> None:
        if len(self._jobs) <= self.max_jobs:
            return
        for jid in list(self._jobs.keys()):
            if len(self._jobs) <= self.max_jobs:
                break
            job = self._jobs[jid]
            if job.status in ("completed", "partial_failed", "failed"):
                self._jobs.pop(jid, None)

    # ------------------------------------------------------------------
    # 查询
    # ------------------------------------------------------------------
    def list_jobs(self, *, tenant_id: str, user_id: str, role: str, limit: int = 20) -> list[dict[str, Any]]:
        jobs = []
        for job in self._jobs.values():
            if job.tenant_id != tenant_id:
                continue
            if role != "ADMIN" and job.owner_user_id != user_id:
                continue
            jobs.append(job)
        jobs.sort(key=lambda j: j.created_at, reverse=True)
        return [j.to_dict() for j in jobs[: max(1, min(limit, 100))]]

    def get_job(self, job_id: str, *, tenant_id: str, user_id: str, role: str) -> BulkJob:
        job = self._jobs.get(str(job_id or ""))
        if job is None or job.tenant_id != tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="采集作业不存在")
        if role != "ADMIN" and job.owner_user_id != user_id:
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

    @app.get("/api/v1/bulk-collect/jobs")
    def list_bulk_collect_jobs(
        request: Request,
        limit: int = 20,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_READ)
        items = service.list_jobs(
            tenant_id=user.tenant_id,
            user_id=user.user_id,
            role=user.role,
            limit=limit,
        )
        return {"jobs": items}

    @app.get("/api/v1/bulk-collect/jobs/{job_id}")
    def get_bulk_collect_job(
        job_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_READ)
        job = service.get_job(job_id, tenant_id=user.tenant_id, user_id=user.user_id, role=user.role)
        return job.to_dict()

    @app.get("/api/v1/bulk-collect/jobs/{job_id}/manifest")
    def get_bulk_collect_manifest(
        job_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_READ)
        job = service.get_job(job_id, tenant_id=user.tenant_id, user_id=user.user_id, role=user.role)
        return service.read_manifest(job)

    @app.get("/api/v1/bulk-collect/jobs/{job_id}/archive.zip")
    def download_bulk_collect_archive(
        job_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_TASK_READ)
        job = service.get_job(job_id, tenant_id=user.tenant_id, user_id=user.user_id, role=user.role)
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

        zip_name = f"{job.job_id}_{job.target_month}.zip"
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
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_TASK_READ)
        job = service.get_job(job_id, tenant_id=user.tenant_id, user_id=user.user_id, role=user.role)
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
