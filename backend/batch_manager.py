# -*- coding: utf-8 -*-
"""W13 · 批量表格解析校验、进程内并发 Worker 队列、夜间低谷调度、预算熔断与停靠重放管理器。"""
from __future__ import annotations

import asyncio
from contextlib import suppress
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import json
import logging
from pathlib import Path
import re
import secrets
from typing import Any, Literal, Mapping, Sequence

from backend.auth_store import AuthStore
from backend.models import (
    AuthenticatedUser,
    BatchItemResponse,
    BatchJobDetailResponse,
    BatchJobSummaryResponse,
    BatchPreviewResponse,
    ParkedSnapshotComparisonItem,
    ParkedSnapshotResponse,
    normalize_role,
)
from backend.rbac import assert_owner_or_admin, resolve_query_scope
from backend.state_store import (
    BatchItemModel,
    BatchJobModel,
    BackendStateStore,
    TenantIsolationViolationError,
)
from backend.task_manager import BackendTaskManager, TaskConflictError
from core.attachment_parser import AttachmentParseError, TabularBatchData, parse_tabular_rows_for_batch
from core.audit_models import AuditEventKind
from core.domain_allowlist import FREE_BROWSE_PROFILE_ID
from core.llm_gateway import LLMGateway, VisionByokRequiredError
from core.privacy_sanitizer import SecretLeakBlockedError, sanitize_text
from core.script_store import ScriptIntegrityTamperedError, ScriptTenantViolationError
from core.settings import AppSettings, TierMode

_LOGGER = logging.getLogger(__name__)
_PLACEHOLDER_RE = re.compile(r"\{([^{}]+)\}")
_NON_RETRYABLE_ERROR_CODES = frozenset(
    {
        "PLACEHOLDER_UNRESOLVED",
        "SCRIPT_NOT_PUBLISHED",
        "VISION_BYOK_REQUIRED",
        "ROW_VALIDATION",
        "L3_REJECTED",
        "DOMAIN_NOT_ALLOWED",
        "PROFILE_MISMATCH",
        "CREDENTIAL_BINDING_MISMATCH",
        "SCRIPT_INTEGRITY_TAMPERED",
        "DECIMAL_MISMATCH",
        "CANCELLED",
        "BATCH_CANCELLED",
        "BATCH_CREATOR_INACTIVE",
        "UNAUTHORIZED_UPLOAD_PATH",
    }
)


class BatchCreatorInactiveError(RuntimeError):
    """W13.4.1：批量创建人已停用/不存在/租户不一致时，禁止后台调度继续以其身份执行。"""


class BatchValidationError(ValueError):
    """批量上传/预览/创建/恢复/预算校核失败（携带状态码与完整结构化回执）。"""

    def __init__(
        self,
        *,
        status_code: int = 422,
        error_code: str = "BATCH_VALIDATION_ERROR",
        detail: Any = "批量参数校验失败",
    ) -> None:
        super().__init__(error_code if isinstance(detail, dict) else str(detail))
        self.status_code = status_code
        self.error_code = error_code
        self.detail = detail


def _ensure_utc(dt: datetime | None = None) -> datetime:
    if dt is None:
        return datetime.now(UTC)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _quant_cost(val: Decimal | str | None) -> Decimal:
    if val is None or val == "":
        return Decimal("0.0000")
    dec = val if isinstance(val, Decimal) else Decimal(str(val).strip())
    return dec.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)


def _load_json_dict(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _load_json_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return [str(x) for x in parsed] if isinstance(parsed, list) else []
    except Exception:
        return []


def to_batch_item_response(row: BatchItemModel) -> BatchItemResponse:
    return BatchItemResponse(
        item_id=row.item_id,
        batch_id=row.batch_id,
        row_index=int(row.row_index),
        status=row.status,  # type: ignore[arg-type]
        suspended_kind=row.suspended_kind or "",  # type: ignore[arg-type]
        task_id=row.task_id,
        parked_approval_id=row.parked_approval_id,
        attempts=int(row.attempts),
        max_retries=int(row.max_retries),
        error_retryable=bool(row.error_retryable),
        error_code=row.error_code or "",
        error_message=row.error_message or "",
        receipt_summary=_load_json_dict(row.receipt_summary_json),
        platform_cost_rmb=str(row.platform_cost_rmb or "0.0000"),
        tenant_cost_rmb=row.tenant_cost_rmb,
        tenant_cost_status=row.tenant_cost_status or "UNKNOWN",  # type: ignore[arg-type]
        is_offpeak_routed=bool(row.is_offpeak_routed),
        created_at_iso=row.created_at_iso,
        updated_at_iso=row.updated_at_iso,
    )


def _resolve_batch_budget_cap(raw_cost: Decimal | str | None, *, plat_cap: Decimal) -> Decimal:
    """解析生效批次费用上限：0.0000 表示不限；当平台存在正数上限时自动钳位至平台上限。"""
    norm_plat = _quant_cost(plat_cap)
    if raw_cost is None:
        return norm_plat
    norm_job = _quant_cost(raw_cost)
    if norm_job <= Decimal("0.0000"):
        return norm_plat if norm_plat > Decimal("0.0000") else Decimal("0.0000")
    if norm_plat > Decimal("0.0000"):
        return min(norm_plat, norm_job)
    return norm_job


def to_batch_job_summary(job: BatchJobModel, *, default_max_cost_rmb: Decimal) -> BatchJobSummaryResponse:
    eff_cap = _resolve_batch_budget_cap(job.max_cost_rmb, plat_cap=default_max_cost_rmb)
    max_cost = f"{eff_cap:.4f}"
    t_status = job.tenant_cost_status or "UNKNOWN"
    t_cost = job.tenant_cost_rmb
    t_source = "SELF_REPORTED" if (t_status == "MEASURED" and t_cost is not None) else None
    return BatchJobSummaryResponse(
        batch_id=job.batch_id,
        tenant_id=job.tenant_id,
        created_by=job.created_by,
        created_by_role=job.created_by_role,
        title=job.title or "",
        execution_mode=job.execution_mode,  # type: ignore[arg-type]
        schedule_mode=job.schedule_mode,  # type: ignore[arg-type]
        status=job.status,  # type: ignore[arg-type]
        profile_id=job.profile_id,
        credential_id=job.credential_id,
        script_id=job.script_id,
        script_version=job.script_version,
        tier=job.tier,  # type: ignore[arg-type]
        source_filename=job.source_filename,
        source_file_format=job.source_file_format,  # type: ignore[arg-type]
        source_encoding=job.source_encoding,
        total_rows=int(job.total_rows),
        pending_rows=int(job.pending_rows),
        running_rows=int(job.running_rows),
        suspended_rows=int(job.suspended_rows),
        completed_rows=int(job.completed_rows),
        failed_rows=int(job.failed_rows),
        cancelled_rows=int(job.cancelled_rows),
        expired_rows=int(job.expired_rows),
        cancel_requested=bool(job.cancel_requested),
        max_cost_rmb=max_cost,
        platform_cost_rmb=str(job.platform_cost_rmb or "0.0000"),
        tenant_cost_rmb=t_cost,
        tenant_cost_status=t_status,  # type: ignore[arg-type]
        tenant_cost_source=t_source,  # type: ignore[arg-type]
        started_at_iso=job.started_at_iso,
        finished_at_iso=job.finished_at_iso,
        created_at_iso=job.created_at_iso,
        updated_at_iso=job.updated_at_iso,
    )


def to_batch_job_detail(
    job: BatchJobModel,
    items: Sequence[BatchItemModel],
    *,
    items_total: int,
    default_max_cost_rmb: Decimal,
) -> BatchJobDetailResponse:
    base = to_batch_job_summary(job, default_max_cost_rmb=default_max_cost_rmb)
    col_map = {str(k): str(v) for k, v in _load_json_dict(job.column_mapping_json).items()}
    return BatchJobDetailResponse(
        **base.model_dump(),
        start_url=job.start_url or "",
        column_mapping=col_map,
        instruction_template=job.instruction_template or "",
        instruction_column=job.instruction_column or "",
        amount_columns=_load_json_list(job.amount_columns_json),
        quantity_columns=_load_json_list(job.quantity_columns_json),
        items=[to_batch_item_response(it) for it in items],
        items_total=int(items_total),
    )


class BatchManager:
    """W13 批量队列、夜间低谷调度、L3 停靠重放、预算熔断与恢复管理器。"""

    def __init__(
        self,
        *,
        settings: AppSettings,
        auth_store: AuthStore,
        state_store: BackendStateStore,
        task_manager: BackendTaskManager,
        llm_gateway: LLMGateway,
    ) -> None:
        self.settings = settings
        self.auth_store = auth_store
        self.state_store = state_store
        self.task_manager = task_manager
        self.llm_gateway = llm_gateway

        self._stopping = False
        self._scheduler_task: asyncio.Task[None] | None = None
        self._active_workers: set[asyncio.Task[Any]] = set()
        self._pending_chain_tasks: set[asyncio.Task[Any]] = set()
        self._replaying_item_ids: set[str] = set()
        self._worker_lock = asyncio.Lock()

    def effective_concurrency(self) -> int:
        return max(1, min(int(self.settings.browser_pool_max_sessions), int(self.settings.batch_max_concurrency)))

    def _effective_batch_budget(self, job: BatchJobModel) -> Decimal:
        return _resolve_batch_budget_cap(job.max_cost_rmb, plat_cap=self.settings.batch_max_cost_rmb)

    def _collect_forbidden_secrets(
        self,
        credential_id: str | None,
        *,
        tenant_id: str,
        user_id: str | None = None,
    ) -> tuple[str, ...]:
        return self.task_manager._forbidden_secrets_for(
            credential_id,
            tenant_id=tenant_id,
            user_id=user_id,
        )

    def _append_batch_audit(
        self,
        *,
        tenant_id: str,
        batch_id: str,
        actor_role: str,
        actor_id: str,
        event_kind: AuditEventKind,
        payload: Mapping[str, Any],
        forbidden_secrets: Sequence[str] = (),
        now: datetime | None = None,
    ) -> None:
        self.task_manager.audit_gateway.append_tenant_event(
            tenant_id=tenant_id,
            task_id=f"batch:{batch_id}",
            step_index=0,
            actor_role=actor_role,
            actor_id=actor_id,
            event_kind=event_kind,
            payload={"batch_id": batch_id, **dict(payload)},
            forbidden_secrets=forbidden_secrets,
            created_at=_ensure_utc(now),
        )

    def _parse_and_validate_upload(
        self,
        *,
        tenant_id: str,
        filename: str,
        raw_bytes: bytes,
        execution_mode: str,
        script_id: str | None,
        column_mapping_raw: str | None,
        instruction_column_raw: str | None,
        instruction_template_raw: str | None,
        strict_create: bool,
    ) -> tuple[
        BatchPreviewResponse,
        TabularBatchData | None,
        dict[str, str],
        int | None,
        list[str],
        list[str],
        str,
        str,
    ]:
        clean_filename = Path(filename or "upload.csv").name
        suffix = Path(clean_filename).suffix.lower()
        file_format: str = "xlsx" if suffix == ".xlsx" else "csv"
        if execution_mode not in ("script", "instruction"):
            raise BatchValidationError(
                status_code=422,
                error_code="INVALID_EXECUTION_MODE",
                detail=f"不支持的执行模式 {execution_mode!r}，仅支持 script 或 instruction",
            )
        max_bytes = int(self.settings.max_upload_file_mb) * 1024 * 1024
        if len(raw_bytes) > max_bytes:
            raise BatchValidationError(
                status_code=413,
                error_code="BATCH_FILE_TOO_LARGE",
                detail=f"批量上传文件 {clean_filename} 超过上限 {self.settings.max_upload_file_mb}MB",
            )

        try:
            table = parse_tabular_rows_for_batch(
                raw_bytes,
                filename=clean_filename,
                max_rows=int(self.settings.batch_max_rows),
            )
        except AttachmentParseError as exc:
            msg = str(exc)
            if "超过上限" in msg:
                empty_preview = BatchPreviewResponse(
                    valid=False,
                    execution_mode=execution_mode,  # type: ignore[arg-type]
                    source_filename=clean_filename,
                    file_format=file_format,  # type: ignore[arg-type]
                    detected_encoding="",
                    row_count=0,
                    headers=[],
                    sample_rows=[],
                    required_params=[],
                    suggested_mapping={},
                    unused_headers=[],
                    duplicate_headers=[],
                    missing_params=[],
                    invalid_row_numbers=[],
                    errors=[msg],
                )
                raise BatchValidationError(
                    status_code=422,
                    error_code="BATCH_PREVIEW_INVALID",
                    detail=empty_preview.model_dump(),
                ) from None
            raise BatchValidationError(
                status_code=400,
                error_code="BATCH_FILE_PARSE_ERROR",
                detail=msg,
            ) from None

        headers = list(table.headers)
        seen_headers: set[str] = set()
        duplicate_headers: list[str] = []
        for h in headers:
            if not h:
                continue
            if h in seen_headers and h not in duplicate_headers:
                duplicate_headers.append(h)
            seen_headers.add(h)

        header_set = {h for h in headers if h}
        sample_rows: list[dict[str, str]] = []
        for r in table.rows[:3]:
            row_dict: dict[str, str] = {}
            for idx, h in enumerate(headers):
                key = h if h and h not in row_dict else f"{h or 'col'}#{idx + 1}"
                row_dict[key] = r[idx] if idx < len(r) else ""
            sample_rows.append(row_dict)

        errors: list[str] = []
        if not headers or all(not h for h in headers):
            errors.append("上传表格缺少表头或文件内容为空")
        if len(table.rows) == 0:
            errors.append("上传表格缺少数据行（仅含表头或空文件）")
        if duplicate_headers:
            errors.append(f"存在重复表头列：{', '.join(duplicate_headers)}")

        explicit_mapping_provided = column_mapping_raw is not None
        explicit_inst_col_provided = instruction_column_raw is not None
        explicit_inst_tpl_provided = instruction_template_raw is not None
        explicit_validation = strict_create or explicit_mapping_provided or explicit_inst_col_provided or explicit_inst_tpl_provided

        parsed_mapping: dict[str, str] = {}
        mapping_json_error = False
        if explicit_mapping_provided:
            raw_map_txt = (column_mapping_raw or "").strip()
            if raw_map_txt:
                try:
                    raw_obj = json.loads(raw_map_txt)
                    if not isinstance(raw_obj, dict):
                        raise ValueError("column_mapping 必须为 JSON 对象")
                    for k, v in raw_obj.items():
                        ks = str(k).strip()
                        vs = str(v).strip()
                        if ks and vs:
                            parsed_mapping[ks] = vs
                except (json.JSONDecodeError, ValueError) as exc:
                    mapping_json_error = True
                    errors.append(f"column_mapping JSON 非法: {exc}")

        eff_inst_col = (instruction_column_raw or "").strip()
        eff_inst_tpl = (instruction_template_raw or "").strip()

        required_params: list[str] = []
        suggested_mapping: dict[str, str] = {}
        effective_mapping: dict[str, str] = {}
        unused_headers: list[str] = list(headers)
        missing_params: list[str] = []
        invalid_row_numbers: list[int] = []
        pinned_script_version: int | None = None
        script_amount_cols: list[str] = []
        script_qty_cols: list[str] = []

        if execution_mode == "script":
            clean_sid = (script_id or "").strip()
            if not clean_sid:
                raise BatchValidationError(
                    status_code=422,
                    error_code="SCRIPT_REQUIRED",
                    detail="script 批量模式必须提供 script_id",
                )
            try:
                published = self.task_manager.script_store.get_published_version_verified(tenant_id, clean_sid)
            except ScriptTenantViolationError:
                raise
            except ScriptIntegrityTamperedError as exc:
                raise BatchValidationError(
                    status_code=409,
                    error_code="SCRIPT_INTEGRITY_TAMPERED",
                    detail=str(exc),
                ) from None
            if published is None:
                raise BatchValidationError(
                    status_code=409,
                    error_code="SCRIPT_NOT_PUBLISHED",
                    detail=f"剧本 {clean_sid!r} 无生效 PUBLISHED 版本，无法创建或预览批量任务",
                )
            pinned_script_version = int(published.version)
            script_amount_cols = list(published.amount_columns)
            script_qty_cols = list(published.quantity_columns)
            required_params = [p.field_key for p in published.required_params]

            # 精确同名匹配，禁止模糊匹配
            for pk in required_params:
                if pk in header_set:
                    suggested_mapping[pk] = pk

            effective_mapping = dict(parsed_mapping) if explicit_mapping_provided else dict(suggested_mapping)
            if not mapping_json_error:
                for pk, target_h in effective_mapping.items():
                    if target_h not in header_set:
                        errors.append(f"参数 {pk!r} 映射的目标表头 {target_h!r} 不在表格表头中")

                for pk in required_params:
                    mapped_h = effective_mapping.get(pk, "").strip()
                    if not mapped_h:
                        missing_params.append(pk)
                    elif mapped_h not in header_set:
                        missing_params.append(pk)

                if missing_params:
                    errors.append(f"缺少必填参数映射：{', '.join(missing_params)}")

            used_headers = {h for h in effective_mapping.values() if h in header_set}
            unused_headers = [h for h in headers if h not in used_headers]

            # 当映射齐全时逐行核验必填参数单元格值（列出最多前 20 个 1-based 行号）
            if not duplicate_headers and not missing_params and not errors and table.rows:
                header_idx_map = {h: idx for idx, h in enumerate(headers) if h}
                for r_idx, r in enumerate(table.rows, start=1):
                    row_missing = False
                    for pk in required_params:
                        h_name = effective_mapping[pk]
                        c_idx = header_idx_map.get(h_name)
                        val = r[c_idx] if (c_idx is not None and c_idx < len(r)) else ""
                        if not str(val).strip():
                            row_missing = True
                            break
                    if row_missing:
                        invalid_row_numbers.append(r_idx)
                        if len(invalid_row_numbers) >= 20:
                            break
                if invalid_row_numbers:
                    errors.append(
                        f"以下数据行缺少必填参数值（1-based 行号）：{', '.join(str(n) for n in invalid_row_numbers)}"
                    )

        else:
            # instruction 模式：instruction_column 或纯 {header_name} 占位符模板
            if not eff_inst_col and not eff_inst_tpl:
                if explicit_validation:
                    errors.append("instruction 模式必须指定 instruction_column 或 instruction_template")
                else:
                    if "instruction" not in header_set:
                        errors.append("请指定指令列 instruction_column 或指令模板 instruction_template")
            if eff_inst_col and eff_inst_col not in header_set:
                errors.append(f"指令列 {eff_inst_col!r} 不在表格表头中")

            tpl_placeholders: list[str] = []
            if eff_inst_tpl:
                tpl_placeholders = _PLACEHOLDER_RE.findall(eff_inst_tpl)
                cleaned_no_valid = _PLACEHOLDER_RE.sub("", eff_inst_tpl)
                if "{" in cleaned_no_valid or "}" in cleaned_no_valid:
                    errors.append("instruction_template 存在未闭合或嵌套花括号")
                if not tpl_placeholders and not eff_inst_col:
                    errors.append("instruction_template 未引用任何 {header_name} 列占位符")
                unknown_keys = [k for k in tpl_placeholders if k not in header_set]
                if unknown_keys:
                    errors.append(f"instruction_template 引用了未知表头：{', '.join(unknown_keys)}")

            used_set: set[str] = set()
            if eff_inst_col and eff_inst_col in header_set:
                used_set.add(eff_inst_col)
            for k in tpl_placeholders:
                if k in header_set:
                    used_set.add(k)
            unused_headers = [h for h in headers if h not in used_set]

            if not duplicate_headers and not errors and table.rows:
                header_idx_map = {h: idx for idx, h in enumerate(headers) if h}
                for r_idx, r in enumerate(table.rows, start=1):
                    row_ok = True
                    if eff_inst_col:
                        c_idx = header_idx_map[eff_inst_col]
                        if not str(r[c_idx] if c_idx < len(r) else "").strip():
                            row_ok = False
                    if row_ok and eff_inst_tpl:
                        for pk in tpl_placeholders:
                            c_idx = header_idx_map[pk]
                            if not str(r[c_idx] if c_idx < len(r) else "").strip():
                                row_ok = False
                                break
                    if not row_ok:
                        invalid_row_numbers.append(r_idx)
                        if len(invalid_row_numbers) >= 20:
                            break
                if invalid_row_numbers:
                    errors.append(
                        f"以下数据行缺少有效指令内容（1-based 行号）：{', '.join(str(n) for n in invalid_row_numbers)}"
                    )

        is_valid = len(errors) == 0 and len(missing_params) == 0 and len(invalid_row_numbers) == 0
        preview = BatchPreviewResponse(
            valid=is_valid,
            execution_mode=execution_mode,  # type: ignore[arg-type]
            source_filename=clean_filename,
            file_format=table.file_format,
            detected_encoding=table.detected_encoding,
            row_count=len(table.rows),
            headers=headers,
            sample_rows=sample_rows,
            required_params=required_params,
            suggested_mapping=suggested_mapping,
            unused_headers=unused_headers,
            duplicate_headers=duplicate_headers,
            missing_params=missing_params,
            invalid_row_numbers=invalid_row_numbers,
            errors=errors,
        )

        structural_invalid = (not headers) or all(not h for h in headers) or len(table.rows) == 0 or bool(duplicate_headers)
        row_missing_invalid = len(invalid_row_numbers) > 0
        if structural_invalid or row_missing_invalid:
            raise BatchValidationError(
                status_code=422,
                error_code="BATCH_PREVIEW_INVALID",
                detail=preview.model_dump(),
            )
        if explicit_validation and not is_valid:
            raise BatchValidationError(
                status_code=422,
                error_code="BATCH_PREVIEW_INVALID",
                detail=preview.model_dump(),
            )

        return (
            preview,
            table,
            effective_mapping,
            pinned_script_version,
            script_amount_cols,
            script_qty_cols,
            eff_inst_col,
            eff_inst_tpl,
        )

    def preview_upload(
        self,
        *,
        user: AuthenticatedUser,
        filename: str,
        raw_bytes: bytes,
        execution_mode: str,
        script_id: str | None = None,
        column_mapping_raw: str | None = None,
        instruction_column_raw: str | None = None,
        instruction_template_raw: str | None = None,
    ) -> BatchPreviewResponse:
        preview, *_ = self._parse_and_validate_upload(
            tenant_id=user.tenant_id,
            filename=filename,
            raw_bytes=raw_bytes,
            execution_mode=execution_mode,
            script_id=script_id,
            column_mapping_raw=column_mapping_raw,
            instruction_column_raw=instruction_column_raw,
            instruction_template_raw=instruction_template_raw,
            strict_create=False,
        )
        return preview

    def _build_sanitized_row_payloads(
        self,
        *,
        table: TabularBatchData,
        execution_mode: str,
        effective_mapping: Mapping[str, str],
        instruction_column: str,
        instruction_template: str,
        forbidden_secrets: Sequence[str],
    ) -> list[dict[str, Any]]:
        headers = list(table.headers)
        idx_map = {h: idx for idx, h in enumerate(headers) if h}
        payloads: list[dict[str, Any]] = []

        for r_idx, row in enumerate(table.rows, start=1):
            row_dict = {h: (row[idx] if idx < len(row) else "") for h, idx in idx_map.items()}
            if execution_mode == "script":
                script_params = {
                    param_key: str(row_dict.get(header_name, "")).strip()
                    for param_key, header_name in effective_mapping.items()
                }
                row_obj = {"execution_mode": "script", "script_params": script_params}
            else:
                if instruction_template:
                    rendered = _PLACEHOLDER_RE.sub(
                        lambda m: str(row_dict.get(m.group(1), "")).strip(),
                        instruction_template,
                    ).strip()
                else:
                    rendered = str(row_dict.get(instruction_column, "")).strip()
                row_obj = {"execution_mode": "instruction", "instruction": rendered}

            raw_json = json.dumps(row_obj, ensure_ascii=False)
            sanitized_json, _ = sanitize_text(raw_json, forbidden_secrets=forbidden_secrets)
            payloads.append(
                {
                    "item_id": f"bitem_{secrets.token_hex(8)}",
                    "row_index": r_idx,
                    "max_retries": int(self.settings.batch_row_max_retries),
                    "row_payload_json": sanitized_json,
                }
            )
        return payloads

    def create_batch(
        self,
        *,
        user: AuthenticatedUser,
        filename: str,
        raw_bytes: bytes,
        title: str = "",
        execution_mode: str = "script",
        schedule_mode: str = "immediate",
        profile_id: str,
        credential_id: str | None = None,
        script_id: str | None = None,
        tier: str = "",
        start_url: str = "",
        column_mapping_raw: str | None = None,
        instruction_column_raw: str | None = None,
        instruction_template_raw: str | None = None,
        amount_columns: Sequence[str] = (),
        quantity_columns: Sequence[str] = (),
        max_cost_rmb_raw: str | None = None,
        now_local: datetime | None = None,
        now_utc: datetime | None = None,
        schedule_background: bool = True,
    ) -> BatchJobDetailResponse:
        if schedule_mode not in ("immediate", "offpeak"):
            raise BatchValidationError(
                status_code=422,
                error_code="INVALID_SCHEDULE_MODE",
                detail=f"不支持的调度模式 {schedule_mode!r}",
            )

        clean_cred = (credential_id or "").strip() or None
        if clean_cred:
            owner = self.state_store.get_resource_tenant("credential", clean_cred)
            if owner != user.tenant_id:
                raise TenantIsolationViolationError(f"无权使用非本租户凭证 {clean_cred!r}")
        if script_id and script_id.strip():
            with suppress(KeyError):
                script_owner = self.task_manager.script_store.get_script_owner(user.tenant_id, script_id.strip())
                assert_owner_or_admin(user, script_owner, resource_label="剧本", resource_id=script_id)

        if str(profile_id or "").strip() == FREE_BROWSE_PROFILE_ID:
            raise BatchValidationError(
                status_code=400,
                error_code="FREE_BROWSE_BATCH_UNSUPPORTED",
                detail="批量任务不支持自由访问模式，请先配置并选择网站规则",
            )

        check_guard = self.task_manager.resolve_allowlist_guard(user.tenant_id, profile_id)
        check_guard.get_profile(profile_id)
        try:
            self.task_manager._ensure_allowlist_profile_active(
                check_guard,
                profile_id,
                now=_ensure_utc(now_utc),
            )
        except TaskConflictError as exc:
            raise BatchValidationError(
                status_code=exc.status_code,
                error_code=exc.error_code,
                detail=exc.detail,
            ) from None
        clean_start_url = (start_url or "").strip()
        if clean_start_url:
            check_guard.assert_allowed(
                clean_start_url,
                profile_id=profile_id,
                context="navigation",
                now=_ensure_utc(now_utc),
            )

        explicit_tier: TierMode | None = tier.strip().lower() if tier and tier.strip() else None  # type: ignore[assignment]
        if explicit_tier is not None and explicit_tier not in ("fast", "balanced", "precision"):
            raise BatchValidationError(
                status_code=422,
                error_code="INVALID_TIER",
                detail=f"不支持的执行档位 {tier!r}",
            )

        eff_tier, llm_ctx, _ = self.task_manager._build_tenant_llm_snapshot(
            user.tenant_id,
            user_id=user.user_id,
            explicit_tier=explicit_tier,
        )
        if llm_ctx.require_byok_vision:
            try:
                self.llm_gateway.validate_vision_byok_ready(llm_ctx)
            except VisionByokRequiredError as exc:
                raise BatchValidationError(
                    status_code=422,
                    error_code="VISION_BYOK_REQUIRED",
                    detail=str(exc),
                ) from None

        plat_cap = _quant_cost(self.settings.batch_max_cost_rmb)
        eff_max_cost = plat_cap
        if max_cost_rmb_raw is not None and max_cost_rmb_raw.strip() != "":
            try:
                parsed_cost = Decimal(max_cost_rmb_raw.strip())
            except InvalidOperation:
                raise BatchValidationError(
                    status_code=422,
                    error_code="INVALID_BATCH_BUDGET",
                    detail=f"max_cost_rmb 格式非法: {max_cost_rmb_raw!r}",
                ) from None
            if not parsed_cost.is_finite() or parsed_cost < Decimal("0"):
                raise BatchValidationError(
                    status_code=422,
                    error_code="INVALID_BATCH_BUDGET",
                    detail="max_cost_rmb 必须为非负有限小数字符串",
                )
            req_cost = _quant_cost(parsed_cost)
            if plat_cap > Decimal("0.0000") and req_cost > plat_cap:
                raise BatchValidationError(
                    status_code=422,
                    error_code="BATCH_BUDGET_EXCEEDS_PLATFORM_CAP",
                    detail=f"批次预算 {req_cost:.4f} 不得超过平台上限 {plat_cap:.4f}",
                )
            eff_max_cost = _resolve_batch_budget_cap(req_cost, plat_cap=plat_cap)

        (
            _preview,
            table,
            effective_mapping,
            pinned_script_version,
            script_amt_cols,
            script_qty_cols,
            eff_inst_col,
            eff_inst_tpl,
        ) = self._parse_and_validate_upload(
            tenant_id=user.tenant_id,
            filename=filename,
            raw_bytes=raw_bytes,
            execution_mode=execution_mode,
            script_id=script_id,
            column_mapping_raw=column_mapping_raw,
            instruction_column_raw=instruction_column_raw,
            instruction_template_raw=instruction_template_raw,
            strict_create=True,
        )
        assert table is not None

        forbidden = self._collect_forbidden_secrets(
            clean_cred,
            tenant_id=user.tenant_id,
            user_id=user.user_id,
        )
        try:
            items_specs = self._build_sanitized_row_payloads(
                table=table,
                execution_mode=execution_mode,
                effective_mapping=effective_mapping,
                instruction_column=eff_inst_col,
                instruction_template=eff_inst_tpl,
                forbidden_secrets=forbidden,
            )
        except SecretLeakBlockedError as exc:
            raise BatchValidationError(
                status_code=422,
                error_code="SECRET_LEAK_BLOCKED",
                detail=str(exc),
            ) from None

        eff_amt_cols = list(amount_columns) or script_amt_cols
        eff_qty_cols = list(quantity_columns) or script_qty_cols
        in_offpeak = self.llm_gateway.is_in_offpeak_window(now_local=now_local)
        initial_status = "WAITING_OFFPEAK" if (schedule_mode == "offpeak" and not in_offpeak) else "PENDING"

        batch_id = f"batch_{secrets.token_hex(8)}"
        now_dt = _ensure_utc(now_utc)
        self._append_batch_audit(
            tenant_id=user.tenant_id,
            batch_id=batch_id,
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=AuditEventKind.ACTION_PLANNED,
            payload={
                "batch_event": "BATCH_CREATED",
                "execution_mode": execution_mode,
                "schedule_mode": schedule_mode,
                "initial_status": initial_status,
                "total_rows": len(items_specs),
                "source_filename": Path(filename or "upload.csv").name,
                "source_encoding": table.detected_encoding,
                "script_id": script_id.strip() if script_id else None,
                "script_version": pinned_script_version,
                "max_cost_rmb": f"{eff_max_cost:.4f}",
            },
            forbidden_secrets=forbidden,
            now=now_dt,
        )
        job = self.state_store.create_batch_job_with_items(
            batch_id=batch_id,
            tenant_id=user.tenant_id,
            created_by=user.user_id,
            created_by_role=user.role,
            title=(title or Path(filename or "batch").name).strip()[:128],
            execution_mode=execution_mode,
            schedule_mode=schedule_mode,
            initial_status=initial_status,
            profile_id=profile_id,
            credential_id=clean_cred,
            script_id=script_id.strip() if script_id else None,
            script_version=pinned_script_version,
            tier=eff_tier,
            start_url=clean_start_url,
            source_filename=Path(filename or "upload.csv").name,
            source_file_format=table.file_format,
            source_encoding=table.detected_encoding,
            source_sha256=table.sha256,
            column_mapping=effective_mapping,
            instruction_template=eff_inst_tpl,
            instruction_column=eff_inst_col,
            amount_columns=eff_amt_cols,
            quantity_columns=eff_qty_cols,
            max_cost_rmb=eff_max_cost,
            items_specs=items_specs,
            now=now_dt,
        )
        items, total_items = self.state_store.list_batch_items(batch_id, tenant_id=user.tenant_id, limit=200, offset=0)

        if schedule_background and initial_status == "PENDING":
            with suppress(RuntimeError):
                loop = asyncio.get_running_loop()
                loop.create_task(self.tick(now_local=now_local, now_utc=now_dt))

        return to_batch_job_detail(
            job,
            items,
            items_total=total_items,
            default_max_cost_rmb=self.settings.batch_max_cost_rmb,
        )

    def _assert_can_view_batch(self, job: BatchJobModel, user: AuthenticatedUser) -> None:
        if job.tenant_id != user.tenant_id:
            raise TenantIsolationViolationError(f"跨租户越权访问批量任务 {job.batch_id!r}")
        # W13.4：统一走归属校验，拒绝前写 SECURITY_ALERT（OWNER_ISOLATION_VIOLATION）
        assert_owner_or_admin(user, job.created_by, resource_label="批量任务", resource_id=job.batch_id)

    def _assert_can_manage_batch(self, job: BatchJobModel, user: AuthenticatedUser) -> None:
        if job.tenant_id != user.tenant_id:
            raise TenantIsolationViolationError(f"跨租户越权操作批量任务 {job.batch_id!r}")
        assert_owner_or_admin(user, job.created_by, resource_label="批量任务控制", resource_id=job.batch_id)

    def _assert_can_export_batch(self, job: BatchJobModel, user: AuthenticatedUser) -> None:
        if job.tenant_id != user.tenant_id:
            raise TenantIsolationViolationError(f"跨租户越权导出批量审计报告 {job.batch_id!r}")
        assert_owner_or_admin(user, job.created_by, resource_label="批量审计报告导出", resource_id=job.batch_id)

    def _notify_batch_status_best_effort(
        self,
        job: BatchJobModel | None,
        *,
        prev_status: str = "",
        now: datetime | None = None,
    ) -> None:
        if job is None:
            return
        cur_status = str(job.status or "")
        if cur_status == prev_status:
            return
        if cur_status not in ("COMPLETED", "PARTIAL_FAILED", "FAILED", "CANCELLED", "PENDING_BUDGET"):
            return
        title_map = {
            "COMPLETED": "批量任务已全部完成",
            "PARTIAL_FAILED": "批量任务已结束（含部分失败）",
            "FAILED": "批量任务执行失败",
            "CANCELLED": "批量任务已取消",
            "PENDING_BUDGET": "批量任务触发预算暂停",
        }
        title = title_map[cur_status]
        label_clean, _ = sanitize_text(str(job.title or job.source_filename or job.batch_id))
        label = label_clean[:80]
        content, _ = sanitize_text(
            f"批量任务「{label}」({job.batch_id}) 状态变更为 {cur_status}："
            f"完成 {job.completed_rows}/{job.total_rows}，失败 {job.failed_rows}。"
        )
        with suppress(Exception):
            self.state_store.create_notification(
                tenant_id=job.tenant_id,
                user_id=job.created_by,
                category="system",
                title=title,
                content=content,
                related_type="batch",
                related_id=job.batch_id,
                now=now,
            )

    def list_batches_for_user(
        self,
        *,
        user: AuthenticatedUser,
        scope: Literal["own", "all"] = "own",
        q: str | None = None,
        status: str | None = None,
        sort_by: str = "created_at",
        sort_order: str = "desc",
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[BatchJobSummaryResponse], int]:
        eff_scope = resolve_query_scope(user, scope)
        created_filter = user.user_id if eff_scope == "own" else None
        rows, total = self.state_store.list_batch_jobs(
            user.tenant_id,
            created_by=created_filter,
            q=q,
            status_filter=status,
            sort_by=sort_by,
            sort_order=sort_order,
            limit=limit,
            offset=offset,
        )
        return [to_batch_job_summary(r, default_max_cost_rmb=self.settings.batch_max_cost_rmb) for r in rows], total

    def get_batch_detail_for_user(
        self,
        batch_id: str,
        *,
        user: AuthenticatedUser,
        limit: int = 100,
        offset: int = 0,
    ) -> BatchJobDetailResponse:
        job = self.state_store.get_batch_job_for_tenant(batch_id, tenant_id=user.tenant_id)
        self._assert_can_view_batch(job, user)
        items, total_items = self.state_store.list_batch_items(
            batch_id,
            tenant_id=user.tenant_id,
            limit=limit,
            offset=offset,
        )
        return to_batch_job_detail(
            job,
            items,
            items_total=total_items,
            default_max_cost_rmb=self.settings.batch_max_cost_rmb,
        )

    def get_parked_snapshot(
        self,
        batch_id: str,
        row_index: int,
        *,
        user: AuthenticatedUser,
    ) -> ParkedSnapshotResponse:
        job = self.state_store.get_batch_job_for_tenant(batch_id, tenant_id=user.tenant_id)
        self._assert_can_view_batch(job, user)
        item = self.state_store.get_batch_item_by_row(batch_id, row_index, tenant_id=user.tenant_id)
        if not item.parked_approval_id:
            raise BatchValidationError(
                status_code=404,
                error_code="PARKED_SNAPSHOT_NOT_FOUND",
                detail=f"第 {row_index} 行尚无停靠 L3 审批快照",
            )
        apr = self.state_store.get_approval_for_tenant(item.parked_approval_id, tenant_id=user.tenant_id)
        forbidden = self._collect_forbidden_secrets(
            job.credential_id,
            tenant_id=user.tenant_id,
            user_id=job.created_by,
        )

        def _clean_snap(raw: Any) -> str:
            s = str(raw or "")
            if not s:
                return ""
            masked, _ = sanitize_text(s, forbidden_secrets=forbidden)
            return masked

        rec = _load_json_dict(apr.reconciliation_json)
        raw_comps = rec.get("comparisons")
        comparisons: list[ParkedSnapshotComparisonItem] = []
        if isinstance(raw_comps, list):
            for c in raw_comps:
                if not isinstance(c, dict):
                    continue
                comparisons.append(
                    ParkedSnapshotComparisonItem(
                        field_key=_clean_snap(c.get("field_key")),
                        label=_clean_snap(c.get("label")),
                        kind=_clean_snap(c.get("kind") or "text"),
                        expected_value=_clean_snap(c.get("expected_value")),
                        actual_value=_clean_snap(c.get("actual_value")),
                        matched=bool(c.get("matched", False)),
                        diff_yuan=_clean_snap(c["diff_yuan"]) if c.get("diff_yuan") is not None else None,
                        error=_clean_snap(c["error"]) if c.get("error") is not None else None,
                    )
                )
        return ParkedSnapshotResponse(
            batch_id=job.batch_id,
            row_index=item.row_index,
            item_id=item.item_id,
            task_id=item.task_id,
            parked_approval_id=apr.approval_id,
            original_approval_status=apr.status,  # type: ignore[arg-type]
            status_note="原 L3 审批单已停靠作废（EXPIRED_OR_STALE），旧签章不可复用；重放后将生成鲜活快照待人工签批",
            target_label=_clean_snap(apr.target_label),
            page_url=_clean_snap(apr.page_url),
            all_matched=bool(rec.get("all_matched", False)),
            total_diff_yuan=_clean_snap(rec.get("total_diff_yuan") or "0.00"),
            comparisons=comparisons,
            roi_image_base64=apr.roi_image_base64 or "",
            created_at_iso=apr.created_at_iso,
            expires_at_iso=apr.expires_at_iso,
        )

    async def resume_batch(
        self,
        batch_id: str,
        *,
        user: AuthenticatedUser,
        retry_failed: bool = False,
        max_cost_rmb: Decimal | None = None,
        now_local: datetime | None = None,
        now_utc: datetime | None = None,
        schedule_background: bool = True,
    ) -> BatchJobDetailResponse:
        job = self.state_store.get_batch_job_for_tenant(batch_id, tenant_id=user.tenant_id)
        self._assert_can_manage_batch(job, user)
        if job.cancel_requested or job.status == "CANCELLED":
            raise BatchValidationError(
                status_code=409,
                error_code="BATCH_CANCELLED",
                detail="批量任务已取消，不允许续跑",
            )

        resume_max_cost = max_cost_rmb
        if max_cost_rmb is not None:
            plat_cap = _quant_cost(self.settings.batch_max_cost_rmb)
            req_cap = _quant_cost(max_cost_rmb)
            if req_cap < Decimal("0.0000"):
                raise BatchValidationError(
                    status_code=422,
                    error_code="INVALID_BATCH_BUDGET",
                    detail="max_cost_rmb 不能为负数",
                )
            if plat_cap > Decimal("0.0000") and req_cap > plat_cap:
                raise BatchValidationError(
                    status_code=422,
                    error_code="BATCH_BUDGET_EXCEEDS_PLATFORM_CAP",
                    detail=f"调整后预算 {req_cap:.4f} 不得超过平台上限 {plat_cap:.4f}",
                )
            eff_cap = _resolve_batch_budget_cap(req_cap, plat_cap=plat_cap)
            resume_max_cost = eff_cap
            self._append_batch_audit(
                tenant_id=user.tenant_id,
                batch_id=batch_id,
                actor_role=user.role,
                actor_id=user.user_id,
                event_kind=AuditEventKind.ACTION_PLANNED,
                payload={
                    "batch_event": "BATCH_BUDGET_UPDATED",
                    "old_max_cost_rmb": (
                        str(job.max_cost_rmb) if job.max_cost_rmb is not None else f"{plat_cap:.4f}"
                    ),
                    "new_max_cost_rmb": f"{eff_cap:.4f}",
                },
                now=now_utc,
            )

        updated_job, reset_count = self.state_store.prepare_resume_batch_job(
            batch_id,
            tenant_id=user.tenant_id,
            retry_failed=retry_failed,
            max_cost_rmb=resume_max_cost,
            now=now_utc,
        )
        self._append_batch_audit(
            tenant_id=user.tenant_id,
            batch_id=batch_id,
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=AuditEventKind.ACTION_PLANNED,
            payload={
                "batch_event": "BATCH_RESUMED",
                "retry_failed": bool(retry_failed),
                "reset_rows": reset_count,
                "status": updated_job.status,
            },
            now=now_utc,
        )
        if schedule_background:
            with suppress(RuntimeError):
                loop = asyncio.get_running_loop()
                loop.create_task(self.tick(now_local=now_local, now_utc=now_utc))

        items, total_items = self.state_store.list_batch_items(batch_id, tenant_id=user.tenant_id, limit=200, offset=0)
        return to_batch_job_detail(
            updated_job,
            items,
            items_total=total_items,
            default_max_cost_rmb=self.settings.batch_max_cost_rmb,
        )

    async def cancel_batch(
        self,
        batch_id: str,
        *,
        user: AuthenticatedUser,
        now_utc: datetime | None = None,
    ) -> BatchJobDetailResponse:
        job = self.state_store.get_batch_job_for_tenant(batch_id, tenant_id=user.tenant_id)
        self._assert_can_manage_batch(job, user)
        updated = self.state_store.cancel_batch_job(batch_id, tenant_id=user.tenant_id, now=now_utc)

        all_items = self.state_store.list_all_batch_items(batch_id, tenant_id=user.tenant_id)
        cancelled_live_task_ids: list[str] = []
        revoked_approval_ids: list[str] = []
        for it in all_items:
            if not (
                it.status == "SUSPENDED"
                and it.suspended_kind == "L3_PARKED"
                and it.error_code == "PENDING_FRESH_L3_APPROVAL"
                and it.task_id
            ):
                continue
            tid = it.task_id
            open_before = [
                a.approval_id
                for a in self.state_store.list_approvals_for_task(tid, tenant_id=user.tenant_id)
                if a.status in ("PENDING", "AWAITING_SECOND_APPROVER")
            ]
            with suppress(KeyError):
                await self.task_manager.cancel_task(
                    user=user,
                    task_id=tid,
                    reason=f"所属批量任务 {batch_id} 已取消，鲜活 L3 审批连带撤回",
                    now=now_utc,
                )

            task_after = None
            with suppress(KeyError):
                task_after = self.state_store.get_task_for_tenant(tid, tenant_id=user.tenant_id)
            aprs_after = self.state_store.list_approvals_for_task(tid, tenant_id=user.tenant_id)
            apr_status_by_id = {a.approval_id: a.status for a in aprs_after}
            for apr_id in open_before:
                if apr_status_by_id.get(apr_id) == "EXPIRED_OR_STALE" and apr_id not in revoked_approval_ids:
                    revoked_approval_ids.append(apr_id)

            # 兜底：若关联任务因异常边界已终局或 pending_approval_id 已清空，但仍遗留未决审批单，原子作废之
            for apr in aprs_after:
                if apr.status in ("PENDING", "AWAITING_SECOND_APPROVER"):
                    resolved_ok = False
                    with suppress(ValueError, KeyError):
                        self.state_store.mark_approval_resolved(
                            apr.approval_id,
                            status="EXPIRED_OR_STALE",
                            expected_statuses=("PENDING", "AWAITING_SECOND_APPROVER"),
                            now=now_utc,
                        )
                        resolved_ok = True
                    if resolved_ok and apr.approval_id not in revoked_approval_ids:
                        revoked_approval_ids.append(apr.approval_id)

            if task_after is not None and task_after.status == "CANCELLED" and tid not in cancelled_live_task_ids:
                cancelled_live_task_ids.append(tid)

            # 兜底行收口：绝不改写关联任务已 COMPLETED 的完成事实
            cur_it = self.state_store.get_batch_item_by_row(batch_id, it.row_index, tenant_id=user.tenant_id)
            task_is_completed = task_after is not None and task_after.status == "COMPLETED"
            if (
                not task_is_completed
                and cur_it.status == "SUSPENDED"
                and cur_it.suspended_kind == "L3_PARKED"
                and cur_it.error_code == "PENDING_FRESH_L3_APPROVAL"
            ):
                self.state_store.update_batch_item_and_recompute(
                    cur_it.item_id,
                    status="CANCELLED",
                    suspended_kind="",
                    error_code="BATCH_CANCELLED",
                    error_message=f"所属批量任务 {batch_id} 已取消，鲜活 L3 审批连带撤回",
                    error_retryable=False,
                    now=now_utc,
                )

        updated = self.state_store.recompute_batch_job_aggregates(batch_id, now=now_utc)
        self._append_batch_audit(
            tenant_id=user.tenant_id,
            batch_id=batch_id,
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=AuditEventKind.ACTION_EXECUTED,
            payload={
                "batch_event": "BATCH_CANCELLED",
                "status": updated.status,
                "cancelled_rows": updated.cancelled_rows,
                "running_rows": updated.running_rows,
                "cancelled_live_task_count": len(cancelled_live_task_ids),
                "cancelled_live_task_ids": cancelled_live_task_ids,
                "revoked_approval_count": len(revoked_approval_ids),
                "revoked_approval_ids": revoked_approval_ids,
            },
            now=now_utc,
        )
        self._notify_batch_status_best_effort(updated, prev_status=str(job.status or ""), now=now_utc)
        items, total_items = self.state_store.list_batch_items(batch_id, tenant_id=user.tenant_id, limit=200, offset=0)
        return to_batch_job_detail(
            updated,
            items,
            items_total=total_items,
            default_max_cost_rmb=self.settings.batch_max_cost_rmb,
        )

    def _build_batch_user(self, job: BatchJobModel) -> AuthenticatedUser:
        """W13.4.1：调度前实时重查创建人账号状态与最新角色，绝不信任建批时的静态快照。"""
        user_row = self.auth_store.get_user(job.created_by)
        if user_row is None:
            raise BatchCreatorInactiveError(f"批量任务创建人 {job.created_by!r} 已不存在，禁止继续以其身份执行")
        if user_row.tenant_id != job.tenant_id:
            raise BatchCreatorInactiveError(
                f"批量任务创建人 {job.created_by!r} 的租户归属与批次不一致，禁止继续执行"
            )
        if not bool(user_row.active):
            raise BatchCreatorInactiveError(f"批量任务创建人 {job.created_by!r} 已被停用，禁止继续以其身份执行")
        try:
            role = normalize_role(user_row.role)
        except ValueError as exc:
            raise BatchCreatorInactiveError(f"批量任务创建人 {job.created_by!r} 的角色值非法：{user_row.role!r}") from exc
        return AuthenticatedUser(
            user_id=user_row.user_id,
            username=user_row.username,
            tenant_id=user_row.tenant_id,
            role=role,
            display_name=user_row.display_name or user_row.username,
            jti=f"batch_{job.batch_id}",
            active=True,
        )

    async def _run_batch_item_task(
        self,
        *,
        job: BatchJobModel,
        item: BatchItemModel,
        park_on_l3: bool,
        now_local: datetime | None,
        now_utc: datetime | None,
    ) -> BatchItemModel:
        row_payload = _load_json_dict(item.row_payload_json)
        try:
            batch_user = self._build_batch_user(job)
        except BatchCreatorInactiveError as exc:
            # W13.4.1：创建人停用/不存在即中止该行执行，行级失败不可自动重试，并写审计留档。
            prev_job = self.state_store.get_batch_job(job.batch_id)
            prev_st = str(prev_job.status or "") if prev_job is not None else ""
            _, updated_job = self.state_store.update_batch_item_and_recompute(
                item.item_id,
                status="FAILED",
                suspended_kind="",
                error_code="BATCH_CREATOR_INACTIVE",
                error_message=str(exc),
                error_retryable=False,
                now=now_utc,
            )
            self._append_batch_audit(
                tenant_id=job.tenant_id,
                batch_id=job.batch_id,
                actor_role="SYSTEM",
                actor_id="batch_scheduler",
                event_kind=AuditEventKind.SECURITY_ALERT,
                payload={
                    "batch_event": "BATCH_CREATOR_INACTIVE",
                    "row_index": int(item.row_index),
                    "created_by": job.created_by,
                    "detail": str(exc),
                },
                now=now_utc,
            )
            self._notify_batch_status_best_effort(updated_job, prev_status=prev_st, now=now_utc)
            return self.state_store.get_batch_item_by_row(job.batch_id, item.row_index, tenant_id=job.tenant_id)
        amt_cols = tuple(_load_json_list(job.amount_columns_json))
        qty_cols = tuple(_load_json_list(job.quantity_columns_json))

        if job.execution_mode == "script":
            instruction = f"批量回放第 {item.row_index} 行：{job.script_id}"
            script_id = job.script_id
            script_params = {str(k): str(v) for k, v in (row_payload.get("script_params") or {}).items()}
            exp_ver = job.script_version
        else:
            instruction = str(row_payload.get("instruction") or "").strip()
            script_id = None
            script_params = None
            exp_ver = None

        try:
            summary = await self.task_manager.start_task(
                user=batch_user,
                instruction=instruction,
                profile_id=job.profile_id,
                start_url=job.start_url or "",
                credential_id=job.credential_id,
                tier=job.tier,  # type: ignore[arg-type]
                amount_columns=amt_cols,
                quantity_columns=qty_cols,
                script_id=script_id,
                script_params=script_params,
                expected_script_version=exp_ver,
                is_batch=True,
                now_local=now_local,
                park_on_l3=park_on_l3,
                batch_item_id=item.item_id,
                now=now_utc,
                wait_for_initial_pause=True,
            )
            cur_item = self.state_store.get_batch_item_by_row(
                job.batch_id,
                item.row_index,
                tenant_id=job.tenant_id,
            )
            if cur_item.status == "RUNNING":
                with suppress(Exception):
                    await self.on_task_terminal(
                        task_id=summary.task_id,
                        event=summary.status,
                        approval_id=summary.pending_approval_id,
                        error_code=(
                            "VISION_BYOK_REQUIRED"
                            if "VISION_BYOK_REQUIRED" in (summary.error_message or "")
                            else ("DOMAIN_NOT_ALLOWED" if summary.status == "TERMINATED_SECURITY" else "")
                        ),
                        error_message=summary.security_reason or summary.error_message or "",
                        is_offpeak_routed=self.task_manager.orchestrator.was_task_offpeak_routed(summary.task_id),
                        now=now_utc,
                    )
        except TaskConflictError as exc:
            err_code = str(exc.error_code or "EXECUTION_FAILED")
            prev_job = self.state_store.get_batch_job(job.batch_id)
            prev_st = str(prev_job.status or "") if prev_job is not None else ""
            _, updated_job = self.state_store.update_batch_item_and_recompute(
                item.item_id,
                status="FAILED",
                suspended_kind="",
                error_code=err_code,
                error_message=str(exc.detail),
                error_retryable=(err_code not in _NON_RETRYABLE_ERROR_CODES),
                now=now_utc,
            )
            self._notify_batch_status_best_effort(updated_job, prev_status=prev_st, now=now_utc)
        except Exception as exc:
            err_code = "VISION_BYOK_REQUIRED" if "VISION_BYOK_REQUIRED" in str(exc) else "EXECUTION_FAILED"
            prev_job = self.state_store.get_batch_job(job.batch_id)
            prev_st = str(prev_job.status or "") if prev_job is not None else ""
            _, updated_job = self.state_store.update_batch_item_and_recompute(
                item.item_id,
                status="FAILED",
                suspended_kind="",
                error_code=err_code,
                error_message=str(exc),
                error_retryable=(err_code not in _NON_RETRYABLE_ERROR_CODES),
                now=now_utc,
            )
            self._notify_batch_status_best_effort(updated_job, prev_status=prev_st, now=now_utc)

        return self.state_store.get_batch_item_by_row(job.batch_id, item.row_index, tenant_id=job.tenant_id)

    async def replay_item(
        self,
        batch_id: str,
        row_index: int,
        *,
        user: AuthenticatedUser,
        wait_for_completion: bool = True,
        now_local: datetime | None = None,
        now_utc: datetime | None = None,
    ) -> BatchItemResponse:
        job_pre = self.state_store.get_batch_job_for_tenant(batch_id, tenant_id=user.tenant_id)
        self._assert_can_manage_batch(job_pre, user)

        start_gate = asyncio.Event()
        replay_task: asyncio.Task[BatchItemModel] | None = None
        async with self._worker_lock:
            done_tasks = [t for t in self._active_workers if t.done()]
            for dt in done_tasks:
                self._active_workers.discard(dt)

            job = self.state_store.get_batch_job_for_tenant(batch_id, tenant_id=user.tenant_id)
            self._assert_can_manage_batch(job, user)
            if job.cancel_requested or job.status == "CANCELLED":
                raise BatchValidationError(
                    status_code=409,
                    error_code="BATCH_CANCELLED",
                    detail="批量任务已取消，禁止重放任务行",
                )
            item = self.state_store.get_batch_item_by_row(batch_id, row_index, tenant_id=user.tenant_id)
            if item.status == "RUNNING" or item.item_id in self._replaying_item_ids:
                raise BatchValidationError(
                    status_code=409,
                    error_code="ITEM_ALREADY_RUNNING",
                    detail=f"第 {row_index} 行正在重放或执行中，禁止重复发起",
                )
            if (
                item.status == "SUSPENDED"
                and item.suspended_kind == "L3_PARKED"
                and item.error_code == "PENDING_FRESH_L3_APPROVAL"
            ):
                raise BatchValidationError(
                    status_code=409,
                    error_code="ITEM_AWAITING_LIVE_APPROVAL",
                    detail=f"第 {row_index} 行已有鲜活 L3 审批挑战待签批，禁止重复重放",
                )

            allowed = (
                item.status == "SUSPENDED"
                and item.suspended_kind == "L3_PARKED"
                and item.error_code != "PENDING_FRESH_L3_APPROVAL"
            ) or (item.status == "FAILED" and bool(item.error_retryable))
            if not allowed:
                raise BatchValidationError(
                    status_code=409,
                    error_code="ITEM_NOT_REPLAYABLE",
                    detail=f"第 {row_index} 行当前状态为 {item.status}/{item.suspended_kind or '-'}，仅允许重放 L3_PARKED 停靠行或可重试 FAILED 行",
                )

            budget_cap = self._effective_batch_budget(job)
            if budget_cap > Decimal("0.0000") and _quant_cost(job.platform_cost_rmb) >= budget_cap:
                self.state_store.recompute_batch_job_aggregates(
                    job.batch_id,
                    force_status="PENDING_BUDGET",
                    now=now_utc,
                )
                raise BatchValidationError(
                    status_code=409,
                    error_code="BATCH_BUDGET_EXCEEDED",
                    detail=f"批次累计平台成本 {job.platform_cost_rmb} 已达预算上限 {budget_cap:.4f}，请先续跑提高预算",
                )

            if len(self._active_workers) >= self.effective_concurrency():
                raise BatchValidationError(
                    status_code=409,
                    error_code="BATCH_CONCURRENCY_FULL",
                    detail="当前并发执行席位已满，请稍后再试",
                )

            prev_status = item.status
            prev_suspended_kind = item.suspended_kind
            prev_attempts = int(item.attempts)
            prev_error_code = item.error_code
            prev_error_message = item.error_message
            prev_error_retryable = bool(item.error_retryable)

            updated_item, _ = self.state_store.update_batch_item_and_recompute(
                item.item_id,
                status="RUNNING",
                suspended_kind="",
                attempts=prev_attempts + 1,
                error_code="",
                error_message="",
                error_retryable=False,
                now=now_utc,
            )
            self._replaying_item_ids.add(item.item_id)

            async def _replay_worker(
                cur_job: BatchJobModel = job,
                cur_item: BatchItemModel = updated_item,
            ) -> BatchItemModel:
                try:
                    await start_gate.wait()
                    return await self._run_batch_item_task(
                        job=cur_job,
                        item=cur_item,
                        park_on_l3=False,
                        now_local=now_local,
                        now_utc=now_utc,
                    )
                finally:
                    async with self._worker_lock:
                        cur_task = asyncio.current_task()
                        if cur_task is not None:
                            self._active_workers.discard(cur_task)
                        self._replaying_item_ids.discard(cur_item.item_id)

            replay_task = asyncio.create_task(
                _replay_worker(),
                name=f"batch-replay-{updated_item.item_id}",
            )
            self._active_workers.add(replay_task)

        try:
            self._append_batch_audit(
                tenant_id=user.tenant_id,
                batch_id=batch_id,
                actor_role=user.role,
                actor_id=user.user_id,
                event_kind=AuditEventKind.ACTION_PLANNED,
                payload={
                    "batch_event": "BATCH_ITEM_REPLAYED",
                    "row_index": int(item.row_index),
                    "previous_task_id": item.task_id,
                    "previous_parked_approval_id": item.parked_approval_id,
                },
                now=now_utc,
            )
        except Exception:
            replay_task.cancel()
            with suppress(asyncio.CancelledError):
                await replay_task
            async with self._worker_lock:
                self._active_workers.discard(replay_task)
                self._replaying_item_ids.discard(item.item_id)
            self.state_store.update_batch_item_and_recompute(
                item.item_id,
                status=prev_status,
                suspended_kind=prev_suspended_kind,
                attempts=prev_attempts,
                error_code=prev_error_code,
                error_message=prev_error_message,
                error_retryable=prev_error_retryable,
                now=now_utc,
            )
            raise

        start_gate.set()
        if not wait_for_completion:
            return to_batch_item_response(updated_item)
        result_item = await replay_task
        return to_batch_item_response(result_item)

    async def on_task_terminal(
        self,
        *,
        task_id: str,
        event: str,
        approval_id: str | None = None,
        error_code: str = "",
        error_message: str = "",
        is_offpeak_routed: bool = False,
        now: datetime | None = None,
    ) -> None:
        item = self.state_store.find_batch_item_by_task_id(task_id)
        if item is None:
            return
        prev_job = self.state_store.get_batch_job(item.batch_id)
        prev_job_status = str(prev_job.status or "") if prev_job is not None else ""
        task_row = self.state_store.get_task(task_id)
        ledger = self.state_store.get_task_cost_ledger(task_id)

        plat_cost = Decimal(str(task_row.total_cost_rmb if task_row else "0.0000"))
        ten_status = ledger.tenant_cost_status if ledger is not None else "UNKNOWN"
        ten_cost = ledger.tenant_cost_rmb if (ledger is not None and ten_status == "MEASURED") else None
        receipt = _load_json_dict(task_row.receipt_summary_json) if task_row else {}
        eff_offpeak = bool(is_offpeak_routed or item.is_offpeak_routed)

        if event == "L3_PARKED":
            _, job = self.state_store.update_batch_item_and_recompute(
                item.item_id,
                status="SUSPENDED",
                suspended_kind="L3_PARKED",
                parked_approval_id=approval_id or item.parked_approval_id,
                error_code="L3_PARKED",
                error_message="命中 L3 审批闸门已停靠并释放席位，等待创建者重放后由审批官签批",
                error_retryable=False,
                platform_cost_rmb=plat_cost,
                tenant_cost_rmb=ten_cost,
                tenant_cost_status=ten_status,
                clear_tenant_cost=(ten_cost is None),
                is_offpeak_routed=eff_offpeak,
                now=now,
            )
        elif event == "PENDING_HUMAN_APPROVAL":
            _, job = self.state_store.update_batch_item_and_recompute(
                item.item_id,
                status="SUSPENDED",
                suspended_kind="L3_PARKED",
                parked_approval_id=item.parked_approval_id,
                error_code="PENDING_FRESH_L3_APPROVAL",
                error_message="重放已生成鲜活 L3 审批挑战，等待人工签批",
                error_retryable=False,
                platform_cost_rmb=plat_cost,
                tenant_cost_rmb=ten_cost,
                tenant_cost_status=ten_status,
                clear_tenant_cost=(ten_cost is None),
                is_offpeak_routed=eff_offpeak,
                now=now,
            )
        elif event in ("TAKEOVER_HOLD", "WAITING_HUMAN_TAKEOVER"):
            _, job = self.state_store.update_batch_item_and_recompute(
                item.item_id,
                status="SUSPENDED",
                suspended_kind="TAKEOVER_HOLD",
                error_code="TAKEOVER_HOLD",
                error_message="等待人工完成验证码/滑块接管（当前占用 1 个浏览器席位）",
                error_retryable=True,
                platform_cost_rmb=plat_cost,
                tenant_cost_rmb=ten_cost,
                tenant_cost_status=ten_status,
                clear_tenant_cost=(ten_cost is None),
                is_offpeak_routed=eff_offpeak,
                now=now,
            )
        elif event == "COMPLETED":
            _, job = self.state_store.update_batch_item_and_recompute(
                item.item_id,
                status="COMPLETED",
                suspended_kind="",
                error_code="",
                error_message="",
                error_retryable=False,
                receipt_summary=receipt,
                platform_cost_rmb=plat_cost,
                tenant_cost_rmb=ten_cost,
                tenant_cost_status=ten_status,
                clear_tenant_cost=(ten_cost is None),
                is_offpeak_routed=eff_offpeak,
                now=now,
            )
        elif event == "CANCELLED":
            _, job = self.state_store.update_batch_item_and_recompute(
                item.item_id,
                status="CANCELLED",
                suspended_kind="",
                error_code=error_code or "CANCELLED",
                error_message=error_message or "任务已取消",
                error_retryable=False,
                platform_cost_rmb=plat_cost,
                tenant_cost_rmb=ten_cost,
                tenant_cost_status=ten_status,
                clear_tenant_cost=(ten_cost is None),
                is_offpeak_routed=eff_offpeak,
                now=now,
            )
        elif event == "TAKEOVER_TIMEOUT":
            _, job = self.state_store.update_batch_item_and_recompute(
                item.item_id,
                status="FAILED",
                suspended_kind="",
                error_code="TAKEOVER_TIMEOUT",
                error_message=error_message or "人工接管保活超时，席位已释放，可断点续跑重试",
                error_retryable=True,
                platform_cost_rmb=plat_cost,
                tenant_cost_rmb=ten_cost,
                tenant_cost_status=ten_status,
                clear_tenant_cost=(ten_cost is None),
                is_offpeak_routed=eff_offpeak,
                now=now,
            )
        elif event in ("NEEDS_RERUN", "NEEDS_CLARIFICATION"):
            _, job = self.state_store.update_batch_item_and_recompute(
                item.item_id,
                status="FAILED",
                suspended_kind="",
                error_code=error_code or event,
                error_message=error_message or "任务未能自动完结，请核查后断点续跑",
                error_retryable=True,
                platform_cost_rmb=plat_cost,
                tenant_cost_rmb=ten_cost,
                tenant_cost_status=ten_status,
                clear_tenant_cost=(ten_cost is None),
                is_offpeak_routed=eff_offpeak,
                now=now,
            )
        else:
            eff_code = error_code or "EXECUTION_FAILED"
            if eff_code == "EXECUTION_FAILED" and "PLACEHOLDER_UNRESOLVED" in (error_message or ""):
                eff_code = "PLACEHOLDER_UNRESOLVED"
            is_retryable = eff_code not in _NON_RETRYABLE_ERROR_CODES
            _, job = self.state_store.update_batch_item_and_recompute(
                item.item_id,
                status="FAILED",
                suspended_kind="",
                error_code=eff_code,
                error_message=error_message or (task_row.error_message if task_row else "执行失败"),
                error_retryable=is_retryable,
                platform_cost_rmb=plat_cost,
                tenant_cost_rmb=ten_cost,
                tenant_cost_status=ten_status,
                clear_tenant_cost=(ten_cost is None),
                is_offpeak_routed=eff_offpeak,
                now=now,
            )

        # 批次预算熔断检查：仅在存在正数上限时触发；达上限且仍有待开始行时转 PENDING_BUDGET
        budget_cap = self._effective_batch_budget(job)
        if budget_cap > Decimal("0.0000") and _quant_cost(job.platform_cost_rmb) >= budget_cap and job.pending_rows > 0:
            job = self.state_store.recompute_batch_job_aggregates(
                job.batch_id,
                force_status="PENDING_BUDGET",
                now=now,
            )
        self._notify_batch_status_best_effort(job, prev_status=prev_job_status, now=now)

    def reconcile_interrupted_batches(self, *, now: datetime | None = None) -> list[str]:
        """进程重启恢复残留 RUNNING 行，并清理超 TTL 的 L3 停靠行。"""
        reconciled = self.state_store.reconcile_interrupted_batch_items(now=now)
        self.state_store.expire_parked_batch_items(
            parked_ttl_sec=int(self.settings.batch_parked_ttl_sec),
            now=now,
        )
        return reconciled

    async def tick(
        self,
        *,
        now_local: datetime | None = None,
        now_utc: datetime | None = None,
        max_dispatches: int | None = None,
    ) -> int:
        """单轮调度推进（支持测试注入 now_local/max_dispatches，禁止真实 sleep）。"""
        self.state_store.expire_parked_batch_items(
            parked_ttl_sec=int(self.settings.batch_parked_ttl_sec),
            now=now_utc,
        )
        in_offpeak = self.llm_gateway.is_in_offpeak_window(now_local=now_local)
        jobs = self.state_store.list_schedulable_batch_jobs(include_offpeak=in_offpeak)
        conc_limit = self.effective_concurrency()
        dispatched = 0

        async with self._worker_lock:
            done_tasks = [t for t in self._active_workers if t.done()]
            for dt in done_tasks:
                self._active_workers.discard(dt)
            avail = conc_limit - len(self._active_workers)
            if max_dispatches is not None:
                avail = min(avail, max(0, int(max_dispatches)))
            if avail <= 0:
                return 0

            for job in jobs:
                if avail <= 0:
                    break
                if job.status == "WAITING_OFFPEAK":
                    if not in_offpeak:
                        continue
                    job = self.state_store.update_batch_job(
                        job.batch_id,
                        status="RUNNING",
                        started_at_iso=job.started_at_iso or _ensure_utc(now_utc).isoformat(),
                        now=now_utc,
                    )
                if job.cancel_requested or job.status == "PENDING_BUDGET":
                    continue

                budget_cap = self._effective_batch_budget(job)
                if budget_cap > Decimal("0.0000") and _quant_cost(job.platform_cost_rmb) >= budget_cap:
                    if job.pending_rows > 0:
                        prev_st = str(job.status or "")
                        bud_job = self.state_store.recompute_batch_job_aggregates(
                            job.batch_id,
                            force_status="PENDING_BUDGET",
                            now=now_utc,
                        )
                        self._notify_batch_status_best_effort(bud_job, prev_status=prev_st, now=now_utc)
                    continue

                while avail > 0:
                    claimed = self.state_store.claim_next_pending_batch_item(job.batch_id, now=now_utc)
                    if claimed is None:
                        break
                    auto_chain = max_dispatches is None

                    async def _worker(cur_job: BatchJobModel = job, cur_item: BatchItemModel = claimed) -> None:
                        try:
                            await self._run_batch_item_task(
                                job=cur_job,
                                item=cur_item,
                                park_on_l3=True,
                                now_local=now_local,
                                now_utc=now_utc,
                            )
                        finally:
                            async with self._worker_lock:
                                cur = asyncio.current_task()
                                if cur is not None:
                                    self._active_workers.discard(cur)
                            if auto_chain and not self._stopping:
                                with suppress(RuntimeError):
                                    loop = asyncio.get_running_loop()
                                    ct = loop.create_task(self.tick(now_local=now_local, now_utc=now_utc))
                                    self._pending_chain_tasks.add(ct)
                                    ct.add_done_callback(self._pending_chain_tasks.discard)

                    t = asyncio.create_task(_worker(), name=f"batch-worker-{claimed.item_id}")
                    self._active_workers.add(t)
                    avail -= 1
                    dispatched += 1

        return dispatched

    async def drain_active_workers(self) -> None:
        """等待当前全部活跃 worker 及链式调度协程结束（供测试确定性收集结果）。"""
        running_loop = asyncio.get_running_loop()
        while True:
            async with self._worker_lock:
                pending = [t for t in self._active_workers if not t.done() and t.get_loop() is running_loop]
                chains = [t for t in self._pending_chain_tasks if not t.done() and t.get_loop() is running_loop]
            all_wait = [*pending, *chains]
            if not all_wait:
                break
            await asyncio.gather(*all_wait, return_exceptions=True)

    async def start(self) -> None:
        if self._scheduler_task is not None and not self._scheduler_task.done():
            return
        self._stopping = False

        async def _loop() -> None:
            while not self._stopping:
                try:
                    await self.tick()
                except Exception as exc:
                    _LOGGER.warning("Batch scheduler tick failed: %s", exc)
                await asyncio.sleep(float(self.settings.batch_offpeak_poll_interval_sec))

        self._scheduler_task = asyncio.create_task(_loop(), name="backend-batch-scheduler")

    async def stop(self) -> None:
        self._stopping = True
        if self._scheduler_task is not None:
            self._scheduler_task.cancel()
            with suppress(asyncio.CancelledError):
                await self._scheduler_task
            self._scheduler_task = None
        async with self._worker_lock:
            workers = list(self._active_workers)
        for w in workers:
            w.cancel()
            with suppress(asyncio.CancelledError):
                await w
        async with self._worker_lock:
            self._active_workers.clear()
            self._replaying_item_ids.clear()
