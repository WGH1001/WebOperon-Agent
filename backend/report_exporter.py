# -*- coding: utf-8 -*-
"""W13 · 合规审计报告只读导出器（HTML 主产物 + Chromium PDF 派生 + 确定性安全 ZIP 归档，零新依赖）。"""
from __future__ import annotations

import asyncio
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
import html
import io
import json
from pathlib import Path
import re
from typing import Any, Mapping, Protocol, Sequence
import zipfile

from backend.auth_store import AuthStore
from backend.models import AuthenticatedUser, ExportFormat
from backend.rbac import assert_owner_or_admin
from backend.state_store import (
    BackendApprovalModel,
    BackendStateStore,
    BackendTaskModel,
    BatchItemModel,
    BatchJobModel,
    TenantAuditGateway,
    TenantIsolationViolationError,
)
from core.audit_frame_store import AuditFrameStore
from core.audit_models import AuditEventKind, FrameRetentionStatus, FrameStatusKind
from core.browser_pool import resolve_chromium_executable
from core.credential_vault import CredentialVault
from core.privacy_sanitizer import SecretLeakBlockedError, sanitize_text
from core.settings import AppSettings

_FIXED_ZIP_DATE_TIME = (2026, 1, 1, 0, 0, 0)
_SAFE_ARCNAME_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
_SAFE_FRAME_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HOST_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\s\"'<>|*?]+|/(?:app|Users|home|var|tmp|mnt|etc|opt|srv|root|data)/[^\s\"'<>]+)"
)
_IGNORED_PDF_SCHEMES = ("about:", "data:")


class PdfRendererUnavailableError(RuntimeError):
    """独立 Chromium PDF 渲染不可用或超时时抛出（禁止占用业务浏览器池或静默降级）。"""


class AuditFrameTamperedError(RuntimeError):
    """磁盘审计帧 SHA-256 校验失败（疑似被篡改），拒绝作为合规附件打包导出。"""


class PdfRenderer(Protocol):
    """PDF 渲染协议（生产使用独立短生命周期 Chromium context，测试可注入 Fake）。"""

    async def render_html_to_pdf(self, html_content: str, *, title: str = "") -> bytes: ...


class ChromiumPdfRenderer:
    """严格与 AsyncBrowserPool 席位隔离的独立 Chromium PDF 渲染器。"""

    def __init__(self, settings: AppSettings) -> None:
        self._settings = settings
        self._semaphore = asyncio.Semaphore(max(1, int(settings.export_pdf_max_concurrency)))

    async def render_html_to_pdf(self, html_content: str, *, title: str = "") -> bytes:
        del title
        timeout_sec = float(max(10, int(self._settings.export_pdf_timeout_sec)))
        async with self._semaphore:
            try:
                return await asyncio.wait_for(self._render_once(html_content), timeout=timeout_sec)
            except PdfRendererUnavailableError:
                raise
            except asyncio.TimeoutError as exc:
                raise PdfRendererUnavailableError(f"Chromium PDF 渲染超时 ({timeout_sec}s)") from exc
            except Exception as exc:
                raise PdfRendererUnavailableError(f"Chromium PDF 渲染不可用: {exc}") from exc

    async def _render_once(self, html_content: str) -> bytes:
        try:
            from playwright.async_api import async_playwright
        except Exception as exc:
            raise PdfRendererUnavailableError(f"未安装或无法加载 Playwright: {exc}") from exc

        pw: Any = None
        browser: Any = None
        context: Any = None
        try:
            pw = await async_playwright().start()
            ws = (self._settings.browser_ws_endpoint or "").strip()
            if ws:
                if ws.startswith("http://") or ws.startswith("https://") or "/devtools/browser/" in ws:
                    browser = await pw.chromium.connect_over_cdp(ws)
                else:
                    browser = await pw.chromium.connect(ws)
            else:
                launch_kwargs: dict[str, Any] = {
                    "headless": True,
                    "args": ["--no-sandbox", "--disable-dev-shm-usage"],
                }
                default_exe = Path(pw.chromium.executable_path)
                if self._settings.browser_executable_path:
                    custom = resolve_chromium_executable(self._settings.browser_executable_path)
                    if custom:
                        launch_kwargs["executable_path"] = custom
                elif not default_exe.is_file():
                    fallback = resolve_chromium_executable("")
                    if fallback:
                        launch_kwargs["executable_path"] = fallback
                browser = await pw.chromium.launch(**launch_kwargs)

            context = await browser.new_context(
                viewport={"width": 1240, "height": 1754},
                locale="zh-CN",
                timezone_id="Asia/Shanghai",
                java_script_enabled=False,
            )

            async def _allow_local_content_only(route: Any) -> None:
                url = str(route.request.url or "")
                if url.startswith(_IGNORED_PDF_SCHEMES):
                    await route.continue_()
                    return
                await route.abort("blockedbyclient")

            await context.route("**/*", _allow_local_content_only)
            page = await context.new_page()
            await page.set_content(html_content, wait_until="load")
            pdf_bytes: bytes = await page.pdf(
                format="A4",
                print_background=True,
                margin={"top": "14mm", "right": "12mm", "bottom": "14mm", "left": "12mm"},
            )
            if not pdf_bytes or not pdf_bytes.startswith(b"%PDF-"):
                raise PdfRendererUnavailableError("Chromium 未输出合法 PDF 字节流")
            return pdf_bytes
        finally:
            if context is not None:
                with suppress(Exception):
                    await context.close()
            if browser is not None:
                with suppress(Exception):
                    await browser.close()
            if pw is not None:
                with suppress(Exception):
                    await pw.stop()


def is_synthetic_audit_task_id(task_id: str) -> bool:
    """识别非真实执行任务 ID（如配置变更、脚本治理、批量元事件、探针等），禁止入任务导出。"""
    clean = str(task_id or "").strip()
    if not clean:
        return True
    return clean.startswith(("model_config:", "script-gov:", "script:", "batch:", "admin-")) or (
        clean == "cross-tenant-probe"
    )


def _strip_host_paths(text: str) -> str:
    return _HOST_PATH_RE.sub("[HOST_PATH_REDACTED]", text)


def _scrub_export_text(raw: Any, forbidden_secrets: Sequence[str]) -> str:
    txt = _strip_host_paths(str(raw if raw is not None else ""))
    if not txt:
        return ""
    masked, _ = sanitize_text(txt, forbidden_secrets=forbidden_secrets)
    return masked


def _esc(raw: Any, forbidden_secrets: Sequence[str]) -> str:
    return html.escape(_scrub_export_text(raw, forbidden_secrets), quote=True)


def _load_json_obj(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _validate_arcname(arcname: str) -> str:
    clean = str(arcname or "").strip()
    if (
        not clean
        or ".." in clean.split("/")
        or clean.startswith("/")
        or "\\" in clean
        or ":" in clean
        or not _SAFE_ARCNAME_RE.match(clean)
    ):
        raise ValueError(f"非法 ZIP 条目相对路径: {arcname!r}")
    return clean


@dataclass(frozen=True)
class ExportArtifact:
    content: bytes
    media_type: str
    filename: str


class AuditReportExporter:
    """单任务与整批合规审计报告装配与多格式导出器（HTML/PDF/ZIP）。"""

    def __init__(
        self,
        *,
        settings: AppSettings,
        auth_store: AuthStore,
        state_store: BackendStateStore,
        audit_gateway: TenantAuditGateway,
        frame_store: AuditFrameStore,
        vault: CredentialVault,
        pdf_renderer: PdfRenderer | None = None,
    ) -> None:
        self.settings = settings
        self.auth_store = auth_store
        self.state_store = state_store
        self.audit_gateway = audit_gateway
        self.frame_store = frame_store
        self.vault = vault
        self.pdf_renderer: PdfRenderer = pdf_renderer or ChromiumPdfRenderer(settings)

    def _collect_forbidden_secrets(
        self,
        *,
        tenant_id: str,
        credential_ids: Sequence[str | None],
        user_ids: Sequence[str | None] = (),
    ) -> tuple[str, ...]:
        secrets_out: list[str] = []
        for cid in credential_ids:
            if cid:
                with suppress(Exception):
                    secrets_out.extend(self.vault.get_forbidden_secrets(cid))
        with suppress(Exception):
            byok_key = self.auth_store.decrypt_tenant_model_api_key(tenant_id)
            if byok_key:
                secrets_out.append(byok_key)
        seen_uids: set[str] = set()
        for uid in user_ids:
            clean_uid = str(uid or "").strip()
            if not clean_uid or clean_uid in seen_uids:
                continue
            seen_uids.add(clean_uid)
            with suppress(Exception):
                user_byok_key = self.auth_store.decrypt_user_model_api_key(tenant_id, clean_uid)
                if user_byok_key:
                    secrets_out.append(user_byok_key)
        return tuple(dict.fromkeys(str(s) for s in secrets_out if s))

    def _assert_task_export_authorized(
        self,
        *,
        user: AuthenticatedUser,
        task_row: BackendTaskModel,
    ) -> None:
        if task_row.tenant_id != user.tenant_id:
            raise TenantIsolationViolationError(f"跨租户越权导出任务审计报告 {task_row.task_id!r}")
        if user.role == "ADMIN":
            return
        if task_row.initiator_id == user.user_id:
            return
        batch_job = self.state_store.find_batch_job_for_task(task_row.task_id, tenant_id=user.tenant_id)
        if batch_job is not None and batch_job.created_by == user.user_id:
            return
        # W13.4：越权导出与归属越权同级，拒绝前写 SECURITY_ALERT 再 403
        assert_owner_or_admin(user, task_row.initiator_id, resource_label="任务审计报告导出", resource_id=task_row.task_id)
        raise PermissionError("仅 ADMIN 或任务/所属批次创建者本人可导出该任务审计报告")

    def _assert_batch_export_authorized(
        self,
        *,
        user: AuthenticatedUser,
        job: BatchJobModel,
    ) -> None:
        if job.tenant_id != user.tenant_id:
            raise TenantIsolationViolationError(f"跨租户越权导出批量审计报告 {job.batch_id!r}")
        if user.role == "ADMIN" or job.created_by == user.user_id:
            return
        assert_owner_or_admin(user, job.created_by, resource_label="批量审计报告导出", resource_id=job.batch_id)
        raise PermissionError("仅 ADMIN 或批次创建者本人可导出该批量审计报告")

    @staticmethod
    def _project_chain_verification(
        *,
        user: AuthenticatedUser,
        valid: bool,
        first_broken_seq: int | None,
        reason: str,
    ) -> dict[str, Any]:
        if user.role == "ADMIN":
            return {
                "valid": bool(valid),
                "first_broken_seq": first_broken_seq,
                "reason": reason,
            }
        # 非 ADMIN 仅暴露 {valid: bool}，严禁透传断链 seq 或 reason
        return {"valid": bool(valid)}

    def _build_zip_bytes(self, entries: Sequence[tuple[str, bytes]]) -> bytes:
        buf = io.BytesIO()
        sorted_entries = sorted(entries, key=lambda pair: _validate_arcname(pair[0]))
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for raw_name, raw_data in sorted_entries:
                arcname = _validate_arcname(raw_name)
                zinfo = zipfile.ZipInfo(filename=arcname, date_time=_FIXED_ZIP_DATE_TIME)
                zinfo.compress_type = zipfile.ZIP_DEFLATED
                zinfo.external_attr = 0o644 << 16
                zf.writestr(zinfo, raw_data)
        return buf.getvalue()

    def _render_comparisons_rows_html(
        self,
        approvals: Sequence[BackendApprovalModel],
        receipt: Mapping[str, Any],
        *,
        forbidden: Sequence[str],
    ) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for apr in approvals:
            rec = _load_json_obj(apr.reconciliation_json)
            comps = rec.get("comparisons")
            if isinstance(comps, list):
                for c in comps:
                    if not isinstance(c, dict):
                        continue
                    rows.append(
                        {
                            "source": f"L3 审批 {apr.approval_id}",
                            "field_key": _scrub_export_text(c.get("field_key", ""), forbidden),
                            "label": _scrub_export_text(c.get("label", ""), forbidden),
                            "kind": _scrub_export_text(c.get("kind", "text"), forbidden),
                            "expected_value": _scrub_export_text(c.get("expected_value", ""), forbidden),
                            "actual_value": _scrub_export_text(c.get("actual_value", ""), forbidden),
                            "matched": bool(c.get("matched", False)),
                            "diff_yuan": _scrub_export_text(c.get("diff_yuan", ""), forbidden) if c.get("diff_yuan") is not None else "-",
                        }
                    )
        if not rows and isinstance(receipt.get("comparisons"), list):
            for c in receipt["comparisons"]:
                if not isinstance(c, dict):
                    continue
                rows.append(
                    {
                        "source": "执行回执",
                        "field_key": _scrub_export_text(c.get("field_key", ""), forbidden),
                        "label": _scrub_export_text(c.get("label", ""), forbidden),
                        "kind": _scrub_export_text(c.get("kind", "text"), forbidden),
                        "expected_value": _scrub_export_text(c.get("expected_value", ""), forbidden),
                        "actual_value": _scrub_export_text(c.get("actual_value", ""), forbidden),
                        "matched": bool(c.get("matched", False)),
                        "diff_yuan": _scrub_export_text(c.get("diff_yuan", ""), forbidden) if c.get("diff_yuan") is not None else "-",
                    }
                )
        return rows

    def _render_html_shell(self, *, title: str, body_html: str, forbidden: Sequence[str]) -> str:
        safe_title = _esc(title, forbidden)
        doc = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<title>{safe_title}</title>
<style>
  @page {{ size: A4; margin: 14mm 12mm; }}
  body {{
    font-family: 'Noto Sans CJK SC', 'Microsoft YaHei', 'PingFang SC', 'Segoe UI', sans-serif;
    color: #0f172a;
    background: #ffffff;
    font-size: 12px;
    line-height: 1.55;
    margin: 0;
    padding: 18px 22px;
  }}
  h1 {{ font-size: 18px; margin: 0 0 6px; color: #0f172a; }}
  h2 {{ font-size: 14px; margin: 18px 0 8px; padding-bottom: 4px; border-bottom: 1px solid #cbd5e1; color: #1e293b; }}
  .subtitle {{ color: #475569; font-size: 11px; margin-bottom: 14px; }}
  .disclaimer {{
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-left: 3px solid #0284c7;
    padding: 8px 10px;
    margin: 10px 0;
    font-size: 11px;
    color: #334155;
  }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 6px; margin-bottom: 12px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 5px 7px; text-align: left; vertical-align: top; word-break: break-word; }}
  th {{ background: #f1f5f9; font-weight: 600; color: #1e293b; }}
  code, .mono {{ font-family: 'Consolas', 'Liberation Mono', monospace; font-size: 11px; }}
  .badge-ok {{ color: #166534; font-weight: 600; }}
  .badge-warn {{ color: #b45309; font-weight: 600; }}
  .badge-danger {{ color: #b91c1c; font-weight: 600; }}
</style>
</head>
<body>
{body_html}
</body>
</html>
"""
        sanitized, _ = sanitize_text(doc, forbidden_secrets=forbidden)
        return _strip_host_paths(sanitized)

    async def export_task_report(
        self,
        *,
        task_id: str,
        fmt: ExportFormat,
        user: AuthenticatedUser,
        now: datetime | None = None,
    ) -> ExportArtifact:
        clean_tid = str(task_id or "").strip()
        if is_synthetic_audit_task_id(clean_tid):
            raise KeyError(f"Synthetic audit task_id {clean_tid!r} cannot be exported")

        task_row = self.state_store.get_task_for_tenant(clean_tid, tenant_id=user.tenant_id)
        self._assert_task_export_authorized(user=user, task_row=task_row)

        bundle = self.audit_gateway.get_tenant_task_audit_bundle(
            tenant_id=user.tenant_id,
            task_id=clean_tid,
            frame_store=self.frame_store,
        )
        ledger = self.state_store.get_task_cost_ledger(clean_tid)
        approvals = self.state_store.list_approvals_for_task(clean_tid, tenant_id=user.tenant_id)
        batch_item = self.state_store.find_batch_item_by_task_id(clean_tid)
        batch_job = (
            self.state_store.get_batch_job_for_tenant(batch_item.batch_id, tenant_id=user.tenant_id)
            if batch_item is not None
            else None
        )
        forbidden = self._collect_forbidden_secrets(
            tenant_id=user.tenant_id,
            credential_ids=(task_row.credential_id, batch_job.credential_id if batch_job else None),
            user_ids=(task_row.initiator_id, batch_job.created_by if batch_job else None),
        )

        receipt = _load_json_obj(task_row.receipt_summary_json)
        plat_cost = str(task_row.total_cost_rmb or "0.0000")
        t_status = ledger.tenant_cost_status if ledger is not None else "UNKNOWN"
        t_cost = ledger.tenant_cost_rmb if (ledger is not None and t_status == "MEASURED") else None
        t_source = "SELF_REPORTED" if (t_status == "MEASURED" and t_cost is not None) else None

        chain_proj = self._project_chain_verification(
            user=user,
            valid=bundle.chain_verification.valid,
            first_broken_seq=bundle.chain_verification.first_broken_seq,
            reason=bundle.chain_verification.reason,
        )
        comparisons = self._render_comparisons_rows_html(approvals, receipt, forbidden=forbidden)

        # 检查并收集 ON_DISK 帧（ZIP 导出或状态核验前先核对 TAMPERED）
        frame_rows_manifest: list[dict[str, Any]] = []
        frame_zip_blobs: list[tuple[str, bytes]] = []
        for fs in bundle.frame_statuses:
            if fs.status == FrameStatusKind.TAMPERED:
                self.audit_gateway.append_tenant_event(
                    tenant_id=user.tenant_id,
                    task_id=clean_tid,
                    actor_role=user.role,
                    actor_id=user.user_id,
                    event_kind=AuditEventKind.SECURITY_ALERT,
                    payload={"reason": "AUDIT_FRAME_TAMPERED", "frame_id": fs.frame_id},
                    forbidden_secrets=forbidden,
                    created_at=now,
                )
                raise AuditFrameTamperedError(f"审计帧 {fs.frame_id!r} 实盘 SHA-256 校验失败，阻断合规导出")

            safe_fid = _SAFE_FRAME_ID_RE.sub("_", fs.frame_id) or "frame"
            suffix = Path(fs.frame_rel_path).suffix.lower() or ".webp"
            if suffix not in (".webp", ".jpeg", ".jpg", ".png"):
                suffix = ".webp"
            arc_path = f"frames/{safe_fid}{suffix}"

            if fmt == "zip" and fs.status == FrameStatusKind.ON_DISK:
                disk_path, resolved_status = self.audit_gateway.resolve_frame_path_for_tenant(
                    tenant_id=user.tenant_id,
                    task_id=clean_tid,
                    frame_id=fs.frame_id,
                    frame_store=self.frame_store,
                )
                if resolved_status == FrameStatusKind.TAMPERED:
                    raise AuditFrameTamperedError(f"审计帧 {fs.frame_id!r} 盘上内容被篡改")
                if resolved_status == FrameStatusKind.ON_DISK and disk_path.is_file():
                    frame_zip_blobs.append((arc_path, disk_path.read_bytes()))

            frame_rows_manifest.append(
                {
                    "frame_id": fs.frame_id,
                    "frame_rel_path": _scrub_export_text(fs.frame_rel_path, forbidden),
                    "recorded_sha256": fs.recorded_sha256,
                    "actual_sha256": fs.actual_sha256 or "",
                    "status": fs.status.value,
                    "reclaim_reason": fs.reclaim_reason.value if fs.reclaim_reason else None,
                    "reclaimed_at": fs.reclaimed_at,
                    "zip_entry": arc_path if fs.status == FrameStatusKind.ON_DISK else None,
                }
            )

        # 装配 7 类最低信息集 HTML
        meta_rows = [
            ("任务 ID (task_id)", task_row.task_id),
            ("租户 ID (tenant_id)", task_row.tenant_id),
            ("发起人 / 角色", f"{task_row.initiator_id} ({task_row.initiator_role})"),
            ("执行模式 / 档位", f"{'批量子任务' if batch_job else '单任务'} / {task_row.tier}"),
            ("来源表格编码", batch_job.source_encoding if batch_job else "-"),
            ("任务状态", task_row.status),
            ("创建 / 更新时间", f"{task_row.created_at_iso} / {task_row.updated_at_iso}"),
            ("平台实付成本 (platform_cost_rmb)", f"¥{plat_cost}"),
            (
                "租户自填估算成本 (tenant_cost_rmb)",
                f"¥{t_cost} ({t_source})" if t_cost is not None else f"{t_status}（未计量/未知）",
            ),
        ]
        meta_tr = "".join(
            f"<tr><th>{_esc(k, forbidden)}</th><td class='mono'>{_esc(v, forbidden)}</td></tr>"
            for k, v in meta_rows
        )

        tl_tr = "".join(
            f"<tr>"
            f"<td class='mono'>#{e.seq}</td>"
            f"<td class='mono'>{_esc(e.created_at_ts.isoformat() if e.created_at_ts else e.created_at, forbidden)}</td>"
            f"<td class='mono'>{_esc(e.event_kind.value, forbidden)}</td>"
            f"<td class='mono'>{_esc(f'{e.actor_role}/{e.actor_id}', forbidden)}</td>"
            f"<td class='mono'>{_esc(e.payload_json, forbidden)}</td>"
            f"<td class='mono'>{_esc(e.entry_hash[:16], forbidden)}</td>"
            f"</tr>"
            for e in bundle.entries
        ) or "<tr><td colspan='6'>暂无审计事件</td></tr>"

        comp_tr = "".join(
            f"<tr>"
            f"<td>{_esc(c['source'], forbidden)}</td>"
            f"<td class='mono'>{_esc(c['field_key'], forbidden)}</td>"
            f"<td>{_esc(c['label'], forbidden)}</td>"
            f"<td class='mono'>{_esc(c['expected_value'], forbidden)}</td>"
            f"<td class='mono'>{_esc(c['actual_value'], forbidden)}</td>"
            f"<td class='mono'>{_esc(c['diff_yuan'], forbidden)}</td>"
            f"<td class='{'badge-ok' if c['matched'] else 'badge-danger'}'>{'一致' if c['matched'] else '不一致'}</td>"
            f"</tr>"
            for c in comparisons
        ) or "<tr><td colspan='7'>无对账字段记录</td></tr>"

        apr_tr = "".join(
            f"<tr>"
            f"<td class='mono'>{_esc(a.approval_id, forbidden)}</td>"
            f"<td>{'是' if a.dual_review_required else '否'}</td>"
            f"<td class='mono'>{_esc(a.first_approver_id or '-', forbidden)} / {_esc(a.second_approver_id or '-', forbidden)}</td>"
            f"<td class='mono'>{_esc(a.status, forbidden)}</td>"
            f"<td>{_esc((a.first_comment or '') + (' | ' + a.second_comment if a.second_comment else ''), forbidden) or '-'}</td>"
            f"<td class='mono'>{_esc(a.first_signed_at_iso or '-', forbidden)} / {_esc(a.second_signed_at_iso or '-', forbidden)}</td>"
            f"<td class='mono'>{_esc(a.reissued_from or (batch_item.parked_approval_id if batch_item and batch_item.parked_approval_id != a.approval_id else '-'), forbidden)}</td>"
            f"</tr>"
            for a in approvals
        ) or "<tr><td colspan='7'>无 L3 审批记录</td></tr>"

        frm_tr = "".join(
            f"<tr>"
            f"<td class='mono'>{_esc(fr['frame_id'], forbidden)}</td>"
            f"<td class='mono'>{_esc(fr['frame_rel_path'], forbidden)}</td>"
            f"<td class='mono'>{_esc(fr['recorded_sha256'], forbidden)}</td>"
            f"<td class='mono'>{_esc(fr['actual_sha256'] or '-', forbidden)}</td>"
            f"<td class='mono'>{_esc(fr['status'], forbidden)}</td>"
            f"</tr>"
            for fr in frame_rows_manifest
        ) or "<tr><td colspan='5'>无脱敏帧记录</td></tr>"

        if user.role == "ADMIN":
            chain_html = (
                f"<p class='mono'>valid={chain_proj['valid']} | "
                f"first_broken_seq={_esc(chain_proj['first_broken_seq'], forbidden)} | "
                f"reason={_esc(chain_proj['reason'], forbidden)}</p>"
            )
        else:
            chain_html = f"<p class='mono'>valid={chain_proj['valid']}</p>"

        safe_receipt = _scrub_export_text(json.dumps(receipt, ensure_ascii=False, sort_keys=True), forbidden)

        body = f"""
<h1>行者 · WebOperon 合规审计报告（单任务）</h1>
<div class="subtitle">生成时间 (UTC): {_esc((now or datetime.now(UTC)).astimezone(UTC).isoformat(), forbidden)} | 导出主体: {_esc(f'{user.role}/{user.user_id}', forbidden)}</div>
<div class="disclaimer">
  成本口径声明：<strong>platform_cost_rmb</strong> 为平台内置模型实付核算（Decimal 0.0001）；<strong>tenant_cost_rmb</strong> 为租户自填单价估算（tenant_cost_source={_esc(t_source or 'null', forbidden)}），仅供内部成本参考，不作为对账或结算依据。
</div>

<h2>① 任务元数据与双列成本</h2>
<table><tbody>{meta_tr}</tbody></table>

<h2>② 审计时间轴全量事件</h2>
<table>
  <thead><tr><th>Seq</th><th>时间</th><th>事件类型</th><th>主体</th><th>脱敏载荷</th><th>Entry Hash</th></tr></thead>
  <tbody>{tl_tr}</tbody>
</table>

<h2>③ Decimal 逐字段反读对账表</h2>
<table>
  <thead><tr><th>来源</th><th>键</th><th>标签</th><th>期望值</th><th>页面反读值</th><th>差值</th><th>结论</th></tr></thead>
  <tbody>{comp_tr}</tbody>
</table>

<h2>④ L3 高危审批与停靠重签历史</h2>
<table>
  <thead><tr><th>审批单号</th><th>双人会签</th><th>一审 / 二审</th><th>状态</th><th>意见</th><th>签署时间</th><th>前序停靠/重签源</th></tr></thead>
  <tbody>{apr_tr}</tbody>
</table>

<h2>⑤ 脱敏截图帧清单</h2>
<table>
  <thead><tr><th>Frame ID</th><th>相对路径</th><th>记录 SHA-256</th><th>实盘 SHA-256</th><th>状态</th></tr></thead>
  <tbody>{frm_tr}</tbody>
</table>

<h2>⑥ 哈希链校验结论</h2>
{chain_html}

<h2>⑦ 执行回执摘要</h2>
<pre class="mono">{html.escape(safe_receipt, quote=True)}</pre>
"""
        html_str = self._render_html_shell(title=f"WebOperon 合规审计报告 - {clean_tid}", body_html=body, forbidden=forbidden)
        html_bytes = html_str.encode("utf-8")

        out_bytes: bytes
        media_type: str
        ext: str
        if fmt == "html":
            out_bytes = html_bytes
            media_type = "text/html; charset=utf-8"
            ext = "html"
        elif fmt == "pdf":
            out_bytes = await self.pdf_renderer.render_html_to_pdf(
                html_str,
                title=f"audit-task-{clean_tid}",
            )
            media_type = "application/pdf"
            ext = "pdf"
        elif fmt == "zip":
            pdf_bytes = await self.pdf_renderer.render_html_to_pdf(
                html_str,
                title=f"audit-task-{clean_tid}",
            )
            manifest = {
                "export_scope": "task",
                "task_id": clean_tid,
                "tenant_id": user.tenant_id,
                "batch_id": batch_job.batch_id if batch_job else None,
                "platform_cost_rmb": plat_cost,
                "tenant_cost_rmb": t_cost,
                "tenant_cost_status": t_status,
                "tenant_cost_source": t_source,
                "cost_disclaimer": "租户自填单价估算，仅供内部参考，不作为对账或结算依据",
                "chain_verification": chain_proj,
                "frames": frame_rows_manifest,
                "receipt_summary": json.loads(safe_receipt) if safe_receipt else {},
            }
            manifest_str = _scrub_export_text(
                json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True),
                forbidden,
            )
            zip_entries: list[tuple[str, bytes]] = [
                ("manifest.json", manifest_str.encode("utf-8")),
                ("report.html", html_bytes),
                ("report.pdf", pdf_bytes),
                *frame_zip_blobs,
            ]
            out_bytes = self._build_zip_bytes(zip_entries)
            media_type = "application/zip"
            ext = "zip"
        else:
            raise ValueError(f"不支持的导出格式: {fmt!r}")

        self.audit_gateway.append_tenant_event(
            tenant_id=user.tenant_id,
            task_id=clean_tid,
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=AuditEventKind.ACTION_EXECUTED,
            payload={
                "export_event": "AUDIT_REPORT_EXPORTED",
                "export_scope": "task",
                "export_format": fmt,
                "entries_count": len(bundle.entries),
                "frames_count": len(frame_rows_manifest),
            },
            forbidden_secrets=forbidden,
            created_at=now,
        )
        safe_tid = _SAFE_FRAME_ID_RE.sub("_", clean_tid) or "task"
        return ExportArtifact(
            content=out_bytes,
            media_type=media_type,
            filename=f"audit_{safe_tid}.{ext}",
        )

    async def export_batch_report(
        self,
        *,
        batch_id: str,
        fmt: ExportFormat,
        user: AuthenticatedUser,
        now: datetime | None = None,
    ) -> ExportArtifact:
        job = self.state_store.get_batch_job_for_tenant(batch_id, tenant_id=user.tenant_id)
        self._assert_batch_export_authorized(user=user, job=job)
        items = self.state_store.list_all_batch_items(batch_id, tenant_id=user.tenant_id)
        item_user_ids: list[str | None] = [job.created_by]
        for it in items:
            if it.task_id:
                with suppress(Exception):
                    t_item = self.state_store.get_task_for_tenant(it.task_id, tenant_id=user.tenant_id)
                    item_user_ids.append(t_item.initiator_id)
        forbidden = self._collect_forbidden_secrets(
            tenant_id=user.tenant_id,
            credential_ids=(job.credential_id,),
            user_ids=item_user_ids,
        )

        plat_cost = str(job.platform_cost_rmb or "0.0000")
        t_status = job.tenant_cost_status or "UNKNOWN"
        t_cost = job.tenant_cost_rmb if t_status == "MEASURED" else None
        t_source = "SELF_REPORTED" if (t_status == "MEASURED" and t_cost is not None) else None

        # 汇总批次自身治理事件及各行任务审计事件、审批、帧与对账记录
        all_entries = []
        batch_gov_entries, _, _ = self.audit_gateway.list_tenant_audit_entries(
            tenant_id=user.tenant_id,
            task_id=f"batch:{batch_id}",
            limit=100,
        )
        all_entries.extend(batch_gov_entries)

        all_approvals: list[BackendApprovalModel] = []
        all_comparisons: list[dict[str, Any]] = []
        all_frame_manifests: list[dict[str, Any]] = []
        frame_zip_blobs: list[tuple[str, bytes]] = []
        seen_frame_arc: set[str] = set()
        task_receipts: list[dict[str, Any]] = []

        for it in items:
            if not it.task_id:
                continue
            tid = it.task_id
            with suppress(KeyError):
                bundle = self.audit_gateway.get_tenant_task_audit_bundle(
                    tenant_id=user.tenant_id,
                    task_id=tid,
                    frame_store=self.frame_store,
                )
                all_entries.extend(bundle.entries)
                for fs in bundle.frame_statuses:
                    if fs.status == FrameStatusKind.TAMPERED:
                        self.audit_gateway.append_tenant_event(
                            tenant_id=user.tenant_id,
                            task_id=tid,
                            actor_role=user.role,
                            actor_id=user.user_id,
                            event_kind=AuditEventKind.SECURITY_ALERT,
                            payload={"reason": "AUDIT_FRAME_TAMPERED", "frame_id": fs.frame_id, "batch_id": batch_id},
                            forbidden_secrets=forbidden,
                            created_at=now,
                        )
                        raise AuditFrameTamperedError(f"审计帧 {fs.frame_id!r} 实盘 SHA-256 校验失败，阻断批量导出")
                    safe_fid = _SAFE_FRAME_ID_RE.sub("_", fs.frame_id) or "frame"
                    suffix = Path(fs.frame_rel_path).suffix.lower() or ".webp"
                    if suffix not in (".webp", ".jpeg", ".jpg", ".png"):
                        suffix = ".webp"
                    arc_path = f"frames/{safe_fid}{suffix}"
                    if fmt == "zip" and fs.status == FrameStatusKind.ON_DISK and arc_path not in seen_frame_arc:
                        disk_path, resolved_status = self.audit_gateway.resolve_frame_path_for_tenant(
                            tenant_id=user.tenant_id,
                            task_id=tid,
                            frame_id=fs.frame_id,
                            frame_store=self.frame_store,
                        )
                        if resolved_status == FrameStatusKind.ON_DISK and disk_path.is_file():
                            seen_frame_arc.add(arc_path)
                            frame_zip_blobs.append((arc_path, disk_path.read_bytes()))
                    all_frame_manifests.append(
                        {
                            "row_index": it.row_index,
                            "task_id": tid,
                            "frame_id": fs.frame_id,
                            "frame_rel_path": _scrub_export_text(fs.frame_rel_path, forbidden),
                            "recorded_sha256": fs.recorded_sha256,
                            "actual_sha256": fs.actual_sha256 or "",
                            "status": fs.status.value,
                        }
                    )

            aprs = self.state_store.list_approvals_for_task(tid, tenant_id=user.tenant_id)
            all_approvals.extend(aprs)
            rec = _load_json_obj(it.receipt_summary_json)
            if rec:
                task_receipts.append({"row_index": it.row_index, "task_id": tid, "receipt": rec})
            all_comparisons.extend(self._render_comparisons_rows_html(aprs, rec, forbidden=forbidden))

        chain_report = self.audit_gateway.chain_store.verify_chain()
        chain_proj = self._project_chain_verification(
            user=user,
            valid=chain_report.valid,
            first_broken_seq=chain_report.first_broken_seq,
            reason=chain_report.reason,
        )
        all_entries.sort(key=lambda e: int(e.seq))

        budget_cap = min(
            Decimal(str(self.settings.batch_max_cost_rmb)),
            Decimal(str(job.max_cost_rmb or self.settings.batch_max_cost_rmb)),
        )
        meta_rows = [
            ("批次 ID (batch_id)", job.batch_id),
            ("租户 ID (tenant_id)", job.tenant_id),
            ("创建人 / 角色", f"{job.created_by} ({job.created_by_role})"),
            ("模式 / 调度", f"{job.execution_mode} / {job.schedule_mode}"),
            ("源文件 / 格式 / 实际识别编码", f"{job.source_filename} / {job.source_file_format} / {job.source_encoding}"),
            ("状态", job.status),
            ("行列统计", f"total={job.total_rows}, completed={job.completed_rows}, failed={job.failed_rows}, suspended={job.suspended_rows}, cancelled={job.cancelled_rows}, expired={job.expired_rows}"),
            ("平台实付成本 / 预算上限", f"¥{plat_cost} / ¥{budget_cap:.4f}"),
            ("租户自填估算成本", f"¥{t_cost} ({t_source})" if t_cost is not None else f"{t_status}（未计量/未知）"),
        ]
        meta_tr = "".join(
            f"<tr><th>{_esc(k, forbidden)}</th><td class='mono'>{_esc(v, forbidden)}</td></tr>"
            for k, v in meta_rows
        )

        # 行状态汇总表（不包含 row_payload_json 原文，防信息泄露）
        items_tr = "".join(
            f"<tr>"
            f"<td class='mono'>#{it.row_index}</td>"
            f"<td class='mono'>{_esc(it.status, forbidden)}</td>"
            f"<td class='mono'>{_esc(it.suspended_kind or '-', forbidden)}</td>"
            f"<td class='mono'>{_esc(it.task_id or '-', forbidden)}</td>"
            f"<td class='mono'>{_esc(it.error_code or '-', forbidden)}</td>"
            f"<td class='mono'>¥{_esc(it.platform_cost_rmb, forbidden)}</td>"
            f"<td class='mono'>{'是' if it.is_offpeak_routed else '否'}</td>"
            f"</tr>"
            for it in items
        )

        tl_tr = "".join(
            f"<tr>"
            f"<td class='mono'>#{e.seq}</td>"
            f"<td class='mono'>{_esc(e.task_id, forbidden)}</td>"
            f"<td class='mono'>{_esc(e.created_at_ts.isoformat() if e.created_at_ts else e.created_at, forbidden)}</td>"
            f"<td class='mono'>{_esc(e.event_kind.value, forbidden)}</td>"
            f"<td class='mono'>{_esc(f'{e.actor_role}/{e.actor_id}', forbidden)}</td>"
            f"<td class='mono'>{_esc(e.entry_hash[:16], forbidden)}</td>"
            f"</tr>"
            for e in all_entries
        ) or "<tr><td colspan='6'>暂无审计事件</td></tr>"

        comp_tr = "".join(
            f"<tr>"
            f"<td>{_esc(c['source'], forbidden)}</td>"
            f"<td class='mono'>{_esc(c['field_key'], forbidden)}</td>"
            f"<td>{_esc(c['label'], forbidden)}</td>"
            f"<td class='mono'>{_esc(c['expected_value'], forbidden)}</td>"
            f"<td class='mono'>{_esc(c['actual_value'], forbidden)}</td>"
            f"<td class='mono'>{_esc(c['diff_yuan'], forbidden)}</td>"
            f"<td class='{'badge-ok' if c['matched'] else 'badge-danger'}'>{'一致' if c['matched'] else '不一致'}</td>"
            f"</tr>"
            for c in all_comparisons
        ) or "<tr><td colspan='7'>无对账字段记录</td></tr>"

        apr_tr = "".join(
            f"<tr>"
            f"<td class='mono'>{_esc(a.approval_id, forbidden)}</td>"
            f"<td class='mono'>{_esc(a.task_id, forbidden)}</td>"
            f"<td class='mono'>{_esc(a.status, forbidden)}</td>"
            f"<td class='mono'>{_esc(a.first_approver_id or '-', forbidden)} / {_esc(a.second_approver_id or '-', forbidden)}</td>"
            f"<td>{_esc(a.first_comment or '-', forbidden)}</td>"
            f"</tr>"
            for a in all_approvals
        ) or "<tr><td colspan='5'>无 L3 审批记录</td></tr>"

        frm_tr = "".join(
            f"<tr>"
            f"<td class='mono'>#{fr['row_index']}</td>"
            f"<td class='mono'>{_esc(fr['frame_id'], forbidden)}</td>"
            f"<td class='mono'>{_esc(fr['recorded_sha256'], forbidden)}</td>"
            f"<td class='mono'>{_esc(fr['actual_sha256'] or '-', forbidden)}</td>"
            f"<td class='mono'>{_esc(fr['status'], forbidden)}</td>"
            f"</tr>"
            for fr in all_frame_manifests
        ) or "<tr><td colspan='5'>无脱敏帧记录</td></tr>"

        if user.role == "ADMIN":
            chain_html = (
                f"<p class='mono'>valid={chain_proj['valid']} | "
                f"first_broken_seq={_esc(chain_proj['first_broken_seq'], forbidden)} | "
                f"reason={_esc(chain_proj['reason'], forbidden)}</p>"
            )
        else:
            chain_html = f"<p class='mono'>valid={chain_proj['valid']}</p>"

        safe_receipts = _scrub_export_text(
            json.dumps(task_receipts, ensure_ascii=False, sort_keys=True),
            forbidden,
        )

        body = f"""
<h1>行者 · WebOperon 合规审计报告（整批）</h1>
<div class="subtitle">生成时间 (UTC): {_esc((now or datetime.now(UTC)).astimezone(UTC).isoformat(), forbidden)} | 导出主体: {_esc(f'{user.role}/{user.user_id}', forbidden)}</div>
<div class="disclaimer">
  成本口径声明：<strong>platform_cost_rmb</strong> 为平台实付；<strong>tenant_cost_rmb</strong> 为租户自填单价估算（仅供内部参考，不作为对账或结算依据）。行级原始输入参数不写入合规导出正文。
</div>

<h2>① 批次元数据与预算成本汇总</h2>
<table><tbody>{meta_tr}</tbody></table>

<h2>①-B 逐行执行状态与成本摘要</h2>
<table>
  <thead><tr><th>行号</th><th>状态</th><th>停靠/接管</th><th>任务 ID</th><th>错误码</th><th>平台成本</th><th>夜间半价路由</th></tr></thead>
  <tbody>{items_tr}</tbody>
</table>

<h2>② 审计时间轴事件</h2>
<table>
  <thead><tr><th>Seq</th><th>Task ID</th><th>时间</th><th>事件类型</th><th>主体</th><th>Entry Hash</th></tr></thead>
  <tbody>{tl_tr}</tbody>
</table>

<h2>③ Decimal 逐字段反读对账表</h2>
<table>
  <thead><tr><th>来源</th><th>键</th><th>标签</th><th>期望值</th><th>页面反读值</th><th>差值</th><th>结论</th></tr></thead>
  <tbody>{comp_tr}</tbody>
</table>

<h2>④ L3 高危审批记录</h2>
<table>
  <thead><tr><th>审批单号</th><th>任务 ID</th><th>状态</th><th>一审 / 二审</th><th>意见</th></tr></thead>
  <tbody>{apr_tr}</tbody>
</table>

<h2>⑤ 脱敏截图帧清单</h2>
<table>
  <thead><tr><th>行号</th><th>Frame ID</th><th>记录 SHA-256</th><th>实盘 SHA-256</th><th>状态</th></tr></thead>
  <tbody>{frm_tr}</tbody>
</table>

<h2>⑥ 哈希链校验结论</h2>
{chain_html}

<h2>⑦ 执行回执摘要</h2>
<pre class="mono">{html.escape(safe_receipts, quote=True)}</pre>
"""
        html_str = self._render_html_shell(
            title=f"WebOperon 批量审计报告 - {batch_id}",
            body_html=body,
            forbidden=forbidden,
        )
        html_bytes = html_str.encode("utf-8")

        out_bytes: bytes
        media_type: str
        ext: str
        if fmt == "html":
            out_bytes = html_bytes
            media_type = "text/html; charset=utf-8"
            ext = "html"
        elif fmt == "pdf":
            out_bytes = await self.pdf_renderer.render_html_to_pdf(
                html_str,
                title=f"audit-batch-{batch_id}",
            )
            media_type = "application/pdf"
            ext = "pdf"
        elif fmt == "zip":
            pdf_bytes = await self.pdf_renderer.render_html_to_pdf(
                html_str,
                title=f"audit-batch-{batch_id}",
            )
            manifest = {
                "export_scope": "batch",
                "batch_id": batch_id,
                "tenant_id": user.tenant_id,
                "source_encoding": job.source_encoding,
                "platform_cost_rmb": plat_cost,
                "max_cost_rmb": f"{budget_cap:.4f}",
                "tenant_cost_rmb": t_cost,
                "tenant_cost_status": t_status,
                "tenant_cost_source": t_source,
                "cost_disclaimer": "租户自填单价估算，仅供内部参考，不作为对账或结算依据",
                "chain_verification": chain_proj,
                "frames": all_frame_manifests,
                "receipts": json.loads(safe_receipts) if safe_receipts else [],
            }
            manifest_str = _scrub_export_text(
                json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True),
                forbidden,
            )
            out_bytes = self._build_zip_bytes(
                [
                    ("manifest.json", manifest_str.encode("utf-8")),
                    ("report.html", html_bytes),
                    ("report.pdf", pdf_bytes),
                    *frame_zip_blobs,
                ]
            )
            media_type = "application/zip"
            ext = "zip"
        else:
            raise ValueError(f"不支持的导出格式: {fmt!r}")

        self.audit_gateway.append_tenant_event(
            tenant_id=user.tenant_id,
            task_id=f"batch:{batch_id}",
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=AuditEventKind.ACTION_EXECUTED,
            payload={
                "export_event": "AUDIT_REPORT_EXPORTED",
                "export_scope": "batch",
                "batch_id": batch_id,
                "export_format": fmt,
                "total_rows": job.total_rows,
                "frames_count": len(all_frame_manifests),
            },
            forbidden_secrets=forbidden,
            created_at=now,
        )
        safe_bid = _SAFE_FRAME_ID_RE.sub("_", batch_id) or "batch"
        return ExportArtifact(
            content=out_bytes,
            media_type=media_type,
            filename=f"audit_{safe_bid}.{ext}",
        )
