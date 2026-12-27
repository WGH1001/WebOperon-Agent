# -*- coding: utf-8 -*-
"""W08 · 企业级多租户 FastAPI 后端应用装配与全量 REST / SSE / WebSocket 路由。"""
from __future__ import annotations

import base64
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from decimal import Decimal, ROUND_HALF_UP
import io
import ipaddress
import json
import logging
from pathlib import Path
import re
import secrets
import shutil
import threading
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import parse_qsl, quote_plus, urlsplit

from fastapi import Body, Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile, WebSocket, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from PIL import Image, ImageDraw, ImageFont, UnidentifiedImageError
from pydantic import ValidationError
from sqlalchemy import text
from starlette.datastructures import UploadFile as StarletteUploadFile

from backend.analytics import register_analytics_routes
from backend.auth_store import AuthenticationError, AuthStore, PasswordPolicyViolationError
from backend.batch_manager import BatchManager, BatchValidationError
from backend.bulk_collector import register_bulk_collect_routes
from backend.live_stream import LiveStreamHub
from backend.models import (
    AdminUserModelConfigItemResponse,
    AdminUserModelConfigListResponse,
    AllowlistCheckRequest,
    ApprovalDecisionRequest,
    AuthenticatedUser,
    AuthorizationResponse,
    BatchListResponse,
    BatchResumeRequest,
    CancelTaskRequest,
    CaptchaResponse,
    CatalogModelItemResponse,
    ChangePasswordRequest,
    ClarifyTaskRequest,
    CreateAuthorizationRequest,
    CreateCredentialRequest,
    CreateTaskResponse,
    CreateUserRequest,
    CredentialOptionResponse,
    CredentialSummaryResponse,
    DemoAccountOptionResponse,
    DemoLoginRequest,
    DictionaryTypeKind,
    DistillScriptRequest,
    DownloadedFileItemResponse,
    ExportFormat,
    HttpTrafficLogListResponse,
    LoginOptionsResponse,
    LoginRequest,
    NotificationCategoryKind,
    NotificationItemResponse,
    NotificationListResponse,
    NotificationReadAllRequest,
    ParentOrchestrationDetailResponse,
    ResetUserPasswordRequest,
    RotateCredentialRequest,
    ScriptDecisionRequest,
    ScriptRenameRequest,
    ScriptRollbackRequest,
    ScriptVersionResponse,
    StorageReclaimRequest,
    StreamTicketRequest,
    StreamTicketResponse,
    TakeoverCompleteRequest,
    TaskDownloadsResponse,
    TenantAllowlistProfileCreateRequest,
    TenantAllowlistProfileDisableRequest,
    TenantBrandingPublicResponse,
    TenantBrandingResponse,
    TenantBrandingUpdateRequest,
    TenantCustomModelItemResponse,
    TenantDictionaryCreateRequest,
    TenantDictionaryItemResponse,
    TenantDictionaryToggleRequest,
    TenantDictionaryUpdateRequest,
    normalize_role,
    TenantVaultCredentialCreateRequest,
    TenantVaultCredentialRevokeRequest,
    TenantVaultCredentialRotateRequest,
    TenantModelCatalogResponse,
    TenantModelConfigEffectiveResponse,
    TenantModelConfigResponse,
    TenantModelConfigStoredResponse,
    TenantModelConfigUpdateRequest,
    TenantModelProbeRequest,
    TenantModelProbeResponse,
    TenantPolicyResponse,
    TenantPolicyUpdateRequest,
    TierPolicyItemResponse,
    TokenResponse,
    UpdateUserRequest,
    UserModelConfigResponse,
    UserModelConfigStoredResponse,
    UserModelConfigUpdateRequest,
    UserProfileResponse,
)
from backend.version import APP_VERSION
from backend.rbac import (
    PERM_ALLOWLIST_CHECK,
    PERM_ALLOWLIST_READ,
    PERM_APPROVAL_DECIDE,
    PERM_APPROVAL_READ,
    PERM_AUDIT_READ,
    PERM_LIVE_VIEW,
    PERM_MODEL_CONFIG_READ,
    PERM_SCRIPT_MANAGE,
    PERM_SCRIPT_READ,
    PERM_STORAGE_RECLAIM,
    PERM_STREAM_TICKET,
    PERM_TASK_CANCEL,
    PERM_TASK_CLARIFY,
    PERM_TASK_CREATE,
    PERM_TASK_READ,
    PERM_TASK_TAKEOVER,
    PERM_TENANT_MANAGE,
    PERM_VAULT_MANAGE,
    assert_owner_or_admin,
    assert_permission,
    authenticate_bearer_request,
    authenticate_stream_or_bearer,
    authenticate_websocket_user,
    resolve_query_scope,
    set_owner_violation_auditor,
)
from backend.report_exporter import (
    AuditFrameTamperedError,
    AuditReportExporter,
    PdfRenderer,
    PdfRendererUnavailableError,
)
from backend.sse_bus import TaskEventBus
from backend.state_store import (
    AuditPersistenceError,
    BackendStateStore,
    TenantAuditGateway,
    TenantIsolationViolationError,
)
from backend.task_manager import (
    BackendTaskManager,
    TaskConflictError,
    get_tenant_budget_ceilings,
    has_effective_clarification_answers,
    resolve_effective_model_snapshot,
    to_approval_detail,
    to_approval_summary,
    to_task_summary,
)
from core.action_executor import ActionExecutor
from core.attachment_parser import AttachmentParseError
from core.audit_chain_store import AuditChainStore
from core.audit_frame_store import AuditFrameStore
from core.audit_models import AuditEventKind, FrameStatusKind
from core.axtree_extractor import AXTreeExtractor
from core.browser_pool import AsyncBrowserPool, validate_download_subdir
from core.credential_vault import (
    CredentialVault,
    VaultAuthorizationError,
    is_vault_role_allowed,
    mask_api_key,
)
from core.domain_allowlist import (
    AllowlistProfile,
    DomainAllowlistGuard,
    DomainNotAllowedError,
    FREE_BROWSE_PROFILE_ID,
    HostRule,
)
from core.executor_models import FieldExpectation
from core.llm_gateway import (
    CustomBaseUrlValidationError,
    LLMGateway,
    TenantLLMContext,
    extract_endpoint_host,
    validate_custom_base_url,
)
from core.privacy_sanitizer import SecretLeakBlockedError, sanitize_text
from core.safety_gate import ApprovalAuthority, SafetyGate, SafetyPolicyStore
from core.script_store import (
    DistilledScriptStore,
    ScriptIntegrityTamperedError,
    ScriptTenantViolationError,
    ScriptVersionConflictError,
)
from core.settings import AppSettings, TierMode
from core.task_planner import AgentOrchestrator
from core.tier_controller import TierPolicyStore
from core.trajectory_distiller import DistillationError

_ALLOWED_UPLOAD_EXTENSIONS = frozenset(
    {".xlsx", ".csv", ".pdf", ".docx", ".txt", ".json", ".png", ".jpg", ".jpeg", ".webp"}
)
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._\u4e00-\u9fff-]+")
_LOGGER = logging.getLogger(__name__)
DEMO_LOGIN_ACCOUNTS: tuple[tuple[str, str, str], ...] = (
    ("op1", "USER", "普通用户 · 任务执行"),
    ("admin1", "ADMIN", "管理员 · 全局管控"),
)
_DEMO_LOGIN_USERNAMES = frozenset(name for name, _, _ in DEMO_LOGIN_ACCOUNTS)


class _ProbeRateLimiter:
    """按租户隔离的 /probe 60s 滑动窗口限流器（防止变为内部 SSRF 扫描器）。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, list[float]] = {}

    def allow(self, tenant_id: str, limit_per_min: int, *, now_mono: float | None = None) -> bool:
        now = time.monotonic() if now_mono is None else now_mono
        cutoff = now - 60.0
        with self._lock:
            bucket = [ts for ts in self._hits.get(tenant_id, []) if ts > cutoff]
            if len(bucket) >= limit_per_min:
                self._hits[tenant_id] = bucket
                return False
            bucket.append(now)
            self._hits[tenant_id] = bucket
            return True


def _scrub_probe_text(raw: str, forbidden_secrets: Sequence[str]) -> str:
    clean = str(raw or "").strip()
    for sec in sorted((str(s) for s in forbidden_secrets if s), key=len, reverse=True):
        clean = clean.replace(sec, "***")
    if len(clean) > 300:
        clean = clean[:300] + "..."
    try:
        masked, _ = sanitize_text(clean, forbidden_secrets=forbidden_secrets)
        return masked
    except SecretLeakBlockedError:
        return "[REDACTED]"


def _default_model_probe(
    *,
    base_url: str,
    model_name: str,
    api_key: str,
    timeout_sec: float,
    max_models: int,
    forbidden_secrets: Sequence[str],
) -> dict[str, Any]:
    """默认探活执行器：强制禁用重定向、先 GET /models、不可用退最小 chat/completions，全程不回显 Key。"""
    import httpx

    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    has_target_model = bool((model_name or "").strip())
    t0 = time.perf_counter()
    try:
        with httpx.Client(follow_redirects=False, timeout=timeout_sec) as client:
            resp = client.get(f"{base_url}/models", headers=headers)
            if 300 <= resp.status_code < 400:
                return {
                    "ok": False,
                    "model_present": None,
                    "models": [],
                    "latency_ms": int((time.perf_counter() - t0) * 1000),
                    "message": "探活被拒绝：上游返回重定向响应（已物理禁用 follow_redirects）",
                }
            if resp.status_code == 200:
                models_out: list[str] = []
                try:
                    payload = resp.json()
                except Exception:
                    payload = None
                raw_data = payload.get("data") if isinstance(payload, dict) else None
                if isinstance(raw_data, list):
                    seen_ids: set[str] = set()
                    for item in raw_data:
                        if isinstance(item, dict) and item.get("id"):
                            mid = _scrub_probe_text(str(item["id"]), forbidden_secrets)
                            if mid and mid not in seen_ids:
                                seen_ids.add(mid)
                                models_out.append(mid)
                                if len(models_out) >= max_models:
                                    break
                    elapsed_ms = int((time.perf_counter() - t0) * 1000)
                    if not has_target_model:
                        return {
                            "ok": True,
                            "model_present": None,
                            "models": models_out,
                            "latency_ms": elapsed_ms,
                            "message": (
                                f"已连接接口并拉取 {len(models_out)} 个可用模型，请点选模型填入"
                                if models_out
                                else "已连接接口，但 /models 返回空列表，请手动填写模型名称"
                            ),
                        }
                    present = model_name in models_out
                    return {
                        "ok": present,
                        "model_present": present,
                        "models": models_out,
                        "latency_ms": elapsed_ms,
                        "message": (
                            f"模型 {model_name!r} 在 provider /models 列表命中"
                            if present
                            else f"模型 {model_name!r} 不在 provider /models 列表中"
                        ),
                    }

            if resp.status_code in (404, 405, 501) or resp.status_code == 200:
                if not has_target_model:
                    return {
                        "ok": False,
                        "model_present": None,
                        "models": [],
                        "latency_ms": int((time.perf_counter() - t0) * 1000),
                        "message": "该接口不支持 /models 列表，请先填写模型名称后再测试",
                    }
                resp2 = client.post(
                    f"{base_url}/chat/completions",
                    headers=headers,
                    json={
                        "model": model_name,
                        "messages": [{"role": "user", "content": "ping"}],
                        "max_tokens": 1,
                    },
                )
                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                if 300 <= resp2.status_code < 400:
                    return {
                        "ok": False,
                        "model_present": None,
                        "models": [],
                        "latency_ms": elapsed_ms,
                        "message": "探活被拒绝：chat/completions 返回重定向响应（已物理禁用 follow_redirects）",
                    }
                if 200 <= resp2.status_code < 300:
                    return {
                        "ok": True,
                        "model_present": None,
                        "models": [],
                        "latency_ms": elapsed_ms,
                        "message": "/models 不可用，已通过最小 chat/completions 连通性验证（model_present=null）",
                    }
                detail_txt = _scrub_probe_text(resp2.text, forbidden_secrets)
                return {
                    "ok": False,
                    "model_present": None,
                    "models": [],
                    "latency_ms": elapsed_ms,
                    "message": f"chat/completions 探活失败 HTTP {resp2.status_code}: {detail_txt}",
                }

            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            detail_txt = _scrub_probe_text(resp.text, forbidden_secrets)
            return {
                "ok": False,
                "model_present": None,
                "models": [],
                "latency_ms": elapsed_ms,
                "message": f"/models 探活失败 HTTP {resp.status_code}: {detail_txt}",
            }
    except Exception as exc:
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        return {
            "ok": False,
            "model_present": None,
            "models": [],
            "latency_ms": elapsed_ms,
            "message": f"端点连接异常: {_scrub_probe_text(str(exc), forbidden_secrets)}",
        }


_RESERVED_ALLOWLIST_PROFILE_IDS = frozenset(
    {"builtin_range", "bidguard_demo", "customer_enterprise_template", FREE_BROWSE_PROFILE_ID}
)
_ALLOWLIST_REAUTH_FAILURE_LIMIT = 5


class _ReauthFailureLimiter:
    """W16 · 白名单写操作口令再验证失败限流（60s 滑动窗口，只记录失败）。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, list[float]] = {}

    def exceeded(self, key: str, *, now_mono: float | None = None) -> bool:
        now = time.monotonic() if now_mono is None else now_mono
        cutoff = now - 60.0
        with self._lock:
            bucket = [ts for ts in self._hits.get(key, []) if ts > cutoff]
            self._hits[key] = bucket
            return len(bucket) >= _ALLOWLIST_REAUTH_FAILURE_LIMIT

    def record_failure(self, key: str, *, now_mono: float | None = None) -> None:
        now = time.monotonic() if now_mono is None else now_mono
        with self._lock:
            self._hits.setdefault(key, []).append(now)

    def clear(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)


_CAPTCHA_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
_SENSITIVE_QUERY_KEYS = ("token", "ticket", "key", "password", "passwd", "pwd", "secret", "authorization")


def _extract_client_ip(headers: Mapping[str, str] | Sequence[tuple[bytes, bytes]], client_host: str | None) -> str:
    host = str(client_host or "").strip()
    trusted_proxy = False
    if host in {"", "testclient", "localhost"}:
        trusted_proxy = True
    else:
        with suppress(ValueError):
            ip_obj = ipaddress.ip_address(host.split("%", 1)[0])
            trusted_proxy = bool(ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local)
    if trusted_proxy:
        xff_val = ""
        if isinstance(headers, Mapping):
            xff_val = str(headers.get("x-forwarded-for") or headers.get("X-Forwarded-For") or "")
        else:
            for hk, hv in headers:
                if hk.lower() == b"x-forwarded-for":
                    xff_val = hv.decode("latin-1")
                    break
        if xff_val.strip():
            first_hop = xff_val.split(",", 1)[0].strip()
            if first_hop:
                return first_hop[:64]
    return (host or "unknown")[:64]


def _redact_query_string(raw_qs: str) -> str:
    clean = str(raw_qs or "").strip()
    if not clean:
        return ""
    parts: list[str] = []
    for k, v in parse_qsl(clean, keep_blank_values=True):
        kl = k.lower().strip()
        if kl == "pass" or any(tok in kl for tok in _SENSITIVE_QUERY_KEYS):
            parts.append(f"{quote_plus(k)}=***")
        else:
            parts.append(f"{quote_plus(k)}={quote_plus(v)}")
    return "&".join(parts)[:512]


class _CaptchaChallengeStore:
    """W22 · 进程内有界图形验证码生成器与一次性消费核验器（复用 Pillow）。"""

    def __init__(self, *, max_entries: int = 2000, ttl_sec: int = 180) -> None:
        self._lock = threading.Lock()
        self._max_entries = max_entries
        self._ttl_sec = ttl_sec
        self._challenges: dict[str, tuple[str, float]] = {}

    @staticmethod
    def _render_png_base64(code: str) -> str:
        width, height = 140, 48
        img = Image.new("RGB", (width, height), (244, 247, 252))
        draw = ImageDraw.Draw(img)
        try:
            font = ImageFont.load_default(size=26)
        except TypeError:
            font = ImageFont.load_default()
        for _ in range(5):
            x1 = secrets.randbelow(width)
            y1 = secrets.randbelow(height)
            x2 = secrets.randbelow(width)
            y2 = secrets.randbelow(height)
            color = (120 + secrets.randbelow(80), 140 + secrets.randbelow(80), 170 + secrets.randbelow(60))
            draw.line((x1, y1, x2, y2), fill=color, width=1)
        for _ in range(45):
            px = secrets.randbelow(width)
            py = secrets.randbelow(height)
            color = (100 + secrets.randbelow(100), 120 + secrets.randbelow(100), 150 + secrets.randbelow(90))
            draw.point((px, py), fill=color)
        for idx, ch in enumerate(code):
            x = 14 + idx * 29 + secrets.randbelow(6)
            y = 7 + secrets.randbelow(8)
            fg = (15 + secrets.randbelow(45), 35 + secrets.randbelow(55), 85 + secrets.randbelow(90))
            draw.text((x, y), ch, fill=fg, font=font)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return base64.b64encode(buf.getvalue()).decode("ascii")

    def issue(self, *, now_mono: float | None = None) -> tuple[str, str, int]:
        now = time.monotonic() if now_mono is None else now_mono
        code = "".join(secrets.choice(_CAPTCHA_ALPHABET) for _ in range(4))
        captcha_id = f"cap_{secrets.token_hex(12)}"
        image_b64 = self._render_png_base64(code)
        with self._lock:
            expired = [k for k, (_, exp) in self._challenges.items() if exp <= now]
            for k in expired:
                self._challenges.pop(k, None)
            while len(self._challenges) >= self._max_entries:
                oldest_key = next(iter(self._challenges))
                self._challenges.pop(oldest_key, None)
            self._challenges[captcha_id] = (code, now + float(self._ttl_sec))
        return captcha_id, image_b64, self._ttl_sec

    def verify_and_consume(
        self,
        captcha_id: str | None,
        captcha_code: str | None,
        *,
        now_mono: float | None = None,
    ) -> bool:
        clean_id = str(captcha_id or "").strip()
        clean_code = str(captcha_code or "").strip().upper()
        if not clean_id or not clean_code:
            if clean_id:
                with self._lock:
                    self._challenges.pop(clean_id, None)
            return False
        now = time.monotonic() if now_mono is None else now_mono
        with self._lock:
            entry = self._challenges.pop(clean_id, None)
        if entry is None:
            return False
        expected, exp = entry
        if now > exp:
            return False
        return secrets.compare_digest(expected, clean_code)


class _HttpTrafficLogASGI:
    """W22 · 纯 ASGI HTTP 流量脱敏日志中间件（零 BaseHTTPMiddleware、零读体、跳过 /health 与 SSE 长连接）。"""

    def __init__(self, app: Any, *, state_store: BackendStateStore, max_rows: int = 50000) -> None:
        self.app = app
        self.state_store = state_store
        self.max_rows = max(100, int(max_rows))

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path") or "/")
        if not path.startswith("/api/"):
            await self.app(scope, receive, send)
            return
        raw_qs_bytes = scope.get("query_string") or b""
        raw_qs = raw_qs_bytes.decode("latin-1") if isinstance(raw_qs_bytes, (bytes, bytearray)) else str(raw_qs_bytes)
        if path.endswith("/events"):
            qs_map = {k.lower(): v.lower() for k, v in parse_qsl(raw_qs, keep_blank_values=True)}
            if qs_map.get("once") not in {"true", "1"}:
                await self.app(scope, receive, send)
                return

        state_dict = scope.setdefault("state", {})
        started = time.monotonic()
        status_code = 500
        header_req_bytes: int | None = None
        for hk, hv in scope.get("headers") or ():
            if hk.lower() == b"content-length":
                with suppress(ValueError):
                    header_req_bytes = max(0, int(hv.decode("latin-1").strip()))
                break
        streamed_req_bytes = 0
        response_bytes = 0

        async def _wrapped_receive() -> dict[str, Any]:
            nonlocal streamed_req_bytes
            msg = await receive()
            if msg.get("type") == "http.request":
                streamed_req_bytes += len(msg.get("body") or b"")
            return msg

        async def _wrapped_send(msg: dict[str, Any]) -> None:
            nonlocal status_code, response_bytes
            msg_type = msg.get("type")
            if msg_type == "http.response.start":
                status_code = int(msg.get("status") or 200)
            elif msg_type == "http.response.body":
                response_bytes += len(msg.get("body") or b"")
            await send(msg)

        try:
            await self.app(scope, _wrapped_receive, _wrapped_send)
        finally:
            latency_ms = max(0, int((time.monotonic() - started) * 1000))
            req_bytes = header_req_bytes if header_req_bytes is not None else streamed_req_bytes
            client_info = scope.get("client")
            client_host = client_info[0] if isinstance(client_info, (tuple, list)) and client_info else None
            client_ip = _extract_client_ip(scope.get("headers") or (), client_host)
            final_state = scope.get("state") or state_dict or {}
            tenant_id = str(final_state.get("traffic_tenant_id") or "")
            user_id = final_state.get("traffic_user_id")
            actor_role = final_state.get("traffic_actor_role")
            try:
                self.state_store.record_http_traffic_log(
                    tenant_id=tenant_id,
                    user_id=(str(user_id) if user_id else None),
                    actor_role=(str(actor_role) if actor_role else None),
                    method=str(scope.get("method") or "GET"),
                    path=path,
                    query_redacted=_redact_query_string(raw_qs),
                    status_code=status_code,
                    latency_ms=latency_ms,
                    client_ip=client_ip,
                    request_bytes=req_bytes,
                    response_bytes=response_bytes,
                    max_rows=self.max_rows,
                )
            except Exception as exc:
                _LOGGER.warning("HTTP traffic log persistence skipped: %s", exc)


class BackendContext:
    """集中持有后端全部运行时实例与共享句柄，便于测试与运维注入。"""

    def __init__(
        self,
        *,
        settings: AppSettings,
        auth_store: AuthStore,
        state_store: BackendStateStore,
        audit_gateway: TenantAuditGateway,
        sse_bus: TaskEventBus,
        live_hub: LiveStreamHub,
        browser_pool: AsyncBrowserPool,
        vault: CredentialVault,
        executor: ActionExecutor,
        orchestrator: AgentOrchestrator,
        frame_store: AuditFrameStore,
        chain_store: AuditChainStore,
        script_store: DistilledScriptStore,
        task_manager: BackendTaskManager,
        batch_manager: BatchManager,
        report_exporter: AuditReportExporter,
        llm_gateway: LLMGateway | None = None,
        model_probe_fn: Callable[..., dict[str, Any]] | None = None,
    ) -> None:
        self.settings = settings
        self.auth_store = auth_store
        self.state_store = state_store
        self.audit_gateway = audit_gateway
        self.sse_bus = sse_bus
        self.live_hub = live_hub
        self.browser_pool = browser_pool
        self.vault = vault
        self.executor = executor
        self.orchestrator = orchestrator
        self.frame_store = frame_store
        self.chain_store = chain_store
        self.script_store = script_store
        self.task_manager = task_manager
        self.batch_manager = batch_manager
        self.report_exporter = report_exporter
        self.llm_gateway = llm_gateway or orchestrator.llm_gateway
        self.probe_rate_limiter = _ProbeRateLimiter()
        self.allowlist_reauth_limiter = _ReauthFailureLimiter()
        self.vault_reauth_limiter = _ReauthFailureLimiter()
        self.captcha_rate_limiter = _ProbeRateLimiter()
        self.change_password_limiter = _ReauthFailureLimiter()
        self.captcha_store = _CaptchaChallengeStore()
        self.model_probe_fn = model_probe_fn or _default_model_probe


def _get_ctx(request: Request) -> BackendContext:
    return request.app.state.backend_ctx


def _handle_tenant_violation(
    ctx: BackendContext,
    user_tenant: str,
    user_id: str,
    user_role: str,
    exc: TenantIsolationViolationError,
    *,
    task_id: str = "cross-tenant-probe",
) -> HTTPException:
    try:
        ctx.audit_gateway.append_tenant_event(
            tenant_id=user_tenant,
            task_id=task_id,
            actor_role=user_role,
            actor_id=user_id,
            event_kind=AuditEventKind.SECURITY_ALERT,
            payload={"reason": "TENANT_ISOLATION_VIOLATION", "detail": str(exc)},
        )
    except Exception as audit_exc:
        _LOGGER.error("Failed to persist TENANT_ISOLATION_VIOLATION alert on task %s: %s", task_id, audit_exc)
    return HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))


def _sanitize_upload_filename(raw_name: str | None) -> str:
    base = Path(raw_name or "upload.bin").name
    cleaned = _SAFE_FILENAME_RE.sub("_", base).strip(".")
    if not cleaned or cleaned in {".", ".."}:
        cleaned = f"upload_{secrets.token_hex(4)}.bin"
    return cleaned


async def _save_uploaded_task_files(
    files: Sequence[Any],
    *,
    upload_root: Path,
    max_upload_file_mb: int,
) -> list[Path]:
    max_bytes = max_upload_file_mb * 1024 * 1024
    saved_files: list[Path] = []
    root_resolved = upload_root.resolve()
    for up in files:
        safe_name = _sanitize_upload_filename(getattr(up, "filename", None))
        ext = Path(safe_name).suffix.lower()
        if ext not in _ALLOWED_UPLOAD_EXTENSIONS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"不支持的附件扩展名 {ext!r}，仅允许 {sorted(_ALLOWED_UPLOAD_EXTENSIONS)}",
            )
        upload_root.mkdir(parents=True, exist_ok=True)
        dest = (upload_root / safe_name).resolve()
        if dest.parent != root_resolved:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="非法附件路径")
        if dest.exists():
            stem = Path(safe_name).stem
            suffix = Path(safe_name).suffix
            dup_idx = 2
            while dest.exists():
                dest = (upload_root / f"{stem}_{dup_idx}{suffix}").resolve()
                dup_idx += 1
        total_read = 0
        try:
            with dest.open("wb") as out_fh:
                while True:
                    chunk = await up.read(65536)
                    if not chunk:
                        break
                    total_read += len(chunk)
                    if total_read > max_bytes:
                        raise HTTPException(
                            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                            detail=f"附件 {safe_name} 超过上限 {max_upload_file_mb}MB",
                        )
                    out_fh.write(chunk)
        except Exception:
            dest.unlink(missing_ok=True)
            raise
        saved_files.append(dest)
    return saved_files


async def _read_bounded_upload_bytes(
    upload: UploadFile,
    *,
    filename: str,
    max_upload_file_mb: int,
) -> bytes:
    """流式分块读取表格上传并按 MAX_UPLOAD_FILE_MB 有界截断，超限即抛 413。"""
    clean_filename = Path(filename or "upload.csv").name
    max_bytes = int(max_upload_file_mb) * 1024 * 1024
    chunks: list[bytes] = []
    total_read = 0
    while True:
        chunk = await upload.read(65536)
        if not chunk:
            break
        total_read += len(chunk)
        if total_read > max_bytes:
            raise BatchValidationError(
                status_code=413,
                error_code="BATCH_FILE_TOO_LARGE",
                detail=f"批量上传文件 {clean_filename} 超过上限 {max_upload_file_mb}MB",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _parse_json_str_list(raw: str) -> tuple[str, ...]:
    clean = (raw or "").strip()
    if not clean:
        return ()
    if clean.startswith("["):
        try:
            arr = json.loads(clean)
            if not isinstance(arr, list):
                raise ValueError("必须为 JSON 字符串数组")
        except (json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"列表参数 JSON 格式非法: {exc}",
            ) from None
        return tuple(str(x).strip() for x in arr if str(x).strip())
    return tuple(x.strip() for x in clean.split(",") if x.strip())


def _parse_expected_fields(raw: str) -> tuple[FieldExpectation, ...]:
    clean = (raw or "").strip()
    if not clean:
        return ()
    try:
        arr = json.loads(clean)
        if not isinstance(arr, list):
            raise ValueError("extra_expected_fields 必须为 JSON 数组")
        return tuple(
            FieldExpectation(
                field_key=str(item["field_key"]),
                label=str(item["label"]),
                expected_value=str(item["expected_value"]),
                kind=item.get("kind", "text"),
                element_id=item.get("element_id"),
                selector=str(item.get("selector") or ""),
            )
            for item in arr
        )
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"extra_expected_fields 参数格式非法: {exc}",
        ) from None


def _parse_json_str_dict(raw: str) -> dict[str, str]:
    clean = (raw or "").strip()
    if not clean:
        return {}
    try:
        obj = json.loads(clean)
        if not isinstance(obj, dict):
            raise ValueError("script_params 必须为 JSON 对象")
        return {str(k).strip(): str(v) for k, v in obj.items() if str(k).strip()}
    except (json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"script_params 参数格式非法: {exc}",
        ) from None


def _format_price_4dp(value: Decimal) -> str:
    return f"{value.quantize(Decimal('0.0001'), rounding=ROUND_HALF_UP):.4f}"


def _resolve_price_fields_from_row(row: Any) -> tuple[str | None, str | None, str | None, str | None]:
    """W32 · 返回 (in_1m, out_1m, in_1k, out_1k)，优先 *_per_1m，历史仅存 *_per_1k 时自动 ×1000 派生。"""

    def _one(raw_1m: Any, raw_1k: Any) -> tuple[str | None, str | None]:
        s_1m = str(raw_1m).strip() if raw_1m is not None and str(raw_1m).strip() else None
        s_1k = str(raw_1k).strip() if raw_1k is not None and str(raw_1k).strip() else None
        if s_1m is None and s_1k is not None:
            s_1m = _format_price_4dp(Decimal(s_1k) * Decimal("1000"))
        if s_1k is None and s_1m is not None:
            s_1k = _format_price_4dp(Decimal(s_1m) / Decimal("1000"))
        return s_1m, s_1k

    in_1m, in_1k = _one(
        getattr(row, "tenant_price_in_per_1m", None),
        getattr(row, "tenant_price_in_per_1k", None),
    )
    out_1m, out_1k = _one(
        getattr(row, "tenant_price_out_per_1m", None),
        getattr(row, "tenant_price_out_per_1k", None),
    )
    return in_1m, out_1m, in_1k, out_1k


def _allowlist_admin_task_id(tenant_id: str, profile_id: str) -> str:
    return f"admin-allowlist:{tenant_id}:{profile_id}"


def _allowlist_profile_snapshot(row: Any) -> dict[str, Any]:
    def _load(raw: str) -> Any:
        try:
            return json.loads(raw or "[]")
        except (json.JSONDecodeError, TypeError):
            return []

    return {
        "profile_id": row.profile_id,
        "name": row.name,
        "track": row.track,
        "enabled": bool(row.enabled),
        "authorization_id": row.authorization_id,
        "valid_until": str(row.valid_until),
        "allowed_hosts": _load(row.allowed_hosts_json),
        "auth_redirect_hosts": _load(row.auth_redirect_hosts_json),
        "path_prefixes": _load(row.path_prefixes_json),
        "default_start_url": str(getattr(row, "default_start_url", "") or ""),
    }


def _allowlist_profile_response(row: Any) -> dict[str, Any]:
    snap = _allowlist_profile_snapshot(row)
    snap["source"] = "tenant"
    snap["editable"] = True
    snap["tenant_id"] = row.tenant_id
    return snap


def _validate_profile_default_start_url(
    profile_id: str,
    req: TenantAllowlistProfileCreateRequest,
    *,
    valid_until: datetime,
    now: datetime,
) -> None:
    clean_url = (req.default_start_url or "").strip()
    if not clean_url:
        return
    temp_profile = AllowlistProfile(
        profile_id=profile_id,
        name=req.name.strip() or profile_id,
        track=req.track,
        enabled=True,
        authorization_id="AUTH-DEFAULT-URL-CHECK",
        valid_until=valid_until,
        allowed_hosts=tuple(
            HostRule(
                pattern=r.pattern.strip().lower(),
                ports=tuple(r.ports),
                allow_any_port=bool(r.allow_any_port),
                schemes=tuple(r.schemes),
            )
            for r in req.allowed_hosts
        ),
        auth_redirect_hosts=tuple(
            HostRule(
                pattern=r.pattern.strip().lower(),
                ports=tuple(r.ports),
                allow_any_port=bool(r.allow_any_port),
                schemes=tuple(r.schemes),
            )
            for r in req.auth_redirect_hosts
        ),
        path_prefixes=tuple(req.path_prefixes),
        default_start_url=clean_url,
    )
    temp_guard = DomainAllowlistGuard(profiles=(temp_profile,))
    try:
        temp_guard.assert_allowed(clean_url, profile_id=profile_id, context="navigation", now=now)
    except DomainNotAllowedError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"默认起始网址未命中当前允许访问的域名或路径规则: {exc.decision.reason}",
        ) from None


def _audit_allowlist_event(
    ctx: "BackendContext",
    user: AuthenticatedUser,
    event_kind: AuditEventKind,
    profile_id: str,
    payload: dict[str, Any],
    *,
    now: datetime | None = None,
) -> None:
    ctx.task_manager._append_audit_strict(
        tenant_id=user.tenant_id,
        task_id=_allowlist_admin_task_id(user.tenant_id, profile_id),
        step_index=0,
        actor_role=user.role,
        actor_id=user.user_id,
        event_kind=event_kind,
        target_url="",
        payload=payload,
        forbidden_secrets=(),
        created_at=now,
    )


def _audit_persistence_failed_response(exc: AuditPersistenceError) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"error_code": "AUDIT_PERSISTENCE_FAILED", "detail": str(exc)},
    )


def _auth_admin_task_id(tenant_id: str, target_id: str) -> str:
    return f"admin-auth:{tenant_id}:{target_id}"


def _audit_auth_admin_event(
    ctx: "BackendContext",
    user: AuthenticatedUser,
    event_kind: AuditEventKind,
    target_id: str,
    payload: dict[str, Any],
    *,
    now: datetime | None = None,
) -> None:
    ctx.task_manager._append_audit_strict(
        tenant_id=user.tenant_id,
        task_id=_auth_admin_task_id(user.tenant_id, target_id),
        step_index=0,
        actor_role=user.role,
        actor_id=user.user_id,
        event_kind=event_kind,
        target_url="",
        payload=payload,
        forbidden_secrets=(),
        created_at=now,
    )


def _tenant_policy_snapshot(pol: Any) -> dict[str, Any]:
    return {
        "dual_review_enabled": bool(pol.dual_review_enabled),
        "dual_review_amount_threshold_yuan": pol.dual_review_amount_threshold_yuan,
        "strict_admin_approval": bool(getattr(pol, "strict_admin_approval", False)),
        "strict_allowlist_mode": bool(getattr(pol, "strict_allowlist_mode", True)),
        "allow_user_byok": bool(getattr(pol, "allow_user_byok", True)),
        "free_browse_allow_private_ip": getattr(pol, "free_browse_allow_private_ip", None),
        "login_captcha_required": getattr(pol, "login_captcha_required", None),
        "login_agreement_required": getattr(pol, "login_agreement_required", None),
        "password_min_length": int(getattr(pol, "password_min_length", 8) or 8),
        "password_require_upper": bool(getattr(pol, "password_require_upper", False)),
        "password_require_lower": bool(getattr(pol, "password_require_lower", False)),
        "password_require_digit": bool(getattr(pol, "password_require_digit", False)),
        "password_require_special": bool(getattr(pol, "password_require_special", False)),
        "updated_at_iso": str(getattr(pol, "updated_at_iso", "") or ""),
    }


def _resolve_login_switches(cfg: AppSettings, tenant_row: Any | None) -> tuple[bool, bool]:
    eff_captcha = (
        bool(tenant_row.login_captcha_required)
        if tenant_row is not None and getattr(tenant_row, "login_captcha_required", None) is not None
        else bool(cfg.login_captcha_required)
    )
    eff_agreement = (
        bool(tenant_row.login_agreement_required)
        if tenant_row is not None and getattr(tenant_row, "login_agreement_required", None) is not None
        else bool(cfg.login_agreement_required)
    )
    return eff_captcha, eff_agreement


def _resolve_free_browse_private_ip(cfg: AppSettings, tenant_row: Any | None) -> bool:
    if tenant_row is not None and getattr(tenant_row, "free_browse_allow_private_ip", None) is not None:
        return bool(tenant_row.free_browse_allow_private_ip)
    return bool(cfg.free_browse_allow_private_ip)


def _tenant_policy_response(pol: Any, cfg: AppSettings) -> TenantPolicyResponse:
    eff_captcha, eff_agreement = _resolve_login_switches(cfg, pol)
    eff_private_ip = _resolve_free_browse_private_ip(cfg, pol)
    return TenantPolicyResponse(
        tenant_id=pol.tenant_id,
        name=pol.name,
        dual_review_enabled=pol.dual_review_enabled,
        dual_review_amount_threshold_yuan=pol.dual_review_amount_threshold_yuan,
        strict_admin_approval=bool(getattr(pol, "strict_admin_approval", False)),
        strict_allowlist_mode=bool(getattr(pol, "strict_allowlist_mode", True)),
        allow_user_byok=bool(getattr(pol, "allow_user_byok", True)),
        free_browse_allow_private_ip=getattr(pol, "free_browse_allow_private_ip", None),
        effective_free_browse_allow_private_ip=eff_private_ip,
        login_captcha_required=getattr(pol, "login_captcha_required", None),
        login_agreement_required=getattr(pol, "login_agreement_required", None),
        effective_login_captcha_required=eff_captcha,
        effective_login_agreement_required=eff_agreement,
        password_min_length=int(getattr(pol, "password_min_length", 8) or 8),
        password_require_upper=bool(getattr(pol, "password_require_upper", False)),
        password_require_lower=bool(getattr(pol, "password_require_lower", False)),
        password_require_digit=bool(getattr(pol, "password_require_digit", False)),
        password_require_special=bool(getattr(pol, "password_require_special", False)),
        updated_at_iso=pol.updated_at_iso,
    )


def _to_user_profile(row: Any) -> UserProfileResponse:
    return UserProfileResponse(
        user_id=row.user_id,
        username=row.username,
        tenant_id=row.tenant_id,
        role=row.role,  # type: ignore[arg-type]
        display_name=row.display_name,
        active=bool(row.active),
        department_code=getattr(row, "department_code", None),
        position_code=getattr(row, "position_code", None),
    )


def _to_tenant_dict_item(row: Any) -> TenantDictionaryItemResponse:
    return TenantDictionaryItemResponse(
        dict_id=row.dict_id,
        tenant_id=row.tenant_id,
        dict_type=row.dict_type,  # type: ignore[arg-type]
        code=row.code,
        label=row.label,
        sort_order=int(row.sort_order),
        enabled=bool(row.enabled),
        created_by=str(row.created_by or ""),
        created_at_iso=str(row.created_at_iso),
        updated_at_iso=str(row.updated_at_iso),
    )


def _validate_optional_dict_code(
    cur_ctx: AppContext,
    *,
    tenant_id: str,
    dict_type: str,
    code: str | None,
) -> str | None:
    if code is None:
        return None
    clean = str(code).strip()
    if not clean:
        return None
    if not cur_ctx.state_store.has_enabled_dictionary_code(
        tenant_id=tenant_id,
        dict_type=dict_type,
        code=clean,
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"无效或未启用的数据字典编码 {clean!r}（类型 {dict_type}）",
        )
    return clean


def _notify_permission_best_effort(
    cur_ctx: AppContext,
    *,
    tenant_id: str,
    user_ids: Sequence[str],
    title: str,
    content: str,
    related_type: str = "user",
    related_id: str | None = None,
) -> None:
    clean_title_str, _ = sanitize_text(title)
    clean_content_str, _ = sanitize_text(content)
    clean_title = clean_title_str[:160]
    clean_content = clean_content_str
    with suppress(Exception):
        cur_ctx.state_store.create_notifications_bulk(
            tenant_id=tenant_id,
            user_ids=user_ids,
            category="permission",
            title=clean_title,
            content=clean_content,
            related_type=related_type,
            related_id=related_id,
        )


def _process_branding_logo_bytes(
    raw: bytes,
    *,
    filename: str = "",
    content_type: str = "",
) -> str:
    max_bytes = 512 * 1024
    if not raw:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Logo 文件不能为空")
    if len(raw) > max_bytes:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="Logo 图片大小不能超过 512KB")

    lower_name = str(filename or "").strip().lower()
    lower_ct = str(content_type or "").strip().lower()
    head_lower = raw[:256].lstrip().lower()
    if (
        lower_name.endswith(".svg")
        or "svg" in lower_ct
        or b"<svg" in head_lower
        or head_lower.startswith(b"<?xml")
    ):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="严禁上传 SVG 或 XML 脚本文件，仅支持 PNG/JPEG/WebP")

    try:
        with Image.open(io.BytesIO(raw)) as im:
            fmt = str(im.format or "").upper()
            if fmt not in {"PNG", "JPEG", "WEBP"}:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="仅允许 PNG、JPEG 或 WebP 格式图片")
            width, height = im.size
            if width <= 0 or height <= 0 or width > 4096 or height > 4096 or (width * height) > (4096 * 4096):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Logo 分辨率超出安全上限（最大支持 4096x4096 像素）",
                )
            im.verify()

        with Image.open(io.BytesIO(raw)) as decoded:
            width2, height2 = decoded.size
            if width2 <= 0 or height2 <= 0 or width2 > 4096 or height2 > 4096 or (width2 * height2) > (4096 * 4096):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Logo 分辨率超出安全上限（最大支持 4096x4096 像素）",
                )
            rgba = decoded.convert("RGBA")
            rgba.thumbnail((256, 256), Image.Resampling.LANCZOS)
            out_buf = io.BytesIO()
            rgba.save(out_buf, format="PNG", optimize=True)
            encoded = base64.b64encode(out_buf.getvalue()).decode("ascii")
            return f"data:image/png;base64,{encoded}"
    except HTTPException:
        raise
    except (Image.DecompressionBombError, UnidentifiedImageError, OSError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"图片解析失败或存在安全风险：{exc}",
        ) from None


def _parse_optional_iso_utc(raw: str | None, *, param_name: str) -> datetime | None:
    if raw is None or not str(raw).strip():
        return None
    clean = str(raw).strip()
    if clean.endswith("Z"):
        clean = clean[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(clean)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"查询参数 {param_name} 必须为合法 ISO-8601 时间: {raw!r}",
        ) from None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _restore_allowlist_profile_snapshot(
    ctx: "BackendContext",
    *,
    tenant_id: str,
    profile_id: str,
    before: dict[str, Any],
    actor_user_id: str,
    now: datetime,
) -> None:
    valid_until = datetime.fromisoformat(str(before["valid_until"]))
    if valid_until.tzinfo is None:
        valid_until = valid_until.replace(tzinfo=UTC)
    ctx.state_store.upsert_allowlist_profile(
        tenant_id=tenant_id,
        profile_id=profile_id,
        name=str(before["name"]),
        track=str(before["track"]),
        enabled=bool(before["enabled"]),
        authorization_id=str(before["authorization_id"]),
        valid_until=valid_until,
        allowed_hosts=list(before["allowed_hosts"]),
        auth_redirect_hosts=list(before["auth_redirect_hosts"]),
        path_prefixes=list(before["path_prefixes"]),
        default_start_url=str(before.get("default_start_url") or ""),
        actor_user_id=actor_user_id,
        now=now,
    )


def _revoke_auto_created_allowlist_authorization(
    ctx: "BackendContext",
    *,
    tenant_id: str,
    authorization_id: str,
) -> None:
    try:
        ctx.state_store.mark_authorization_revoked(authorization_id, tenant_id=tenant_id)
    except Exception:
        _LOGGER.exception("Allowlist rollback: failed to revoke authorization projection %s", authorization_id)
    try:
        ctx.vault.revoke_authorization(authorization_id, actor_role="ADMIN")
    except Exception:
        _LOGGER.exception("Allowlist rollback: failed to revoke Vault authorization %s", authorization_id)
    try:
        ctx.state_store.delete_vault_resource_binding(
            resource_type="authorization",
            resource_id=authorization_id,
            tenant_id=tenant_id,
        )
    except Exception:
        _LOGGER.exception("Allowlist rollback: failed to remove authorization binding %s", authorization_id)


def _rollback_created_allowlist_profile(
    ctx: "BackendContext",
    *,
    tenant_id: str,
    profile_id: str,
    auto_authorization_id: str | None,
) -> None:
    try:
        ctx.state_store.delete_allowlist_profile(tenant_id, profile_id)
    except Exception:
        _LOGGER.exception("Allowlist rollback: failed to delete profile %s/%s", tenant_id, profile_id)
    if auto_authorization_id:
        _revoke_auto_created_allowlist_authorization(
            ctx,
            tenant_id=tenant_id,
            authorization_id=auto_authorization_id,
        )


def _vault_admin_task_id(tenant_id: str, credential_id: str) -> str:
    return f"admin-vault:{tenant_id}:{credential_id}"


def _audit_vault_event(
    ctx: "BackendContext",
    user: AuthenticatedUser,
    event_kind: AuditEventKind,
    credential_id: str,
    payload: dict[str, Any],
    *,
    forbidden_secrets: tuple[str, ...] = (),
    now: datetime | None = None,
) -> None:
    ctx.task_manager._append_audit_strict(
        tenant_id=user.tenant_id,
        task_id=_vault_admin_task_id(user.tenant_id, credential_id),
        step_index=0,
        actor_role=user.role,
        actor_id=user.user_id,
        event_kind=event_kind,
        target_url="",
        payload=payload,
        forbidden_secrets=forbidden_secrets,
        created_at=now,
    )


def _verify_sensitive_reauth(
    ctx: "BackendContext",
    user: AuthenticatedUser,
    current_password: str,
    *,
    limiter: _ReauthFailureLimiter,
    audit_fn: Callable[[AuditEventKind, dict[str, Any]], None],
    rate_limit_reason: str,
    rate_limit_detail: str,
    reauth_failed_event: AuditEventKind,
) -> None:
    key = f"{user.tenant_id}:{user.user_id}"
    if limiter.exceeded(key):
        audit_fn(AuditEventKind.SECURITY_ALERT, {"reason": rate_limit_reason})
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=rate_limit_detail,
        )
    try:
        ctx.auth_store.authenticate_user(user.tenant_id, user.username, current_password)
    except AuthenticationError:
        limiter.record_failure(key)
        audit_fn(reauth_failed_event, {"reason": "REAUTH_FAILED"})
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="当前登录口令再验证失败",
        ) from None


def _verify_allowlist_reauth(
    ctx: "BackendContext",
    user: AuthenticatedUser,
    current_password: str,
    profile_id: str,
    *,
    now: datetime | None = None,
) -> None:
    _verify_sensitive_reauth(
        ctx,
        user,
        current_password,
        limiter=ctx.allowlist_reauth_limiter,
        audit_fn=lambda kind, payload: _audit_allowlist_event(ctx, user, kind, profile_id, payload, now=now),
        rate_limit_reason="ALLOWLIST_PROFILE_REAUTH_RATE_LIMITED",
        rate_limit_detail="白名单写操作口令再验证失败次数过多，请 60 秒后重试",
        reauth_failed_event=AuditEventKind.ALLOWLIST_PROFILE_REAUTH_FAILED,
    )


def _verify_vault_reauth(
    ctx: "BackendContext",
    user: AuthenticatedUser,
    current_password: str,
    credential_id: str,
    *,
    now: datetime | None = None,
) -> None:
    _verify_sensitive_reauth(
        ctx,
        user,
        current_password,
        limiter=ctx.vault_reauth_limiter,
        audit_fn=lambda kind, payload: _audit_vault_event(ctx, user, kind, credential_id, payload, now=now),
        rate_limit_reason="VAULT_CREDENTIAL_REAUTH_RATE_LIMITED",
        rate_limit_detail="托管账号写操作口令再验证失败次数过多，请 60 秒后重试",
        reauth_failed_event=AuditEventKind.VAULT_CREDENTIAL_REAUTH_FAILED,
    )


def create_backend_app(
    *,
    settings: AppSettings | None = None,
    jwt_secret: str | bytes | None = None,
    approval_hmac_secret: str | bytes | None = None,
    vault_master_key: str | bytes | None = None,
    llm_gateway: LLMGateway | None = None,
    allowlist_guard: DomainAllowlistGuard | None = None,
    browser_pool: AsyncBrowserPool | None = None,
    vault: CredentialVault | None = None,
    executor: ActionExecutor | None = None,
    orchestrator: AgentOrchestrator | None = None,
    frame_store: AuditFrameStore | None = None,
    chain_store: AuditChainStore | None = None,
    script_store: DistilledScriptStore | None = None,
    start_background_reaper: bool = True,
    model_probe_fn: Callable[..., dict[str, Any]] | None = None,
    pdf_renderer: PdfRenderer | None = None,
) -> FastAPI:
    """构建 W08 多租户 FastAPI 后端应用；JWT/Vault/HMAC 任一主密钥缺失或过短将 fail-closed 拒启。"""
    cfg = settings or AppSettings.from_env()
    root_logger = logging.getLogger()
    has_root_stream = any(type(h) is logging.StreamHandler for h in root_logger.handlers)
    for _pkg_name in ("core", "backend"):
        pkg_logger = logging.getLogger(_pkg_name)
        pkg_logger.propagate = True
        if pkg_logger.level == logging.NOTSET or pkg_logger.level > logging.INFO:
            pkg_logger.setLevel(logging.INFO)
        has_pkg_stream = any(type(h) is logging.StreamHandler for h in pkg_logger.handlers)
        if not has_pkg_stream and not has_root_stream:
            stream_handler = logging.StreamHandler()
            stream_handler.setLevel(logging.INFO)
            stream_handler.setFormatter(
                logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
            )
            pkg_logger.addHandler(stream_handler)
    auth_store = AuthStore(
        db_path=cfg.backend_db_path,
        jwt_secret=jwt_secret,
        settings=cfg,
        vault_master_key=vault_master_key,
        vault_master_key_env=cfg.vault_master_key_env,
    )
    state_store = BackendStateStore(engine=auth_store.engine)
    eff_chain_store = chain_store or AuditChainStore(settings=cfg)
    eff_frame_store = frame_store or AuditFrameStore(settings=cfg)
    eff_script_store = script_store or DistilledScriptStore(settings=cfg)
    eff_script_store.backfill_script_owners_from_tasks(
        {t.task_id: t.initiator_id for t in state_store.list_all_tasks()}
    )
    audit_gateway = TenantAuditGateway(eff_chain_store, state_store)

    def _audit_owner_violation(
        actor: AuthenticatedUser,
        resource_label: str,
        owner_user_id: str | None,
        resource_id: str | None,
    ) -> None:
        """W13.4：同租户内归属越权与跨租户越权同级，拒绝前写 SECURITY_ALERT（fail-closed，写失败即 503）。"""
        audit_gateway.append_tenant_event(
            tenant_id=actor.tenant_id,
            task_id=f"owner-violation:{actor.user_id}",
            actor_role=actor.role,
            actor_id=actor.user_id,
            event_kind=AuditEventKind.SECURITY_ALERT,
            payload={
                "reason": "OWNER_ISOLATION_VIOLATION",
                "resource_label": resource_label,
                "resource_id": resource_id,
                "owner_user_id": owner_user_id,
            },
        )

    set_owner_violation_auditor(_audit_owner_violation)

    eff_guard = allowlist_guard or DomainAllowlistGuard()
    eff_vault = vault or CredentialVault(
        cfg.vault_db_path,
        master_key=vault_master_key,
        master_key_env=cfg.vault_master_key_env,
        settings=cfg,
    )
    if executor is not None:
        eff_executor = executor
    else:
        safety_policy = SafetyPolicyStore(cfg.safety_policy_path)
        authority = ApprovalAuthority(
            approval_hmac_secret,
            env_name=cfg.approval_hmac_secret_env,
            allowed_approver_roles=safety_policy.allowed_approver_roles,
        )
        eff_executor = ActionExecutor(
            approval_authority=authority,
            safety_gate=SafetyGate(safety_policy),
            axtree_extractor=AXTreeExtractor(
                include_offscreen=cfg.axtree_include_offscreen,
                max_nodes=cfg.axtree_max_nodes,
            ),
            vault=eff_vault,
        )

    eff_gateway = llm_gateway or LLMGateway(settings=cfg)
    eff_orchestrator = orchestrator or AgentOrchestrator(
        llm_gateway=eff_gateway,
        action_executor=eff_executor,
        default_tier=cfg.default_tier,
    )
    eff_pool = browser_pool or AsyncBrowserPool(cfg, eff_guard)
    sse_bus = TaskEventBus()
    task_lock_holder: list[BackendTaskManager] = []
    live_hub = LiveStreamHub(
        frame_store=eff_frame_store,
        state_store=state_store,
        audit_gateway=audit_gateway,
        som_renderer=eff_executor.som_renderer,
        axtree_extractor=eff_executor.axtree_extractor,
        stream_interval_ms=cfg.live_stream_interval_ms,
        get_task_lock_fn=lambda tid: task_lock_holder[0].get_task_lock(tid),
        get_forbidden_secrets_fn=lambda tid: task_lock_holder[0].get_forbidden_secrets_for_task(tid),
    )
    task_manager = BackendTaskManager(
        settings=cfg,
        auth_store=auth_store,
        state_store=state_store,
        audit_gateway=audit_gateway,
        sse_bus=sse_bus,
        live_hub=live_hub,
        browser_pool=eff_pool,
        vault=eff_vault,
        executor=eff_executor,
        orchestrator=eff_orchestrator,
        frame_store=eff_frame_store,
        script_store=eff_script_store,
    )
    task_lock_holder.append(task_manager)
    batch_manager = BatchManager(
        settings=cfg,
        auth_store=auth_store,
        state_store=state_store,
        task_manager=task_manager,
        llm_gateway=eff_gateway,
    )
    task_manager.set_batch_terminal_callback(batch_manager.on_task_terminal)
    report_exporter = AuditReportExporter(
        settings=cfg,
        auth_store=auth_store,
        state_store=state_store,
        audit_gateway=audit_gateway,
        frame_store=eff_frame_store,
        vault=eff_vault,
        pdf_renderer=pdf_renderer,
    )
    ctx = BackendContext(
        settings=cfg,
        auth_store=auth_store,
        state_store=state_store,
        audit_gateway=audit_gateway,
        sse_bus=sse_bus,
        live_hub=live_hub,
        browser_pool=eff_pool,
        vault=eff_vault,
        executor=eff_executor,
        orchestrator=eff_orchestrator,
        frame_store=eff_frame_store,
        chain_store=eff_chain_store,
        script_store=eff_script_store,
        task_manager=task_manager,
        batch_manager=batch_manager,
        report_exporter=report_exporter,
        llm_gateway=eff_gateway,
        model_probe_fn=model_probe_fn,
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        try:
            audit_gateway.reconcile_all_task_projections()
        except Exception as exc:
            _LOGGER.warning("Startup chain projection reconciliation skipped: %s", exc)
        try:
            eff_script_store.reconcile_script_states_from_audit(eff_chain_store)
            eff_script_store.prune_expired_source_traces(cfg.task_source_trace_ttl_days)
        except Exception as exc:
            _LOGGER.warning("Startup script store reconciliation/prune skipped: %s", exc)
        try:
            batch_manager.reconcile_interrupted_batches()
        except Exception as exc:
            _LOGGER.warning("Startup batch queue reconciliation skipped: %s", exc)
        if start_background_reaper:
            await task_manager.start_reaper()
            await batch_manager.start()
        if cfg.bulk_collect_scheduler_enabled and getattr(ctx, "bulk_collector", None) is not None:
            await ctx.bulk_collector.start_scheduler()
        try:
            yield
        finally:
            if getattr(ctx, "bulk_collector", None) is not None:
                await ctx.bulk_collector.stop_scheduler()
            await batch_manager.stop()
            await task_manager.stop()
            await eff_pool.close()
            eff_script_store.close()
            eff_vault.close()
            eff_chain_store.close()
            auth_store.close()

    app = FastAPI(title="行者 · WebOperon Multi-Tenant Backend", version=APP_VERSION, lifespan=_lifespan)
    app.state.backend_ctx = ctx

    @app.exception_handler(AuditPersistenceError)
    async def _audit_persistence_failed_handler(_request: Request, exc: AuditPersistenceError) -> JSONResponse:
        """W13.4：审计写链失败一律 fail-closed 拒绝服务（503），覆盖所有路由（含 except 块内抛出的归属越权审计失败）。"""
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"error_code": "AUDIT_PERSISTENCE_FAILED", "detail": str(exc)},
        )

    app.add_middleware(
        _HttpTrafficLogASGI,
        state_store=state_store,
        max_rows=cfg.traffic_log_max_rows,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(cfg.cors_allowed_origins),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def _authenticate_bearer_with_traffic_state(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> AuthenticatedUser:
        user = authenticate_bearer_request(request, authorization=authorization)
        request.state.traffic_tenant_id = user.tenant_id
        request.state.traffic_user_id = user.user_id
        request.state.traffic_actor_role = user.role
        return user

    app.dependency_overrides[authenticate_bearer_request] = _authenticate_bearer_with_traffic_state

    # ---------- 系统与健康 ----------

    @app.get("/health")
    def health(request: Request) -> Any:
        cur_ctx = _get_ctx(request)
        try:
            with cur_ctx.auth_store.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return {
                "status": "ok",
                "database": "ok",
                "db_dialect": cur_ctx.auth_store.engine.dialect.name,
                "version": APP_VERSION,
            }
        except Exception as exc:
            _LOGGER.warning("Health probe database check failed: %s", exc)
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "unhealthy", "database": "error"},
            )

    @app.get("/api/v1/system/status")
    def system_status(
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        cur_ctx = _get_ctx(request)
        return {
            "status": "running",
            "tenant_id": user.tenant_id,
            "model_env": cur_ctx.settings.model_env,
            "browser_pool": cur_ctx.browser_pool.pool_status(),
            "audit_disk_bytes": cur_ctx.frame_store.disk_usage_bytes(),
        }

    # ---------- 认证与 60s 可续连流票据 ----------

    @app.get("/api/v1/auth/captcha", response_model=CaptchaResponse)
    def auth_captcha(request: Request) -> Any:
        cur_ctx = _get_ctx(request)
        client_host = request.client.host if request.client is not None else None
        client_ip = _extract_client_ip(request.headers, client_host)
        if not cur_ctx.captcha_rate_limiter.allow(f"cap:{client_ip}", 30):
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"error_code": "RATE_LIMITED", "detail": "获取图形验证码过于频繁，请稍后再试"},
            )
        captcha_id, image_base64, expires_in_sec = cur_ctx.captcha_store.issue()
        return CaptchaResponse(
            captcha_id=captcha_id,
            image_base64=image_base64,
            expires_in_sec=expires_in_sec,
        )

    @app.post("/api/v1/auth/login", response_model=TokenResponse)
    def auth_login(req: LoginRequest, request: Request) -> Any:
        cur_ctx = _get_ctx(request)
        cfg = cur_ctx.settings
        tenant_row = cur_ctx.auth_store.get_tenant_or_none(req.tenant_id)
        eff_captcha, eff_agreement = _resolve_login_switches(cfg, tenant_row)
        if eff_agreement and req.agreement_accepted is not True:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={
                    "error_code": "AGREEMENT_REQUIRED",
                    "detail": "请先阅读并同意《用户服务协议》与《隐私保护条例》",
                },
            )
        has_explicit_captcha = (req.captcha_id is not None) or (req.captcha_code is not None)
        if eff_captcha or has_explicit_captcha:
            if not cur_ctx.captcha_store.verify_and_consume(req.captcha_id, req.captcha_code):
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={
                        "error_code": "CAPTCHA_INVALID",
                        "detail": "图形验证码错误或已过期，请刷新后重试",
                    },
                )
        try:
            user_row = cur_ctx.auth_store.authenticate_user(req.tenant_id, req.username, req.password)
        except AuthenticationError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from None
        request.state.traffic_tenant_id = user_row.tenant_id
        request.state.traffic_user_id = user_row.user_id
        request.state.traffic_actor_role = user_row.role
        token, exp_iso = cur_ctx.auth_store.issue_access_token(user_row)
        return TokenResponse(
            access_token=token,
            expires_at_iso=exp_iso,
            user=_to_user_profile(user_row),
        )

    @app.get(
        "/api/v1/auth/login-options",
        response_model=LoginOptionsResponse,
        response_model_exclude_none=True,
    )
    def auth_login_options(
        request: Request,
        tenant_id: str | None = Query(default=None),
    ) -> LoginOptionsResponse:
        cur_ctx = _get_ctx(request)
        cfg = cur_ctx.settings
        lookup_tid = (tenant_id if tenant_id is not None else cfg.demo_login_tenant_id).strip()
        tenant_row = cur_ctx.auth_store.get_tenant_or_none(lookup_tid) if lookup_tid else None
        eff_captcha, eff_agreement = _resolve_login_switches(cfg, tenant_row)
        include_security = (tenant_id is not None) or eff_captcha or eff_agreement
        sec_kwargs: dict[str, Any] = (
            {
                "captcha_required": eff_captcha,
                "agreement_required": eff_agreement,
                "agreement_version": "v1.0",
            }
            if include_security
            else {}
        )
        brand_dict = cur_ctx.auth_store.get_tenant_branding(lookup_tid)
        has_custom_branding = bool(
            brand_dict.get("brand_title")
            or brand_dict.get("brand_subtitle")
            or brand_dict.get("brand_logo_data_url")
            or (brand_dict.get("brand_theme") not in (None, "", "light"))
        )
        if (tenant_id is not None) or has_custom_branding:
            sec_kwargs["branding"] = TenantBrandingPublicResponse(
                brand_title=str(brand_dict.get("brand_title") or ""),
                brand_subtitle=str(brand_dict.get("brand_subtitle") or ""),
                brand_logo_data_url=brand_dict.get("brand_logo_data_url"),
                brand_theme=brand_dict.get("brand_theme", "light"),  # type: ignore[arg-type]
            )
        if not cfg.demo_login_enabled or len(cfg.demo_login_password.get_secret_value()) < 8:
            return LoginOptionsResponse(
                demo_login_enabled=False,
                tenant_id="",
                accounts=[],
                **sec_kwargs,
            )
        return LoginOptionsResponse(
            demo_login_enabled=True,
            tenant_id=cfg.demo_login_tenant_id.strip(),
            accounts=[
                DemoAccountOptionResponse(
                    username=uname,
                    role=role,  # type: ignore[arg-type]
                    label=label,
                )
                for uname, role, label in DEMO_LOGIN_ACCOUNTS
            ],
            **sec_kwargs,
        )

    @app.post("/api/v1/auth/demo-login", response_model=TokenResponse)
    def auth_demo_login(req: DemoLoginRequest, request: Request) -> TokenResponse:
        cur_ctx = _get_ctx(request)
        cfg = cur_ctx.settings
        raw_pw = cfg.demo_login_password.get_secret_value()
        if not cfg.demo_login_enabled or len(raw_pw) < 8:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="演示快捷登录未启用")

        clean_uname = req.username.strip()
        if clean_uname not in _DEMO_LOGIN_USERNAMES:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="演示账号不在允许列表")

        fixed_tid = cfg.demo_login_tenant_id.strip()
        try:
            user_row = cur_ctx.auth_store.authenticate_user(fixed_tid, clean_uname, raw_pw)
        except AuthenticationError:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="演示账号未就绪或密码不匹配") from None

        request.state.traffic_tenant_id = user_row.tenant_id
        request.state.traffic_user_id = user_row.user_id
        request.state.traffic_actor_role = user_row.role
        token, exp_iso = cur_ctx.auth_store.issue_access_token(user_row)
        client_host = request.client.host if request.client is not None else "unknown"
        _LOGGER.warning("DEMO_LOGIN tenant=%s username=%s client=%s", user_row.tenant_id, user_row.username, client_host)
        return TokenResponse(
            access_token=token,
            expires_at_iso=exp_iso,
            user=_to_user_profile(user_row),
        )

    @app.post("/api/v1/auth/change-password")
    def auth_change_password(
        req: ChangePasswordRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        cur_ctx = _get_ctx(request)
        cur_pw = req.current_password.get_secret_value()
        new_pw = req.new_password.get_secret_value()
        key = f"{user.tenant_id}:{user.user_id}"
        if cur_ctx.change_password_limiter.exceeded(key):
            _audit_auth_admin_event(
                cur_ctx,
                user,
                AuditEventKind.SECURITY_ALERT,
                user.user_id,
                {"reason": "CHANGE_PASSWORD_RATE_LIMITED", "target_user_id": user.user_id},
            )
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "error_code": "REAUTH_RATE_LIMITED",
                    "detail": "原密码验证失败次数过多，请 60 秒后重试",
                },
            )
        try:
            cur_ctx.auth_store.authenticate_user(user.tenant_id, user.username, cur_pw)
        except AuthenticationError:
            cur_ctx.change_password_limiter.record_failure(key)
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"error_code": "INVALID_CURRENT_PASSWORD", "detail": "当前密码不正确"},
            )
        cur_ctx.change_password_limiter.clear(key)
        if new_pw == cur_pw:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={
                    "error_code": "PASSWORD_POLICY_VIOLATION",
                    "detail": "新密码不能与当前密码相同",
                },
            )
        try:
            row, old_hash = cur_ctx.auth_store.change_own_password(
                tenant_id=user.tenant_id,
                user_id=user.user_id,
                new_password=new_pw,
            )
        except PasswordPolicyViolationError as exc:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error_code": "PASSWORD_POLICY_VIOLATION", "detail": str(exc)},
            )
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="用户不存在") from None

        try:
            _audit_auth_admin_event(
                cur_ctx,
                user,
                AuditEventKind.USER_PASSWORD_CHANGED,
                row.user_id,
                {"target_user_id": row.user_id, "username": row.username},
            )
        except AuditPersistenceError as exc:
            with suppress(Exception):
                cur_ctx.auth_store.restore_user_password_hash(
                    tenant_id=user.tenant_id,
                    user_id=row.user_id,
                    password_hash=old_hash,
                )
            return _audit_persistence_failed_response(exc)
        return {"status": "ok", "user_id": row.user_id, "username": row.username}

    @app.get("/api/v1/auth/me", response_model=UserProfileResponse)
    def auth_me(request: Request, user=Depends(authenticate_bearer_request)) -> UserProfileResponse:
        row = _get_ctx(request).auth_store.get_user(user.user_id)
        return _to_user_profile(row if row is not None else user)

    @app.post("/api/v1/auth/stream-ticket", response_model=StreamTicketResponse)
    def issue_stream_ticket(
        req: StreamTicketRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> StreamTicketResponse:
        assert_permission(user, PERM_STREAM_TICKET)
        if req.channel == "ws":
            assert_permission(user, PERM_LIVE_VIEW)
        else:
            assert_permission(user, PERM_TASK_READ)
        cur_ctx = _get_ctx(request)
        try:
            task_row = cur_ctx.state_store.get_task_for_tenant(req.task_id, tenant_id=user.tenant_id)
            assert_owner_or_admin(user, task_row.initiator_id, resource_label="任务", resource_id=task_row.task_id)
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=req.task_id)

        ticket, ttl_sec, exp_iso = cur_ctx.auth_store.issue_stream_ticket(
            user,
            task_id=req.task_id,
            channel=req.channel,
        )
        return StreamTicketResponse(
            ticket=ticket,
            task_id=req.task_id,
            channel=req.channel,
            ttl_sec=ttl_sec,
            expires_at_iso=exp_iso,
        )

    # ---------- 租户治理与白名单 ----------

    @app.get("/api/v1/tenant/policy", response_model=TenantPolicyResponse)
    def get_tenant_policy(request: Request, user=Depends(authenticate_bearer_request)) -> TenantPolicyResponse:
        assert_permission(user, PERM_TASK_READ)
        cur_ctx = _get_ctx(request)
        pol = cur_ctx.auth_store.get_tenant_policy(user.tenant_id)
        return _tenant_policy_response(pol, cur_ctx.settings)

    @app.patch("/api/v1/tenant/policy", response_model=TenantPolicyResponse)
    def update_tenant_policy(
        req: TenantPolicyUpdateRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        before_pol = cur_ctx.auth_store.get_tenant_policy(user.tenant_id)
        before_snap = _tenant_policy_snapshot(before_pol)
        clear_thresh = "dual_review_amount_threshold_yuan" in req.model_fields_set and req.dual_review_amount_threshold_yuan is None
        pol = cur_ctx.auth_store.update_tenant_policy(
            user.tenant_id,
            dual_review_enabled=req.dual_review_enabled,
            dual_review_amount_threshold_yuan=req.dual_review_amount_threshold_yuan,  # type: ignore[arg-type]
            clear_threshold=clear_thresh,
            strict_admin_approval=req.strict_admin_approval,
            strict_allowlist_mode=req.strict_allowlist_mode,
            allow_user_byok=req.allow_user_byok,
            free_browse_allow_private_ip=req.free_browse_allow_private_ip,
            set_free_browse_allow_private_ip=("free_browse_allow_private_ip" in req.model_fields_set),
            login_captcha_required=req.login_captcha_required,
            set_login_captcha=("login_captcha_required" in req.model_fields_set),
            login_agreement_required=req.login_agreement_required,
            set_login_agreement=("login_agreement_required" in req.model_fields_set),
            password_min_length=req.password_min_length,
            password_require_upper=req.password_require_upper,
            password_require_lower=req.password_require_lower,
            password_require_digit=req.password_require_digit,
            password_require_special=req.password_require_special,
        )
        after_snap = _tenant_policy_snapshot(pol)
        try:
            _audit_auth_admin_event(
                cur_ctx,
                user,
                AuditEventKind.TENANT_POLICY_UPDATED,
                user.tenant_id,
                {"before": before_snap, "after": after_snap},
            )
        except AuditPersistenceError as exc:
            with suppress(Exception):
                cur_ctx.auth_store.restore_tenant_policy_snapshot(user.tenant_id, before_snap)
            return _audit_persistence_failed_response(exc)
        changed_byok = bool(before_pol.allow_user_byok) != bool(pol.allow_user_byok)
        changed_strict = bool(before_pol.strict_admin_approval) != bool(pol.strict_admin_approval)
        changed_allowlist_mode = bool(getattr(before_pol, "strict_allowlist_mode", True)) != bool(
            getattr(pol, "strict_allowlist_mode", True)
        )
        eff_priv_before = _resolve_free_browse_private_ip(cur_ctx.settings, before_pol)
        eff_priv_after = _resolve_free_browse_private_ip(cur_ctx.settings, pol)
        changed_private_ip = (
            getattr(before_pol, "free_browse_allow_private_ip", None)
            != getattr(pol, "free_browse_allow_private_ip", None)
            or eff_priv_before != eff_priv_after
        )
        if changed_byok or changed_strict or changed_allowlist_mode or changed_private_ip:
            changes: list[str] = []
            if changed_byok:
                changes.append(f"允许个人自备模型密钥已调整为{'开启' if pol.allow_user_byok else '关闭'}")
            if changed_strict:
                changes.append(f"严格人工复核模式已调整为{'开启' if pol.strict_admin_approval else '关闭'}")
            if changed_allowlist_mode:
                changes.append(
                    "网址访问管控模式已调整为"
                    + ("严格网站规则模式" if pol.strict_allowlist_mode else "允许自由访问任意网址")
                )
            if changed_private_ip:
                changes.append(
                    "自由访问内网/局域网地址已调整为"
                    + ("允许" if eff_priv_after else "禁止")
                )
            active_uids = [r.user_id for r in cur_ctx.auth_store.list_users(user.tenant_id, active=True)]
            _notify_permission_best_effort(
                cur_ctx,
                tenant_id=user.tenant_id,
                user_ids=active_uids,
                title="租户权限策略已更新",
                content="；".join(changes) + "。",
                related_type="policy",
                related_id=user.tenant_id,
            )
        return _tenant_policy_response(pol, cur_ctx.settings)

    @app.get("/api/v1/tenant/users", response_model=list[UserProfileResponse])
    def list_tenant_users(
        request: Request,
        q: str | None = Query(default=None),
        role: str | None = Query(default=None),
        active: bool | None = Query(default=None),
        department_code: str | None = Query(default=None),
        sort_by: str = Query(default="created_at"),
        sort_order: str = Query(default="asc"),
        user=Depends(authenticate_bearer_request),
    ) -> list[UserProfileResponse]:
        assert_permission(user, PERM_TENANT_MANAGE)
        if sort_by not in ("created_at", "username", "role"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"不支持的用户排序字段 {sort_by!r}")
        if sort_order.lower() not in ("asc", "desc"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"不支持的排序方向 {sort_order!r}")
        eff_role: str | None = None
        if role is not None and role.strip():
            try:
                eff_role = normalize_role(role)
            except ValueError as exc:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
        rows = _get_ctx(request).auth_store.list_users(
            user.tenant_id,
            q=q,
            role=eff_role,
            active=active,
            department_code=department_code,
            sort_by=sort_by,
            sort_order=sort_order,
        )
        return [_to_user_profile(r) for r in rows]

    @app.post("/api/v1/tenant/users", response_model=UserProfileResponse, status_code=201)
    def create_tenant_user(
        req: CreateUserRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        dept_code = _validate_optional_dict_code(
            cur_ctx,
            tenant_id=user.tenant_id,
            dict_type="department",
            code=req.department_code,
        )
        pos_code = _validate_optional_dict_code(
            cur_ctx,
            tenant_id=user.tenant_id,
            dict_type="position",
            code=req.position_code,
        )
        try:
            row = cur_ctx.auth_store.create_user(
                tenant_id=user.tenant_id,
                username=req.username,
                password=req.password,
                role=req.role,
                display_name=req.display_name,
                department_code=dept_code,
                position_code=pos_code,
            )
        except PasswordPolicyViolationError as exc:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error_code": "PASSWORD_POLICY_VIOLATION", "detail": str(exc)},
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
        try:
            _audit_auth_admin_event(
                cur_ctx,
                user,
                AuditEventKind.USER_CREATED,
                row.user_id,
                {
                    "target_user_id": row.user_id,
                    "username": row.username,
                    "role": row.role,
                    "display_name": row.display_name,
                    "department_code": row.department_code,
                    "position_code": row.position_code,
                },
            )
        except AuditPersistenceError as exc:
            with suppress(Exception):
                cur_ctx.auth_store.delete_user(tenant_id=user.tenant_id, user_id=row.user_id)
            return _audit_persistence_failed_response(exc)
        return _to_user_profile(row)

    @app.patch("/api/v1/tenant/users/{user_id}", response_model=UserProfileResponse)
    def update_tenant_user(
        user_id: str,
        req: UpdateUserRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        set_dept = "department_code" in req.model_fields_set
        set_pos = "position_code" in req.model_fields_set
        eff_dept = (
            _validate_optional_dict_code(
                cur_ctx,
                tenant_id=user.tenant_id,
                dict_type="department",
                code=req.department_code,
            )
            if set_dept
            else None
        )
        eff_pos = (
            _validate_optional_dict_code(
                cur_ctx,
                tenant_id=user.tenant_id,
                dict_type="position",
                code=req.position_code,
            )
            if set_pos
            else None
        )
        before_row = cur_ctx.auth_store.get_user_for_tenant(tenant_id=user.tenant_id, user_id=user_id)
        before_snap = (
            {
                "active": bool(before_row.active),
                "role": str(before_row.role),
                "display_name": str(before_row.display_name),
                "department_code": getattr(before_row, "department_code", None),
                "position_code": getattr(before_row, "position_code", None),
            }
            if before_row is not None
            else None
        )
        try:
            row = cur_ctx.auth_store.update_user(
                tenant_id=user.tenant_id,
                user_id=user_id,
                active=req.active,
                role=req.role,
                display_name=req.display_name,
                department_code=eff_dept,
                set_department_code=set_dept,
                position_code=eff_pos,
                set_position_code=set_pos,
            )
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="用户不存在") from None
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
        after_snap = {
            "active": bool(row.active),
            "role": str(row.role),
            "display_name": str(row.display_name),
            "department_code": getattr(row, "department_code", None),
            "position_code": getattr(row, "position_code", None),
        }
        try:
            _audit_auth_admin_event(
                cur_ctx,
                user,
                AuditEventKind.USER_UPDATED,
                row.user_id,
                {
                    "target_user_id": row.user_id,
                    "username": row.username,
                    "before": before_snap,
                    "after": after_snap,
                },
            )
        except AuditPersistenceError as exc:
            if before_snap is not None:
                with suppress(Exception):
                    cur_ctx.auth_store.restore_user_snapshot(
                        tenant_id=user.tenant_id,
                        user_id=row.user_id,
                        active=bool(before_snap["active"]),
                        role=str(before_snap["role"]),
                        display_name=str(before_snap["display_name"]),
                        department_code=before_snap.get("department_code"),  # type: ignore[arg-type]
                        set_department_code=True,
                        position_code=before_snap.get("position_code"),  # type: ignore[arg-type]
                        set_position_code=True,
                    )
            return _audit_persistence_failed_response(exc)
        if before_snap is not None and (
            before_snap["role"] != after_snap["role"] or before_snap["active"] != after_snap["active"]
        ):
            parts: list[str] = []
            if before_snap["role"] != after_snap["role"]:
                parts.append(f"角色已由 {before_snap['role']} 变更为 {after_snap['role']}")
            if before_snap["active"] != after_snap["active"]:
                parts.append(f"账号已{'重新启用' if after_snap['active'] else '停用'}")
            _notify_permission_best_effort(
                cur_ctx,
                tenant_id=user.tenant_id,
                user_ids=[row.user_id],
                title="您的账号权限或状态已变更",
                content="；".join(parts) + "。",
                related_type="user",
                related_id=row.user_id,
            )
        return _to_user_profile(row)

    @app.post("/api/v1/tenant/users/{user_id}/reset-password", response_model=UserProfileResponse)
    def reset_tenant_user_password(
        user_id: str,
        req: ResetUserPasswordRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        before_row = cur_ctx.auth_store.get_user_for_tenant(tenant_id=user.tenant_id, user_id=user_id)
        before_hash = before_row.password_hash if before_row is not None else None
        try:
            row = cur_ctx.auth_store.reset_user_password_by_id(
                tenant_id=user.tenant_id,
                user_id=user_id,
                password=req.new_password.get_secret_value(),
            )
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="用户不存在") from None
        except PasswordPolicyViolationError as exc:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error_code": "PASSWORD_POLICY_VIOLATION", "detail": str(exc)},
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
        try:
            _audit_auth_admin_event(
                cur_ctx,
                user,
                AuditEventKind.USER_PASSWORD_RESET,
                row.user_id,
                {"target_user_id": row.user_id, "username": row.username},
            )
        except AuditPersistenceError as exc:
            if before_hash:
                with suppress(Exception):
                    cur_ctx.auth_store.restore_user_password_hash(
                        tenant_id=user.tenant_id,
                        user_id=row.user_id,
                        password_hash=before_hash,
                    )
            return _audit_persistence_failed_response(exc)
        _notify_permission_best_effort(
            cur_ctx,
            tenant_id=user.tenant_id,
            user_ids=[row.user_id],
            title="管理员已重置您的登录密码",
            content="您的账号登录密码已由管理员重置，请使用新密码登录并及时前往个人设置修改。",
            related_type="user",
            related_id=row.user_id,
        )
        return _to_user_profile(row)

    # ---------- 品牌与主题样式 ----------

    @app.get("/api/v1/tenant/branding", response_model=TenantBrandingResponse)
    def get_tenant_branding(
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> TenantBrandingResponse:
        assert_permission(user, PERM_TASK_READ)
        cur_ctx = _get_ctx(request)
        data = cur_ctx.auth_store.get_tenant_branding(user.tenant_id)
        return TenantBrandingResponse(**data)

    @app.put("/api/v1/tenant/branding", response_model=TenantBrandingResponse)
    def update_tenant_branding(
        req: TenantBrandingUpdateRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        before = cur_ctx.auth_store.get_tenant_branding(user.tenant_id)
        try:
            row = cur_ctx.auth_store.update_tenant_branding(
                user.tenant_id,
                brand_title=req.brand_title,
                brand_subtitle=req.brand_subtitle,
                brand_theme=req.brand_theme,
                clear_logo=req.clear_logo,
            )
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="租户不存在") from None
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
        try:
            _audit_auth_admin_event(
                cur_ctx,
                user,
                AuditEventKind.TENANT_POLICY_UPDATED,
                user.tenant_id,
                {
                    "action": "TENANT_BRANDING_UPDATED",
                    "before_theme": before.get("brand_theme"),
                    "after_theme": getattr(row, "brand_theme", "light"),
                    "clear_logo": bool(req.clear_logo),
                },
            )
        except AuditPersistenceError as exc:
            with suppress(Exception):
                cur_ctx.auth_store.restore_tenant_branding_snapshot(user.tenant_id, before)
            return _audit_persistence_failed_response(exc)
        return TenantBrandingResponse(**cur_ctx.auth_store.get_tenant_branding(user.tenant_id))

    @app.post("/api/v1/tenant/branding/logo", response_model=TenantBrandingResponse)
    async def upload_tenant_branding_logo(
        request: Request,
        file: UploadFile = File(...),
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        raw = await file.read(512 * 1024 + 1)
        data_url = _process_branding_logo_bytes(
            raw,
            filename=str(file.filename or ""),
            content_type=str(file.content_type or ""),
        )
        before = cur_ctx.auth_store.get_tenant_branding(user.tenant_id)
        try:
            cur_ctx.auth_store.update_tenant_logo(user.tenant_id, logo_data_url=data_url)
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="租户不存在") from None
        try:
            _audit_auth_admin_event(
                cur_ctx,
                user,
                AuditEventKind.TENANT_POLICY_UPDATED,
                user.tenant_id,
                {"action": "TENANT_BRANDING_LOGO_UPDATED", "byte_len": len(raw)},
            )
        except AuditPersistenceError as exc:
            with suppress(Exception):
                cur_ctx.auth_store.restore_tenant_branding_snapshot(user.tenant_id, before)
            return _audit_persistence_failed_response(exc)
        return TenantBrandingResponse(**cur_ctx.auth_store.get_tenant_branding(user.tenant_id))

    # ---------- 全局站内通知中心 ----------

    @app.get("/api/v1/notifications", response_model=NotificationListResponse)
    def list_notifications(
        request: Request,
        category: NotificationCategoryKind | None = Query(default=None),
        unread_only: bool = Query(default=False),
        limit: int = Query(default=30, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        user=Depends(authenticate_bearer_request),
    ) -> NotificationListResponse:
        assert_permission(user, PERM_TASK_READ)
        cur_ctx = _get_ctx(request)
        res = cur_ctx.state_store.list_notifications(
            tenant_id=user.tenant_id,
            user_id=user.user_id,
            category=category,
            unread_only=unread_only,
            limit=limit,
            offset=offset,
        )
        return NotificationListResponse(
            unread_count=int(res["unread_count"]),
            total=int(res["total"]),
            items=[NotificationItemResponse(**it) for it in res["items"]],
        )

    @app.post("/api/v1/notifications/{notification_id}/read", response_model=NotificationItemResponse)
    def mark_notification_read(
        notification_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> NotificationItemResponse:
        assert_permission(user, PERM_TASK_READ)
        cur_ctx = _get_ctx(request)
        try:
            row = cur_ctx.state_store.mark_notification_read(
                tenant_id=user.tenant_id,
                user_id=user.user_id,
                notification_id=notification_id,
            )
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="通知不存在") from None
        return NotificationItemResponse(
            notification_id=row.notification_id,
            tenant_id=row.tenant_id,
            user_id=row.user_id,
            category=row.category,  # type: ignore[arg-type]
            title=row.title,
            content=row.content,
            related_type=row.related_type,
            related_id=row.related_id,
            is_read=bool(row.is_read),
            read_at_iso=str(row.read_at_iso) if row.read_at_iso else None,
            created_at_iso=str(row.created_at_iso),
        )

    @app.post("/api/v1/notifications/read-all")
    def mark_all_notifications_read(
        request: Request,
        req: NotificationReadAllRequest | None = Body(default=None),
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_READ)
        cur_ctx = _get_ctx(request)
        updated = cur_ctx.state_store.mark_all_notifications_read(
            tenant_id=user.tenant_id,
            user_id=user.user_id,
            category=(req.category if req is not None else None),
        )
        return {"status": "ok", "updated": int(updated)}

    # ---------- 数据字典管理 ----------

    @app.get("/api/v1/tenant/dictionaries", response_model=list[TenantDictionaryItemResponse])
    def list_tenant_dictionaries(
        request: Request,
        dict_type: DictionaryTypeKind | None = Query(default=None),
        include_disabled: bool = Query(default=False),
        user=Depends(authenticate_bearer_request),
    ) -> list[TenantDictionaryItemResponse]:
        assert_permission(user, PERM_TASK_READ)
        rows = _get_ctx(request).state_store.list_dictionaries(
            user.tenant_id,
            dict_type=dict_type,
            include_disabled=include_disabled,
        )
        return [_to_tenant_dict_item(r) for r in rows]

    @app.post(
        "/api/v1/tenant/dictionaries",
        response_model=TenantDictionaryItemResponse,
        status_code=201,
    )
    def create_tenant_dictionary(
        req: TenantDictionaryCreateRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> TenantDictionaryItemResponse:
        assert_permission(user, PERM_TENANT_MANAGE)
        try:
            row = _get_ctx(request).state_store.create_dictionary(
                tenant_id=user.tenant_id,
                dict_type=req.dict_type,
                code=req.code,
                label=req.label,
                sort_order=req.sort_order,
                enabled=req.enabled,
                created_by=user.user_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
        return _to_tenant_dict_item(row)

    @app.put("/api/v1/tenant/dictionaries/{dict_id}", response_model=TenantDictionaryItemResponse)
    def update_tenant_dictionary(
        dict_id: str,
        req: TenantDictionaryUpdateRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> TenantDictionaryItemResponse:
        assert_permission(user, PERM_TENANT_MANAGE)
        try:
            row = _get_ctx(request).state_store.update_dictionary(
                tenant_id=user.tenant_id,
                dict_id=dict_id,
                label=req.label,
                sort_order=req.sort_order,
                enabled=req.enabled,
            )
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="字典项不存在") from None
        return _to_tenant_dict_item(row)

    @app.post("/api/v1/tenant/dictionaries/{dict_id}/toggle", response_model=TenantDictionaryItemResponse)
    def toggle_tenant_dictionary(
        dict_id: str,
        request: Request,
        req: TenantDictionaryToggleRequest | None = Body(default=None),
        user=Depends(authenticate_bearer_request),
    ) -> TenantDictionaryItemResponse:
        assert_permission(user, PERM_TENANT_MANAGE)
        try:
            row = _get_ctx(request).state_store.toggle_dictionary(
                tenant_id=user.tenant_id,
                dict_id=dict_id,
                enabled=(req.enabled if req is not None else None),
            )
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="字典项不存在") from None
        return _to_tenant_dict_item(row)

    @app.get("/api/v1/allowlist/profiles")
    def list_allowlist_profiles(request: Request, user=Depends(authenticate_bearer_request)) -> list[dict[str, Any]]:
        assert_permission(user, PERM_ALLOWLIST_READ)
        return _get_ctx(request).task_manager.list_allowlist_profiles_for_tenant(user.tenant_id)

    @app.post("/api/v1/allowlist/check")
    def check_allowlist(
        req: AllowlistCheckRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_ALLOWLIST_CHECK)
        ctx = _get_ctx(request)
        if req.profile_id == FREE_BROWSE_PROFILE_ID:
            if ctx.task_manager.is_strict_allowlist_mode(user.tenant_id):
                try:
                    ctx.task_manager._append_audit_strict(
                        tenant_id=user.tenant_id,
                        task_id=f"sec_allowlist_{secrets.token_hex(6)}",
                        step_index=0,
                        actor_role=user.role,
                        actor_id=user.user_id,
                        event_kind=AuditEventKind.SECURITY_ALERT,
                        target_url=req.url,
                        payload={
                            "reason": "FREE_BROWSE_DISABLED",
                            "profile_id": req.profile_id,
                            "detail": "当前企业已开启严格白名单模式，拒绝自由访问模式域名预检",
                        },
                        forbidden_secrets=(),
                    )
                except AuditPersistenceError as exc:
                    return _audit_persistence_failed_response(exc)
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={
                        "error_code": "FREE_BROWSE_DISABLED",
                        "detail": "当前企业已开启严格白名单模式，禁止自由访问未配置网站",
                    },
                )
            try:
                guard = ctx.task_manager.build_free_browse_guard(user.tenant_id)
                dec = guard.assert_allowed(req.url, profile_id=req.profile_id, context=req.context)
                return {
                    "allowed": dec.allowed,
                    "profile_id": dec.profile_id,
                    "matched_scope": dec.matched_scope,
                    "reason": dec.reason,
                }
            except DomainNotAllowedError as exc:
                return {
                    "allowed": False,
                    "profile_id": exc.decision.profile_id,
                    "matched_scope": exc.decision.matched_scope,
                    "reason": exc.decision.reason,
                }
        builtin_ids = {p.profile_id for p in ctx.browser_pool.allowlist_guard.list_profiles()}
        if req.profile_id not in builtin_ids:
            row = ctx.state_store.get_allowlist_profile(user.tenant_id, req.profile_id)
            if row is None:
                other = ctx.state_store.get_allowlist_profile_any_tenant(req.profile_id)
                if other is not None:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="跨租户白名单模板不可用",
                    )
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"未知白名单模板: {req.profile_id}",
                )
            valid_until = datetime.fromisoformat(str(row.valid_until))
            if valid_until.tzinfo is None:
                valid_until = valid_until.replace(tzinfo=UTC)
            if not row.enabled:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="白名单模板已停用")
            if valid_until <= datetime.now(UTC):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="白名单模板已过期")
        try:
            guard = ctx.task_manager.resolve_allowlist_guard(user.tenant_id, req.profile_id)
            dec = guard.assert_allowed(req.url, profile_id=req.profile_id, context=req.context)
            return {
                "allowed": dec.allowed,
                "profile_id": dec.profile_id,
                "matched_scope": dec.matched_scope,
                "reason": dec.reason,
            }
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from None
        except DomainNotAllowedError as exc:
            return {
                "allowed": False,
                "profile_id": exc.decision.profile_id,
                "matched_scope": exc.decision.matched_scope,
                "reason": exc.decision.reason,
            }

    @app.post("/api/v1/tenant/allowlist/profiles", status_code=status.HTTP_201_CREATED)
    def create_tenant_allowlist_profile(
        req: TenantAllowlistProfileCreateRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TENANT_MANAGE)
        ctx = _get_ctx(request)
        now = datetime.now(UTC)
        profile_id = req.profile_id.strip()
        _verify_allowlist_reauth(ctx, user, req.current_password.get_secret_value(), profile_id, now=now)
        if profile_id in _RESERVED_ALLOWLIST_PROFILE_IDS or profile_id in {
            p.profile_id for p in ctx.browser_pool.allowlist_guard.list_profiles()
        }:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="内置白名单模板 ID 为保留值")
        if ctx.state_store.get_allowlist_profile(user.tenant_id, profile_id) is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="本租户已存在同名白名单模板")
        other = ctx.state_store.get_allowlist_profile_any_tenant(profile_id)
        if other is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="白名单模板 ID 不可用")
        valid_until = now + timedelta(days=req.valid_days)
        _validate_profile_default_start_url(profile_id, req, valid_until=valid_until, now=now)
        explicit_auth_id = (req.authorization_id or "").strip()
        auto_authorization_id: str | None = None
        if explicit_auth_id:
            auth = ctx.state_store.get_authorization_for_tenant(explicit_auth_id, tenant_id=user.tenant_id)
            if auth is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="指定授权不存在或不属于本租户")
            if auth.allowlist_profile_id != profile_id:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="授权与白名单模板不匹配")
            authorization_id = explicit_auth_id
        else:
            authorization_id = f"AUTH-{profile_id.upper()}-{secrets.token_hex(4)}"
            try:
                ctx.task_manager.register_tenant_authorization(
                    tenant_id=user.tenant_id,
                    authorization_id=authorization_id,
                    grantor_name=user.display_name or user.username,
                    grantee_role=req.grantee_role,
                    allowlist_profile_id=profile_id,
                    allowed_actions=("login", "declare"),
                    max_single_amount_yuan=None,
                    valid_from=now,
                    valid_until=valid_until,
                    now=now,
                )
            except ValueError as exc:
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
            auto_authorization_id = authorization_id
        row = ctx.state_store.upsert_allowlist_profile(
            tenant_id=user.tenant_id,
            profile_id=profile_id,
            name=req.name,
            track=req.track,
            enabled=True,
            authorization_id=authorization_id,
            valid_until=valid_until,
            allowed_hosts=[rule.model_dump() for rule in req.allowed_hosts],
            auth_redirect_hosts=[rule.model_dump() for rule in req.auth_redirect_hosts],
            path_prefixes=req.path_prefixes,
            default_start_url=req.default_start_url,
            actor_user_id=user.user_id,
            now=now,
        )
        try:
            _audit_allowlist_event(
                ctx,
                user,
                AuditEventKind.ALLOWLIST_PROFILE_CREATED,
                profile_id,
                {"before": None, "after": _allowlist_profile_snapshot(row)},
                now=now,
            )
        except AuditPersistenceError as exc:
            _rollback_created_allowlist_profile(
                ctx,
                tenant_id=user.tenant_id,
                profile_id=profile_id,
                auto_authorization_id=auto_authorization_id,
            )
            return _audit_persistence_failed_response(exc)
        return _allowlist_profile_response(row)

    @app.put("/api/v1/tenant/allowlist/profiles/{profile_id}")
    def update_tenant_allowlist_profile(
        profile_id: str,
        req: TenantAllowlistProfileCreateRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TENANT_MANAGE)
        ctx = _get_ctx(request)
        now = datetime.now(UTC)
        clean_pid = profile_id.strip()
        if req.profile_id.strip() != clean_pid:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="请求体 profile_id 与路径不一致")
        _verify_allowlist_reauth(ctx, user, req.current_password.get_secret_value(), clean_pid, now=now)
        row = ctx.state_store.get_allowlist_profile(user.tenant_id, clean_pid)
        if row is None:
            other = ctx.state_store.get_allowlist_profile_any_tenant(clean_pid)
            if other is not None:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="跨租户白名单模板不可用")
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="白名单模板不存在")
        explicit_auth_id = (req.authorization_id or "").strip()
        if explicit_auth_id and explicit_auth_id != row.authorization_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="不允许更换既有模板的授权 ID")
        before = _allowlist_profile_snapshot(row)
        valid_until_next = now + timedelta(days=req.valid_days)
        _validate_profile_default_start_url(clean_pid, req, valid_until=valid_until_next, now=now)
        updated = ctx.state_store.upsert_allowlist_profile(
            tenant_id=user.tenant_id,
            profile_id=clean_pid,
            name=req.name,
            track=req.track,
            enabled=bool(row.enabled),
            authorization_id=row.authorization_id,
            valid_until=valid_until_next,
            allowed_hosts=[rule.model_dump() for rule in req.allowed_hosts],
            auth_redirect_hosts=[rule.model_dump() for rule in req.auth_redirect_hosts],
            path_prefixes=req.path_prefixes,
            default_start_url=req.default_start_url,
            actor_user_id=user.user_id,
            now=now,
        )
        try:
            _audit_allowlist_event(
                ctx,
                user,
                AuditEventKind.ALLOWLIST_PROFILE_UPDATED,
                clean_pid,
                {"before": before, "after": _allowlist_profile_snapshot(updated)},
                now=now,
            )
        except AuditPersistenceError as exc:
            try:
                _restore_allowlist_profile_snapshot(
                    ctx,
                    tenant_id=user.tenant_id,
                    profile_id=clean_pid,
                    before=before,
                    actor_user_id=user.user_id,
                    now=now,
                )
            except Exception:
                _LOGGER.exception("Allowlist rollback: failed to restore updated profile %s/%s", user.tenant_id, clean_pid)
            return _audit_persistence_failed_response(exc)
        return _allowlist_profile_response(updated)

    @app.post("/api/v1/tenant/allowlist/profiles/{profile_id}/disable")
    def disable_tenant_allowlist_profile(
        profile_id: str,
        req: TenantAllowlistProfileDisableRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TENANT_MANAGE)
        ctx = _get_ctx(request)
        now = datetime.now(UTC)
        clean_pid = profile_id.strip()
        _verify_allowlist_reauth(ctx, user, req.current_password.get_secret_value(), clean_pid, now=now)
        row = ctx.state_store.get_allowlist_profile(user.tenant_id, clean_pid)
        if row is None:
            other = ctx.state_store.get_allowlist_profile_any_tenant(clean_pid)
            if other is not None:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="跨租户白名单模板不可用")
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="白名单模板不存在")
        before = _allowlist_profile_snapshot(row)
        updated = ctx.state_store.set_allowlist_profile_enabled(
            tenant_id=user.tenant_id,
            profile_id=clean_pid,
            enabled=False,
            actor_user_id=user.user_id,
            now=now,
        )
        assert updated is not None
        try:
            _audit_allowlist_event(
                ctx,
                user,
                AuditEventKind.ALLOWLIST_PROFILE_DISABLED,
                clean_pid,
                {"before": before, "after": _allowlist_profile_snapshot(updated)},
                now=now,
            )
        except AuditPersistenceError as exc:
            try:
                ctx.state_store.set_allowlist_profile_enabled(
                    tenant_id=user.tenant_id,
                    profile_id=clean_pid,
                    enabled=bool(before["enabled"]),
                    actor_user_id=user.user_id,
                    now=now,
                )
            except Exception:
                _LOGGER.exception("Allowlist rollback: failed to restore disabled profile %s/%s", user.tenant_id, clean_pid)
            return _audit_persistence_failed_response(exc)
        return _allowlist_profile_response(updated)

    @app.post("/api/v1/tenant/allowlist/profiles/{profile_id}/enable")
    def enable_tenant_allowlist_profile(
        profile_id: str,
        req: TenantAllowlistProfileDisableRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TENANT_MANAGE)
        ctx = _get_ctx(request)
        now = datetime.now(UTC)
        clean_pid = profile_id.strip()
        _verify_allowlist_reauth(ctx, user, req.current_password.get_secret_value(), clean_pid, now=now)
        row = ctx.state_store.get_allowlist_profile(user.tenant_id, clean_pid)
        if row is None:
            other = ctx.state_store.get_allowlist_profile_any_tenant(clean_pid)
            if other is not None:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="跨租户白名单模板不可用")
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="白名单模板不存在")
        before = _allowlist_profile_snapshot(row)
        updated = ctx.state_store.set_allowlist_profile_enabled(
            tenant_id=user.tenant_id,
            profile_id=clean_pid,
            enabled=True,
            actor_user_id=user.user_id,
            now=now,
        )
        assert updated is not None
        try:
            _audit_allowlist_event(
                ctx,
                user,
                AuditEventKind.ALLOWLIST_PROFILE_ENABLED,
                clean_pid,
                {"before": before, "after": _allowlist_profile_snapshot(updated)},
                now=now,
            )
        except AuditPersistenceError as exc:
            try:
                ctx.state_store.set_allowlist_profile_enabled(
                    tenant_id=user.tenant_id,
                    profile_id=clean_pid,
                    enabled=bool(before["enabled"]),
                    actor_user_id=user.user_id,
                    now=now,
                )
            except Exception:
                _LOGGER.exception("Allowlist rollback: failed to restore enabled profile %s/%s", user.tenant_id, clean_pid)
            return _audit_persistence_failed_response(exc)
        return _allowlist_profile_response(updated)

    # ---------- 授权与 Vault 托管（零明文回显） ----------

    @app.get("/api/v1/vault/authorizations", response_model=list[AuthorizationResponse])
    def list_vault_authorizations(request: Request, user=Depends(authenticate_bearer_request)) -> list[AuthorizationResponse]:
        assert_permission(user, PERM_VAULT_MANAGE)
        rows = _get_ctx(request).state_store.list_authorizations_for_tenant(user.tenant_id)
        return [
            AuthorizationResponse(
                authorization_id=r.authorization_id,
                tenant_id=r.tenant_id,
                grantor_name=r.grantor_name,
                grantee_role=r.grantee_role,
                allowlist_profile_id=r.allowlist_profile_id,
                allowed_actions=json.loads(r.allowed_actions_json),
                max_single_amount_yuan=r.max_single_amount_yuan,
                valid_from_iso=r.valid_from_iso,
                valid_until_iso=r.valid_until_iso,
                revoked=bool(r.revoked),
                created_at_iso=r.created_at_iso,
            )
            for r in rows
        ]

    @app.post("/api/v1/vault/authorizations", response_model=AuthorizationResponse, status_code=201)
    def create_vault_authorization(
        req: CreateAuthorizationRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> AuthorizationResponse:
        assert_permission(user, PERM_VAULT_MANAGE)
        cur_ctx = _get_ctx(request)
        now_dt = datetime.now(UTC)
        try:
            spec = cur_ctx.task_manager.register_tenant_authorization(
                tenant_id=user.tenant_id,
                authorization_id=req.authorization_id,
                grantor_name=req.grantor_name,
                grantee_role=req.grantee_role,
                allowlist_profile_id=req.allowlist_profile_id,
                allowed_actions=req.allowed_actions,
                max_single_amount_yuan=req.max_single_amount_yuan,
                valid_from=now_dt - timedelta(minutes=5),
                valid_until=now_dt + timedelta(days=req.valid_days),
                now=now_dt,
            )
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None

        return AuthorizationResponse(
            authorization_id=spec.authorization_id,
            tenant_id=user.tenant_id,
            grantor_name=spec.grantor_name,
            grantee_role=spec.grantee_role,
            allowlist_profile_id=spec.allowlist_profile_id,
            allowed_actions=list(spec.allowed_actions),
            max_single_amount_yuan=(
                f"{spec.max_single_amount_yuan:.2f}" if spec.max_single_amount_yuan is not None else None
            ),
            valid_from_iso=spec.valid_from.isoformat(),
            valid_until_iso=spec.valid_until.isoformat(),
            revoked=spec.revoked,
            created_at_iso=spec.created_at.isoformat(),
        )

    @app.post("/api/v1/vault/authorizations/{auth_id}/revoke")
    def revoke_vault_authorization(
        auth_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_VAULT_MANAGE)
        cur_ctx = _get_ctx(request)
        try:
            cur_ctx.state_store.mark_authorization_revoked(auth_id, tenant_id=user.tenant_id)
            cur_ctx.vault.revoke_authorization(auth_id, actor_role=user.role)
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc)
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from None
        return {"authorization_id": auth_id, "revoked": True}

    @app.get("/api/v1/vault/credentials", response_model=list[CredentialSummaryResponse])
    def list_vault_credentials(
        request: Request,
        profile_id: str | None = Query(default=None),
        user=Depends(authenticate_bearer_request),
    ) -> list[CredentialSummaryResponse]:
        assert_permission(user, PERM_VAULT_MANAGE)
        cur_ctx = _get_ctx(request)
        all_creds = cur_ctx.vault.list_credentials(profile_id=profile_id)
        out: list[CredentialSummaryResponse] = []
        for c in all_creds:
            if cur_ctx.state_store.get_resource_tenant("credential", c.credential_id) != user.tenant_id:
                continue
            out.append(
                CredentialSummaryResponse(
                    credential_id=c.credential_id,
                    tenant_id=user.tenant_id,
                    display_name=c.display_name,
                    allowlist_profile_id=c.allowlist_profile_id,
                    authorization_id=c.authorization_id,
                    login_url_pattern=c.login_url_pattern,
                    allowed_roles=list(c.allowed_roles),
                    field_names=list(c.field_names),
                    placeholders=dict(c.placeholders),
                    created_at=c.created_at,
                    updated_at=c.updated_at,
                )
            )
        return out

    @app.post("/api/v1/vault/credentials", response_model=CredentialSummaryResponse, status_code=201)
    def create_vault_credential(
        req: CreateCredentialRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> CredentialSummaryResponse:
        assert_permission(user, PERM_VAULT_MANAGE)
        cur_ctx = _get_ctx(request)
        try:
            c = cur_ctx.task_manager.register_tenant_credential(
                tenant_id=user.tenant_id,
                credential_id=req.credential_id,
                display_name=req.display_name,
                allowlist_profile_id=req.allowlist_profile_id,
                authorization_id=req.authorization_id,
                login_url_pattern=req.login_url_pattern,
                username=req.username,
                password=req.password,
                extra_fields=req.extra_fields,
                allowed_roles=req.allowed_roles,
                actor_role=user.role,
            )
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc)
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None

        return CredentialSummaryResponse(
            credential_id=c.credential_id,
            tenant_id=user.tenant_id,
            display_name=c.display_name,
            allowlist_profile_id=c.allowlist_profile_id,
            authorization_id=c.authorization_id,
            login_url_pattern=c.login_url_pattern,
            allowed_roles=list(c.allowed_roles),
            field_names=list(c.field_names),
            placeholders=dict(c.placeholders),
            created_at=c.created_at,
            updated_at=c.updated_at,
        )

    @app.post("/api/v1/vault/credentials/{credential_id}/rotate", response_model=CredentialSummaryResponse)
    def rotate_vault_credential(
        credential_id: str,
        req: RotateCredentialRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> CredentialSummaryResponse:
        assert_permission(user, PERM_VAULT_MANAGE)
        cur_ctx = _get_ctx(request)
        if cur_ctx.state_store.get_resource_tenant("credential", credential_id) != user.tenant_id:
            raise _handle_tenant_violation(
                cur_ctx,
                user.tenant_id,
                user.user_id,
                user.role,
                TenantIsolationViolationError(f"跨租户轮换凭证 {credential_id!r}"),
            )
        try:
            c = cur_ctx.vault.rotate_credential(
                credential_id,
                username=req.username,
                password=req.password,
                extra_fields=req.extra_fields or None,
                actor_role=user.role,
                task_id=f"admin-rotate-{user.tenant_id}",
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
        return CredentialSummaryResponse(
            credential_id=c.credential_id,
            tenant_id=user.tenant_id,
            display_name=c.display_name,
            allowlist_profile_id=c.allowlist_profile_id,
            authorization_id=c.authorization_id,
            login_url_pattern=c.login_url_pattern,
            allowed_roles=list(c.allowed_roles),
            field_names=list(c.field_names),
            placeholders=dict(c.placeholders),
            created_at=c.created_at,
            updated_at=c.updated_at,
        )

    def _to_tenant_credential_summary(c: Any, tenant_id: str) -> CredentialSummaryResponse:
        return CredentialSummaryResponse(
            credential_id=c.credential_id,
            tenant_id=tenant_id,
            display_name=c.display_name,
            allowlist_profile_id=c.allowlist_profile_id,
            authorization_id=c.authorization_id,
            login_url_pattern=c.login_url_pattern,
            allowed_roles=list(c.allowed_roles),
            field_names=list(c.field_names),
            placeholders=dict(c.placeholders),
            created_at=c.created_at,
            updated_at=c.updated_at,
        )

    @app.post(
        "/api/v1/tenant/vault/credentials",
        response_model=CredentialSummaryResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def create_tenant_vault_credential(
        req: TenantVaultCredentialCreateRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_VAULT_MANAGE)
        assert_permission(user, PERM_TENANT_MANAGE)
        ctx = _get_ctx(request)
        now = datetime.now(UTC)
        clean_cid = req.credential_id.strip()
        clean_pid = req.allowlist_profile_id.strip()
        _verify_vault_reauth(ctx, user, req.current_password.get_secret_value(), clean_cid, now=now)

        builtin_profiles = {p.profile_id: p for p in ctx.browser_pool.allowlist_guard.list_profiles()}
        if clean_pid in builtin_profiles:
            prof = builtin_profiles[clean_pid]
            if not prof.enabled or prof.valid_until <= now:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="所选网站规则已停用或已过期")
        else:
            tenant_prof = ctx.state_store.get_allowlist_profile(user.tenant_id, clean_pid)
            if tenant_prof is None:
                other = ctx.state_store.get_allowlist_profile_any_tenant(clean_pid)
                if other is not None:
                    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="跨租户网站规则不可用")
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="目标网站规则不存在")
            valid_until = datetime.fromisoformat(str(tenant_prof.valid_until))
            if valid_until.tzinfo is None:
                valid_until = valid_until.replace(tzinfo=UTC)
            if not bool(tenant_prof.enabled) or valid_until <= now:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="所选网站规则已停用或已过期")

        explicit_auth_id = (req.authorization_id or "").strip()
        auto_authorization_id: str | None = None
        if explicit_auth_id:
            auth = ctx.state_store.get_authorization_for_tenant(explicit_auth_id, tenant_id=user.tenant_id)
            if auth is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="指定电子授权不存在或不属于本租户")
            if auth.allowlist_profile_id != clean_pid:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="电子授权与所选网站规则不匹配")
            if auth.revoked or auth.valid_until <= now or not ctx.vault.has_active_authorization(explicit_auth_id, now=now):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="指定电子授权已吊销或已过期")
            authorization_id = explicit_auth_id
        else:
            active_auths = ctx.state_store.list_active_authorizations_for_profile(
                user.tenant_id,
                clean_pid,
                now=now,
            )
            matched_auth_id = next(
                (a.authorization_id for a in active_auths if ctx.vault.has_active_authorization(a.authorization_id, now=now)),
                "",
            )
            if matched_auth_id:
                authorization_id = matched_auth_id
            else:
                authorization_id = f"AUTH-VLT-{clean_pid.upper()[:16]}-{secrets.token_hex(4)}"
                grantee_role = "ADMIN" if set(req.allowed_roles) == {"ADMIN"} else "USER"
                ctx.task_manager.register_tenant_authorization(
                    tenant_id=user.tenant_id,
                    authorization_id=authorization_id,
                    grantor_name=user.display_name or user.username,
                    grantee_role=grantee_role,
                    allowlist_profile_id=clean_pid,
                    allowed_actions=("login", "declare"),
                    max_single_amount_yuan=None,
                    valid_from=now - timedelta(minutes=5),
                    valid_until=now + timedelta(days=req.valid_days),
                    now=now,
                )
                auto_authorization_id = authorization_id

        extra_plain = {
            str(k).strip(): v.get_secret_value()
            for k, v in req.extra_fields.items()
            if str(k).strip()
        }
        forbidden_tuple = tuple(
            s
            for s in (req.username.get_secret_value(), req.password.get_secret_value(), *extra_plain.values())
            if len(s) >= 4
        )
        try:
            c = ctx.task_manager.register_tenant_credential(
                tenant_id=user.tenant_id,
                credential_id=clean_cid,
                display_name=req.display_name,
                allowlist_profile_id=clean_pid,
                authorization_id=authorization_id,
                login_url_pattern=req.login_url_pattern,
                username=req.username.get_secret_value(),
                password=req.password.get_secret_value(),
                extra_fields=extra_plain or None,
                allowed_roles=req.allowed_roles,
                actor_role=user.role,
                now=now,
            )
        except TenantIsolationViolationError as exc:
            if auto_authorization_id:
                _revoke_auto_created_allowlist_authorization(
                    ctx, tenant_id=user.tenant_id, authorization_id=auto_authorization_id
                )
            raise _handle_tenant_violation(ctx, user.tenant_id, user.user_id, user.role, exc)
        except (ValueError, VaultAuthorizationError) as exc:
            if auto_authorization_id:
                _revoke_auto_created_allowlist_authorization(
                    ctx, tenant_id=user.tenant_id, authorization_id=auto_authorization_id
                )
            code = status.HTTP_409_CONFLICT if "already exists" in str(exc) else status.HTTP_400_BAD_REQUEST
            raise HTTPException(status_code=code, detail=str(exc)) from None

        try:
            _audit_vault_event(
                ctx,
                user,
                AuditEventKind.VAULT_CREDENTIAL_CREATED,
                clean_cid,
                {
                    "credential_id": c.credential_id,
                    "display_name": c.display_name,
                    "allowlist_profile_id": c.allowlist_profile_id,
                    "authorization_id": c.authorization_id,
                    "field_names": list(c.field_names),
                    "allowed_roles": list(c.allowed_roles),
                },
                forbidden_secrets=forbidden_tuple,
                now=now,
            )
        except AuditPersistenceError as exc:
            try:
                ctx.state_store.delete_vault_resource_binding(
                    resource_type="credential", resource_id=clean_cid, tenant_id=user.tenant_id
                )
            except Exception:
                _LOGGER.exception("Vault rollback: failed to delete credential binding %s", clean_cid)
            try:
                ctx.vault.delete_credential(clean_cid)
            except Exception:
                _LOGGER.exception("Vault rollback: failed to delete credential %s", clean_cid)
            if auto_authorization_id:
                _revoke_auto_created_allowlist_authorization(
                    ctx, tenant_id=user.tenant_id, authorization_id=auto_authorization_id
                )
            return _audit_persistence_failed_response(exc)
        return _to_tenant_credential_summary(c, user.tenant_id)

    @app.post(
        "/api/v1/tenant/vault/credentials/{credential_id}/rotate",
        response_model=CredentialSummaryResponse,
    )
    def rotate_tenant_vault_credential(
        credential_id: str,
        req: TenantVaultCredentialRotateRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_VAULT_MANAGE)
        assert_permission(user, PERM_TENANT_MANAGE)
        ctx = _get_ctx(request)
        now = datetime.now(UTC)
        clean_cid = credential_id.strip()
        _verify_vault_reauth(ctx, user, req.current_password.get_secret_value(), clean_cid, now=now)

        owner_tenant = ctx.state_store.get_resource_tenant("credential", clean_cid)
        if owner_tenant is not None and owner_tenant != user.tenant_id:
            raise _handle_tenant_violation(
                ctx,
                user.tenant_id,
                user.user_id,
                user.role,
                TenantIsolationViolationError(f"跨租户轮换托管账号 {clean_cid!r}"),
            )
        if owner_tenant is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="托管登录账号不存在")

        try:
            cur_summary = ctx.vault.get_credential_summary(clean_cid)
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="托管登录账号不存在") from None
        if cur_summary.revoked:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="该托管登录账号已停用，无法轮换")

        username_val = req.username.get_secret_value() if req.username is not None and req.username.get_secret_value().strip() else None
        password_val = req.password.get_secret_value() if req.password is not None and req.password.get_secret_value() else None
        extra_plain = {
            str(k).strip(): v.get_secret_value()
            for k, v in req.extra_fields.items()
            if str(k).strip() and v.get_secret_value()
        }
        if username_val is None and password_val is None and not extra_plain:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="请至少填写一项需要更新的账号、密码或字段")

        forbidden_tuple = tuple(
            s
            for s in (username_val or "", password_val or "", *extra_plain.values())
            if len(s) >= 4
        )
        before_updated_at, before_fields = ctx.vault.snapshot_encrypted_fields(clean_cid)
        c = ctx.vault.rotate_credential(
            clean_cid,
            username=username_val,
            password=password_val,
            extra_fields=extra_plain or None,
            actor_role=user.role,
            task_id=_vault_admin_task_id(user.tenant_id, clean_cid),
        )
        rotated_fields = sorted(
            [
                *(["username"] if username_val is not None else []),
                *(["password"] if password_val is not None else []),
                *extra_plain.keys(),
            ]
        )
        try:
            _audit_vault_event(
                ctx,
                user,
                AuditEventKind.VAULT_CREDENTIAL_ROTATED,
                clean_cid,
                {"credential_id": clean_cid, "rotated_fields": rotated_fields},
                forbidden_secrets=forbidden_tuple,
                now=now,
            )
        except AuditPersistenceError as exc:
            try:
                ctx.vault.restore_encrypted_fields(
                    clean_cid, updated_at_iso=before_updated_at, fields=before_fields
                )
            except Exception:
                _LOGGER.exception("Vault rollback: failed to restore rotated fields for %s", clean_cid)
            return _audit_persistence_failed_response(exc)
        return _to_tenant_credential_summary(c, user.tenant_id)

    @app.post("/api/v1/tenant/vault/credentials/{credential_id}/revoke")
    def revoke_tenant_vault_credential(
        credential_id: str,
        req: TenantVaultCredentialRevokeRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_VAULT_MANAGE)
        assert_permission(user, PERM_TENANT_MANAGE)
        ctx = _get_ctx(request)
        now = datetime.now(UTC)
        clean_cid = credential_id.strip()
        _verify_vault_reauth(ctx, user, req.current_password.get_secret_value(), clean_cid, now=now)

        owner_tenant = ctx.state_store.get_resource_tenant("credential", clean_cid)
        if owner_tenant is not None and owner_tenant != user.tenant_id:
            raise _handle_tenant_violation(
                ctx,
                user.tenant_id,
                user.user_id,
                user.role,
                TenantIsolationViolationError(f"跨租户停用托管账号 {clean_cid!r}"),
            )
        if owner_tenant is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="托管登录账号不存在")

        try:
            before_summary = ctx.vault.get_credential_summary(clean_cid)
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="托管登录账号不存在") from None

        was_revoked = bool(before_summary.revoked)
        ctx.vault.set_credential_revoked(
            clean_cid,
            True,
            actor_role=user.role,
            task_id=_vault_admin_task_id(user.tenant_id, clean_cid),
        )
        try:
            _audit_vault_event(
                ctx,
                user,
                AuditEventKind.VAULT_CREDENTIAL_REVOKED,
                clean_cid,
                {"credential_id": clean_cid, "before_revoked": was_revoked, "after_revoked": True},
                now=now,
            )
        except AuditPersistenceError as exc:
            try:
                ctx.vault.set_credential_revoked(
                    clean_cid,
                    was_revoked,
                    actor_role=user.role,
                    task_id=_vault_admin_task_id(user.tenant_id, clean_cid),
                )
            except Exception:
                _LOGGER.exception("Vault rollback: failed to restore revoked state for %s", clean_cid)
            return _audit_persistence_failed_response(exc)
        return {"credential_id": clean_cid, "revoked": True}

    # ---------- 任务全生命周期 ----------

    @app.get("/api/v1/tasks/credential-options", response_model=list[CredentialOptionResponse])
    def list_task_credential_options(
        request: Request,
        profile_id: str | None = Query(default=None),
        user=Depends(authenticate_bearer_request),
    ) -> list[CredentialOptionResponse]:
        assert_permission(user, PERM_TASK_CREATE)
        cur_ctx = _get_ctx(request)
        auth_map = {
            a.authorization_id: a
            for a in cur_ctx.state_store.list_authorizations_for_tenant(user.tenant_id)
        }
        now_dt = datetime.now(UTC)
        all_creds = cur_ctx.vault.list_credentials(profile_id=profile_id)
        options: list[CredentialOptionResponse] = []
        for cred in all_creds:
            if bool(getattr(cred, "revoked", False)):
                continue
            if cur_ctx.state_store.get_resource_tenant("credential", cred.credential_id) != user.tenant_id:
                continue
            if not is_vault_role_allowed(user.role, cred.allowed_roles):
                continue
            auth = auth_map.get(cred.authorization_id)
            if auth is None or bool(auth.revoked):
                continue
            valid_from = datetime.fromisoformat(auth.valid_from_iso)
            valid_until = datetime.fromisoformat(auth.valid_until_iso)
            if valid_from.tzinfo is None:
                valid_from = valid_from.replace(tzinfo=UTC)
            if valid_until.tzinfo is None:
                valid_until = valid_until.replace(tzinfo=UTC)
            if not (valid_from <= now_dt <= valid_until):
                continue
            options.append(
                CredentialOptionResponse(
                    credential_id=cred.credential_id,
                    display_name=cred.display_name,
                    allowlist_profile_id=cred.allowlist_profile_id,
                    status="active",
                )
            )
        return options

    @app.post("/api/v1/tasks", response_model=CreateTaskResponse, status_code=201)
    async def create_task(
        request: Request,
        instruction: str = Form(...),
        profile_id: str = Form(...),
        start_url: str = Form(default=""),
        credential_id: str = Form(default=""),
        tier: str = Form(default=""),
        category_code: str = Form(default=""),
        amount_columns: str = Form(default=""),
        quantity_columns: str = Form(default=""),
        extra_expected_fields: str = Form(default=""),
        script_id: str = Form(default=""),
        script_params: str = Form(default=""),
        execution_strategy: str = Form(default="single"),
        wait_for_initial_pause: bool = Form(default=True),
        download_subdir: str = Form(default=""),
        unlimited_budget: bool = Form(default=False),
        files: list[UploadFile] = File(default=[]),
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_TASK_CREATE)
        try:
            clean_download_subdir = validate_download_subdir(download_subdir)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from None
        eff_strategy = str(execution_strategy or "single").strip().lower()
        if eff_strategy not in ("single", "parallel_auto"):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"不支持的 execution_strategy: {execution_strategy!r}，仅允许 'single' 或 'parallel_auto'",
            )
        cur_ctx = _get_ctx(request)
        stage_id = f"upl_{secrets.token_hex(6)}"
        upload_root = Path(cur_ctx.settings.upload_dir) / user.tenant_id / stage_id

        try:
            saved_files = await _save_uploaded_task_files(
                files,
                upload_root=upload_root,
                max_upload_file_mb=cur_ctx.settings.max_upload_file_mb,
            )
            parsed_amt_cols = _parse_json_str_list(amount_columns)
            parsed_qty_cols = _parse_json_str_list(quantity_columns)
            parsed_expected = _parse_expected_fields(extra_expected_fields)
            parsed_script_params = _parse_json_str_dict(script_params)
            eff_category_code = _validate_optional_dict_code(
                cur_ctx,
                tenant_id=user.tenant_id,
                dict_type="task_category",
                code=category_code,
            )
        except Exception:
            shutil.rmtree(upload_root, ignore_errors=True)
            raise

        eff_tier: TierMode | None = tier.strip().lower() if tier.strip() else None  # type: ignore[assignment]
        eff_cred = credential_id.strip() or None
        eff_script_id = script_id.strip() or None
        if eff_script_id:
            eff_strategy = "single"

        def _cleanup_upload_if_unspawned() -> None:
            if not cur_ctx.task_manager.is_upload_root_protected(upload_root):
                shutil.rmtree(upload_root, ignore_errors=True)

        try:
            task_summary = await cur_ctx.task_manager.start_task(
                user=user,
                instruction=instruction,
                profile_id=profile_id,
                start_url=start_url.strip(),
                credential_id=eff_cred,
                tier=eff_tier,
                category_code=eff_category_code,
                attachments=saved_files,
                amount_columns=parsed_amt_cols,
                quantity_columns=parsed_qty_cols,
                extra_expected_fields=parsed_expected,
                script_id=eff_script_id,
                script_params=parsed_script_params,
                execution_strategy=eff_strategy,
                wait_for_initial_pause=wait_for_initial_pause,
                upload_root=upload_root,
                download_subdir=clean_download_subdir,
                unlimited_budget=bool(unlimited_budget),
            )
        except TenantIsolationViolationError as exc:
            _cleanup_upload_if_unspawned()
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc)
        except ScriptTenantViolationError as exc:
            _cleanup_upload_if_unspawned()
            raise _handle_tenant_violation(
                cur_ctx,
                user.tenant_id,
                user.user_id,
                user.role,
                TenantIsolationViolationError(str(exc)),
                task_id=f"script:{eff_script_id or ''}",
            )
        except ScriptIntegrityTamperedError as exc:
            _cleanup_upload_if_unspawned()
            with suppress(Exception):
                cur_ctx.audit_gateway.append_tenant_event(
                    tenant_id=user.tenant_id,
                    task_id=f"script:{eff_script_id or ''}",
                    actor_role=user.role,
                    actor_id=user.user_id,
                    event_kind=AuditEventKind.SECURITY_ALERT,
                    payload={"reason": "SCRIPT_INTEGRITY_TAMPERED", "detail": str(exc)},
                )
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content={"error_code": "SCRIPT_INTEGRITY_TAMPERED", "detail": str(exc)},
            )
        except ScriptVersionConflictError as exc:
            _cleanup_upload_if_unspawned()
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content={"error_code": "SCRIPT_VERSION_CONFLICT", "detail": str(exc)},
            )
        except TaskConflictError as exc:
            _cleanup_upload_if_unspawned()
            return JSONResponse(
                status_code=exc.status_code,
                content={"error_code": exc.error_code, "detail": exc.detail, **exc.extra},
            )
        except DomainNotAllowedError as exc:
            _cleanup_upload_if_unspawned()
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except PermissionError as exc:
            _cleanup_upload_if_unspawned()
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except HTTPException:
            _cleanup_upload_if_unspawned()
            raise
        except KeyError as exc:
            _cleanup_upload_if_unspawned()
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from None
        except AuditPersistenceError as exc:
            _cleanup_upload_if_unspawned()
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"error_code": "AUDIT_PERSISTENCE_FAILED", "detail": str(exc)},
            )

        return CreateTaskResponse(task=task_summary)

    @app.get("/api/v1/tasks")
    def list_tasks(
        request: Request,
        status_filter: str | None = Query(default=None),
        status_param: str | None = Query(default=None, alias="status"),
        q: str | None = Query(default=None),
        category_code: str | None = Query(default=None),
        sort_by: str = Query(default="created_at"),
        sort_order: str = Query(default="desc"),
        scope: str = Query(default="own"),
        include_children: bool = Query(default=False),
        user=Depends(authenticate_bearer_request),
    ) -> list[dict[str, Any]]:
        assert_permission(user, PERM_TASK_READ)
        if sort_by not in ("created_at", "updated_at", "steps_used", "total_cost_rmb", "total_tokens"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"不支持的任务排序字段 {sort_by!r}")
        if sort_order.lower() not in ("asc", "desc"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"不支持的排序方向 {sort_order!r}")
        eff_scope = resolve_query_scope(user, scope)
        initiator_filter = user.user_id if eff_scope == "own" else None
        eff_status = status_filter or status_param
        cur_ctx = _get_ctx(request)
        rows = cur_ctx.state_store.list_tasks(
            user.tenant_id,
            status_filter=eff_status,
            initiator_id=initiator_filter,
            q=q,
            category_code=category_code,
            sort_by=sort_by,
            sort_order=sort_order,
            include_children=include_children,
        )
        ledger_map = cur_ctx.state_store.list_task_cost_ledgers_map(
            user.tenant_id,
            task_ids=[r.task_id for r in rows],
        )
        return [to_task_summary(r, cost_ledger=ledger_map.get(r.task_id)).model_dump() for r in rows]

    @app.get("/api/v1/tasks/{task_id}")
    def get_task(task_id: str, request: Request, user=Depends(authenticate_bearer_request)) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_READ)
        cur_ctx = _get_ctx(request)
        try:
            row = cur_ctx.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=task_id)
        assert_owner_or_admin(user, row.initiator_id, resource_label="任务", resource_id=row.task_id)
        ledger = cur_ctx.state_store.get_task_cost_ledger(row.task_id)
        return to_task_summary(row, cost_ledger=ledger).model_dump()

    def _build_attachment_disposition(filename: str) -> str:
        from urllib.parse import quote as _url_quote

        clean_name = filename.replace("\r", "_").replace("\n", "_").replace('"', "_")
        ascii_fallback = "".join(ch if 32 <= ord(ch) < 127 and ch not in '\\/"' else "_" for ch in clean_name) or "download"
        encoded = _url_quote(clean_name, safe="")
        return f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"

    @app.get("/api/v1/tasks/{task_id}/downloads", response_model=TaskDownloadsResponse)
    def list_task_downloads(
        task_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_READ)
        cur_ctx = _get_ctx(request)
        try:
            row = cur_ctx.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=task_id)
        assert_owner_or_admin(user, row.initiator_id, resource_label="任务", resource_id=row.task_id)
        dl_dir, files = cur_ctx.task_manager.get_task_downloads_info(row)
        return TaskDownloadsResponse(
            task_id=row.task_id,
            download_dir=dl_dir,
            files=[DownloadedFileItemResponse(**item) for item in files],
        ).model_dump()

    @app.get("/api/v1/tasks/{task_id}/downloads/archive.zip")
    def download_task_downloads_archive(
        task_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        import tempfile
        import zipfile

        assert_permission(user, PERM_TASK_READ)
        cur_ctx = _get_ctx(request)
        try:
            row = cur_ctx.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=task_id)
        assert_owner_or_admin(user, row.initiator_id, resource_label="任务", resource_id=row.task_id)
        dl_dir, files = cur_ctx.task_manager.get_task_downloads_info(row)
        if not files:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="当前任务尚无已下载文件")

        spool = tempfile.SpooledTemporaryFile(max_size=16 * 1024 * 1024)
        included: list[dict[str, Any]] = []
        used_names: set[str] = set()
        try:
            with zipfile.ZipFile(spool, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
                for item in files:
                    fid = str(item.get("file_id") or "")
                    try:
                        rec, abs_path = cur_ctx.task_manager.resolve_task_download_file(row, fid)
                    except (FileNotFoundError, ValueError):
                        continue
                    arc_name = str(rec.get("filename") or abs_path.name)
                    if arc_name in used_names:
                        p = Path(arc_name)
                        idx = 1
                        while f"{p.stem}_{idx}{p.suffix}" in used_names:
                            idx += 1
                        arc_name = f"{p.stem}_{idx}{p.suffix}"
                    used_names.add(arc_name)
                    zf.write(abs_path, arcname=arc_name)
                    included.append(rec)
                if not included:
                    spool.close()
                    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="当前任务已下载文件均已不存在")
                manifest_payload = {
                    "tenant_id": row.tenant_id,
                    "task_id": row.task_id,
                    "download_dir": dl_dir,
                    "files": included,
                }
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

        zip_filename = f"{row.task_id}_downloads.zip"
        return StreamingResponse(
            _iter_zip(),
            media_type="application/zip",
            headers={"Content-Disposition": _build_attachment_disposition(zip_filename)},
        )

    @app.get("/api/v1/tasks/{task_id}/downloads/{file_id}")
    def download_task_single_file(
        task_id: str,
        file_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        import mimetypes

        assert_permission(user, PERM_TASK_READ)
        cur_ctx = _get_ctx(request)
        try:
            row = cur_ctx.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=task_id)
        assert_owner_or_admin(user, row.initiator_id, resource_label="任务", resource_id=row.task_id)
        try:
            rec, abs_path = cur_ctx.task_manager.resolve_task_download_file(row, file_id)
        except FileNotFoundError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="下载文件不存在") from None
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
            headers={"Content-Disposition": _build_attachment_disposition(dl_name)},
        )

    @app.get("/api/v1/tasks/{task_id}/subtasks", response_model=ParentOrchestrationDetailResponse)
    def get_task_subtasks(
        task_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_READ)
        cur_ctx = _get_ctx(request)
        try:
            parent_row = cur_ctx.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=task_id)
        assert_owner_or_admin(user, parent_row.initiator_id, resource_label="任务", resource_id=parent_row.task_id)
        sub_rows = cur_ctx.state_store.list_subtasks_for_parent(parent_row.task_id, tenant_id=user.tenant_id)
        ledger_map = cur_ctx.state_store.list_task_cost_ledgers_map(
            user.tenant_id,
            task_ids=[parent_row.task_id, *(r.task_id for r in sub_rows)],
        )
        parent_summary = to_task_summary(parent_row, cost_ledger=ledger_map.get(parent_row.task_id))
        sub_summaries = [to_task_summary(r, cost_ledger=ledger_map.get(r.task_id)) for r in sub_rows]
        running_cnt = sum(1 for r in sub_rows if r.status in ("QUEUED", "RUNNING"))
        wait_apr_cnt = sum(1 for r in sub_rows if r.status == "PENDING_HUMAN_APPROVAL")
        wait_tk_cnt = sum(1 for r in sub_rows if r.status in ("WAITING_HUMAN_TAKEOVER", "NEEDS_CLARIFICATION"))
        done_cnt = sum(1 for r in sub_rows if r.status == "COMPLETED")
        fail_cnt = sum(
            1
            for r in sub_rows
            if r.status
            in (
                "FAILED",
                "CANCELLED",
                "CIRCUIT_BROKEN",
                "TERMINATED_SECURITY",
                "ESCALATED_TO_HUMAN",
                "NEEDS_RERUN",
            )
        )
        return ParentOrchestrationDetailResponse(
            parent=parent_summary,
            subtasks=sub_summaries,
            running_count=running_cnt,
            waiting_approval_count=wait_apr_cnt,
            waiting_takeover_count=wait_tk_cnt,
            completed_count=done_cnt,
            failed_count=fail_cnt,
        ).model_dump()

    @app.post("/api/v1/tasks/{task_id}/clarify")
    async def clarify_task(
        task_id: str,
        request: Request,
        wait_for_completion: bool = Query(default=True),
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_CLARIFY)
        cur_ctx = _get_ctx(request)
        content_type = (request.headers.get("content-type") or "").lower()
        upload_root: Path | None = None
        saved_files: list[Path] = []
        answers_val: str | dict[str, str]

        if "multipart/form-data" in content_type:
            form = await request.form()
            raw_files = form.getlist("files")
            files = [
                item
                for item in raw_files
                if isinstance(item, (UploadFile, StarletteUploadFile))
                and bool(str(getattr(item, "filename", "") or "").strip())
            ]
            answers_raw = str(form.get("answers") or "").strip()
            answers_val = answers_raw
            if answers_raw.startswith("{"):
                try:
                    parsed_answers = json.loads(answers_raw)
                    if isinstance(parsed_answers, dict):
                        answers_val = {str(k): str(v) for k, v in parsed_answers.items()}
                except json.JSONDecodeError:
                    answers_val = answers_raw
            has_answers = has_effective_clarification_answers(answers_val)
            if not has_answers and not files:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="请至少填写补充说明或上传至少一个附件",
                )
            if files:
                upload_root = Path(cur_ctx.settings.upload_dir) / user.tenant_id / f"upl_clr_{secrets.token_hex(6)}"
                try:
                    saved_files = await _save_uploaded_task_files(
                        files,
                        upload_root=upload_root,
                        max_upload_file_mb=cur_ctx.settings.max_upload_file_mb,
                    )
                except Exception:
                    shutil.rmtree(upload_root, ignore_errors=True)
                    raise
        else:
            try:
                raw_body = await request.json()
            except Exception:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="无效的 JSON 请求体",
                ) from None
            try:
                req = ClarifyTaskRequest.model_validate(raw_body)
            except ValidationError as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=json.loads(exc.json()),
                ) from None
            answers_val = req.answers
            if not has_effective_clarification_answers(answers_val):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="请至少填写有效的补充说明",
                )

        def _cleanup_upload() -> None:
            if upload_root is not None:
                shutil.rmtree(upload_root, ignore_errors=True)

        try:
            summary = await cur_ctx.task_manager.submit_clarification(
                user=user,
                task_id=task_id,
                answers=answers_val,
                extra_attachments=saved_files,
                wait_for_completion=wait_for_completion,
            )
        except KeyError:
            _cleanup_upload()
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在") from None
        except TenantIsolationViolationError as exc:
            _cleanup_upload()
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=task_id)
        except PermissionError as exc:
            _cleanup_upload()
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except AttachmentParseError as exc:
            _cleanup_upload()
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
        except TaskConflictError as exc:
            _cleanup_upload()
            return JSONResponse(
                status_code=exc.status_code,
                content={"error_code": exc.error_code, "detail": exc.detail, **exc.extra},
            )
        except AuditPersistenceError as exc:
            _cleanup_upload()
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"error_code": "AUDIT_PERSISTENCE_FAILED", "detail": str(exc)},
            )
        except HTTPException:
            _cleanup_upload()
            raise
        except Exception:
            _cleanup_upload()
            raise
        return {"task": summary.model_dump()}

    @app.post("/api/v1/tasks/{task_id}/takeover/request")
    async def request_takeover(
        task_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_TASK_TAKEOVER)
        cur_ctx = _get_ctx(request)
        try:
            summary = await cur_ctx.task_manager.request_takeover(user=user, task_id=task_id)
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=task_id)
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except TaskConflictError as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={"error_code": exc.error_code, "detail": exc.detail, **exc.extra},
            )
        except AuditPersistenceError as exc:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"error_code": "AUDIT_PERSISTENCE_FAILED", "detail": str(exc)},
            )
        return {"task": summary.model_dump()}

    @app.post("/api/v1/tasks/{task_id}/takeover/complete")
    async def complete_takeover(
        task_id: str,
        request: Request,
        _req: TakeoverCompleteRequest | None = Body(default=None),
        wait_for_completion: bool = Query(default=True),
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_TAKEOVER)
        cur_ctx = _get_ctx(request)
        try:
            summary = await cur_ctx.task_manager.complete_takeover(
                user=user,
                task_id=task_id,
                wait_for_completion=wait_for_completion,
            )
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=task_id)
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except TaskConflictError as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={"error_code": exc.error_code, "detail": exc.detail, **exc.extra},
            )
        except AuditPersistenceError as exc:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"error_code": "AUDIT_PERSISTENCE_FAILED", "detail": str(exc)},
            )
        return {"task": summary.model_dump()}

    @app.post("/api/v1/tasks/{task_id}/cancel")
    async def cancel_task(
        task_id: str,
        req: CancelTaskRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TASK_CANCEL)
        cur_ctx = _get_ctx(request)
        try:
            summary = await cur_ctx.task_manager.cancel_task(user=user, task_id=task_id, reason=req.reason)
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=task_id)
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except AuditPersistenceError as exc:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"error_code": "AUDIT_PERSISTENCE_FAILED", "detail": str(exc)},
            )
        return {"task": summary.model_dump()}

    # ---------- L3 不可逆审批闸门 ----------

    @app.get("/api/v1/approvals/pending")
    def list_pending_approvals(request: Request, user=Depends(authenticate_bearer_request)) -> list[dict[str, Any]]:
        assert_permission(user, PERM_APPROVAL_READ)
        rows = _get_ctx(request).state_store.list_pending_approvals(user.tenant_id)
        return [to_approval_summary(r).model_dump() for r in rows]

    @app.get("/api/v1/approvals/{approval_id}")
    def get_approval_detail(
        approval_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_APPROVAL_READ)
        cur_ctx = _get_ctx(request)
        try:
            row = cur_ctx.state_store.get_approval_for_tenant(approval_id, tenant_id=user.tenant_id)
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="审批单不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc)
        if row.status not in ("PENDING", "AWAITING_SECOND_APPROVER"):
            # W13.4.1：终态审批单对发起人与已参与签批的审批人放行只读，
            # 仅对无关第三方执行归属校验（避免他人签批后前端刷新详情误报 403 与虚假 SECURITY_ALERT）。
            participants = {
                p for p in (row.initiator_id, row.first_approver_id, row.second_approver_id) if p
            }
            if user.user_id not in participants:
                assert_owner_or_admin(user, row.initiator_id, resource_label="已完结审批单", resource_id=row.approval_id)
        return to_approval_detail(row).model_dump()

    @app.post("/api/v1/approvals/{approval_id}/decision")
    async def decide_approval(
        approval_id: str,
        req: ApprovalDecisionRequest,
        request: Request,
        wait_for_completion: bool = Query(default=True),
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_APPROVAL_DECIDE)
        cur_ctx = _get_ctx(request)
        try:
            res = await cur_ctx.task_manager.decide_approval(
                user=user,
                approval_id=approval_id,
                decision=req.decision,
                comment=req.comment,
                wait_for_completion=wait_for_completion,
            )
            return res.model_dump()
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="审批单不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc)
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except TaskConflictError as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={"error_code": exc.error_code, "detail": exc.detail, **exc.extra},
            )
        except AuditPersistenceError as exc:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"error_code": "AUDIT_PERSISTENCE_FAILED", "detail": str(exc)},
            )

    # ---------- SSE 实时步流与 WebSocket 直播接管 ----------

    @app.get("/api/v1/tasks/{task_id}/events")
    async def stream_task_events(
        task_id: str,
        request: Request,
        ticket: str | None = Query(default=None),
        once: bool = Query(default=False),
        authorization: str | None = Header(default=None),
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    ) -> StreamingResponse:
        user = authenticate_stream_or_bearer(
            request,
            task_id=task_id,
            channel="sse",
            authorization=authorization,
            ticket=ticket,
        )
        request.state.traffic_tenant_id = user.tenant_id
        request.state.traffic_user_id = user.user_id
        request.state.traffic_actor_role = user.role
        assert_permission(user, PERM_TASK_READ)
        cur_ctx = _get_ctx(request)
        try:
            task_row = cur_ctx.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
            assert_owner_or_admin(user, task_row.initiator_id, resource_label="任务事件流", resource_id=task_row.task_id)
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=task_id)

        parsed_last_id: int | None = None
        if last_event_id is not None and last_event_id.strip():
            with suppress(ValueError):
                parsed_last_id = int(last_event_id.strip())

        if once:
            replay_events = cur_ctx.sse_bus.history_since(
                task_id,
                tenant_id=user.tenant_id,
                last_event_id=parsed_last_id,
            )

            async def _replay_only():
                for evt in replay_events:
                    yield evt.format_sse_frame()

            return StreamingResponse(
                _replay_only(),
                media_type="text/event-stream; charset=utf-8",
                headers={
                    "Cache-Control": "no-cache",
                    "X-Accel-Buffering": "no",
                },
            )

        return StreamingResponse(
            cur_ctx.sse_bus.subscribe_stream(
                task_id,
                tenant_id=user.tenant_id,
                last_event_id=parsed_last_id,
            ),
            media_type="text/event-stream; charset=utf-8",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    @app.websocket("/api/v1/ws/tasks/{task_id}/live")
    async def ws_live_stream(
        websocket: WebSocket,
        task_id: str,
        ticket: str | None = Query(default=None),
    ) -> None:
        cur_ctx: BackendContext = websocket.app.state.backend_ctx
        try:
            user = authenticate_websocket_user(websocket, task_id=task_id, ticket=ticket)
            assert_permission(user, PERM_LIVE_VIEW)
            task_row = cur_ctx.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
            assert_owner_or_admin(user, task_row.initiator_id, resource_label="任务直播", resource_id=task_row.task_id)
        except AuthenticationError:
            await websocket.close(code=4401)
            return
        except HTTPException:
            await websocket.close(code=4403)
            return
        except KeyError:
            await websocket.close(code=4404)
            return
        except TenantIsolationViolationError as exc:
            try:
                cur_ctx.audit_gateway.append_tenant_event(
                    tenant_id=user.tenant_id,
                    task_id=task_id,
                    actor_role=user.role,
                    actor_id=user.user_id,
                    event_kind=AuditEventKind.SECURITY_ALERT,
                    payload={"reason": "TENANT_ISOLATION_VIOLATION", "detail": str(exc)},
                )
            except Exception as audit_exc:
                _LOGGER.error("Failed to append WS TENANT_ISOLATION_VIOLATION alert on task %s: %s", task_id, audit_exc)
            await websocket.close(code=4403)
            return
        except AuditPersistenceError as exc:
            # W13.4.1：归属越权审计写链失败时 fail-closed 优雅关闭，按约定自定义关闭码 4503。
            _LOGGER.error("WS live stream audit persistence failed, closing 4503 (task %s): %s", task_id, exc)
            await websocket.close(code=4503)
            return

        await cur_ctx.live_hub.serve_websocket(
            websocket=websocket,
            task_id=task_id,
            user=user,
            get_session_fn=cur_ctx.task_manager.get_session,
        )

    # ---------- 合规审计与取证（严格只读 · 发起人本人 / 管理员回收） ----------

    @app.get("/api/v1/audit/tasks/{task_id}/export")
    async def export_task_audit_report(
        task_id: str,
        request: Request,
        fmt: ExportFormat = Query(default="html", alias="format"),
        user=Depends(authenticate_bearer_request),
    ) -> Response:
        cur_ctx = _get_ctx(request)
        try:
            artifact = await cur_ctx.report_exporter.export_task_report(
                task_id=task_id,
                fmt=fmt,
                user=user,
            )
            return Response(
                content=artifact.content,
                media_type=artifact.media_type,
                headers={"Content-Disposition": f'attachment; filename="{artifact.filename}"'},
            )
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在或不可导出") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=task_id)
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except AuditFrameTamperedError as exc:
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content={"error_code": "AUDIT_FRAME_TAMPERED", "detail": str(exc)},
            )
        except PdfRendererUnavailableError as exc:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"error_code": "PDF_RENDERER_UNAVAILABLE", "detail": str(exc)},
            )

    @app.get("/api/v1/audit/tasks/{task_id}")
    def get_task_audit_bundle(
        task_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_AUDIT_READ)
        cur_ctx = _get_ctx(request)
        try:
            task_row = cur_ctx.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
            assert_owner_or_admin(user, task_row.initiator_id, resource_label="任务审计记录", resource_id=task_row.task_id)
            bundle = cur_ctx.audit_gateway.get_tenant_task_audit_bundle(
                tenant_id=user.tenant_id,
                task_id=task_id,
                frame_store=cur_ctx.frame_store,
            )
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=task_id)

        # W13.4 口径：本端点已由 assert_owner_or_admin 保证调用者是任务发起人或 ADMIN，
        # 单任务审计须对发起人保持可解释性（含自身任务的 SECURITY_ALERT / TERMINATED_SECURITY 原因）；
        # 跨用户的 SECURITY_ALERT 隐藏在 /audit/timeline 的 own 模式下执行。
        chain_payload = (
            {
                "valid": bundle.chain_verification.valid,
                "first_broken_seq": bundle.chain_verification.first_broken_seq,
                "reason": bundle.chain_verification.reason,
            }
            if user.role == "ADMIN"
            else {"valid": bundle.chain_verification.valid}
        )
        return {
            "task_id": bundle.task_id,
            "chain_verification": chain_payload,
            "entries": [
                {
                    "seq": e.seq,
                    "event_id": e.event_id,
                    "task_id": e.task_id,
                    "step_index": e.step_index,
                    "actor_role": e.actor_role,
                    "actor_id": e.actor_id,
                    "event_kind": e.event_kind.value,
                    "target_url": e.target_url,
                    "payload_json": e.payload_json,
                    "frame_id": e.frame_id,
                    "frame_rel_path": e.frame_rel_path,
                    "frame_sha256": e.frame_sha256,
                    "prev_hash": e.prev_hash,
                    "entry_hash": e.entry_hash,
                    "created_at": e.created_at,
                }
                for e in bundle.entries
            ],
            "frame_statuses": [
                {
                    "frame_id": fs.frame_id,
                    "frame_rel_path": fs.frame_rel_path,
                    "recorded_sha256": fs.recorded_sha256,
                    "actual_sha256": fs.actual_sha256,
                    "status": fs.status.value,
                    "reclaim_reason": fs.reclaim_reason.value if fs.reclaim_reason else None,
                    "reclaimed_at": fs.reclaimed_at,
                }
                for fs in bundle.frame_statuses
            ],
        }

    @app.get("/api/v1/audit/tasks/{task_id}/frames/{frame_id}")
    def get_task_audit_frame(
        task_id: str,
        frame_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Response:
        assert_permission(user, PERM_AUDIT_READ)
        cur_ctx = _get_ctx(request)
        try:
            task_row = cur_ctx.state_store.get_task_for_tenant(task_id, tenant_id=user.tenant_id)
            assert_owner_or_admin(user, task_row.initiator_id, resource_label="任务审计帧", resource_id=f"{task_row.task_id}/frames/{frame_id}")
            frame_path, frame_status = cur_ctx.audit_gateway.resolve_frame_path_for_tenant(
                tenant_id=user.tenant_id,
                task_id=task_id,
                frame_id=frame_id,
                frame_store=cur_ctx.frame_store,
            )
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="审计帧不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=task_id)

        if frame_status == FrameStatusKind.TAMPERED:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={"error_code": "AUDIT_FRAME_TAMPERED", "detail": "磁盘审计帧校验失败，文件内容已被篡改"},
            )
        if frame_status != FrameStatusKind.ON_DISK or not frame_path.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"error_code": frame_status.value, "detail": "审计帧已按策略回收或不在磁盘"},
            )

        suffix = frame_path.suffix.lower()
        media_type = "image/jpeg" if suffix in (".jpeg", ".jpg") else "image/webp"
        return Response(content=frame_path.read_bytes(), media_type=media_type)

    @app.get("/api/v1/audit/chain/verify")
    def verify_audit_chain(request: Request, user=Depends(authenticate_bearer_request)) -> dict[str, Any]:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        report = cur_ctx.chain_store.verify_chain()
        tenant_tasks = {t.task_id for t in cur_ctx.state_store.list_tasks(user.tenant_id)}
        tenant_entries = 0
        for e in cur_ctx.chain_store.list_entries():
            if e.task_id in tenant_tasks:
                if e.event_kind == AuditEventKind.FRAME_RECLAIMED:
                    if (
                        cur_ctx.state_store.resolve_frame_tenant(
                            e.frame_id,
                            e.task_id,
                            expected_tenant_id=user.tenant_id,
                            audit_gateway=cur_ctx.audit_gateway,
                        )
                        == user.tenant_id
                    ):
                        tenant_entries += 1
                    continue
                with suppress(Exception):
                    if json.loads(e.payload_json).get("tenant_id") == user.tenant_id:
                        tenant_entries += 1
        return {
            "valid": report.valid,
            "tenant_id": user.tenant_id,
            "tenant_entry_count": tenant_entries,
            "first_broken_seq": report.first_broken_seq,
            "reason": report.reason,
        }

    @app.get("/api/v1/audit/vault")
    def list_tenant_vault_audit(
        request: Request,
        credential_id: str | None = Query(default=None),
        task_id: str | None = Query(default=None),
        user=Depends(authenticate_bearer_request),
    ) -> list[dict[str, Any]]:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        raw_logs = cur_ctx.vault.list_audit_logs(credential_id=credential_id, task_id=task_id)
        return cur_ctx.state_store.filter_vault_audit_logs_for_tenant(user.tenant_id, raw_logs)

    @app.post("/api/v1/audit/storage/reclaim")
    def reclaim_audit_storage(
        req: StorageReclaimRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_STORAGE_RECLAIM)
        cur_ctx = _get_ctx(request)
        rep = cur_ctx.frame_store.reclaim_storage(
            chain_store=cur_ctx.chain_store,
            retention_days=req.retention_days,
            max_disk_bytes=req.max_disk_bytes,
        )
        return {
            "deleted_files": rep.deleted_files,
            "freed_bytes": rep.freed_bytes,
            "remaining_bytes": rep.remaining_bytes,
            "ttl_deleted": rep.ttl_deleted,
            "quota_deleted": rep.quota_deleted,
            "unchained_reclaims": rep.unchained_reclaims,
            "reclaimed_frame_ids": list(rep.reclaimed_frame_ids),
        }

    def _map_script_error(
        cur_ctx: BackendContext,
        user: Any,
        exc: Exception,
        *,
        task_id: str = "script-gov",
    ) -> Response:
        if isinstance(exc, HTTPException):
            raise exc
        # 租户越权分支必须先于 PermissionError：TenantIsolationViolationError / ScriptTenantViolationError
        # 均继承 PermissionError，若被下方通用 403 分支截住，会丢失 TENANT_ISOLATION_VIOLATION 告警入链
        if isinstance(exc, (TenantIsolationViolationError, ScriptTenantViolationError)):
            iso_exc = exc if isinstance(exc, TenantIsolationViolationError) else TenantIsolationViolationError(str(exc))
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, iso_exc, task_id=task_id)
        if isinstance(exc, PermissionError):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        if isinstance(exc, KeyError):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from None
        if isinstance(exc, DistillationError):
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content={"error_code": exc.error_code, "detail": str(exc)},
            )
        if isinstance(exc, ScriptIntegrityTamperedError):
            with suppress(Exception):
                cur_ctx.audit_gateway.append_tenant_event(
                    tenant_id=user.tenant_id,
                    task_id=task_id,
                    actor_role=user.role,
                    actor_id=user.user_id,
                    event_kind=AuditEventKind.SECURITY_ALERT,
                    payload={"reason": "SCRIPT_INTEGRITY_TAMPERED", "detail": str(exc)},
                )
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content={"error_code": "SCRIPT_INTEGRITY_TAMPERED", "detail": str(exc)},
            )
        if isinstance(exc, ScriptVersionConflictError):
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content={"error_code": "SCRIPT_VERSION_CONFLICT", "detail": str(exc)},
            )
        if isinstance(exc, AuditPersistenceError):
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"error_code": "AUDIT_PERSISTENCE_FAILED", "detail": str(exc)},
            )
        raise exc

    @app.get("/api/v1/scripts")
    def list_scripts(
        request: Request,
        profile_id: str | None = Query(default=None),
        scope: str = Query(default="own"),
        user=Depends(authenticate_bearer_request),
    ) -> list[dict[str, Any]]:
        assert_permission(user, PERM_SCRIPT_READ)
        eff_scope = resolve_query_scope(user, scope)
        owner_filter = user.user_id if eff_scope == "own" else None
        cur_ctx = _get_ctx(request)
        return cur_ctx.script_store.list_scripts(
            user.tenant_id,
            profile_id=profile_id,
            created_by_user_id=owner_filter,
        )

    @app.post("/api/v1/scripts/distill", response_model=ScriptVersionResponse, status_code=201)
    def distill_script(
        req: DistillScriptRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_SCRIPT_MANAGE)
        cur_ctx = _get_ctx(request)
        try:
            return cur_ctx.task_manager.distill_script_from_task(
                user=user,
                task_id=req.task_id,
                script_id=req.script_id,
                name=req.name,
                allow_business_vault_fields=req.allow_business_vault_fields,
            )
        except Exception as exc:
            return _map_script_error(cur_ctx, user, exc, task_id=f"script-gov:{req.script_id}")

    @app.get("/api/v1/scripts/{script_id}")
    def get_script_versions(
        script_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_SCRIPT_READ)
        cur_ctx = _get_ctx(request)
        try:
            owner_uid = cur_ctx.script_store.get_script_owner(user.tenant_id, script_id)
            assert_owner_or_admin(user, owner_uid, resource_label="剧本", resource_id=script_id)
            vers = cur_ctx.script_store.list_script_versions(user.tenant_id, script_id)
            return [cur_ctx.task_manager._to_script_version_response(v).model_dump() for v in vers]
        except Exception as exc:
            return _map_script_error(cur_ctx, user, exc, task_id=f"script-gov:{script_id}")

    @app.get("/api/v1/scripts/{script_id}/versions/{version}", response_model=ScriptVersionResponse)
    def get_script_version_detail(
        script_id: str,
        version: int,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_SCRIPT_READ)
        cur_ctx = _get_ctx(request)
        try:
            owner_uid = cur_ctx.script_store.get_script_owner(user.tenant_id, script_id)
            assert_owner_or_admin(user, owner_uid, resource_label="剧本", resource_id=script_id)
            ver = cur_ctx.script_store.load_version_verified(user.tenant_id, script_id, version)
            return cur_ctx.task_manager._to_script_version_response(ver)
        except Exception as exc:
            return _map_script_error(cur_ctx, user, exc, task_id=f"script-gov:{script_id}")

    @app.post("/api/v1/scripts/{script_id}/versions/{version}/approve", response_model=ScriptVersionResponse)
    def approve_script_version(
        script_id: str,
        version: int,
        request: Request,
        req: ScriptDecisionRequest = Body(default_factory=ScriptDecisionRequest),
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_SCRIPT_MANAGE)
        cur_ctx = _get_ctx(request)
        try:
            return cur_ctx.task_manager.approve_script_version(
                user=user,
                script_id=script_id,
                version=version,
                comment=req.comment,
            )
        except Exception as exc:
            return _map_script_error(cur_ctx, user, exc, task_id=f"script-gov:{script_id}")

    @app.post("/api/v1/scripts/{script_id}/versions/{version}/reject", response_model=ScriptVersionResponse)
    def reject_script_version(
        script_id: str,
        version: int,
        request: Request,
        req: ScriptDecisionRequest = Body(default_factory=ScriptDecisionRequest),
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_SCRIPT_MANAGE)
        cur_ctx = _get_ctx(request)
        try:
            return cur_ctx.task_manager.reject_script_version(
                user=user,
                script_id=script_id,
                version=version,
                comment=req.comment,
            )
        except Exception as exc:
            return _map_script_error(cur_ctx, user, exc, task_id=f"script-gov:{script_id}")

    @app.post("/api/v1/scripts/{script_id}/rollback", response_model=ScriptVersionResponse)
    def rollback_script_version(
        script_id: str,
        req: ScriptRollbackRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_SCRIPT_MANAGE)
        cur_ctx = _get_ctx(request)
        try:
            return cur_ctx.task_manager.rollback_script_version(
                user=user,
                script_id=script_id,
                to_version=req.to_version,
                reason=req.reason,
            )
        except Exception as exc:
            return _map_script_error(cur_ctx, user, exc, task_id=f"script-gov:{script_id}")

    @app.patch("/api/v1/scripts/{script_id}")
    def rename_script(
        script_id: str,
        req: ScriptRenameRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_SCRIPT_MANAGE)
        cur_ctx = _get_ctx(request)
        try:
            return cur_ctx.task_manager.rename_script(
                user=user,
                script_id=script_id,
                name=req.name,
            )
        except Exception as exc:
            return _map_script_error(cur_ctx, user, exc, task_id=f"script-gov:{script_id}")

    @app.delete("/api/v1/scripts/{script_id}")
    def archive_script(
        script_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_SCRIPT_MANAGE)
        cur_ctx = _get_ctx(request)
        try:
            return cur_ctx.task_manager.archive_script(
                user=user,
                script_id=script_id,
            )
        except Exception as exc:
            return _map_script_error(cur_ctx, user, exc, task_id=f"script-gov:{script_id}")

    def _build_tenant_model_config_response(
        cur_ctx: BackendContext,
        tenant_id: str,
    ) -> TenantModelConfigResponse:
        row = cur_ctx.auth_store.get_tenant_model_config(tenant_id)
        policy_store = TierPolicyStore(cur_ctx.settings.tier_budgets_path)
        if row is None:
            stored = TenantModelConfigStoredResponse(
                tenant_id=tenant_id,
                configured=False,
                enabled=True,
                preferred_channel_env=None,
                text_model=None,
                vision_model=None,
                model_source=None,
                require_byok_vision=False,
                custom_base_url=None,
                has_custom_api_key=False,
                api_key_masked=None,
                default_tier=None,
                default_max_steps=None,
                default_max_vision_calls=None,
                default_max_total_tokens=None,
                default_max_cost_rmb=None,
                tenant_price_in_per_1m=None,
                tenant_price_out_per_1m=None,
                tenant_price_in_per_1k=None,
                tenant_price_out_per_1k=None,
                updated_by="",
                updated_at_iso=None,
            )
            eff_dict = cur_ctx.llm_gateway.describe_effective_tenant_config(
                None,
                tier_policy_store=policy_store,
            )
        else:
            api_key_plain = cur_ctx.auth_store.decrypt_tenant_model_api_key(tenant_id)
            p_in_1m_str, p_out_1m_str, p_in_1k_str, p_out_1k_str = _resolve_price_fields_from_row(row)
            p_in_1m = Decimal(p_in_1m_str) if p_in_1m_str else None
            p_out_1m = Decimal(p_out_1m_str) if p_out_1m_str else None
            p_in_1k = Decimal(p_in_1k_str) if p_in_1k_str else None
            p_out_1k = Decimal(p_out_1k_str) if p_out_1k_str else None
            ctx_obj = TenantLLMContext(
                tenant_id=tenant_id,
                enabled=bool(row.enabled),
                preferred_channel_env=row.preferred_channel_env,
                text_model=row.text_model,
                vision_model=row.vision_model,
                model_source=row.model_source,  # type: ignore[arg-type]
                require_byok_vision=bool(row.require_byok_vision),
                custom_base_url=row.custom_base_url,
                api_key=api_key_plain,
                tenant_price_in_per_1k=p_in_1k,
                tenant_price_out_per_1k=p_out_1k,
                tenant_price_in_per_1m=p_in_1m,
                tenant_price_out_per_1m=p_out_1m,
            )
            budget_ov: dict[str, Any] = {}
            if row.enabled:
                if row.default_max_steps is not None:
                    budget_ov["default_max_steps"] = row.default_max_steps
                if row.default_max_vision_calls is not None:
                    budget_ov["default_max_vision_calls"] = row.default_max_vision_calls
                if getattr(row, "default_max_total_tokens", None) is not None:
                    budget_ov["default_max_total_tokens"] = int(row.default_max_total_tokens)
                if row.default_max_cost_rmb is not None:
                    budget_ov["default_max_cost_rmb"] = row.default_max_cost_rmb
            eff_dict = cur_ctx.llm_gateway.describe_effective_tenant_config(
                ctx_obj,
                tier_policy_store=policy_store,
                default_tier_override=row.default_tier,  # type: ignore[arg-type]
                budget_overrides=budget_ov,
            )
            stored = TenantModelConfigStoredResponse(
                tenant_id=tenant_id,
                configured=True,
                enabled=bool(row.enabled),
                preferred_channel_env=row.preferred_channel_env,  # type: ignore[arg-type]
                text_model=row.text_model,
                vision_model=row.vision_model,
                model_source=row.model_source,  # type: ignore[arg-type]
                require_byok_vision=bool(row.require_byok_vision),
                custom_base_url=row.custom_base_url,
                has_custom_api_key=bool(row.api_key_ciphertext),
                api_key_masked=row.api_key_masked,
                default_tier=row.default_tier,  # type: ignore[arg-type]
                default_max_steps=row.default_max_steps,
                default_max_vision_calls=row.default_max_vision_calls,
                default_max_total_tokens=getattr(row, "default_max_total_tokens", None),
                default_max_cost_rmb=row.default_max_cost_rmb,
                tenant_price_in_per_1m=p_in_1m_str,
                tenant_price_out_per_1m=p_out_1m_str,
                tenant_price_in_per_1k=p_in_1k_str,
                tenant_price_out_per_1k=p_out_1k_str,
                updated_by=row.updated_by,
                updated_at_iso=row.updated_at_iso,
            )
        return TenantModelConfigResponse(
            stored=stored,
            effective=TenantModelConfigEffectiveResponse(**eff_dict),
        )

    @app.get("/api/v1/tenant/model-catalog", response_model=TenantModelCatalogResponse)
    def get_tenant_model_catalog(
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> TenantModelCatalogResponse:
        assert_permission(user, PERM_MODEL_CONFIG_READ)
        cur_ctx = _get_ctx(request)
        platform_items = [
            CatalogModelItemResponse(**item)
            for item in cur_ctx.llm_gateway.list_catalog_models()
        ]
        custom_items: list[TenantCustomModelItemResponse] = []
        row = cur_ctx.auth_store.get_tenant_model_config(user.tenant_id)
        if row is not None and row.model_source == "BYOK" and row.custom_base_url:
            host = extract_endpoint_host(row.custom_base_url)
            if row.text_model:
                custom_items.append(
                    TenantCustomModelItemResponse(
                        model_name=row.text_model,
                        channel_kind="text",
                        base_url_host=host,
                    )
                )
            if row.vision_model:
                custom_items.append(
                    TenantCustomModelItemResponse(
                        model_name=row.vision_model,
                        channel_kind="vision",
                        base_url_host=host,
                    )
                )
        policy_store = TierPolicyStore(cur_ctx.settings.tier_budgets_path)
        tier_items: list[TierPolicyItemResponse] = []
        for t in ("fast", "balanced", "precision"):
            sp = policy_store.get_spec(t)  # type: ignore[arg-type]
            tier_items.append(
                TierPolicyItemResponse(
                    tier=sp.tier,
                    description=sp.description,
                    max_steps=sp.max_steps,
                    max_vision_calls=sp.max_vision_calls,
                    max_consecutive_heals=sp.max_consecutive_heals,
                    max_total_tokens=sp.max_total_tokens,
                    max_cost_rmb=f"{sp.max_cost_rmb:.4f}",
                    step_timeout_sec=sp.step_timeout_sec,
                    stagnation_threshold=sp.stagnation_threshold,
                    allow_proactive_vision=sp.allow_proactive_vision,
                    vision_mode=sp.vision_mode,
                )
            )
        return TenantModelCatalogResponse(
            strict_inner_model_only=bool(cur_ctx.settings.strict_inner_model_only),
            platform_models=platform_items,
            tenant_custom_models=custom_items,
            default_tier=cur_ctx.settings.default_tier,
            tier_defaults=tier_items,
        )

    @app.get("/api/v1/tenant/model-config", response_model=TenantModelConfigResponse)
    def get_tenant_model_config(
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> TenantModelConfigResponse:
        assert_permission(user, PERM_MODEL_CONFIG_READ)
        cur_ctx = _get_ctx(request)
        return _build_tenant_model_config_response(cur_ctx, user.tenant_id)

    def _normalize_endpoint_url_lexical(raw_url: str | None) -> str | None:
        """纯词法规范化端点 URL（小写 scheme/host、保留端口、去除路径尾斜杠），绝不触发 DNS 解析。"""
        clean = str(raw_url or "").strip()
        if not clean:
            return None
        try:
            parsed = urlsplit(clean)
        except ValueError:
            return clean.rstrip("/") or None
        scheme = (parsed.scheme or "").strip().lower()
        host = (parsed.hostname or "").strip().lower()
        if not scheme or not host:
            return clean.rstrip("/") or None
        try:
            port = parsed.port
        except ValueError:
            return clean.rstrip("/") or None
        host_netloc = f"[{host}]" if ":" in host else host
        if port is not None:
            host_netloc = f"{host_netloc}:{port}"
        norm_path = (parsed.path or "").rstrip("/")
        return f"{scheme}://{host_netloc}{norm_path}"

    def _validate_model_config_update(
        cur_ctx: BackendContext,
        req: TenantModelConfigUpdateRequest | UserModelConfigUpdateRequest,
        *,
        old_key: str | None,
        old_custom_base_url: str | None = None,
        owner_label: str,
    ) -> tuple[str, str | None, str | None, str | None] | JSONResponse:
        """租户 PUT / 个人 PUT / 管理员管用户 PUT 共用的确定性校验。

        返回 (api_key_action, eff_new_key, norm_custom_url, eff_model_source) 或 JSONResponse(422)。
        凭据原子组校验：custom_base_url 必须与本层自备 api_key 成对，否则 400 Bad Request；
        SSRF/非法 URL 与 VISION_BYOK_REQUIRED 返回 422。
        """
        if req.api_key is None:
            api_key_action = "keep"
            eff_new_key = old_key
        elif req.api_key.strip() == "":
            api_key_action = "clear"
            eff_new_key = None
        else:
            api_key_action = "set"
            eff_new_key = req.api_key.strip()

        if cur_ctx.settings.strict_inner_model_only and req.preferred_channel_env == "demo":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="STRICT_INNER_MODEL_ONLY 已开启，禁止切换至外网 demo 通道",
            )

        norm_custom_url: str | None = None
        if req.custom_base_url:
            if req.model_source == "CATALOG":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="配置自定义 custom_base_url 时 model_source 不能为 CATALOG",
                )
            try:
                norm_custom_url = validate_custom_base_url(
                    req.custom_base_url,
                    settings=cur_ctx.settings,
                    allowed_inner_hosts=cur_ctx.llm_gateway.get_allowed_inner_hosts(),
                )
            except CustomBaseUrlValidationError as exc:
                raise HTTPException(status_code=exc.status_code, detail=str(exc)) from None
            if (
                api_key_action == "keep"
                and _normalize_endpoint_url_lexical(old_custom_base_url) != norm_custom_url
            ):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="自定义接口地址已变更，请重新填写新服务商对应的接口密钥，禁止沿用旧密钥",
                )
            if not eff_new_key:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"配置自定义 custom_base_url 时必须同时提供{owner_label}自备 api_key，平台或他层密钥禁止发往自定义端点",
                )
            eff_model_source: str | None = "BYOK"
        else:
            if req.model_source == "BYOK":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"model_source='BYOK' 必须提供 custom_base_url 与{owner_label}自备 api_key",
                )
            eff_model_source = "CATALOG" if (req.text_model or req.vision_model or req.model_source == "CATALOG") else None
            eff_env = (
                "prod"
                if cur_ctx.settings.strict_inner_model_only
                else (req.preferred_channel_env or cur_ctx.llm_gateway._resolve_env_name())
            )
            if req.text_model and cur_ctx.llm_gateway.catalog_lookup_model(
                req.text_model, env=eff_env, channel="text"
            ) is None:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"平台内置通道 ({eff_env}/text) 未登记模型 {req.text_model!r}",
                )
            if req.vision_model and cur_ctx.llm_gateway.catalog_lookup_model(
                req.vision_model, env=eff_env, channel="vision"
            ) is None:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"平台内置通道 ({eff_env}/vision) 未登记模型 {req.vision_model!r}",
                )

        if req.require_byok_vision:
            missing_parts: list[str] = []
            if not req.enabled:
                missing_parts.append("enabled=true")
            if eff_model_source != "BYOK":
                missing_parts.append("model_source=BYOK")
            if not req.vision_model:
                missing_parts.append("vision_model")
            if not norm_custom_url:
                missing_parts.append("custom_base_url")
            if not eff_new_key:
                missing_parts.append("api_key")
            if missing_parts:
                return JSONResponse(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    content={
                        "error_code": "VISION_BYOK_REQUIRED",
                        "detail": f"开启 require_byok_vision 必须具备完整 BYOK 视觉路由，缺少: {', '.join(missing_parts)}",
                    },
                )

        return api_key_action, eff_new_key, norm_custom_url, eff_model_source

    def _classify_model_config_audit_event(
        *,
        existing: Any | None,
        saved: Any,
        api_key_action: str,
        old_key: str | None,
        norm_custom_url: str | None,
        preferred_channel_env: str | None,
        require_byok_vision: bool,
    ) -> tuple[bool, str]:
        old_url = existing.custom_base_url if existing else None
        old_env = existing.preferred_channel_env if existing else None
        old_req_byok = bool(existing.require_byok_vision) if existing else False

        if api_key_action == "clear" and old_key:
            return True, "KEY_CLEARED"
        if api_key_action == "set":
            return True, ("KEY_ROTATED" if old_key else "KEY_SET")
        if (old_url or None) != norm_custom_url:
            return True, "ENDPOINT_CHANGED"
        if (old_env or None) != preferred_channel_env:
            return True, "CHANNEL_CHANGED"
        if old_req_byok != bool(require_byok_vision):
            return True, "VISION_BYOK_REQUIRED_SET"
        if (
            (
                getattr(existing, "tenant_price_in_per_1m", None) if existing else None,
                getattr(existing, "tenant_price_out_per_1m", None) if existing else None,
                getattr(existing, "tenant_price_in_per_1k", None) if existing else None,
                getattr(existing, "tenant_price_out_per_1k", None) if existing else None,
            )
            != (
                getattr(saved, "tenant_price_in_per_1m", None),
                getattr(saved, "tenant_price_out_per_1m", None),
                getattr(saved, "tenant_price_in_per_1k", None),
                getattr(saved, "tenant_price_out_per_1k", None),
            )
        ):
            return False, "TENANT_PRICE_UPDATED"
        if (
            (existing.default_tier if existing else None) != saved.default_tier
            or (existing.default_max_steps if existing else None) != saved.default_max_steps
            or (existing.default_max_vision_calls if existing else None) != saved.default_max_vision_calls
            or (getattr(existing, "default_max_total_tokens", None) if existing else None)
            != getattr(saved, "default_max_total_tokens", None)
            or (existing.default_max_cost_rmb if existing else None) != saved.default_max_cost_rmb
        ):
            return False, "TIER_QUOTA_UPDATED"
        return False, "MODEL_SWITCHED"

    def _to_user_model_config_stored(
        *,
        tenant_id: str,
        user_id: str,
        row: Any | None,
    ) -> UserModelConfigStoredResponse:
        if row is None:
            return UserModelConfigStoredResponse(
                tenant_id=tenant_id,
                user_id=user_id,
                configured=False,
                enabled=True,
                preferred_channel_env=None,
                text_model=None,
                vision_model=None,
                model_source=None,
                require_byok_vision=False,
                custom_base_url=None,
                has_custom_api_key=False,
                api_key_masked=None,
                default_tier=None,
                default_max_steps=None,
                default_max_vision_calls=None,
                default_max_total_tokens=None,
                default_max_cost_rmb=None,
                tenant_price_in_per_1m=None,
                tenant_price_out_per_1m=None,
                tenant_price_in_per_1k=None,
                tenant_price_out_per_1k=None,
                updated_by="",
                updated_at_iso=None,
            )
        p_in_1m_str, p_out_1m_str, p_in_1k_str, p_out_1k_str = _resolve_price_fields_from_row(row)
        return UserModelConfigStoredResponse(
            tenant_id=tenant_id,
            user_id=user_id,
            configured=True,
            enabled=bool(row.enabled),
            preferred_channel_env=row.preferred_channel_env,  # type: ignore[arg-type]
            text_model=row.text_model,
            vision_model=row.vision_model,
            model_source=row.model_source,  # type: ignore[arg-type]
            require_byok_vision=bool(row.require_byok_vision),
            custom_base_url=row.custom_base_url,
            has_custom_api_key=bool(row.api_key_ciphertext),
            api_key_masked=row.api_key_masked,
            default_tier=row.default_tier,  # type: ignore[arg-type]
            default_max_steps=row.default_max_steps,
            default_max_vision_calls=row.default_max_vision_calls,
            default_max_total_tokens=getattr(row, "default_max_total_tokens", None),
            default_max_cost_rmb=row.default_max_cost_rmb,
            tenant_price_in_per_1m=p_in_1m_str,
            tenant_price_out_per_1m=p_out_1m_str,
            tenant_price_in_per_1k=p_in_1k_str,
            tenant_price_out_per_1k=p_out_1k_str,
            updated_by=row.updated_by,
            updated_at_iso=row.updated_at_iso,
        )

    def _build_user_model_config_response(
        cur_ctx: BackendContext,
        *,
        tenant_id: str,
        user_id: str,
    ) -> UserModelConfigResponse:
        row = cur_ctx.auth_store.get_user_model_config(tenant_id, user_id)
        stored = _to_user_model_config_stored(tenant_id=tenant_id, user_id=user_id, row=row)
        tenant_resp = _build_tenant_model_config_response(cur_ctx, tenant_id)
        policy_store = TierPolicyStore(cur_ctx.settings.tier_budgets_path)
        _, llm_ctx, budget_ov, meta = resolve_effective_model_snapshot(
            cur_ctx.auth_store,
            tenant_id=tenant_id,
            default_tier=cur_ctx.settings.default_tier,
            user_id=user_id,
        )
        eff_dict = cur_ctx.llm_gateway.describe_effective_tenant_config(
            llm_ctx,
            tier_policy_store=policy_store,
            default_tier_override=meta["default_tier_override"],
            budget_overrides=budget_ov,
        )
        return UserModelConfigResponse(
            tenant_id=tenant_id,
            user_id=user_id,
            allow_user_byok=bool(meta["allow_user_byok"]),
            user_byok_blocked=bool(meta["user_byok_blocked"]),
            inheriting_tenant_default=not bool(meta["user_row_active"]),
            stored=stored,
            tenant_default=tenant_resp.effective,
            effective=TenantModelConfigEffectiveResponse(**eff_dict),
        )

    def _execute_model_probe(
        cur_ctx: BackendContext,
        *,
        req: TenantModelProbeRequest,
        user: AuthenticatedUser,
        rate_limit_key: str,
        audit_task_id: str,
        existing: Any | None,
        saved_key: str | None,
        owner_label: str,
        extra_forbidden: Sequence[str] = (),
    ) -> TenantModelProbeResponse:
        if not cur_ctx.probe_rate_limiter.allow(
            rate_limit_key, cur_ctx.settings.model_probe_rate_limit_per_min
        ):
            cur_ctx.audit_gateway.append_tenant_event(
                tenant_id=user.tenant_id,
                task_id=audit_task_id,
                step_index=0,
                actor_role=user.role,
                actor_id=user.user_id,
                event_kind=AuditEventKind.SECURITY_ALERT,
                payload={"model_config_event": "PROBE_RATE_LIMITED"},
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="模型端点探活请求过于频繁，请稍后再试",
            )

        fields_set = req.model_fields_set
        if req.model_source == "CATALOG":
            cand_base_url = None
        elif "custom_base_url" in fields_set:
            cand_base_url = req.custom_base_url
        else:
            cand_base_url = existing.custom_base_url if existing else None
        if req.model_source == "BYOK" and not cand_base_url:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="自定义接口探活必须提供 custom_base_url",
            )

        cand_key = (
            req.api_key.strip()
            if (req.api_key is not None and req.api_key.strip())
            else saved_key
        )
        cand_env = (
            req.preferred_channel_env
            if "preferred_channel_env" in fields_set
            else (existing.preferred_channel_env if existing else None)
        )
        if cur_ctx.settings.strict_inner_model_only and cand_env == "demo":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="STRICT_INNER_MODEL_ONLY 已开启，禁止探测外网 demo 通道",
            )

        target_field = "vision_model" if req.channel_kind == "vision" else "text_model"
        if target_field in fields_set:
            requested_model = getattr(req, target_field)
        else:
            requested_model = getattr(existing, target_field) if existing else None

        if cand_base_url:
            try:
                norm_url = validate_custom_base_url(
                    cand_base_url,
                    settings=cur_ctx.settings,
                    allowed_inner_hosts=cur_ctx.llm_gateway.get_allowed_inner_hosts(),
                )
            except CustomBaseUrlValidationError as exc:
                raise HTTPException(status_code=exc.status_code, detail=str(exc)) from None
            has_explicit_req_key = bool(req.api_key is not None and req.api_key.strip())
            old_norm_url = _normalize_endpoint_url_lexical(
                existing.custom_base_url if existing else None
            )
            if not has_explicit_req_key and old_norm_url != norm_url:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="自定义接口地址已变更，请重新填写新服务商对应的接口密钥后再测试连通性，禁止沿用旧密钥",
                )
            if not cand_key:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"自定义 custom_base_url 探活必须配置{owner_label}自备 BYOK api_key，拒绝使用平台或他层密钥",
                )
            target_model = (requested_model or "").strip()
            probe_url = norm_url
            eff_channel = f"BYOK/{req.channel_kind}"
            active_key = cand_key
        else:
            eff_env = (
                "prod"
                if cur_ctx.settings.strict_inner_model_only
                else (cand_env or cur_ctx.llm_gateway._resolve_env_name())
            )
            if requested_model and cur_ctx.llm_gateway.catalog_lookup_model(
                requested_model, env=eff_env, channel=req.channel_kind
            ) is None:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"平台内置通道 ({eff_env}/{req.channel_kind}) 未登记模型 {requested_model!r}",
                )
            route = cur_ctx.llm_gateway.resolve_route(
                req.channel_kind,
                model_override=requested_model,
                tenant_llm_context=TenantLLMContext(
                    tenant_id=user.tenant_id,
                    enabled=True,
                    preferred_channel_env=eff_env,
                ),
            )
            probe_url = route.base_url.rstrip("/")
            target_model = route.model_name
            eff_channel = f"{route.env_name}/{req.channel_kind}"
            import os as _os

            active_key = _os.environ.get(route.api_key_env, "").strip()

        forbidden = list(dict.fromkeys(s for s in (active_key, cand_key, saved_key, *extra_forbidden) if s))
        raw_res = cur_ctx.model_probe_fn(
            base_url=probe_url,
            model_name=target_model,
            api_key=active_key,
            timeout_sec=cur_ctx.settings.model_probe_timeout_sec,
            max_models=cur_ctx.settings.model_probe_max_models,
            forbidden_secrets=forbidden,
        )
        clean_models = [
            _scrub_probe_text(str(m), forbidden)
            for m in (raw_res.get("models") or ())[: cur_ctx.settings.model_probe_max_models]
        ]
        clean_msg = _scrub_probe_text(str(raw_res.get("message") or ""), forbidden)
        return TenantModelProbeResponse(
            ok=bool(raw_res.get("ok", False)),
            model_present=raw_res.get("model_present"),
            models=clean_models,
            latency_ms=int(raw_res.get("latency_ms", 0)),
            effective_channel=eff_channel,
            effective_model=target_model,
            target_endpoint=extract_endpoint_host(probe_url),
            message=clean_msg,
        )

    def _require_same_tenant_user(
        cur_ctx: BackendContext,
        *,
        tenant_id: str,
        user_id: str,
    ) -> Any:
        target = cur_ctx.auth_store.get_user(user_id)
        if target is None or target.tenant_id != tenant_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"用户 {user_id!r} 不存在",
            )
        return target

    @app.put("/api/v1/tenant/model-config", response_model=TenantModelConfigResponse)
    def put_tenant_model_config(
        req: TenantModelConfigUpdateRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        existing = cur_ctx.auth_store.get_tenant_model_config(user.tenant_id)
        old_key = cur_ctx.auth_store.decrypt_tenant_model_api_key(user.tenant_id) if existing else None

        validated = _validate_model_config_update(
            cur_ctx,
            req,
            old_key=old_key,
            old_custom_base_url=(existing.custom_base_url if existing else None),
            owner_label="租户",
        )
        if isinstance(validated, JSONResponse):
            return validated
        api_key_action, eff_new_key, norm_custom_url, eff_model_source = validated

        saved = cur_ctx.auth_store.upsert_tenant_model_config(
            tenant_id=user.tenant_id,
            enabled=req.enabled,
            preferred_channel_env=req.preferred_channel_env,
            text_model=req.text_model,
            vision_model=req.vision_model,
            model_source=eff_model_source,
            require_byok_vision=req.require_byok_vision,
            custom_base_url=norm_custom_url,
            api_key=req.api_key,
            api_key_action=api_key_action,  # type: ignore[arg-type]
            default_tier=req.default_tier,
            default_max_steps=req.default_max_steps,
            default_max_vision_calls=req.default_max_vision_calls,
            default_max_total_tokens=req.default_max_total_tokens,
            default_max_cost_rmb=req.default_max_cost_rmb,  # type: ignore[arg-type]
            tenant_price_in_per_1k=req.tenant_price_in_per_1k,  # type: ignore[arg-type]
            tenant_price_out_per_1k=req.tenant_price_out_per_1k,  # type: ignore[arg-type]
            tenant_price_in_per_1m=req.tenant_price_in_per_1m,  # type: ignore[arg-type]
            tenant_price_out_per_1m=req.tenant_price_out_per_1m,  # type: ignore[arg-type]
            updated_by=user.user_id,
        )

        old_masked = existing.api_key_masked if existing else None
        is_security_change, sub_event = _classify_model_config_audit_event(
            existing=existing,
            saved=saved,
            api_key_action=api_key_action,
            old_key=old_key,
            norm_custom_url=norm_custom_url,
            preferred_channel_env=req.preferred_channel_env,
            require_byok_vision=req.require_byok_vision,
        )

        forbidden = [s for s in (old_key, eff_new_key) if s]
        audit_payload = {
            "model_config_event": sub_event,
            "model_source": saved.model_source or "CATALOG",
            "preferred_channel_env": saved.preferred_channel_env,
            "text_model": saved.text_model,
            "vision_model": saved.vision_model,
            "require_byok_vision": bool(saved.require_byok_vision),
            "key_tail_masked": saved.api_key_masked or old_masked or "",
            "has_custom_api_key": bool(saved.api_key_ciphertext),
            "default_tier": saved.default_tier,
            "tenant_price_in_per_1m": saved.tenant_price_in_per_1m,
            "tenant_price_out_per_1m": saved.tenant_price_out_per_1m,
            "tenant_price_in_per_1k": saved.tenant_price_in_per_1k,
            "tenant_price_out_per_1k": saved.tenant_price_out_per_1k,
        }
        cur_ctx.audit_gateway.append_tenant_event(
            tenant_id=user.tenant_id,
            task_id=f"model_config:{user.tenant_id}",
            step_index=0,
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=(
                AuditEventKind.SECURITY_ALERT
                if is_security_change
                else AuditEventKind.ACTION_PLANNED
            ),
            target_url=extract_endpoint_host(norm_custom_url or ""),
            payload=audit_payload,
            forbidden_secrets=forbidden,
        )
        return _build_tenant_model_config_response(cur_ctx, user.tenant_id)

    @app.delete("/api/v1/tenant/model-config", response_model=TenantModelConfigResponse)
    def delete_tenant_model_config(
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> TenantModelConfigResponse:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        existing = cur_ctx.auth_store.get_tenant_model_config(user.tenant_id)
        old_key = cur_ctx.auth_store.decrypt_tenant_model_api_key(user.tenant_id) if existing else None
        old_masked = existing.api_key_masked if existing else ""
        existed = cur_ctx.auth_store.delete_tenant_model_config(user.tenant_id)
        cur_ctx.audit_gateway.append_tenant_event(
            tenant_id=user.tenant_id,
            task_id=f"model_config:{user.tenant_id}",
            step_index=0,
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=AuditEventKind.SECURITY_ALERT,
            target_url="",
            payload={
                "model_config_event": "CONFIG_RESET",
                "existed": bool(existed),
                "key_tail_masked": old_masked or "",
            },
            forbidden_secrets=[old_key] if old_key else (),
        )
        return _build_tenant_model_config_response(cur_ctx, user.tenant_id)

    @app.post("/api/v1/tenant/model-config/probe", response_model=TenantModelProbeResponse)
    def probe_tenant_model_config(
        req: TenantModelProbeRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> TenantModelProbeResponse:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        existing = cur_ctx.auth_store.get_tenant_model_config(user.tenant_id)
        saved_key = cur_ctx.auth_store.decrypt_tenant_model_api_key(user.tenant_id) if existing else None
        return _execute_model_probe(
            cur_ctx,
            req=req,
            user=user,
            rate_limit_key=user.tenant_id,
            audit_task_id=f"model_config:{user.tenant_id}",
            existing=existing,
            saved_key=saved_key,
            owner_label="租户",
        )

    # ---------- W13.5 个人模型配置与管理员按用户管理 ----------

    @app.get("/api/v1/user/model-config", response_model=UserModelConfigResponse)
    def get_user_model_config(
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> UserModelConfigResponse:
        assert_permission(user, PERM_MODEL_CONFIG_READ)
        cur_ctx = _get_ctx(request)
        return _build_user_model_config_response(
            cur_ctx,
            tenant_id=user.tenant_id,
            user_id=user.user_id,
        )

    @app.put("/api/v1/user/model-config", response_model=UserModelConfigResponse)
    def put_user_model_config(
        req: UserModelConfigUpdateRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_MODEL_CONFIG_READ)
        cur_ctx = _get_ctx(request)
        pol = cur_ctx.auth_store.get_tenant_policy(user.tenant_id)
        if user.role != "ADMIN" and not bool(getattr(pol, "allow_user_byok", True)):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={
                    "error_code": "USER_BYOK_DISABLED",
                    "detail": "管理员已关闭普通用户自带模型配置权限，当前统一继承租户全局默认",
                },
            )

        existing = cur_ctx.auth_store.get_user_model_config(user.tenant_id, user.user_id)
        old_key = (
            cur_ctx.auth_store.decrypt_user_model_api_key(user.tenant_id, user.user_id)
            if existing
            else None
        )
        tenant_key = cur_ctx.auth_store.decrypt_tenant_model_api_key(user.tenant_id)
        validated = _validate_model_config_update(
            cur_ctx,
            req,
            old_key=old_key,
            old_custom_base_url=(existing.custom_base_url if existing else None),
            owner_label="个人",
        )
        if isinstance(validated, JSONResponse):
            return validated
        api_key_action, eff_new_key, norm_custom_url, eff_model_source = validated

        if user.role != "ADMIN":
            t_row = cur_ctx.auth_store.get_tenant_model_config(user.tenant_id)
            tok_ceil, cost_ceil = get_tenant_budget_ceilings(t_row)
            if tok_ceil is not None and req.default_max_total_tokens is not None:
                if req.default_max_total_tokens == 0 or req.default_max_total_tokens > tok_ceil:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail=f"租户全局默认已设单任务 Token 上限为 {tok_ceil}，个人配置不得设为不限或超出该上限",
                    )
            if cost_ceil is not None and req.default_max_cost_rmb is not None:
                req_cost_dec = Decimal(str(req.default_max_cost_rmb))
                if req_cost_dec == Decimal("0.0000") or req_cost_dec > cost_ceil:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail=f"租户全局默认已设单任务费用上限为 ¥{cost_ceil:.4f}，个人配置不得设为不限或超出该上限",
                    )

        saved = cur_ctx.auth_store.upsert_user_model_config(
            tenant_id=user.tenant_id,
            user_id=user.user_id,
            enabled=req.enabled,
            preferred_channel_env=req.preferred_channel_env,
            text_model=req.text_model,
            vision_model=req.vision_model,
            model_source=eff_model_source,
            require_byok_vision=req.require_byok_vision,
            custom_base_url=norm_custom_url,
            api_key=req.api_key,
            api_key_action=api_key_action,  # type: ignore[arg-type]
            default_tier=req.default_tier,
            default_max_steps=req.default_max_steps,
            default_max_vision_calls=req.default_max_vision_calls,
            default_max_total_tokens=req.default_max_total_tokens,
            default_max_cost_rmb=req.default_max_cost_rmb,  # type: ignore[arg-type]
            preserve_prices=True,
            updated_by=user.user_id,
        )

        old_masked = existing.api_key_masked if existing else None
        is_security_change, sub_event = _classify_model_config_audit_event(
            existing=existing,
            saved=saved,
            api_key_action=api_key_action,
            old_key=old_key,
            norm_custom_url=norm_custom_url,
            preferred_channel_env=req.preferred_channel_env,
            require_byok_vision=req.require_byok_vision,
        )
        forbidden = [s for s in (old_key, eff_new_key, tenant_key) if s]
        cur_ctx.audit_gateway.append_tenant_event(
            tenant_id=user.tenant_id,
            task_id=f"model_config:{user.tenant_id}:{user.user_id}",
            step_index=0,
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=(
                AuditEventKind.SECURITY_ALERT
                if is_security_change
                else AuditEventKind.ACTION_PLANNED
            ),
            target_url=extract_endpoint_host(norm_custom_url or ""),
            payload={
                "model_config_event": sub_event,
                "config_scope": "USER",
                "target_user_id": user.user_id,
                "model_source": saved.model_source or "CATALOG",
                "preferred_channel_env": saved.preferred_channel_env,
                "text_model": saved.text_model,
                "vision_model": saved.vision_model,
                "require_byok_vision": bool(saved.require_byok_vision),
                "key_tail_masked": saved.api_key_masked or old_masked or "",
                "has_custom_api_key": bool(saved.api_key_ciphertext),
                "default_tier": saved.default_tier,
            },
            forbidden_secrets=forbidden,
        )
        return _build_user_model_config_response(
            cur_ctx,
            tenant_id=user.tenant_id,
            user_id=user.user_id,
        )

    @app.delete("/api/v1/user/model-config", response_model=UserModelConfigResponse)
    def delete_user_model_config(
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> UserModelConfigResponse:
        assert_permission(user, PERM_MODEL_CONFIG_READ)
        cur_ctx = _get_ctx(request)
        existing = cur_ctx.auth_store.get_user_model_config(user.tenant_id, user.user_id)
        old_key = (
            cur_ctx.auth_store.decrypt_user_model_api_key(user.tenant_id, user.user_id)
            if existing
            else None
        )
        old_masked = existing.api_key_masked if existing else ""
        existed = cur_ctx.auth_store.delete_user_model_config(user.tenant_id, user.user_id)
        cur_ctx.audit_gateway.append_tenant_event(
            tenant_id=user.tenant_id,
            task_id=f"model_config:{user.tenant_id}:{user.user_id}",
            step_index=0,
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=AuditEventKind.SECURITY_ALERT,
            target_url="",
            payload={
                "model_config_event": "CONFIG_RESET",
                "config_scope": "USER",
                "target_user_id": user.user_id,
                "existed": bool(existed),
                "key_tail_masked": old_masked or "",
            },
            forbidden_secrets=[old_key] if old_key else (),
        )
        return _build_user_model_config_response(
            cur_ctx,
            tenant_id=user.tenant_id,
            user_id=user.user_id,
        )

    @app.post("/api/v1/user/model-config/probe", response_model=TenantModelProbeResponse)
    def probe_user_model_config(
        req: TenantModelProbeRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_MODEL_CONFIG_READ)
        cur_ctx = _get_ctx(request)
        pol = cur_ctx.auth_store.get_tenant_policy(user.tenant_id)
        if user.role != "ADMIN" and not bool(getattr(pol, "allow_user_byok", True)):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={
                    "error_code": "USER_BYOK_DISABLED",
                    "detail": "管理员已关闭普通用户自带模型探活权限",
                },
            )
        existing = cur_ctx.auth_store.get_user_model_config(user.tenant_id, user.user_id)
        saved_key = (
            cur_ctx.auth_store.decrypt_user_model_api_key(user.tenant_id, user.user_id)
            if existing
            else None
        )
        tenant_key = cur_ctx.auth_store.decrypt_tenant_model_api_key(user.tenant_id)
        return _execute_model_probe(
            cur_ctx,
            req=req,
            user=user,
            rate_limit_key=f"{user.tenant_id}:{user.user_id}",
            audit_task_id=f"model_config:{user.tenant_id}:{user.user_id}",
            existing=existing,
            saved_key=saved_key,
            owner_label="个人",
            extra_forbidden=[tenant_key] if tenant_key else (),
        )

    @app.get("/api/v1/tenant/user-model-configs", response_model=AdminUserModelConfigListResponse)
    def list_admin_user_model_configs(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        user=Depends(authenticate_bearer_request),
    ) -> AdminUserModelConfigListResponse:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        pol = cur_ctx.auth_store.get_tenant_policy(user.tenant_id)
        allow_user_byok = bool(getattr(pol, "allow_user_byok", True))
        all_users = cur_ctx.auth_store.list_users(user.tenant_id)
        total = len(all_users)
        page_users = all_users[offset : offset + limit]
        items: list[AdminUserModelConfigItemResponse] = []
        for u_row in page_users:
            u_resp = _build_user_model_config_response(
                cur_ctx,
                tenant_id=user.tenant_id,
                user_id=u_row.user_id,
            )
            items.append(
                AdminUserModelConfigItemResponse(
                    user_id=u_row.user_id,
                    username=u_row.username,
                    display_name=u_row.display_name,
                    role=u_row.role,  # type: ignore[arg-type]
                    active=bool(u_row.active),
                    allow_user_byok=u_resp.allow_user_byok,
                    user_byok_blocked=u_resp.user_byok_blocked,
                    inheriting_tenant_default=u_resp.inheriting_tenant_default,
                    stored=u_resp.stored,
                    effective=u_resp.effective,
                )
            )
        return AdminUserModelConfigListResponse(
            tenant_id=user.tenant_id,
            allow_user_byok=allow_user_byok,
            total=total,
            limit=limit,
            offset=offset,
            items=items,
        )

    @app.get("/api/v1/tenant/user-model-configs/{target_user_id}", response_model=UserModelConfigResponse)
    def get_admin_user_model_config(
        target_user_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> UserModelConfigResponse:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        target = _require_same_tenant_user(cur_ctx, tenant_id=user.tenant_id, user_id=target_user_id)
        return _build_user_model_config_response(
            cur_ctx,
            tenant_id=user.tenant_id,
            user_id=target.user_id,
        )

    @app.put("/api/v1/tenant/user-model-configs/{target_user_id}", response_model=UserModelConfigResponse)
    def put_admin_user_model_config(
        target_user_id: str,
        req: TenantModelConfigUpdateRequest,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        target = _require_same_tenant_user(cur_ctx, tenant_id=user.tenant_id, user_id=target_user_id)
        existing = cur_ctx.auth_store.get_user_model_config(user.tenant_id, target.user_id)
        old_key = (
            cur_ctx.auth_store.decrypt_user_model_api_key(user.tenant_id, target.user_id)
            if existing
            else None
        )
        tenant_key = cur_ctx.auth_store.decrypt_tenant_model_api_key(user.tenant_id)
        validated = _validate_model_config_update(
            cur_ctx,
            req,
            old_key=old_key,
            old_custom_base_url=(existing.custom_base_url if existing else None),
            owner_label="个人",
        )
        if isinstance(validated, JSONResponse):
            return validated
        api_key_action, eff_new_key, norm_custom_url, eff_model_source = validated

        saved = cur_ctx.auth_store.upsert_user_model_config(
            tenant_id=user.tenant_id,
            user_id=target.user_id,
            enabled=req.enabled,
            preferred_channel_env=req.preferred_channel_env,
            text_model=req.text_model,
            vision_model=req.vision_model,
            model_source=eff_model_source,
            require_byok_vision=req.require_byok_vision,
            custom_base_url=norm_custom_url,
            api_key=req.api_key,
            api_key_action=api_key_action,  # type: ignore[arg-type]
            default_tier=req.default_tier,
            default_max_steps=req.default_max_steps,
            default_max_vision_calls=req.default_max_vision_calls,
            default_max_total_tokens=req.default_max_total_tokens,
            default_max_cost_rmb=req.default_max_cost_rmb,  # type: ignore[arg-type]
            tenant_price_in_per_1k=req.tenant_price_in_per_1k,  # type: ignore[arg-type]
            tenant_price_out_per_1k=req.tenant_price_out_per_1k,  # type: ignore[arg-type]
            tenant_price_in_per_1m=req.tenant_price_in_per_1m,  # type: ignore[arg-type]
            tenant_price_out_per_1m=req.tenant_price_out_per_1m,  # type: ignore[arg-type]
            preserve_prices=False,
            updated_by=user.user_id,
        )

        old_masked = existing.api_key_masked if existing else None
        is_security_change, sub_event = _classify_model_config_audit_event(
            existing=existing,
            saved=saved,
            api_key_action=api_key_action,
            old_key=old_key,
            norm_custom_url=norm_custom_url,
            preferred_channel_env=req.preferred_channel_env,
            require_byok_vision=req.require_byok_vision,
        )
        forbidden = [s for s in (old_key, eff_new_key, tenant_key) if s]
        cur_ctx.audit_gateway.append_tenant_event(
            tenant_id=user.tenant_id,
            task_id=f"model_config:{user.tenant_id}:{target.user_id}",
            step_index=0,
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=(
                AuditEventKind.SECURITY_ALERT
                if is_security_change
                else AuditEventKind.ACTION_PLANNED
            ),
            target_url=extract_endpoint_host(norm_custom_url or ""),
            payload={
                "model_config_event": sub_event,
                "config_scope": "ADMIN_USER_MANAGE",
                "target_user_id": target.user_id,
                "model_source": saved.model_source or "CATALOG",
                "preferred_channel_env": saved.preferred_channel_env,
                "text_model": saved.text_model,
                "vision_model": saved.vision_model,
                "require_byok_vision": bool(saved.require_byok_vision),
                "key_tail_masked": saved.api_key_masked or old_masked or "",
                "has_custom_api_key": bool(saved.api_key_ciphertext),
                "default_tier": saved.default_tier,
                "tenant_price_in_per_1m": saved.tenant_price_in_per_1m,
                "tenant_price_out_per_1m": saved.tenant_price_out_per_1m,
                "tenant_price_in_per_1k": saved.tenant_price_in_per_1k,
                "tenant_price_out_per_1k": saved.tenant_price_out_per_1k,
            },
            forbidden_secrets=forbidden,
        )
        return _build_user_model_config_response(
            cur_ctx,
            tenant_id=user.tenant_id,
            user_id=target.user_id,
        )

    @app.delete("/api/v1/tenant/user-model-configs/{target_user_id}", response_model=UserModelConfigResponse)
    def delete_admin_user_model_config(
        target_user_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> UserModelConfigResponse:
        assert_permission(user, PERM_TENANT_MANAGE)
        cur_ctx = _get_ctx(request)
        target = _require_same_tenant_user(cur_ctx, tenant_id=user.tenant_id, user_id=target_user_id)
        existing = cur_ctx.auth_store.get_user_model_config(user.tenant_id, target.user_id)
        old_key = (
            cur_ctx.auth_store.decrypt_user_model_api_key(user.tenant_id, target.user_id)
            if existing
            else None
        )
        old_masked = existing.api_key_masked if existing else ""
        existed = cur_ctx.auth_store.delete_user_model_config(user.tenant_id, target.user_id)
        cur_ctx.audit_gateway.append_tenant_event(
            tenant_id=user.tenant_id,
            task_id=f"model_config:{user.tenant_id}:{target.user_id}",
            step_index=0,
            actor_role=user.role,
            actor_id=user.user_id,
            event_kind=AuditEventKind.SECURITY_ALERT,
            target_url="",
            payload={
                "model_config_event": "CONFIG_RESET",
                "config_scope": "ADMIN_USER_MANAGE",
                "target_user_id": target.user_id,
                "existed": bool(existed),
                "key_tail_masked": old_masked or "",
            },
            forbidden_secrets=[old_key] if old_key else (),
        )
        return _build_user_model_config_response(
            cur_ctx,
            tenant_id=user.tenant_id,
            user_id=target.user_id,
        )

    register_analytics_routes(app)

    # ---------- W13 批量表格列映射预览、并发调度、停靠重放与整批合规导出 ----------

    @app.post("/api/v1/batches/preview")
    async def preview_batch_upload(
        request: Request,
        execution_mode: str = Form(default="script"),
        script_id: str = Form(default=""),
        column_mapping: str | None = Form(default=None),
        instruction_column: str | None = Form(default=None),
        instruction_template: str | None = Form(default=None),
        file: UploadFile = File(...),
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_TASK_CREATE)
        cur_ctx = _get_ctx(request)
        raw_form = await request.form()
        cm_raw = column_mapping if column_mapping is not None else ("" if "column_mapping" in raw_form else None)
        ic_raw = instruction_column if instruction_column is not None else ("" if "instruction_column" in raw_form else None)
        it_raw = instruction_template if instruction_template is not None else ("" if "instruction_template" in raw_form else None)
        try:
            raw_bytes = await _read_bounded_upload_bytes(
                file,
                filename=file.filename or "upload.csv",
                max_upload_file_mb=cur_ctx.settings.max_upload_file_mb,
            )
            if script_id.strip():
                with suppress(KeyError):
                    script_owner = cur_ctx.script_store.get_script_owner(user.tenant_id, script_id.strip())
                    assert_owner_or_admin(user, script_owner, resource_label="剧本", resource_id=script_id.strip())
            preview = cur_ctx.batch_manager.preview_upload(
                user=user,
                filename=file.filename or "upload.csv",
                raw_bytes=raw_bytes,
                execution_mode=execution_mode.strip().lower(),
                script_id=script_id.strip() or None,
                column_mapping_raw=cm_raw,
                instruction_column_raw=ic_raw,
                instruction_template_raw=it_raw,
            )
            return preview.model_dump()
        except BatchValidationError as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={"error_code": exc.error_code, "detail": exc.detail},
            )
        except ScriptTenantViolationError as exc:
            raise _handle_tenant_violation(
                cur_ctx,
                user.tenant_id,
                user.user_id,
                user.role,
                TenantIsolationViolationError(str(exc)),
                task_id=f"script:{script_id.strip()}",
            )

    @app.post("/api/v1/batches", status_code=201)
    async def create_batch_job(
        request: Request,
        title: str = Form(default=""),
        execution_mode: str = Form(default="script"),
        schedule_mode: str = Form(default="immediate"),
        profile_id: str = Form(...),
        credential_id: str = Form(default=""),
        script_id: str = Form(default=""),
        tier: str = Form(default=""),
        start_url: str = Form(default=""),
        column_mapping: str | None = Form(default=None),
        instruction_column: str | None = Form(default=None),
        instruction_template: str | None = Form(default=None),
        amount_columns: str = Form(default=""),
        quantity_columns: str = Form(default=""),
        max_cost_rmb: str | None = Form(default=None),
        file: UploadFile = File(...),
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        assert_permission(user, PERM_TASK_CREATE)
        cur_ctx = _get_ctx(request)
        parsed_amt_cols = _parse_json_str_list(amount_columns)
        parsed_qty_cols = _parse_json_str_list(quantity_columns)
        try:
            raw_bytes = await _read_bounded_upload_bytes(
                file,
                filename=file.filename or "upload.csv",
                max_upload_file_mb=cur_ctx.settings.max_upload_file_mb,
            )
            detail = cur_ctx.batch_manager.create_batch(
                user=user,
                filename=file.filename or "upload.csv",
                raw_bytes=raw_bytes,
                title=title,
                execution_mode=execution_mode.strip().lower(),
                schedule_mode=schedule_mode.strip().lower(),
                profile_id=profile_id.strip(),
                credential_id=credential_id.strip() or None,
                script_id=script_id.strip() or None,
                tier=tier.strip(),
                start_url=start_url.strip(),
                column_mapping_raw=column_mapping,
                instruction_column_raw=instruction_column,
                instruction_template_raw=instruction_template,
                amount_columns=parsed_amt_cols,
                quantity_columns=parsed_qty_cols,
                max_cost_rmb_raw=max_cost_rmb,
            )
            return detail.model_dump()
        except BatchValidationError as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={"error_code": exc.error_code, "detail": exc.detail},
            )
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc)
        except ScriptTenantViolationError as exc:
            raise _handle_tenant_violation(
                cur_ctx,
                user.tenant_id,
                user.user_id,
                user.role,
                TenantIsolationViolationError(str(exc)),
                task_id=f"script:{script_id.strip()}",
            )
        except DomainNotAllowedError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from None

    @app.get("/api/v1/batches", response_model=BatchListResponse)
    def list_batch_jobs(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        scope: str = Query(default="own"),
        q: str | None = Query(default=None),
        status_param: str | None = Query(default=None, alias="status"),
        sort_by: str = Query(default="created_at"),
        sort_order: str = Query(default="desc"),
        user=Depends(authenticate_bearer_request),
    ) -> BatchListResponse:
        if sort_by not in ("created_at", "status", "total_rows"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"不支持的批量排序字段 {sort_by!r}")
        if sort_order.lower() not in ("asc", "desc"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"不支持的排序方向 {sort_order!r}")
        cur_ctx = _get_ctx(request)
        try:
            items, total = cur_ctx.batch_manager.list_batches_for_user(
                user=user,
                scope=scope,  # type: ignore[arg-type]
                q=q,
                status=status_param,
                sort_by=sort_by,
                sort_order=sort_order,
                limit=limit,
                offset=offset,
            )
            return BatchListResponse(total=total, items=items)
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None

    @app.get("/api/v1/batches/{batch_id}")
    def get_batch_job_detail(
        batch_id: str,
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        cur_ctx = _get_ctx(request)
        try:
            return cur_ctx.batch_manager.get_batch_detail_for_user(
                batch_id,
                user=user,
                limit=limit,
                offset=offset,
            ).model_dump()
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="批量任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=f"batch:{batch_id}")
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None

    @app.post("/api/v1/batches/{batch_id}/resume")
    async def resume_batch_job(
        batch_id: str,
        request: Request,
        req: BatchResumeRequest = Body(default_factory=BatchResumeRequest),
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        cur_ctx = _get_ctx(request)
        try:
            detail = await cur_ctx.batch_manager.resume_batch(
                batch_id,
                user=user,
                retry_failed=req.retry_failed,
                max_cost_rmb=req.max_cost_rmb,  # type: ignore[arg-type]
            )
            return detail.model_dump()
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="批量任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=f"batch:{batch_id}")
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except BatchValidationError as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={"error_code": exc.error_code, "detail": exc.detail},
            )

    @app.post("/api/v1/batches/{batch_id}/cancel")
    async def cancel_batch_job(
        batch_id: str,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        cur_ctx = _get_ctx(request)
        try:
            res = await cur_ctx.batch_manager.cancel_batch(batch_id, user=user)
            return res.model_dump()
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="批量任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=f"batch:{batch_id}")
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None

    @app.post("/api/v1/batches/{batch_id}/items/{row_index}/replay")
    async def replay_batch_item(
        batch_id: str,
        row_index: int,
        request: Request,
        wait_for_completion: bool = Query(default=True),
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        cur_ctx = _get_ctx(request)
        try:
            item_res = await cur_ctx.batch_manager.replay_item(
                batch_id,
                row_index,
                user=user,
                wait_for_completion=wait_for_completion,
            )
            return item_res.model_dump()
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="批量行不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=f"batch:{batch_id}")
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except BatchValidationError as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={"error_code": exc.error_code, "detail": exc.detail},
            )

    @app.get("/api/v1/batches/{batch_id}/items/{row_index}/parked-snapshot")
    def get_batch_item_parked_snapshot(
        batch_id: str,
        row_index: int,
        request: Request,
        user=Depends(authenticate_bearer_request),
    ) -> Any:
        cur_ctx = _get_ctx(request)
        try:
            snap = cur_ctx.batch_manager.get_parked_snapshot(batch_id, row_index, user=user)
            return snap.model_dump()
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="停靠行或审批快照不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=f"batch:{batch_id}")
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except BatchValidationError as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={"error_code": exc.error_code, "detail": exc.detail},
            )

    @app.get("/api/v1/batches/{batch_id}/export")
    async def export_batch_audit_report(
        batch_id: str,
        request: Request,
        fmt: ExportFormat = Query(default="html", alias="format"),
        user=Depends(authenticate_bearer_request),
    ) -> Response:
        cur_ctx = _get_ctx(request)
        try:
            artifact = await cur_ctx.report_exporter.export_batch_report(
                batch_id=batch_id,
                fmt=fmt,
                user=user,
            )
            return Response(
                content=artifact.content,
                media_type=artifact.media_type,
                headers={"Content-Disposition": f'attachment; filename="{artifact.filename}"'},
            )
        except KeyError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="批量任务不存在") from None
        except TenantIsolationViolationError as exc:
            raise _handle_tenant_violation(cur_ctx, user.tenant_id, user.user_id, user.role, exc, task_id=f"batch:{batch_id}")
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except AuditFrameTamperedError as exc:
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content={"error_code": "AUDIT_FRAME_TAMPERED", "detail": str(exc)},
            )
        except PdfRendererUnavailableError as exc:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"error_code": "PDF_RENDERER_UNAVAILABLE", "detail": str(exc)},
            )

    @app.get("/api/v1/audit/traffic-logs", response_model=HttpTrafficLogListResponse)
    def list_audit_traffic_logs(
        request: Request,
        path_prefix: str | None = Query(default=None),
        method: str | None = Query(default=None),
        status_code: int | None = Query(default=None, ge=100, le=599),
        from_raw: str | None = Query(default=None, alias="from"),
        to_raw: str | None = Query(default=None, alias="to"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        user=Depends(authenticate_bearer_request),
    ) -> dict[str, Any]:
        assert_permission(user, PERM_TENANT_MANAGE)
        from_dt = _parse_optional_iso_utc(from_raw, param_name="from")
        to_dt = _parse_optional_iso_utc(to_raw, param_name="to")
        if from_dt is not None and to_dt is not None and from_dt > to_dt:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="查询时间窗口非法：from 不能晚于 to",
            )
        return _get_ctx(request).state_store.query_http_traffic_logs(
            tenant_id=user.tenant_id,
            path_prefix=path_prefix,
            method=method,
            status_code=status_code,
            from_dt=from_dt,
            to_dt=to_dt,
            limit=limit,
            offset=offset,
        )

    register_bulk_collect_routes(app, ctx)
    return app
