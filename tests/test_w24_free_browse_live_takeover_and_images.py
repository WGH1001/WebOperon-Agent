# -*- coding: utf-8 -*-
"""W24 · 自由访问模式开关、直播秒出帧与故障闭环、运行中主动接管、图片与敏感直填测试（含 W23 品牌回滚修复）。"""
from __future__ import annotations

import asyncio
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import io
import json
from pathlib import Path
import secrets
import threading
import time
from typing import Any

from fastapi.testclient import TestClient
from PIL import Image
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.batch_manager import BatchManager, BatchValidationError
from backend.live_stream import LiveStreamHub
from backend.models import AuthenticatedUser
from backend.state_store import AuditPersistenceError
from backend.task_manager import TaskConflictError
from core.action_executor import ActionExecutor
from core.attachment_parser import AttachmentParseError, AttachmentParser
from core.audit_frame_store import AuditFrameStore
from core.audit_models import AuditEventKind, SensitiveMaskBox, SensitiveRegionKind
from core.axtree_extractor import AXTreeExtractor
from core.browser_pool import AsyncBrowserPool, BrowserSession
from core.credential_vault import AuthorizationSpec, CredentialVault
from core.domain_allowlist import (
    AllowlistProfile,
    DomainAllowlistGuard,
    DomainNotAllowedError,
    FREE_BROWSE_PROFILE_ID,
    FreeBrowseGuard,
    HostRule,
)
from core.executor_models import (
    ApprovalChallenge,
    BrowserAction,
    FieldExpectation,
    HumanTakeoverPacket,
    L3ApprovalPacket,
)
from core.llm_gateway import LLMGateway, TenantLLMContext, VisionByokRequiredError
from core.perception_models import AXNode, AXSnapshot, BoundingBox
from core.planner_models import AttachmentSummary
from core.safety_gate import ApprovalAuthority, HumanTakeoverRequiredError, SafetyGate
from core.settings import AppSettings
from core.som_vision import SoMVisionRenderer
from core.task_planner import AgentOrchestrator, TaskPlanner


def _ephemeral_pw(tag: str = "Pw") -> str:
    return f"W24{tag}!{secrets.token_urlsafe(8)}aA1@"


def _make_gb11643_id(prefix17: str) -> str:
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    codes = "10X98765432"
    total = sum(int(ch) * w for ch, w in zip(prefix17, weights))
    return prefix17 + codes[total % 11]


def _make_png_bytes(size: tuple[int, int] = (320, 200), color: tuple[int, int, int] = (30, 64, 175)) -> bytes:
    buf = io.BytesIO()
    im = Image.new("RGB", size, color=color)
    im.save(buf, format="PNG")
    return buf.getvalue()


def _make_image_file(path: Path, fmt: str = "PNG", size: tuple[int, int] = (240, 160)) -> Path:
    im = Image.new("RGB", size, color=(20, 90, 160))
    im.save(path, format=fmt)
    return path


def _make_settings(tmp_path: Path, **extra: str) -> AppSettings:
    return AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "BACKEND_DB_PATH": str(tmp_path / "backend.db"),
            "AUDIT_DB_PATH": str(tmp_path / "audit.db"),
            "VAULT_DB_PATH": str(tmp_path / "vault.db"),
            "AUDIT_FRAMES_DIR": str(tmp_path / "frames"),
            "UPLOAD_DIR": str(tmp_path / "uploads"),
            "DISTILLED_SCRIPTS_DIR": str(tmp_path / "scripts"),
            **extra,
        }
    )


def _create_app(tmp_path: Path, **extra: str):
    return create_backend_app(
        settings=_make_settings(tmp_path, **extra),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )


def _login_hdr(client: TestClient, tenant_id: str, username: str, password: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


class _FakeLocator:
    def __init__(self, element: "_FakeElement") -> None:
        self._element = element

    async def scroll_into_view_if_needed(self) -> None:
        return

    async def fill(self, val: str) -> None:
        self._element.fills.append(val)
        self._element.dom_value = val


class _FakeHandle:
    def __init__(self, element: _FakeElement | None) -> None:
        self._element = element

    def as_element(self) -> _FakeElement | None:
        return self._element


class _FakeElement:
    def __init__(
        self,
        *,
        element_id: int,
        role: str,
        name: str,
        tag: str = "input",
        dom_value: str = "",
        testid: str = "",
        css_selector: str = "",
    ) -> None:
        self.element_id = element_id
        self.role = role
        self.name = name
        self.tag = tag
        self.dom_value = dom_value
        self.testid = testid
        self.css_selector = css_selector or f"#el_{element_id}"
        self.fills: list[str] = []
        self.clicks: int = 0

    @property
    def first(self) -> "_FakeElement":
        return self

    async def scroll_into_view_if_needed(self) -> None:
        return

    async def fill(self, val: str) -> None:
        self.fills.append(val)
        self.dom_value = val

    async def click(self, timeout: int = 5000) -> None:
        _ = timeout
        self.clicks += 1

    async def input_value(self) -> str:
        return self.dom_value

    async def inner_text(self) -> str:
        return self.dom_value

    async def evaluate(self, script: str, arg: Any = None) -> Any:
        _ = arg
        if "readOnly" in script or "getComputedStyle" in script or "tagName" in script:
            return {
                "visible": True,
                "enabled": True,
                "disabled": False,
                "readOnly": False,
                "editable": self.tag == "input",
                "tag": self.tag,
                "tagName": self.tag.upper(),
                "type": "submit" if self.tag == "button" else "text",
                "text": self.name,
                "name": self.name,
                "id": f"id_{self.element_id}",
                "testid": self.testid,
                "form_action": "/submit" if self.tag == "button" else "",
                "form_id": "main_form",
                "classes": "btn-primary",
                "has_danger_style": False,
                "action_hint": "l3" if self.tag == "button" else "",
            }
        return self.dom_value


class _FakePage:
    def __init__(
        self,
        url: str = "http://127.0.0.1:18900/business/form",
        *,
        elements: dict[str, _FakeElement] | None = None,
        reject_screenshot_kwargs: bool = False,
    ) -> None:
        self.url = url
        self.elements = elements or {}
        self.reject_screenshot_kwargs = reject_screenshot_kwargs
        self.screenshot_calls: list[dict[str, Any]] = []
        self.goto_calls: list[str] = []
        self._png = _make_png_bytes()
        self._context: Any = None

    async def goto(self, url: str) -> None:
        self.url = url
        self.goto_calls.append(url)

    async def screenshot(self, **kwargs: Any) -> bytes:
        self.screenshot_calls.append(dict(kwargs))
        if self.reject_screenshot_kwargs and ("timeout" in kwargs or "animations" in kwargs):
            raise TypeError("unexpected keyword argument 'timeout'")
        return self._png

    def locator(self, selector: str) -> _FakeElement:
        if selector in self.elements:
            return self.elements[selector]
        for key, el in self.elements.items():
            if key in selector:
                return el
        return _FakeElement(element_id=999, role="generic", name=selector)

    async def evaluate_handle(self, script: str, arg: Any = None) -> _FakeHandle:
        _ = script
        if isinstance(arg, dict):
            sel = str(arg.get("selector") or "")
            css = str(arg.get("css_selector") or "")
            tid = str(arg.get("testid") or "")
            for candidate in (sel, css, tid):
                if candidate and candidate in self.elements:
                    return _FakeHandle(self.elements[candidate])
            seen: list[_FakeElement] = list(dict.fromkeys(self.elements.values()))
            cy = arg.get("local_cy")
            if isinstance(cy, (int, float)):
                for el in seen:
                    if el.tag == "input" and cy < 40:
                        return _FakeHandle(el)
                    if el.tag == "button" and cy >= 40:
                        return _FakeHandle(el)
            if seen:
                return _FakeHandle(seen[0])
        return _FakeHandle(None)

    async def evaluate(self, script: str, arg: Any = None) -> Any:
        if "body_excerpt" in script or "alerts" in script:
            return {"alerts": [], "notices": [], "receipt": {}, "body_excerpt": ""}
        if "form_action" in script or "has_danger_style" in script or "action_hint" in script:
            return {
                "tag": "button",
                "type": "submit",
                "text": "提交申报",
                "name": "",
                "id": "submit_btn",
                "testid": "submit_btn",
                "form_action": "/submit",
                "form_id": "main_form",
                "classes": "btn-primary",
                "has_danger_style": False,
                "action_hint": "l3",
            }
        if isinstance(arg, dict):
            key = str(arg.get("label") or arg.get("field_key") or arg.get("selector") or "")
            for cand in (key, str(arg.get("label") or ""), str(arg.get("field_key") or "")):
                if cand and cand in self.elements:
                    return {"found": True, "value": self.elements[cand].dom_value, "blocked_secret": False}
            for el in dict.fromkeys(self.elements.values()):
                if el.dom_value:
                    return {"found": True, "value": el.dom_value, "blocked_secret": False}
            return {"found": False, "value": "", "blocked_secret": False}
        return [
            {
                "field_key": el.name,
                "label": el.name,
                "name": el.name,
                "id": f"id_{el.element_id}",
                "value": el.dom_value,
                "text": el.dom_value,
                "tag": el.tag,
            }
            for el in dict.fromkeys(self.elements.values())
            if el.dom_value
        ]

    async def wait_for_load_state(self, state: str = "networkidle", timeout: int = 5000) -> None:
        _ = state, timeout

    @property
    def context(self) -> Any:
        return self._context

    @context.setter
    def context(self, val: Any) -> None:
        self._context = val


def _default_test_guard() -> DomainAllowlistGuard:
    return DomainAllowlistGuard(
        profiles=(
            AllowlistProfile(
                profile_id="builtin_range",
                name="测试范围",
                track="automated_range",
                enabled=True,
                authorization_id="auth_range_default",
                valid_until=datetime.now(UTC) + timedelta(days=30),
                allowed_hosts=(
                    HostRule(pattern="127.0.0.1", allow_any_port=True, schemes=("http", "https")),
                    HostRule(pattern="example.com", allow_any_port=True, schemes=("http", "https")),
                    HostRule(pattern="target.example.com", allow_any_port=True, schemes=("http", "https")),
                ),
                path_prefixes=("/",),
            ),
        )
    )


class _FakeSession:
    def __init__(
        self,
        page: _FakePage,
        *,
        task_id: str = "t_w24",
        profile_id: str = "builtin_range",
        allowlist_guard: DomainAllowlistGuard | None = None,
    ) -> None:
        self.session_id = f"sess_{task_id}"
        self.task_id = task_id
        self.profile_id = profile_id
        self.page = page
        self.allowlist_guard = allowlist_guard or _default_test_guard()
        self._alive = True
        self.touch_count = 0

    @property
    def current_url(self) -> str:
        return self.page.url

    def is_alive(self) -> bool:
        return self._alive

    def touch(self) -> None:
        self.touch_count += 1

    async def goto(self, url: str) -> None:
        await self.page.goto(url)


class _StubExtractor:
    def __init__(self, snapshots: list[AXSnapshot]) -> None:
        self._snaps = snapshots
        self.calls = 0

    async def extract(self, page: Any) -> AXSnapshot:
        self.calls += 1
        idx = min(self.calls - 1, len(self._snaps) - 1)
        snap = self._snaps[idx]
        if getattr(page, "url", None) and snap.url != page.url:
            return AXSnapshot(
                url=page.url,
                title=snap.title,
                viewport_width=snap.viewport_width,
                viewport_height=snap.viewport_height,
                nodes=snap.nodes,
                compact_text=snap.compact_text,
                dom_hash=snap.dom_hash,
                semantic_vacuum_ids=snap.semantic_vacuum_ids,
                has_canvas=snap.has_canvas,
                has_captcha_challenge=snap.has_captcha_challenge,
                captcha_element_ids=snap.captcha_element_ids,
                frame_count=snap.frame_count,
                cdp_node_count=snap.cdp_node_count,
                page_text_excerpt=snap.page_text_excerpt,
            )
        return snap


class _MemoryPoolStub(AsyncBrowserPool):
    def __init__(self, settings: AppSettings, allowlist_guard: DomainAllowlistGuard, page: _FakePage) -> None:
        super().__init__(settings, allowlist_guard)
        self.page = page
        self.sessions: dict[str, _FakeSession] = {}

    async def acquire(self, task_id: str, profile_id: str) -> BrowserSession:  # type: ignore[override]
        eff_guard = self._guard_resolver(task_id, profile_id) if self._guard_resolver else self.allowlist_guard
        eff_guard.get_profile(profile_id)
        sess = _FakeSession(
            self.page,
            task_id=task_id,
            profile_id=profile_id,
            allowlist_guard=eff_guard,
        )
        self.sessions[sess.session_id] = sess
        return sess  # type: ignore[return-value]

    async def release(self, session_id: str) -> None:
        sess = self.sessions.pop(session_id, None)
        if sess is not None:
            sess._alive = False

    def pool_status(self) -> dict[str, Any]:
        return {"active_sessions": len(self.sessions), "max_sessions": 2}


def _make_snapshot(
    url: str,
    nodes: tuple[AXNode, ...],
    *,
    dom_hash: str = "dom_w24_1",
    compact_text: str | None = None,
) -> AXSnapshot:
    c_text = compact_text if compact_text is not None else "\n".join(n.format_compact_line() for n in nodes)
    return AXSnapshot(
        url=url,
        title="业务填报页",
        viewport_width=1280,
        viewport_height=800,
        nodes=nodes,
        compact_text=c_text,
        dom_hash=dom_hash,
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=len(nodes),
    )


def test_w24_01_free_browse_policy_toggle_audit_ssrf_and_batch_guards(tmp_path: Path) -> None:
    app = _create_app(tmp_path, FREE_BROWSE_ALLOW_PRIVATE_IP="0")
    ctx = app.state.backend_ctx
    adm_pw = _ephemeral_pw("Adm")
    op_pw = _ephemeral_pw("Op")
    ctx.auth_store.ensure_tenant("tenant_free", name="自由模式租户")
    ctx.auth_store.create_user(tenant_id="tenant_free", username="adm_free", password=adm_pw, role="ADMIN")
    ctx.auth_store.create_user(tenant_id="tenant_free", username="op_free", password=op_pw, role="USER")

    with TestClient(app) as client:
        adm_hdr = _login_hdr(client, "tenant_free", "adm_free", adm_pw)
        op_hdr = _login_hdr(client, "tenant_free", "op_free", op_pw)

        # 1) 默认 strict_allowlist_mode=True；USER 无权切换
        pol = client.get("/api/v1/tenant/policy", headers=op_hdr)
        assert pol.status_code == 200 and pol.json()["strict_allowlist_mode"] is True
        assert (
            client.patch("/api/v1/tenant/policy", headers=op_hdr, json={"strict_allowlist_mode": False}).status_code
            == 403
        )

        # 2) 严格模式下提交或预检 __free_browse__ -> 403 FREE_BROWSE_DISABLED + SECURITY_ALERT
        resp_chk = client.post(
            "/api/v1/allowlist/check",
            headers=adm_hdr,
            json={"profile_id": FREE_BROWSE_PROFILE_ID, "url": "https://example.com/form", "context": "navigation"},
        )
        assert resp_chk.status_code == 403 and resp_chk.json()["error_code"] == "FREE_BROWSE_DISABLED"
        resp_task = client.post(
            "/api/v1/tasks",
            headers=op_hdr,
            data={
                "profile_id": FREE_BROWSE_PROFILE_ID,
                "start_url": "https://example.com/form",
                "instruction": "访问外部站点",
                "wait_for_initial_pause": "false",
            },
        )
        assert resp_task.status_code == 403 and resp_task.json()["error_code"] == "FREE_BROWSE_DISABLED"
        sec_alerts = [
            ev
            for ev in ctx.chain_store.list_entries()
            if ev.event_kind == AuditEventKind.SECURITY_ALERT
            and json.loads(ev.payload_json).get("reason") == "FREE_BROWSE_DISABLED"
        ]
        assert len(sec_alerts) >= 2

        # 3) 策略切换写审计失败时回滚 503
        orig_append = ctx.audit_gateway.append_tenant_event

        def _boom(*_a: Any, **_kw: Any) -> Any:
            raise AuditPersistenceError("disk full")

        ctx.audit_gateway.append_tenant_event = _boom  # type: ignore[method-assign]
        try:
            fail_pol = client.patch(
                "/api/v1/tenant/policy", headers=adm_hdr, json={"strict_allowlist_mode": False}
            )
            assert fail_pol.status_code == 503
        finally:
            ctx.audit_gateway.append_tenant_event = orig_append  # type: ignore[method-assign]
        assert client.get("/api/v1/tenant/policy", headers=adm_hdr).json()["strict_allowlist_mode"] is True

        # 4) ADMIN 放开自由访问模式（并设 async fake pool 验证 create_task 成功穿透双 allowlist 分支）
        ok_pol = client.patch("/api/v1/tenant/policy", headers=adm_hdr, json={"strict_allowlist_mode": False})
        assert ok_pol.status_code == 200 and ok_pol.json()["strict_allowlist_mode"] is False

        # 公网 http/https 允许
        ok_chk = client.post(
            "/api/v1/allowlist/check",
            headers=adm_hdr,
            json={"profile_id": FREE_BROWSE_PROFILE_ID, "url": "https://example.com/apply", "context": "navigation"},
        )
        assert ok_chk.status_code == 200 and ok_chk.json()["allowed"] is True

        # 5) 永久 SSRF / 协议 / 非规范 IPv4 / 云元数据 / 畸形 IPv6 阻断 & FREE_BROWSE_ALLOW_PRIVATE_IP=0 阻断私网
        always_blocked_urls = [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<h1>x</h1>",
            "https://user:pass@example.com/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.100.100.200/latest/meta-data/",
            "http://[::ffff:100.100.100.200]/latest/meta-data/",
            "http://metadata.tencentyun.com/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[fe80::1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://0.0.0.0/",
            "http://2130706433/",
            "http://0/",
            "http://127.1/",
            "http://127.0.1/",
            "http://0x7f000001/",
            "http://0x7f.0.0.1/",
            "http://0177.0.0.1/",
            "http://0144.0144.0144.0310/",
            "http://169.254.43518/",
            "http://[::1",
            "http://a]b/",
        ]
        private_only_urls = [
            "http://127.0.0.1:8080/",
            "http://localhost:8000/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
        ]
        for bad_u in [*always_blocked_urls, *private_only_urls]:
            r = client.post(
                "/api/v1/allowlist/check",
                headers=adm_hdr,
                json={"profile_id": FREE_BROWSE_PROFILE_ID, "url": bad_u, "context": "navigation"},
            )
            assert r.status_code == 200 and r.json()["allowed"] is False, f"expected blocked for {bad_u}: {r.text}"

        # ALLOW_PRIVATE_IP=True 时允许 localhost / 私网，但永久阻断云元数据、非规范 IPv4 与畸形 IPv6 并记录告警
        priv_guard = FreeBrowseGuard(allow_private_ip=True)
        assert priv_guard.assert_allowed("http://127.0.0.1:18900/", profile_id=FREE_BROWSE_PROFILE_ID).allowed
        assert priv_guard.assert_allowed("http://192.168.1.20/portal", profile_id=FREE_BROWSE_PROFILE_ID).allowed
        for always_bad in always_blocked_urls:
            before_alerts = len(priv_guard.get_alerts())
            with pytest.raises(DomainNotAllowedError):
                priv_guard.assert_allowed(always_bad, profile_id=FREE_BROWSE_PROFILE_ID)
            assert len(priv_guard.get_alerts()) == before_alerts + 1

        # 标准 DomainAllowlistGuard 同样对畸形 IPv6 抛 DomainNotAllowedError 而非 ValueError
        std_guard = DomainAllowlistGuard()
        std_before = len(std_guard.get_alerts())
        with pytest.raises(DomainNotAllowedError):
            std_guard.assert_allowed("http://[::1", profile_id="builtin_range")
        assert len(std_guard.get_alerts()) == std_before + 1

        # 校验开发与生产模板均默认 FREE_BROWSE_ALLOW_PRIVATE_IP=1
        repo_root = Path(__file__).resolve().parents[1]
        assert "FREE_BROWSE_ALLOW_PRIVATE_IP=1" in (repo_root / ".env.example").read_text(encoding="utf-8")
        assert "FREE_BROWSE_ALLOW_PRIVATE_IP=1" in (repo_root / "deploy" / ".env.docker.dev.example").read_text(encoding="utf-8")
        assert "FREE_BROWSE_ALLOW_PRIVATE_IP=1" in (repo_root / "deploy" / ".env.docker.example").read_text(encoding="utf-8")
        assert "FREE_BROWSE_ALLOW_PRIVATE_IP:-1" in (repo_root / "docker-compose.yml").read_text(encoding="utf-8")
        assert "FREE_BROWSE_ALLOW_PRIVATE_IP:-1" in (repo_root / "docker-compose.prod.yml").read_text(encoding="utf-8")

        # 6) 自由访问禁绑定凭证、禁跑剧本、必填 start_url、禁用于批量
        now_utc = datetime.now(UTC)
        auth_spec = ctx.vault.register_authorization(
            authorization_id="auth_free_test",
            grantor_name="租户A",
            grantee_role="USER",
            allowlist_profile_id="builtin_range",
            valid_from=now_utc - timedelta(hours=1),
            valid_until=now_utc + timedelta(days=30),
        )
        ctx.state_store.save_authorization_projection("tenant_free", auth_spec)
        cred = ctx.vault.store_credential(
            credential_id="cred_free_test_1",
            allowlist_profile_id="builtin_range",
            authorization_id="auth_free_test",
            display_name="内置演示账号",
            login_url_pattern="/login",
            username="op",
            password="secret",
        )
        ctx.state_store.bind_vault_resource(
            resource_type="credential",
            resource_id=cred.credential_id,
            tenant_id="tenant_free",
        )

        bad_cred = client.post(
            "/api/v1/tasks",
            headers=op_hdr,
            data={
                "profile_id": FREE_BROWSE_PROFILE_ID,
                "start_url": "https://example.com/",
                "credential_id": cred.credential_id,
                "instruction": "自由访问禁绑凭证",
                "wait_for_initial_pause": "false",
            },
        )
        assert bad_cred.status_code == 400 and bad_cred.json()["error_code"] == "FREE_BROWSE_VAULT_FORBIDDEN"

        bad_url = client.post(
            "/api/v1/tasks",
            headers=op_hdr,
            data={
                "profile_id": FREE_BROWSE_PROFILE_ID,
                "start_url": "",
                "instruction": "自由访问缺少网址",
                "wait_for_initial_pause": "false",
            },
        )
        assert bad_url.status_code == 400 and bad_url.json()["error_code"] == "FREE_BROWSE_START_URL_REQUIRED"

        op_user = AuthenticatedUser(
            user_id=ctx.auth_store.list_users("tenant_free")[1].user_id,
            username="op_free",
            tenant_id="tenant_free",
            role="USER",
            display_name="op_free",
            jti="jti_op_free",
        )
        with pytest.raises(BatchValidationError) as b_exc:
            ctx.batch_manager.create_batch(
                user=op_user,
                filename="demo.csv",
                raw_bytes="金额\n10.00\n".encode("utf-8"),
                profile_id=FREE_BROWSE_PROFILE_ID,
                start_url="https://example.com/",
                schedule_background=False,
            )
        assert b_exc.value.status_code == 400 and b_exc.value.error_code == "FREE_BROWSE_BATCH_UNSUPPORTED"

        # 验证真实创建自由访问任务穿透 start_task 双 allowlist 分支
        async def _check_start_free() -> None:
            fake_page = _FakePage("https://example.com/ok")
            fake_pool = _MemoryPoolStub(ctx.settings, ctx.browser_pool.allowlist_guard, fake_page)
            ctx.task_manager.browser_pool = fake_pool
            fake_pool.set_guard_resolver(ctx.task_manager._resolve_task_allowlist_guard)

            async def _fake_run_task(session: Any, **_kw: Any) -> Any:
                from core.planner_models import AgentRunState

                return AgentRunState(
                    task_id=session.task_id,
                    status="COMPLETED",
                    tier="balanced",
                    instruction="ok",
                    credential_id=None,
                    attachment_paths=(),
                    attachments=(),
                    plan=None,
                    expected_fields=(),
                )

            orig_run = ctx.orchestrator.run_task
            ctx.orchestrator.run_task = _fake_run_task  # type: ignore[method-assign]
            try:
                summary = await ctx.task_manager.start_task(
                    user=op_user,
                    instruction="访问外部表单",
                    profile_id=FREE_BROWSE_PROFILE_ID,
                    start_url="https://example.com/ok",
                    wait_for_initial_pause=True,
                )
                assert summary.profile_id == FREE_BROWSE_PROFILE_ID
                assert summary.status == "COMPLETED"
            finally:
                ctx.orchestrator.run_task = orig_run  # type: ignore[method-assign]

            # 7) TOCTOU 防护：await reap_expired_suspended_tasks 期间切换回严格模式，start_task 必须在写任务前拦截并记告警
            orig_reap = ctx.task_manager.reap_expired_suspended_tasks
            before_tasks = len(ctx.state_store.list_tasks("tenant_free"))

            async def _reap_and_flip_strict(*, now: Any = None) -> list[str]:
                ctx.auth_store.update_tenant_policy("tenant_free", strict_allowlist_mode=True)
                return await orig_reap(now=now)

            ctx.task_manager.reap_expired_suspended_tasks = _reap_and_flip_strict  # type: ignore[method-assign]
            try:
                with pytest.raises(TaskConflictError) as toctou_exc:
                    await ctx.task_manager.start_task(
                        user=op_user,
                        instruction="TOCTOU 复核拦截",
                        profile_id=FREE_BROWSE_PROFILE_ID,
                        start_url="https://example.com/toctou",
                        wait_for_initial_pause=False,
                    )
                assert toctou_exc.value.status_code == 403 and toctou_exc.value.error_code == "FREE_BROWSE_DISABLED"
                assert len(ctx.state_store.list_tasks("tenant_free")) == before_tasks
                assert any(
                    ev.event_kind == AuditEventKind.SECURITY_ALERT
                    and "FREE_BROWSE_DISABLED" in ev.payload_json
                    and "https://example.com/toctou" in ev.target_url
                    for ev in ctx.chain_store.list_entries()
                )
            finally:
                ctx.task_manager.reap_expired_suspended_tasks = orig_reap  # type: ignore[method-assign]

        asyncio.run(_check_start_free())


def test_w24_02_live_stream_clean_skips_axtree_fail_closed_mask_and_dirty_wakeup(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    op_pw = _ephemeral_pw("Live")
    ctx.auth_store.ensure_tenant("t_live", name="直播测试")
    usr = ctx.auth_store.create_user(tenant_id="t_live", username="op_live", password=op_pw, role="USER")
    task_id = f"task_{secrets.token_hex(6)}"
    ctx.state_store.create_task(
        task_id=task_id,
        tenant_id="t_live",
        initiator_id=usr.user_id,
        initiator_role="USER",
        profile_id="builtin_range",
        credential_id=None,
        tier="balanced",
        instruction="直播测试",
    )

    page = _FakePage("http://127.0.0.1:18900/form", reject_screenshot_kwargs=True)
    sess = _FakeSession(page, task_id=task_id)
    snap = _make_snapshot(
        page.url,
        (AXNode(element_id=1, role="button", name="下一步", tag_name="button", bbox=BoundingBox(10, 10, 80, 30)),),
    )
    extractor = _StubExtractor([snap])

    class _CountingFrameStore(AuditFrameStore):
        def __init__(self, root: Path) -> None:
            super().__init__(base_dir=root)
            self.delay_sec = 0.0
            self.raise_err = False
            self.detect_calls = 0

        async def detect_sensitive_boxes(self, _page: Any, **_kwargs: Any) -> list[SensitiveMaskBox]:
            self.detect_calls += 1
            if self.delay_sec > 0:
                await asyncio.sleep(self.delay_sec)
            if self.raise_err:
                raise RuntimeError("detector crashed")
            return [SensitiveMaskBox(x=0, y=0, width=40, height=20, kind=SensitiveRegionKind.ID_CARD)]

    fstore = _CountingFrameStore(tmp_path / "live_frames")
    hub = LiveStreamHub(
        frame_store=fstore,
        state_store=ctx.state_store,
        audit_gateway=ctx.audit_gateway,
        axtree_extractor=extractor,  # type: ignore[arg-type]
        stream_interval_ms=3000,
    )

    async def _run() -> None:
        # 1) clean 模式跳过 AXTree 抽取、兼容 screenshot kwargs TypeError 回退、仍做敏区检测与遮罩
        payload = await hub.build_view_payload(session=sess, task_id=task_id, view_mode="clean")  # type: ignore[arg-type]
        assert payload is not None
        assert payload["type"] == "live_frame"
        assert payload["masked_regions_count"] == 1
        assert extractor.calls == 0
        assert len(page.screenshot_calls) == 2  # 先 timeout/animations -> TypeError -> 回退基础参数

        # 2) som / axtree 模式仍执行 AXTree 抽取
        som_payload = await hub.build_view_payload(session=sess, task_id=task_id, view_mode="som")  # type: ignore[arg-type]
        assert som_payload is not None and extractor.calls == 1

        # 3) detect_sensitive_boxes 超时或抛错返回 None（Fail-Closed，严禁无遮罩裸奔帧）
        hub.sensitive_detect_timeout_sec = 0.05
        fstore.delay_sec = 0.2
        assert await hub.build_view_payload(session=sess, task_id=task_id, view_mode="clean") is None  # type: ignore[arg-type]
        fstore.delay_sec = 0.0
        fstore.raise_err = True
        assert await hub.build_view_payload(session=sess, task_id=task_id, view_mode="clean") is None  # type: ignore[arg-type]
        fstore.raise_err = False
        hub.sensitive_detect_timeout_sec = 1.5

        # 4) set_view_mode 构建首帧异常/超时降级为 view_mode_updated，不中断 WS 循环
        orig_build = hub.build_view_payload

        async def _raise_timeout(*_a: Any, **_kw: Any) -> Any:
            raise TimeoutError("frame build timed out")

        hub.build_view_payload = _raise_timeout  # type: ignore[method-assign]
        try:
            from backend.live_stream import _LiveClientSession

            fake_client = _LiveClientSession(
                connection_id="c_vm",
                user=AuthenticatedUser(
                    user_id=usr.user_id,
                    username="op_live",
                    tenant_id="t_live",
                    role="USER",
                    display_name="op",
                    jti="jti_vm",
                ),
                client_ip="127.0.0.1",
                websocket=None,  # type: ignore[arg-type]
                view_mode="clean",
            )
            degraded = await hub.process_incoming_text(
                raw_text=json.dumps({"type": "set_view_mode", "view_mode": "som"}),
                client=fake_client,
                task_id=task_id,
                session=sess,  # type: ignore[arg-type]
            )
            assert degraded == {"type": "view_mode_updated", "view_mode": "som"}
        finally:
            hub.build_view_payload = orig_build  # type: ignore[method-assign]

        # 5) notify_frame_dirty 立即唤醒推帧循环（不必干等 3s stream_interval_sec）
        sent_frames: list[dict[str, Any]] = []
        frame_evt = asyncio.Event()
        stop_ws_evt = asyncio.Event()

        class _FakeWS:
            client = type("Client", (), {"host": "127.0.0.1"})()

            async def accept(self) -> None:
                return

            async def send_json(self, data: dict[str, Any]) -> None:
                sent_frames.append(data)
                if len(sent_frames) >= 2:
                    frame_evt.set()

            async def receive_text(self) -> str:
                await stop_ws_evt.wait()
                from fastapi import WebSocketDisconnect

                raise WebSocketDisconnect()

            async def close(self, code: int = 1000) -> None:
                _ = code
                stop_ws_evt.set()

        ws = _FakeWS()
        auth_u = AuthenticatedUser(
            user_id=usr.user_id,
            username="op_live",
            tenant_id="t_live",
            role="USER",
            display_name="op",
            jti="jti_live",
        )
        ws_task = asyncio.create_task(
            hub.serve_websocket(
                websocket=ws,  # type: ignore[arg-type]
                task_id=task_id,
                user=auth_u,
                get_session_fn=lambda _tid: sess,  # type: ignore[arg-type]
                initial_view_mode="clean",
            )
        )
        t0 = time.monotonic()
        while len(sent_frames) < 1:
            await asyncio.sleep(0.01)
        hub.notify_frame_dirty(task_id)
        await asyncio.wait_for(frame_evt.wait(), timeout=1.0)
        elapsed = time.monotonic() - t0
        assert elapsed < 1.0, f"dirty wakeup took too long: {elapsed:.2f}s"
        stop_ws_evt.set()
        await ws_task

    asyncio.run(_run())


def test_w24_03_manual_takeover_endpoint_checkpoints_and_replan(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    op1_pw = _ephemeral_pw("Op1")
    op2_pw = _ephemeral_pw("Op2")
    ctx.auth_store.ensure_tenant("t_tk", name="主动接管测试")
    u1 = ctx.auth_store.create_user(tenant_id="t_tk", username="op1", password=op1_pw, role="USER")
    ctx.auth_store.create_user(tenant_id="t_tk", username="op2", password=op2_pw, role="USER")

    with TestClient(app) as client:
        op1_hdr = _login_hdr(client, "t_tk", "op1", op1_pw)
        op2_hdr = _login_hdr(client, "t_tk", "op2", op2_pw)

        tid_run = "task_manual_run_1"
        ctx.state_store.create_task(
            task_id=tid_run,
            tenant_id="t_tk",
            initiator_id=u1.user_id,
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="测试主动接管",
        )
        ctx.state_store.update_task(tid_run, status="RUNNING")

        # 1) 非发起人 USER 越权 -> 403
        assert client.post(f"/api/v1/tasks/{tid_run}/takeover/request", headers=op2_hdr).status_code == 403

        # 2) W25 非阻塞接管：任务主锁被长流程持有时，request_takeover 立即返回 200 并置标记；
        #    随后并发取消（写 CANCELLED 终态）必须清空 _manual_takeover_requested，终态后拒收且不污染标记
        async def _test_lock_serialization() -> None:
            lk = ctx.task_manager.get_task_lock(tid_run)
            await lk.acquire()
            auth_u1 = AuthenticatedUser(
                user_id=u1.user_id,
                username="op1",
                tenant_id="t_tk",
                role="USER",
                display_name="op1",
                jti="jti_op1",
            )
            try:
                res = await asyncio.wait_for(
                    ctx.task_manager.request_takeover(user=auth_u1, task_id=tid_run),
                    timeout=0.5,
                )
                assert res.status == "RUNNING"
                assert ctx.orchestrator._consume_manual_takeover(tid_run) is True
                # 再次登记后释放锁执行取消，模拟“持有主锁长流程 -> 并发请求接管 -> 写终态清理”
                await asyncio.wait_for(
                    ctx.task_manager.request_takeover(user=auth_u1, task_id=tid_run),
                    timeout=0.5,
                )
            finally:
                lk.release()

            cancelled = await ctx.task_manager.cancel_task(user=auth_u1, task_id=tid_run)
            assert cancelled.status == "CANCELLED"
            assert ctx.orchestrator._consume_manual_takeover(tid_run) is False
            with pytest.raises(TaskConflictError) as cancel_exc:
                await ctx.task_manager.request_takeover(user=auth_u1, task_id=tid_run)
            assert cancel_exc.value.status_code == 409 and cancel_exc.value.error_code == "INVALID_TASK_STATE"
            assert ctx.orchestrator._consume_manual_takeover(tid_run) is False

        asyncio.run(_test_lock_serialization())
        ctx.state_store.update_task(tid_run, status="RUNNING")

        # 3) RUNNING -> 200；WAITING_HUMAN_TAKEOVER 幂等 200；终态 COMPLETED -> 409 INVALID_TASK_STATE
        assert client.post(f"/api/v1/tasks/{tid_run}/takeover/request", headers=op1_hdr).status_code == 200
        assert ctx.orchestrator._consume_manual_takeover(tid_run) is True
        ctx.state_store.update_task(tid_run, status="WAITING_HUMAN_TAKEOVER")
        assert client.post(f"/api/v1/tasks/{tid_run}/takeover/request", headers=op1_hdr).status_code == 200
        ctx.state_store.update_task(tid_run, status="COMPLETED")
        r_409 = client.post(f"/api/v1/tasks/{tid_run}/takeover/request", headers=op1_hdr)
        assert r_409.status_code == 409 and r_409.json()["error_code"] == "INVALID_TASK_STATE"

    # 4) 验证 Checkpoint 2（NEEDS_CLARIFICATION 挂起前截胡，保持 plan=None 并切 WAITING_HUMAN_TAKEOVER）
    # 与 resume_after_takeover 走重规划 + 仍运行 safety_gate.detect_human_takeover 核验
    plan_calls = 0

    def _transport(_route: Any, msgs: list[dict[str, Any]], _temp: float, _timeout: float) -> dict[str, Any]:
        nonlocal plan_calls
        sys_txt = str(msgs[0].get("content", ""))
        if "任务规划" in sys_txt or "TaskPlan" in sys_txt or "status" in sys_txt and "missing_info_questions" in sys_txt:
            plan_calls += 1
            if plan_calls == 1:
                # 首次规划时用户请求了主动接管
                orch.request_manual_takeover("task_cp2")
                return {
                    "content": json.dumps(
                        {
                            "status": "NEEDS_CLARIFICATION",
                            "objective_summary": "待登录澄清",
                            "missing_info_questions": ["请先扫码登录"],
                            "planned_steps": [],
                            "expected_fields": [],
                        },
                        ensure_ascii=False,
                    ),
                    "prompt_tokens": 20,
                    "completion_tokens": 10,
                }
            return {
                "content": json.dumps(
                    {
                        "status": "READY",
                        "objective_summary": "继续执行业务完成",
                        "missing_info_questions": [],
                        "planned_steps": [
                            {"step_no": 1, "goal": "核对完成", "expected_phase": "BUSINESS", "target_field_keys": []}
                        ],
                        "expected_fields": [],
                    },
                    ensure_ascii=False,
                ),
                "prompt_tokens": 20,
                "completion_tokens": 10,
            }
        return {"content": json.dumps({"decision": "COMPLETE", "thought": "done", "reason": "已完成"}), "prompt_tokens": 10, "completion_tokens": 5}

    gw = LLMGateway(settings=_make_settings(tmp_path / "gw"), transport=_transport)
    page_cp2 = _FakePage("https://target.example.com/login")
    sess_cp2 = _FakeSession(page_cp2, task_id="task_cp2")
    snap_login = _make_snapshot("https://target.example.com/login", ())
    extractor = _StubExtractor([snap_login, snap_login, _make_snapshot("https://target.example.com/dashboard", ())])
    ex = ActionExecutor(
        approval_authority=ApprovalAuthority(signing_key=ApprovalAuthority.generate_hmac_secret()),
        axtree_extractor=extractor,  # type: ignore[arg-type]
        som_renderer=SoMVisionRenderer(),
    )
    orch = AgentOrchestrator(llm_gateway=gw, action_executor=ex)

    async def _run_cp2() -> None:
        st_tk = await orch.run_task(sess_cp2, instruction="登录并办理", task_id="task_cp2")  # type: ignore[arg-type]
        assert st_tk.status == "WAITING_HUMAN_TAKEOVER"
        assert st_tk.plan is None
        assert st_tk.pending_takeover_packet is not None and st_tk.pending_takeover_packet.manual_requested is True

        # 若仍检出验证码 -> resume_after_takeover 禁止解除并抛出 HumanTakeoverRequiredError
        orig_detect = ex.safety_gate.detect_human_takeover

        async def _still_captcha(*_a: Any, **_kw: Any) -> tuple[bool, tuple[int, ...], str]:
            return True, (1,), "CAPTCHA_STILL_ACTIVE"

        ex.safety_gate.detect_human_takeover = _still_captcha  # type: ignore[method-assign]
        with pytest.raises(HumanTakeoverRequiredError):
            await orch.resume_after_takeover(sess_cp2, st_tk)  # type: ignore[arg-type]
        ex.safety_gate.detect_human_takeover = orig_detect  # type: ignore[method-assign]

        # 解除挑战后恢复：因 plan is None 必须重规划进入 READY 再 COMPLETE
        page_cp2.url = "https://target.example.com/dashboard"
        st_done = await orch.resume_after_takeover(sess_cp2, st_tk)  # type: ignore[arg-type]
        assert st_done.status == "COMPLETED"
        assert plan_calls == 2

    asyncio.run(_run_cp2())

    # 5) _finalize_orchestrator_state 写入 input_kind='manual_requested'
    with ctx.state_store._session_factory() as db:
        _ = db
    st_manual = ctx.state_store.create_task(
        task_id="task_audit_kind_1",
        tenant_id="t_tk",
        initiator_id=u1.user_id,
        initiator_role="USER",
        profile_id="builtin_range",
        credential_id=None,
        tier="balanced",
        instruction="审计口径测试",
    )
    _ = st_manual
    from core.planner_models import AgentRunState

    manual_run_state = AgentRunState(
        task_id="task_audit_kind_1",
        status="WAITING_HUMAN_TAKEOVER",
        tier="balanced",
        instruction="审计口径测试",
        credential_id=None,
        attachment_paths=(),
        attachments=(),
        plan=None,
        expected_fields=(),
        pending_takeover_packet=HumanTakeoverPacket(
            takeover_id="tk_manual_audit",
            task_id="task_audit_kind_1",
            profile_id="builtin_range",
            page_url="https://example.com",
            dom_hash="h1",
            captcha_element_ids=(),
            roi_frame=None,
            reason="手动请求",
            manual_requested=True,
        ),
    )

    async def _fin() -> None:
        await ctx.task_manager._finalize_orchestrator_state(
            tenant_id="t_tk",
            user_id=u1.user_id,
            user_role="USER",
            state=manual_run_state,
            session=sess_cp2,  # type: ignore[arg-type]
        )

    asyncio.run(_fin())
    evs = [
        ev
        for ev in ctx.chain_store.list_entries(task_id="task_audit_kind_1")
        if ev.event_kind == AuditEventKind.HUMAN_TAKEOVER
    ]
    assert len(evs) == 1 and json.loads(evs[0].payload_json)["input_kind"] == "manual_requested"


def test_w24_04_image_attachment_upload_pillow_bomb_and_vision_budget(tmp_path: Path) -> None:
    parser = AttachmentParser()
    valid_png = _make_image_file(tmp_path / "id_front.png", fmt="PNG", size=(600, 400))
    summary = parser.parse_file(valid_png)
    assert summary.file_format == "image" and summary.sha256

    # 伪造扩展名（魔数不匹配）与超尺寸图片炸弹（9000x16 触发 > 8192px 上限）
    fake_png = tmp_path / "fake.png"
    fake_png.write_bytes(b"NOT_A_REAL_PNG_FILE")
    with pytest.raises(AttachmentParseError):
        parser.parse_file(fake_png)

    huge_png = tmp_path / "bomb.png"
    Image.new("L", (9000, 16), color=255).save(huge_png, format="PNG")
    with pytest.raises(AttachmentParseError):
        parser.parse_file(huge_png)

    # 校验后端任务上传接口支持 .png/.jpg/.webp
    app = _create_app(tmp_path / "app")
    ctx = app.state.backend_ctx
    op_pw = _ephemeral_pw("Img")
    ctx.auth_store.ensure_tenant("t_img", name="图片上传租户")
    ctx.auth_store.create_user(tenant_id="t_img", username="op_img", password=op_pw, role="USER")
    with TestClient(app) as client:
        hdr = _login_hdr(client, "t_img", "op_img", op_pw)
        ok_up = client.post(
            "/api/v1/tasks",
            headers=hdr,
            data={"profile_id": "builtin_range", "instruction": "上传证件照", "wait_for_initial_pause": "false"},
            files=[("files", ("id.png", valid_png.read_bytes(), "image/png"))],
        )
        assert ok_up.status_code in (200, 201), ok_up.text
        assert "task" in ok_up.json()

    # 多模态注入与视觉额度计费：规划走 vision + 首次 BUSINESS 走 vision（只发一次）+ 第二步转回 text
    calls_log: list[tuple[str, Any]] = []

    def _vis_transport(route: Any, msgs: list[dict[str, Any]], _temp: float, _timeout: float) -> dict[str, Any]:
        model = getattr(route, "model_name", str(route))
        user_content = msgs[-1]["content"]
        calls_log.append((model, user_content))
        sys_txt = str(msgs[0]["content"])
        if "TaskPlanSchema" in sys_txt or "missing_info_questions" in sys_txt:
            return {
                "content": json.dumps(
                    {
                        "status": "READY",
                        "objective_summary": "核验证件图片并填表",
                        "missing_info_questions": [],
                        "planned_steps": [
                            {"step_no": 1, "goal": "填写姓名", "expected_phase": "BUSINESS", "target_field_keys": []}
                        ],
                        "expected_fields": [],
                    },
                    ensure_ascii=False,
                ),
                "prompt_tokens": 50,
                "vision_tokens": 30,
                "completion_tokens": 20,
            }
        if len(calls_log) == 2:
            return {
                "content": json.dumps(
                    {"decision": "ACT", "thought": "填姓名", "action": "fill", "target_id": 1, "value": "张三"}
                ),
                "prompt_tokens": 40,
                "vision_tokens": 30,
                "completion_tokens": 15,
            }
        return {"content": json.dumps({"decision": "COMPLETE", "thought": "ok", "reason": "done"}), "prompt_tokens": 30, "completion_tokens": 10}

    gw = LLMGateway(settings=_make_settings(tmp_path / "gw_img"), transport=_vis_transport)
    name_el = _FakeElement(element_id=1, role="textbox", name="姓名")
    page = _FakePage("http://127.0.0.1:18900/business/apply", elements={"姓名": name_el, "#ax-el-1": name_el})
    sess = _FakeSession(page, task_id="t_img_flow")
    node_name = AXNode(element_id=1, role="textbox", name="姓名", tag_name="input", bbox=BoundingBox(10, 10, 120, 30))
    snap = _make_snapshot(page.url, (node_name,))
    ex = ActionExecutor(
        approval_authority=ApprovalAuthority(signing_key=ApprovalAuthority.generate_hmac_secret()),
        axtree_extractor=_StubExtractor([snap, snap, snap]),  # type: ignore[arg-type]
        som_renderer=SoMVisionRenderer(),
    )
    orch = AgentOrchestrator(llm_gateway=gw, action_executor=ex, default_tier="fast")

    async def _run_vision_accounting() -> None:
        st = await orch.run_task(
            sess,  # type: ignore[arg-type]
            instruction="读取图片并填表",
            attachments=[valid_png],
            tier="fast",
            task_id="t_img_flow",
        )
        assert st.status == "COMPLETED"
        assert st.ref_images_sent_in_business is True
        assert st.vision_calls_used == 2  # 规划(1) + 首次 BUSINESS 步(1)；第二步转回 text 不重复计费
        assert len(st.vision_route_sources) == 2
        assert isinstance(calls_log[0][1], list) and any(p.get("type") == "image_url" for p in calls_log[0][1])
        assert isinstance(calls_log[1][1], list) and any(p.get("type") == "image_url" for p in calls_log[1][1])
        # 第 3 次调用（BUSINESS 第 2 步）仅传文本，不再附带参考图
        assert isinstance(calls_log[2][1], str)

        # 验证 TierCircuitBreaker 视觉额度不足（max_vision_calls=1）时规划耗尽 1 次后首次 BUSINESS 步必须熔断 VISION_LIMIT
        calls_log.clear()
        st_broken = await orch.run_task(
            sess,  # type: ignore[arg-type]
            instruction="测试视觉次数熔断",
            attachments=[valid_png],
            tier="fast",
            budget_overrides={"default_max_vision_calls": 1},
            task_id="t_img_limit",
        )
        assert st_broken.status == "CIRCUIT_BROKEN"
        assert st_broken.circuit_break_reason == "VISION_LIMIT"

        # 验证 require_byok_vision 缺少 BYOK 视觉配置时立即失败
        no_vis_ctx = TenantLLMContext(
            tenant_id="t_img",
            enabled=True,
            text_model="deepseek-ai/DeepSeek-V4.1-Flash",
            vision_model="",
            api_key="sk-test",
            require_byok_vision=True,
        )
        st_byok = await orch.run_task(
            sess,  # type: ignore[arg-type]
            instruction="BYOK缺视觉失败",
            attachments=[valid_png],
            tenant_llm_context=no_vis_ctx,
            task_id="t_img_byok",
        )
        assert st_byok.status == "FAILED" and "VISION_BYOK_REQUIRED" in st_byok.error_message

    asyncio.run(_run_vision_accounting())


def test_w24_05_sensitive_id_card_straight_fill_and_four_site_l3_reconcile(tmp_path: Path) -> None:
    real_id = _make_gb11643_id("11010519900307651")
    masked_preview = f"{real_id[:4]}{'*' * 10}{real_id[-4:]}"
    assert len(real_id) == 18

    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    op_pw = _ephemeral_pw("Id")
    ctx.auth_store.ensure_tenant("t_id", name="敏感直填租户")
    usr = ctx.auth_store.create_user(tenant_id="t_id", username="op_id", password=op_pw, role="USER")
    op_user = AuthenticatedUser(
        user_id=usr.user_id,
        username="op_id",
        tenant_id="t_id",
        role="USER",
        display_name="op_id",
        jti="jti_op_id",
    )

    seen_llm_texts: list[str] = []
    step_no = 0

    def _id_transport(_route: Any, msgs: list[dict[str, Any]], _temp: float, _timeout: float) -> dict[str, Any]:
        nonlocal step_no
        seen_llm_texts.append(json.dumps(msgs, ensure_ascii=False))
        sys_txt = str(msgs[0]["content"])
        if "TaskPlanSchema" in sys_txt or "missing_info_questions" in sys_txt:
            return {
                "content": json.dumps(
                    {
                        "status": "READY",
                        "objective_summary": "填写身份证号并提交",
                        "missing_info_questions": [],
                        "planned_steps": [
                            {
                                "step_no": 1,
                                "goal": "输入 {{task_input.id_card_1}}",
                                "expected_phase": "BUSINESS",
                                "target_field_keys": ["id_card"],
                            }
                        ],
                        "expected_fields": [
                            {"field_key": "id_card", "label": "身份证号", "expected_value": "{{task_input.id_card_1}}", "kind": "text"}
                        ],
                    },
                    ensure_ascii=False,
                ),
                "prompt_tokens": 30,
                "completion_tokens": 15,
            }
        step_no += 1
        if step_no == 1:
            return {
                "content": json.dumps(
                    {
                        "decision": "ACT",
                        "thought": "填写证件号 {{task_input.id_card_1}}",
                        "action": "fill",
                        "target_id": 1,
                        "value": "{{task_input.id_card_1}}",
                        "target_field_key": "id_card",
                    },
                    ensure_ascii=False,
                ),
                "prompt_tokens": 30,
                "completion_tokens": 15,
            }
        return {
            "content": json.dumps(
                {
                    "decision": "ACT",
                    "thought": "提交表单",
                    "action": "click",
                    "target_id": 2,
                },
                ensure_ascii=False,
            ),
            "prompt_tokens": 30,
            "completion_tokens": 15,
        }

    id_el = _FakeElement(element_id=1, role="textbox", name="身份证号")
    sub_el = _FakeElement(element_id=2, role="button", name="提交申报", tag="button")
    page = _FakePage(
        "http://127.0.0.1:18900/business/form",
        elements={"身份证号": id_el, "#ax-el-1": id_el, "提交申报": sub_el, "#ax-el-2": sub_el},
    )
    page.context = type("Ctx", (), {"new_cdp_session": lambda _self, _p=None: None})()  # type: ignore[attr-defined]
    n1 = AXNode(element_id=1, role="textbox", name="身份证号", tag_name="input", bbox=BoundingBox(10, 10, 200, 30))
    n2 = AXNode(element_id=2, role="button", name="提交申报", tag_name="button", action_level_hint="L3", bbox=BoundingBox(10, 50, 120, 36))
    id_query_url = f"http://127.0.0.1:18900/business/form?cert={real_id}"

    class _UrlCdpStubExtractor(AXTreeExtractor):
        def __init__(self, snaps: list[AXSnapshot]) -> None:
            super().__init__()
            self._snaps = snaps
            self._idx = 0

        async def extract(self, target_page: Any) -> AXSnapshot:
            idx = min(self._idx, len(self._snaps) - 1)
            self._idx += 1
            snap = self._snaps[idx]
            target_page.url = snap.url
            return snap

    async def _run_e2e_id_flow() -> None:
        ctx.orchestrator.llm_gateway = LLMGateway(settings=ctx.settings, transport=_id_transport)
        ctx.orchestrator.task_planner.llm_gateway = ctx.orchestrator.llm_gateway
        ctx.executor.axtree_extractor = _UrlCdpStubExtractor(
            [_make_snapshot(id_query_url, (n1, n2)) for _ in range(8)]
        )
        ctx.task_manager.executor = ctx.executor
        fake_pool = _MemoryPoolStub(ctx.settings, ctx.browser_pool.allowlist_guard, page)
        ctx.task_manager.browser_pool = fake_pool
        fake_pool.set_guard_resolver(ctx.task_manager._resolve_task_allowlist_guard)

        summary = await ctx.task_manager.start_task(
            user=op_user,
            instruction=f"请帮我填报身份证号 {real_id} 后提交申报",
            profile_id="builtin_range",
            start_url="http://127.0.0.1:18900/business/form",
            wait_for_initial_pause=True,
        )
        assert summary.status == "PENDING_HUMAN_APPROVAL", summary.error_message
        assert real_id not in summary.instruction and "{{task_input.id_card_1}}" in summary.instruction

        # 1) backend_tasks.instruction 与 audit.db 零明文
        task_row = ctx.state_store.get_task(summary.task_id)
        assert task_row is not None and real_id not in task_row.instruction
        for ev in ctx.chain_store.list_entries(task_id=summary.task_id):
            assert real_id not in ev.payload_json

        # 2) 出网 LLM 消息（含初始预览 URL、最近步骤 URL、当前页面 URL）与 Trace 零明文；DOM 收到真实明文直填
        assert len(seen_llm_texts) >= 3
        assert all(real_id not in txt for txt in seen_llm_texts)
        assert all(masked_preview not in txt for txt in seen_llm_texts)
        assert "{{task_input.id_card_1}}" in seen_llm_texts[0]
        assert f"http://127.0.0.1:18900/business/form?cert={{{{task_input.id_card_1}}}}" in seen_llm_texts[-1]
        assert id_el.dom_value == real_id

        # 验证直接传未脱敏 initial_page_context['url'] 给 TaskPlanner.create_plan 时同样回替换
        seen_before = len(seen_llm_texts)
        ctx.orchestrator.task_planner.create_plan(
            "核对身份",
            initial_page_context={"url": f"https://example.com/raw?id_no={real_id}"},
            text_scrubber=lambda s: ctx.orchestrator.replace_task_inputs_in_text(summary.task_id, s),
        )
        direct_msg = seen_llm_texts[seen_before]
        assert real_id not in direct_msg
        assert "https://example.com/raw?id_no={{task_input.id_card_1}}" in direct_msg

        # 3) 审批详情对账表展示脱敏 1101**********651X 且 matched=True，同时 readback_digest 为真实值摘要
        ap_row = ctx.state_store.get_approval_for_tenant(summary.pending_approval_id or "", tenant_id="t_id")
        rec_dict = json.loads(ap_row.reconciliation_json)
        comp_id = [c for c in rec_dict["comparisons"] if c["field_key"] == "id_card"][0]
        assert comp_id["matched"] is True, comp_id
        assert comp_id["expected_value"] == masked_preview
        assert comp_id["actual_value"] == masked_preview
        assert real_id not in ap_row.reconciliation_json

        # 4) 验证第 4 处对账站点：_relocalize_and_reissue_l3 也能正确用真实 DOM 值对账并保持脱敏展示
        run_st = ctx.task_manager.get_run_state(summary.task_id)
        sess = ctx.task_manager.get_session(summary.task_id)
        conflict = await ctx.task_manager._relocalize_and_reissue_l3(
            approval=ap_row,
            task=task_row,
            session=sess,
            run_state=run_st,
            drift_reason="L3_CHALLENGE_EXPIRED",
        )
        assert (
            conflict.error_code in ("L3_CHALLENGE_EXPIRED", "L3_DOM_DRIFT_REISSUED")
            and "new_approval_id" in conflict.extra
        )
        reissued_ap = ctx.state_store.get_approval_for_tenant(str(conflict.extra["new_approval_id"]), tenant_id="t_id")
        assert real_id not in reissued_ap.reconciliation_json
        assert masked_preview in reissued_ap.reconciliation_json

        # 5) 验证第 3 处对账站点：resume_l3_approved 后校验并通过
        pkt_new = ctx.task_manager.get_run_state(summary.task_id).pending_l3_packet  # type: ignore[union-attr]
        sig = ctx.executor.approval_authority.sign_approval(
            pkt_new.challenge,
            approver_id="adm_approver_1",
            approver_role="ADMIN",
            decision="APPROVE",
            comment="ok",
        )
        res_after = await ctx.executor.resume_l3_approved(sess, pkt_new, sig)  # type: ignore[arg-type]
        assert res_after.status in ("SUCCESS", "COMPLETED")
        assert sub_el.clicks == 1

        # 6) 释放/取消任务清空内存词典
        await ctx.task_manager._release_task_session(summary.task_id, cleanup_state=True)
        assert ctx.orchestrator.resolve_task_input_value(summary.task_id, "id_card_1") is None

    asyncio.run(_run_e2e_id_flow())


def test_w24_06_branding_and_logo_audit_failure_rollback(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    adm_pw = _ephemeral_pw("Br")
    ctx.auth_store.ensure_tenant("t_br", name="品牌审计回滚")
    ctx.auth_store.create_user(tenant_id="t_br", username="adm_br", password=adm_pw, role="ADMIN")

    with TestClient(app) as client:
        hdr = _login_hdr(client, "t_br", "adm_br", adm_pw)
        ok_put = client.put(
            "/api/v1/tenant/branding",
            headers=hdr,
            json={"brand_title": "初始品牌", "brand_subtitle": "初始副标题", "brand_theme": "dark"},
        )
        assert ok_put.status_code == 200
        logo_bytes = _make_png_bytes((64, 64))
        ok_logo = client.post(
            "/api/v1/tenant/branding/logo",
            headers=hdr,
            files={"file": ("logo.png", logo_bytes, "image/png")},
        )
        assert ok_logo.status_code == 200
        before_snap = ctx.auth_store.get_tenant_branding("t_br")

        def _fail_audit(*_a: Any, **_kw: Any) -> Any:
            raise AuditPersistenceError("audit write blocked")

        ctx.audit_gateway.append_tenant_event = _fail_audit  # type: ignore[method-assign]
        r_put = client.put(
            "/api/v1/tenant/branding",
            headers=hdr,
            json={"brand_title": "被篡改品牌", "brand_theme": "slate", "clear_logo": True},
        )
        assert r_put.status_code == 503 and r_put.json()["error_code"] == "AUDIT_PERSISTENCE_FAILED"
        assert ctx.auth_store.get_tenant_branding("t_br")["brand_title"] == before_snap["brand_title"]
        assert ctx.auth_store.get_tenant_branding("t_br")["brand_logo_data_url"] == before_snap["brand_logo_data_url"]

        r_logo = client.post(
            "/api/v1/tenant/branding/logo",
            headers=hdr,
            files={"file": ("new_logo.png", _make_png_bytes((32, 32), (10, 10, 10)), "image/png")},
        )
        assert r_logo.status_code == 503 and r_logo.json()["error_code"] == "AUDIT_PERSISTENCE_FAILED"
        after_snap = ctx.auth_store.get_tenant_branding("t_br")
        assert after_snap["brand_logo_data_url"] == before_snap["brand_logo_data_url"]
        assert after_snap["brand_theme"] == before_snap["brand_theme"]
