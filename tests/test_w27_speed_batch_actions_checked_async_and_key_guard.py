# -*- coding: utf-8 -*-
"""W27 · 表单提速（批量动作与轻等待）、单选态修复、澄清/交回异步化与切换服务商密钥隔离回归测试。"""
from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import json
from pathlib import Path
import secrets
import sys
from types import SimpleNamespace
from typing import Any

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.models import AuthenticatedUser
from backend.state_store import AuditPersistenceError
from backend.task_manager import TaskConflictError
from core.action_executor import ActionExecutor
from core.axtree_extractor import AXTreeExtractor, evaluate_vlm_triggers
from core.browser_pool import AsyncBrowserPool, BrowserSessionClosedError, resolve_chromium_executable
from core.credential_vault import CredentialVault
from core.domain_allowlist import AllowlistProfile, DomainAllowlistGuard, HostRule
from core.executor_models import BrowserAction, ExecutionResult
from core.llm_gateway import LLMGateway
from core.perception_models import AXNode, AXSnapshot, BoundingBox
from core.planner_models import (
    AgentRunState,
    BatchSubActionSchema,
    NextActionDecisionSchema,
    TaskPlanSchema,
    TaskPlanStepSchema,
)
from core.safety_gate import ApprovalAuthority, HumanTakeoverRequiredError, SafetyGate
from core.settings import AppSettings
from core.task_planner import AgentOrchestrator
from core.trajectory_distiller import TrajectoryDistiller


def _pw(tag: str = "Pw") -> str:
    return f"W27{tag}!{secrets.token_urlsafe(8)}aA1@"


def _tok(prefix: str = "val") -> str:
    return f"{prefix}-{secrets.token_hex(6)}"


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


def _create_app(tmp_path: Path, *, llm_gateway: LLMGateway | None = None, **extra: str):
    return create_backend_app(
        settings=_make_settings(tmp_path, **extra),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        llm_gateway=llm_gateway,
        start_background_reaper=False,
    )


def _login_hdr(client: TestClient, tenant_id: str, username: str, password: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _has_chromium() -> bool:
    exe = resolve_chromium_executable()
    if exe and Path(exe).is_file():
        return True
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            return Path(pw.chromium.executable_path).is_file()
    except Exception:
        return False


def test_w27_01_checked_state_compact_line_and_dom_hash() -> None:
    # 1) AXNode 默认向后兼容 + format_compact_line 输出 checked=true/false
    legacy = AXNode(element_id=1, role="button", name="下一步", tag_name="button")
    assert legacy.checked is None
    assert "checked=" not in legacy.format_compact_line()

    radio_unchecked = AXNode(
        element_id=2, role="radio", name="选项A", tag_name="input", checked=False
    )
    radio_checked = AXNode(
        element_id=3, role="radio", name="选项B", tag_name="input", checked=True
    )
    assert "checked=false" in radio_unchecked.format_compact_line()
    assert "checked=true" in radio_checked.format_compact_line()

    assert _has_chromium(), "Chromium binary is required for real AXTreeExtractor checked verification"

    async def _run() -> None:
        settings = AppSettings.from_env({"BROWSER_POOL_MAX_SESSIONS": "1", "BROWSER_HEADLESS": "1"})
        guard = DomainAllowlistGuard(
            profiles=(
                AllowlistProfile(
                    profile_id="w27_local",
                    name="W27 Local Test",
                    track="automated_range",
                    enabled=True,
                    authorization_id="AUTH-W27",
                    valid_until=datetime.now(UTC) + timedelta(days=1),
                    allowed_hosts=(HostRule(pattern="127.0.0.1", allow_any_port=True),),
                ),
            )
        )
        extractor = AXTreeExtractor()
        async with AsyncBrowserPool(settings, guard) as pool:
            sess = await pool.acquire("w27-checked-1", "w27_local")
            try:
                await sess.page.set_content(
                    """
                    <html>
                      <head><title>问卷测试</title></head>
                      <body>
                        <label><input type="radio" name="q1" value="a" data-testid="r-a" /> 题1A</label>
                        <label><input type="radio" name="q1" value="b" data-testid="r-b" /> 题1B</label>
                        <label><input type="checkbox" data-testid="chk-agree" /> 我同意</label>
                        <div role="checkbox" aria-checked="false" tabindex="0" data-testid="aria-chk"
                             onclick="this.setAttribute('aria-checked', this.getAttribute('aria-checked') === 'true' ? 'false' : 'true')">
                          自定义复选
                        </div>
                      </body>
                    </html>
                    """
                )
                s0 = await extractor.extract(sess.page)
                n_ra0 = next(n for n in s0.nodes if n.testid == "r-a")
                n_rb0 = next(n for n in s0.nodes if n.testid == "r-b")
                n_chk0 = next(n for n in s0.nodes if n.testid == "chk-agree")
                n_aria0 = next(n for n in s0.nodes if n.testid == "aria-chk")
                assert n_ra0.checked is False
                assert n_rb0.checked is False
                assert n_chk0.checked is False
                assert n_aria0.checked is False
                assert "checked=false" in s0.compact_text

                # 连续点击单选框后 dom_hash 必须变化，不触发 STAGNATION_HEAL
                await sess.page.locator('[data-testid="r-a"]').click()
                s1 = await extractor.extract(sess.page)
                n_ra1 = next(n for n in s1.nodes if n.testid == "r-a")
                assert n_ra1.checked is True
                assert s1.dom_hash != s0.dom_hash
                trig1 = evaluate_vlm_triggers(
                    s1, recent_dom_hashes=(s0.dom_hash,), recent_urls=(s0.url,), stagnation_threshold=2
                )
                assert "STAGNATION_HEAL" not in trig1.reasons

                await sess.page.locator('[data-testid="r-b"]').click()
                s2 = await extractor.extract(sess.page)
                n_ra2 = next(n for n in s2.nodes if n.testid == "r-a")
                n_rb2 = next(n for n in s2.nodes if n.testid == "r-b")
                assert n_ra2.checked is False
                assert n_rb2.checked is True
                assert s2.dom_hash != s1.dom_hash
                trig2 = evaluate_vlm_triggers(
                    s2,
                    recent_dom_hashes=(s0.dom_hash, s1.dom_hash),
                    recent_urls=(s0.url, s1.url),
                    stagnation_threshold=2,
                )
                assert "STAGNATION_HEAL" not in trig2.reasons

                await sess.page.locator('[data-testid="chk-agree"]').click()
                await sess.page.locator('[data-testid="aria-chk"]').click()
                s3 = await extractor.extract(sess.page)
                assert next(n for n in s3.nodes if n.testid == "chk-agree").checked is True
                assert next(n for n in s3.nodes if n.testid == "aria-chk").checked is True
                assert "checked=true" in s3.compact_text
            finally:
                await pool.release(sess.session_id)

    asyncio.run(_run())


def test_w27_02_action_executor_light_settle_skips_networkidle_for_same_page_controls(tmp_path: Path) -> None:
    wait_calls: list[tuple[str, int | None]] = []

    class _FakeElement:
        async def click(self, **_kwargs: Any) -> None:
            if self._next_url:
                self._page.url = self._next_url

        async def select_option(self, **_kwargs: Any) -> None:
            if self._next_url:
                self._page.url = self._next_url

        async def set_input_files(self, *_args: Any, **_kwargs: Any) -> None:
            return None

        async def evaluate(self, *_args: Any, **_kwargs: Any) -> bool:
            return True

        def __init__(self, page: Any, next_url: str = "") -> None:
            self._page = page
            self._next_url = next_url

    class _FakeHandle:
        def __init__(self, el: _FakeElement) -> None:
            self._el = el

        def as_element(self) -> _FakeElement:
            return self._el

    class _FakeFrame:
        def __init__(self, page: Any, next_url: str = "") -> None:
            self._page = page
            self._next_url = next_url

        async def evaluate_handle(self, *_args: Any, **_kwargs: Any) -> _FakeHandle:
            return _FakeHandle(_FakeElement(self._page, self._next_url))

        async def evaluate(self, *_args: Any, **_kwargs: Any) -> bool:
            return True

    class _FakePage:
        def __init__(self) -> None:
            self.url = "https://portal.example.com/form"
            self.main_frame = _FakeFrame(self)
            self.frames = [self.main_frame]

        async def wait_for_load_state(self, state: str = "networkidle", timeout: int | None = None) -> None:
            wait_calls.append((state, timeout))

    class _FakeSess:
        def __init__(self, page: _FakePage) -> None:
            self.session_id = "sess_w27_settle"
            self.task_id = "t_settle"
            self.profile_id = "p_settle"
            self.page = page
            self.allowlist_guard = DomainAllowlistGuard()

        @property
        def current_url(self) -> str:
            return str(self.page.url)

        def touch(self) -> None:
            return None

    async def _run() -> None:
        executor = ActionExecutor(
            safety_gate=SafetyGate(),
            approval_authority=ApprovalAuthority(ApprovalAuthority.generate_hmac_secret()),
        )
        page = _FakePage()
        sess = _FakeSess(page)

        # 1) 同页 radio / checkbox / switch / option / textbox：跳过 networkidle，仅等 domcontentloaded(500)
        for role in ("radio", "checkbox", "switch", "option", "textbox"):
            wait_calls.clear()
            snap = AXSnapshot(
                url=page.url,
                title="Form",
                viewport_width=1280,
                viewport_height=800,
                nodes=(AXNode(element_id=1, role=role, name="控件", tag_name="input"),),
                compact_text="",
                dom_hash="h1",
                semantic_vacuum_ids=(),
                has_canvas=False,
                has_captcha_challenge=False,
                captcha_element_ids=(),
                frame_count=1,
                cdp_node_count=1,
            )
            await executor._perform_playwright_action(
                sess,  # type: ignore[arg-type]
                BrowserAction(action="click", target_id=1),
                snap,
                actor_role="USER",
                task_id="t1",
                now=None,
            )
            assert all(st != "networkidle" for st, _ in wait_calls), f"{role} unexpectedly waited networkidle: {wait_calls}"
            assert ("domcontentloaded", 500) in wait_calls

        # 2) 非表单 button 且 URL 未变化 -> 跳过 networkidle
        wait_calls.clear()
        btn_snap = AXSnapshot(
            url=page.url,
            title="Form",
            viewport_width=1280,
            viewport_height=800,
            nodes=(AXNode(element_id=2, role="button", name="展开", tag_name="button"),),
            compact_text="",
            dom_hash="h2",
            semantic_vacuum_ids=(),
            has_canvas=False,
            has_captcha_challenge=False,
            captcha_element_ids=(),
            frame_count=1,
            cdp_node_count=1,
        )
        await executor._perform_playwright_action(
            sess,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=2),
            btn_snap,
            actor_role="USER",
            task_id="t1",
            now=None,
        )
        assert all(st != "networkidle" for st, _ in wait_calls)

        # 3) 非表单 button 发生 URL 跳转 -> 等待 networkidle (1500ms)
        wait_calls.clear()
        page.main_frame = _FakeFrame(page, next_url="https://portal.example.com/step2")
        page.frames = [page.main_frame]
        await executor._perform_playwright_action(
            sess,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=2),
            btn_snap,
            actor_role="USER",
            task_id="t1",
            now=None,
        )
        assert ("networkidle", 1500) in wait_calls

        # 4) upload_file 等待 networkidle (1500ms)
        wait_calls.clear()
        up_file = tmp_path / "doc.txt"
        up_file.write_text("ok", encoding="utf-8")
        up_snap = AXSnapshot(
            url=page.url,
            title="Form",
            viewport_width=1280,
            viewport_height=800,
            nodes=(AXNode(element_id=3, role="upload", name="上传", tag_name="input"),),
            compact_text="",
            dom_hash="h3",
            semantic_vacuum_ids=(),
            has_canvas=False,
            has_captcha_challenge=False,
            captcha_element_ids=(),
            frame_count=1,
            cdp_node_count=1,
        )
        await executor._perform_playwright_action(
            sess,  # type: ignore[arg-type]
            BrowserAction(action="upload_file", target_id=3, file_path=str(up_file)),
            up_snap,
            actor_role="USER",
            task_id="t1",
            now=None,
        )
        assert ("networkidle", 1500) in wait_calls

    asyncio.run(_run())


def test_w27_03_llm_gateway_transient_retry_and_no_4xx_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    s_default = AppSettings.from_env({})
    assert s_default.llm_transient_max_retries == 2
    assert AppSettings.from_env({"LLM_TRANSIENT_MAX_RETRIES": "0"}).llm_transient_max_retries == 0
    with pytest.raises(ValidationError):
        AppSettings.from_env({"LLM_TRANSIENT_MAX_RETRIES": "6"})

    import httpx
    import openai
    from openai import APIConnectionError, AuthenticationError, BadRequestError

    attempts: list[int] = []
    sleeps: list[float] = []
    monkeypatch.setattr("core.llm_gateway.time.sleep", lambda sec: sleeps.append(float(sec)))

    class _FakeOpenAI:
        outcomes: list[Any] = []

        def __init__(self, **_kwargs: Any) -> None:
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

        def _create(self, **_kwargs: Any) -> Any:
            attempts.append(1)
            item = self.outcomes.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item

    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(
        OpenAI=_FakeOpenAI,
        APIConnectionError=APIConnectionError,
        APITimeoutError=openai.APITimeoutError,
        APIStatusError=openai.APIStatusError,
    ))

    gw = LLMGateway(settings=AppSettings.from_env({"LLM_TRANSIENT_MAX_RETRIES": "2"}))
    ok_resp = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content='{"ok": true}'))],
        usage=SimpleNamespace(prompt_tokens=10, vision_tokens=0, completion_tokens=5),
    )

    # 1) 前 2 次瞬断后第 3 次成功，指数退避 0.5 / 1.5
    req = httpx.Request("POST", "https://api.example.com/v1/chat/completions")
    _FakeOpenAI.outcomes = [
        APIConnectionError(request=req),
        httpx.ReadTimeout("read timeout", request=req),
        ok_resp,
    ]
    attempts.clear()
    sleeps.clear()
    res = gw.chat([{"role": "user", "content": "hi"}])
    assert res.content == '{"ok": true}'
    assert len(attempts) == 3
    assert sleeps == [0.5, 1.5]

    # 2) 401/400 绝不重试
    for status_code, exc_cls in ((401, AuthenticationError), (400, BadRequestError)):
        resp_4xx = httpx.Response(status_code, request=req)
        _FakeOpenAI.outcomes = [exc_cls("bad", response=resp_4xx, body=None), ok_resp]
        attempts.clear()
        sleeps.clear()
        with pytest.raises(exc_cls):
            gw.chat([{"role": "user", "content": "hi"}])
        assert len(attempts) == 1
        assert sleeps == []

    # 3) 自定义 transport 绝不触发网关额外重试
    custom_calls = 0

    def _failing_transport(*_args: Any) -> dict[str, Any]:
        nonlocal custom_calls
        custom_calls += 1
        raise ConnectionError("stub failure")

    gw_custom = LLMGateway(settings=s_default, transport=_failing_transport)
    with pytest.raises(ConnectionError):
        gw_custom.chat([{"role": "user", "content": "hi"}])
    assert custom_calls == 1


def test_w27_04_clarify_and_takeover_async_lifecycle_reaper_and_cancel(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    op_pw = _pw("Op")
    ctx.auth_store.ensure_tenant("t_async", name="异步测试租户")
    u1 = ctx.auth_store.create_user(
        tenant_id="t_async", username="op1", password=op_pw, role="USER", display_name="op1"
    )
    auth_u1 = AuthenticatedUser(
        user_id=u1.user_id, username="op1", tenant_id="t_async", role="USER", display_name="op1", jti="j1"
    )

    class _AliveSess:
        def __init__(self, sid: str = "sess_w27_async") -> None:
            self.session_id = sid
            self.current_url = "http://127.0.0.1:18900/portal"
            self.alive = True
            self.touched = 0

        def is_alive(self) -> bool:
            return self.alive

        def touch(self) -> None:
            self.touched += 1

    async def _async_checks() -> None:
        mgr = ctx.task_manager
        orig_clarify = ctx.orchestrator.resume_after_clarification
        orig_takeover = ctx.orchestrator.resume_after_takeover

        async def _fake_release(tid: str, *, cleanup_state: bool = False) -> None:
            with mgr._lock:
                sess = mgr._sessions_by_task.pop(tid, None)
                if sess is not None:
                    sess.alive = False
                if cleanup_state:
                    mgr._run_states_by_task.pop(tid, None)
                    mgr._bg_tasks.pop(tid, None)

        mgr._release_task_session = _fake_release  # type: ignore[method-assign]

        # A. 异步 clarify：秒返 RUNNING、推 SSE RUNNING、防重 409、支持 cancel_task 中断
        t_clr = "task_w27_clr_async"
        ctx.state_store.create_task(
            task_id=t_clr,
            tenant_id="t_async",
            initiator_id=u1.user_id,
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="测试异步澄清",
        )
        ctx.state_store.update_task(t_clr, status="NEEDS_CLARIFICATION")
        mgr._sessions_by_task[t_clr] = _AliveSess("sess_clr")
        mgr._run_states_by_task[t_clr] = AgentRunState(
            task_id=t_clr,
            status="NEEDS_CLARIFICATION",
            tier="balanced",
            instruction="测试异步澄清",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=None,
            expected_fields=(),
        )

        clr_started = asyncio.Event()
        clr_gate = asyncio.Event()

        async def _slow_clarify(_sess: Any, state: AgentRunState, *_args: Any, **_kwargs: Any) -> AgentRunState:
            clr_started.set()
            await clr_gate.wait()
            return AgentRunState(
                task_id=state.task_id,
                status="COMPLETED",
                tier=state.tier,
                instruction=state.instruction,
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                steps_used=2,
            )

        ctx.orchestrator.resume_after_clarification = _slow_clarify  # type: ignore[method-assign]
        try:
            sub_res = await mgr.submit_clarification(
                user=auth_u1,
                task_id=t_clr,
                answers="补充说明1",
                wait_for_completion=False,
            )
            assert sub_res.status == "RUNNING"
            await clr_started.wait()
            assert t_clr in mgr._bg_tasks and not mgr._bg_tasks[t_clr].done()

            # 并发防重 409 TASK_ALREADY_RUNNING
            with pytest.raises(TaskConflictError) as exc_dup:
                await mgr.submit_clarification(
                    user=auth_u1,
                    task_id=t_clr,
                    answers="重复提交",
                    wait_for_completion=False,
                )
            assert exc_dup.value.status_code == 409
            assert exc_dup.value.error_code == "TASK_ALREADY_RUNNING"

            # cancel_task 可中断后台澄清协程并释放会话
            cancelled = await mgr.cancel_task(user=auth_u1, task_id=t_clr)
            assert cancelled.status == "CANCELLED"
            assert t_clr not in mgr._bg_tasks

            # 检查 SSE 曾推送 task_status: RUNNING
            evts = ctx.sse_bus.history_since(t_clr, tenant_id="t_async")
            assert any(e.event_type == "task_status" and e.data.get("status") == "RUNNING" for e in evts)

            # B. 异步 complete_takeover：Reaper 不误收、审计成功后推 SSE RUNNING、防重 409
            t_tk = "task_w27_tk_async"
            ctx.state_store.create_task(
                task_id=t_tk,
                tenant_id="t_async",
                initiator_id=u1.user_id,
                initiator_role="USER",
                profile_id="builtin_range",
                credential_id=None,
                tier="balanced",
                instruction="测试异步接管交回",
            )
            old_ts = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
            ctx.state_store.update_task(
                t_tk,
                status="WAITING_HUMAN_TAKEOVER",
                suspended_since_iso=old_ts,
            )
            mgr._sessions_by_task[t_tk] = _AliveSess("sess_tk")
            mgr._run_states_by_task[t_tk] = AgentRunState(
                task_id=t_tk,
                status="WAITING_HUMAN_TAKEOVER",
                tier="balanced",
                instruction="测试异步接管交回",
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                steps_used=1,
            )

            tk_started = asyncio.Event()
            tk_gate = asyncio.Event()

            async def _slow_takeover(session: Any, state: AgentRunState, **kwargs: Any) -> AgentRunState:
                tk_started.set()
                await tk_gate.wait()
                on_audit = kwargs.get("on_audit")
                if on_audit is not None:
                    r = on_audit(
                        {
                            "event_type": "takeover_resumed",
                            "step_index": state.steps_used,
                            "actor_role": "USER",
                            "actor_id": u1.user_id,
                            "target_url": session.current_url,
                        }
                    )
                    if asyncio.iscoroutine(r):
                        await r
                return AgentRunState(
                    task_id=state.task_id,
                    status="COMPLETED",
                    tier=state.tier,
                    instruction=state.instruction,
                    credential_id=None,
                    attachment_paths=(),
                    attachments=(),
                    plan=None,
                    expected_fields=(),
                    steps_used=3,
                )

            ctx.orchestrator.resume_after_takeover = _slow_takeover  # type: ignore[method-assign]
            tk_init = await mgr.complete_takeover(
                user=auth_u1,
                task_id=t_tk,
                wait_for_completion=False,
            )
            assert tk_init.status == "WAITING_HUMAN_TAKEOVER"
            await tk_started.wait()

            # 即使已超过保活时长，Reaper 绝不误收在途异步交回任务
            reaped = await mgr.reap_expired_suspended_tasks(now=datetime.now(UTC), max_hold_sec=10)
            assert t_tk not in reaped
            assert ctx.state_store.get_task(t_tk).status == "WAITING_HUMAN_TAKEOVER"

            # 并发重复交回返回 409 TASK_ALREADY_RUNNING
            with pytest.raises(TaskConflictError) as exc_tk_dup:
                await mgr.complete_takeover(user=auth_u1, task_id=t_tk, wait_for_completion=False)
            assert exc_tk_dup.value.status_code == 409
            assert exc_tk_dup.value.error_code == "TASK_ALREADY_RUNNING"

            # 放行完成
            tk_gate.set()
            bg_tk = mgr._bg_tasks.get(t_tk)
            if bg_tk is not None:
                await bg_tk
            assert ctx.state_store.get_task(t_tk).status == "COMPLETED"
            tk_evts = ctx.sse_bus.history_since(t_tk, tenant_id="t_async")
            statuses = [e.data.get("status") for e in tk_evts if e.event_type == "task_status"]
            assert "RUNNING" in statuses and "COMPLETED" in statuses

            # C. 后台 HumanTakeoverRequiredError 保持 WAITING_HUMAN_TAKEOVER 并通过 SSE 推送 error_message
            t_tk_err = "task_w27_tk_still_active"
            ctx.state_store.create_task(
                task_id=t_tk_err,
                tenant_id="t_async",
                initiator_id=u1.user_id,
                initiator_role="USER",
                profile_id="builtin_range",
                credential_id=None,
                tier="balanced",
                instruction="验证码仍未通过",
            )
            ctx.state_store.update_task(
                t_tk_err,
                status="WAITING_HUMAN_TAKEOVER",
                suspended_since_iso=datetime.now(UTC).isoformat(),
            )
            mgr._sessions_by_task[t_tk_err] = _AliveSess("sess_tk_err")
            mgr._run_states_by_task[t_tk_err] = AgentRunState(
                task_id=t_tk_err,
                status="WAITING_HUMAN_TAKEOVER",
                tier="balanced",
                instruction="验证码仍未通过",
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                steps_used=1,
            )

            async def _fail_takeover(*_args: Any, **_kwargs: Any) -> AgentRunState:
                raise HumanTakeoverRequiredError("滑块验证尚未完成，请拖曳到底部")

            ctx.orchestrator.resume_after_takeover = _fail_takeover  # type: ignore[method-assign]
            await mgr.complete_takeover(user=auth_u1, task_id=t_tk_err, wait_for_completion=False)
            bg_err = mgr._bg_tasks.get(t_tk_err)
            if bg_err is not None:
                await bg_err
            assert ctx.state_store.get_task(t_tk_err).status == "WAITING_HUMAN_TAKEOVER"
            err_evts = ctx.sse_bus.history_since(t_tk_err, tenant_id="t_async")
            assert any(
                e.event_type == "takeover_required"
                and "滑块验证尚未完成" in str(e.data.get("error_message") or "")
                for e in err_evts
            )

            # D. 后台 AuditPersistenceError 且仍处 WAITING_HUMAN_TAKEOVER 保持原态不升/降级
            async def _fail_audit_takeover(*_args: Any, **_kwargs: Any) -> AgentRunState:
                raise AuditPersistenceError("audit locked during takeover")

            ctx.orchestrator.resume_after_takeover = _fail_audit_takeover  # type: ignore[method-assign]
            await mgr.complete_takeover(user=auth_u1, task_id=t_tk_err, wait_for_completion=False)
            bg_aud = mgr._bg_tasks.get(t_tk_err)
            if bg_aud is not None:
                await bg_aud
            assert ctx.state_store.get_task(t_tk_err).status == "WAITING_HUMAN_TAKEOVER"
            aud_evts = ctx.sse_bus.history_since(t_tk_err, tenant_id="t_async")
            assert any(
                e.event_type == "takeover_required"
                and e.data.get("reason") == "AUDIT_PERSISTENCE_FAILED"
                for e in aud_evts
            )

            # E. 异步 complete_takeover 遇 BrowserSessionClosedError 时，在锁内复核 CANCELLED 绝不覆盖为 NEEDS_RERUN
            t_tk_closed = "task_w27_tk_closed_cancel"
            ctx.state_store.create_task(
                task_id=t_tk_closed,
                tenant_id="t_async",
                initiator_id=u1.user_id,
                initiator_role="USER",
                profile_id="builtin_range",
                credential_id=None,
                tier="balanced",
                instruction="会话关闭时已取消",
            )
            ctx.state_store.update_task(
                t_tk_closed,
                status="WAITING_HUMAN_TAKEOVER",
                suspended_since_iso=datetime.now(UTC).isoformat(),
            )
            mgr._sessions_by_task[t_tk_closed] = _AliveSess("sess_tk_closed")
            mgr._run_states_by_task[t_tk_closed] = AgentRunState(
                task_id=t_tk_closed,
                status="WAITING_HUMAN_TAKEOVER",
                tier="balanced",
                instruction="会话关闭时已取消",
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                steps_used=1,
            )

            async def _session_closed_after_cancel(*_args: Any, **_kwargs: Any) -> AgentRunState:
                ctx.state_store.update_task(t_tk_closed, status="CANCELLED")
                raise BrowserSessionClosedError("session closed mid-resume")

            ctx.orchestrator.resume_after_takeover = _session_closed_after_cancel  # type: ignore[method-assign]
            await mgr.complete_takeover(user=auth_u1, task_id=t_tk_closed, wait_for_completion=False)
            bg_closed = mgr._bg_tasks.get(t_tk_closed)
            if bg_closed is not None:
                await bg_closed
            assert ctx.state_store.get_task(t_tk_closed).status == "CANCELLED"
        finally:
            ctx.orchestrator.resume_after_clarification = orig_clarify  # type: ignore[method-assign]
            ctx.orchestrator.resume_after_takeover = orig_takeover  # type: ignore[method-assign]

    asyncio.run(_async_checks())

    # HTTP 路由校验：/clarify?wait_for_completion=false + /takeover/complete?wait_for_completion=false 支持空体 / JSON / extra="forbid"
    with TestClient(app) as client:
        hdr = _login_hdr(client, "t_async", "op1", op_pw)

        class _RouteSess:
            session_id = "sess_http"
            current_url = "http://127.0.0.1:18900/portal"

            def is_alive(self) -> bool:
                return True

        orig_resume = ctx.orchestrator.resume_after_takeover
        orig_clarify = ctx.orchestrator.resume_after_clarification

        async def _fast_tk(sess: Any, state: AgentRunState, **kwargs: Any) -> AgentRunState:
            on_audit = kwargs.get("on_audit")
            if on_audit:
                r = on_audit({"event_type": "takeover_resumed", "step_index": 1, "actor_role": "USER", "actor_id": u1.user_id, "target_url": sess.current_url})
                if asyncio.iscoroutine(r):
                    await r
            return AgentRunState(
                task_id=state.task_id,
                status="COMPLETED",
                tier=state.tier,
                instruction=state.instruction,
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                steps_used=2,
            )

        async def _fast_clr(_sess: Any, state: AgentRunState, *_args: Any, **_kwargs: Any) -> AgentRunState:
            return AgentRunState(
                task_id=state.task_id,
                status="COMPLETED",
                tier=state.tier,
                instruction=state.instruction,
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                steps_used=2,
            )

        ctx.orchestrator.resume_after_takeover = _fast_tk  # type: ignore[method-assign]
        ctx.orchestrator.resume_after_clarification = _fast_clr  # type: ignore[method-assign]
        try:
            # 空体 POST /takeover/complete?wait_for_completion=false
            tid_empty = "task_http_empty"
            ctx.state_store.create_task(
                task_id=tid_empty, tenant_id="t_async", initiator_id=u1.user_id, initiator_role="USER",
                profile_id="builtin_range", credential_id=None, tier="balanced", instruction="空体交回"
            )
            ctx.state_store.update_task(tid_empty, status="WAITING_HUMAN_TAKEOVER", suspended_since_iso=datetime.now(UTC).isoformat())
            ctx.task_manager._sessions_by_task[tid_empty] = _RouteSess()
            ctx.task_manager._run_states_by_task[tid_empty] = AgentRunState(
                task_id=tid_empty, status="WAITING_HUMAN_TAKEOVER", tier="balanced", instruction="空体交回",
                credential_id=None, attachment_paths=(), attachments=(), plan=None, expected_fields=()
            )
            r_empty = client.post(f"/api/v1/tasks/{tid_empty}/takeover/complete?wait_for_completion=false", headers=hdr)
            assert r_empty.status_code == 200, r_empty.text

            # extra="forbid" 仍生效
            r_extra = client.post(
                f"/api/v1/tasks/{tid_empty}/takeover/complete?wait_for_completion=false",
                headers=hdr,
                json={"note": "ok", "unexpected": 1},
            )
            assert r_extra.status_code == 422

            # JSON /clarify?wait_for_completion=false
            tid_clr_http = "task_http_clr"
            ctx.state_store.create_task(
                task_id=tid_clr_http, tenant_id="t_async", initiator_id=u1.user_id, initiator_role="USER",
                profile_id="builtin_range", credential_id=None, tier="balanced", instruction="HTTP澄清"
            )
            ctx.state_store.update_task(tid_clr_http, status="NEEDS_CLARIFICATION")
            ctx.task_manager._sessions_by_task[tid_clr_http] = _RouteSess()
            ctx.task_manager._run_states_by_task[tid_clr_http] = AgentRunState(
                task_id=tid_clr_http, status="NEEDS_CLARIFICATION", tier="balanced", instruction="HTTP澄清",
                credential_id=None, attachment_paths=(), attachments=(), plan=None, expected_fields=()
            )
            r_clr = client.post(
                f"/api/v1/tasks/{tid_clr_http}/clarify?wait_for_completion=false",
                headers=hdr,
                json={"answers": "补充完毕"},
            )
            assert r_clr.status_code == 200, r_clr.text
            assert r_clr.json()["task"]["status"] == "RUNNING"

            # multipart /clarify?wait_for_completion=false
            tid_clr_mp = "task_http_clr_mp"
            ctx.state_store.create_task(
                task_id=tid_clr_mp, tenant_id="t_async", initiator_id=u1.user_id, initiator_role="USER",
                profile_id="builtin_range", credential_id=None, tier="balanced", instruction="Multipart澄清"
            )
            ctx.state_store.update_task(tid_clr_mp, status="NEEDS_CLARIFICATION")
            ctx.task_manager._sessions_by_task[tid_clr_mp] = _RouteSess()
            ctx.task_manager._run_states_by_task[tid_clr_mp] = AgentRunState(
                task_id=tid_clr_mp, status="NEEDS_CLARIFICATION", tier="balanced", instruction="Multipart澄清",
                credential_id=None, attachment_paths=(), attachments=(), plan=None, expected_fields=()
            )
            r_clr_mp = client.post(
                f"/api/v1/tasks/{tid_clr_mp}/clarify?wait_for_completion=false",
                headers=hdr,
                data={"answers": "附带文件补充"},
                files=[("files", ("note.txt", b"extra info", "text/plain"))],
            )
            assert r_clr_mp.status_code == 200, r_clr_mp.text
            assert r_clr_mp.json()["task"]["status"] == "RUNNING"
        finally:
            ctx.orchestrator.resume_after_takeover = orig_resume  # type: ignore[method-assign]
            ctx.orchestrator.resume_after_clarification = orig_clarify  # type: ignore[method-assign]


def test_w27_05_provider_switch_requires_new_key_across_put_and_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 屏蔽 DNS，确保纯词法比对与有效外部主机校验离线可测
    monkeypatch.setattr(
        "core.llm_gateway.socket.getaddrinfo",
        lambda host, port, **_kw: [(2, 1, 6, "", ("93.184.216.34", int(port or 443)))],
    )
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    probe_calls: list[dict[str, Any]] = []

    def _fake_probe(**kwargs: Any) -> dict[str, Any]:
        probe_calls.append(dict(kwargs))
        return {"ok": True, "model_present": True, "models": [kwargs.get("model_name") or "m1"], "latency_ms": 12, "message": "ok"}

    ctx.model_probe_fn = _fake_probe
    adm_pw = _pw("Adm")
    op_pw = _pw("Op")
    ctx.auth_store.ensure_tenant("t_key", name="密钥隔离租户")
    ctx.auth_store.create_user(tenant_id="t_key", username="admin1", password=adm_pw, role="ADMIN", display_name="admin1")
    u_op = ctx.auth_store.create_user(tenant_id="t_key", username="op1", password=op_pw, role="USER", display_name="op1")

    key_a = _tok("provider-a")
    key_b = _tok("provider-b")

    with TestClient(app) as client:
        adm_hdr = _login_hdr(client, "t_key", "admin1", adm_pw)
        op_hdr = _login_hdr(client, "t_key", "op1", op_pw)

        for put_path, probe_path, hdr in (
            ("/api/v1/tenant/model-config", "/api/v1/tenant/model-config/probe", adm_hdr),
            ("/api/v1/user/model-config", "/api/v1/user/model-config/probe", op_hdr),
            (f"/api/v1/tenant/user-model-configs/{u_op.user_id}", None, adm_hdr),
        ):
            # 1) 初始配置服务商 A + Key A
            r1 = client.put(
                put_path,
                headers=hdr,
                json={
                    "enabled": True,
                    "model_source": "BYOK",
                    "custom_base_url": "https://api.provider-a.example/v1",
                    "api_key": key_a,
                    "text_model": "model-a",
                },
            )
            assert r1.status_code == 200, r1.text

            # 2) 同地址词法等价（大小写与尾斜杠差异）修改模型可留空沿用 Key A
            r_same = client.put(
                put_path,
                headers=hdr,
                json={
                    "enabled": True,
                    "model_source": "BYOK",
                    "custom_base_url": "https://API.Provider-A.example/v1/",
                    "text_model": "model-a2",
                },
            )
            assert r_same.status_code == 200, r_same.text

            # 3) 切换至服务商 B 但未传新 api_key -> 400
            r_switch_no_key = client.put(
                put_path,
                headers=hdr,
                json={
                    "enabled": True,
                    "model_source": "BYOK",
                    "custom_base_url": "https://api.provider-b.example/v1",
                    "text_model": "model-b",
                },
            )
            assert r_switch_no_key.status_code == 400
            assert "禁止沿用旧密钥" in r_switch_no_key.json()["detail"]

            if probe_path:
                # 4) /probe 切换服务商 B 但未传新 key -> 400，且绝不调用 model_probe_fn
                before_cnt = len(probe_calls)
                p_bad = client.post(
                    probe_path,
                    headers=hdr,
                    json={
                        "model_source": "BYOK",
                        "custom_base_url": "https://api.provider-b.example/v1",
                        "channel_kind": "text",
                        "text_model": "model-b",
                    },
                )
                assert p_bad.status_code == 400
                assert len(probe_calls) == before_cnt

                # 5) /probe 同地址词法等价 -> 200 复用 Key A
                p_same = client.post(
                    probe_path,
                    headers=hdr,
                    json={
                        "model_source": "BYOK",
                        "custom_base_url": "https://API.Provider-A.example/v1/",
                        "channel_kind": "text",
                        "text_model": "model-a2",
                    },
                )
                assert p_same.status_code == 200, p_same.text
                assert probe_calls[-1]["api_key"] == key_a

                # 6) /probe 传新 Key B -> 200 使用 Key B
                p_new = client.post(
                    probe_path,
                    headers=hdr,
                    json={
                        "model_source": "BYOK",
                        "custom_base_url": "https://api.provider-b.example/v1",
                        "api_key": key_b,
                        "channel_kind": "text",
                        "text_model": "model-b",
                    },
                )
                assert p_new.status_code == 200, p_new.text
                assert probe_calls[-1]["api_key"] == key_b

            # 7) 补填新 Key B 后 PUT -> 200
            r_switch_ok = client.put(
                put_path,
                headers=hdr,
                json={
                    "enabled": True,
                    "model_source": "BYOK",
                    "custom_base_url": "https://api.provider-b.example/v1",
                    "api_key": key_b,
                    "text_model": "model-b",
                },
            )
            assert r_switch_ok.status_code == 200, r_switch_ok.text


def test_w27_06_batch_actions_schema_execution_early_stop_and_distill_compat() -> None:
    # 1) Schema 契约校验
    ok_batch = NextActionDecisionSchema(
        decision="ACT",
        thought="同屏填表与单选",
        batch_actions=[
            BatchSubActionSchema(action="fill", target_id=1, value="张三", target_field_key="applicant"),
            BatchSubActionSchema(action="click", target_id=2),
            BatchSubActionSchema(action="scroll", scroll_dy=400),
        ],
    )
    assert len(ok_batch.batch_actions) == 3

    # scroll 不在末尾 -> 拒绝
    with pytest.raises(ValidationError):
        NextActionDecisionSchema(
            decision="ACT",
            thought="bad scroll pos",
            batch_actions=[
                BatchSubActionSchema(action="scroll", scroll_dy=300),
                BatchSubActionSchema(action="click", target_id=2),
            ],
        )

    # 非 ACT 带非空 batch_actions -> 拒绝
    with pytest.raises(ValidationError):
        NextActionDecisionSchema(
            decision="COMPLETE",
            thought="done",
            batch_actions=[BatchSubActionSchema(action="click", target_id=1)],
        )

    # action 与 batch_actions 同时非空 -> 拒绝
    with pytest.raises(ValidationError):
        NextActionDecisionSchema(
            decision="ACT",
            thought="both",
            action="click",
            target_id=1,
            batch_actions=[BatchSubActionSchema(action="click", target_id=2)],
        )

    # 禁用动作类型 upload_file / 缺 target_id / extra 字段 -> 拒绝
    with pytest.raises(ValidationError):
        BatchSubActionSchema(action="upload_file", target_id=1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        BatchSubActionSchema(action="click")
    with pytest.raises(ValidationError):
        BatchSubActionSchema(action="click", target_id=1, skip_safety_gate=True)  # type: ignore[call-arg]

    # 2) 批量执行、仅首条计 Token/费用、早停护栏与 W10 蒸馏兼容
    def _make_snap(url: str = "https://portal.example.com/form", dom_hash: str = "h0", disabled2: bool = False) -> AXSnapshot:
        nodes = (
            AXNode(element_id=1, role="textbox", name="申报人", tag_name="input", testid="f-name"),
            AXNode(element_id=2, role="radio", name="是", tag_name="input", testid="r-yes", disabled=disabled2),
            AXNode(element_id=3, role="button", name="提交", tag_name="button", testid="btn-submit"),
        )
        return AXSnapshot(
            url=url,
            title="Form",
            viewport_width=1280,
            viewport_height=800,
            nodes=nodes,
            compact_text="\n".join(n.format_compact_line() for n in nodes),
            dom_hash=dom_hash,
            semantic_vacuum_ids=(),
            has_canvas=False,
            has_captcha_challenge=False,
            captcha_element_ids=(),
            frame_count=1,
            cdp_node_count=3,
        )

    class _SeqExtractor:
        def __init__(self, snaps: list[AXSnapshot]) -> None:
            self._snaps = snaps
            self._idx = 0

        async def extract(self, _page: Any) -> AXSnapshot:
            s = self._snaps[min(self._idx, len(self._snaps) - 1)]
            self._idx += 1
            return s

    class _SeqExecutor:
        def __init__(self, extractor: _SeqExtractor, results: list[ExecutionResult]) -> None:
            self.axtree_extractor = extractor
            self.som_renderer = None
            self.vault = None
            self._results = list(results)
            self.actions: list[BrowserAction] = []

        def get_session_phase(self, _sid: str) -> str:
            return "BUSINESS"

        async def execute_action(self, _sess: Any, action: BrowserAction, **_kwargs: Any) -> ExecutionResult:
            self.actions.append(action)
            return self._results.pop(0)

    class _FakeSession:
        session_id = "s_batch"
        task_id = "t_batch"
        profile_id = "p_batch"
        current_url = "https://portal.example.com/form"
        page = SimpleNamespace(url="https://portal.example.com/form")

    def _run_case(llm_outputs: list[str], exec_results: list[ExecutionResult], snaps: list[AXSnapshot], *, max_steps: int = 20):
        idx = 0

        def _transport(route: Any, _msgs: Any, _temp: Any, _to: Any) -> dict[str, Any]:
            nonlocal idx
            content = llm_outputs[min(idx, len(llm_outputs) - 1)]
            idx += 1
            return {"content": content, "prompt_tokens": 100, "vision_tokens": 0, "completion_tokens": 20}

        gw = LLMGateway(transport=_transport)
        ext = _SeqExtractor(snaps)
        exe = _SeqExecutor(ext, exec_results)
        orch = AgentOrchestrator(llm_gateway=gw, action_executor=exe)  # type: ignore[arg-type]
        init_state = AgentRunState(
            task_id="t_batch",
            status="RUNNING",
            tier="balanced",
            instruction="批量填表并完成",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=TaskPlanSchema(
                status="READY",
                objective_summary="批量填表",
                planned_steps=[TaskPlanStepSchema(step_no=1, goal="填写与点击")],
            ),
            expected_fields=(),
            budget_override_max_steps=max_steps,
        )
        out = asyncio.run(
            orch._run_execution_loop(
                _FakeSession(),  # type: ignore[arg-type]
                init_state,
                actor_role="USER",
                actor_id="op1",
                authorization=None,
                now=None,
            )
        )
        return out, exe, idx

    # Case A: 3 动作批量 (fill + click + scroll) + COMPLETE -> 仅首条计 Token，支持 W10 蒸馏
    snap0 = _make_snap(dom_hash="h0")
    snap1 = _make_snap(dom_hash="h1")
    snap2 = _make_snap(dom_hash="h2")
    out_ok, exe_ok, llm_calls = _run_case(
        [
            json.dumps({
                "decision": "ACT",
                "thought": "批量填表与选择并滚动",
                "batch_actions": [
                    {"action": "fill", "target_id": 1, "value": "张三", "target_field_key": "applicant"},
                    {"action": "click", "target_id": 2},
                    {"action": "scroll", "scroll_dy": 300},
                ],
            }),
            json.dumps({"decision": "COMPLETE", "thought": "完成", "reason": "全部填写完成"}),
        ],
        [
            ExecutionResult(
                status="SUCCESS", action="fill", action_level="L2", phase_before="BUSINESS", phase_after="BUSINESS",
                url_before=snap0.url, url_after=snap0.url, dom_hash_before="h0", dom_hash_after="h1", dom_changed=True,
                snapshot_after=snap1,
            ),
            ExecutionResult(
                status="SUCCESS", action="click", action_level="L2", phase_before="BUSINESS", phase_after="BUSINESS",
                url_before=snap0.url, url_after=snap0.url, dom_hash_before="h1", dom_hash_after="h2", dom_changed=True,
                snapshot_after=snap2,
            ),
            ExecutionResult(
                status="SUCCESS", action="scroll", action_level="L1", phase_before="BUSINESS", phase_after="BUSINESS",
                url_before=snap0.url, url_after=snap0.url, dom_hash_before="h2", dom_hash_after="h2", dom_changed=False,
                snapshot_after=snap2,
            ),
        ],
        [snap0, snap2],
    )
    assert out_ok.status == "COMPLETED"
    assert llm_calls == 2
    assert len(exe_ok.actions) == 3
    assert [r.step_index for r in out_ok.trace] == [1, 2, 3, 4]
    assert out_ok.trace[0].prompt_tokens == 100 and out_ok.trace[0].completion_tokens == 20
    assert out_ok.trace[1].prompt_tokens == 0 and out_ok.trace[1].cost_rmb == Decimal("0.0000")
    assert out_ok.trace[1].vision_route_source == "NONE" and out_ok.trace[1].used_vision is False
    assert out_ok.trace[2].prompt_tokens == 0 and out_ok.trace[2].action == "scroll"
    distilled = TrajectoryDistiller().distill_from_run_state(
        out_ok, tenant_id="t1", profile_id="p_batch", script_id="sc_w27_1"
    )
    assert len(distilled.steps) == 3

    # Case B: i == 1 命中 PENDING_HUMAN_APPROVAL (L3) 立即中止 i == 2
    out_l3, exe_l3, _ = _run_case(
        [
            json.dumps({
                "decision": "ACT",
                "thought": "误混入提交",
                "batch_actions": [
                    {"action": "fill", "target_id": 1, "value": "张三"},
                    {"action": "click", "target_id": 3},
                    {"action": "scroll", "scroll_dy": 200},
                ],
            }),
        ],
        [
            ExecutionResult(
                status="SUCCESS", action="fill", action_level="L2", phase_before="BUSINESS", phase_after="BUSINESS",
                url_before=snap0.url, url_after=snap0.url, dom_hash_before="h0", dom_hash_after="h1", dom_changed=True,
                snapshot_after=snap1,
            ),
            ExecutionResult(
                status="PENDING_HUMAN_APPROVAL", action="click", action_level="L3", phase_before="BUSINESS", phase_after="BUSINESS",
                url_before=snap0.url, url_after=snap0.url, dom_hash_before="h1", dom_hash_after="h1", dom_changed=False,
                snapshot_after=snap1, error_message="L3拦截",
            ),
        ],
        [snap0],
    )
    assert out_l3.status == "PENDING_HUMAN_APPROVAL"
    assert len(exe_l3.actions) == 2

    # Case C: i == 0 触发 URL 跳转 -> 立即中止 i == 1
    out_nav, exe_nav, _ = _run_case(
        [
            json.dumps({
                "decision": "ACT",
                "thought": "批内跳页",
                "batch_actions": [
                    {"action": "click", "target_id": 2},
                    {"action": "click", "target_id": 3},
                ],
            }),
            json.dumps({"decision": "COMPLETE", "thought": "done", "reason": "ok"}),
        ],
        [
            ExecutionResult(
                status="SUCCESS", action="click", action_level="L2", phase_before="BUSINESS", phase_after="BUSINESS",
                url_before="https://portal.example.com/form", url_after="https://portal.example.com/page2",
                dom_hash_before="h0", dom_hash_after="h_p2", dom_changed=True,
                snapshot_after=_make_snap(url="https://portal.example.com/page2", dom_hash="h_p2"),
            ),
        ],
        [snap0, _make_snap(url="https://portal.example.com/page2", dom_hash="h_p2")],
    )
    assert out_nav.status == "COMPLETED"
    assert len(exe_nav.actions) == 1

    # Case D: i == 1 节点漂移（disabled=True 或角色变更）-> 早停不执行 i == 1，不计失败进入下轮感知
    snap_drifted = _make_snap(dom_hash="h_drift", disabled2=True)
    out_drift, exe_drift, llm_drift_calls = _run_case(
        [
            json.dumps({
                "decision": "ACT",
                "thought": "批量操作",
                "batch_actions": [
                    {"action": "fill", "target_id": 1, "value": "李四"},
                    {"action": "click", "target_id": 2},
                ],
            }),
            json.dumps({"decision": "COMPLETE", "thought": "done", "reason": "ok"}),
        ],
        [
            ExecutionResult(
                status="SUCCESS", action="fill", action_level="L2", phase_before="BUSINESS", phase_after="BUSINESS",
                url_before=snap0.url, url_after=snap0.url, dom_hash_before="h0", dom_hash_after="h_drift", dom_changed=True,
                snapshot_after=snap_drifted,
            ),
        ],
        [snap0, snap_drifted],
    )
    assert out_drift.status == "COMPLETED"
    assert llm_drift_calls == 2
    assert len(exe_drift.actions) == 1

    # Case E: 批内命中 STEP_LIMIT (max_steps=2, 3动作) -> 执行前 2 条后在第 3 条前熔断
    out_cb, exe_cb, _ = _run_case(
        [
            json.dumps({
                "decision": "ACT",
                "thought": "3步批",
                "batch_actions": [
                    {"action": "fill", "target_id": 1, "value": "A"},
                    {"action": "click", "target_id": 2},
                    {"action": "scroll", "scroll_dy": 100},
                ],
            }),
        ],
        [
            ExecutionResult(
                status="SUCCESS", action="fill", action_level="L2", phase_before="BUSINESS", phase_after="BUSINESS",
                url_before=snap0.url, url_after=snap0.url, dom_hash_before="h0", dom_hash_after="h1", dom_changed=True,
                snapshot_after=snap1,
            ),
            ExecutionResult(
                status="SUCCESS", action="click", action_level="L2", phase_before="BUSINESS", phase_after="BUSINESS",
                url_before=snap0.url, url_after=snap0.url, dom_hash_before="h1", dom_hash_after="h2", dom_changed=True,
                snapshot_after=snap2,
            ),
        ],
        [snap0],
        max_steps=2,
    )
    assert out_cb.status == "CIRCUIT_BROKEN"
    assert out_cb.circuit_break_reason == "STEP_LIMIT"
    assert out_cb.steps_used == 2
    assert len(exe_cb.actions) == 2


def test_w27_07_manual_takeover_after_llm_counts_step() -> None:
    snap0 = AXSnapshot(
        url="https://portal.example.com/form",
        title="Form",
        viewport_width=1280,
        viewport_height=800,
        nodes=(
            AXNode(element_id=1, role="button", name="下一步", tag_name="button", testid="btn-next"),
        ),
        compact_text='[1] button "下一步" testid=btn-next',
        dom_hash="h_manual_0",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=1,
    )

    class _Extractor:
        async def extract(self, _page: Any) -> AXSnapshot:
            return snap0

    class _Executor:
        def __init__(self) -> None:
            self.axtree_extractor = _Extractor()
            self.som_renderer = None
            self.vault = None
            self.actions: list[BrowserAction] = []

        def get_session_phase(self, _sid: str) -> str:
            return "BUSINESS"

        async def execute_action(self, _sess: Any, action: BrowserAction, **_kwargs: Any) -> ExecutionResult:
            self.actions.append(action)
            raise AssertionError("手工接管生效前不应执行动作")

    class _FakeSession:
        session_id = "s_manual"
        task_id = "t_manual"
        profile_id = "p_manual"
        current_url = "https://portal.example.com/form"
        page = SimpleNamespace(url="https://portal.example.com/form")

    llm_calls = 0
    orch: AgentOrchestrator

    def _transport(_route: Any, _msgs: Any, _temp: Any, _to: Any) -> dict[str, Any]:
        nonlocal llm_calls
        llm_calls += 1
        orch.request_manual_takeover("t_manual")
        return {
            "content": json.dumps({
                "decision": "ACT",
                "thought": "准备点击下一步",
                "action": "click",
                "target_id": 1,
            }),
            "prompt_tokens": 80,
            "vision_tokens": 0,
            "completion_tokens": 16,
        }

    gw = LLMGateway(transport=_transport)
    exe = _Executor()
    orch = AgentOrchestrator(llm_gateway=gw, action_executor=exe)  # type: ignore[arg-type]

    async def _stub_manual_takeover_state(
        _session: Any,
        state: AgentRunState,
        breaker: Any,
        **_kwargs: Any,
    ) -> AgentRunState:
        return orch._sync_breaker_to_state(state, breaker, status="WAITING_HUMAN_TAKEOVER")

    orch._build_manual_takeover_state = _stub_manual_takeover_state  # type: ignore[method-assign]

    init_state = AgentRunState(
        task_id="t_manual",
        status="RUNNING",
        tier="balanced",
        instruction="测试模型思考期间请求接管计步",
        credential_id=None,
        attachment_paths=(),
        attachments=(),
        plan=TaskPlanSchema(
            status="READY",
            objective_summary="测试手工接管计步",
            planned_steps=[TaskPlanStepSchema(step_no=1, goal="点击下一步")],
        ),
        expected_fields=(),
        budget_override_max_steps=5,
    )

    out = asyncio.run(
        orch._run_execution_loop(
            _FakeSession(),  # type: ignore[arg-type]
            init_state,
            actor_role="USER",
            actor_id="op1",
            authorization=None,
            now=None,
        )
    )
    assert out.status == "WAITING_HUMAN_TAKEOVER"
    assert out.steps_used == 1
    assert len(exe.actions) == 0
    assert llm_calls == 1
