# -*- coding: utf-8 -*-
"""W28 · 模型调用可中断与降思考、5xx/429 重试、脱敏耗时日志及直播思考态反馈回归测试。"""
from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
import secrets
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any

from pydantic import ValidationError
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.models import AuthenticatedUser
from core.credential_vault import CredentialVault
from core.executor_models import BrowserAction, ExecutionResult
from core.llm_gateway import (
    _ACTIVE_LLM_ABORT,
    LLMCallAbortController,
    LLMCallAbortedError,
    LLMGateway,
    TenantLLMContext,
)
from core.perception_models import AXNode, AXSnapshot, BoundingBox
from core.planner_models import (
    AgentRunState,
    BatchSubActionSchema,
    NextActionDecisionSchema,
    TaskPlanSchema,
    TaskPlanStepSchema,
)
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings
from core.task_planner import AgentOrchestrator

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _pw(tag: str = "Pw") -> str:
    return f"W28{tag}!{secrets.token_urlsafe(8)}aA1@"


def _tok(prefix: str = "tok") -> str:
    return f"{prefix}-{secrets.token_hex(8)}"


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


def test_w28_01_settings_byok_timeout_priority_and_compose_env_alignment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1) AppSettings 默认与边界校验
    s_default = AppSettings.from_env({})
    assert s_default.llm_byok_timeout_sec == 180.0
    assert s_default.llm_transient_max_retries == 2
    assert s_default.llm_disable_thinking is False

    s_custom = AppSettings.from_env(
        {
            "LLM_BYOK_TIMEOUT_SEC": "95.5",
            "LLM_TRANSIENT_MAX_RETRIES": "3",
            "LLM_DISABLE_THINKING": "1",
        }
    )
    assert s_custom.llm_byok_timeout_sec == 95.5
    assert s_custom.llm_transient_max_retries == 3
    assert s_custom.llm_disable_thinking is True

    with pytest.raises(ValidationError):
        AppSettings.from_env({"LLM_BYOK_TIMEOUT_SEC": "0"})
    with pytest.raises(ValidationError):
        AppSettings.from_env({"LLM_BYOK_TIMEOUT_SEC": "601"})

    # 2) BYOK 超时优先级：os.environ 运行时覆盖 > settings.llm_byok_timeout_sec > 180.0
    monkeypatch.delenv("LLM_BYOK_TIMEOUT_SEC", raising=False)
    gw = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo", "LLM_BYOK_TIMEOUT_SEC": "95"}))
    byok_key = _tok("byok-key")
    byok_ctx = TenantLLMContext(
        tenant_id="t-w28-to",
        enabled=True,
        model_source="BYOK",
        text_model="deepseek-chat",
        vision_model="deepseek-vl",
        require_byok_vision=False,
        custom_base_url="https://10.0.2.81/v1",
        api_key=byok_key,
    )
    byok_ctx_req_vis = TenantLLMContext(
        tenant_id="t-w28-to",
        enabled=True,
        model_source="BYOK",
        text_model="deepseek-chat",
        vision_model="deepseek-vl",
        require_byok_vision=True,
        custom_base_url="https://10.0.2.81/v1",
        api_key=byok_key,
    )
    assert gw.resolve_route("text", tenant_llm_context=byok_ctx).timeout_sec == 95.0
    assert gw.resolve_route("vision", tenant_llm_context=byok_ctx).timeout_sec == 95.0
    assert gw.resolve_route("vision", tenant_llm_context=byok_ctx_req_vis).timeout_sec == 95.0

    monkeypatch.setenv("LLM_BYOK_TIMEOUT_SEC", "245")
    assert gw.resolve_route("text", tenant_llm_context=byok_ctx).timeout_sec == 245.0
    assert gw.resolve_route("vision", tenant_llm_context=byok_ctx).timeout_sec == 245.0
    assert gw.resolve_route("vision", tenant_llm_context=byok_ctx_req_vis).timeout_sec == 245.0

    # 3) 两套 Compose 与三份环境变量模板严格统一口径 180 / 2 / 0
    for env_rel in (
        ".env.example",
        "deploy/.env.docker.dev.example",
        "deploy/.env.docker.example",
    ):
        lines = [ln.strip() for ln in (_REPO_ROOT / env_rel).read_text(encoding="utf-8").splitlines()]
        assert "LLM_BYOK_TIMEOUT_SEC=180" in lines, env_rel
        assert "LLM_TRANSIENT_MAX_RETRIES=2" in lines, env_rel
        assert "LLM_DISABLE_THINKING=0" in lines, env_rel

    for compose_rel in ("docker-compose.yml", "docker-compose.prod.yml"):
        text = (_REPO_ROOT / compose_rel).read_text(encoding="utf-8")
        assert "LLM_BYOK_TIMEOUT_SEC: ${LLM_BYOK_TIMEOUT_SEC:-180}" in text, compose_rel
        assert "LLM_TRANSIENT_MAX_RETRIES: ${LLM_TRANSIENT_MAX_RETRIES:-2}" in text, compose_rel
        assert "LLM_DISABLE_THINKING: ${LLM_DISABLE_THINKING:-0}" in text, compose_rel


def test_w28_02_5xx_429_retry_disable_thinking_fallback_and_sanitized_logs(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import httpx
    import openai
    from openai import (
        APIConnectionError,
        APIStatusError,
        APITimeoutError,
        AuthenticationError,
        BadRequestError,
        InternalServerError,
        NotFoundError,
        PermissionDeniedError,
        RateLimitError,
        UnprocessableEntityError,
    )

    seen_kwargs: list[dict[str, Any]] = []
    sleeps: list[float] = []
    monkeypatch.setattr("core.llm_gateway.time.sleep", lambda sec: sleeps.append(float(sec)))

    class _FakeOpenAI:
        outcomes: list[Any] = []

        def __init__(self, **_kwargs: Any) -> None:
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

        def _create(self, **kwargs: Any) -> Any:
            seen_kwargs.append(dict(kwargs))
            item = self.outcomes.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item

    monkeypatch.setitem(
        sys.modules,
        "openai",
        SimpleNamespace(
            OpenAI=_FakeOpenAI,
            APIConnectionError=APIConnectionError,
            APITimeoutError=APITimeoutError,
            APIStatusError=APIStatusError,
        ),
    )

    req = httpx.Request("POST", "https://10.0.2.81/v1/chat/completions")
    secret_body_marker = _tok("secret-reply-body")
    secret_prompt_marker = _tok("secret-user-prompt")
    byok_key = _tok("byok-secret-key")
    ok_resp = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps({"reply": secret_body_marker})))],
        usage=SimpleNamespace(prompt_tokens=42, vision_tokens=0, completion_tokens=18),
    )
    byok_ctx = TenantLLMContext(
        tenant_id="t-w28-log",
        enabled=True,
        model_source="BYOK",
        text_model="deepseek-r1-test",
        custom_base_url="https://10.0.2.81/v1",
        api_key=byok_key,
    )

    # A. 5xx / 429 瞬时重试并可恢复成功，且脱敏日志不含密钥/请求与返回正文
    gw_default = LLMGateway(
        settings=AppSettings.from_env({"LLM_TRANSIENT_MAX_RETRIES": "2", "LLM_DISABLE_THINKING": "0"})
    )
    for status_code, exc_cls in (
        (429, RateLimitError),
        (500, InternalServerError),
        (502, APIStatusError),
        (503, APIStatusError),
        (504, APIStatusError),
    ):
        resp_err = httpx.Response(status_code, request=req)
        _FakeOpenAI.outcomes = [
            exc_cls(f"upstream {status_code} {byok_key}", response=resp_err, body=None),
            exc_cls(f"upstream {status_code} retry2", response=resp_err, body=None),
            ok_resp,
        ]
        seen_kwargs.clear()
        sleeps.clear()
        caplog.clear()
        with caplog.at_level(logging.INFO, logger="core.llm_gateway"):
            res = gw_default.chat(
                [{"role": "user", "content": f"hello {secret_prompt_marker}"}],
                tenant_llm_context=byok_ctx,
            )
        assert secret_body_marker in res.content
        assert len(seen_kwargs) == 3
        assert all("extra_body" not in kw for kw in seen_kwargs)
        assert sleeps == [0.5, 1.5]
        joined_logs = "\n".join(rec.getMessage() for rec in caplog.records)
        assert "channel=text" in joined_logs
        assert "model=deepseek-r1-test" in joined_logs
        assert "host=10.0.2.81" in joined_logs
        assert "latency_ms=" in joined_logs
        assert "prompt_tokens=42" in joined_logs
        assert "completion_tokens=18" in joined_logs
        assert "attempt=3" in joined_logs
        assert f"status={status_code}" in joined_logs
        assert "backoff_sec=0.5" in joined_logs
        assert byok_key not in joined_logs
        assert secret_prompt_marker not in joined_logs
        assert secret_body_marker not in joined_logs

    # B. 401/403/404 以及 llm_disable_thinking=False 时的 400/422 严格 1 次即抛
    for status_code, exc_cls in (
        (400, BadRequestError),
        (401, AuthenticationError),
        (403, PermissionDeniedError),
        (404, NotFoundError),
        (422, UnprocessableEntityError),
    ):
        resp_err = httpx.Response(status_code, request=req)
        _FakeOpenAI.outcomes = [exc_cls("client err", response=resp_err, body=None), ok_resp]
        seen_kwargs.clear()
        sleeps.clear()
        with pytest.raises(exc_cls):
            gw_default.chat([{"role": "user", "content": "hi"}], tenant_llm_context=byok_ctx)
        assert len(seen_kwargs) == 1
        assert sleeps == []

    # C. llm_disable_thinking=True：透传 extra_body，遇 400/422 自动剥离降级重发 1 次成功
    gw_no_think = LLMGateway(
        settings=AppSettings.from_env({"LLM_TRANSIENT_MAX_RETRIES": "2", "LLM_DISABLE_THINKING": "1"})
    )
    _FakeOpenAI.outcomes = [ok_resp]
    seen_kwargs.clear()
    gw_no_think.chat([{"role": "user", "content": "direct"}], tenant_llm_context=byok_ctx)
    assert len(seen_kwargs) == 1
    assert seen_kwargs[0].get("extra_body") == {"enable_thinking": False}

    for status_code, exc_cls in ((400, BadRequestError), (422, UnprocessableEntityError)):
        resp_err = httpx.Response(status_code, request=req)
        _FakeOpenAI.outcomes = [exc_cls("unsupported extra_body", response=resp_err, body=None), ok_resp]
        seen_kwargs.clear()
        sleeps.clear()
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="core.llm_gateway"):
            res = gw_no_think.chat([{"role": "user", "content": "fallback"}], tenant_llm_context=byok_ctx)
        assert secret_body_marker in res.content
        assert len(seen_kwargs) == 2
        assert seen_kwargs[0].get("extra_body") == {"enable_thinking": False}
        assert "extra_body" not in seen_kwargs[1]
        assert sleeps == []
        assert any("disable_thinking fallback" in rec.getMessage() for rec in caplog.records)

    # 降级重发后若仍返 400，不得再次重试
    resp_400 = httpx.Response(400, request=req)
    _FakeOpenAI.outcomes = [
        BadRequestError("first 400", response=resp_400, body=None),
        BadRequestError("second 400", response=resp_400, body=None),
        ok_resp,
    ]
    seen_kwargs.clear()
    with pytest.raises(BadRequestError):
        gw_no_think.chat([{"role": "user", "content": "still bad"}], tenant_llm_context=byok_ctx)
    assert len(seen_kwargs) == 2


def test_w28_03_abort_controller_and_transport_interrupt(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx
    from openai import APIConnectionError, APIStatusError, APITimeoutError, InternalServerError

    # 1) 控制器锁外关闭、已中断 attach 立即关闭抛错、正常 detach 不关闭无 close() 对象
    ctrl = LLMCallAbortController()
    no_close_stub = SimpleNamespace(name="no_close")
    ctrl.attach_client(no_close_stub)
    ctrl.detach_client(no_close_stub)  # 不得抛 AttributeError

    closed_in_callback: list[bool] = []

    class _LockProbeClient:
        def close(self) -> None:
            # 若 abort() 持锁调用 close()，此处再调 detach_client 将死锁
            ctrl.detach_client(self)
            closed_in_callback.append(ctrl.is_aborted())

    probe_client = _LockProbeClient()
    ctrl.attach_client(probe_client)
    ctrl.abort()
    assert closed_in_callback == [True]

    late_closed = False

    class _LateClient:
        def close(self) -> None:
            nonlocal late_closed
            late_closed = True

    with pytest.raises(LLMCallAbortedError):
        ctrl.attach_client(_LateClient())
    assert late_closed is True

    # 2) _default_openai_transport 在途阻塞请求 + 退避等待均可秒级中断
    entered_create = threading.Event()
    client_closed_evt = threading.Event()
    mode_holder = {"mode": "block_io"}

    class _BlockingOpenAI:
        def __init__(self, **_kwargs: Any) -> None:
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))
            self._unblock = threading.Event()

        def close(self) -> None:
            client_closed_evt.set()
            self._unblock.set()

        def _create(self, **_kwargs: Any) -> Any:
            entered_create.set()
            if mode_holder["mode"] == "block_io":
                self._unblock.wait(timeout=10.0)
                raise httpx.ReadError("socket closed by abort")
            req = httpx.Request("POST", "https://api.siliconflow.cn/v1/chat/completions")
            raise InternalServerError("500", response=httpx.Response(500, request=req), body=None)

    monkeypatch.setitem(
        sys.modules,
        "openai",
        SimpleNamespace(
            OpenAI=_BlockingOpenAI,
            APIConnectionError=APIConnectionError,
            APITimeoutError=APITimeoutError,
            APIStatusError=APIStatusError,
        ),
    )

    gw = LLMGateway(settings=AppSettings.from_env({"LLM_TRANSIENT_MAX_RETRIES": "2"}))

    # Case A: 在途 IO 阻塞被秒级中断，且 chat_structured_with_repair 直接透传不进入修复
    ctrl_io = LLMCallAbortController()
    entered_create.clear()
    client_closed_evt.clear()
    mode_holder["mode"] = "block_io"

    def _trigger_abort_after_enter(target_ctrl: LLMCallAbortController) -> None:
        entered_create.wait(timeout=3.0)
        time.sleep(0.05)
        target_ctrl.abort()

    t1 = threading.Thread(target=_trigger_abort_after_enter, args=(ctrl_io,), daemon=True)
    t1.start()
    tok = _ACTIVE_LLM_ABORT.set(ctrl_io)
    t0 = time.perf_counter()
    try:
        with pytest.raises(LLMCallAbortedError):
            gw.chat_structured_with_repair(
                [{"role": "user", "content": "hi"}],
                NextActionDecisionSchema,
                max_repair_rounds=2,
            )
    finally:
        _ACTIVE_LLM_ABORT.reset(tok)
    t1.join(timeout=2.0)
    assert client_closed_evt.is_set()
    assert (time.perf_counter() - t0) < 2.0

    # Case B: 500 退避等待期间被 abort_ctrl.wait 立即唤醒中断
    ctrl_wait = LLMCallAbortController()
    entered_create.clear()
    mode_holder["mode"] = "backoff_500"
    t2 = threading.Thread(target=_trigger_abort_after_enter, args=(ctrl_wait,), daemon=True)
    t2.start()
    tok2 = _ACTIVE_LLM_ABORT.set(ctrl_wait)
    t0 = time.perf_counter()
    try:
        with pytest.raises(LLMCallAbortedError):
            gw.chat([{"role": "user", "content": "hi"}])
    finally:
        _ACTIVE_LLM_ABORT.reset(tok2)
    t2.join(timeout=2.0)
    assert (time.perf_counter() - t0) < 1.5


def test_w28_04_orchestrator_takeover_aborts_planning_and_execution_in_flight(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import httpx
    from openai import APIConnectionError, APIStatusError, APITimeoutError

    started_evt = threading.Event()

    class _BlockingClient:
        def __init__(self, **_kwargs: Any) -> None:
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))
            self._unblock = threading.Event()

        def close(self) -> None:
            self._unblock.set()

        def _create(self, **_kwargs: Any) -> Any:
            started_evt.set()
            self._unblock.wait(timeout=10.0)
            raise httpx.ReadError("aborted by takeover")

    monkeypatch.setitem(
        sys.modules,
        "openai",
        SimpleNamespace(
            OpenAI=_BlockingClient,
            APIConnectionError=APIConnectionError,
            APITimeoutError=APITimeoutError,
            APIStatusError=APIStatusError,
        ),
    )

    snap0 = AXSnapshot(
        url="https://portal.example.com/form",
        title="表单",
        viewport_width=1280,
        viewport_height=800,
        nodes=(
            AXNode(
                element_id=1,
                role="button",
                name="下一步",
                tag_name="button",
                bbox=BoundingBox(x=100, y=120, width=80, height=32),
            ),
        ),
        compact_text='[1] button "下一步"',
        dom_hash="h_w28_04",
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

        def get_session_phase(self, _sid: str) -> str:
            return "BUSINESS"

    class _FakeSession:
        session_id = "s_w28_tk"
        task_id = "t_w28_tk"
        profile_id = "p_w28"
        current_url = "https://portal.example.com/form"
        page = SimpleNamespace(url="https://portal.example.com/form")

    async def _run() -> None:
        gw = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}))
        orch = AgentOrchestrator(llm_gateway=gw, action_executor=_Executor())  # type: ignore[arg-type]

        async def _stub_manual_takeover_state(
            _session: Any,
            state: AgentRunState,
            breaker: Any,
            **_kwargs: Any,
        ) -> AgentRunState:
            return orch._sync_breaker_to_state(state, breaker, status="WAITING_HUMAN_TAKEOVER")

        orch._build_manual_takeover_state = _stub_manual_takeover_state  # type: ignore[method-assign]

        # A. 规划阶段在途被手动接管打断
        started_evt.clear()
        plan_task = asyncio.create_task(
            orch.run_task(
                _FakeSession(),  # type: ignore[arg-type]
                instruction="填写申报单",
                task_id="t_w28_plan_abort",
            )
        )
        t0 = time.perf_counter()
        while not started_evt.is_set():
            await asyncio.sleep(0.01)
            assert (time.perf_counter() - t0) < 3.0
        orch.request_manual_takeover("t_w28_plan_abort")
        plan_res = await asyncio.wait_for(plan_task, timeout=3.0)
        assert plan_res.status == "WAITING_HUMAN_TAKEOVER"
        assert plan_res.plan is None
        assert plan_res.steps_used == 0

        # B. 执行循环阶段在途被手动接管打断（不标失败、不计未完成动作步数）
        started_evt.clear()
        exec_state = AgentRunState(
            task_id="t_w28_exec_abort",
            status="RUNNING",
            tier="balanced",
            instruction="执行表单操作",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=TaskPlanSchema(
                status="READY",
                objective_summary="执行表单操作",
                planned_steps=[TaskPlanStepSchema(step_no=1, goal="点击下一步")],
            ),
            expected_fields=(),
        )
        exec_task = asyncio.create_task(
            orch._run_execution_loop(
                _FakeSession(),  # type: ignore[arg-type]
                exec_state,
                actor_role="USER",
                actor_id="op1",
                authorization=None,
                now=None,
            )
        )
        t0 = time.perf_counter()
        while not started_evt.is_set():
            await asyncio.sleep(0.01)
            assert (time.perf_counter() - t0) < 3.0
        orch.request_manual_takeover("t_w28_exec_abort")
        exec_res = await asyncio.wait_for(exec_task, timeout=3.0)
        assert exec_res.status == "WAITING_HUMAN_TAKEOVER"
        assert exec_res.steps_used == 0

    asyncio.run(_run())


def test_w28_05_cancel_task_aborts_in_flight_llm_without_failed_audit_or_notification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import httpx
    from openai import APIConnectionError, APIStatusError, APITimeoutError

    started_evt = threading.Event()
    closed_count = {"n": 0}

    class _BlockingOpenAI:
        def __init__(self, **_kwargs: Any) -> None:
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))
            self._unblock = threading.Event()

        def close(self) -> None:
            closed_count["n"] += 1
            self._unblock.set()

        def _create(self, **_kwargs: Any) -> Any:
            started_evt.set()
            self._unblock.wait(timeout=10.0)
            raise httpx.ReadError("aborted by cancel_task")

    monkeypatch.setitem(
        sys.modules,
        "openai",
        SimpleNamespace(
            OpenAI=_BlockingOpenAI,
            APIConnectionError=APIConnectionError,
            APITimeoutError=APITimeoutError,
            APIStatusError=APIStatusError,
        ),
    )

    gw = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}))
    app = _create_app(tmp_path, llm_gateway=gw)
    ctx = app.state.backend_ctx
    op_pw = _pw("Cancel")
    ctx.auth_store.ensure_tenant("t_w28_cancel", name="取消中断租户")
    u1 = ctx.auth_store.create_user(
        tenant_id="t_w28_cancel",
        username="op1",
        password=op_pw,
        role="USER",
        display_name="op1",
    )
    auth_u1 = AuthenticatedUser(
        user_id=u1.user_id,
        username="op1",
        tenant_id="t_w28_cancel",
        role="USER",
        display_name="op1",
        jti="j_w28",
    )

    snap0 = AXSnapshot(
        url="http://127.0.0.1:18900/portal",
        title="Portal",
        viewport_width=1280,
        viewport_height=800,
        nodes=(AXNode(element_id=1, role="button", name="提交", tag_name="button"),),
        compact_text='[1] button "提交"',
        dom_hash="h_cancel",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=1,
    )

    class _FakeSess:
        def __init__(self, tid: str) -> None:
            self.session_id = f"sess_{tid}"
            self.task_id = tid
            self.profile_id = "builtin_range"
            self.current_url = "http://127.0.0.1:18900/portal"
            self.page = SimpleNamespace(url=self.current_url)
            self.alive = True

        def is_alive(self) -> bool:
            return self.alive

        def touch(self) -> None:
            return None

        async def goto(self, url: str) -> None:
            self.current_url = url

    async def _run() -> None:
        mgr = ctx.task_manager
        orig_extract = ctx.executor.axtree_extractor.extract
        orig_resume_tk = ctx.executor.resume_after_human_takeover

        async def _fake_extract(_page: Any) -> AXSnapshot:
            return snap0

        async def _fake_resume_tk(_sess: Any, _pkt: Any) -> AXSnapshot:
            return snap0

        async def _fake_acquire(tid: str, _pid: str) -> Any:
            return _FakeSess(tid)

        async def _fake_release(tid: str, *, cleanup_state: bool = False) -> None:
            with mgr._lock:
                sess = mgr._sessions_by_task.pop(tid, None)
                if sess is not None:
                    sess.alive = False
                if cleanup_state:
                    mgr._run_states_by_task.pop(tid, None)
                    mgr._bg_tasks.pop(tid, None)

        ctx.executor.axtree_extractor.extract = _fake_extract  # type: ignore[method-assign]
        ctx.executor.resume_after_human_takeover = _fake_resume_tk  # type: ignore[method-assign]
        ctx.browser_pool.acquire = _fake_acquire  # type: ignore[method-assign]
        mgr._release_task_session = _fake_release  # type: ignore[method-assign]

        def _assert_clean_cancelled(tid: str) -> None:
            row = ctx.state_store.get_task(tid)
            assert row is not None and row.status == "CANCELLED"
            entries = ctx.chain_store.list_entries(task_id=tid)
            for ent in entries:
                payload = json.loads(ent.payload_json or "{}")
                assert payload.get("reason") != "EXECUTION_FAILED", f"unexpected FAILED audit on {tid}: {payload}"
            evts = ctx.sse_bus.history_since(tid, tenant_id="t_w28_cancel")
            assert not any(e.event_type == "task_status" and e.data.get("status") == "FAILED" for e in evts)
            assert any(e.event_type == "task_status" and e.data.get("status") == "CANCELLED" for e in evts)
            notif_res = ctx.state_store.list_notifications(
                tenant_id="t_w28_cancel", user_id=u1.user_id, limit=50, offset=0
            )
            assert not any(
                n.related_id == tid and "失败" in n.title
                for n in notif_res["items"]
            )

        try:
            # 1) start_task 后台规划阻塞中被 cancel_task 秒级中断
            started_evt.clear()
            started = await mgr.start_task(
                user=auth_u1,
                instruction="启动后阻塞在规划模型",
                profile_id="builtin_range",
                start_url="http://127.0.0.1:18900/portal",
                wait_for_initial_pause=False,
            )
            t0 = time.perf_counter()
            while not started_evt.is_set():
                await asyncio.sleep(0.01)
                assert (time.perf_counter() - t0) < 3.0
            res_start = await asyncio.wait_for(
                mgr.cancel_task(user=auth_u1, task_id=started.task_id),
                timeout=3.0,
            )
            assert res_start.status == "CANCELLED"
            _assert_clean_cancelled(started.task_id)

            # 2) submit_clarification 后台重规划阻塞中被 cancel_task 秒级中断
            tid_clr = "task_w28_clr_cancel"
            ctx.state_store.create_task(
                task_id=tid_clr,
                tenant_id="t_w28_cancel",
                initiator_id=u1.user_id,
                initiator_role="USER",
                profile_id="builtin_range",
                credential_id=None,
                tier="balanced",
                instruction="澄清后阻塞",
            )
            ctx.state_store.update_task(tid_clr, status="NEEDS_CLARIFICATION")
            mgr._sessions_by_task[tid_clr] = _FakeSess(tid_clr)  # type: ignore[assignment]
            mgr._run_states_by_task[tid_clr] = AgentRunState(
                task_id=tid_clr,
                status="NEEDS_CLARIFICATION",
                tier="balanced",
                instruction="澄清后阻塞",
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
            )
            started_evt.clear()
            await mgr.submit_clarification(
                user=auth_u1,
                task_id=tid_clr,
                answers="补充信息",
                wait_for_completion=False,
            )
            t0 = time.perf_counter()
            while not started_evt.is_set():
                await asyncio.sleep(0.01)
                assert (time.perf_counter() - t0) < 3.0
            res_clr = await asyncio.wait_for(
                mgr.cancel_task(user=auth_u1, task_id=tid_clr),
                timeout=3.0,
            )
            assert res_clr.status == "CANCELLED"
            _assert_clean_cancelled(tid_clr)

            # 3) complete_takeover 后台执行阻塞中被 cancel_task 秒级中断
            tid_tk = "task_w28_tk_cancel"
            ctx.state_store.create_task(
                task_id=tid_tk,
                tenant_id="t_w28_cancel",
                initiator_id=u1.user_id,
                initiator_role="USER",
                profile_id="builtin_range",
                credential_id=None,
                tier="balanced",
                instruction="接管交回后阻塞",
            )
            ctx.state_store.update_task(tid_tk, status="WAITING_HUMAN_TAKEOVER")
            mgr._sessions_by_task[tid_tk] = _FakeSess(tid_tk)  # type: ignore[assignment]
            mgr._run_states_by_task[tid_tk] = AgentRunState(
                task_id=tid_tk,
                status="WAITING_HUMAN_TAKEOVER",
                tier="balanced",
                instruction="接管交回后阻塞",
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=TaskPlanSchema(
                    status="READY",
                    objective_summary="继续执行",
                    planned_steps=[TaskPlanStepSchema(step_no=1, goal="点击按钮")],
                ),
                expected_fields=(),
                pending_takeover_packet=SimpleNamespace(takeover_id="tk_1", manual_requested=True),  # type: ignore[arg-type]
            )
            started_evt.clear()
            await mgr.complete_takeover(
                user=auth_u1,
                task_id=tid_tk,
                wait_for_completion=False,
            )
            t0 = time.perf_counter()
            while not started_evt.is_set():
                await asyncio.sleep(0.01)
                assert (time.perf_counter() - t0) < 3.0
            res_tk = await asyncio.wait_for(
                mgr.cancel_task(user=auth_u1, task_id=tid_tk),
                timeout=3.0,
            )
            assert res_tk.status == "CANCELLED"
            _assert_clean_cancelled(tid_tk)
            assert closed_count["n"] >= 3
        finally:
            ctx.executor.axtree_extractor.extract = orig_extract  # type: ignore[method-assign]
            ctx.executor.resume_after_human_takeover = orig_resume_tk  # type: ignore[method-assign]

    asyncio.run(_run())


def test_w28_06_live_thinking_sse_target_bbox_audit_isolation_and_scroll_prompt() -> None:
    snap_ok = AXSnapshot(
        url="https://portal.example.com/survey",
        title="长问卷",
        viewport_width=1280,
        viewport_height=800,
        scroll_y=0,
        scroll_height=3200,
        nodes=(
            AXNode(
                element_id=1,
                role="radio",
                name="选项A",
                tag_name="input",
                bbox=BoundingBox(x=120, y=240, width=100, height=36),
            ),
            AXNode(
                element_id=2,
                role="button",
                name="极小节点",
                tag_name="button",
                bbox=BoundingBox(x=10, y=10, width=1, height=1),
            ),
            AXNode(
                element_id=3,
                role="button",
                name="视口外节点",
                tag_name="button",
                bbox=BoundingBox(x=100, y=1500, width=90, height=36),
            ),
            AXNode(
                element_id=4,
                role="button",
                name="失败按钮",
                tag_name="button",
                bbox=BoundingBox(x=300, y=300, width=80, height=32),
            ),
        ),
        compact_text='[1] radio "选项A"\n[2] button "极小节点"\n[3] button "视口外节点"\n[4] button "失败按钮"',
        dom_hash="h_w28_06",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=4,
    )

    class _Extractor:
        async def extract(self, _page: Any) -> AXSnapshot:
            return snap_ok

    exec_outcomes = [
        # Step 1: 合法节点成功 -> 应带 target_bbox
        ExecutionResult(
            status="SUCCESS",
            action="click",
            action_level="L2",
            phase_before="BUSINESS",
            phase_after="BUSINESS",
            url_before=snap_ok.url,
            url_after=snap_ok.url,
            dom_hash_before="h_w28_06",
            dom_hash_after="h_w28_06_1",
            dom_changed=True,
            snapshot_after=snap_ok,
        ),
        # Step 2: 1x1 极小节点成功 -> 不带 target_bbox
        ExecutionResult(
            status="SUCCESS",
            action="click",
            action_level="L2",
            phase_before="BUSINESS",
            phase_after="BUSINESS",
            url_before=snap_ok.url,
            url_after=snap_ok.url,
            dom_hash_before="h_w28_06_1",
            dom_hash_after="h_w28_06_2",
            dom_changed=True,
            snapshot_after=snap_ok,
        ),
        # Step 3: 视口外节点成功 -> 不带 target_bbox
        ExecutionResult(
            status="SUCCESS",
            action="click",
            action_level="L2",
            phase_before="BUSINESS",
            phase_after="BUSINESS",
            url_before=snap_ok.url,
            url_after=snap_ok.url,
            dom_hash_before="h_w28_06_2",
            dom_hash_after="h_w28_06_3",
            dom_changed=True,
            snapshot_after=snap_ok,
        ),
        # Step 4: 执行失败 -> 不带 target_bbox
        ExecutionResult(
            status="FAILED",
            action="click",
            action_level="L2",
            phase_before="BUSINESS",
            phase_after="BUSINESS",
            url_before=snap_ok.url,
            url_after=snap_ok.url,
            dom_hash_before="h_w28_06_3",
            dom_hash_after="h_w28_06_3",
            dom_changed=False,
            error_message="点击超时",
            snapshot_after=snap_ok,
        ),
    ]

    class _Executor:
        def __init__(self) -> None:
            self.axtree_extractor = _Extractor()
            self.som_renderer = None
            self.vault = None

        def get_session_phase(self, _sid: str) -> str:
            return "BUSINESS"

        async def execute_action(self, _sess: Any, _action: BrowserAction, **_kwargs: Any) -> ExecutionResult:
            return exec_outcomes.pop(0)

    class _FakeSession:
        session_id = "s_w28_06"
        task_id = "t_w28_06"
        profile_id = "p_w28_06"
        current_url = snap_ok.url
        page = SimpleNamespace(url=snap_ok.url)

    llm_outputs = [
        # 1) 规划
        json.dumps(
            {
                "status": "READY",
                "objective_summary": "完成长问卷选择",
                "planned_steps": [{"step_no": 1, "goal": "勾选并完成"}],
            }
        ),
        # 2) Step 1..3 批量执行
        json.dumps(
            {
                "decision": "ACT",
                "thought": "依次点击 1/2/3",
                "batch_actions": [
                    {"action": "click", "target_id": 1},
                    {"action": "click", "target_id": 2},
                    {"action": "click", "target_id": 3},
                ],
            }
        ),
        # 3) Step 4 失败
        json.dumps(
            {
                "decision": "ACT",
                "thought": "点击 4",
                "action": "click",
                "target_id": 4,
            }
        ),
        # 4) 完成
        json.dumps(
            {
                "decision": "COMPLETE",
                "thought": "全部结束",
                "reason": "已完成",
            }
        ),
    ]
    seen_sys_prompts: list[str] = []
    call_idx = 0

    def _transport(_route: Any, msgs: list[dict[str, Any]], _temp: Any, _to: Any) -> dict[str, Any]:
        nonlocal call_idx
        if msgs and isinstance(msgs[0].get("content"), str):
            seen_sys_prompts.append(msgs[0]["content"])
        content = llm_outputs[min(call_idx, len(llm_outputs) - 1)]
        call_idx += 1
        return {"content": content, "prompt_tokens": 30, "vision_tokens": 0, "completion_tokens": 12}

    sse_events: list[dict[str, Any]] = []
    audit_events: list[dict[str, Any]] = []

    gw = LLMGateway(transport=_transport)
    orch = AgentOrchestrator(llm_gateway=gw, action_executor=_Executor())  # type: ignore[arg-type]
    out = asyncio.run(
        orch.run_task(
            _FakeSession(),  # type: ignore[arg-type]
            instruction="填写长问卷",
            task_id="t_w28_06",
            on_event=sse_events.append,
            on_audit=audit_events.append,
        )
    )
    assert out.status == "COMPLETED"

    # 1) llm_thinking 仅走 SSE，严禁写入审计链
    thinking_evts = [e for e in sse_events if e["event_type"] == "llm_thinking"]
    assert len(thinking_evts) == 4
    assert thinking_evts[0]["stage"] == "planning" and thinking_evts[0]["step_no"] == 0
    assert thinking_evts[1]["stage"] == "deciding" and thinking_evts[1]["channel"] == "text"
    assert not any(e["event_type"] == "llm_thinking" for e in audit_events)

    # 2) step_trace target_bbox 仅对成功且合法视口内正面积节点进入 SSE，绝不写入审计链
    sse_traces = [e for e in sse_events if e["event_type"] == "step_trace"]
    audit_traces = [e for e in audit_events if e["event_type"] == "step_trace"]
    assert len(sse_traces) == 5
    assert len(audit_traces) == 5
    assert all("target_bbox" not in a for a in audit_traces)
    assert all("viewport_width" not in a for a in audit_traces)

    # trace[0]: target_id=1 SUCCESS -> 携带 target_bbox + viewport
    assert sse_traces[0]["target_bbox"] == {"x": 120, "y": 240, "width": 100, "height": 36}
    assert sse_traces[0]["viewport_width"] == 1280
    assert sse_traces[0]["viewport_height"] == 800
    # trace[1]: target_id=2 (1x1) -> 不携带
    assert "target_bbox" not in sse_traces[1]
    # trace[2]: target_id=3 (视口外 y=1500) -> 不携带
    assert "target_bbox" not in sse_traces[2]
    # trace[3]: target_id=4 (FAILED) -> 不携带
    assert "target_bbox" not in sse_traces[3]
    # trace[4]: COMPLETE (action=None) -> 不携带
    assert "target_bbox" not in sse_traces[4]

    # 3) 长表单大步长滚屏提示已写入执行提示词，且 Schema scroll_dy 默认保持 400
    assert any("600～720" in p for p in seen_sys_prompts)
    assert NextActionDecisionSchema(decision="COMPLETE", thought="ok").scroll_dy == 400
    assert BatchSubActionSchema(action="scroll").scroll_dy == 400
