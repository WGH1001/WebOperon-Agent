# -*- coding: utf-8 -*-
"""W21 · 异步下发消 504、Token/费用预算与消费落盘、Plan-A、探活留空及 TUN Fake-IP 全量验收测试。"""
from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import socket
import sqlite3
import threading
from typing import Any

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import inspect, text

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.models import TenantModelConfigUpdateRequest, UserModelConfigUpdateRequest
from backend.state_store import BackendStateStore, TenantAuditGateway
from backend.task_manager import TaskConflictError, resolve_effective_model_snapshot
from core.action_executor import ActionExecutor
from core.audit_models import AuditEventKind
from core.browser_pool import AsyncBrowserPool, BrowserPoolExhaustedError, BrowserSession
from core.credential_vault import CredentialVault
from core.domain_allowlist import (
    AllowlistDecision,
    DomainAllowlistGuard,
    DomainNotAllowedError,
    DomainViolationAlert,
)
from core.executor_models import (
    BrowserAction,
    FieldComparison,
    GateDecision,
    L3ApprovalPacket,
    ReconciliationReport,
)
from core.llm_gateway import (
    CustomBaseUrlValidationError,
    LLMGateway,
    TenantLLMContext,
    validate_custom_base_url,
)
from core.perception_models import AXNode, AXSnapshot, BoundingBox, VLMTriggerDecision, VisionFrame
from core.planner_models import AgentRunState
from core.safety_gate import ApprovalAuthority, SafetyGate, SafetyPolicyStore
from core.settings import AppSettings
from core.task_planner import AgentOrchestrator
from core.tier_controller import TierCircuitBreaker, TierPolicyStore


def _make_settings(tmp_path: Path, **extra_env: str) -> AppSettings:
    env = {
        "MODEL_ENV": "demo",
        "BROWSER_POOL_MAX_SESSIONS": "2",
        "BROWSER_HEADLESS": "1",
        "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
        "AUDIT_DB_PATH": str(tmp_path / "audit" / "audit.db"),
        "VAULT_DB_PATH": str(tmp_path / "vault" / "vault.db"),
        "BACKEND_DB_PATH": str(tmp_path / "backend" / "backend.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
        "SUSPENDED_TASK_MAX_HOLD_SEC": "60",
        "MODEL_PROBE_RATE_LIMIT_PER_MIN": "30",
        "MODEL_PROBE_TIMEOUT_SEC": "2.0",
        **extra_env,
    }
    return AppSettings.from_env(env)


def _rand_pw() -> str:
    return f"Pw-{secrets.token_urlsafe(12)}"


def _rand_key() -> str:
    return f"sk-{secrets.token_urlsafe(16)}"


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _patch_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    real_getaddrinfo = socket.getaddrinfo

    def _fake_getaddrinfo(
        host: object,
        port: object,
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> Any:
        host_l = str(host or "").strip().lower()
        eff_port = int(port or 443)  # type: ignore[arg-type]
        if host_l == "fakeip.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.0.191", eff_port))]
        if host_l == "fakeip-v6mapped.example.com":
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:198.18.0.191", eff_port, 0, 0))]
        if host_l.endswith(".example.com"):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", eff_port))]
        return real_getaddrinfo(host, port, family, type, proto, flags)  # type: ignore[arg-type]

    monkeypatch.setattr("core.llm_gateway.socket.getaddrinfo", _fake_getaddrinfo)


class _StubPage:
    def __init__(self, url: str = "http://127.0.0.1:18900/portal") -> None:
        self.url = url

    async def screenshot(self, **_kwargs: Any) -> bytes:
        from PIL import Image
        import io

        im = Image.new("RGB", (320, 200), (240, 245, 250))
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        return buf.getvalue()


class _StubSession:
    def __init__(
        self,
        task_id: str,
        profile_id: str,
        page_url: str = "http://127.0.0.1:18900/portal",
        *,
        goto_error: Exception | None = None,
    ) -> None:
        self.session_id = f"sess_{task_id}"
        self.task_id = task_id
        self.profile_id = profile_id
        self.current_url = page_url
        self.page = _StubPage(page_url)
        self._alive = True
        self._goto_error = goto_error

    def is_alive(self) -> bool:
        return self._alive

    def touch(self) -> None:
        pass

    async def goto(self, url: str) -> None:
        if self._goto_error is not None:
            raise self._goto_error
        self.current_url = url
        self.page.url = url


class _StubBrowserPool(AsyncBrowserPool):
    def __init__(self, settings: AppSettings, allowlist_guard: DomainAllowlistGuard) -> None:
        super().__init__(settings, allowlist_guard)
        self.stub_sessions: dict[str, _StubSession] = {}
        self.acquire_error: Exception | None = None
        self.goto_error: Exception | None = None
        self.acquire_started_evt: asyncio.Event | None = None
        self.acquire_release_evt: asyncio.Event | None = None
        self.released_ids: list[str] = []

    async def acquire(self, task_id: str, profile_id: str) -> BrowserSession:  # type: ignore[override]
        self.allowlist_guard.get_profile(profile_id)
        if self.acquire_started_evt is not None:
            self.acquire_started_evt.set()
        if self.acquire_release_evt is not None:
            await self.acquire_release_evt.wait()
        if self.acquire_error is not None:
            raise self.acquire_error
        sess = _StubSession(task_id, profile_id, goto_error=self.goto_error)
        self.stub_sessions[sess.session_id] = sess
        return sess  # type: ignore[return-value]

    async def release(self, session_id: str) -> None:
        self.released_ids.append(session_id)
        sess = self.stub_sessions.pop(session_id, None)
        if sess is not None:
            sess._alive = False

    def pool_status(self) -> dict[str, Any]:
        return {
            "max_sessions": self.settings.browser_pool_max_sessions,
            "active_sessions": len(self.stub_sessions),
        }


class _StubAXExtractor:
    def __init__(self, *, captcha: bool = False) -> None:
        self.captcha = captcha

    async def extract(self, page: Any) -> AXSnapshot:
        nodes = (
            AXNode(
                element_id=1,
                role="textbox",
                name="单位名称",
                tag_name="input",
                bbox=BoundingBox(10, 10, 120, 32),
            ),
            AXNode(
                element_id=2,
                role="button",
                name="查询",
                tag_name="button",
                bbox=BoundingBox(140, 10, 80, 32),
            ),
        )
        return AXSnapshot(
            url=page.url,
            title="Stub Portal",
            viewport_width=1280,
            viewport_height=800,
            nodes=nodes,
            compact_text="[1] textbox 单位名称\n[2] button 查询",
            dom_hash="h_w21_stub_1",
            semantic_vacuum_ids=(),
            has_canvas=False,
            has_captcha_challenge=self.captcha,
            captcha_element_ids=(2,) if self.captcha else (),
            frame_count=1,
            cdp_node_count=2,
        )


def _make_llm_transport(*, clarify_once: bool = False, step_prompt_tokens: int = 200, step_completion_tokens: int = 50):
    clarify_flag = {"done": False}

    def _transport(route: Any, messages: list[dict[str, Any]], _temp: Any, _timeout: Any) -> dict[str, Any]:
        sys_txt = str(messages[0].get("content") or "")
        if "LLM-First 任务规划器" in sys_txt:
            user_obj = json.loads(str(messages[1].get("content") or "{}"))
            if clarify_once and (not user_obj.get("clarification_answers")) and not clarify_flag["done"]:
                clarify_flag["done"] = True
                return {
                    "content": json.dumps(
                        {
                            "status": "NEEDS_CLARIFICATION",
                            "objective_summary": "缺少参数",
                            "missing_info_questions": ["请补充项目名称"],
                            "amount_columns": [],
                            "quantity_columns": [],
                            "planned_steps": [],
                            "expected_fields": [],
                        },
                        ensure_ascii=False,
                    ),
                    "prompt_tokens": 100,
                    "vision_tokens": 0,
                    "completion_tokens": 25,
                }
            return {
                "content": json.dumps(
                    {
                        "status": "READY",
                        "objective_summary": "完成填报",
                        "missing_info_questions": [],
                        "amount_columns": [],
                        "quantity_columns": [],
                        "planned_steps": [
                            {
                                "step_no": 1,
                                "goal": "核验结束",
                                "expected_phase": "BUSINESS",
                                "target_field_keys": [],
                            }
                        ],
                        "expected_fields": [],
                    },
                    ensure_ascii=False,
                ),
                "prompt_tokens": 110,
                "vision_tokens": 0,
                "completion_tokens": 30,
            }
        return {
            "content": json.dumps(
                {
                    "decision": "COMPLETE",
                    "thought": "已完成全部任务",
                    "action": None,
                    "target_id": None,
                    "value": "",
                    "option_label": "",
                    "file_path": "",
                    "scroll_dx": 0,
                    "scroll_dy": 0,
                    "tab_index": None,
                    "target_field_key": "",
                    "reason": "ok",
                },
                ensure_ascii=False,
            ),
            "prompt_tokens": step_prompt_tokens,
            "vision_tokens": 0,
            "completion_tokens": step_completion_tokens,
        }

    return _transport


def _build_app(
    tmp_path: Path,
    *,
    settings: AppSettings | None = None,
    transport: Any = None,
    captcha: bool = False,
):
    cfg = settings or _make_settings(tmp_path)
    master_key = CredentialVault.generate_master_key()
    vault = CredentialVault(cfg.vault_db_path, master_key=master_key, settings=cfg)
    authority = ApprovalAuthority("w21-hmac-secret-at-least-32-bytes!!")
    safety = SafetyGate(SafetyPolicyStore(cfg.safety_policy_path))
    ax_ext = _StubAXExtractor(captcha=captcha)
    executor = ActionExecutor(
        approval_authority=authority,
        safety_gate=safety,
        vault=vault,
        axtree_extractor=ax_ext,  # type: ignore[arg-type]
    )
    gw = LLMGateway(settings=cfg, transport=transport or _make_llm_transport())
    orch = AgentOrchestrator(
        llm_gateway=gw,
        action_executor=executor,
        default_tier=cfg.default_tier,
    )
    guard = DomainAllowlistGuard()
    pool = _StubBrowserPool(cfg, guard)
    app = create_backend_app(
        settings=cfg,
        jwt_secret="w21-jwt-secret-at-least-32-bytes!!",
        approval_hmac_secret="w21-hmac-secret-at-least-32-bytes!!",
        vault_master_key=master_key,
        llm_gateway=gw,
        allowlist_guard=guard,
        browser_pool=pool,
        vault=vault,
        executor=executor,
        orchestrator=orch,
        start_background_reaper=False,
    )
    return app, pool


def _seed_tenant_users(app: Any, tenant_id: str = "tenant_a") -> dict[str, tuple[str, str, Any]]:
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant(tenant_id, name=f"租户-{tenant_id}")
    out: dict[str, tuple[str, str, Any]] = {}
    for key, role, uname in (
        ("ADMIN", "ADMIN", f"admin_{tenant_id}"),
        ("USER", "USER", f"op1_{tenant_id}"),
        ("USER2", "USER", f"op2_{tenant_id}"),
    ):
        pw = _rand_pw()
        u = ctx.auth_store.create_user(
            tenant_id=tenant_id,
            username=uname,
            password=pw,
            role=role,
        )
        out[key] = (uname, pw, u)
    return out


# ==============================================================================
# 1. 异步下发、排队取消零泄漏、同步前置拒收清临时目录、_runner() 同步/异步异常传播
# ==============================================================================


def test_w21_01_async_launch_returns_queued_immediately_and_finishes(tmp_path: Path) -> None:
    app, pool = _build_app(tmp_path)
    users = _seed_tenant_users(app)
    pool.acquire_started_evt = asyncio.Event()
    pool.acquire_release_evt = asyncio.Event()

    async def _run() -> None:
        mgr = app.state.backend_ctx.task_manager
        _, _, op_user_row = users["USER"]
        from backend.auth_store import AuthenticatedUser

        auth_u = AuthenticatedUser(
            user_id=op_user_row.user_id,
            username=op_user_row.username,
            tenant_id=op_user_row.tenant_id,
            role="USER",
            jti="jti_w21",
            display_name=op_user_row.display_name,
        )
        summary = await mgr.start_task(
            user=auth_u,
            instruction="测试异步入队立即返回",
            profile_id="builtin_range",
            start_url="http://127.0.0.1:18900/portal",
            wait_for_initial_pause=False,
        )
        assert summary.status == "QUEUED"
        assert summary.task_id in mgr._bg_tasks

        await pool.acquire_started_evt.wait()
        still_queued = mgr.state_store.get_task(summary.task_id)
        assert still_queued is not None
        assert still_queued.status == "QUEUED"

        pool.acquire_release_evt.set()
        bg = mgr._bg_tasks.get(summary.task_id)
        if bg is not None:
            res = await bg
            assert res.status == "COMPLETED"

        final_row = mgr.state_store.get_task(summary.task_id)
        assert final_row is not None
        assert final_row.status == "COMPLETED"
        assert final_row.total_tokens == 110 + 30 + 200 + 50
        assert summary.task_id not in mgr._bg_tasks
        assert pool.pool_status()["active_sessions"] == 0

    asyncio.run(_run())


def test_w21_02_async_http_post_default_and_cancel_while_queued_no_leak(tmp_path: Path) -> None:
    app, pool = _build_app(tmp_path)
    users = _seed_tenant_users(app)

    async def _slow_case() -> None:
        mgr = app.state.backend_ctx.task_manager
        _, _, op_user_row = users["USER"]
        from backend.auth_store import AuthenticatedUser

        auth_u = AuthenticatedUser(
            user_id=op_user_row.user_id,
            username=op_user_row.username,
            tenant_id=op_user_row.tenant_id,
            role="USER",
            jti="jti_w21",
            display_name=op_user_row.display_name,
        )

        # Case A: Cancel while blocked inside browser_pool.acquire
        pool.acquire_started_evt = asyncio.Event()
        pool.acquire_release_evt = asyncio.Event()
        queued = await mgr.start_task(
            user=auth_u,
            instruction="排队阻塞时取消",
            profile_id="builtin_range",
            start_url="http://127.0.0.1:18900/portal",
            wait_for_initial_pause=False,
        )
        await pool.acquire_started_evt.wait()
        cancelled = await mgr.cancel_task(user=auth_u, task_id=queued.task_id)
        assert cancelled.status == "CANCELLED"
        assert queued.task_id not in mgr._bg_tasks
        assert queued.task_id not in mgr._sessions_by_task
        assert pool.pool_status()["active_sessions"] == 0

        # Case B: Cancel race right after acquire returns a session while blocked waiting task lock
        pool.acquire_started_evt = None
        pool.acquire_release_evt = None
        orig_acquire = pool.acquire
        race_evt = asyncio.Event()

        async def _racing_acquire(tid: str, pid: str) -> Any:
            s = await orig_acquire(tid, pid)
            race_evt.set()
            return s

        pool.acquire = _racing_acquire  # type: ignore[method-assign]
        t2 = await mgr.start_task(
            user=auth_u,
            instruction="acquire 后锁竞争取消防泄漏",
            profile_id="builtin_range",
            start_url="http://127.0.0.1:18900/portal",
            wait_for_initial_pause=False,
        )
        # Hold task lock until acquire returns, then release lock and immediately cancel_task
        async with mgr.get_task_lock(t2.task_id):
            await race_evt.wait()
            bg_ref = mgr._bg_tasks.get(t2.task_id)
            assert bg_ref is not None
        # Cancel immediately; regardless of whether lock or goto ran first, session must not leak
        res2 = await mgr.cancel_task(user=auth_u, task_id=t2.task_id)
        assert res2.status in ("CANCELLED", "COMPLETED")
        assert t2.task_id not in mgr._bg_tasks
        assert t2.task_id not in mgr._sessions_by_task
        assert pool.pool_status()["active_sessions"] == 0

    asyncio.run(_slow_case())

    # HTTP route wait_for_initial_pause=false returns 201 quickly
    with TestClient(app) as client:
        tok = _login(client, "tenant_a", users["USER"][0], users["USER"][1])
        r = client.post(
            "/api/v1/tasks",
            headers=_hdr(tok),
            data={
                "instruction": "HTTP 异步创建测试",
                "profile_id": "builtin_range",
                "start_url": "http://127.0.0.1:18900/portal",
                "tier": "balanced",
                "wait_for_initial_pause": "false",
            },
        )
        assert r.status_code == 201, r.text
        assert r.json()["task"]["status"] in ("QUEUED", "RUNNING", "COMPLETED")


def test_w21_03_pause_states_clear_bg_tasks_and_sync_prechecks_clean_uploads(tmp_path: Path) -> None:
    # A. Pause states clear _bg_tasks while keeping active session alive when appropriate
    async def _run_pause_checks() -> None:
        # 1) NEEDS_CLARIFICATION
        app1, pool1 = _build_app(tmp_path / "clarify", transport=_make_llm_transport(clarify_once=True))
        u1 = _seed_tenant_users(app1)["USER"][2]
        from backend.auth_store import AuthenticatedUser

        au1 = AuthenticatedUser(
            user_id=u1.user_id,
            username=u1.username,
            tenant_id=u1.tenant_id,
            role="USER",
            jti="jti_w21",
            display_name=u1.display_name,
        )
        mgr1 = app1.state.backend_ctx.task_manager
        t_c = await mgr1.start_task(
            user=au1,
            instruction="缺少必填信息需澄清",
            profile_id="builtin_range",
            start_url="http://127.0.0.1:18900/portal",
            wait_for_initial_pause=False,
        )
        bg1 = mgr1._bg_tasks.get(t_c.task_id)
        if bg1 is not None:
            out1 = await bg1
            assert out1.status == "NEEDS_CLARIFICATION"
        assert t_c.task_id not in mgr1._bg_tasks
        assert pool1.pool_status()["active_sessions"] == 1

        # 2) WAITING_HUMAN_TAKEOVER
        app2, pool2 = _build_app(tmp_path / "takeover", captcha=True)
        u2 = _seed_tenant_users(app2)["USER"][2]
        au2 = AuthenticatedUser(
            user_id=u2.user_id,
            username=u2.username,
            tenant_id=u2.tenant_id,
            role="USER",
            jti="jti_w21",
            display_name=u2.display_name,
        )
        mgr2 = app2.state.backend_ctx.task_manager

        async def _fake_run_takeover(*_args: Any, **kwargs: Any) -> AgentRunState:
            return AgentRunState(
                task_id=kwargs["task_id"],
                status="WAITING_HUMAN_TAKEOVER",
                tier=kwargs.get("tier", "balanced"),
                instruction=kwargs.get("instruction", "takeover"),
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                tenant_id=kwargs.get("tenant_id", "tenant_a"),
                steps_used=1,
                total_prompt_tokens=150,
                total_vision_tokens=0,
                total_completion_tokens=40,
            )

        mgr2.orchestrator.run_task = _fake_run_takeover  # type: ignore[method-assign]
        t_t = await mgr2.start_task(
            user=au2,
            instruction="遇到验证码需人工接管",
            profile_id="builtin_range",
            start_url="http://127.0.0.1:18900/portal",
            wait_for_initial_pause=False,
        )
        bg2 = mgr2._bg_tasks.get(t_t.task_id)
        if bg2 is not None:
            out2 = await bg2
            assert out2.status == "WAITING_HUMAN_TAKEOVER"
            assert out2.total_tokens == 190
        assert t_t.task_id not in mgr2._bg_tasks
        assert pool2.pool_status()["active_sessions"] == 1

        # 3) PENDING_HUMAN_APPROVAL (stub run_task returning L3 packet)
        app3, pool3 = _build_app(tmp_path / "l3")
        u3 = _seed_tenant_users(app3)["USER"][2]
        au3 = AuthenticatedUser(
            user_id=u3.user_id,
            username=u3.username,
            tenant_id=u3.tenant_id,
            role="USER",
            jti="jti_w21",
            display_name=u3.display_name,
        )
        mgr3 = app3.state.backend_ctx.task_manager

        async def _fake_run_l3(*args: Any, **kwargs: Any) -> AgentRunState:
            authority = mgr3.executor.approval_authority
            action = BrowserAction(action="click", target_id=2, selector_hint="button")
            prof_id = kwargs.get("profile_id") or (getattr(args[0], "profile_id", "builtin_range") if args else "builtin_range")
            ch = authority.issue_challenge(
                task_id=kwargs["task_id"],
                profile_id=prof_id,
                initiator_id=kwargs["actor_id"],
                initiator_role=kwargs["actor_role"],
                action=action,
                target_element_id=2,
                target_label="确认提交",
                page_url="http://127.0.0.1:18900/portal",
                dom_hash="h_w21_l3",
                reconciliation_digest="sha_w21",
            )
            pkt = L3ApprovalPacket(
                challenge=ch,
                gate_decision=GateDecision(
                    level="L3",
                    requires_approval=True,
                    requires_takeover=False,
                    matched_rules=("IRREVERSIBLE_SUBMIT",),
                    target_element_id=2,
                    target_label="确认提交",
                    phase="BUSINESS",
                    reason="IRREVERSIBLE_SUBMIT",
                ),
                reconciliation=ReconciliationReport(
                    checked_at_iso=datetime.now(UTC).isoformat(),
                    all_matched=True,
                    comparisons=(
                        FieldComparison("amount", "金额", "decimal", "100.00", "100.00", True, Decimal("0.00")),
                    ),
                    mismatched_fields=(),
                    total_diff_yuan=Decimal("0.00"),
                    readback_digest="sha_w21",
                ),
                roi_frame=VisionFrame(
                    mode="roi",
                    clean_png_bytes=b"fake_clean_png",
                    som_png_bytes=b"fake_png",
                    source_size=(1280, 800),
                    output_size=(300, 200),
                    crop_box=BoundingBox(0, 0, 300, 200),
                    visible_element_ids=(2,),
                    pixel_reduction_ratio=Decimal("0.25"),
                ),
                pending_action=action,
            )
            return AgentRunState(
                task_id=kwargs["task_id"],
                status="PENDING_HUMAN_APPROVAL",
                tier=kwargs.get("tier", "balanced"),
                instruction=kwargs.get("instruction", "l3"),
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                tenant_id=kwargs.get("tenant_id", "tenant_a"),
                steps_used=2,
                total_prompt_tokens=300,
                total_vision_tokens=100,
                total_completion_tokens=50,
                pending_l3_packet=pkt,
            )

        mgr3.orchestrator.run_task = _fake_run_l3  # type: ignore[method-assign]
        t_l = await mgr3.start_task(
            user=au3,
            instruction="触发高危动作审批暂停",
            profile_id="builtin_range",
            start_url="http://127.0.0.1:18900/portal",
            wait_for_initial_pause=False,
        )
        bg3 = mgr3._bg_tasks.get(t_l.task_id)
        if bg3 is not None:
            out3 = await bg3
            assert out3.status == "PENDING_HUMAN_APPROVAL"
            assert out3.total_tokens == 450
        assert t_l.task_id not in mgr3._bg_tasks
        assert pool3.pool_status()["active_sessions"] == 1

    asyncio.run(_run_pause_checks())

    # B. Sync prechecks (403 DomainNotAllowedError, 422 VISION_BYOK_REQUIRED) reject synchronously & clean upload_root
    cfg = _make_settings(tmp_path / "sync_err")
    app4, _ = _build_app(tmp_path / "sync_err", settings=cfg)
    users4 = _seed_tenant_users(app4)
    with TestClient(app4) as client:
        op_tok = _login(client, "tenant_a", users4["USER"][0], users4["USER"][1])
        adm_tok = _login(client, "tenant_a", users4["ADMIN"][0], users4["ADMIN"][1])

        r_bad_url = client.post(
            "/api/v1/tasks",
            headers=_hdr(op_tok),
            data={
                "instruction": "访问禁止域名",
                "profile_id": "builtin_range",
                "start_url": "https://evil.invalid/steal",
                "wait_for_initial_pause": "false",
            },
            files=[("files", ("att.txt", b"hello", "text/plain"))],
        )
        assert r_bad_url.status_code == 403
        assert not list(Path(cfg.upload_dir).rglob("att.txt"))

        app4.state.backend_ctx.auth_store.upsert_tenant_model_config(
            tenant_id="tenant_a",
            enabled=True,
            model_source="CATALOG",
            require_byok_vision=True,
            updated_by=users4["ADMIN"][2].user_id,
        )
        r_byok_vis = client.post(
            "/api/v1/tasks",
            headers=_hdr(op_tok),
            data={
                "instruction": "缺少 BYOK 视觉配置",
                "profile_id": "builtin_range",
                "start_url": "http://127.0.0.1:18900/portal",
                "wait_for_initial_pause": "false",
            },
            files=[("files", ("att2.txt", b"hello2", "text/plain"))],
        )
        assert r_byok_vis.status_code == 422
        assert not list(Path(cfg.upload_dir).rglob("att2.txt"))


def test_w21_04_runner_sync_vs_async_exception_propagation(tmp_path: Path) -> None:
    async def _run() -> None:
        from backend.auth_store import AuthenticatedUser

        # 1) BrowserPoolExhaustedError: sync raises verbatim; async swallows after persist/audit/SSE
        app1, pool1 = _build_app(tmp_path / "pool_err")
        u1 = _seed_tenant_users(app1)["USER"][2]
        au1 = AuthenticatedUser(
            user_id=u1.user_id,
            username=u1.username,
            tenant_id=u1.tenant_id,
            role="USER",
            jti="jti_w21",
            display_name=u1.display_name,
        )
        mgr1 = app1.state.backend_ctx.task_manager
        pool1.acquire_error = BrowserPoolExhaustedError("浏览器并发槽位已满")

        with pytest.raises(BrowserPoolExhaustedError):
            await mgr1.start_task(
                user=au1,
                instruction="同步爆池测试",
                profile_id="builtin_range",
                start_url="http://127.0.0.1:18900/portal",
                wait_for_initial_pause=True,
            )

        res_async_pool = await mgr1.start_task(
            user=au1,
            instruction="异步爆池测试",
            profile_id="builtin_range",
            start_url="http://127.0.0.1:18900/portal",
            wait_for_initial_pause=False,
        )
        bg1 = mgr1._bg_tasks.get(res_async_pool.task_id)
        assert bg1 is not None
        out_pool = await bg1  # must not raise
        assert out_pool.status == "FAILED"
        assert res_async_pool.task_id not in mgr1._bg_tasks
        assert pool1.pool_status()["active_sessions"] == 0
        sse_evts = mgr1.sse_bus.history_since(res_async_pool.task_id, last_event_id=0, tenant_id=u1.tenant_id)
        assert any(e.event_type == "task_failed" for e in sse_evts)
        assert any(e.event_type == "task_status" and e.data.get("status") == "FAILED" for e in sse_evts)

        # 2) DomainNotAllowedError on session.goto (e.g. redirect out of allowlist):
        app2, pool2 = _build_app(tmp_path / "dom_err")
        u2 = _seed_tenant_users(app2)["USER"][2]
        au2 = AuthenticatedUser(
            user_id=u2.user_id,
            username=u2.username,
            tenant_id=u2.tenant_id,
            role="USER",
            jti="jti_w21",
            display_name=u2.display_name,
        )
        mgr2 = app2.state.backend_ctx.task_manager
        pool2.goto_error = DomainNotAllowedError(
            AllowlistDecision(
                allowed=False,
                url="https://evil.invalid/steal",
                normalized_host="evil.invalid",
                port=443,
                profile_id="builtin_range",
                track="automated_range",
                authorization_id="AUTH-TEST",
                matched_scope="none",
                reason="OUT_OF_ALLOWLIST",
            ),
            DomainViolationAlert(
                timestamp_iso=datetime.now(UTC).isoformat(),
                profile_id="builtin_range",
                authorization_id="AUTH-TEST",
                url="https://evil.invalid/steal",
                context="navigation",
                reason="OUT_OF_ALLOWLIST",
            ),
        )

        with pytest.raises(DomainNotAllowedError):
            await mgr2.start_task(
                user=au2,
                instruction="同步首跳超域测试",
                profile_id="builtin_range",
                start_url="http://127.0.0.1:18900/portal",
                wait_for_initial_pause=True,
            )

        res_async_dom = await mgr2.start_task(
            user=au2,
            instruction="异步首跳超域测试",
            profile_id="builtin_range",
            start_url="http://127.0.0.1:18900/portal",
            wait_for_initial_pause=False,
        )
        bg2 = mgr2._bg_tasks.get(res_async_dom.task_id)
        assert bg2 is not None
        out_dom = await bg2  # must not raise
        assert out_dom.status == "TERMINATED_SECURITY"
        assert res_async_dom.task_id not in mgr2._bg_tasks
        assert pool2.pool_status()["active_sessions"] == 0
        sse_dom = mgr2.sse_bus.history_since(res_async_dom.task_id, last_event_id=0, tenant_id=u2.tenant_id)
        assert any(e.event_type == "security_alert" for e in sse_dom)
        assert any(e.event_type == "task_status" and e.data.get("status") == "TERMINATED_SECURITY" for e in sse_dom)

    asyncio.run(_run())


# ==============================================================================
# 2. 默认档位基线、0=不限熔断、Plan-A 权限与运行裁剪、暂停/恢复、旧库迁移
# ==============================================================================


def test_w21_05_tier_defaults_and_zero_unlimited_circuit_breaker() -> None:
    store = TierPolicyStore()
    assert store.get_spec("fast").max_total_tokens == 150_000
    assert store.get_spec("balanced").max_total_tokens == 300_000
    assert store.get_spec("precision").max_total_tokens == 600_000

    base = store.get_spec("balanced")
    unlim_spec = replace(
        base,
        max_total_tokens=0,
        max_cost_rmb=Decimal("0.0000"),
    )
    cb = TierCircuitBreaker(unlim_spec)
    cb.total_prompt_tokens = 900_000
    cb.total_completion_tokens = 200_000
    cb.total_cost_rmb = Decimal("88.0000")
    assert cb.check_before_step().broken is False

    cb.steps_used = unlim_spec.max_steps
    d_step = cb.check_before_step()
    assert d_step.broken is True and d_step.reason == "STEP_LIMIT"

    cb.steps_used = 0
    cb.consecutive_heals = unlim_spec.max_consecutive_heals
    d_heal = cb.check_before_step()
    assert d_heal.broken is True and d_heal.reason == "HEAL_LIMIT"

    cb.vision_calls_used = unlim_spec.max_vision_calls
    vis_allowed, d_vis = cb.check_vision_allowed(
        VLMTriggerDecision(
            should_trigger=True,
            reasons=("SEMANTIC_VACUUM",),
            focus_element_ids=(1,),
            prefer_roi=True,
        )
    )
    assert vis_allowed is False and d_vis.broken is True and d_vis.reason == "VISION_LIMIT"


def test_w21_06_validation_and_plan_a_ceilings_plus_pause_resume(tmp_path: Path) -> None:
    # Request boundary validation
    for cls in (TenantModelConfigUpdateRequest, UserModelConfigUpdateRequest):
        with pytest.raises(ValueError):
            cls(default_max_total_tokens=True)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            cls(default_max_total_tokens=12345.6)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            cls(default_max_total_tokens=9999)
        with pytest.raises(ValueError):
            cls(default_max_total_tokens=10_000_001)
        with pytest.raises(ValueError):
            cls(default_max_cost_rmb="0.0099")
        with pytest.raises(ValueError):
            cls(default_max_cost_rmb="1000.0001")
        ok0 = cls(default_max_total_tokens=0, default_max_cost_rmb="0")
        assert ok0.default_max_total_tokens == 0
        assert ok0.default_max_cost_rmb == Decimal("0.0000")
        ok_hi = cls(default_max_total_tokens=500_000, default_max_cost_rmb="5.0000")
        assert ok_hi.default_max_total_tokens == 500_000
        assert ok_hi.default_max_cost_rmb == Decimal("5.0000")

    app, _ = _build_app(tmp_path)
    users = _seed_tenant_users(app)
    with TestClient(app) as client:
        adm_tok = _login(client, "tenant_a", users["ADMIN"][0], users["ADMIN"][1])
        op_tok = _login(client, "tenant_a", users["USER"][0], users["USER"][1])

        # 1) Tenant not enabled -> USER can freely set unlimited & > YAML cost
        r_u_free = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(op_tok),
            json={
                "enabled": True,
                "default_max_total_tokens": 0,
                "default_max_cost_rmb": "5.0000",
            },
        )
        assert r_u_free.status_code == 200, r_u_free.text
        eff_u = r_u_free.json()["effective"]
        assert eff_u["default_max_total_tokens"] == 0
        assert eff_u["default_max_cost_rmb"] == "5.0000"

        # 2) Tenant sets positive ceiling 200000 / 2.0000 -> runtime clamps pre-existing USER row!
        r_t_cap = client.put(
            "/api/v1/tenant/model-config",
            headers=_hdr(adm_tok),
            json={
                "enabled": True,
                "default_max_total_tokens": 200_000,
                "default_max_cost_rmb": "2.0000",
            },
        )
        assert r_t_cap.status_code == 200, r_t_cap.text
        assert r_t_cap.json()["effective"]["default_max_total_tokens"] == 200_000
        assert r_t_cap.json()["effective"]["default_max_cost_rmb"] == "2.0000"

        r_u_get = client.get("/api/v1/user/model-config", headers=_hdr(op_tok))
        assert r_u_get.status_code == 200
        eff_clamped = r_u_get.json()["effective"]
        assert eff_clamped["default_max_total_tokens"] == 200_000
        assert eff_clamped["default_max_cost_rmb"] == "2.0000"
        assert eff_clamped["field_sources"]["default_max_total_tokens"] == "TENANT_CUSTOM"
        assert eff_clamped["field_sources"]["default_max_cost_rmb"] == "TENANT_CUSTOM"

        # 3) Write-layer 422 when USER tries 0 or > ceiling
        for bad_body in (
            {"enabled": True, "default_max_total_tokens": 0},
            {"enabled": True, "default_max_total_tokens": 200_001},
            {"enabled": True, "default_max_cost_rmb": "0.0000"},
            {"enabled": True, "default_max_cost_rmb": "2.5000"},
        ):
            r_422 = client.put("/api/v1/user/model-config", headers=_hdr(op_tok), json=bad_body)
            assert r_422.status_code == 422, f"Expected 422 for {bad_body}, got {r_422.status_code}"

        # USER sets equal or lower succeeds
        r_ok_lower = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(op_tok),
            json={
                "enabled": True,
                "default_max_total_tokens": 150_000,
                "default_max_cost_rmb": "1.5000",
            },
        )
        assert r_ok_lower.status_code == 200
        assert r_ok_lower.json()["effective"]["default_max_total_tokens"] == 150_000

        # 4) ADMIN personal config can still set 0 (unlimited) bypassing USER Plan-A clamp
        r_adm_u = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(adm_tok),
            json={
                "enabled": True,
                "default_max_total_tokens": 0,
                "default_max_cost_rmb": "0.0000",
            },
        )
        assert r_adm_u.status_code == 200, r_adm_u.text
        assert r_adm_u.json()["effective"]["default_max_total_tokens"] == 0
        assert r_adm_u.json()["effective"]["default_max_cost_rmb"] == "0.0000"

    # 5) Pause/resume preserves budget_override_max_total_tokens in AgentRunState
    app_pr, _ = _build_app(tmp_path / "pr", transport=_make_llm_transport(clarify_once=True))
    u_pr = _seed_tenant_users(app_pr)

    async def _run_pause_resume() -> None:
        from backend.auth_store import AuthenticatedUser

        adm_r = u_pr["ADMIN"][2]
        app_pr.state.backend_ctx.auth_store.upsert_tenant_model_config(
            tenant_id="tenant_a",
            enabled=True,
            default_max_total_tokens=200_000,
            default_max_cost_rmb=Decimal("2.0000"),
            updated_by=adm_r.user_id,
        )
        op_r = u_pr["USER"][2]
        au = AuthenticatedUser(
            user_id=op_r.user_id,
            username=op_r.username,
            tenant_id="tenant_a",
            role="USER",
            jti="jti_w21",
            display_name=op_r.display_name,
        )
        mgr = app_pr.state.backend_ctx.task_manager
        t_init = await mgr.start_task(
            user=au,
            instruction="测试暂停恢复预算透传",
            profile_id="builtin_range",
            start_url="http://127.0.0.1:18900/portal",
            wait_for_initial_pause=True,
        )
        assert t_init.status == "NEEDS_CLARIFICATION"
        rs = mgr._run_states_by_task[t_init.task_id]
        assert rs.budget_override_max_total_tokens == 200_000
        assert rs.budget_override_max_cost_rmb == Decimal("2.0000")

        captured_states: list[AgentRunState] = []
        orig_resume = mgr.orchestrator.resume_after_clarification

        async def _spy_resume(*args: Any, **kwargs: Any) -> AgentRunState:
            passed_state = kwargs["state"] if "state" in kwargs else args[1]
            captured_states.append(passed_state)
            out_s = await orig_resume(*args, **kwargs)
            captured_states.append(out_s)
            return out_s

        mgr.orchestrator.resume_after_clarification = _spy_resume  # type: ignore[method-assign]
        resumed = await mgr.submit_clarification(
            user=au,
            task_id=t_init.task_id,
            answers=["项目A"],
        )
        assert resumed.status == "COMPLETED"
        assert len(captured_states) == 2
        assert captured_states[0].budget_override_max_total_tokens == 200_000
        assert captured_states[1].budget_override_max_total_tokens == 200_000
        assert mgr.orchestrator._resolve_effective_tier_spec(captured_states[1]).max_total_tokens == 200_000

    asyncio.run(_run_pause_resume())


def test_w21_07_legacy_sqlite_migration_adds_w21_columns(tmp_path: Path) -> None:
    auth_db = tmp_path / "legacy_auth.db"
    state_db = tmp_path / "legacy_backend.db"

    with sqlite3.connect(auth_db) as conn:
        conn.execute(
            """CREATE TABLE tenant_model_configs (
                tenant_id VARCHAR(64) PRIMARY KEY,
                enabled BOOLEAN NOT NULL DEFAULT 0,
                preferred_channel_env VARCHAR(16),
                text_model VARCHAR(128),
                vision_model VARCHAR(128),
                model_source VARCHAR(16) NOT NULL DEFAULT 'CATALOG',
                require_byok_vision BOOLEAN NOT NULL DEFAULT 0,
                custom_base_url VARCHAR(512),
                encrypted_api_key BLOB,
                api_key_masked VARCHAR(64),
                default_tier VARCHAR(16),
                default_max_steps INTEGER,
                default_max_vision_calls INTEGER,
                default_max_cost_rmb VARCHAR(24),
                tenant_price_in_per_1k VARCHAR(24),
                tenant_price_out_per_1k VARCHAR(24),
                updated_at_iso VARCHAR(48) NOT NULL,
                updated_by VARCHAR(64) NOT NULL
            )"""
        )
        conn.execute(
            """CREATE TABLE user_model_configs (
                tenant_id VARCHAR(64) NOT NULL,
                user_id VARCHAR(64) NOT NULL,
                enabled BOOLEAN NOT NULL DEFAULT 1,
                preferred_channel_env VARCHAR(16),
                text_model VARCHAR(128),
                vision_model VARCHAR(128),
                model_source VARCHAR(16),
                require_byok_vision BOOLEAN NOT NULL DEFAULT 0,
                custom_base_url VARCHAR(512),
                encrypted_api_key BLOB,
                api_key_masked VARCHAR(64),
                default_tier VARCHAR(16),
                default_max_steps INTEGER,
                default_max_vision_calls INTEGER,
                default_max_cost_rmb VARCHAR(24),
                tenant_price_in_per_1k VARCHAR(24),
                tenant_price_out_per_1k VARCHAR(24),
                updated_at_iso VARCHAR(48) NOT NULL,
                updated_by VARCHAR(64) NOT NULL,
                PRIMARY KEY (tenant_id, user_id)
            )"""
        )
        conn.commit()

    with sqlite3.connect(state_db) as conn:
        conn.execute(
            """CREATE TABLE backend_tasks (
                task_id VARCHAR(64) PRIMARY KEY,
                tenant_id VARCHAR(64) NOT NULL,
                initiator_id VARCHAR(64) NOT NULL,
                initiator_role VARCHAR(32) NOT NULL,
                profile_id VARCHAR(64) NOT NULL,
                credential_id VARCHAR(128),
                tier VARCHAR(16) NOT NULL,
                instruction TEXT NOT NULL,
                amount_columns_json TEXT NOT NULL DEFAULT '[]',
                quantity_columns_json TEXT NOT NULL DEFAULT '[]',
                attachment_paths_json TEXT NOT NULL DEFAULT '[]',
                status VARCHAR(32) NOT NULL,
                circuit_break_reason VARCHAR(32) NOT NULL DEFAULT 'NONE',
                steps_used INTEGER NOT NULL DEFAULT 0,
                vision_calls_used INTEGER NOT NULL DEFAULT 0,
                total_cost_rmb VARCHAR(24) NOT NULL DEFAULT '0.0000',
                receipt_summary_json TEXT NOT NULL DEFAULT '{}',
                error_message TEXT NOT NULL DEFAULT '',
                security_reason TEXT NOT NULL DEFAULT '',
                pending_approval_id VARCHAR(64),
                active_session_id VARCHAR(64),
                clarification_questions_json TEXT NOT NULL DEFAULT '[]',
                clarification_answers_json TEXT NOT NULL DEFAULT '[]',
                suspended_since_iso VARCHAR(48),
                created_at_iso VARCHAR(48) NOT NULL,
                updated_at_iso VARCHAR(48) NOT NULL
            )"""
        )
        conn.commit()

    auth = AuthStore(db_path=auth_db, jwt_secret=AuthStore.generate_jwt_secret())
    state = BackendStateStore(db_path=state_db)
    try:
        t_cols = {c["name"] for c in inspect(auth.engine).get_columns("tenant_model_configs")}
        u_cols = {c["name"] for c in inspect(auth.engine).get_columns("user_model_configs")}
        b_cols = {c["name"] for c in inspect(state._engine).get_columns("backend_tasks")}
        assert "default_max_total_tokens" in t_cols
        assert "default_max_total_tokens" in u_cols
        assert "total_tokens" in b_cols
    finally:
        auth.close()
        state.close()


# ==============================================================================
# 3. Token 真实消耗落盘、step_trace / 终态审计链、Analytics 汇总、回填修复
# ==============================================================================


def test_w21_08_token_persistence_audit_analytics_and_chain_backfill(tmp_path: Path) -> None:
    app, _ = _build_app(tmp_path, transport=_make_llm_transport(step_prompt_tokens=200, step_completion_tokens=50))
    u_a = _seed_tenant_users(app, "tenant_a")
    u_b = _seed_tenant_users(app, "tenant_b")

    with TestClient(app) as client:
        adm_a = _login(client, "tenant_a", u_a["ADMIN"][0], u_a["ADMIN"][1])
        op1_a = _login(client, "tenant_a", u_a["USER"][0], u_a["USER"][1])
        op2_a = _login(client, "tenant_a", u_a["USER2"][0], u_a["USER2"][1])
        adm_b = _login(client, "tenant_b", u_b["ADMIN"][0], u_b["ADMIN"][1])

        r1 = client.post(
            "/api/v1/tasks",
            headers=_hdr(op1_a),
            data={
                "instruction": "任务A1",
                "profile_id": "builtin_range",
                "start_url": "http://127.0.0.1:18900/portal",
                "wait_for_initial_pause": "true",
            },
        )
        assert r1.status_code == 201, r1.text
        t1 = r1.json()["task"]
        expected_one = 110 + 30 + 200 + 50
        assert t1["status"] == "COMPLETED"
        assert t1["total_tokens"] == expected_one

        r1_get = client.get(f"/api/v1/tasks/{t1['task_id']}", headers=_hdr(op1_a))
        assert r1_get.status_code == 200
        assert r1_get.json()["total_tokens"] == expected_one
        r1_list = client.get("/api/v1/tasks?scope=own", headers=_hdr(op1_a))
        assert r1_list.status_code == 200
        assert any(
            row["task_id"] == t1["task_id"] and row["total_tokens"] == expected_one
            for row in r1_list.json()
        )

        r2 = client.post(
            "/api/v1/tasks",
            headers=_hdr(op2_a),
            data={
                "instruction": "任务A2",
                "profile_id": "builtin_range",
                "start_url": "http://127.0.0.1:18900/portal",
                "wait_for_initial_pause": "true",
            },
        )
        assert r2.status_code == 201
        t2 = r2.json()["task"]
        assert t2["total_tokens"] == expected_one

        r_b = client.post(
            "/api/v1/tasks",
            headers=_hdr(adm_b),
            data={
                "instruction": "租户B任务",
                "profile_id": "builtin_range",
                "start_url": "http://127.0.0.1:18900/portal",
                "wait_for_initial_pause": "true",
            },
        )
        assert r_b.status_code == 201

        # Audit entries carry token breakdown
        entries = app.state.backend_ctx.chain_store.list_entries(task_id=t1["task_id"])
        step_evts = [e for e in entries if e.event_kind == AuditEventKind.ACTION_EXECUTED]
        term_evts = [e for e in entries if e.event_kind == AuditEventKind.TASK_COMPLETED]
        assert step_evts and term_evts
        step_pay = json.loads(step_evts[0].payload_json)
        term_pay = json.loads(term_evts[0].payload_json)
        assert step_pay["total_tokens"] == 250
        assert step_pay["prompt_tokens"] == 200
        assert step_pay["completion_tokens"] == 50
        assert term_pay["total_tokens"] == expected_one

        # Analytics summary scope=own vs scope=all + tenant isolation
        r_sum_own = client.get("/api/v1/analytics/summary?scope=own", headers=_hdr(op1_a))
        assert r_sum_own.status_code == 200
        assert r_sum_own.json()["total_tokens"] == expected_one

        r_sum_all = client.get("/api/v1/analytics/summary?scope=all", headers=_hdr(adm_a))
        assert r_sum_all.status_code == 200
        assert r_sum_all.json()["total_tokens"] == expected_one * 2

        # Chain reconcile backfill when backend_tasks.total_tokens was zeroed
        state_store = app.state.backend_ctx.state_store
        with state_store._engine.begin() as conn:
            conn.execute(
                text("UPDATE backend_tasks SET total_tokens = 0 WHERE task_id = :tid"),
                {"tid": t1["task_id"]},
            )
        reconciled = app.state.backend_ctx.audit_gateway.reconcile_task_projection_from_chain(
            task_id=t1["task_id"],
            tenant_id="tenant_a",
        )
        assert reconciled == "COMPLETED"
        restored = state_store.get_task(t1["task_id"])
        assert restored is not None and restored.total_tokens == expected_one


# ==============================================================================
# 4. 探活留空修复、TUN Fake-IP 开关与 SSRF 边界
# ==============================================================================


def test_w21_09_probe_blank_fields_no_fallback_and_models_list_handling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_dns(monkeypatch)
    app, _ = _build_app(tmp_path)
    users = _seed_tenant_users(app)
    adm_tok = ""

    # 1) CATALOG blank text_model / preferred_channel_env does NOT fall back to stored GLM-5.3-Flash
    with TestClient(app) as client:
        adm_tok = _login(client, "tenant_a", users["ADMIN"][0], users["ADMIN"][1])
        r_save = client.put(
            "/api/v1/tenant/model-config",
            headers=_hdr(adm_tok),
            json={
                "enabled": True,
                "model_source": "CATALOG",
                "preferred_channel_env": "demo",
                "text_model": "zai-org/GLM-5.3-Flash",
            },
        )
        assert r_save.status_code == 200, r_save.text

        seen_calls: list[dict[str, Any]] = []

        def _fake_probe(**kwargs: Any) -> dict[str, Any]:
            seen_calls.append(kwargs)
            return {
                "ok": True,
                "model_present": True,
                "models": [kwargs["model_name"]],
                "latency_ms": 12,
                "message": "ok",
            }

        app.state.backend_ctx.model_probe_fn = _fake_probe
        r_blank_cat = client.post(
            "/api/v1/tenant/model-config/probe",
            headers=_hdr(adm_tok),
            json={
                "model_source": "CATALOG",
                "preferred_channel_env": None,
                "text_model": None,
                "channel_kind": "text",
            },
        )
        assert r_blank_cat.status_code == 200, r_blank_cat.text
        assert r_blank_cat.json()["effective_model"] != "zai-org/GLM-5.3-Flash"
        assert "DeepSeek" in r_blank_cat.json()["effective_model"]

        # Legacy slim request without text_model key keeps existing
        r_legacy = client.post(
            "/api/v1/tenant/model-config/probe",
            headers=_hdr(adm_tok),
            json={"channel_kind": "text"},
        )
        assert r_legacy.status_code == 200
        assert r_legacy.json()["effective_model"] == "zai-org/GLM-5.3-Flash"

    # 2) Real HTTP local server testing BYOK blank model probe (/models 200 vs 404, no /chat/completions call)
    chat_hits: list[str] = []
    mode = {"status": 200}

    class _MockProviderHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path.endswith("/models"):
                if mode["status"] == 200:
                    body = json.dumps({"data": [{"id": "m-alpha"}, {"id": "m-beta"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            chat_hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"choices":[{"message":{"content":"ok"}}]}')

        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockProviderHandler)
    port = server.server_port
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        inner_cfg = _make_settings(tmp_path / "byok_probe", INNER_MODEL_EXTRA_HOSTS="127.0.0.1")
        app2, _ = _build_app(tmp_path / "byok_probe", settings=inner_cfg)
        u2 = _seed_tenant_users(app2)
        local_url = f"http://127.0.0.1:{port}/v1"
        api_key = _rand_key()

        with TestClient(app2) as client2:
            tok2 = _login(client2, "tenant_a", u2["ADMIN"][0], u2["ADMIN"][1])
            client2.put(
                "/api/v1/tenant/model-config",
                headers=_hdr(tok2),
                json={
                    "enabled": True,
                    "model_source": "BYOK",
                    "custom_base_url": local_url,
                    "api_key": api_key,
                    "text_model": "saved-byok-model",
                },
            )

            mode["status"] = 200
            r_list = client2.post(
                "/api/v1/tenant/model-config/probe",
                headers=_hdr(tok2),
                json={
                    "model_source": "BYOK",
                    "custom_base_url": local_url,
                    "text_model": None,
                    "vision_model": None,
                    "channel_kind": "text",
                },
            )
            assert r_list.status_code == 200, r_list.text
            d_list = r_list.json()
            assert d_list["ok"] is True
            assert d_list["model_present"] is None
            assert d_list["effective_model"] == ""
            assert d_list["models"] == ["m-alpha", "m-beta"]
            assert chat_hits == []

            mode["status"] = 404
            r_no_list = client2.post(
                "/api/v1/tenant/model-config/probe",
                headers=_hdr(tok2),
                json={
                    "model_source": "BYOK",
                    "custom_base_url": local_url,
                    "text_model": None,
                    "channel_kind": "text",
                },
            )
            assert r_no_list.status_code == 200, r_no_list.text
            d_no = r_no_list.json()
            assert d_no["ok"] is False
            assert d_no["model_present"] is None
            assert d_no["models"] == []
            assert "不支持 /models" in d_no["message"]
            assert chat_hits == []
    finally:
        server.shutdown()
        server.server_close()


def test_w21_10_allow_proxy_fake_ip_and_ssrf_boundaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_dns(monkeypatch)
    s_default = _make_settings(tmp_path / "def")
    s_fake = _make_settings(tmp_path / "fake", ALLOW_PROXY_FAKE_IP="1")
    s_strict = _make_settings(
        tmp_path / "strict",
        ALLOW_PROXY_FAKE_IP="1",
        STRICT_INNER_MODEL_ONLY="1",
    )

    for url in (
        "https://198.18.0.191/v1",
        "https://[::ffff:198.18.0.191]/v1",
        "https://fakeip.example.com/v1",
        "https://fakeip-v6mapped.example.com/v1",
    ):
        with pytest.raises(CustomBaseUrlValidationError):
            validate_custom_base_url(url, settings=s_default)
        assert validate_custom_base_url(url, settings=s_fake)
        with pytest.raises(CustomBaseUrlValidationError):
            validate_custom_base_url(url, settings=s_strict)

    # Loopback / RFC1918 / link-local remain blocked even when ALLOW_PROXY_FAKE_IP=1
    for blocked in (
        "https://127.0.0.1/v1",
        "https://10.0.0.1/v1",
        "https://172.16.0.1/v1",
        "https://192.168.1.1/v1",
        "https://169.254.169.254/v1",
        "https://[::1]/v1",
    ):
        with pytest.raises(CustomBaseUrlValidationError):
            validate_custom_base_url(blocked, settings=s_fake)
