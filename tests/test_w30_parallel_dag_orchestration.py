# -*- coding: utf-8 -*-
"""W30 · 多标签页并行子代理编排、DAG 拆分并发执行与多页签画布专项测试（SQLite 离线全覆盖）。"""
from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import io
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from fastapi.testclient import TestClient
from PIL import Image
import pytest

from backend.app import create_backend_app
from backend.dag_scheduler import resolve_effective_parallel_cap
from core.action_executor import ActionExecutor
from core.audit_models import AuditEventKind
from core.browser_pool import AsyncBrowserPool
from core.credential_vault import AuthorizationSpec
from core.domain_allowlist import AllowlistProfile, DomainAllowlistGuard, HostRule
from core.executor_models import (
    ApprovalChallenge,
    BrowserAction,
    ExecutionResult,
    FieldComparison,
    FieldExpectation,
    GateDecision,
    L3ApprovalPacket,
    ReconciliationReport,
)
from core.llm_gateway import LLMGateway, LLMResponse, RouteSelection
from core.perception_models import AXNode, AXSnapshot, BoundingBox, VisionFrame
from core.planner_models import (
    AgentRunState,
    AttachmentSummary,
    ParallelTaskGraphSchema,
    SubtaskSpecSchema,
)
from core.safety_gate import ApprovalAuthority
from core.script_models import (
    DistilledScriptVersion,
    DistilledStep,
    RequiredParamSpec,
    ScriptDiffSummary,
    SemanticLocator,
    StepAssertion,
    compute_script_content_sha256,
)
from core.settings import AppSettings
from core.task_planner import (
    AgentOrchestrator,
    SubtaskDagValidationError,
    validate_subtask_dag,
)
from tests.test_w13_1_batch_cancel_live_l3 import (
    _StubPage,
    _StubPool,
    _StubSession,
    _auth_hdr,
    _login,
    _make_settings,
    _portal_run,
    _seed_tenant_users,
)


def _sample_llm_resp(prompt_tokens: int = 120, completion_tokens: int = 40, cost: str = "0.0012") -> LLMResponse:
    route = RouteSelection(
        env_name="demo",
        channel="text",
        model_key="deepseek-v41-flash",
        model_name="deepseek-ai/DeepSeek-V4.1-Flash",
        base_url="https://api.siliconflow.cn/v1",
        api_key_env="SILICONFLOW_API_KEY",
        timeout_sec=30.0,
        temperature=0.1,
        price_in_per_1k=Decimal("0.001"),
        price_out_per_1k=Decimal("0.002"),
        is_offpeak_active=False,
    )
    return LLMResponse(
        content="{}",
        route=route,
        prompt_tokens=prompt_tokens,
        vision_tokens=0,
        completion_tokens=completion_tokens,
        cost_rmb=Decimal(cost),
        latency_ms=15,
        sanitized_stats={},
        model_source="CATALOG",
        vision_route_source="NONE",
    )


class _TrackingStubPool(_StubPool):
    """记录并发活跃会话峰值与分配历史的离线浏览器池桩。"""

    def __init__(self, settings: AppSettings, allowlist_guard: Any) -> None:
        super().__init__(settings, allowlist_guard)
        self.peak_active = 0
        self.acquired_history: list[tuple[str, str]] = []

    async def acquire(self, task_id: str, profile_id: str) -> Any:
        sess = _StubSession(task_id, profile_id)
        async def _goto(url: str) -> None:
            guard = self._guard_resolver(task_id, profile_id) if self._guard_resolver else self.allowlist_guard
            guard.assert_allowed(url, profile_id=profile_id, context="navigation")
            sess.current_url = url
            sess.page.url = url

        sess.goto = _goto  # type: ignore[attr-defined]
        self.active_sessions[sess.session_id] = sess
        self.peak_active = max(self.peak_active, len(self.active_sessions))
        self.acquired_history.append((task_id, sess.session_id))
        return sess

    async def release(self, session_id: str) -> None:
        sess = self.active_sessions.pop(session_id, None)
        if sess is not None:
            sess._alive = False


def _build_w30_app(tmp_path: Path, **extra_env: str):
    settings = _make_settings(
        tmp_path,
        BROWSER_POOL_MAX_SESSIONS=extra_env.pop("BROWSER_POOL_MAX_SESSIONS", "2"),
        MAX_PARALLEL_SUBTASKS=extra_env.pop("MAX_PARALLEL_SUBTASKS", "3"),
        **extra_env,
    )
    app = create_backend_app(
        settings=settings,
        jwt_secret="W30_Jwt_Secret_Key_32_Bytes_Minimum!!",
        approval_hmac_secret="W30_Hmac_Secret_Key_32_Bytes_Min!!",
        vault_master_key="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    pool = _TrackingStubPool(settings, ctx.browser_pool.allowlist_guard)
    ctx.browser_pool = pool
    ctx.task_manager.browser_pool = pool
    pool.set_guard_resolver(ctx.task_manager._resolve_task_allowlist_guard)
    return app, ctx, pool


def _make_l3_packet(
    *,
    authority: ApprovalAuthority,
    task_id: str,
    profile_id: str,
    initiator_id: str,
    initiator_role: str,
    amount_str: str = "100.00",
) -> L3ApprovalPacket:
    action = BrowserAction(
        action="click",
        target_id=7,
        selector_hint="#submit-btn",
        expected_fields=(
            FieldExpectation(
                field_key="amount_yuan",
                label="申报金额",
                expected_value=amount_str,
                kind="decimal",
            ),
        ),
        amount_yuan_hint=Decimal(amount_str),
        reason="提交申报",
    )
    rec = ReconciliationReport(
        checked_at_iso=datetime.now(UTC).isoformat(),
        all_matched=True,
        mismatched_fields=(),
        total_diff_yuan=Decimal("0.00"),
        readback_digest="rb_w30_ok",
        comparisons=(
            FieldComparison(
                field_key="amount_yuan",
                label="申报金额",
                kind="decimal",
                expected_value=amount_str,
                actual_value=amount_str,
                matched=True,
                diff_yuan=Decimal("0.00"),
            ),
        ),
    )
    ch = authority.issue_challenge(
        task_id=task_id,
        profile_id=profile_id,
        initiator_id=initiator_id,
        initiator_role=initiator_role,
        action=action,
        target_element_id=7,
        target_label="确认提交",
        page_url="http://127.0.0.1:18900/declare",
        dom_hash="dom_w30_l3",
        reconciliation_digest=rec.readback_digest,
        ttl_sec=3600,
    )
    gate_dec = GateDecision(
        level="L3",
        requires_approval=True,
        requires_takeover=False,
        matched_rules=("HIGH_RISK_SUBMIT",),
        target_element_id=7,
        target_label="确认提交",
        phase="BUSINESS",
        reason="IRREVERSIBLE_SUBMIT",
    )
    im = Image.new("RGB", (64, 64), (240, 240, 240))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    png_bytes = buf.getvalue()
    roi = VisionFrame(
        mode="roi",
        clean_png_bytes=png_bytes,
        som_png_bytes=png_bytes,
        source_size=(1280, 800),
        output_size=(64, 64),
        crop_box=BoundingBox(x=0, y=0, width=64, height=64),
        visible_element_ids=(7,),
        pixel_reduction_ratio=Decimal("0.05"),
    )
    return L3ApprovalPacket(
        challenge=ch,
        gate_decision=gate_dec,
        reconciliation=rec,
        roi_frame=roi,
        pending_action=action,
    )


def _seed_published_script(ctx: Any, tenant_id: str, owner_user_id: str, script_id: str = "tpl_w30") -> None:
    step = DistilledStep(
        step_index=1,
        action="click",
        locator=SemanticLocator(
            role="button",
            accessible_name="查询",
            testid="btn-query",
            expected_phase="BUSINESS",
            url_path_prefix="/",
        ),
        recorded_action_level="L1",
        assertion=StepAssertion(expected_url_path_prefix="/"),
    )
    sha = compute_script_content_sha256(
        profile_id="builtin_range",
        required_params=(),
        amount_columns=(),
        quantity_columns=(),
        allow_business_vault_fields=False,
        expected_field_templates=(),
        steps=(step,),
    )
    now_iso = datetime.now(UTC).isoformat()
    ver = DistilledScriptVersion(
        script_id=script_id,
        tenant_id=tenant_id,
        name="W30 模板",
        profile_id="builtin_range",
        version=1,
        status="DRAFT",
        parent_version=None,
        source_task_id="task_seed",
        last_seen_task_id="task_seed",
        occurrence_count=1,
        required_params=(),
        amount_columns=(),
        quantity_columns=(),
        allow_business_vault_fields=False,
        steps=(step,),
        expected_field_templates=(),
        diff_summary=ScriptDiffSummary(parent_version=None),
        content_sha256=sha,
        created_at_iso=now_iso,
        updated_at_iso=now_iso,
        created_by_user_id=owner_user_id,
    )
    ctx.script_store.save_draft(ver)
    ctx.script_store.apply_publish_transition(tenant_id, script_id, 1)


async def _wait_for_task_status(
    state_store: Any,
    task_id: str,
    wanted: set[str],
    *,
    timeout_sec: float = 5.0,
) -> Any:
    deadline = asyncio.get_running_loop().time() + timeout_sec
    while asyncio.get_running_loop().time() < deadline:
        row = state_store.get_task(task_id)
        if row is not None and row.status in wanted:
            return row
        await asyncio.sleep(0.02)
    row = state_store.get_task(task_id)
    raise AssertionError(
        f"Timed out waiting for task {task_id} in {wanted}, current={row.status if row else None}"
    )


def test_01_execution_strategy_validation_and_script_mutex(tmp_path: Path) -> None:
    app, ctx, _ = _build_w30_app(tmp_path)
    users = _seed_tenant_users(app, "tenant_a")
    op_row = next(u for u in ctx.auth_store.list_users("tenant_a") if u.username == users["OPERATOR"][0])
    _seed_published_script(ctx, "tenant_a", op_row.user_id, "tpl_w30")

    decompose_calls = 0

    def _spy_decompose(*args: Any, **kwargs: Any):
        nonlocal decompose_calls
        decompose_calls += 1
        return ParallelTaskGraphSchema(should_parallelize=False, reason="unused", subtasks=[]), []

    ctx.task_manager.orchestrator.task_planner.decompose_parallel_dag = _spy_decompose  # type: ignore[method-assign]

    async def _fake_replay(*args: Any, **kwargs: Any):
        task_id = kwargs["task_id"]
        run_state = AgentRunState(
            task_id=task_id,
            status="COMPLETED",
            tier="balanced",
            instruction="模板回放",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=None,
            expected_fields=(),
            steps_used=1,
            receipt_summary={"mode": "replay"},
            tenant_id="tenant_a",
        )
        return SimpleNamespace(run_state=run_state, block_reason="")

    ctx.task_manager.replay_runner.start_replay = _fake_replay  # type: ignore[method-assign]

    with TestClient(app) as client:
        tok = _login(client, "tenant_a", *users["OPERATOR"])
        # 1) 非法 execution_strategy 返回 422
        bad = client.post(
            "/api/v1/tasks",
            headers=_auth_hdr(tok),
            data={
                "instruction": "非法策略测试",
                "profile_id": "builtin_range",
                "execution_strategy": "invalid_mode",
            },
        )
        assert bad.status_code == 422

        # 2) script_id + parallel_auto 强制降级 SINGLE，绝不调用 decompose_parallel_dag
        ok = client.post(
            "/api/v1/tasks",
            headers=_auth_hdr(tok),
            data={
                "instruction": "按模板执行",
                "profile_id": "builtin_range",
                "script_id": "tpl_w30",
                "execution_strategy": "parallel_auto",
                "wait_for_initial_pause": "true",
            },
        )
        assert ok.status_code == 201, ok.text
        task = ok.json()["task"]
        assert task["orchestration_mode"] == "SINGLE"
        assert task["status"] == "COMPLETED"
        assert decompose_calls == 0


def test_02_validate_subtask_dag_boundaries() -> None:
    # 1) should_parallelize=False -> []
    g_false = ParallelTaskGraphSchema(should_parallelize=False, reason="单流程", subtasks=[])
    assert validate_subtask_dag(g_false, max_subtasks=3, attachment_count=0) == []

    # 2) 合法有向无环图返回 Kahn 拓扑序
    g_ok = ParallelTaskGraphSchema(
        should_parallelize=True,
        reason="分两阶段并行",
        subtasks=[
            SubtaskSpecSchema(subtask_key="sub_c", title="汇总提交", instruction="汇总 A 和 B", depends_on=["sub_a", "sub_b"]),
            SubtaskSpecSchema(subtask_key="sub_a", title="单据 A", instruction="填报 A", attachment_indices=[0]),
            SubtaskSpecSchema(subtask_key="sub_b", title="单据 B", instruction="填报 B", attachment_indices=[1]),
        ],
    )
    topo = validate_subtask_dag(g_ok, max_subtasks=3, attachment_count=2)
    assert topo.index("sub_a") < topo.index("sub_c")
    assert topo.index("sub_b") < topo.index("sub_c")

    # 3) 循环依赖拦截
    g_cycle = ParallelTaskGraphSchema(
        should_parallelize=True,
        reason="环",
        subtasks=[
            SubtaskSpecSchema(subtask_key="a", title="任务A", instruction="A", depends_on=["b"]),
            SubtaskSpecSchema(subtask_key="b", title="任务B", instruction="B", depends_on=["a"]),
        ],
    )
    with pytest.raises(SubtaskDagValidationError, match="循环依赖"):
        validate_subtask_dag(g_cycle, max_subtasks=3, attachment_count=0)

    # 4) 自环拦截
    g_self = ParallelTaskGraphSchema(
        should_parallelize=True,
        reason="自环",
        subtasks=[
            SubtaskSpecSchema(subtask_key="a", title="任务A", instruction="A", depends_on=["a"]),
            SubtaskSpecSchema(subtask_key="b", title="任务B", instruction="B"),
        ],
    )
    with pytest.raises(SubtaskDagValidationError, match="自环"):
        validate_subtask_dag(g_self, max_subtasks=3, attachment_count=0)

    # 5) 未知依赖拦截
    g_unknown = ParallelTaskGraphSchema(
        should_parallelize=True,
        reason="未知依赖",
        subtasks=[
            SubtaskSpecSchema(subtask_key="a", title="任务A", instruction="A", depends_on=["missing"]),
            SubtaskSpecSchema(subtask_key="b", title="任务B", instruction="B"),
        ],
    )
    with pytest.raises(SubtaskDagValidationError, match="未知前置依赖"):
        validate_subtask_dag(g_unknown, max_subtasks=3, attachment_count=0)

    # 6) 重复 key 拦截
    g_dup = ParallelTaskGraphSchema(
        should_parallelize=True,
        reason="重复",
        subtasks=[
            SubtaskSpecSchema(subtask_key="dup", title="任务1", instruction="1"),
            SubtaskSpecSchema(subtask_key="dup", title="任务2", instruction="2"),
        ],
    )
    with pytest.raises(SubtaskDagValidationError, match="重复"):
        validate_subtask_dag(g_dup, max_subtasks=3, attachment_count=0)

    # 7) 附件越界拦截
    g_att = ParallelTaskGraphSchema(
        should_parallelize=True,
        reason="附件越界",
        subtasks=[
            SubtaskSpecSchema(subtask_key="a", title="任务A", instruction="A", attachment_indices=[1]),
            SubtaskSpecSchema(subtask_key="b", title="任务B", instruction="B"),
        ],
    )
    with pytest.raises(SubtaskDagValidationError, match="越界"):
        validate_subtask_dag(g_att, max_subtasks=3, attachment_count=1)

    # 8) 超过 max_subtasks 上限拦截
    g_over = ParallelTaskGraphSchema(
        should_parallelize=True,
        reason="超限",
        subtasks=[
            SubtaskSpecSchema(subtask_key="a", title="A", instruction="A"),
            SubtaskSpecSchema(subtask_key="b", title="B", instruction="B"),
            SubtaskSpecSchema(subtask_key="c", title="C", instruction="C"),
        ],
    )
    with pytest.raises(SubtaskDagValidationError, match="超过允许上限"):
        validate_subtask_dag(g_over, max_subtasks=2, attachment_count=0)


def test_03_async_queued_fallback_cost_folding_and_sync_parent_return(tmp_path: Path) -> None:
    app, ctx, _ = _build_w30_app(tmp_path)
    users = _seed_tenant_users(app, "tenant_a")

    # 1) wait_for_initial_pause=False + 降级 SINGLE：先 201 QUEUED，后台将拆解消耗归入 SINGLE 台账
    def _fallback_decompose(*args: Any, **kwargs: Any):
        return (
            ParallelTaskGraphSchema(should_parallelize=False, reason="单目标", subtasks=[]),
            [_sample_llm_resp(prompt_tokens=150, completion_tokens=50, cost="0.0025")],
        )

    async def _fast_run_task(session: Any, **kwargs: Any) -> AgentRunState:
        return AgentRunState(
            task_id=kwargs["task_id"],
            status="COMPLETED",
            tier=kwargs["tier"],
            instruction=kwargs["instruction"],
            credential_id=kwargs.get("credential_id"),
            attachment_paths=(),
            attachments=(),
            plan=None,
            expected_fields=(),
            steps_used=2,
            total_prompt_tokens=100,
            total_completion_tokens=20,
            total_cost_rmb=Decimal("0.0010"),
            platform_cost_rmb=Decimal("0.0010"),
            model_source="CATALOG",
            receipt_summary={"receipt_no": "R-SINGLE"},
            tenant_id="tenant_a",
        )

    ctx.task_manager.orchestrator.task_planner.decompose_parallel_dag = _fallback_decompose  # type: ignore[method-assign]
    ctx.task_manager.orchestrator.run_task = _fast_run_task  # type: ignore[method-assign]

    with TestClient(app) as client:
        tok = _login(client, "tenant_a", *users["OPERATOR"])
        r1 = client.post(
            "/api/v1/tasks",
            headers=_auth_hdr(tok),
            data={
                "instruction": "单步查询申报状态",
                "profile_id": "builtin_range",
                "execution_strategy": "parallel_auto",
                "wait_for_initial_pause": "false",
            },
        )
        assert r1.status_code == 201, r1.text
        t1 = r1.json()["task"]
        assert t1["status"] == "QUEUED"
        assert t1["orchestration_mode"] == "SINGLE"

        done1 = _portal_run(
            client,
            lambda: _wait_for_task_status(ctx.state_store, t1["task_id"], {"COMPLETED"}),
        )
        assert done1.orchestration_mode == "SINGLE"
        # 100+20 (run_task) + 150+50 (decompose) = 320 tokens; 0.0010 + 0.0025 = 0.0035
        assert done1.total_tokens == 320
        assert done1.total_cost_rmb == "0.0035"

        # 2) wait_for_initial_pause=True + 拆解为 PARENT_DAG：等待首轮子任务派发落盘即返回，不阻塞于慢子任务
        child_release = asyncio.Event()

        def _parallel_decompose(*args: Any, **kwargs: Any):
            return (
                ParallelTaskGraphSchema(
                    should_parallelize=True,
                    reason="双单据并行",
                    subtasks=[
                        SubtaskSpecSchema(subtask_key="sub_1", title="单据一", instruction="执行单据一"),
                        SubtaskSpecSchema(subtask_key="sub_2", title="单据二", instruction="执行单据二"),
                    ],
                ),
                [_sample_llm_resp()],
            )

        async def _slow_child_run(session: Any, **kwargs: Any) -> AgentRunState:
            await child_release.wait()
            return AgentRunState(
                task_id=kwargs["task_id"],
                status="COMPLETED",
                tier=kwargs["tier"],
                instruction=kwargs["instruction"],
                credential_id=kwargs.get("credential_id"),
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                steps_used=1,
                total_prompt_tokens=50,
                total_completion_tokens=10,
                total_cost_rmb=Decimal("0.0005"),
                platform_cost_rmb=Decimal("0.0005"),
                model_source="CATALOG",
                receipt_summary={"ok": "yes"},
                tenant_id="tenant_a",
            )

        ctx.task_manager.orchestrator.task_planner.decompose_parallel_dag = _parallel_decompose  # type: ignore[method-assign]
        ctx.task_manager.orchestrator.run_task = _slow_child_run  # type: ignore[method-assign]

        r2 = client.post(
            "/api/v1/tasks",
            headers=_auth_hdr(tok),
            data={
                "instruction": "并行提交两份单据",
                "profile_id": "builtin_range",
                "execution_strategy": "parallel_auto",
                "wait_for_initial_pause": "true",
            },
        )
        assert r2.status_code == 201, r2.text
        parent_task = r2.json()["task"]
        assert parent_task["orchestration_mode"] == "PARENT_DAG"
        assert parent_task["status"] == "RUNNING"

        subs_resp = client.get(f"/api/v1/tasks/{parent_task['task_id']}/subtasks", headers=_auth_hdr(tok))
        assert subs_resp.status_code == 200
        assert len(subs_resp.json()["subtasks"]) == 2

        # 放行慢子任务完成
        _portal_run(client, lambda: asyncio.sleep(0) or child_release.set())  # type: ignore[func-returns-value]
        async def _release_and_wait():
            child_release.set()
            return await _wait_for_task_status(ctx.state_store, parent_task["task_id"], {"COMPLETED"})

        done_parent = _portal_run(client, _release_and_wait)
        assert done_parent.status == "COMPLETED"


def test_04_eff_parallel_cap_isolated_sessions_credential_task_inputs_and_downstream_context(
    tmp_path: Path,
) -> None:
    app, ctx, pool = _build_w30_app(tmp_path, BROWSER_POOL_MAX_SESSIONS="2", MAX_PARALLEL_SUBTASKS="3")
    assert resolve_effective_parallel_cap(ctx.settings, pool) == 2
    assert ctx.task_manager.dag_scheduler.effective_parallel_cap == 2

    users = _seed_tenant_users(app, "tenant_a")
    now = datetime.now(UTC)
    ctx.task_manager.register_tenant_authorization(
        tenant_id="tenant_a",
        authorization_id="auth_w30",
        grantor_name="测试授权",
        grantee_role="USER",
        allowlist_profile_id="builtin_range",
        valid_from=now - timedelta(days=1),
        valid_until=now + timedelta(days=30),
    )
    secret_pw = "VaultSecretW30!9988"
    ctx.task_manager.register_tenant_credential(
        tenant_id="tenant_a",
        credential_id="cred_w30",
        display_name="并行测试账号",
        allowlist_profile_id="builtin_range",
        authorization_id="auth_w30",
        login_url_pattern="/login",
        username="user_w30",
        password=secret_pw,
    )

    # 合法 18 位 GB 11643 测试身份证号（校验位合法）
    valid_id_card = "11010519491231002X"
    observed: dict[str, dict[str, Any]] = {}
    wave_gate = asyncio.Event()
    started_roots: list[str] = []

    def _decompose(*args: Any, **kwargs: Any):
        return (
            ParallelTaskGraphSchema(
                should_parallelize=True,
                reason="三并行加下游汇总",
                subtasks=[
                    SubtaskSpecSchema(subtask_key="sub_a", title="子任务A", instruction="申报A，身份证 {{task_input.id_card_1}}", attachment_indices=[0]),
                    SubtaskSpecSchema(subtask_key="sub_b", title="子任务B", instruction="申报B，身份证 {{task_input.id_card_1}}", attachment_indices=[1]),
                    SubtaskSpecSchema(subtask_key="sub_c", title="子任务C", instruction="申报C"),
                    SubtaskSpecSchema(subtask_key="sub_d", title="下游汇总D", instruction="根据A结果汇总D", depends_on=["sub_a"]),
                ],
            ),
            [],
        )

    async def _run_subtask(session: Any, **kwargs: Any) -> AgentRunState:
        tid = kwargs["task_id"]
        row = ctx.state_store.get_task(tid)
        assert row is not None
        skey = str(row.subtask_key or "")
        resolved_id = ctx.task_manager.orchestrator.resolve_task_input_value(tid, "id_card_1")
        observed[skey] = {
            "task_id": tid,
            "session_id": session.session_id,
            "credential_id": kwargs.get("credential_id"),
            "instruction": kwargs["instruction"],
            "resolved_id": resolved_id,
            "attachments": [Path(str(p)).name for p in kwargs.get("attachments", ())],
        }
        if skey in ("sub_a", "sub_b"):
            started_roots.append(skey)
            if len(started_roots) >= 2:
                wave_gate.set()
            await asyncio.wait_for(wave_gate.wait(), timeout=2.0)
            await asyncio.sleep(0.05)

        receipt = {"receipt_no": f"NO-{skey}"}
        if skey == "sub_a":
            # 模拟上游回执中混入银行卡号 PII 与身份证号，验证下游注入前经 sanitize_text + task_inputs 清洗脱敏
            receipt["note"] = f"收款账号:6222021234567890123 id={valid_id_card}"
        return AgentRunState(
            task_id=tid,
            status="COMPLETED",
            tier=kwargs["tier"],
            instruction=kwargs["instruction"],
            credential_id=kwargs.get("credential_id"),
            attachment_paths=(),
            attachments=(),
            plan=None,
            expected_fields=(),
            steps_used=2,
            total_prompt_tokens=60,
            total_completion_tokens=20,
            total_cost_rmb=Decimal("0.0010"),
            platform_cost_rmb=Decimal("0.0010"),
            model_source="CATALOG",
            receipt_summary=receipt,
            tenant_id="tenant_a",
        )

    ctx.task_manager.orchestrator.task_planner.decompose_parallel_dag = _decompose  # type: ignore[method-assign]
    ctx.task_manager.orchestrator.run_task = _run_subtask  # type: ignore[method-assign]

    with TestClient(app) as client:
        tok = _login(client, "tenant_a", *users["OPERATOR"])
        resp = client.post(
            "/api/v1/tasks",
            headers=_auth_hdr(tok),
            data={
                "instruction": f"并行办理多份单据，申请人身份证 {valid_id_card}",
                "profile_id": "builtin_range",
                "credential_id": "cred_w30",
                "execution_strategy": "parallel_auto",
                "wait_for_initial_pause": "false",
            },
            files=[
                ("files", ("doc_a.xlsx", b"PK\x03\x04dummyA", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")),
                ("files", ("doc_b.xlsx", b"PK\x03\x04dummyB", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")),
            ],
        )
        assert resp.status_code == 201, resp.text
        parent_id = resp.json()["task"]["task_id"]

        done_parent = _portal_run(
            client,
            lambda: _wait_for_task_status(ctx.state_store, parent_id, {"COMPLETED"}),
        )
        assert done_parent.status == "COMPLETED"
        assert pool.peak_active == 2
        assert len(pool.active_sessions) == 0

        # 每个子任务持有独立 BrowserSession、继承 credential_id 与内存 task_inputs，且 DB 不含明文身份证
        session_ids = {observed[k]["session_id"] for k in ("sub_a", "sub_b", "sub_c", "sub_d")}
        assert len(session_ids) == 4
        for skey in ("sub_a", "sub_b", "sub_c", "sub_d"):
            assert observed[skey]["credential_id"] == "cred_w30"
            assert observed[skey]["resolved_id"] == valid_id_card
            db_row = ctx.state_store.get_task(observed[skey]["task_id"])
            assert db_row is not None
            assert valid_id_card not in db_row.instruction

        # 附件按索引只读切片分配
        assert observed["sub_a"]["attachments"] == ["doc_a.xlsx"]
        assert observed["sub_b"]["attachments"] == ["doc_b.xlsx"]
        assert observed["sub_c"]["attachments"] == []

        # 下游 sub_d 注入了前置 sub_a 的只读回执，且严禁泄露明文银行卡号与明文身份证
        assert "NO-sub_a" in observed["sub_d"]["instruction"]
        assert "6222021234567890123" not in observed["sub_d"]["instruction"]
        assert "6222***********0123" in observed["sub_d"]["instruction"]
        assert valid_id_card not in observed["sub_d"]["instruction"]
        # 同时直测调度器清洗方法对 forbidden_secrets 的硬脱敏拦截
        scrubbed_secret = ctx.task_manager.dag_scheduler._sanitize_for_parent(
            f"token={secret_pw}",
            parent_task_id=parent_id,
            forbidden=(secret_pw,),
        )
        assert secret_pw not in scrubbed_secret


def test_05_l3_pause_holds_semaphore_sibling_runs_and_partial_failure_cancels_downstream(
    tmp_path: Path,
) -> None:
    app, ctx, pool = _build_w30_app(tmp_path, BROWSER_POOL_MAX_SESSIONS="2", MAX_PARALLEL_SUBTASKS="3")
    users = _seed_tenant_users(app, "tenant_a")

    def _decompose(*args: Any, **kwargs: Any):
        return (
            ParallelTaskGraphSchema(
                should_parallelize=True,
                reason="L3 与兄弟并发及部分失败验证",
                subtasks=[
                    SubtaskSpecSchema(subtask_key="sub_a", title="单据A提交", instruction="提交单据A"),
                    SubtaskSpecSchema(subtask_key="sub_b", title="单据B查询", instruction="查询单据B"),
                    SubtaskSpecSchema(subtask_key="sub_c", title="A的下游C", instruction="A完成后执行C", depends_on=["sub_a"]),
                    SubtaskSpecSchema(subtask_key="sub_d", title="独立任务D", instruction="独立执行D"),
                ],
            ),
            [],
        )

    sub_b_can_finish = asyncio.Event()
    sub_d_started = False

    async def _run_subtask(session: Any, **kwargs: Any) -> AgentRunState:
        nonlocal sub_d_started
        tid = kwargs["task_id"]
        row = ctx.state_store.get_task(tid)
        assert row is not None
        skey = str(row.subtask_key or "")
        if skey == "sub_a":
            pkt = _make_l3_packet(
                authority=ctx.executor.approval_authority,
                task_id=tid,
                profile_id="builtin_range",
                initiator_id=row.initiator_id,
                initiator_role=row.initiator_role,
                amount_str="250.50",
            )
            return AgentRunState(
                task_id=tid,
                status="PENDING_HUMAN_APPROVAL",
                tier=kwargs["tier"],
                instruction=kwargs["instruction"],
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=pkt.pending_action.expected_fields,
                steps_used=2,
                pending_l3_packet=pkt,
                tenant_id="tenant_a",
            )
        if skey == "sub_b":
            await sub_b_can_finish.wait()
            return AgentRunState(
                task_id=tid,
                status="COMPLETED",
                tier=kwargs["tier"],
                instruction=kwargs["instruction"],
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                steps_used=1,
                receipt_summary={"ok": "sub_b_done"},
                tenant_id="tenant_a",
            )
        if skey == "sub_d":
            sub_d_started = True
            return AgentRunState(
                task_id=tid,
                status="COMPLETED",
                tier=kwargs["tier"],
                instruction=kwargs["instruction"],
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                steps_used=1,
                receipt_summary={"ok": "sub_d_done"},
                tenant_id="tenant_a",
            )
        raise AssertionError(f"Unexpected subtask execution: {skey}")

    async def _reject_l3_phase_a(*args: Any, **kwargs: Any):
        run_state = args[1]
        failed_state = AgentRunState(
            task_id=run_state.task_id,
            status="FAILED",
            tier=run_state.tier,
            instruction=run_state.instruction,
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=None,
            expected_fields=(),
            steps_used=3,
            error_message="审批官驳回提交",
            tenant_id="tenant_a",
        )
        return SimpleNamespace(state=failed_state, needs_continuation=False, initial_heal=None)

    ctx.task_manager.orchestrator.task_planner.decompose_parallel_dag = _decompose  # type: ignore[method-assign]
    ctx.task_manager.orchestrator.run_task = _run_subtask  # type: ignore[method-assign]
    ctx.task_manager.orchestrator.execute_l3_decision_phase = _reject_l3_phase_a  # type: ignore[method-assign]

    async def _fake_ax_extract(page: Any, **_kw: Any) -> AXSnapshot:
        return AXSnapshot(
            url="http://127.0.0.1:18900/declare",
            title="申报页",
            viewport_width=1280,
            viewport_height=800,
            nodes=(),
            compact_text="",
            dom_hash="dom_w30_l3",
            semantic_vacuum_ids=(),
            has_canvas=False,
            has_captcha_challenge=False,
            captcha_element_ids=(),
            frame_count=1,
            cdp_node_count=0,
        )

    ctx.executor.axtree_extractor.extract = _fake_ax_extract  # type: ignore[method-assign]

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users["OPERATOR"])
        tok_apr = _login(client, "tenant_a", *users["APPROVER"])
        resp = client.post(
            "/api/v1/tasks",
            headers=_auth_hdr(tok_op),
            data={
                "instruction": "并行 L3 测试",
                "profile_id": "builtin_range",
                "execution_strategy": "parallel_auto",
                "wait_for_initial_pause": "true",
            },
        )
        assert resp.status_code == 201
        parent_id = resp.json()["task"]["task_id"]

        # 找到 sub_a / sub_b / sub_c / sub_d
        subs_by_key = {
            s["subtask_key"]: s
            for s in client.get(f"/api/v1/tasks/{parent_id}/subtasks", headers=_auth_hdr(tok_op)).json()["subtasks"]
        }
        # 等待 sub_a 进入 PENDING_HUMAN_APPROVAL
        sub_a_row = _portal_run(
            client,
            lambda: _wait_for_task_status(ctx.state_store, subs_by_key["sub_a"]["task_id"], {"PENDING_HUMAN_APPROVAL"}),
        )
        assert sub_a_row.pending_approval_id is not None

        # 关键断言：sub_a 处于挂起态时，绝不提前释放 Semaphore 许可！
        # 当前 2 个并发席位已被 sub_a(挂起) 与 sub_b(运行) 占满，因此 sub_d 尚未启动、峰值活跃会话 <= 2
        assert sub_d_started is False
        assert pool.peak_active <= 2

        # 放行 sub_b 完成 -> 释放 1 席位 -> 兄弟 sub_d 开始并完成，而 sub_a 仍挂起、sub_c 仍 QUEUED
        async def _release_b_and_wait_d():
            sub_b_can_finish.set()
            await _wait_for_task_status(ctx.state_store, subs_by_key["sub_b"]["task_id"], {"COMPLETED"})
            await _wait_for_task_status(ctx.state_store, subs_by_key["sub_d"]["task_id"], {"COMPLETED"})

        _portal_run(client, _release_b_and_wait_d)
        assert sub_d_started is True
        assert pool.peak_active == 2
        assert ctx.state_store.get_task(subs_by_key["sub_c"]["task_id"]).status == "QUEUED"  # type: ignore[union-attr]

        # 驳回 sub_a 的 L3 审批 -> sub_a 落 FAILED -> 下游 sub_c 级联 CANCELLED -> 父任务落 FAILED 且保留完整明细
        dec = client.post(
            f"/api/v1/approvals/{sub_a_row.pending_approval_id}/decision",
            headers=_auth_hdr(tok_apr),
            json={"decision": "REJECT", "comment": "金额待确认"},
        )
        assert dec.status_code == 200, dec.text

        done_parent = _portal_run(
            client,
            lambda: _wait_for_task_status(ctx.state_store, parent_id, {"FAILED"}),
        )
        assert done_parent.status == "FAILED"
        sub_c_row = ctx.state_store.get_task(subs_by_key["sub_c"]["task_id"])
        assert sub_c_row is not None and sub_c_row.status == "CANCELLED"

        parent_detail = client.get(f"/api/v1/tasks/{parent_id}", headers=_auth_hdr(tok_op)).json()
        rcpt = parent_detail["receipt_summary"]
        comp_keys = {item["subtask_key"] for item in rcpt["completed_subtasks"]}
        fail_map = {item["subtask_key"]: item["status"] for item in rcpt["failed_subtasks"]}
        assert comp_keys == {"sub_b", "sub_d"}
        assert fail_map == {"sub_a": "FAILED", "sub_c": "CANCELLED"}
        assert len(pool.active_sessions) == 0


def test_06_security_fail_closed_cascade(tmp_path: Path) -> None:
    app, ctx, pool = _build_w30_app(tmp_path, BROWSER_POOL_MAX_SESSIONS="2", MAX_PARALLEL_SUBTASKS="3")
    users = _seed_tenant_users(app, "tenant_a")

    def _decompose(*args: Any, **kwargs: Any):
        return (
            ParallelTaskGraphSchema(
                should_parallelize=True,
                reason="安全级联验证",
                subtasks=[
                    SubtaskSpecSchema(subtask_key="sub_sec", title="触发越域A", instruction="执行A"),
                    SubtaskSpecSchema(subtask_key="sub_sib", title="运行中兄弟B", instruction="执行B"),
                    SubtaskSpecSchema(subtask_key="sub_wait", title="下游排队C", instruction="执行C", depends_on=["sub_sib"]),
                ],
            ),
            [],
        )

    sib_started = asyncio.Event()

    async def _run_subtask(session: Any, **kwargs: Any) -> AgentRunState:
        tid = kwargs["task_id"]
        row = ctx.state_store.get_task(tid)
        assert row is not None
        skey = str(row.subtask_key or "")
        if skey == "sub_sib":
            sib_started.set()
            await asyncio.sleep(30.0)
        if skey == "sub_sec":
            await asyncio.wait_for(sib_started.wait(), timeout=2.0)
            return AgentRunState(
                task_id=tid,
                status="TERMINATED_SECURITY",
                tier=kwargs["tier"],
                instruction=kwargs["instruction"],
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                steps_used=1,
                security_reason="DOMAIN_NOT_ALLOWED: 尝试跳转未授权域名",
                error_message="尝试跳转未授权域名",
                tenant_id="tenant_a",
            )
        raise AssertionError(f"Should never launch {skey}")

    ctx.task_manager.orchestrator.task_planner.decompose_parallel_dag = _decompose  # type: ignore[method-assign]
    ctx.task_manager.orchestrator.run_task = _run_subtask  # type: ignore[method-assign]

    with TestClient(app) as client:
        tok = _login(client, "tenant_a", *users["OPERATOR"])
        r = client.post(
            "/api/v1/tasks",
            headers=_auth_hdr(tok),
            data={
                "instruction": "安全级联演练",
                "profile_id": "builtin_range",
                "execution_strategy": "parallel_auto",
                "wait_for_initial_pause": "false",
            },
        )
        assert r.status_code == 201
        parent_id = r.json()["task"]["task_id"]

        done_parent = _portal_run(
            client,
            lambda: _wait_for_task_status(ctx.state_store, parent_id, {"TERMINATED_SECURITY"}),
        )
        assert done_parent.status == "TERMINATED_SECURITY"
        subs = ctx.state_store.list_subtasks_for_parent(parent_id, tenant_id="tenant_a")
        status_by_key = {s.subtask_key: s.status for s in subs}
        assert status_by_key["sub_sec"] == "TERMINATED_SECURITY"
        assert status_by_key["sub_sib"] == "CANCELLED"
        assert status_by_key["sub_wait"] == "CANCELLED"
        assert len(pool.active_sessions) == 0


def test_07_concurrent_cancel_zero_deadlock_approval_stale_upload_intact_and_takeover_409(
    tmp_path: Path,
) -> None:
    app, ctx, pool = _build_w30_app(tmp_path, BROWSER_POOL_MAX_SESSIONS="2", MAX_PARALLEL_SUBTASKS="3")
    users = _seed_tenant_users(app, "tenant_a")

    def _decompose(*args: Any, **kwargs: Any):
        return (
            ParallelTaskGraphSchema(
                should_parallelize=True,
                reason="取消并发与共享附件保护",
                subtasks=[
                    SubtaskSpecSchema(subtask_key="sub_l3", title="挂起审批A", instruction="审批A", attachment_indices=[0]),
                    SubtaskSpecSchema(subtask_key="sub_race", title="竞态完结B", instruction="完结B", attachment_indices=[0]),
                ],
            ),
            [],
        )

    race_release = asyncio.Event()
    race_entered = asyncio.Event()

    async def _run_subtask(session: Any, **kwargs: Any) -> AgentRunState:
        tid = kwargs["task_id"]
        row = ctx.state_store.get_task(tid)
        assert row is not None
        skey = str(row.subtask_key or "")
        if skey == "sub_l3":
            pkt = _make_l3_packet(
                authority=ctx.executor.approval_authority,
                task_id=tid,
                profile_id="builtin_range",
                initiator_id=row.initiator_id,
                initiator_role=row.initiator_role,
            )
            return AgentRunState(
                task_id=tid,
                status="PENDING_HUMAN_APPROVAL",
                tier=kwargs["tier"],
                instruction=kwargs["instruction"],
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=pkt.pending_action.expected_fields,
                steps_used=1,
                pending_l3_packet=pkt,
                tenant_id="tenant_a",
            )
        race_entered.set()
        await race_release.wait()
        return AgentRunState(
            task_id=tid,
            status="COMPLETED",
            tier=kwargs["tier"],
            instruction=kwargs["instruction"],
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=None,
            expected_fields=(),
            steps_used=1,
            receipt_summary={"ok": "raced"},
            tenant_id="tenant_a",
        )

    ctx.task_manager.orchestrator.task_planner.decompose_parallel_dag = _decompose  # type: ignore[method-assign]
    ctx.task_manager.orchestrator.run_task = _run_subtask  # type: ignore[method-assign]

    with TestClient(app) as client:
        tok = _login(client, "tenant_a", *users["OPERATOR"])
        r = client.post(
            "/api/v1/tasks",
            headers=_auth_hdr(tok),
            data={
                "instruction": "共享附件并行取消验证",
                "profile_id": "builtin_range",
                "execution_strategy": "parallel_auto",
                "wait_for_initial_pause": "true",
            },
            files=[
                ("files", ("shared.xlsx", b"PK\x03\x04shared", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")),
            ],
        )
        assert r.status_code == 201
        parent_id = r.json()["task"]["task_id"]

        # 护栏 B：对 PARENT_DAG 发起人工接管必须返回 409 INVALID_TASK_STATE
        tk_resp = client.post(f"/api/v1/tasks/{parent_id}/takeover/request", headers=_auth_hdr(tok))
        assert tk_resp.status_code == 409
        assert tk_resp.json()["error_code"] == "INVALID_TASK_STATE"

        subs = ctx.state_store.list_subtasks_for_parent(parent_id, tenant_id="tenant_a")
        by_key = {s.subtask_key: s for s in subs}
        l3_row = _portal_run(
            client,
            lambda: _wait_for_task_status(ctx.state_store, by_key["sub_l3"].task_id, {"PENDING_HUMAN_APPROVAL"}),
        )
        assert l3_row.pending_approval_id is not None
        approval_id = l3_row.pending_approval_id
        _portal_run(client, lambda: asyncio.wait_for(race_entered.wait(), timeout=2.0))

        # 确认上传文件存在
        att_paths = json.loads(l3_row.attachment_paths_json)
        assert len(att_paths) == 1
        shared_file = Path(att_paths[0])
        assert shared_file.is_file()

        # 并发触发：释放 sub_race 终局回调 与 cancel_task(parent_id) 同时执行，验证零死锁
        op_user = next(u for u in ctx.auth_store.list_users("tenant_a") if u.username == users["OPERATOR"][0])
        from backend.models import AuthenticatedUser

        auth_user = AuthenticatedUser(
            user_id=op_user.user_id,
            username=op_user.username,
            tenant_id="tenant_a",
            role="USER",
            display_name=op_user.display_name,
            jti="jti_w30",
        )

        async def _concurrent_cancel_and_complete():
            race_release.set()
            res = await asyncio.wait_for(
                ctx.task_manager.cancel_task(user=auth_user, task_id=parent_id, reason="用户取消"),
                timeout=3.0,
            )
            return res

        cancelled_parent = _portal_run(client, _concurrent_cancel_and_complete)
        assert cancelled_parent.status == "CANCELLED"
        # L3 审批单已作废、全部浏览器席位归还、共享附件目录未被子任务删除
        apr_after = ctx.state_store.get_approval_for_tenant(approval_id, tenant_id="tenant_a")
        assert apr_after.status == "EXPIRED_OR_STALE"
        assert len(pool.active_sessions) == 0
        assert shared_file.is_file()


def test_08_list_tasks_isolation_analytics_no_double_count_audit_and_reconcile(tmp_path: Path) -> None:
    app, ctx, _ = _build_w30_app(tmp_path)
    users_a = _seed_tenant_users(app, "tenant_a")
    users_b = _seed_tenant_users(app, "tenant_b", prefix="b_")

    def _decompose(*args: Any, **kwargs: Any):
        return (
            ParallelTaskGraphSchema(
                should_parallelize=True,
                reason="成本与审计聚合",
                subtasks=[
                    SubtaskSpecSchema(subtask_key="sub_x", title="子任务X", instruction="执行X"),
                    SubtaskSpecSchema(subtask_key="sub_y", title="子任务Y", instruction="执行Y"),
                ],
            ),
            [],
        )

    async def _run_subtask(session: Any, **kwargs: Any) -> AgentRunState:
        return AgentRunState(
            task_id=kwargs["task_id"],
            status="COMPLETED",
            tier=kwargs["tier"],
            instruction=kwargs["instruction"],
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=None,
            expected_fields=(),
            steps_used=3,
            vision_calls_used=1,
            total_prompt_tokens=100,
            total_completion_tokens=50,
            total_cost_rmb=Decimal("0.0100"),
            platform_cost_rmb=Decimal("0.0100"),
            model_source="CATALOG",
            receipt_summary={"ok": "1"},
            tenant_id="tenant_a",
        )

    ctx.task_manager.orchestrator.task_planner.decompose_parallel_dag = _decompose  # type: ignore[method-assign]
    ctx.task_manager.orchestrator.run_task = _run_subtask  # type: ignore[method-assign]

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users_a["OPERATOR"])
        tok_apr = _login(client, "tenant_a", *users_a["APPROVER"])
        tok_admin = _login(client, "tenant_a", *users_a["SCRIPT_ADMIN"])
        tok_b = _login(client, "tenant_b", *users_b["OPERATOR"])

        r = client.post(
            "/api/v1/tasks",
            headers=_auth_hdr(tok_op),
            data={
                "instruction": "统计口径验证",
                "profile_id": "builtin_range",
                "execution_strategy": "parallel_auto",
                "wait_for_initial_pause": "false",
            },
        )
        assert r.status_code == 201
        parent_id = r.json()["task"]["task_id"]
        _portal_run(client, lambda: _wait_for_task_status(ctx.state_store, parent_id, {"COMPLETED"}))

        # 1) GET /api/v1/tasks 默认隐藏子任务，include_children=true 展示子任务，而 state_store.list_tasks 默认保留子任务
        top_only = client.get("/api/v1/tasks", headers=_auth_hdr(tok_op)).json()
        assert [t["task_id"] for t in top_only] == [parent_id]

        with_children = client.get("/api/v1/tasks?include_children=true", headers=_auth_hdr(tok_op)).json()
        assert len(with_children) == 3

        store_default = ctx.state_store.list_tasks("tenant_a")
        assert len(store_default) == 3

        # 2) /subtasks 跨租户严格 403、同租户非发起人 USER 严格 403、发起人与 ADMIN 放行
        assert client.get(f"/api/v1/tasks/{parent_id}/subtasks", headers=_auth_hdr(tok_b)).status_code == 403
        assert client.get(f"/api/v1/tasks/{parent_id}/subtasks", headers=_auth_hdr(tok_apr)).status_code == 403
        sub_detail_resp = client.get(f"/api/v1/tasks/{parent_id}/subtasks", headers=_auth_hdr(tok_op))
        assert sub_detail_resp.status_code == 200
        sub_detail = sub_detail_resp.json()
        assert sub_detail["completed_count"] == 2
        assert len(sub_detail["subtasks"]) == 2
        assert client.get(f"/api/v1/tasks/{parent_id}/subtasks", headers=_auth_hdr(tok_admin)).status_code == 200

        # 3) PARENT_DAG 不写 task_cost_ledgers，且 /analytics/summary 与 cost-series 不双算父壳
        assert ctx.state_store.get_task_cost_ledger(parent_id) is None
        summary = client.get("/api/v1/analytics/summary", headers=_auth_hdr(tok_op)).json()
        assert summary["total_tasks"] == 2
        assert summary["steps_total"] == 6
        assert summary["total_tokens"] == 300
        assert summary["total_cost_rmb"] == "0.0200"

        series = client.get("/api/v1/analytics/cost-series", headers=_auth_hdr(tok_op)).json()
        assert sum(p["task_count"] for p in series["points"]) == 2
        assert sum(Decimal(p["cost_rmb"]) for p in series["points"]) == Decimal("0.0200")

        # 4) /audit/timeline 与 /audit/chain/verify 完整覆盖子任务且链校验有效
        timeline = client.get("/api/v1/audit/timeline", headers=_auth_hdr(tok_op)).json()
        tl_task_ids = {e["task_id"] for e in timeline["entries"]}
        sub_ids = {s["task_id"] for s in sub_detail["subtasks"]}
        assert sub_ids.issubset(tl_task_ids)
        assert timeline["chain_verification"]["valid"] is True

        verify = client.get("/api/v1/audit/chain/verify", headers=_auth_hdr(tok_admin)).json()
        assert verify["valid"] is True
        assert verify["tenant_entry_count"] >= 4

        # 5) reconcile_task_projection_from_chain 保持 PARENT_DAG 终态与 orchestration_mode 不误覆盖
        reconciled = ctx.audit_gateway.reconcile_task_projection_from_chain(
            task_id=parent_id,
            tenant_id="tenant_a",
        )
        assert reconciled == "COMPLETED"
        p_after = ctx.state_store.get_task(parent_id)
        assert p_after is not None
        assert p_after.status == "COMPLETED"
        assert p_after.orchestration_mode == "PARENT_DAG"


def test_09_w29_9_attachment_amount_hint_preserved_when_pseudofields_stripped() -> None:
    """回归验证 W29.9 边界修复：剥离全部非金额伪字段导致 effective_l3_fields=() 时仍保留附件 Decimal 金额提示。"""
    settings = AppSettings.from_env({"MODEL_ENV": "demo"})
    gateway = LLMGateway(settings=settings)
    guard = DomainAllowlistGuard(
        profiles=[
            AllowlistProfile(
                profile_id="p_hint",
                name="金额提示回归",
                track="automated_range",
                enabled=True,
                authorization_id="auth_hint",
                valid_until=datetime(2099, 1, 1, tzinfo=UTC),
                allowed_hosts=(HostRule(pattern="portal.example.com", schemes=("https",)),),
            )
        ]
    )
    authority = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
    captured_actions: list[BrowserAction] = []

    im_stub = Image.new("RGB", (32, 32), (240, 240, 240))
    buf_stub = io.BytesIO()
    im_stub.save(buf_stub, format="PNG")
    stub_png = buf_stub.getvalue()
    stub_roi = VisionFrame(
        mode="roi",
        clean_png_bytes=stub_png,
        som_png_bytes=stub_png,
        source_size=(1280, 800),
        output_size=(32, 32),
        crop_box=BoundingBox(x=0, y=0, width=32, height=32),
        visible_element_ids=(1,),
        pixel_reduction_ratio=Decimal("0.05"),
    )

    class _FakeExec(ActionExecutor):
        async def execute_action(self, session: Any, action: BrowserAction, **kwargs: Any) -> ExecutionResult:
            captured_actions.append(action)
            snap = kwargs.get("snapshot_before")
            if len(captured_actions) == 1:
                # 首次返回带未命中非金额伪字段的 L3 挂起包
                rec = ReconciliationReport(
                    checked_at_iso=datetime.now(UTC).isoformat(),
                    all_matched=False,
                    mismatched_fields=("fake_non_decimal",),
                    total_diff_yuan=Decimal("0.00"),
                    readback_digest="rb_1",
                    comparisons=(
                        FieldComparison(
                            field_key="fake_non_decimal",
                            label="结果页提示语",
                            kind="text",
                            expected_value="提交成功",
                            actual_value="",
                            matched=False,
                        ),
                    ),
                )
                ch = authority.issue_challenge(
                    task_id=kwargs["task_id"],
                    profile_id="p_hint",
                    initiator_id="u1",
                    initiator_role="USER",
                    action=action,
                    target_element_id=1,
                    target_label="提交",
                    page_url="https://portal.example.com/form",
                    dom_hash="h1",
                    reconciliation_digest="rb_1",
                    ttl_sec=3600,
                )
                pkt = L3ApprovalPacket(
                    challenge=ch,
                    gate_decision=GateDecision(
                        level="L3",
                        requires_approval=True,
                        requires_takeover=False,
                        matched_rules=("HIGH_RISK_SUBMIT",),
                        target_element_id=1,
                        target_label="提交",
                        phase="BUSINESS",
                        reason="SUBMIT",
                    ),
                    reconciliation=rec,
                    roi_frame=stub_roi,
                    pending_action=action,
                )
                return ExecutionResult(
                    status="PENDING_HUMAN_APPROVAL",
                    action=action,
                    action_level="L3",
                    phase_before="BUSINESS",
                    phase_after="BUSINESS",
                    url_before="https://portal.example.com/form",
                    url_after="https://portal.example.com/form",
                    dom_hash_before="h1",
                    dom_hash_after="h1",
                    dom_changed=False,
                    l3_packet=pkt,
                    snapshot_after=snap,
                )
            # 第二次为剥离非金额伪字段后的干净 L3 重签
            rec2 = ReconciliationReport(
                checked_at_iso=datetime.now(UTC).isoformat(),
                all_matched=True,
                mismatched_fields=(),
                total_diff_yuan=Decimal("0.00"),
                readback_digest="rb_2",
                comparisons=(),
            )
            ch2 = authority.issue_challenge(
                task_id=kwargs["task_id"],
                profile_id="p_hint",
                initiator_id="u1",
                initiator_role="USER",
                action=action,
                target_element_id=1,
                target_label="提交",
                page_url="https://portal.example.com/form",
                dom_hash="h1",
                reconciliation_digest="rb_2",
                ttl_sec=3600,
            )
            pkt2 = L3ApprovalPacket(
                challenge=ch2,
                gate_decision=GateDecision(
                    level="L3",
                    requires_approval=True,
                    requires_takeover=False,
                    matched_rules=("HIGH_RISK_SUBMIT",),
                    target_element_id=1,
                    target_label="提交",
                    phase="BUSINESS",
                    reason="SUBMIT",
                ),
                reconciliation=rec2,
                roi_frame=stub_roi,
                pending_action=action,
            )
            return ExecutionResult(
                status="PENDING_HUMAN_APPROVAL",
                action=action,
                action_level="L3",
                phase_before="BUSINESS",
                phase_after="BUSINESS",
                url_before="https://portal.example.com/form",
                url_after="https://portal.example.com/form",
                dom_hash_before="h1",
                dom_hash_after="h1",
                dom_changed=False,
                l3_packet=pkt2,
                snapshot_after=snap,
            )

    fake_exec = _FakeExec(
        approval_authority=authority,
    )
    orch = AgentOrchestrator(llm_gateway=gateway, action_executor=fake_exec)

    node_btn = AXNode(
        element_id=1,
        role="button",
        name="提交",
        tag_name="button",
        bbox=BoundingBox(x=10, y=10, width=80, height=30),
        css_selector="#submit",
    )
    snap = AXSnapshot(
        url="https://portal.example.com/form",
        title="申报页",
        viewport_width=1280,
        viewport_height=800,
        nodes=(node_btn,),
        compact_text=node_btn.format_compact_line(),
        dom_hash="h1",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=1,
    )

    async def _extract(*args: Any, **kwargs: Any) -> AXSnapshot:
        return snap

    orch._extract_page_snapshot = _extract  # type: ignore[method-assign]

    def _chat_struct(messages: Any, schema_cls: Any, **kwargs: Any):
        from core.planner_models import NextActionDecisionSchema

        return (
            NextActionDecisionSchema(
                decision="ACT",
                thought="点击提交按钮",
                action="click",
                target_id=1,
            ),
            [_sample_llm_resp()],
        )

    gateway.chat_structured_with_repair = _chat_struct  # type: ignore[method-assign]

    att = AttachmentSummary(
        file_path="budget.xlsx",
        filename="budget.xlsx",
        file_format="xlsx",
        sha256="abc",
        size_bytes=100,
        row_count=2,
        headers=("项目", "金额"),
        rows=(("A", "8888.50"),),
        computed_total_yuan=Decimal("8888.50"),
        computed_quantity_total=None,
        column_totals={"金额": Decimal("8888.50")},
        text_preview="项目 金额",
    )
    init_state = AgentRunState(
        task_id="task_hint_1",
        status="COMPLETED",
        tier="balanced",
        instruction="提交申报",
        credential_id=None,
        attachment_paths=(),
        attachments=(att,),
        plan=None,
        expected_fields=(
            FieldExpectation(
                field_key="fake_non_decimal",
                label="结果页提示语",
                expected_value="提交成功",
                kind="text",
            ),
        ),
    )

    sess = SimpleNamespace(
        session_id="sess_hint",
        task_id="task_hint_1",
        profile_id="p_hint",
        current_url="https://portal.example.com/form",
        page=SimpleNamespace(url="https://portal.example.com/form"),
        is_alive=lambda: True,
        touch=lambda: None,
    )

    async def _run():
        return await orch._run_execution_loop(
            sess,  # type: ignore[arg-type]
            init_state,
            actor_role="USER",
            actor_id="u1",
            authorization=None,
            now=datetime.now(UTC),
        )

    final_state = asyncio.run(_run())
    assert final_state.status == "PENDING_HUMAN_APPROVAL"
    assert len(captured_actions) == 2
    assert captured_actions[1].expected_fields == ()
    assert captured_actions[1].amount_yuan_hint == Decimal("8888.50")
