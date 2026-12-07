# -*- coding: utf-8 -*-
"""W29.4 · 通用内核稳健升级：L3 登录字段隔离、执行器自适应等待与防假停滞回归测试。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
import time
from types import SimpleNamespace
from typing import Any

from pydantic import ValidationError
import pytest

from core.action_executor import ActionExecutor, _compute_page_text_digest
from core.axtree_extractor import evaluate_vlm_triggers
from core.credential_vault import AuthorizationSpec
from core.domain_allowlist import AllowlistProfile, DomainAllowlistGuard, HostRule
from core.executor_models import BrowserAction, FieldExpectation
from core.llm_gateway import LLMGateway
from core.perception_models import AXNode, AXSnapshot, BoundingBox
from core.planner_models import (
    AgentRunState,
    NextActionDecisionSchema,
    TaskPlanSchema,
    TaskPlanStepSchema,
)
from core.safety_gate import (
    ApprovalAuthority,
    DecimalReconciliationError,
    InvalidApprovalSignatureError,
)
from core.settings import AppSettings
from core.task_planner import AgentOrchestrator, TaskPlanner

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_snapshot(
    *,
    url: str = "https://portal.example.com/app/form",
    dom_hash: str = "hash_form_1",
    page_text_excerpt: str = "业务表单页面",
    nodes: tuple[AXNode, ...] = (),
    semantic_vacuum_ids: tuple[int, ...] = (),
    has_captcha_challenge: bool = False,
    captcha_element_ids: tuple[int, ...] = (),
) -> AXSnapshot:
    return AXSnapshot(
        url=url,
        title="业务工作台",
        viewport_width=1280,
        viewport_height=800,
        nodes=nodes,
        compact_text="\n".join(n.format_compact_line() for n in nodes),
        dom_hash=dom_hash,
        semantic_vacuum_ids=semantic_vacuum_ids,
        has_canvas=False,
        has_captcha_challenge=has_captcha_challenge,
        captcha_element_ids=captcha_element_ids,
        frame_count=1,
        cdp_node_count=len(nodes),
        page_text_excerpt=page_text_excerpt,
    )


class _FakeAllowlistSession:
    def __init__(
        self,
        *,
        url: str = "https://portal.example.com/app/form",
        profile_id: str = "p_w29_4",
        task_id: str = "task_w29_4",
        session_id: str = "sess_w29_4",
        page: Any = None,
    ) -> None:
        self.session_id = session_id
        self.task_id = task_id
        self.profile_id = profile_id
        self.current_url = url
        self.alive = True
        self.touches = 0
        self.page = page
        self.allowlist_guard = DomainAllowlistGuard(
            profiles=[
                AllowlistProfile(
                    profile_id=profile_id,
                    name="W29.4 测试站点",
                    track="automated_range",
                    enabled=True,
                    authorization_id="auth_w29_4",
                    valid_until=datetime(2099, 1, 1, tzinfo=timezone.utc),
                    allowed_hosts=(HostRule(pattern="portal.example.com", schemes=("https",)),),
                )
            ]
        )

    def is_alive(self) -> bool:
        return self.alive

    def touch(self) -> None:
        self.touches += 1


class _DictBackedPage:
    """支持 DecimalReconciler._READ_FIELD_JS / _EXTRACT_PAGE_FEEDBACK_JS 语义的轻量离线页面桩。"""

    def __init__(
        self,
        *,
        url: str = "https://portal.example.com/app/form",
        fields: dict[str, str] | None = None,
        receipt: dict[str, str] | None = None,
    ) -> None:
        self.url = url
        self.fields = dict(fields or {})
        self.receipt = dict(receipt or {})
        self.clicked_submit = False
        self.wait_calls: list[tuple[str, int]] = []
        self.frames = [self]
        self.main_frame = self

    async def wait_for_load_state(self, state: str, timeout: int = 5000) -> None:
        self.wait_calls.append((state, int(timeout)))

    async def screenshot(self, **_kwargs: Any) -> bytes:
        from PIL import Image
        import io

        im = Image.new("RGB", (640, 480), (245, 247, 250))
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        return buf.getvalue()

    async def evaluate_handle(self, _js: str, arg: Any = None) -> Any:
        page_ref = self
        is_l2_btn = isinstance(arg, dict) and arg.get("css_selector") == "#l2-btn"

        class _Elem:
            async def click(self, **_kw: Any) -> None:
                if not is_l2_btn:
                    page_ref.clicked_submit = True
                    if not page_ref.receipt:
                        page_ref.receipt = {"receipt_no": "RCPT-W294-001"}

            async def fill(self, _val: str, **_kw: Any) -> None:
                return None

        class _Handle:
            def as_element(self) -> Any:
                return _Elem()

        return _Handle()

    async def evaluate(self, js: str, arg: Any = None) -> Any:
        if "blocked_secret" in js and isinstance(arg, dict):
            fk = str(arg.get("field_key") or "").strip()
            lbl = str(arg.get("label") or "").strip()
            testid = str(arg.get("testid") or "").strip()
            if fk and fk in self.fields:
                return {"found": True, "value": self.fields[fk], "blocked_secret": False}
            if testid and testid in self.fields:
                return {"found": True, "value": self.fields[testid], "blocked_secret": False}
            if lbl and lbl in self.fields:
                return {"found": True, "value": self.fields[lbl], "blocked_secret": False}
            return {"found": False, "value": "", "blocked_secret": False}
        if "alerts" in js and "receipt" in js:
            receipt_data = dict(self.receipt) if self.clicked_submit else {}
            return {"alerts": [], "notices": [], "receipt": receipt_data, "body_excerpt": "业务工作台"}
        if "actionLevelHint" in js or "href" in js or "form_action" in js:
            if isinstance(arg, dict) and arg.get("css_selector") == "#l2-btn":
                return {
                    "found": True,
                    "tag_name": "button",
                    "button_type": "button",
                    "in_form": False,
                    "has_amount_field_in_form": False,
                    "href": "",
                    "form_action": "",
                }
            return {
                "found": True,
                "tag_name": "button",
                "button_type": "submit",
                "in_form": True,
                "href": "",
                "form_action": "",
            }
        return {}


def test_w29_4_01_settings_schema_and_compose_env_alignment() -> None:
    s_def = AppSettings.from_env({})
    assert s_def.wait_poll_interval_sec == 1.5
    assert s_def.wait_adaptive_max_sec == 30.0
    assert s_def.wait_max_consecutive_without_stagnation == 6

    s_custom = AppSettings.from_env(
        {
            "WAIT_POLL_INTERVAL_SEC": "0.05",
            "WAIT_ADAPTIVE_MAX_SEC": "120.0",
            "WAIT_MAX_CONSECUTIVE_WITHOUT_STAGNATION": "30",
        }
    )
    assert s_custom.wait_poll_interval_sec == 0.05
    assert s_custom.wait_adaptive_max_sec == 120.0
    assert s_custom.wait_max_consecutive_without_stagnation == 30

    for bad_env in (
        {"WAIT_POLL_INTERVAL_SEC": "0.04"},
        {"WAIT_POLL_INTERVAL_SEC": "10.1"},
        {"WAIT_ADAPTIVE_MAX_SEC": "0.9"},
        {"WAIT_ADAPTIVE_MAX_SEC": "120.1"},
        {"WAIT_MAX_CONSECUTIVE_WITHOUT_STAGNATION": "0"},
        {"WAIT_MAX_CONSECUTIVE_WITHOUT_STAGNATION": "31"},
    ):
        with pytest.raises(ValidationError):
            AppSettings.from_env(bad_env)

    assert NextActionDecisionSchema(decision="ACT", thought="等待", action="wait_network_idle").wait_timeout_ms is None
    assert (
        NextActionDecisionSchema(
            decision="ACT",
            thought="等待",
            action="wait_network_idle",
            wait_timeout_ms=500,
        ).wait_timeout_ms
        == 500
    )
    assert (
        NextActionDecisionSchema(
            decision="ACT",
            thought="等待",
            action="wait_network_idle",
            wait_timeout_ms=120000,
        ).wait_timeout_ms
        == 120000
    )
    for bad_ms in (499, 120001):
        with pytest.raises(ValidationError):
            NextActionDecisionSchema(
                decision="ACT",
                thought="等待",
                action="wait_network_idle",
                wait_timeout_ms=bad_ms,
            )

    for env_rel in (".env.example", "deploy/.env.docker.dev.example", "deploy/.env.docker.example"):
        lines = [ln.strip() for ln in (_REPO_ROOT / env_rel).read_text(encoding="utf-8").splitlines()]
        assert "WAIT_POLL_INTERVAL_SEC=1.5" in lines, env_rel
        assert "WAIT_ADAPTIVE_MAX_SEC=30.0" in lines, env_rel
        assert "WAIT_MAX_CONSECUTIVE_WITHOUT_STAGNATION=6" in lines, env_rel

    for compose_rel in ("docker-compose.yml", "docker-compose.prod.yml"):
        text = (_REPO_ROOT / compose_rel).read_text(encoding="utf-8")
        assert "WAIT_POLL_INTERVAL_SEC: ${WAIT_POLL_INTERVAL_SEC:-1.5}" in text, compose_rel
        assert "WAIT_ADAPTIVE_MAX_SEC: ${WAIT_ADAPTIVE_MAX_SEC:-30.0}" in text, compose_rel
        assert "WAIT_MAX_CONSECUTIVE_WITHOUT_STAGNATION: ${WAIT_MAX_CONSECUTIVE_WITHOUT_STAGNATION:-6}" in text, compose_rel


def test_w29_4_02_exact_l3_auth_field_filter_and_account_anti_false_positive() -> None:
    biz_nodes = (
        AXNode(
            element_id=1,
            role="textbox",
            name="申报总金额（元）",
            tag_name="input",
            value="999.00",
            css_selector='input[name="total_amount_yuan"]',
            bbox=BoundingBox(20, 20, 200, 32),
        ),
        AXNode(
            element_id=2,
            role="textbox",
            name="收款账号",
            tag_name="input",
            value="62220001",
            css_selector='input[name="account"]',
            bbox=BoundingBox(20, 70, 200, 32),
        ),
        AXNode(
            element_id=3,
            role="button",
            name="提交申报",
            tag_name="button",
            action_level_hint="L3",
            css_selector="#submit-btn",
            bbox=BoundingBox(20, 120, 120, 36),
        ),
    )
    biz_snap = _make_snapshot(nodes=biz_nodes)

    plan_with_auth_and_account = TaskPlanSchema(
        status="READY",
        objective_summary="登录并提交申报",
        planned_steps=[
            TaskPlanStepSchema(
                step_no=1,
                goal="登录系统",
                expected_phase="AUTH",
                target_field_keys=["username", "password"],
            ),
            TaskPlanStepSchema(
                step_no=2,
                goal="填报并提交",
                expected_phase="BUSINESS",
                target_field_keys=["account", "total_amount_yuan"],
            ),
        ],
    )

    authority = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
    page = _DictBackedPage(
        fields={"total_amount_yuan": "999.00", "account": "62220001"},
    )

    class _StaticExtractor:
        def __init__(self, snap: AXSnapshot) -> None:
            self.snap = snap

        async def extract(self, _page: Any, **_kwargs: Any) -> AXSnapshot:
            return self.snap

    extractor = _StaticExtractor(biz_snap)
    executor = ActionExecutor(approval_authority=authority, axtree_extractor=extractor)  # type: ignore[arg-type]
    session = _FakeAllowlistSession(page=page)
    executor._get_state(session).phase = "BUSINESS"  # type: ignore[arg-type]

    # A. 直接调用过滤函数：过滤 AUTH/vault/DOM不存在的白名单字段，保留 decimal 与业务页 account
    filtered = AgentOrchestrator._filter_business_expected_fields(
        (
            FieldExpectation(field_key="username", label="用户名", expected_value="op1", kind="text"),
            FieldExpectation(field_key="password", label="密码", expected_value="***", kind="text"),
            FieldExpectation(field_key="corp_secret", label="动态口令", expected_value="{{vault.c1.otp}}", kind="text"),
            FieldExpectation(field_key="account", label="收款账号", expected_value="62220001", kind="text"),
            FieldExpectation(field_key="total_amount_yuan", label="申报总金额（元）", expected_value="999.00", kind="decimal"),
        ),
        plan=plan_with_auth_and_account,
        snapshot=biz_snap,
    )
    assert [f.field_key for f in filtered] == ["account", "total_amount_yuan"]

    # B. 正向修复端到端：plan.expected_fields 混入 username/password（DOM 无）+ 业务 decimal + account，
    # 挂起 L3 后人工批准执行不再抛 DecimalReconciliationError
    async def _run_positive_and_negative() -> None:
        now = datetime.now(timezone.utc)
        auth = AuthorizationSpec(
            authorization_id="auth_w29_4",
            grantor_name="admin1",
            grantee_role="USER",
            allowlist_profile_id="p_w29_4",
            allowed_actions=("login", "declare", "read_only"),
            max_single_amount_yuan=Decimal("5000.00"),
            valid_from=datetime(2020, 1, 1, tzinfo=timezone.utc),
            valid_until=datetime(2099, 1, 1, tzinfo=timezone.utc),
            revoked=False,
            created_at=now,
        )

        def _pos_transport(_route: Any, msgs: list[dict[str, Any]], _t: Any, _to: Any) -> dict[str, Any]:
            sys_txt = str(msgs[0]["content"])
            if "任务规划器" in sys_txt:
                return {
                    "content": json.dumps(
                        {
                            "status": "READY",
                            "objective_summary": "登录并提交业务申报",
                            "planned_steps": [
                                {
                                    "step_no": 1,
                                    "goal": "登录",
                                    "expected_phase": "AUTH",
                                    "target_field_keys": ["username", "password"],
                                },
                                {
                                    "step_no": 2,
                                    "goal": "提交业务表单",
                                    "expected_phase": "BUSINESS",
                                    "target_field_keys": ["account", "total_amount_yuan"],
                                },
                            ],
                            "expected_fields": [
                                {"field_key": "username", "label": "用户名", "expected_value": "op1", "kind": "text"},
                                {"field_key": "password", "label": "密码", "expected_value": "secret", "kind": "text"},
                                {"field_key": "account", "label": "收款账号", "expected_value": "62220001", "kind": "text"},
                                {
                                    "field_key": "total_amount_yuan",
                                    "label": "申报总金额（元）",
                                    "expected_value": "999.00",
                                    "kind": "decimal",
                                },
                            ],
                        },
                        ensure_ascii=False,
                    ),
                    "prompt_tokens": 20,
                    "completion_tokens": 20,
                }
            return {
                "content": json.dumps(
                    {"decision": "ACT", "thought": "点击提交申报", "action": "click", "target_id": 3},
                    ensure_ascii=False,
                ),
                "prompt_tokens": 20,
                "completion_tokens": 10,
            }

        gw = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}), transport=_pos_transport)
        orch = AgentOrchestrator(llm_gateway=gw, action_executor=executor)
        st_l3 = await orch.run_task(
            session,  # type: ignore[arg-type]
            instruction="提交业务申报单",
            authorization=auth,
            now=now,
        )
        assert st_l3.status == "PENDING_HUMAN_APPROVAL"
        assert st_l3.pending_l3_packet is not None
        comp_keys = [c.field_key for c in st_l3.pending_l3_packet.reconciliation.comparisons]
        assert comp_keys == ["account", "total_amount_yuan"]
        assert "username" not in comp_keys and "password" not in comp_keys

        sig = authority.sign_approval(
            st_l3.pending_l3_packet.challenge,
            approver_id="apr-w294",
            approver_role="APPROVER",
            decision="APPROVE",
            now=now,
        )
        st_done = await orch.resume_after_l3_decision(
            session,  # type: ignore[arg-type]
            st_l3,
            sig,
            actor_role="USER",
            actor_id="op1",
            authorization=auth,
            now=now,
        )
        assert st_done.status == "COMPLETED"
        assert st_done.receipt_summary.get("receipt_no") == "RCPT-W294-001"

        # C. 反向防误杀：业务页存在 account，若值不一致绝不被误过滤，仍触发 DECIMAL_MISMATCH
        page.clicked_submit = False
        page.fields["account"] = "62229999"
        heal_seen = {"n": 0}

        def _mismatch_transport(_route: Any, msgs: list[dict[str, Any]], _t: Any, _to: Any) -> dict[str, Any]:
            sys_txt = str(msgs[0]["content"])
            usr_txt = str(msgs[-1]["content"])
            if "任务规划器" in sys_txt:
                return _pos_transport(None, msgs, None, None)
            if "DECIMAL_MISMATCH" in usr_txt:
                heal_seen["n"] += 1
                page.fields["account"] = "62220001"
                return {
                    "content": json.dumps(
                        {"decision": "ACT", "thought": "重新提交", "action": "click", "target_id": 3},
                        ensure_ascii=False,
                    ),
                    "prompt_tokens": 10,
                    "completion_tokens": 10,
                }
            return {
                "content": json.dumps(
                    {"decision": "ACT", "thought": "点击提交", "action": "click", "target_id": 3},
                    ensure_ascii=False,
                ),
                "prompt_tokens": 10,
                "completion_tokens": 10,
            }

        gw_mis = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}), transport=_mismatch_transport)
        orch_mis = AgentOrchestrator(llm_gateway=gw_mis, action_executor=executor)
        st_mis = await orch_mis.run_task(
            session,  # type: ignore[arg-type]
            instruction="核验账号后提交",
            authorization=auth,
            now=now,
        )
        assert heal_seen["n"] >= 1
        assert any(h.error_source == "DECIMAL_MISMATCH" and "account" in h.mismatched_fields for h in st_mis.heal_history)
        assert st_mis.status == "PENDING_HUMAN_APPROVAL"

        # D. 金额红线零降级：kind="decimal" 篡改被 HMAC 摘要校验拒绝，且直接对 mismatch 签章仍触发 DecimalReconciliationError
        page.fields["total_amount_yuan"] = "1.00"
        assert st_mis.pending_l3_packet is not None
        sig_bad = authority.sign_approval(
            st_mis.pending_l3_packet.challenge,
            approver_id="apr-w294",
            approver_role="APPROVER",
            decision="APPROVE",
            now=now,
        )
        with pytest.raises(InvalidApprovalSignatureError):
            await executor.resume_l3_approved(
                session,  # type: ignore[arg-type]
                st_mis.pending_l3_packet,
                sig_bad,
                authorization=auth,
                now=now,
            )

        # 用当前已篡改 DOM 重签挑战后调用 resume_l3_approved，必须仍因 rec_now.all_matched=False 抛 DecimalReconciliationError
        rec_tampered = await executor.reconcile_with_task_inputs(
            page,
            st_mis.pending_l3_packet.pending_action.expected_fields,
            task_id=st_mis.task_id,
            snapshot=biz_snap,
            now=now,
        )
        assert not rec_tampered.all_matched
        tampered_challenge = authority.issue_challenge(
            task_id=st_mis.task_id,
            profile_id=session.profile_id,
            initiator_id="op1",
            initiator_role="USER",
            action=st_mis.pending_l3_packet.pending_action,
            target_element_id=3,
            target_label="提交申报",
            page_url=biz_snap.url,
            dom_hash=biz_snap.dom_hash,
            reconciliation_digest=rec_tampered.readback_digest,
            now=now,
        )
        from dataclasses import replace as _dc_replace

        tampered_pkt = _dc_replace(
            st_mis.pending_l3_packet,
            challenge=tampered_challenge,
            reconciliation=rec_tampered,
        )
        sig_tampered = authority.sign_approval(
            tampered_challenge,
            approver_id="apr-w294",
            approver_role="APPROVER",
            decision="APPROVE",
            now=now,
        )
        with pytest.raises(DecimalReconciliationError):
            await executor.resume_l3_approved(
                session,  # type: ignore[arg-type]
                tampered_pkt,
                sig_tampered,
                authorization=auth,
                now=now,
            )

    asyncio.run(_run_positive_and_negative())


def test_w29_4_03_executor_adaptive_wait_backward_compat_wakeup_cap_and_interrupt() -> None:
    authority = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())

    # 1) 窗口硬约束计算
    cap1, poll1 = ActionExecutor._compute_adaptive_wait_window(
        consecutive_waits=0,
        adaptive_max_wait_sec=30.0,
        adaptive_poll_interval_sec=1.5,
        wait_timeout_ms=600,
    )
    assert cap1 == 0.6
    assert poll1 == 0.6 and poll1 <= cap1

    cap2, poll2 = ActionExecutor._compute_adaptive_wait_window(
        consecutive_waits=5,
        adaptive_max_wait_sec=12.0,
        adaptive_poll_interval_sec=1.5,
        wait_timeout_ms=None,
    )
    assert cap2 == 12.0
    assert poll2 == 1.5 and poll2 <= cap2

    async def _run() -> None:
        # 2) adaptive_wait=False 默认保持经典单次 networkidle（W05/W17 向后兼容）
        page_legacy = _DictBackedPage()
        snap0 = _make_snapshot(page_text_excerpt="初始页面")

        class _StaticExt:
            def __init__(self) -> None:
                self.snap = snap0

            async def extract(self, _page: Any, **_kw: Any) -> AXSnapshot:
                return self.snap

        ext = _StaticExt()
        exe = ActionExecutor(approval_authority=authority, axtree_extractor=ext)  # type: ignore[arg-type]
        sess = _FakeAllowlistSession(page=page_legacy)
        res_legacy = await exe.execute_action(
            sess,  # type: ignore[arg-type]
            BrowserAction(action="wait_network_idle", wait_timeout_ms=700),
        )
        assert res_legacy.status == "SUCCESS"
        assert page_legacy.wait_calls == [("networkidle", 700)]

        # 3) 短异步秒醒：仅 page_text_excerpt 在 0.15s 后变化（dom_hash 不变），仍立即唤醒返回
        t_start = time.monotonic()

        async def _mutate_text() -> None:
            await asyncio.sleep(0.15)
            ext.snap = _make_snapshot(dom_hash=snap0.dom_hash, page_text_excerpt="分析完成 100%")

        mut_task = asyncio.create_task(_mutate_text())
        res_wake = await exe.execute_action(
            sess,  # type: ignore[arg-type]
            BrowserAction(action="wait_network_idle"),
            snapshot_before=snap0,
            adaptive_wait=True,
            adaptive_max_wait_sec=10.0,
            adaptive_poll_interval_sec=0.05,
        )
        elapsed_wake = time.monotonic() - t_start
        await mut_task
        assert res_wake.status == "SUCCESS"
        assert res_wake.snapshot_after is not None
        assert _compute_page_text_digest(res_wake.snapshot_after) != _compute_page_text_digest(snap0)
        assert elapsed_wake < 1.2

        # 4) 窗口硬封顶：指定 wait_timeout_ms=500 且无变化时总等待不超过单轮上限
        ext.snap = snap0
        t_cap0 = time.monotonic()
        res_cap = await exe.execute_action(
            sess,  # type: ignore[arg-type]
            BrowserAction(action="wait_network_idle", wait_timeout_ms=500),
            snapshot_before=snap0,
            adaptive_wait=True,
            adaptive_max_wait_sec=30.0,
            adaptive_poll_interval_sec=1.5,
            wait_timeout_explicit=True,
        )
        elapsed_cap = time.monotonic() - t_cap0
        assert res_cap.status == "SUCCESS"
        assert elapsed_cap < 1.2

        # 5) 周期内即时中断：should_interrupt 在 0.12s 触发，1 个轮询周期内立即退出
        interrupted = {"flag": False}

        async def _trigger_interrupt() -> None:
            await asyncio.sleep(0.12)
            interrupted["flag"] = True

        int_task = asyncio.create_task(_trigger_interrupt())
        t_int0 = time.monotonic()
        res_int = await exe.execute_action(
            sess,  # type: ignore[arg-type]
            BrowserAction(action="wait_network_idle"),
            snapshot_before=snap0,
            adaptive_wait=True,
            adaptive_max_wait_sec=10.0,
            adaptive_poll_interval_sec=0.06,
            should_interrupt=lambda: interrupted["flag"],
        )
        elapsed_int = time.monotonic() - t_int0
        await int_task
        assert res_int.status == "SUCCESS"
        assert elapsed_int < 0.8

        # 6) 快路径 zero-touch：click / fill / batch_actions 绝不进入自适应等待分支
        adaptive_calls = {"n": 0}
        orig_adaptive = exe._perform_wait_network_idle_adaptive

        async def _spy_adaptive(*args: Any, **kwargs: Any) -> Any:
            adaptive_calls["n"] += 1
            return await orig_adaptive(*args, **kwargs)

        exe._perform_wait_network_idle_adaptive = _spy_adaptive  # type: ignore[method-assign]
        fast_snap = _make_snapshot(
            nodes=(
                AXNode(
                    element_id=2,
                    role="textbox",
                    name="标题",
                    tag_name="input",
                    css_selector="#title",
                    bbox=BoundingBox(20, 70, 120, 32),
                ),
                AXNode(
                    element_id=3,
                    role="button",
                    name="下一页",
                    tag_name="button",
                    css_selector="#l2-btn",
                    bbox=BoundingBox(20, 120, 100, 32),
                ),
            )
        )
        res_fill = await exe.execute_action(
            sess,  # type: ignore[arg-type]
            BrowserAction(action="fill", target_id=2, value="项目标题"),
            snapshot_before=fast_snap,
            adaptive_wait=True,
        )
        res_click = await exe.execute_action(
            sess,  # type: ignore[arg-type]
            BrowserAction(action="click", target_id=3),
            snapshot_before=fast_snap,
            adaptive_wait=True,
        )
        assert res_fill.status == "SUCCESS"
        assert res_click.status == "SUCCESS"
        assert adaptive_calls["n"] == 0

    asyncio.run(_run())


def test_w29_4_04_stagnation_exemption_recovery_and_takeover_interrupt_in_loop() -> None:
    snap_loading = _make_snapshot(
        dom_hash="hash_loading",
        page_text_excerpt="后台任务处理中 30%",
        nodes=(
            AXNode(
                element_id=1,
                role="button",
                name="刷新进度",
                tag_name="button",
                bbox=BoundingBox(20, 20, 100, 32),
            ),
        ),
    )

    # 1) evaluate_vlm_triggers waiting_mode=True 仅豁免 STAGNATION_HEAL，保留其他触发条件
    trig_wait = evaluate_vlm_triggers(
        snap_loading,
        recent_dom_hashes=["hash_loading", "hash_loading"],
        recent_urls=[snap_loading.url, snap_loading.url],
        stagnation_threshold=2,
        waiting_mode=True,
    )
    assert "STAGNATION_HEAL" not in trig_wait.reasons
    assert trig_wait.should_trigger is False

    snap_cap = _make_snapshot(
        dom_hash="hash_loading",
        has_captcha_challenge=True,
        captcha_element_ids=(1,),
        nodes=snap_loading.nodes,
    )
    trig_cap = evaluate_vlm_triggers(
        snap_cap,
        recent_dom_hashes=["hash_loading", "hash_loading"],
        recent_urls=[snap_cap.url, snap_cap.url],
        stagnation_threshold=2,
        waiting_mode=True,
    )
    assert "STAGNATION_HEAL" not in trig_cap.reasons
    assert "CAPTCHA_OR_AUTH_CHALLENGE" in trig_cap.reasons

    # 2) Orchestrator 连续等待 <= wait_max_consecutive_without_stagnation 不压入重复哈希、0 视觉、不触发 STAGNATION；
    # 超阈值后自动恢复 STAGNATION 提醒并唤醒视觉；另验证期间 manual_takeover 秒中断
    class _LoopExt:
        def __init__(self) -> None:
            self.snap = snap_loading

        async def extract(self, _page: Any, **_kw: Any) -> AXSnapshot:
            return self.snap

    authority = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
    ext = _LoopExt()
    executor = ActionExecutor(approval_authority=authority, axtree_extractor=ext)  # type: ignore[arg-type]
    page = _DictBackedPage()
    sess = _FakeAllowlistSession(page=page)

    seen_step_prompts: list[str] = []
    llm_turn = {"n": 0}

    def _wait_transport(_route: Any, msgs: list[dict[str, Any]], _t: Any, _to: Any) -> dict[str, Any]:
        sys_txt = str(msgs[0]["content"])
        if "任务规划器" in sys_txt:
            return {
                "content": json.dumps(
                    {
                        "status": "READY",
                        "objective_summary": "等待后台作业完成后结束",
                        "planned_steps": [{"step_no": 1, "goal": "等待并完成"}],
                    },
                    ensure_ascii=False,
                ),
                "prompt_tokens": 10,
                "completion_tokens": 10,
            }
        usr_txt = msgs[-1]["content"] if isinstance(msgs[-1]["content"], str) else msgs[-1]["content"][0]["text"]
        seen_step_prompts.append(str(usr_txt))
        llm_turn["n"] += 1
        if llm_turn["n"] <= 3:
            return {
                "content": json.dumps(
                    {
                        "decision": "ACT",
                        "thought": "继续等待后台完成",
                        "action": "wait_network_idle",
                        "wait_timeout_ms": 500,
                    },
                    ensure_ascii=False,
                ),
                "prompt_tokens": 10,
                "completion_tokens": 10,
            }
        if "STAGNATION" in str(usr_txt):
            return {
                "content": json.dumps(
                    {"decision": "COMPLETE", "thought": "收到停滞提醒后结束", "reason": "结束"},
                    ensure_ascii=False,
                ),
                "prompt_tokens": 10,
                "completion_tokens": 10,
            }
        return {
            "content": json.dumps(
                {
                    "decision": "ACT",
                    "thought": "等待",
                    "action": "wait_network_idle",
                    "wait_timeout_ms": 500,
                },
                ensure_ascii=False,
            ),
            "prompt_tokens": 10,
            "completion_tokens": 10,
        }

    settings = AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "WAIT_POLL_INTERVAL_SEC": "0.05",
            "WAIT_ADAPTIVE_MAX_SEC": "1.0",
            "WAIT_MAX_CONSECUTIVE_WITHOUT_STAGNATION": "2",
        }
    )
    gw = LLMGateway(settings=settings, transport=_wait_transport)
    orch = AgentOrchestrator(llm_gateway=gw, action_executor=executor)

    async def _run_loop() -> None:
        executor._get_state(sess).phase = "BUSINESS"  # type: ignore[arg-type]
        st = await orch.run_task(sess, instruction="等待处理完成后输出结论")  # type: ignore[arg-type]
        assert st.status == "COMPLETED"
        # 前 2 次等待均在阈值 <= 2 内，0 次视觉且无 STAGNATION；第 3 次（超阈值）后才触发 STAGNATION 视觉恢复
        assert st.vision_calls_used == 1
        assert len(st.recent_dom_hashes) == 2
        assert "STAGNATION" not in seen_step_prompts[0]
        assert "STAGNATION" not in seen_step_prompts[1]
        assert "STAGNATION" not in seen_step_prompts[2]
        assert "STAGNATION" in seen_step_prompts[3]

        # 验证 waiting 期间触发 manual_takeover 在 1 个轮询周期内立即切入 WAITING_HUMAN_TAKEOVER
        slow_settings = AppSettings.from_env(
            {
                "MODEL_ENV": "demo",
                "WAIT_POLL_INTERVAL_SEC": "0.06",
                "WAIT_ADAPTIVE_MAX_SEC": "10.0",
                "WAIT_MAX_CONSECUTIVE_WITHOUT_STAGNATION": "6",
            }
        )

        def _slow_wait_transport(_route: Any, _msgs: list[dict[str, Any]], _t: Any, _to: Any) -> dict[str, Any]:
            return {
                "content": json.dumps(
                    {"decision": "ACT", "thought": "等待长耗时作业", "action": "wait_network_idle"},
                    ensure_ascii=False,
                ),
                "prompt_tokens": 10,
                "completion_tokens": 10,
            }

        gw_slow = LLMGateway(settings=slow_settings, transport=_slow_wait_transport)
        orch_slow = AgentOrchestrator(llm_gateway=gw_slow, action_executor=executor)
        init_state = AgentRunState(
            task_id="t_wait_takeover",
            status="RUNNING",
            tier="balanced",
            instruction="等待后台任务",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=TaskPlanSchema(
                status="READY",
                objective_summary="等待",
                planned_steps=[TaskPlanStepSchema(step_no=1, goal="等待")],
            ),
            expected_fields=(),
        )

        async def _req_tk() -> None:
            await asyncio.sleep(0.12)
            orch_slow.request_manual_takeover("t_wait_takeover")

        tk_trigger = asyncio.create_task(_req_tk())
        t0 = time.monotonic()
        tk_state = await asyncio.wait_for(
            orch_slow._run_execution_loop(
                sess,  # type: ignore[arg-type]
                init_state,
                actor_role="USER",
                actor_id="op1",
                authorization=None,
                now=None,
            ),
            timeout=2.0,
        )
        elapsed = time.monotonic() - t0
        await tk_trigger
        assert tk_state.status == "WAITING_HUMAN_TAKEOVER"
        assert elapsed < 1.2

        # 验证 waiting 期间触发 asyncio.Task.cancel() 秒级中断
        cancel_task = asyncio.create_task(
            orch_slow._run_execution_loop(
                sess,  # type: ignore[arg-type]
                replace(init_state, task_id="t_wait_cancel") if False else AgentRunState(
                    task_id="t_wait_cancel",
                    status="RUNNING",
                    tier="balanced",
                    instruction="等待后台任务",
                    credential_id=None,
                    attachment_paths=(),
                    attachments=(),
                    plan=init_state.plan,
                    expected_fields=(),
                ),
                actor_role="USER",
                actor_id="op1",
                authorization=None,
                now=None,
            )
        )
        await asyncio.sleep(0.08)
        t_c0 = time.monotonic()
        cancel_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancel_task
        assert (time.monotonic() - t_c0) < 0.5

        # 验证非 wait 动作及 wait 期间 page_text_excerpt 变化均可清零连续等待计数，不误触发 STAGNATION_HEAL
        seq_steps = [0]
        snap_seq = [
            _make_snapshot(
                dom_hash="hash_seq",
                page_text_excerpt="阶段1",
                nodes=(
                    AXNode(
                        element_id=2,
                        role="textbox",
                        name="标题",
                        tag_name="input",
                        css_selector="#title",
                        bbox=BoundingBox(20, 70, 120, 32),
                    ),
                ),
            ),
        ]
        wait4_polls = [0]

        class _SeqPage(_DictBackedPage):
            async def evaluate_handle(self, js: str, arg: Any = None) -> Any:
                base_h = await super().evaluate_handle(js, arg)
                orig_elem = base_h.as_element()

                class _WrapElem:
                    async def click(self, **kw: Any) -> None:
                        await orig_elem.click(**kw)

                    async def fill(self, val: str, **kw: Any) -> None:
                        await orig_elem.fill(val, **kw)
                        snap_seq[0] = _make_snapshot(
                            dom_hash="hash_seq_filled",
                            page_text_excerpt="已填写标题",
                            nodes=snap_seq[0].nodes,
                        )

                class _WrapH:
                    def as_element(self) -> Any:
                        return _WrapElem()

                return _WrapH()

        class _SeqExt:
            async def extract(self, _page: Any, **_kw: Any) -> AXSnapshot:
                if seq_steps[0] == 5:
                    wait4_polls[0] += 1
                    if wait4_polls[0] >= 2:
                        snap_seq[0] = _make_snapshot(
                            dom_hash="hash_seq_filled",
                            page_text_excerpt="阶段2 已推进",
                            nodes=snap_seq[0].nodes,
                        )
                return snap_seq[0]

        seq_sess = _FakeAllowlistSession(page=_SeqPage())
        exe_seq = ActionExecutor(approval_authority=authority, axtree_extractor=_SeqExt())  # type: ignore[arg-type]

        def _seq_transport(_route: Any, _msgs: list[dict[str, Any]], _t: Any, _to: Any) -> dict[str, Any]:
            idx = seq_steps[0]
            seq_steps[0] += 1
            if idx in (0, 1):
                return {
                    "content": json.dumps(
                        {"decision": "ACT", "thought": "等待1", "action": "wait_network_idle", "wait_timeout_ms": 500}
                    ),
                    "prompt_tokens": 5,
                    "completion_tokens": 5,
                }
            if idx == 2:
                return {
                    "content": json.dumps(
                        {"decision": "ACT", "thought": "填写标题重置计数", "action": "fill", "target_id": 2, "value": "A"}
                    ),
                    "prompt_tokens": 5,
                    "completion_tokens": 5,
                }
            if idx in (3, 4):
                return {
                    "content": json.dumps(
                        {"decision": "ACT", "thought": "等待2", "action": "wait_network_idle", "wait_timeout_ms": 500}
                    ),
                    "prompt_tokens": 5,
                    "completion_tokens": 5,
                }
            return {
                "content": json.dumps({"decision": "COMPLETE", "thought": "完成", "reason": "全部完成"}),
                "prompt_tokens": 5,
                "completion_tokens": 5,
            }

        gw_seq = LLMGateway(settings=settings, transport=_seq_transport)
        orch_seq = AgentOrchestrator(llm_gateway=gw_seq, action_executor=exe_seq)
        exe_seq._get_state(seq_sess).phase = "BUSINESS"  # type: ignore[arg-type]
        st_seq = await orch_seq._run_execution_loop(
            seq_sess,  # type: ignore[arg-type]
            AgentRunState(
                task_id="t_wait_reset",
                status="RUNNING",
                tier="balanced",
                instruction="等待并填表",
                credential_id=None,
                attachment_paths=(),
                attachments=(),
                plan=init_state.plan,
                expected_fields=(),
            ),
            actor_role="USER",
            actor_id="op1",
            authorization=None,
            now=None,
        )
        assert st_seq.status == "COMPLETED"
        assert st_seq.vision_calls_used == 0

    asyncio.run(_run_loop())


def test_w29_4_05_generic_prompt_constraints_present_without_system_hardcoding() -> None:
    gw = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}))
    planner = TaskPlanner(gw)
    plan_msgs, _, _ = planner._build_planning_messages("根据新附件新建并提交申请")
    plan_sys = str(plan_msgs[0]["content"])
    assert "expected_fields" in plan_sys
    assert "严禁将登录账号、密码、验证码" in plan_sys
    assert "严禁点开已有历史记录" in plan_sys
    assert "上传控件标题" in plan_sys
    assert "进度未满 100%" in plan_sys

    authority = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
    orch = AgentOrchestrator(llm_gateway=gw, action_executor=ActionExecutor(approval_authority=authority))
    state = AgentRunState(
        task_id="t_prompt",
        status="RUNNING",
        tier="balanced",
        instruction="新建并上传附件",
        credential_id=None,
        attachment_paths=(),
        attachments=(),
        plan=None,
        expected_fields=(),
    )
    step_msgs = orch._build_step_messages(
        state=state,
        snapshot=_make_snapshot(),
        phase="BUSINESS",
        pending_heal=None,
        vision_frame=None,
    )
    step_sys = str(step_msgs[0]["content"])
    assert "wait_timeout_ms" in step_sys
    assert "严禁点开已有历史记录" in step_sys
    assert "按上传控件标题" in step_sys
    assert "进度未达 100%" in step_sys
