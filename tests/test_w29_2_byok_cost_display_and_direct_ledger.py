# -*- coding: utf-8 -*-
"""W29.2 · BYOK 直达记账正确性与任务摘要/终态事件租户自备费用透传测试。"""
from __future__ import annotations

import asyncio
from decimal import Decimal
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from fastapi.testclient import TestClient
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from core.audit_models import AuditEventKind
from core.credential_vault import CredentialVault
from core.executor_models import BrowserAction, ExecutionResult
from core.llm_gateway import LLMGateway, TenantLLMContext
from core.perception_models import AXNode, AXSnapshot, BoundingBox
from core.planner_models import AgentRunState
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings
from core.task_planner import AgentOrchestrator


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


def test_w29_2_01_direct_mode_pure_byok_never_misclassified_as_mixed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, *_a, **_kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    snap = AXSnapshot(
        url="https://www.wenjuan.com/s/test/",
        title="测试问卷",
        viewport_width=1280,
        viewport_height=800,
        nodes=(
            AXNode(
                element_id=5,
                role="radio",
                name="经常",
                tag_name="input",
                bbox=BoundingBox(x=100, y=200, width=80, height=24),
                css_selector='input[name="q1"]',
            ),
        ),
        compact_text="[5] radio 经常",
        page_text_excerpt="第1题",
        dom_hash="h_w29_2_1",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=3,
    )

    class _Ext:
        async def extract(self, _page: Any, **_kwargs: Any) -> AXSnapshot:
            return snap

    class _Exec:
        axtree_extractor = _Ext()
        som_renderer = None
        vault = None

        def get_session_phase(self, _sid: str) -> str:
            return "BUSINESS"

        async def execute_action(self, _sess: Any, act: BrowserAction, **_kwargs: Any) -> ExecutionResult:
            return ExecutionResult(
                status="SUCCEEDED",
                action=act.action,
                action_level="L1",
                phase_before="BUSINESS",
                phase_after="BUSINESS",
                url_before=snap.url,
                url_after=snap.url,
                dom_hash_before="h_w29_2_1",
                dom_hash_after="h_w29_2_2",
                dom_changed=True,
                snapshot_after=snap,
            )

    class _Sess:
        session_id = "s_byok_direct"
        task_id = "t_byok_direct"
        profile_id = "p_w29_2"
        current_url = snap.url
        page = SimpleNamespace(url=snap.url)

    def _run_case(byok_ctx: TenantLLMContext) -> tuple[AgentRunState, list[dict[str, Any]]]:
        replies = [
            json.dumps(
                {
                    "decision": "ACT",
                    "thought": "选经常",
                    "action": "click",
                    "target_id": 5,
                    "batch_actions": [],
                    "reason": "选择第1题",
                    "clarification_questions": [],
                },
                ensure_ascii=False,
            ),
            json.dumps(
                {
                    "decision": "COMPLETE",
                    "thought": "全部完成",
                    "action": None,
                    "target_id": None,
                    "batch_actions": [],
                    "reason": "已完成问卷",
                    "clarification_questions": [],
                },
                ensure_ascii=False,
            ),
        ]
        events: list[dict[str, Any]] = []

        async def _on_event(evt: dict[str, Any]) -> None:
            events.append(dict(evt))

        def _transport(_route: Any, _msgs: list[dict[str, Any]], _temp: Any, _to: Any) -> dict[str, Any]:
            return {
                "content": replies.pop(0),
                "prompt_tokens": 1000,
                "vision_tokens": 0,
                "completion_tokens": 500,
            }

        gw = LLMGateway(
            settings=AppSettings.from_env({"MODEL_ENV": "demo", "LLM_SKIP_PLAN_DIRECT": "1"}),
            transport=_transport,
        )
        orch = AgentOrchestrator(llm_gateway=gw, action_executor=_Exec())  # type: ignore[arg-type]
        st = asyncio.run(
            orch.run_task(
                _Sess(),  # type: ignore[arg-type]
                instruction="完成测试问卷",
                tier="balanced",
                tenant_llm_context=byok_ctx,
                on_event=_on_event,
            )
        )
        return st, events

    # 1) 纯 BYOK 且配了单价（直达免规划下禁止被误标为 MIXED）
    ctx_measured = TenantLLMContext(
        tenant_id="t_w29_2",
        config_source="USER_CUSTOM",
        model_source="BYOK",
        custom_base_url="https://llm.example.com/v1",
        api_key="sk-w292-secret",
        text_model="deepseek-chat",
        vision_model="gpt-4o-mini",
        tenant_price_in_per_1k=Decimal("0.0020"),
        tenant_price_out_per_1k=Decimal("0.0060"),
    )
    st_m, evts_m = _run_case(ctx_measured)
    assert st_m.status == "COMPLETED"
    assert st_m.model_source == "BYOK"
    assert st_m.has_byok_usage is True
    assert st_m.total_cost_rmb == Decimal("0.0000")
    assert st_m.tenant_cost_status == "MEASURED"
    # 两轮各 1k in (0.0020) + 0.5k out (0.0030) = 0.0050 -> 合计 0.0100
    assert st_m.tenant_cost_rmb == Decimal("0.0100")
    done_evts = [e for e in evts_m if e.get("event_type") == "task_completed"]
    assert len(done_evts) == 1
    assert done_evts[0]["model_source"] == "BYOK"
    assert done_evts[0]["tenant_cost_rmb"] == "0.0100"
    assert done_evts[0]["tenant_cost_status"] == "MEASURED"

    # 2) 纯 BYOK 未填单价 -> model_source 仍为 BYOK 且 tenant_cost_status == UNMETERED
    ctx_unmetered = TenantLLMContext(
        tenant_id="t_w29_2",
        config_source="USER_CUSTOM",
        model_source="BYOK",
        custom_base_url="https://llm.example.com/v1",
        api_key="sk-w292-secret",
        text_model="deepseek-chat",
        vision_model="gpt-4o-mini",
    )
    st_u, evts_u = _run_case(ctx_unmetered)
    assert st_u.model_source == "BYOK"
    assert st_u.tenant_cost_status == "UNMETERED"
    assert st_u.tenant_cost_rmb is None
    done_u = [e for e in evts_u if e.get("event_type") == "task_completed"][0]
    assert done_u["model_source"] == "BYOK"
    assert done_u["tenant_cost_rmb"] is None
    assert done_u["tenant_cost_status"] == "UNMETERED"


def test_w29_2_02_task_summary_api_exposes_ledger_cost_and_audit_payload(tmp_path: Path) -> None:
    app = _create_app(tmp_path)
    ctx = app.state.backend_ctx
    mgr = ctx.task_manager

    ctx.auth_store.ensure_tenant("tenant_w29_2", name="W29.2 租户")
    u_pw = "W292!StrongPass123"
    u1 = ctx.auth_store.create_user(
        username="op_w29_2",
        password=u_pw,
        tenant_id="tenant_w29_2",
        role="USER",
        display_name="操作员",
    )

    t_byok = "task_w29_2_byok"
    t_plain = "task_w29_2_plain"
    for tid, instr in ((t_byok, "BYOK 任务"), (t_plain, "默认目录任务")):
        ctx.state_store.create_task(
            task_id=tid,
            tenant_id=u1.tenant_id,
            initiator_id=u1.user_id,
            initiator_role=u1.role,
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction=instr,
        )
        ctx.state_store.update_task(tid, status="RUNNING")

    byok_state = AgentRunState(
        task_id=t_byok,
        status="COMPLETED",
        tier="balanced",
        instruction="BYOK 任务",
        credential_id=None,
        attachment_paths=(),
        attachments=(),
        plan=None,
        expected_fields=(),
        steps_used=2,
        total_prompt_tokens=1000,
        total_completion_tokens=500,
        total_cost_rmb=Decimal("0.0000"),
        platform_cost_rmb=Decimal("0.0000"),
        model_source="BYOK",
        has_byok_usage=True,
        tenant_cost_rmb=Decimal("0.0123"),
        tenant_cost_status="MEASURED",
        receipt_summary={"summary": "BYOK 完成"},
    )
    summary_ret = asyncio.run(
        mgr._finalize_orchestrator_state(
            tenant_id=u1.tenant_id,
            user_id=u1.user_id,
            user_role=u1.role,
            state=byok_state,
            session=None,
        )
    )
    assert summary_ret.total_cost_rmb == "0.0000"
    assert summary_ret.model_source == "BYOK"
    assert summary_ret.tenant_cost_rmb == "0.0123"
    assert summary_ret.tenant_cost_status == "MEASURED"

    # TASK_COMPLETED 审计事件载荷同步带有自备估算金额
    comp_entries = [
        e
        for e in ctx.chain_store.list_entries(task_id=t_byok)
        if e.event_kind == AuditEventKind.TASK_COMPLETED
    ]
    assert len(comp_entries) == 1
    comp_pay = json.loads(comp_entries[0].payload_json)
    assert comp_pay["model_source"] == "BYOK"
    assert comp_pay["tenant_cost_rmb"] == "0.0123"
    assert comp_pay["tenant_cost_status"] == "MEASURED"

    with TestClient(app) as client:
        tok = client.post(
            "/api/v1/auth/login",
            json={"tenant_id": u1.tenant_id, "username": u1.username, "password": u_pw},
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        r_detail = client.get(f"/api/v1/tasks/{t_byok}", headers=hdr)
        assert r_detail.status_code == 200
        d_json = r_detail.json()
        assert d_json["total_cost_rmb"] == "0.0000"
        assert d_json["model_source"] == "BYOK"
        assert d_json["tenant_cost_rmb"] == "0.0123"
        assert d_json["tenant_cost_status"] == "MEASURED"

        r_list = client.get("/api/v1/tasks", headers=hdr)
        assert r_list.status_code == 200
        by_id = {item["task_id"]: item for item in r_list.json()}
        assert by_id[t_byok]["model_source"] == "BYOK"
        assert by_id[t_byok]["tenant_cost_rmb"] == "0.0123"
        assert by_id[t_byok]["tenant_cost_status"] == "MEASURED"
        # 尚未落账的任务保持可选字段为 None，向后兼容
        assert by_id[t_plain]["model_source"] is None
        assert by_id[t_plain]["tenant_cost_rmb"] is None
        assert by_id[t_plain]["tenant_cost_status"] is None
