# -*- coding: utf-8 -*-
"""W29 · 极限提速：思考预算封顶、端点降级缓存、免规划直达、全页表单批量执行与 Prompt 瘦身验收测试。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from decimal import Decimal
import http.server
import io
import json
import logging
from pathlib import Path
import secrets
import socketserver
import sys
import threading
from types import SimpleNamespace
from typing import Any

from PIL import Image
from pydantic import ValidationError
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from core.action_executor import ActionExecutor
from core.axtree_extractor import AXTreeExtractor, evaluate_vlm_triggers
from core.browser_pool import AsyncBrowserPool, resolve_chromium_executable
from core.credential_vault import CredentialVault
from core.domain_allowlist import AllowlistProfile, DomainAllowlistGuard, HostRule
from core.executor_models import BrowserAction, ExecutionResult
from core.llm_gateway import LLMGateway, TenantLLMContext
from core.perception_models import AXNode, AXSnapshot, BoundingBox
from core.planner_models import (
    AgentRunState,
    BatchSubActionSchema,
    NextActionDecisionSchema,
    TaskPlanSchema,
    TaskPlanStepSchema,
)
from core.safety_gate import ApprovalAuthority, SafetyGate
from core.settings import AppSettings
from core.som_vision import SoMVisionRenderer
from core.task_planner import AgentOrchestrator

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _tok(prefix: str = "tok") -> str:
    return f"{prefix}-{secrets.token_hex(8)}"


def _skip_if_no_chromium() -> None:
    exe = resolve_chromium_executable()
    if exe and Path(exe).is_file():
        return
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            if Path(pw.chromium.executable_path).is_file():
                return
    except Exception:
        pass
    pytest.skip("Chromium binary unavailable in current environment")


def _png_bytes(width: int = 1280, height: int = 800) -> bytes:
    im = Image.new("RGB", (width, height), (240, 244, 248))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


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


def test_w29_01_settings_boundaries_and_compose_env_alignment() -> None:
    s_default = AppSettings.from_env({})
    assert s_default.llm_thinking_budget == 0
    assert s_default.llm_param_fallback_cache is False
    assert s_default.llm_structured_max_tokens == 0
    assert s_default.llm_skip_plan_direct is False
    assert s_default.axtree_include_offscreen is False
    assert s_default.axtree_max_nodes == 260

    s_w29 = AppSettings.from_env(
        {
            "LLM_THINKING_BUDGET": "1",
            "LLM_PARAM_FALLBACK_CACHE": "1",
            "LLM_STRUCTURED_MAX_TOKENS": "4096",
            "LLM_SKIP_PLAN_DIRECT": "1",
            "AXTREE_INCLUDE_OFFSCREEN": "1",
            "AXTREE_MAX_NODES": "500",
        }
    )
    assert s_w29.llm_thinking_budget == 1
    assert s_w29.llm_param_fallback_cache is True
    assert s_w29.llm_structured_max_tokens == 4096
    assert s_w29.llm_skip_plan_direct is True
    assert s_w29.axtree_include_offscreen is True
    assert s_w29.axtree_max_nodes == 500

    assert AppSettings.from_env({"AXTREE_MAX_NODES": "20"}).axtree_max_nodes == 20
    with pytest.raises(ValidationError):
        AppSettings.from_env({"AXTREE_MAX_NODES": "19"})
    with pytest.raises(ValidationError):
        AppSettings.from_env({"AXTREE_MAX_NODES": "501"})
    with pytest.raises(ValidationError):
        AppSettings.from_env({"LLM_THINKING_BUDGET": "-1"})
    with pytest.raises(ValidationError):
        AppSettings.from_env({"LLM_STRUCTURED_MAX_TOKENS": "20000"})

    for env_rel in (
        ".env.example",
        "deploy/.env.docker.dev.example",
        "deploy/.env.docker.example",
    ):
        lines = [ln.strip() for ln in (_REPO_ROOT / env_rel).read_text(encoding="utf-8").splitlines()]
        assert "LLM_BYOK_TIMEOUT_SEC=180" in lines, env_rel
        assert "LLM_TRANSIENT_MAX_RETRIES=2" in lines, env_rel
        assert "LLM_DISABLE_THINKING=0" in lines, env_rel
        assert "LLM_THINKING_BUDGET=1" in lines, env_rel
        assert "LLM_PARAM_FALLBACK_CACHE=1" in lines, env_rel
        assert "LLM_STRUCTURED_MAX_TOKENS=4096" in lines, env_rel
        assert "LLM_SKIP_PLAN_DIRECT=1" in lines, env_rel
        assert "AXTREE_INCLUDE_OFFSCREEN=1" in lines, env_rel
        assert "AXTREE_MAX_NODES=260" in lines, env_rel

    for compose_rel in ("docker-compose.yml", "docker-compose.prod.yml"):
        text = (_REPO_ROOT / compose_rel).read_text(encoding="utf-8")
        assert "LLM_THINKING_BUDGET: ${LLM_THINKING_BUDGET:-1}" in text, compose_rel
        assert "LLM_PARAM_FALLBACK_CACHE: ${LLM_PARAM_FALLBACK_CACHE:-1}" in text, compose_rel
        assert "LLM_STRUCTURED_MAX_TOKENS: ${LLM_STRUCTURED_MAX_TOKENS:-4096}" in text, compose_rel
        assert "LLM_SKIP_PLAN_DIRECT: ${LLM_SKIP_PLAN_DIRECT:-1}" in text, compose_rel
        assert "AXTREE_INCLUDE_OFFSCREEN: ${AXTREE_INCLUDE_OFFSCREEN:-1}" in text, compose_rel
        assert "AXTREE_MAX_NODES: ${AXTREE_MAX_NODES:-260}" in text, compose_rel


def test_w29_02_thinking_budget_progressive_fallback_cache_and_max_tokens(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import httpx
    from openai import APIStatusError, BadRequestError, UnprocessableEntityError

    seen_kwargs: list[dict[str, Any]] = []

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
            APIConnectionError=RuntimeError,
            APITimeoutError=TimeoutError,
            APIStatusError=APIStatusError,
        ),
    )

    req_a = httpx.Request("POST", "https://10.0.2.81/v1/chat/completions")
    req_b = httpx.Request("POST", "https://10.0.2.82/v1/chat/completions")
    ok_chat = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content='{"ok": true}'))],
        usage=SimpleNamespace(prompt_tokens=30, vision_tokens=0, completion_tokens=12),
    )
    ok_plan = SimpleNamespace(
        choices=[
            SimpleNamespace(
                message=SimpleNamespace(
                    content=json.dumps(
                        {
                            "status": "READY",
                            "objective_summary": "完成填表",
                            "planned_steps": [
                                {"step_no": 1, "goal": "提交", "expected_phase": "BUSINESS", "target_field_keys": []}
                            ],
                        },
                        ensure_ascii=False,
                    )
                )
            )
        ],
        usage=SimpleNamespace(prompt_tokens=60, vision_tokens=0, completion_tokens=35),
    )

    byok_key = _tok("w29-byok")
    ctx_a = TenantLLMContext(
        tenant_id="t-w29",
        enabled=True,
        model_source="BYOK",
        text_model="model-a",
        custom_base_url="https://10.0.2.81/v1",
        api_key=byok_key,
    )
    ctx_b = TenantLLMContext(
        tenant_id="t-w29",
        enabled=True,
        model_source="BYOK",
        text_model="model-b",
        custom_base_url="https://10.0.2.82/v1",
        api_key=byok_key,
    )

    gw = LLMGateway(
        settings=AppSettings.from_env(
            {
                "LLM_DISABLE_THINKING": "1",
                "LLM_THINKING_BUDGET": "1",
                "LLM_PARAM_FALLBACK_CACHE": "1",
                "LLM_STRUCTURED_MAX_TOKENS": "4096",
                "INNER_MODEL_EXTRA_HOSTS": "10.0.2.82",
            }
        )
    )

    # 1) 端点 A 仅拒绝 thinking_budget -> 剥离 thinking_budget 但保留 enable_thinking=False 成功；第 2 次直接跳过 thinking_budget
    _FakeOpenAI.outcomes = [
        BadRequestError("thinking_budget invalid", response=httpx.Response(400, request=req_a), body=None),
        ok_chat,
        ok_chat,
    ]
    seen_kwargs.clear()
    with caplog.at_level(logging.WARNING, logger="core.llm_gateway"):
        gw.chat([{"role": "user", "content": "step1"}], tenant_llm_context=ctx_a)
        gw.chat([{"role": "user", "content": "step2"}], tenant_llm_context=ctx_a)
    assert len(seen_kwargs) == 3
    assert seen_kwargs[0]["extra_body"] == {"enable_thinking": False, "thinking_budget": 1}
    assert seen_kwargs[1]["extra_body"] == {"enable_thinking": False}
    assert seen_kwargs[2]["extra_body"] == {"enable_thinking": False}
    assert any("thinking_budget fallback" in r.getMessage() for r in caplog.records)

    # 2) 切换端点 B 独立探测：先 400 剥离 thinking_budget、再 422 剥离 enable_thinking 成功；第 2 次直接无 extra_body
    _FakeOpenAI.outcomes = [
        BadRequestError("no budget", response=httpx.Response(400, request=req_b), body=None),
        UnprocessableEntityError("no enable_thinking", response=httpx.Response(422, request=req_b), body=None),
        ok_chat,
        ok_plan,
    ]
    seen_kwargs.clear()
    gw.chat([{"role": "user", "content": "b-step1"}], tenant_llm_context=ctx_b)
    parsed, _ = gw.chat_structured_with_repair(
        [{"role": "user", "content": "b-plan"}],
        TaskPlanSchema,
        tenant_llm_context=ctx_b,
    )
    assert parsed.status == "READY"
    assert len(seen_kwargs) == 4
    assert seen_kwargs[0]["extra_body"] == {"enable_thinking": False, "thinking_budget": 1}
    assert seen_kwargs[1]["extra_body"] == {"enable_thinking": False}
    assert "extra_body" not in seen_kwargs[2]
    assert "extra_body" not in seen_kwargs[3]
    assert seen_kwargs[3]["max_tokens"] == 4096

    # 3) Compose 默认态 (LLM_DISABLE_THINKING=0 + LLM_THINKING_BUDGET=1)：仅传 thinking_budget，遇 400 剥离并记忆缓存
    gw_compose_default = LLMGateway(
        settings=AppSettings.from_env(
            {
                "LLM_DISABLE_THINKING": "0",
                "LLM_THINKING_BUDGET": "1",
                "LLM_STRUCTURED_MAX_TOKENS": "4096",
            }
        )
    )
    _FakeOpenAI.outcomes = [
        BadRequestError("budget unsupported", response=httpx.Response(400, request=req_a), body=None),
        ok_chat,
        ok_chat,
    ]
    seen_kwargs.clear()
    gw_compose_default.chat([{"role": "user", "content": "c1"}], tenant_llm_context=ctx_a)
    gw_compose_default.chat([{"role": "user", "content": "c2"}], tenant_llm_context=ctx_a)
    assert len(seen_kwargs) == 3
    assert seen_kwargs[0]["extra_body"] == {"thinking_budget": 1}
    assert "extra_body" not in seen_kwargs[1]
    assert "extra_body" not in seen_kwargs[2]

    # 4) 不破坏 4 参自定义 TransportCallable
    seen_4arg_calls: list[int] = []

    def _custom_transport(_route: Any, _msgs: Any, _temp: Any, _to: Any) -> dict[str, Any]:
        seen_4arg_calls.append(1)
        return {"content": ok_plan.choices[0].message.content, "prompt_tokens": 10, "vision_tokens": 0, "completion_tokens": 5}

    gw_custom = LLMGateway(
        settings=AppSettings.from_env({"LLM_STRUCTURED_MAX_TOKENS": "4096"}),
        transport=_custom_transport,
    )
    parsed_c, _ = gw_custom.chat_structured_with_repair([{"role": "user", "content": "hi"}], TaskPlanSchema)
    assert parsed_c.status == "READY"
    assert len(seen_4arg_calls) == 1


def test_w29_03_backend_app_info_logging_preserves_caplog_and_aligns_extractor(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    app1 = create_backend_app(
        settings=_make_settings(
            tmp_path / "a1",
            AXTREE_INCLUDE_OFFSCREEN="1",
            AXTREE_MAX_NODES="320",
        ),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    extractor1 = app1.state.backend_ctx.executor.axtree_extractor
    assert isinstance(extractor1, AXTreeExtractor)
    assert extractor1.include_offscreen is True
    assert extractor1.max_nodes == 320

    core_logger = logging.getLogger("core")
    backend_logger = logging.getLogger("backend")
    assert core_logger.propagate is True
    assert backend_logger.propagate is True
    assert core_logger.getEffectiveLevel() <= logging.INFO
    assert backend_logger.getEffectiveLevel() <= logging.INFO

    # 幂等创建第二次，不叠加多个标准 StreamHandler
    create_backend_app(
        settings=_make_settings(tmp_path / "a2"),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    core_streams = [h for h in core_logger.handlers if type(h) is logging.StreamHandler]
    backend_streams = [h for h in backend_logger.handlers if type(h) is logging.StreamHandler]
    assert len(core_streams) <= 1
    assert len(backend_streams) <= 1

    # caplog 仍能正常捕获 core.llm_gateway 的 INFO 日志（绝不因 propagate=False 失效）
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="core.llm_gateway"):
        logging.getLogger("core.llm_gateway").info("w29-caplog-probe-ok")
    assert any("w29-caplog-probe-ok" in rec.getMessage() for rec in caplog.records)


def test_w29_04_direct_plan_mode_clarification_loop_and_prompt_slimming(tmp_path: Path) -> None:
    # 1) Schema: batch_actions 允许 50 项、拒 51 项；clarification_questions 仅 ASK_HUMAN 允许非空
    dec50 = NextActionDecisionSchema(
        decision="ACT",
        thought="批量50题",
        batch_actions=[BatchSubActionSchema(action="click", target_id=i + 1) for i in range(50)],
    )
    assert len(dec50.batch_actions) == 50

    with pytest.raises(ValidationError):
        NextActionDecisionSchema(
            decision="ACT",
            thought="超限51",
            batch_actions=[BatchSubActionSchema(action="click", target_id=i + 1) for i in range(51)],
        )

    with pytest.raises(ValidationError):
        NextActionDecisionSchema(
            decision="ACT",
            thought="非ASK带澄清",
            action="click",
            target_id=1,
            clarification_questions=["缺少月份"],
        )

    clr_dec = NextActionDecisionSchema(
        decision="ASK_HUMAN",
        thought="缺少申报月份",
        reason="需要补充月份",
        clarification_questions=[" 请选择申报月份 ", "   "],
    )
    assert clr_dec.clarification_questions == ["请选择申报月份"]

    # 2) 直达模式 + ASK_HUMAN 澄清闭环 + 轻量 plan_ready + Prompt 瘦身 + 恢复后重规划
    nodes = tuple(
        AXNode(
            element_id=i + 1,
            role="radio",
            name="经常",
            tag_name="input",
            testid=f"q{i + 1}_4",
            group_label=f"第{i + 1}题",
        )
        for i in range(4)
    )
    snap = AXSnapshot(
        url="https://portal.example.com/survey",
        title="问卷测试",
        viewport_width=1280,
        viewport_height=800,
        nodes=nodes,
        compact_text="\n".join(f"# 组: {n.group_label}\n{n.format_compact_line()}" for n in nodes),
        page_text_excerpt="X" * 2400,
        dom_hash="h_w29_04",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=4,
    )

    class _Ext:
        async def extract(self, _page: Any) -> AXSnapshot:
            return snap

    class _Exec:
        def __init__(self) -> None:
            self.axtree_extractor = _Ext()
            self.som_renderer = None
            self.vault = None

        def get_session_phase(self, _sid: str) -> str:
            return "BUSINESS"

        async def execute_action(self, _sess: Any, _act: BrowserAction, **_kwargs: Any) -> ExecutionResult:
            raise AssertionError("No browser action should run on clarification/escalation")

    class _Sess:
        session_id = "s_w29_04"
        task_id = "t_w29_04"
        profile_id = "p_w29"
        current_url = "https://portal.example.com/survey"
        page = SimpleNamespace(url="https://portal.example.com/survey")

    seen_prompts: list[list[dict[str, Any]]] = []
    llm_replies = [
        json.dumps(
            {
                "decision": "ASK_HUMAN",
                "thought": "缺少目标月份",
                "reason": "请确认月份",
                "clarification_questions": ["请问填报哪个月份？"],
            },
            ensure_ascii=False,
        ),
        json.dumps(
            {
                "status": "READY",
                "objective_summary": "补充月份后继续填报",
                "planned_steps": [{"step_no": 1, "goal": "完成填报", "expected_phase": "BUSINESS"}],
            },
            ensure_ascii=False,
        ),
        json.dumps(
            {
                "decision": "COMPLETE",
                "thought": "已完成",
                "reason": "done",
            },
            ensure_ascii=False,
        ),
    ]

    def _transport(_route: Any, msgs: list[dict[str, Any]], _temp: Any, _to: Any) -> dict[str, Any]:
        seen_prompts.append(msgs)
        return {
            "content": llm_replies.pop(0),
            "prompt_tokens": 50,
            "vision_tokens": 0,
            "completion_tokens": 20,
        }

    gw = LLMGateway(
        settings=AppSettings.from_env(
            {
                "MODEL_ENV": "demo",
                "LLM_SKIP_PLAN_DIRECT": "1",
            }
        ),
        transport=_transport,
    )
    orch = AgentOrchestrator(llm_gateway=gw, action_executor=_Exec())  # type: ignore[arg-type]
    audits: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []

    async def _on_audit(evt: dict[str, Any]) -> None:
        audits.append(dict(evt))

    async def _on_event(evt: dict[str, Any]) -> None:
        events.append(dict(evt))

    st_clr = asyncio.run(
        orch.run_task(
            _Sess(),  # type: ignore[arg-type]
            instruction="完成问卷填写",
            tier="balanced",
            on_audit=_on_audit,
            on_event=_on_event,
        )
    )
    assert st_clr.status == "NEEDS_CLARIFICATION"
    assert st_clr.plan is None
    assert st_clr.clarification_questions == ("请问填报哪个月份？",)
    assert any(a["event_type"] == "plan_ready" and a["step_count"] == 1 for a in audits)
    assert any(e["event_type"] == "plan_ready" and e["step_count"] == 1 for e in events)
    assert any(a["event_type"] == "clarification_required" and a["questions"] == ["请问填报哪个月份？"] for a in audits)
    assert any(e["event_type"] == "clarification_required" and e["questions"] == ["请问填报哪个月份？"] for e in events)
    assert len(seen_prompts) == 1  # 跳过了 create_plan

    sys_txt = str(seen_prompts[0][0]["content"])
    usr_txt = str(seen_prompts[0][1]["content"])
    assert '"clarification_questions": []' in sys_txt
    assert "600～720" in sys_txt
    assert "最多 50 项" in sys_txt
    assert '"clarification_answers"' not in usr_txt
    assert '"expected_fields"' not in usr_txt
    assert '"authorized_attachments"' not in usr_txt
    assert '"credential_placeholders"' not in usr_txt
    # 含 # 组: 时 page_text_excerpt 压缩至 <= 1500
    assert ("X" * 1500) in usr_txt
    assert ("X" * 1501) not in usr_txt

    # 补充澄清回答后走完整 create_plan 并顺利完成
    st_done = asyncio.run(
        orch.resume_after_clarification(
            _Sess(),  # type: ignore[arg-type]
            st_clr,
            "2026年12月",
            on_audit=_on_audit,
            on_event=_on_event,
        )
    )
    assert st_done.status == "COMPLETED"
    assert len(seen_prompts) == 3  # 第 2 次是 create_plan，第 3 次是执行决策 COMPLETE

    # 3) 空 clarification_questions 的 ASK_HUMAN 保持 ESCALATED_TO_HUMAN；precision 档位不跳过 create_plan
    llm_replies.extend(
        [
            json.dumps(
                {
                    "status": "READY",
                    "objective_summary": "precision 规划",
                    "planned_steps": [{"step_no": 1, "goal": "执行", "expected_phase": "BUSINESS"}],
                },
                ensure_ascii=False,
            ),
            json.dumps(
                {
                    "decision": "ASK_HUMAN",
                    "thought": "页面阻塞需人工处理",
                    "reason": "请人工处理",
                    "clarification_questions": [],
                },
                ensure_ascii=False,
            ),
        ]
    )
    st_prec = asyncio.run(orch.run_task(_Sess(), instruction="精密任务", tier="precision"))  # type: ignore[arg-type]
    assert st_prec.status == "ESCALATED_TO_HUMAN"
    assert len(seen_prompts) == 5  # precision 走了 create_plan + 执行 ASK_HUMAN


def test_w29_05_real_chromium_fullpage_fixed_offscreen_batch12_and_l3_roi(tmp_path: Path) -> None:
    _skip_if_no_chromium()

    questions_html = []
    for q in range(1, 13):
        # 嵌套 9 层容器验证深度 >=14 的 buildCssSelector
        deep_open = "".join(f'<div class="nest-{d}">' for d in range(8))
        deep_close = "</div>" * 8
        opts = []
        for idx, lbl in enumerate(("从不", "偶尔", "有时", "经常", "总是"), start=1):
            opts.append(
                f'<label style="display:block;margin:6px 0;">'
                f'<input type="radio" name="q{q}" value="{idx}" /> {lbl}'
                f"</label>"
            )
        questions_html.append(
            f'<div class="question" style="margin:24px 0;padding:12px;border:1px solid #ccc;height:185px;">'
            f'<div class="q-title">第{q}题：你日常使用自动化工具的频率？</div>'
            f"{deep_open}{''.join(opts)}{deep_close}"
            f"</div>"
        )

    survey_html = f"""<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>W29 全页12题长问卷</title></head>
<body style="margin:0;padding:64px 24px 120px 24px;">
  <div id="fixed-bar" style="position:fixed;top:0;left:0;right:0;height:44px;background:#0f172a;color:#fff;z-index:99;">
    <button id="fixed-help-btn" type="button" style="margin:8px 16px;">问卷说明</button>
  </div>
  <form id="survey-form" onsubmit="event.preventDefault(); document.getElementById('receipt-box').innerHTML = '回执编号：<span data-testid=&quot;receipt-no&quot;>RCPT-W29-0012</span>';">
    {''.join(questions_html)}
    <button id="offscreen-vacuum-btn" type="button" style="width:28px;height:28px;margin-top:16px;"><svg width="14" height="14"><rect width="14" height="14"/></svg></button>
    <div style="margin-top:24px;">
      <button id="submit-survey-btn" type="submit" style="padding:10px 24px;font-size:16px;">提交问卷</button>
    </div>
  </form>
  <div id="receipt-box" style="margin-top:16px;font-weight:bold;"></div>
</body>
</html>"""

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            raw = survey_html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:
            return

    class _ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    srv = _ThreadingServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    try:
        async def _run() -> None:
            settings = _make_settings(
                tmp_path,
                BROWSER_POOL_MAX_SESSIONS="1",
                BROWSER_HEADLESS="1",
                LLM_SKIP_PLAN_DIRECT="1",
                AXTREE_INCLUDE_OFFSCREEN="1",
                AXTREE_MAX_NODES="260",
            )
            guard = DomainAllowlistGuard(
                profiles=[
                    AllowlistProfile(
                        profile_id="w29_survey",
                        name="W29本地问卷",
                        track="automated_range",
                        enabled=True,
                        authorization_id="auth_w29",
                        valid_until=datetime(2099, 1, 1, tzinfo=timezone.utc),
                        allowed_hosts=(HostRule(pattern="127.0.0.1", ports=(port,), schemes=("http",)),),
                    )
                ]
            )
            async with AsyncBrowserPool(settings, guard) as pool:
                sess = await pool.acquire("w29-e2e", "w29_survey")
                try:
                    await sess.goto(f"http://127.0.0.1:{port}/survey")

                    # 1) 验证 include_offscreen=False vs True、fixed 防漂移、# 组: 与 VLM 防误唤醒
                    ext_vp = AXTreeExtractor(include_offscreen=False)
                    snap_vp = await ext_vp.extract(sess.page)
                    assert len([n for n in snap_vp.nodes if n.role == "radio"]) < 25

                    ext_full = AXTreeExtractor(include_offscreen=True, max_nodes=260)
                    snap_full = await ext_full.extract(sess.page)
                    radios = [n for n in snap_full.nodes if n.role == "radio"]
                    assert len(radios) == 60
                    assert snap_full.nodes[0].name == "问卷说明"
                    assert any(not n.in_viewport for n in radios)
                    assert "# 组: 第1题：你日常使用自动化工具的频率？" in snap_full.compact_text
                    assert "# 组: 第12题：你日常使用自动化工具的频率？" in snap_full.compact_text
                    assert all(bool(n.css_selector) for n in radios)

                    # 离屏纯 SVG 图标不应唤醒 VLM
                    vac_trigger = evaluate_vlm_triggers(snap_full)
                    assert not vac_trigger.should_trigger
                    vac_offscreen = [n for n in snap_full.nodes if not n.in_viewport and n.is_semantic_vacuum]
                    assert vac_offscreen

                    # SoM render_full 仅标注视口内节点
                    som_frame = SoMVisionRenderer().render_full(_png_bytes(), snap_full)
                    in_vp_ids = {n.element_id for n in snap_full.nodes if n.in_viewport}
                    assert set(som_frame.visible_element_ids) == in_vp_ids

                    # 滚屏 900px 后 fixed 元素「问卷说明」仍保持在首号且其余 element_id 零漂移
                    await sess.page.evaluate("() => window.scrollTo(0, 900)")
                    snap_scrolled = await ext_full.extract(sess.page)
                    assert snap_scrolled.nodes[0].name == "问卷说明"
                    assert [(n.element_id, n.role, n.name, n.css_selector) for n in snap_scrolled.nodes] == [
                        (n.element_id, n.role, n.name, n.css_selector) for n in snap_full.nodes
                    ]
                    await sess.page.evaluate("() => window.scrollTo(0, 0)")

                    # 2) 全闭环直达：0 次 create_plan + 1 次决策批量选完 12 题 + 第 2 次决策拦截离屏 L3 提交并滚动截 ROI + 批准回执
                    seen_calls: list[int] = []
                    cdp_flags: list[bool] = []
                    orig_extract = ext_full.extract

                    async def _spy_extract(page: Any, **kw: Any) -> AXSnapshot:
                        cdp_flags.append(bool(kw.get("skip_cdp_count", False)))
                        return await orig_extract(page, **kw)

                    ext_full.extract = _spy_extract  # type: ignore[method-assign]

                    def _transport(_route: Any, _msgs: Any, _temp: Any, _to: Any) -> dict[str, Any]:
                        idx = len(seen_calls)
                        seen_calls.append(idx)
                        if idx == 0:
                            # 第 1 次大模型调用：一次下发全部 12 题第 4 选项 "经常"
                            fourth_ids = [
                                n.element_id
                                for n in snap_full.nodes
                                if n.role == "radio" and n.name == "经常"
                            ]
                            assert len(fourth_ids) == 12
                            payload = {
                                "decision": "ACT",
                                "thought": "一次批量选完12题经常",
                                "batch_actions": [{"action": "click", "target_id": eid} for eid in fourth_ids],
                            }
                        elif idx == 1:
                            submit_node = next(n for n in snap_full.nodes if "提交问卷" in n.name)
                            assert submit_node.in_viewport is False
                            payload = {
                                "decision": "ACT",
                                "thought": "点击提交问卷",
                                "action": "click",
                                "target_id": submit_node.element_id,
                            }
                        else:
                            payload = {
                                "decision": "COMPLETE",
                                "thought": "提交完成",
                                "reason": "问卷已提交",
                            }
                        return {
                            "content": json.dumps(payload, ensure_ascii=False),
                            "prompt_tokens": 120,
                            "vision_tokens": 0,
                            "completion_tokens": 80,
                        }

                    authority = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
                    executor = ActionExecutor(
                        approval_authority=authority,
                        safety_gate=SafetyGate(),
                        axtree_extractor=ext_full,
                    )
                    gw = LLMGateway(settings=settings, transport=_transport)
                    orch = AgentOrchestrator(llm_gateway=gw, action_executor=executor)

                    out_l3 = await orch.run_task(
                        sess,
                        instruction="无需登录，完成12道单选题每题选经常后提交",
                        tier="fast",
                        actor_role="ADMIN",
                        actor_id="admin1",
                    )
                    assert out_l3.status == "PENDING_HUMAN_APPROVAL"
                    assert len(seen_calls) == 2  # 0 次规划 + 第 1 批选完 12 题 + 第 2 步提交 L3 拦截
                    assert cdp_flags.count(True) == 11  # 前 11 个批量子动作跳过重复 CDP 全树计数

                    # 验证 12 题均已在真实 Chromium DOM 中选中，且未提前提交
                    checked_vals = await sess.page.evaluate(
                        """() => Array.from(document.querySelectorAll('input[type="radio"]:checked')).map(e => [e.name, e.value])"""
                    )
                    assert checked_vals == [[f"q{i}", "4"] for i in range(1, 13)]
                    assert await sess.page.locator("#receipt-box").inner_text() == ""

                    # 离屏 L3 审批图前已只读 scroll_into_view_if_needed，审批框裁剪结果可见提交按钮且与页底同屏
                    assert out_l3.pending_l3_packet is not None
                    l3_target_id = out_l3.pending_l3_packet.challenge.target_element_id
                    assert l3_target_id in out_l3.pending_l3_packet.roi_frame.visible_element_ids

                    sig = authority.sign_approval(
                        out_l3.pending_l3_packet.challenge,
                        approver_id="approver1",
                        approver_role="APPROVER",
                        decision="APPROVE",
                    )
                    final_state = await orch.resume_after_l3_decision(
                        sess,
                        out_l3,
                        sig,
                        actor_role="APPROVER",
                        actor_id="approver1",
                    )
                    assert final_state.status == "COMPLETED"
                    assert final_state.receipt_summary.get("receipt_no") == "RCPT-W29-0012"
                    assert await sess.page.locator("#receipt-box").inner_text() == "回执编号：RCPT-W29-0012"
                finally:
                    await pool.release(sess.session_id)

        asyncio.run(_run())
    finally:
        srv.shutdown()
        srv.server_close()
