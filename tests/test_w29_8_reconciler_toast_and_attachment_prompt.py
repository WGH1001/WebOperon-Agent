# -*- coding: utf-8 -*-
"""W29.8 自动化验收测试：跨系统金额反读增强、运行时回绑、成功提示纠偏与多附件约束。"""
from __future__ import annotations

import asyncio
from dataclasses import replace
from decimal import Decimal
import io
from pathlib import Path
from typing import Any

from PIL import Image
from playwright.async_api import async_playwright
import pytest

from core.action_executor import ActionExecutor, _split_positive_alerts
from core.browser_pool import resolve_chromium_executable
from core.decimal_reconciler import DecimalReconciler
from core.domain_allowlist import DomainAllowlistGuard
from core.executor_models import BrowserAction, FieldExpectation
from core.llm_gateway import LLMGateway, LLMResponse, RouteSelection
from core.perception_models import AXNode, AXSnapshot, BoundingBox
from core.planner_models import (
    AgentRunState,
    AttachmentSummary,
    BatchSubActionSchema,
    NextActionDecisionSchema,
    TaskPlanSchema,
    TaskPlanStepSchema,
)
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings
from core.task_planner import (
    AgentOrchestrator,
    TaskPlanner,
    _rebind_expected_fields_after_fill,
)


def _skip_if_no_chromium() -> str:
    exe = resolve_chromium_executable()
    if exe and Path(exe).is_file():
        return exe
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            if Path(pw.chromium.executable_path).is_file():
                return pw.chromium.executable_path
    except Exception:
        pass
    pytest.skip("Chromium binary unavailable in current environment")
    return ""


def _png_bytes(width: int = 1280, height: int = 800) -> bytes:
    im = Image.new("RGB", (width, height), (245, 247, 250))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


def test_w29_8_01_read_field_js_multilayer_readonly_unique_substring_and_security_bounds() -> None:
    exe = _skip_if_no_chromium()
    html = """<!doctype html>
    <html lang="zh-CN">
      <body>
        <!-- 1. 两层 div 包装非 <label> + 算术回填 readonly + 括号单位归一化 -->
        <div class="row-card">
          <div class="lbl"><span>投标总报价</span></div>
          <div class="inp"><input readonly value="1450000" /></div>
        </div>

        <!-- 2. 非 <label> 唯一子串 + disabled 算术回填 + 星号冒号单位 -->
        <div class="row-card">
          <div class="lbl"><span>项目预算金额（元） * :</span></div>
          <div class="inp"><input disabled value="2000000.50" /></div>
        </div>

        <!-- 3. Element Plus 深层 label-wrap 结构 -->
        <div class="el-form-item">
          <div class="el-form-item__label-wrap"><label>保证金比例：</label></div>
          <div class="el-form-item__content"><input value="50000.00" /></div>
        </div>

        <!-- 4. placeholder 规范化唯一匹配 -->
        <div class="plain-wrap">
          <input placeholder="服务费（人民币） *" value="300.00" />
        </div>

        <!-- 5. 同一容器含多个控件：坚决拒绝猜测 -->
        <div class="multi-wrap">
          <div class="lbl"><span>报价区间</span></div>
          <div class="inp"><input value="100" /><input value="200" /></div>
        </div>

        <!-- 6. 唯一子串出现 >= 2 处：坚决拒绝猜测 -->
        <div class="dup-a"><span>前期服务预算</span><input value="100" /></div>
        <div class="dup-b"><span>后期服务预算</span><input value="200" /></div>

        <!-- 7. 越过 form 边界：立即停止，不可错绑表单外/同级无关控件 -->
        <form>
          <div><span>孤立标题</span></div>
          <input value="999" />
        </form>

        <!-- 8. 超过 3 层包装：不可越层匹配 -->
        <div><div><div><div><span>四层深标题</span></div></div></div><input value="888" /></div>

        <!-- 9. 隐藏控件排除 -->
        <div style="display:none">
          <div class="lbl"><span>隐藏报价</span></div>
          <div class="inp"><input value="123" /></div>
        </div>

        <!-- 10. 密码框严格禁反读 -->
        <div class="pw-row">
          <div class="lbl"><span>核验密码</span></div>
          <div class="inp"><input type="password" value="SuperSecret#2026" /></div>
        </div>
      </body>
    </html>
    """

    async def _run() -> None:
        reconciler = DecimalReconciler()
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(executable_path=exe, headless=True)
            try:
                page = await browser.new_page()
                await page.set_content(html)

                # 正例：多层包装 readonly、唯一子串 disabled、el-form-item label、placeholder 均准确匹配
                ok_report = await reconciler.reconcile(
                    page,
                    [
                        FieldExpectation("bid_total", "投标总报价（元）", "1450000.00", kind="decimal"),
                        FieldExpectation("budget", "项目预算", "2000000.50", kind="decimal"),
                        FieldExpectation("deposit", "保证金比例（元）", "50000.00", kind="decimal"),
                        FieldExpectation("service_fee", "服务费", "300.00", kind="decimal"),
                    ],
                )
                assert ok_report.all_matched is True
                assert ok_report.total_diff_yuan == Decimal("0.00")

                # 精度红线：差 1.00 元严格判不匹配
                bad_report = await reconciler.reconcile(
                    page,
                    [FieldExpectation("bid_total", "投标总报价（元）", "1450001.00", kind="decimal")],
                )
                assert bad_report.all_matched is False
                assert bad_report.comparisons[0].matched is False
                assert bad_report.comparisons[0].diff_yuan == Decimal("-1.00")

                # 反例：多控件容器、>=2 子串命中、跨 form 边界、>3 层、隐藏控件、空规范化标签均拒绝猜测
                for fk, lbl in (
                    ("rng", "报价区间"),
                    ("dup", "服务预算"),
                    ("isolated", "孤立标题"),
                    ("deep4", "四层深标题"),
                    ("hidden_q", "隐藏报价"),
                    ("empty_norm", "* : ： （元）"),
                ):
                    found, val, _ = await reconciler.read_field_value(
                        page,
                        FieldExpectation(fk, lbl, "100.00", kind="decimal"),
                    )
                    assert found is False, f"Expected found=False for {fk} ({lbl}), got val={val!r}"

                # 安全红线：密码框必须返回 blocked_secret 提示且绝不回传明文
                pw_found, pw_val, pw_err = await reconciler.read_field_value(
                    page,
                    FieldExpectation("pw_check", "核验密码", "SuperSecret#2026", kind="text"),
                )
                assert pw_found is False
                assert pw_val == ""
                assert "密码控件禁止明文反读" in pw_err
                assert "SuperSecret#2026" not in pw_err
            finally:
                await browser.close()

    asyncio.run(_run())


def test_w29_8_02_snapshot_reprobe_always_evaluates_live_dom_never_trusts_stale_value() -> None:
    class _FrameAndReprobeStub:
        def __init__(self, *, ambiguous: bool = False) -> None:
            self.eval_calls: list[dict[str, Any]] = []
            self.ambiguous = ambiguous

        async def evaluate(self, script: str, arg: Any = None) -> Any:
            assert "extractElementValue" in script
            assert isinstance(arg, dict)
            self.eval_calls.append(dict(arg))
            if arg.get("selector") == "#live-budget-input" and arg.get("testid") == "budget_tid":
                return {"found": True, "value": "1450000.00", "blocked_secret": False}
            return {"found": False, "value": "", "blocked_secret": False}

    snap = AXSnapshot(
        url="https://portal.example.com/bid/edit",
        title="报价填报",
        viewport_width=1280,
        viewport_height=800,
        nodes=(
            AXNode(
                element_id=7,
                role="textbox",
                name="项目预算金额（元）",
                tag_name="input",
                value="999999.00",
                testid="budget_tid",
                css_selector="#live-budget-input",
                bbox=BoundingBox(100, 200, 180, 36),
            ),
        ),
        compact_text='[7] textbox "项目预算金额（元）"',
        dom_hash="h_snap",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=1,
    )

    async def _run() -> None:
        reconciler = DecimalReconciler()
        stub = _FrameAndReprobeStub()
        found, actual, _ = await reconciler.read_field_value(
            stub,
            FieldExpectation("budget", "项目预算", "1450000.00", kind="decimal", element_id=None),
            snapshot=snap,
        )
        assert found is True
        # 必须返回实时 DOM evaluate 值，绝不返回旧 snapshot.node.value ("999999.00")
        assert actual == "1450000.00"
        assert len(stub.eval_calls) == 2
        assert stub.eval_calls[1]["selector"] == "#live-budget-input"
        assert stub.eval_calls[1]["testid"] == "budget_tid"
        assert stub.eval_calls[1]["local_cx"] == 190

        # 若有 element_id 且 page 支持 evaluate 但 DOM 返回 found=False，绝不可回退信任旧快照值
        class _MissingDomPage:
            async def evaluate(self, _script: str, _arg: Any = None) -> Any:
                return {"found": False, "value": "", "blocked_secret": False}

        found_stale, val_stale, _ = await reconciler.read_field_value(
            _MissingDomPage(),
            FieldExpectation("budget", "项目预算", "999999.00", kind="decimal", element_id=7),
            snapshot=snap,
        )
        assert found_stale is False
        assert val_stale == ""

        # 若 snapshot 中命中 >= 2 个匹配控件，不得触发二轮猜测反读
        ambig_snap = replace(
            snap,
            nodes=(
                snap.nodes[0],
                AXNode(
                    element_id=8,
                    role="textbox",
                    name="项目预算补充（元）",
                    tag_name="input",
                    value="888888.00",
                    testid="budget_tid_2",
                    css_selector="#live-budget-input-2",
                    bbox=BoundingBox(100, 260, 180, 36),
                ),
            ),
        )
        stub_ambig = _FrameAndReprobeStub()
        found_ambig, _, _ = await reconciler.read_field_value(
            stub_ambig,
            FieldExpectation("budget", "项目预算", "1450000.00", kind="decimal", element_id=None),
            snapshot=ambig_snap,
        )
        assert found_ambig is False
        assert len(stub_ambig.eval_calls) == 1

    asyncio.run(_run())


def test_w29_8_03_runtime_fill_rebind_and_l3_decimal_reconcile_e2e() -> None:
    node_bid = AXNode(
        element_id=12,
        role="textbox",
        name="投标总报价",
        tag_name="input",
        css_selector="div.form-grid > div:nth-of-type(2) > input",
        testid="",
        bbox=BoundingBox(80, 120, 200, 34),
    )
    node_pw = AXNode(
        element_id=13,
        role="textbox",
        name="登录密码",
        tag_name="input",
        css_selector='input[type="password"]',
        testid="",
        bbox=BoundingBox(80, 170, 200, 34),
    )
    node_other = AXNode(
        element_id=14,
        role="textbox",
        name="无关备注",
        tag_name="input",
        css_selector="div.remark > input",
        testid="",
        bbox=BoundingBox(80, 220, 200, 34),
    )
    dummy_exec = type("DummyExec", (), {"blind_injection": None})()
    exp_bid = FieldExpectation("bid_total", "投标总报价（元）", "1450000.00", kind="decimal")
    exp_budget = FieldExpectation("budget_amt", "项目预算（元）", "2000000.00", kind="decimal")

    # 1) 无 id/name 控件 fill 成功后回绑 element_id 与 selector，且 expected_value/kind 不变
    rebound = _rebind_expected_fields_after_fill(
        (exp_bid, exp_budget),
        node=node_bid,
        decision=NextActionDecisionSchema(
            decision="ACT",
            thought="填写投标总报价",
            action="fill",
            target_id=12,
            value="1450000",
        ),
        action=BrowserAction(action="fill", target_id=12, value="1450000"),
        exec_res=dummy_exec,  # type: ignore[arg-type]
    )
    assert rebound[0].element_id == 12
    assert rebound[0].selector == "div.form-grid > div:nth-of-type(2) > input"
    assert rebound[0].expected_value == "1450000.00"
    assert rebound[0].kind == "decimal"
    assert rebound[1].element_id is None

    # 2) 同 element_id 绝不重复绑定给第二个冲突字段（即使 target_field_key 指向 budget_amt）
    conflict_guard = _rebind_expected_fields_after_fill(
        rebound,
        node=node_bid,
        decision=NextActionDecisionSchema(
            decision="ACT",
            thought="尝试冲突占绑",
            action="fill",
            target_id=12,
            value="2000000",
            target_field_key="budget_amt",
        ),
        action=BrowserAction(action="fill", target_id=12, value="2000000"),
        exec_res=dummy_exec,  # type: ignore[arg-type]
    )
    assert conflict_guard[0].element_id == 12
    assert conflict_guard[1].element_id is None

    # 3) 已绑定其他 element_id 且标签冲突时不改绑；密码框绝不绑定
    tag_conflict = _rebind_expected_fields_after_fill(
        rebound,
        node=node_other,
        decision=NextActionDecisionSchema(
            decision="ACT",
            thought="填写无关备注",
            action="fill",
            target_id=14,
            value="999",
            target_field_key="bid_total",
        ),
        action=BrowserAction(action="fill", target_id=14, value="999"),
        exec_res=dummy_exec,  # type: ignore[arg-type]
    )
    assert tag_conflict[0].element_id == 12

    pw_guard = _rebind_expected_fields_after_fill(
        (FieldExpectation("pwd", "登录密码", "x", kind="text"),),
        node=node_pw,
        decision=NextActionDecisionSchema(
            decision="ACT",
            thought="填写登录密码",
            action="fill",
            target_id=13,
            value="x",
        ),
        action=BrowserAction(action="fill", target_id=13, value="x"),
        exec_res=dummy_exec,  # type: ignore[arg-type]
    )
    assert pw_guard[0].element_id is None

    # 4) 端到端 _run_execution_loop：batch_actions 内 fill 后 L3 提交精确走绑定 selector 对账（差 1 元仍 DECIMAL_MISMATCH）
    class _SelectorBoundPage:
        def __init__(self, dom_val: str) -> None:
            self.url = "http://127.0.0.1:18900/bid/submit"
            self.dom_val = dom_val
            self.reconcile_selectors: list[str] = []
            self.frames = [self]
            self.main_frame = self

        def is_closed(self) -> bool:
            return False

        async def wait_for_load_state(self, _st: str, timeout: int = 2000) -> None:
            _ = timeout

        async def screenshot(self, **_kw: Any) -> bytes:
            return _png_bytes()

        async def evaluate_handle(self, _js: str, _arg: Any = None) -> Any:
            class _El:
                async def fill(self, _v: str, **_kw: Any) -> None:
                    return None

                async def click(self, **_kw: Any) -> None:
                    return None

            class _H:
                def as_element(self) -> Any:
                    return _El()

            return _H()

        async def evaluate(self, js: str, arg: Any = None) -> Any:
            if "extractElementValue" in js and isinstance(arg, dict):
                sel = str(arg.get("selector") or "")
                self.reconcile_selectors.append(sel)
                if sel == "div.form-grid > div:nth-of-type(2) > input":
                    return {"found": True, "value": self.dom_val, "blocked_secret": False}
                return {"found": False, "value": "", "blocked_secret": False}
            if "alerts" in js and "receipt" in js:
                return {"alerts": [], "notices": [], "receipt": {}, "body_excerpt": "投标报价页面"}
            if "has_visible_password_in_form" in js:
                return {
                    "found": True,
                    "button_type": "submit",
                    "href": "",
                    "in_form": True,
                    "form_id": "bid-form",
                    "form_action": "/bid/submit",
                    "has_visible_password_in_form": False,
                    "has_amount_field_in_form": True,
                }
            if "has_slider" in js:
                return {"has_slider": False, "all_high": True, "has_token_input": False, "token_val": ""}
            return []

    class _SessionStub:
        def __init__(self, page: _SelectorBoundPage) -> None:
            self.session_id = "sess_w29_8"
            self.task_id = "t_w29_8"
            self.profile_id = "builtin_range"
            self.allowlist_guard = DomainAllowlistGuard()
            self.page = page
            self._alive = True

        @property
        def current_url(self) -> str:
            return self.page.url

        def is_alive(self) -> bool:
            return self._alive

        def touch(self) -> None:
            pass

    class _FakeAxExtractor:
        def __init__(self) -> None:
            self.snap = AXSnapshot(
                url="http://127.0.0.1:18900/bid/submit",
                title="投标报价页面",
                viewport_width=1280,
                viewport_height=800,
                nodes=(
                    node_bid,
                    AXNode(
                        element_id=20,
                        role="button",
                        name="提交报价",
                        tag_name="button",
                        css_selector="#submit-bid-btn",
                        action_level_hint="L3",
                        bbox=BoundingBox(80, 300, 120, 40),
                    ),
                ),
                compact_text='[12] textbox "投标总报价"\n[20] button "提交报价"',
                dom_hash="dom_w29_8",
                semantic_vacuum_ids=(),
                has_canvas=False,
                has_captcha_challenge=False,
                captcha_element_ids=(),
                frame_count=1,
                cdp_node_count=2,
            )

        async def extract(self, _page: Any, **_kw: Any) -> AXSnapshot:
            return self.snap

    class _LoopGateway(LLMGateway):
        def __init__(self, settings: AppSettings) -> None:
            super().__init__(settings=settings)
            self.calls = 0

        def chat_structured_with_repair(
            self,
            messages: Any,
            schema_model: Any,
            **_kw: Any,
        ) -> tuple[Any, list[LLMResponse]]:
            _ = messages
            self.calls += 1
            route = RouteSelection(
                env_name="demo",
                channel="text",
                model_key="deepseek-v4.1-flash",
                model_name="deepseek-ai/DeepSeek-V4.1-Flash",
                base_url="https://api.siliconflow.cn/v1",
                api_key_env="SILICONFLOW_API_KEY",
                timeout_sec=30.0,
                temperature=0.0,
                price_in_per_1k=Decimal("0"),
                price_out_per_1k=Decimal("0"),
                is_offpeak_active=False,
            )
            resp = LLMResponse(
                content="{}",
                route=route,
                prompt_tokens=10,
                vision_tokens=0,
                completion_tokens=10,
                cost_rmb=Decimal("0.0000"),
                latency_ms=5,
                sanitized_stats={},
                raw={},
            )
            if schema_model is NextActionDecisionSchema:
                if self.calls == 1:
                    return (
                        NextActionDecisionSchema(
                            decision="ACT",
                            thought="填写报价并提交",
                            batch_actions=[
                                BatchSubActionSchema(action="fill", target_id=12, value="1450000"),
                                BatchSubActionSchema(action="click", target_id=20),
                            ],
                        ),
                        [resp],
                    )
                return NextActionDecisionSchema(decision="ABSTAIN", thought="停止", reason="done"), [resp]
            raise AssertionError(f"Unexpected schema {schema_model}")

    async def _run_loop_case(dom_val: str) -> tuple[AgentRunState, _SelectorBoundPage]:
        settings = AppSettings.from_env({"MODEL_ENV": "demo"})
        gw = _LoopGateway(settings)
        authority = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
        executor = ActionExecutor(
            approval_authority=authority,
            axtree_extractor=_FakeAxExtractor(),  # type: ignore[arg-type]
        )
        orch = AgentOrchestrator(llm_gateway=gw, action_executor=executor)
        page = _SelectorBoundPage(dom_val)
        sess = _SessionStub(page)
        init_state = AgentRunState(
            task_id="t_w29_8",
            status="RUNNING",
            tier="balanced",
            instruction="填写投标总报价并提交",
            credential_id=None,
            attachment_paths=(),
            attachments=(),
            plan=TaskPlanSchema(
                status="READY",
                objective_summary="填写并提交",
                planned_steps=[TaskPlanStepSchema(step_no=1, goal="填写并提交", expected_phase="BUSINESS")],
            ),
            expected_fields=(FieldExpectation("bid_total", "投标总报价（元）", "1450000.00", kind="decimal"),),
        )
        out = await orch.continue_from_state(
            sess,  # type: ignore[arg-type]
            init_state,
            actor_role="USER",
            actor_id="op1",
            authorization=None,
            now=None,
        )
        return out, page

    out_ok, page_ok = asyncio.run(_run_loop_case("1450000.00"))
    assert out_ok.status == "PENDING_HUMAN_APPROVAL"
    assert out_ok.expected_fields[0].element_id == 12
    assert out_ok.expected_fields[0].selector == "div.form-grid > div:nth-of-type(2) > input"
    assert "div.form-grid > div:nth-of-type(2) > input" in page_ok.reconcile_selectors
    assert out_ok.pending_l3_packet is not None
    assert out_ok.pending_l3_packet.reconciliation.all_matched is True

    out_bad, _ = asyncio.run(_run_loop_case("1450001.00"))
    assert any(hf.error_source == "DECIMAL_MISMATCH" for hf in out_bad.heal_history)


def test_w29_8_04_toast_positive_notices_and_real_error_zero_false_negative() -> None:
    exe = _skip_if_no_chromium()
    html_positive = """<!doctype html>
    <html><body>
      <div role="alert" class="el-message el-message--success">操作成功，草稿已保存</div>
      <div role="alert" class="alert-success">校验通过</div>
      <div role="alert" class="rounded bg-emerald-50 text-emerald-700">欢迎进入业务工作台</div>
      <div role="alert">成功提取清单</div>
      <button id="ok-btn">刷新</button>
    </body></html>
    """
    html_errors = """<!doctype html>
    <html><body>
      <div role="alert" class="toast-info">提交失败：余额不足</div>
      <div role="alert" class="el-message el-message--success">保存成功，但存在错误项</div>
      <div id="portal-error" role="alert" class="alert-success">欢迎进入工作台</div>
      <div class="error-message">提交成功（硬报错容器永不降级）</div>
      <div role="alert">批次号不能为空</div>
    </body></html>
    """

    async def _run() -> None:
        executor = ActionExecutor(approval_authority=ApprovalAuthority(ApprovalAuthority.generate_hmac_secret()))
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(executable_path=exe, headless=True)
            try:
                page = await browser.new_page()
                await page.set_content(html_positive)
                alerts_pos, notices_pos, _, _ = await executor._collect_feedback(page)
                assert alerts_pos == ()
                assert "操作成功，草稿已保存" in notices_pos
                assert "校验通过" in notices_pos
                assert "欢迎进入业务工作台" in notices_pos
                assert "成功提取清单" in notices_pos

                await page.set_content(html_errors)
                alerts_err, notices_err, _, _ = await executor._collect_feedback(page)
                assert "提交失败：余额不足" in alerts_err
                assert "保存成功，但存在错误项" in alerts_err
                assert "欢迎进入工作台" in alerts_err
                assert "提交成功（硬报错容器永不降级）" in alerts_err
                assert "批次号不能为空" in alerts_err
                assert "欢迎进入工作台" not in notices_err
                assert "提交失败：余额不足" not in notices_err
            finally:
                await browser.close()

    asyncio.run(_run())

    # 直接单元测试 _split_positive_alerts 边界
    kept_a, out_n = _split_positive_alerts(
        ("欢迎进入系统", "保存成功", "保存成功但校验失败", "伪装成功"),
        ("原有通知",),
        hard_alerts=("伪装成功",),
    )
    assert kept_a == ("保存成功但校验失败", "伪装成功")
    assert out_n == ("原有通知", "欢迎进入系统", "保存成功")

    # 端到端 _run_execution_loop 验证：el-message--success 不触发 PAGE_ALERT，.toast-info 报错触发 PAGE_ALERT
    async def _run_toast_loop(html_body: str) -> AgentRunState:
        class _ToastLoopGw(LLMGateway):
            def __init__(self, settings: AppSettings) -> None:
                super().__init__(settings=settings)
                self.calls = 0

            def chat_structured_with_repair(
                self,
                messages: Any,
                schema_model: Any,
                **_kw: Any,
            ) -> tuple[Any, list[LLMResponse]]:
                _ = messages
                self.calls += 1
                route = RouteSelection(
                    env_name="demo",
                    channel="text",
                    model_key="deepseek-v4.1-flash",
                    model_name="deepseek-ai/DeepSeek-V4.1-Flash",
                    base_url="https://api.siliconflow.cn/v1",
                    api_key_env="SILICONFLOW_API_KEY",
                    timeout_sec=30.0,
                    temperature=0.0,
                    price_in_per_1k=Decimal("0"),
                    price_out_per_1k=Decimal("0"),
                    is_offpeak_active=False,
                )
                resp = LLMResponse(
                    content="{}",
                    route=route,
                    prompt_tokens=10,
                    vision_tokens=0,
                    completion_tokens=10,
                    cost_rmb=Decimal("0.0000"),
                    latency_ms=5,
                    sanitized_stats={},
                    raw={},
                )
                if schema_model is NextActionDecisionSchema:
                    if self.calls == 1:
                        return (
                            NextActionDecisionSchema(
                                decision="ACT",
                                thought="输入内容",
                                action="fill",
                                target_id=1,
                                value="测试值",
                            ),
                            [resp],
                        )
                    return NextActionDecisionSchema(decision="COMPLETE", thought="已完成"), [resp]
                raise AssertionError(f"Unexpected {schema_model}")

        class _ToastSession:
            def __init__(self, page: Any) -> None:
                self.session_id = "sess_toast"
                self.task_id = "t_toast"
                self.profile_id = "builtin_range"
                self.allowlist_guard = DomainAllowlistGuard()
                self.page = page
                self._alive = True

            @property
            def current_url(self) -> str:
                return self.page.url

            def is_alive(self) -> bool:
                return self._alive

            def touch(self) -> None:
                pass

        settings = AppSettings.from_env({"MODEL_ENV": "demo"})
        gw = _ToastLoopGw(settings)
        executor = ActionExecutor(approval_authority=ApprovalAuthority(ApprovalAuthority.generate_hmac_secret()))
        orch = AgentOrchestrator(llm_gateway=gw, action_executor=executor)
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(executable_path=exe, headless=True)
            try:
                page = await browser.new_page()
                await page.route(
                    "http://127.0.0.1:18900/workspace",
                    lambda r: r.fulfill(status=200, content_type="text/html; charset=utf-8", body=html_body),
                )
                await page.goto("http://127.0.0.1:18900/workspace")
                sess = _ToastSession(page)
                snap0 = await executor.axtree_extractor.extract(page)
                assert snap0.nodes, "Expected input node in toast page"
                init_state = AgentRunState(
                    task_id="t_toast",
                    status="RUNNING",
                    tier="balanced",
                    instruction="填报后检查页面反馈",
                    credential_id=None,
                    attachment_paths=(),
                    attachments=(),
                    plan=TaskPlanSchema(
                        status="READY",
                        objective_summary="填报并完成",
                        planned_steps=[TaskPlanStepSchema(step_no=1, goal="填报", expected_phase="BUSINESS")],
                    ),
                    expected_fields=(),
                )
                return await orch.continue_from_state(
                    sess,  # type: ignore[arg-type]
                    init_state,
                    actor_role="USER",
                    actor_id="op1",
                    authorization=None,
                    now=None,
                )
            finally:
                await browser.close()

    st_pos = asyncio.run(
        _run_toast_loop(
            '<html><body><input id="f1" type="text" /><div role="alert" class="el-message--success">欢迎进入工作台</div></body></html>'
        )
    )
    assert st_pos.status == "COMPLETED"
    assert not any(hf.error_source == "PAGE_ALERT" for hf in st_pos.heal_history)

    st_neg = asyncio.run(
        _run_toast_loop(
            '<html><body><input id="f1" type="text" /><div role="alert" class="toast-info">提交失败：余额不足</div></body></html>'
        )
    )
    assert any(hf.error_source == "PAGE_ALERT" for hf in st_neg.heal_history)


def test_w29_8_05_planner_and_step_rules_multi_attachment_no_backfill_generic() -> None:
    gw = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}))
    planner = TaskPlanner(gw)
    plan_msgs, _, _ = planner._build_planning_messages("分别处理多个附件并提交")
    plan_sys = str(plan_msgs[0]["content"])
    assert "不匹配当前上传控件标题或用途的授权附件应留待后续对应功能页使用" in plan_sys
    assert "严禁事后强行补传进不相关控件" in plan_sys
    assert "严禁点开已有历史记录" in plan_sys

    authority = ApprovalAuthority(ApprovalAuthority.generate_hmac_secret())
    orch = AgentOrchestrator(llm_gateway=gw, action_executor=ActionExecutor(approval_authority=authority))
    state = AgentRunState(
        task_id="t_w29_8_prompt",
        status="RUNNING",
        tier="balanced",
        instruction="按模块上传不同附件",
        credential_id=None,
        attachment_paths=("/tmp/a.pdf", "/tmp/b.docx"),
        attachments=(
            AttachmentSummary(
                file_path="/tmp/a.pdf",
                filename="a.pdf",
                file_format="pdf",
                sha256="a" * 64,
                size_bytes=128,
                row_count=0,
                headers=(),
                rows=(),
                computed_total_yuan=None,
                computed_quantity_total=None,
                column_totals={},
                is_scanned_or_empty=False,
                text_preview="附件A",
            ),
            AttachmentSummary(
                file_path="/tmp/b.docx",
                filename="b.docx",
                file_format="docx",
                sha256="b" * 64,
                size_bytes=256,
                row_count=0,
                headers=(),
                rows=(),
                computed_total_yuan=None,
                computed_quantity_total=None,
                column_totals={},
                is_scanned_or_empty=False,
                text_preview="附件B",
            ),
        ),
        plan=None,
        expected_fields=(),
    )
    snap = AXSnapshot(
        url="https://portal.example.com/upload",
        title="上传页",
        viewport_width=1280,
        viewport_height=800,
        nodes=(),
        compact_text="",
        dom_hash="h0",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=0,
    )
    step_msgs = orch._build_step_messages(
        state=state,
        snapshot=snap,
        phase="BUSINESS",
        pending_heal=None,
        vision_frame=None,
    )
    step_sys = str(step_msgs[0]["content"])
    assert "不匹配当前上传控件标题或用途的授权附件应留待后续对应功能页使用" in step_sys
    assert "严禁在当前页完成后事后补传进不相关控件" in step_sys
    assert "按上传控件标题" in step_sys
    assert "严禁点开已有历史记录" in step_sys
    for forbidden_specific in ("BidGuard", "bidguard", "招标文件检查", "投标文件检查"):
        assert forbidden_specific not in plan_sys
        assert forbidden_specific not in step_sys
