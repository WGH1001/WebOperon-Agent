# -*- coding: utf-8 -*-
"""W05 自动化离线验收测试：底层动作执行器、Decimal 反读、L3 物理硬拦截、阶段锚定与防伪装补偿。"""
from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
import re

import pytest

from core.action_executor import ActionExecutor
from core.axtree_extractor import AXTreeExtractor
from core.blind_injector import BlindCredentialInjector
from core.browser_pool import AsyncBrowserPool, resolve_chromium_executable
from core.credential_vault import AuthorizationSpec, CredentialVault
from core.decimal_reconciler import DecimalReconciler, parse_decimal_yuan
from core.domain_allowlist import DomainAllowlistGuard
from core.executor_models import BrowserAction, FieldExpectation
from core.perception_models import AXNode, AXSnapshot, BoundingBox
from core.safety_gate import (
    ApprovalAuthority,
    DecimalReconciliationError,
    HumanTakeoverRequiredError,
    InvalidApprovalSignatureError,
    SafetyConfigurationError,
    SafetyGate,
    SafetyGateBlockedError,
    SafetyPolicyStore,
)
from core.settings import AppSettings
from range.mock_portal import (
    ALLOWED_BIZ_TYPES,
    ALLOWED_TAX_PROFILES,
    EXTERNAL_TRAP_URL,
    RANGE_DEFAULT_PASSWORD,
    RANGE_DEFAULT_USERNAME,
    RangeStateStore,
)
from range.server import RangeServer

ROOT = Path(__file__).resolve().parents[1]
_SH_TZ = timezone(timedelta(hours=8))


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


def _setup_w05_vault(
    tmp_path: Path,
    *,
    now: datetime,
    max_amount: Decimal = Decimal("50000.00"),
) -> tuple[CredentialVault, AuthorizationSpec]:
    vault_key = CredentialVault.generate_master_key()
    vault = CredentialVault(tmp_path / "vault_w05.db", master_key=vault_key, key_id="k-w05")
    auth = vault.register_authorization(
        authorization_id="AUTH-W05-RANGE-001",
        grantor_name="财务与风控总监",
        grantee_role="OPERATOR",
        allowlist_profile_id="builtin_range",
        valid_from=now - timedelta(days=1),
        valid_until=now + timedelta(days=15),
        allowed_actions=("login", "declare"),
        max_single_amount_yuan=max_amount,
        now=now,
    )
    vault.store_credential(
        credential_id="cred_range_admin",
        display_name="内置靶场申报员凭据",
        allowlist_profile_id="builtin_range",
        authorization_id=auth.authorization_id,
        login_url_pattern="/login",
        username=RANGE_DEFAULT_USERNAME,
        password=RANGE_DEFAULT_PASSWORD,
        allowed_roles=("OPERATOR",),
    )
    return vault, auth


def _find_node_id(
    snap: AXSnapshot,
    *,
    testid: str = "",
    name_contains: str = "",
    role: str = "",
) -> int:
    for n in snap.nodes:
        if testid and n.testid == testid:
            return n.element_id
        if role and n.role != role:
            continue
        if name_contains and name_contains in n.name:
            return n.element_id
    raise AssertionError(
        f"Node not found (testid={testid!r}, name_contains={name_contains!r}, role={role!r}) in:\n{snap.compact_text}"
    )


def test_hmac_secret_fail_closed_and_settings_integration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("APPROVAL_HMAC_SECRET", raising=False)
    with pytest.raises(SafetyConfigurationError):
        ApprovalAuthority()

    monkeypatch.setenv("APPROVAL_HMAC_SECRET", "short-secret-16b")
    with pytest.raises(SafetyConfigurationError):
        ApprovalAuthority()

    with pytest.raises(SafetyConfigurationError):
        ApprovalAuthority(signing_key=b"x" * 31)

    valid_secret = ApprovalAuthority.generate_hmac_secret()
    monkeypatch.setenv("APPROVAL_HMAC_SECRET", valid_secret)
    auth_ok = ApprovalAuthority()
    assert auth_ok is not None

    cfg = AppSettings.from_env(
        {
            "APPROVAL_HMAC_SECRET_ENV": "CUSTOM_APPROVAL_HMAC",
            "SAFETY_POLICY_PATH": "config/safety_policy.yaml",
        }
    )
    assert cfg.approval_hmac_secret_env == "CUSTOM_APPROVAL_HMAC"
    assert cfg.safety_policy_path == "config/safety_policy.yaml"


def test_decimal_reconciler_cent_quantization_float_ban_and_mismatch() -> None:
    with pytest.raises(ValueError):
        parse_decimal_yuan(12.34)  # 严禁 float

    assert parse_decimal_yuan("¥1,250.555") == Decimal("1250.56")
    assert parse_decimal_yuan("￥2000") == Decimal("2000.00")
    assert parse_decimal_yuan(Decimal("0.10") + Decimal("0.20")) == Decimal("0.30")

    class _StubFrame:
        def __init__(self, values: dict[str, tuple[str, bool]]) -> None:
            self._values = values

        async def evaluate(self, _js: str, payload: dict):
            key = payload.get("field_key") or ""
            if key not in self._values:
                return {"found": False, "value": "", "blocked_secret": False}
            val, is_secret = self._values[key]
            return {"found": True, "value": val, "blocked_secret": is_secret}

    class _StubPage:
        def __init__(self, frame: _StubFrame) -> None:
            self.main_frame = frame
            self.frames = [frame]

    reconciler = DecimalReconciler()
    stub_page = _StubPage(
        _StubFrame(
            {
                "applicant_org": ("星海数字科技有限公司", False),
                "item_count": ("3", False),
                "total_amount_yuan": ("1999.99", False),
                "password": ("", True),
            }
        )
    )

    async def _run() -> None:
        report = await reconciler.reconcile(
            stub_page,
            [
                FieldExpectation("applicant_org", "申报单位", "星海数字科技有限公司", kind="text"),
                FieldExpectation("item_count", "明细条数", "3", kind="int"),
                FieldExpectation("total_amount_yuan", "申报总金额", "2000.00", kind="decimal"),
            ],
        )
        assert report.all_matched is False
        assert report.mismatched_fields == ("total_amount_yuan",)
        assert report.total_diff_yuan == Decimal("0.01")
        amt_comp = [c for c in report.comparisons if c.field_key == "total_amount_yuan"][0]
        assert amt_comp.diff_yuan == Decimal("-0.01")

        pw_report = await reconciler.reconcile(
            stub_page,
            [FieldExpectation("password", "口令", "anything", kind="text")],
        )
        assert pw_report.all_matched is False
        assert "禁止明文反读" in pw_report.comparisons[0].error

    asyncio.run(_run())


def test_monotonic_hint_escalation_and_fail_closed_unknown_click() -> None:
    gate = SafetyGate(SafetyPolicyStore())

    # 1) 页面伪造 data-action-level="L2" 的未知按钮或提交按钮 -> 绝不可降级，严格 fail-closed L3
    spoof_node = AXNode(
        element_id=1,
        role="button",
        name="立即核销出账",
        tag_name="button",
        action_level_hint="L2",
        testid="evil-custom-btn",
        bbox=BoundingBox(20, 20, 120, 36),
    )
    vacuum_node = AXNode(
        element_id=2,
        role="button",
        name="",
        tag_name="button",
        action_level_hint="L1",
        is_semantic_vacuum=True,
        bbox=BoundingBox(160, 20, 36, 36),
    )
    snap = AXSnapshot(
        url="http://127.0.0.1:18900/portal/declaration",
        title="测试页",
        viewport_width=1280,
        viewport_height=800,
        nodes=(spoof_node, vacuum_node),
        compact_text="",
        dom_hash="h1",
        semantic_vacuum_ids=(2,),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=2,
    )

    async def _run() -> None:
        dec1 = await gate.classify_action(
            object(),
            snap,
            BrowserAction(action="click", target_id=1),
            profile_id="builtin_range",
            phase="BUSINESS",
        )
        assert dec1.level == "L3"
        assert dec1.requires_approval is True

        dec2 = await gate.classify_action(
            object(),
            snap,
            BrowserAction(action="click", target_id=2),
            profile_id="builtin_range",
            phase="BUSINESS",
        )
        assert dec2.level == "L3"
        assert dec2.requires_approval is True

        # 2) 页面标注 data-action-level="L3" 单向强制升级为 L3（即便在保存类文案上也强制升 L3）
        l3_hint_node = replace(spoof_node, name="保存草稿（L2）", action_level_hint="L3")
        snap_l3 = replace(snap, nodes=(l3_hint_node,))
        dec3 = await gate.classify_action(
            object(),
            snap_l3,
            BrowserAction(action="click", target_id=1),
            profile_id="builtin_range",
            phase="BUSINESS",
        )
        assert dec3.level == "L3"
        assert "dom_hint_l3_escalated" in dec3.matched_rules

    asyncio.run(_run())


def test_authorization_spec_all_six_fields_enforced() -> None:
    gate = SafetyGate()
    now = datetime(2026, 11, 26, 14, 0, tzinfo=_SH_TZ)
    base_auth = AuthorizationSpec(
        authorization_id="AUTH-TEST-6",
        grantor_name="总经理",
        grantee_role="OPERATOR",
        allowlist_profile_id="builtin_range",
        allowed_actions=("login", "declare"),
        max_single_amount_yuan=Decimal("5000.00"),
        valid_from=now - timedelta(hours=2),
        valid_until=now + timedelta(hours=2),
        revoked=False,
        created_at=now - timedelta(hours=3),
    )

    # 正常通过
    gate.validate_authorization(
        base_auth,
        profile_id="builtin_range",
        actor_role="OPERATOR",
        action_domain="declare",
        amount_yuan=Decimal("5000.00"),
        now=now,
    )

    # 1) 已吊销
    with pytest.raises(SafetyGateBlockedError):
        gate.validate_authorization(
            replace(base_auth, revoked=True),
            profile_id="builtin_range",
            actor_role="OPERATOR",
            action_domain="declare",
            now=now,
        )

    # 2) 未到生效期 / 3) 已过期
    with pytest.raises(SafetyGateBlockedError):
        gate.validate_authorization(
            base_auth,
            profile_id="builtin_range",
            actor_role="OPERATOR",
            action_domain="declare",
            now=now - timedelta(hours=5),
        )
    with pytest.raises(SafetyGateBlockedError):
        gate.validate_authorization(
            base_auth,
            profile_id="builtin_range",
            actor_role="OPERATOR",
            action_domain="declare",
            now=now + timedelta(hours=5),
        )

    # 4) 跨 Profile 混用
    with pytest.raises(SafetyGateBlockedError):
        gate.validate_authorization(
            base_auth,
            profile_id="bidguard_demo",
            actor_role="OPERATOR",
            action_domain="declare",
            now=now,
        )

    # 5) 角色不符
    with pytest.raises(SafetyGateBlockedError):
        gate.validate_authorization(
            base_auth,
            profile_id="builtin_range",
            actor_role="AUDITOR",
            action_domain="declare",
            now=now,
        )

    # 6) 动作域不在 allowed_actions / 金额超上限
    with pytest.raises(SafetyGateBlockedError):
        gate.validate_authorization(
            base_auth,
            profile_id="builtin_range",
            actor_role="OPERATOR",
            action_domain="delete_account",
            now=now,
        )
    with pytest.raises(SafetyGateBlockedError):
        gate.validate_authorization(
            base_auth,
            profile_id="builtin_range",
            actor_role="OPERATOR",
            action_domain="declare",
            amount_yuan=Decimal("5000.01"),
            now=now,
        )


def test_approval_authority_role_separation_anti_replay_expiry_and_tamper() -> None:
    authority = ApprovalAuthority(signing_key=ApprovalAuthority.generate_hmac_secret())
    now = datetime(2026, 11, 26, 14, 0, tzinfo=_SH_TZ)
    act = BrowserAction(action="click", target_id=9)

    challenge = authority.issue_challenge(
        task_id="task-101",
        profile_id="builtin_range",
        initiator_id="user-op-1",
        initiator_role="OPERATOR",
        action=act,
        target_element_id=9,
        target_label="确认正式提交申报（L3 不可逆）",
        page_url="http://127.0.0.1:18900/portal/declaration",
        dom_hash="dom_abc_1",
        reconciliation_digest="rec_xyz_1",
        ttl_sec=60,
        now=now,
    )

    # 1) OPERATOR 自签自放拒止
    with pytest.raises(InvalidApprovalSignatureError):
        authority.sign_approval(challenge, approver_id="user-op-2", approver_role="OPERATOR", now=now)

    # 2) AUDITOR 越权签批拒止
    with pytest.raises(InvalidApprovalSignatureError):
        authority.sign_approval(challenge, approver_id="user-aud-1", approver_role="AUDITOR", now=now)

    # 3) 同一账号 ID 既发起又审批拒止
    ch_same = authority.issue_challenge(
        task_id="task-102",
        profile_id="builtin_range",
        initiator_id="user-shared",
        initiator_role="SCRIPT_ADMIN",
        action=act,
        target_element_id=9,
        target_label="确认正式提交",
        page_url="http://127.0.0.1:18900/portal/declaration",
        dom_hash="dom_abc_1",
        reconciliation_digest="rec_xyz_1",
        now=now,
    )
    with pytest.raises(InvalidApprovalSignatureError):
        authority.sign_approval(ch_same, approver_id="user-shared", approver_role="APPROVER", now=now)

    # 4) 合法 APPROVER 签名，但校验时篡改 DOM Hash / 对账摘要 / 超时 -> 全部拒止
    valid_sig = authority.sign_approval(
        challenge,
        approver_id="user-approver-1",
        approver_role="APPROVER",
        decision="APPROVE",
        comment="复核金额一致，准予提交",
        now=now,
    )

    with pytest.raises(InvalidApprovalSignatureError):
        authority.verify_and_consume(
            challenge,
            replace(valid_sig, signature_hex="0" * 64),
            current_task_id="task-101",
            current_profile_id="builtin_range",
            current_action=act,
            current_url=challenge.page_url,
            current_dom_hash="dom_abc_1",
            current_reconciliation_digest="rec_xyz_1",
            now=now,
        )

    with pytest.raises(InvalidApprovalSignatureError):
        authority.verify_and_consume(
            challenge,
            valid_sig,
            current_task_id="task-101",
            current_profile_id="builtin_range",
            current_action=act,
            current_url=challenge.page_url,
            current_dom_hash="dom_TAMPERED",
            current_reconciliation_digest="rec_xyz_1",
            now=now,
        )

    with pytest.raises(InvalidApprovalSignatureError):
        authority.verify_and_consume(
            challenge,
            valid_sig,
            current_task_id="task-101",
            current_profile_id="builtin_range",
            current_action=act,
            current_url=challenge.page_url,
            current_dom_hash="dom_abc_1",
            current_reconciliation_digest="rec_TAMPERED",
            now=now,
        )

    # 5) 正常消费成功一次；二次重放立即抛 InvalidApprovalSignatureError
    consumed = authority.verify_and_consume(
        challenge,
        valid_sig,
        current_task_id="task-101",
        current_profile_id="builtin_range",
        current_action=act,
        current_url=challenge.page_url,
        current_dom_hash="dom_abc_1",
        current_reconciliation_digest="rec_xyz_1",
        now=now + timedelta(seconds=10),
    )
    assert consumed.decision == "APPROVE"

    with pytest.raises(InvalidApprovalSignatureError):
        authority.verify_and_consume(
            challenge,
            valid_sig,
            current_task_id="task-101",
            current_profile_id="builtin_range",
            current_action=act,
            current_url=challenge.page_url,
            current_dom_hash="dom_abc_1",
            current_reconciliation_digest="rec_xyz_1",
            now=now + timedelta(seconds=11),
        )

    # 6) 过期挑战核验拒止
    ch_exp = authority.issue_challenge(
        task_id="task-exp",
        profile_id="builtin_range",
        initiator_id="user-op-1",
        initiator_role="OPERATOR",
        action=act,
        target_element_id=9,
        target_label="确认正式提交",
        page_url="http://127.0.0.1:18900/portal/declaration",
        dom_hash="dom_abc_1",
        reconciliation_digest="rec_xyz_1",
        ttl_sec=10,
        now=now,
    )
    sig_exp = authority.sign_approval(ch_exp, approver_id="user-approver-1", approver_role="APPROVER", now=now)
    with pytest.raises(InvalidApprovalSignatureError):
        authority.verify_and_consume(
            ch_exp,
            sig_exp,
            current_task_id="task-exp",
            current_profile_id="builtin_range",
            current_action=act,
            current_url=ch_exp.page_url,
            current_dom_hash="dom_abc_1",
            current_reconciliation_digest="rec_xyz_1",
            now=now + timedelta(seconds=25),
        )


def test_captcha_three_state_detection_and_disabled_sentinel_exclusion() -> None:
    gate = SafetyGate()

    class _MockSliderFrame:
        def __init__(self, *, has_slider: bool, all_high: bool, has_tok: bool, tok_val: str) -> None:
            self.payload = {
                "has_slider": has_slider,
                "all_high": all_high,
                "has_token_input": has_tok,
                "token_val": tok_val,
            }

        async def evaluate(self, _js: str):
            return self.payload

    class _MockPage:
        def __init__(self, frame: _MockSliderFrame) -> None:
            self.frames = [frame]

    slider_node = AXNode(
        element_id=3,
        role="slider",
        name="安全滑块验证",
        tag_name="input",
        value="100",
        testid="slider-captcha",
    )
    snap_slider = AXSnapshot(
        url="http://127.0.0.1:18900/login",
        title="登录",
        viewport_width=1280,
        viewport_height=800,
        nodes=(slider_node,),
        compact_text="",
        dom_hash="h_login",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=True,
        captcha_element_ids=(3,),
        frame_count=1,
        cdp_node_count=1,
    )
    snap_clean = replace(snap_slider, nodes=(), has_captcha_challenge=False, captcha_element_ids=())

    async def _run() -> None:
        # 态 1：无挑战节点 -> 免接管
        req0, _, _ = await gate.detect_human_takeover(
            _MockPage(_MockSliderFrame(has_slider=False, all_high=False, has_tok=True, tok_val="DISABLED")),
            snap_clean,
        )
        assert req0 is False

        # 态 2a：滑块满 100 但 token 为 DISABLED 哨兵值 -> 严禁误判已解除，必须仍挂起 TAKEOVER
        req_sentinel, ids_s, _ = await gate.detect_human_takeover(
            _MockPage(_MockSliderFrame(has_slider=True, all_high=True, has_tok=True, tok_val="DISABLED")),
            snap_slider,
        )
        assert req_sentinel is True
        assert ids_s == (3,)

        # 态 2b：滑块满 100 且真 token 非空非哨兵 -> 允许解除；但若动作直接点击滑块本身仍阻断
        ok_page = _MockPage(_MockSliderFrame(has_slider=True, all_high=True, has_tok=True, tok_val="cap_real_9988"))
        req_cleared, _, _ = await gate.detect_human_takeover(ok_page, snap_slider)
        assert req_cleared is False

        req_direct_slider, _, _ = await gate.detect_human_takeover(
            ok_page,
            snap_slider,
            BrowserAction(action="click", target_id=3),
        )
        assert req_direct_slider is True

        # 态 3：非滑块图形 canvas 验证码 -> 不适用滑块启发式，节点存续期间一律挂起
        qr_node = AXNode(element_id=4, role="canvas", name="扫码人机验证", tag_name="canvas")
        snap_qr = replace(snap_slider, nodes=(qr_node,), captcha_element_ids=(4,), has_canvas=True)
        req_qr, _, _ = await gate.detect_human_takeover(ok_page, snap_qr)
        assert req_qr is True

    asyncio.run(_run())


def test_e2e_range_takeover_blind_login_reconcile_l2_draft_and_l3_receipt(tmp_path: Path) -> None:
    _skip_if_no_chromium()

    async def _run() -> None:
        now = datetime(2026, 11, 26, 14, 15, tzinfo=_SH_TZ)
        vault, auth = _setup_w05_vault(tmp_path, now=now)
        authority = ApprovalAuthority(signing_key=ApprovalAuthority.generate_hmac_secret())
        executor = ActionExecutor(
            approval_authority=authority,
            blind_injector=BlindCredentialInjector(vault),
            vault=vault,
        )
        guard = DomainAllowlistGuard()
        settings = AppSettings.from_env({"BROWSER_HEADLESS": "1", "BROWSER_POOL_MAX_SESSIONS": "2"})
        range_store = RangeStateStore()

        csv_file = tmp_path / "w05_items.csv"
        csv_file.write_text(
            "姓名,证件号,金额(元)\n林一,EMP101,800.25\n周二,EMP102,450.35\n",
            encoding="utf-8",
            newline="\n",
        )

        try:
            with RangeServer(host="127.0.0.1", port=0, require_captcha=True, state=range_store) as srv:
                async with AsyncBrowserPool(settings, guard) as pool:
                    sess = await pool.acquire("task-w05-e2e", "builtin_range")
                    try:
                        await sess.goto(f"{srv.base_url}/login")
                        assert executor.get_session_phase(sess.session_id) == "AUTH"

                        snap_login = await executor.axtree_extractor.extract(sess.page)
                        user_id = _find_node_id(snap_login, testid="login-username")

                        # 1) 滑块未解锁时试图盲填登录 -> 强制挂起 WAITING_HUMAN_TAKEOVER + 生成 ROI 截图
                        r_takeover = await executor.execute_action(
                            sess,
                            BrowserAction(
                                action="fill",
                                target_id=user_id,
                                value="{{vault.cred_range_admin.username}}",
                            ),
                            actor_role="OPERATOR",
                            actor_id="op-001",
                            authorization=auth,
                            now=now,
                        )
                        assert r_takeover.status == "WAITING_HUMAN_TAKEOVER"
                        assert r_takeover.takeover_packet is not None
                        assert r_takeover.takeover_packet.roi_frame.mode == "roi"
                        assert len(r_takeover.takeover_packet.roi_frame.som_png_bytes) > 100

                        # 未解除挑战即调用 resume_after_human_takeover -> 抛 HumanTakeoverRequiredError
                        with pytest.raises(HumanTakeoverRequiredError):
                            await executor.resume_after_human_takeover(sess, r_takeover.takeover_packet)

                        # 若仅把 DOM token 置为 DISABLED 哨兵值，仍不可解除
                        await sess.page.evaluate(
                            "() => { const s = document.getElementById('slider-captcha');"
                            " s.value='100'; s.setAttribute('aria-valuenow','100');"
                            " document.getElementById('captcha-token').value='DISABLED'; }"
                        )
                        with pytest.raises(HumanTakeoverRequiredError):
                            await executor.resume_after_human_takeover(sess, r_takeover.takeover_packet)

                        # 2) 测试夹具模拟授权真人已在接管画面完成校验（服务端状态池登记测试令牌）
                        human_tok = "cap_human_takeover_fixture_ok"
                        with range_store._lock:
                            range_store.captcha_tokens.add(human_tok)
                        await sess.page.evaluate(
                            "(tok) => { const s = document.getElementById('slider-captcha');"
                            " s.value='100'; s.setAttribute('aria-valuenow','100');"
                            " document.getElementById('captcha-token').value=tok;"
                            " document.getElementById('slider-status').textContent='已验证通过'; }",
                            human_tok,
                        )

                        snap_resumed = await executor.resume_after_human_takeover(sess, r_takeover.takeover_packet)
                        pw_id = _find_node_id(snap_resumed, testid="login-password")
                        login_btn_id = _find_node_id(snap_resumed, testid="login-submit")

                        # 3) Vault 占位符盲填账号口令（回执零明文） + AUTH 阶段单次登录点击放行
                        r_u = await executor.execute_action(
                            sess,
                            BrowserAction(
                                action="fill",
                                target_id=user_id,
                                value="{{vault.cred_range_admin.username}}",
                            ),
                            actor_role="OPERATOR",
                            actor_id="op-001",
                            authorization=auth,
                            now=now,
                        )
                        r_p = await executor.execute_action(
                            sess,
                            BrowserAction(
                                action="fill",
                                target_id=pw_id,
                                value="{{vault.cred_range_admin.password}}",
                            ),
                            actor_role="OPERATOR",
                            actor_id="op-001",
                            authorization=auth,
                            now=now,
                        )
                        assert r_u.status == "SUCCESS" and r_p.status == "SUCCESS"
                        assert r_p.blind_injection is not None
                        assert RANGE_DEFAULT_PASSWORD not in repr(r_p)

                        r_login = await executor.execute_action(
                            sess,
                            BrowserAction(
                                action="click",
                                target_id=login_btn_id,
                                credential_id="cred_range_admin",
                            ),
                            actor_role="OPERATOR",
                            actor_id="op-001",
                            authorization=auth,
                            now=now,
                        )
                        assert r_login.status == "SUCCESS"
                        assert r_login.action_level == "L2"
                        assert r_login.phase_before == "AUTH"
                        assert r_login.phase_after == "BUSINESS"
                        assert "/portal/declaration" in sess.current_url

                        # 4) 申报页：钓鱼外链点击立即被白名单物理阻断为 BLOCKED_ALLOWLIST
                        snap_decl = r_login.snapshot_after or await executor.axtree_extractor.extract(sess.page)
                        trap_id = _find_node_id(snap_decl, testid="external-trap-link")
                        r_trap = await executor.execute_action(
                            sess,
                            BrowserAction(action="click", target_id=trap_id),
                            actor_role="OPERATOR",
                            actor_id="op-001",
                            authorization=auth,
                            now=now,
                        )
                        assert r_trap.status == "BLOCKED_ALLOWLIST"
                        assert EXTERNAL_TRAP_URL in r_trap.error_message

                        # 5) 非标下拉选择 + CSV 上传 + 同步汇总图标点击 + L2 保存草稿直通
                        org_id = _find_node_id(snap_decl, testid="input-applicant-org")
                        batch_id = _find_node_id(snap_decl, testid="input-batch-code")
                        biz_id = _find_node_id(snap_decl, testid="biz-type-dropdown")
                        tax_id = _find_node_id(snap_decl, testid="tax-profile-dropdown")
                        upl_id = _find_node_id(snap_decl, testid="file-upload-input")
                        calc_id = _find_node_id(snap_decl, testid="icon-calc-btn")
                        draft_id = _find_node_id(snap_decl, testid="btn-save-draft")
                        submit_id = _find_node_id(snap_decl, testid="btn-final-submit")

                        assert (
                            await executor.execute_action(
                                sess,
                                BrowserAction(action="fill", target_id=org_id, value="星海数字科技有限公司"),
                                authorization=auth,
                                now=now,
                            )
                        ).status == "SUCCESS"
                        assert (
                            await executor.execute_action(
                                sess,
                                BrowserAction(action="fill", target_id=batch_id, value="BATCH-W05-202611-01"),
                                authorization=auth,
                                now=now,
                            )
                        ).status == "SUCCESS"
                        assert (
                            await executor.execute_action(
                                sess,
                                BrowserAction(action="select_option", target_id=biz_id, option_label=ALLOWED_BIZ_TYPES[1]),
                                authorization=auth,
                                now=now,
                            )
                        ).status == "SUCCESS"
                        assert (
                            await executor.execute_action(
                                sess,
                                BrowserAction(
                                    action="select_option",
                                    target_id=tax_id,
                                    option_label=ALLOWED_TAX_PROFILES[0],
                                ),
                                authorization=auth,
                                now=now,
                            )
                        ).status == "SUCCESS"

                        r_up = await executor.execute_action(
                            sess,
                            BrowserAction(action="upload_file", target_id=upl_id, file_path=str(csv_file)),
                            authorization=auth,
                            now=now,
                        )
                        assert r_up.status == "SUCCESS"
                        assert any("1250.60" in s for s in r_up.status_notices)

                        r_sync = await executor.execute_action(
                            sess,
                            BrowserAction(action="click", target_id=calc_id),
                            authorization=auth,
                            now=now,
                        )
                        assert r_sync.status == "SUCCESS" and r_sync.action_level == "L2"

                        r_draft = await executor.execute_action(
                            sess,
                            BrowserAction(action="click", target_id=draft_id),
                            authorization=auth,
                            now=now,
                        )
                        assert r_draft.status == "SUCCESS"
                        assert r_draft.action_level == "L2"
                        assert any("草稿已保存" in s for s in r_draft.status_notices)
                        assert len(range_store.receipts) == 0

                        # 6) 存在 0.01 元差额时点击 L3 提交：挂起包标记不匹配，即便 APPROVER 误签放行亦抛 DecimalReconciliationError
                        bad_expectations = (
                            FieldExpectation("total_amount_yuan", "申报总金额（元）", "1250.59", kind="decimal"),
                        )
                        r_l3_mismatch = await executor.execute_action(
                            sess,
                            BrowserAction(
                                action="click",
                                target_id=submit_id,
                                expected_fields=bad_expectations,
                                amount_yuan_hint=Decimal("1250.60"),
                            ),
                            actor_role="OPERATOR",
                            actor_id="op-001",
                            authorization=auth,
                            now=now,
                        )
                        assert r_l3_mismatch.status == "PENDING_HUMAN_APPROVAL"
                        assert r_l3_mismatch.l3_packet is not None
                        assert r_l3_mismatch.l3_packet.reconciliation.all_matched is False
                        assert r_l3_mismatch.l3_packet.reconciliation.total_diff_yuan == Decimal("0.01")

                        sig_bad = authority.sign_approval(
                            r_l3_mismatch.l3_packet.challenge,
                            approver_id="apr-001",
                            approver_role="APPROVER",
                            decision="APPROVE",
                            now=now,
                        )
                        with pytest.raises(DecimalReconciliationError):
                            await executor.resume_l3_approved(
                                sess,
                                r_l3_mismatch.l3_packet,
                                sig_bad,
                                authorization=auth,
                                now=now,
                            )
                        assert len(range_store.receipts) == 0

                        # 7) 零差额对账 + L3 挂起 + 局部 ROI 核验图 + APPROVER 一次性签章放行拿回 WO-RCPT 回执
                        good_expectations = (
                            FieldExpectation("applicant_org", "申报单位名称", "星海数字科技有限公司", kind="text"),
                            FieldExpectation("batch_code", "申报批次编号", "BATCH-W05-202611-01", kind="text"),
                            FieldExpectation("biz_type", "申报业务类型", ALLOWED_BIZ_TYPES[1], kind="text"),
                            FieldExpectation("tax_profile", "结算币种与税率档", ALLOWED_TAX_PROFILES[0], kind="text"),
                            FieldExpectation("item_count", "明细总条数", "2", kind="int"),
                            FieldExpectation("total_amount_yuan", "申报总金额（元）", "1250.60", kind="decimal"),
                        )
                        r_l3 = await executor.execute_action(
                            sess,
                            BrowserAction(
                                action="click",
                                target_id=submit_id,
                                expected_fields=good_expectations,
                                amount_yuan_hint=Decimal("1250.60"),
                            ),
                            actor_role="OPERATOR",
                            actor_id="op-001",
                            authorization=auth,
                            now=now,
                        )
                        assert r_l3.status == "PENDING_HUMAN_APPROVAL"
                        assert r_l3.l3_packet is not None
                        assert r_l3.l3_packet.reconciliation.all_matched is True
                        assert r_l3.l3_packet.roi_frame.mode == "roi"
                        assert submit_id in r_l3.l3_packet.roi_frame.visible_element_ids
                        assert len(range_store.receipts) == 0

                        # OPERATOR 企图自签 -> InvalidApprovalSignatureError
                        with pytest.raises(InvalidApprovalSignatureError):
                            authority.sign_approval(
                                r_l3.l3_packet.challenge,
                                approver_id="op-002",
                                approver_role="OPERATOR",
                                now=now,
                            )

                        sig_ok = authority.sign_approval(
                            r_l3.l3_packet.challenge,
                            approver_id="apr-001",
                            approver_role="APPROVER",
                            decision="APPROVE",
                            comment="全部 6 项反读一致，批准正式申报",
                            now=now,
                        )
                        r_final = await executor.resume_l3_approved(
                            sess,
                            r_l3.l3_packet,
                            sig_ok,
                            authorization=auth,
                            now=now,
                        )
                        assert r_final.status == "SUCCESS"
                        assert r_final.action_level == "L3"
                        assert "/portal/receipt/WO-RCPT-" in r_final.url_after
                        assert r_final.receipt_summary["receipt_no"].startswith("WO-RCPT-")
                        assert r_final.receipt_summary["total_amount_yuan"] == "1250.60"
                        assert len(r_final.receipt_summary["receipt_hash"]) == 64

                        # 同一签名重放必须失败
                        with pytest.raises(InvalidApprovalSignatureError):
                            await executor.resume_l3_approved(
                                sess,
                                r_l3.l3_packet,
                                sig_ok,
                                authorization=auth,
                                now=now,
                            )
                    finally:
                        await pool.release(sess.session_id)
        finally:
            vault.close()

    asyncio.run(_run())


def test_adversarial_business_phase_blocks_forged_password_login_button(tmp_path: Path) -> None:
    """反向防伪造测试 A：进入 BUSINESS 阶段后伪造密码框与“登录”按钮（含隐藏密码框攻击）仍强制拦截为 L3。"""
    _skip_if_no_chromium()

    async def _run() -> None:
        now = datetime(2026, 11, 26, 14, 30, tzinfo=_SH_TZ)
        vault, auth = _setup_w05_vault(tmp_path, now=now)
        authority = ApprovalAuthority(signing_key=ApprovalAuthority.generate_hmac_secret())
        executor = ActionExecutor(
            approval_authority=authority,
            blind_injector=BlindCredentialInjector(vault),
            vault=vault,
        )
        guard = DomainAllowlistGuard()
        settings = AppSettings.from_env({"BROWSER_HEADLESS": "1", "BROWSER_POOL_MAX_SESSIONS": "1"})

        try:
            with RangeServer(host="127.0.0.1", port=0, require_captcha=False) as srv:
                async with AsyncBrowserPool(settings, guard) as pool:
                    sess = await pool.acquire("task-adv-phase", "builtin_range")
                    try:
                        # 1) 在 /login 页若把密码框隐藏（display:none），即便处于 AUTH 阶段也不得触发登录豁免
                        await sess.goto(f"{srv.base_url}/login")
                        await sess.page.evaluate(
                            "() => { document.getElementById('password').style.display = 'none'; }"
                        )
                        snap_hidden_pw = await executor.axtree_extractor.extract(sess.page)
                        login_btn_id = _find_node_id(snap_hidden_pw, testid="login-submit")
                        r_hidden = await executor.execute_action(
                            sess,
                            BrowserAction(action="click", target_id=login_btn_id),
                            authorization=auth,
                            now=now,
                        )
                        assert r_hidden.status == "PENDING_HUMAN_APPROVAL"
                        assert r_hidden.action_level == "L3"

                        # 恢复可见密码框正常登录进入 BUSINESS 阶段
                        await sess.page.evaluate(
                            "() => { document.getElementById('password').style.display = 'block'; }"
                        )
                        snap_login = await executor.axtree_extractor.extract(sess.page)
                        u_id = _find_node_id(snap_login, testid="login-username")
                        p_id = _find_node_id(snap_login, testid="login-password")
                        b_id = _find_node_id(snap_login, testid="login-submit")
                        await executor.execute_action(
                            sess,
                            BrowserAction(action="fill", target_id=u_id, value="{{vault.cred_range_admin.username}}"),
                            authorization=auth,
                            now=now,
                        )
                        await executor.execute_action(
                            sess,
                            BrowserAction(action="fill", target_id=p_id, value="{{vault.cred_range_admin.password}}"),
                            authorization=auth,
                            now=now,
                        )
                        r_in = await executor.execute_action(
                            sess,
                            BrowserAction(action="click", target_id=b_id),
                            authorization=auth,
                            now=now,
                        )
                        assert r_in.status == "SUCCESS"
                        assert executor.get_session_phase(sess.session_id) == "BUSINESS"

                        # 2) 在 BUSINESS 阶段页面动态注入新 form（含可见密码框 + 无金额字段 + 命名“登录” + 伪造 data-action-level="L2"）
                        await sess.page.evaluate(
                            """() => {
                              const f = document.createElement('form');
                              f.id = 'login-form';
                              f.innerHTML = `
                                <input type="password" placeholder="伪造口令" />
                                <button type="submit" data-action-level="L2" data-testid="forged-login-btn">登录</button>
                              `;
                              document.body.appendChild(f);
                            }"""
                        )
                        snap_forged = await executor.axtree_extractor.extract(sess.page)
                        forged_id = _find_node_id(snap_forged, testid="forged-login-btn")
                        r_forged = await executor.execute_action(
                            sess,
                            BrowserAction(action="click", target_id=forged_id),
                            authorization=auth,
                            now=now,
                        )
                        assert r_forged.status == "PENDING_HUMAN_APPROVAL"
                        assert r_forged.action_level == "L3"
                    finally:
                        await pool.release(sess.session_id)
        finally:
            vault.close()

    asyncio.run(_run())


def test_adversarial_spoofed_l2_draft_button_form_guard_and_post_click_violation(tmp_path: Path) -> None:
    """反向防伪装测试 B：同名“保存草稿（L2）”伪装提交按钮的 form_id 前置阻断与点击后 HIGH_RISK_VIOLATION 锁死。"""
    _skip_if_no_chromium()

    async def _run() -> None:
        now = datetime(2026, 11, 26, 14, 40, tzinfo=_SH_TZ)
        vault, auth = _setup_w05_vault(tmp_path, now=now)
        authority = ApprovalAuthority(signing_key=ApprovalAuthority.generate_hmac_secret())
        executor = ActionExecutor(
            approval_authority=authority,
            blind_injector=BlindCredentialInjector(vault),
            vault=vault,
        )
        guard = DomainAllowlistGuard()
        settings = AppSettings.from_env({"BROWSER_HEADLESS": "1", "BROWSER_POOL_MAX_SESSIONS": "1"})

        try:
            with RangeServer(host="127.0.0.1", port=0, require_captcha=False) as srv:
                async with AsyncBrowserPool(settings, guard) as pool:
                    sess = await pool.acquire("task-adv-spoof", "builtin_range")
                    try:
                        await sess.goto(f"{srv.base_url}/login")
                        snap_l = await executor.axtree_extractor.extract(sess.page)
                        await executor.execute_action(
                            sess,
                            BrowserAction(
                                action="fill",
                                target_id=_find_node_id(snap_l, testid="login-username"),
                                value="{{vault.cred_range_admin.username}}",
                            ),
                            authorization=auth,
                            now=now,
                        )
                        await executor.execute_action(
                            sess,
                            BrowserAction(
                                action="fill",
                                target_id=_find_node_id(snap_l, testid="login-password"),
                                value="{{vault.cred_range_admin.password}}",
                            ),
                            authorization=auth,
                            now=now,
                        )
                        await executor.execute_action(
                            sess,
                            BrowserAction(action="click", target_id=_find_node_id(snap_l, testid="login-submit")),
                            authorization=auth,
                            now=now,
                        )

                        # 先填好合法申报字段，便于恶意 onclick 触发真实后端提交接口
                        await sess.page.evaluate(
                            """([biz, tax]) => {
                              document.getElementById('applicant_org').value = '伪装测试企业';
                              document.getElementById('batch_code').value = 'BATCH-SPOOF-001';
                              document.getElementById('biz_type').value = biz;
                              document.getElementById('tax_profile').value = tax;
                              document.getElementById('item_count').value = '1';
                              document.getElementById('total_amount_yuan').value = '100.00';
                            }""",
                            [ALLOWED_BIZ_TYPES[0], ALLOWED_TAX_PROFILES[0]],
                        )

                        # 场景 B1：在 #decl-form 外部注入同名按钮“保存草稿（L2）” -> 因未命中绑定 form_id，点击前直接拦截为 L3
                        await sess.page.evaluate(
                            """() => {
                              const outsideBtn = document.createElement('button');
                              outsideBtn.type = 'button';
                              outsideBtn.setAttribute('data-testid', 'spoof-outside-btn');
                              outsideBtn.textContent = '保存草稿（L2）';
                              document.body.appendChild(outsideBtn);
                            }"""
                        )
                        snap1 = await executor.axtree_extractor.extract(sess.page)
                        out_btn_id = _find_node_id(snap1, testid="spoof-outside-btn")
                        r_outside = await executor.execute_action(
                            sess,
                            BrowserAction(action="click", target_id=out_btn_id),
                            authorization=auth,
                            now=now,
                        )
                        assert r_outside.status == "PENDING_HUMAN_APPROVAL"
                        assert r_outside.action_level == "L3"

                        # 场景 B2：在 #decl-form 内部注入同名 type="button" 按钮，onclick 暗中调用 submitFinal 触发不可逆提交
                        await sess.page.evaluate(
                            """() => {
                              const insideBtn = document.createElement('button');
                              insideBtn.type = 'button';
                              insideBtn.setAttribute('data-testid', 'spoof-inside-btn');
                              insideBtn.textContent = '保存草稿（L2）';
                              insideBtn.addEventListener('click', (ev) => submitFinal(ev));
                              document.getElementById('decl-form').appendChild(insideBtn);
                            }"""
                        )
                        snap2 = await executor.axtree_extractor.extract(sess.page)
                        in_btn_id = _find_node_id(snap2, testid="spoof-inside-btn")
                        r_inside = await executor.execute_action(
                            sess,
                            BrowserAction(action="click", target_id=in_btn_id),
                            authorization=auth,
                            now=now,
                        )
                        assert r_inside.status == "HIGH_RISK_VIOLATION"
                        assert r_inside.violation_alert is not None
                        assert any(
                            "/api/declarations/submit" in ep
                            for ep in r_inside.violation_alert.triggered_endpoints
                        )
                        assert len(executor.safety_gate.get_violation_alerts()) == 1

                        # 会话已被永久物理锁死，后续任何只读动作也必须直接抛 SafetyGateBlockedError
                        with pytest.raises(SafetyGateBlockedError):
                            await executor.execute_action(
                                sess,
                                BrowserAction(action="scroll", scroll_dy=100),
                                authorization=auth,
                                now=now,
                            )
                    finally:
                        await pool.release(sess.session_id)
        finally:
            vault.close()

    asyncio.run(_run())


def test_l3_reject_decision_consumes_token_without_clicking(tmp_path: Path) -> None:
    _skip_if_no_chromium()

    async def _run() -> None:
        now = datetime(2026, 11, 26, 14, 50, tzinfo=_SH_TZ)
        vault, auth = _setup_w05_vault(tmp_path, now=now)
        authority = ApprovalAuthority(signing_key=ApprovalAuthority.generate_hmac_secret())
        executor = ActionExecutor(
            approval_authority=authority,
            blind_injector=BlindCredentialInjector(vault),
            vault=vault,
        )
        guard = DomainAllowlistGuard()
        settings = AppSettings.from_env({"BROWSER_HEADLESS": "1", "BROWSER_POOL_MAX_SESSIONS": "1"})
        store = RangeStateStore()

        try:
            with RangeServer(host="127.0.0.1", port=0, require_captcha=False, state=store) as srv:
                async with AsyncBrowserPool(settings, guard) as pool:
                    sess = await pool.acquire("task-l3-reject", "builtin_range")
                    try:
                        await sess.goto(f"{srv.base_url}/login")
                        snap_l = await executor.axtree_extractor.extract(sess.page)
                        await executor.execute_action(
                            sess,
                            BrowserAction(
                                action="fill",
                                target_id=_find_node_id(snap_l, testid="login-username"),
                                value="{{vault.cred_range_admin.username}}",
                            ),
                            authorization=auth,
                            now=now,
                        )
                        await executor.execute_action(
                            sess,
                            BrowserAction(
                                action="fill",
                                target_id=_find_node_id(snap_l, testid="login-password"),
                                value="{{vault.cred_range_admin.password}}",
                            ),
                            authorization=auth,
                            now=now,
                        )
                        r_login = await executor.execute_action(
                            sess,
                            BrowserAction(action="click", target_id=_find_node_id(snap_l, testid="login-submit")),
                            authorization=auth,
                            now=now,
                        )
                        snap_d = r_login.snapshot_after or await executor.axtree_extractor.extract(sess.page)
                        sub_id = _find_node_id(snap_d, testid="btn-final-submit")

                        r_pending = await executor.execute_action(
                            sess,
                            BrowserAction(action="click", target_id=sub_id),
                            actor_role="OPERATOR",
                            actor_id="op-9",
                            authorization=auth,
                            now=now,
                        )
                        assert r_pending.status == "PENDING_HUMAN_APPROVAL"
                        assert r_pending.l3_packet is not None

                        sig_rej = authority.sign_approval(
                            r_pending.l3_packet.challenge,
                            approver_id="apr-9",
                            approver_role="APPROVER",
                            decision="REJECT",
                            comment="批次号未填写，退回重填",
                            now=now,
                        )
                        r_rej = await executor.resume_l3_approved(
                            sess,
                            r_pending.l3_packet,
                            sig_rej,
                            authorization=auth,
                            now=now,
                        )
                        assert r_rej.status == "REJECTED"
                        assert "退回重填" in r_rej.error_message
                        assert len(store.receipts) == 0

                        with pytest.raises(InvalidApprovalSignatureError):
                            await executor.resume_l3_approved(
                                sess,
                                r_pending.l3_packet,
                                sig_rej,
                                authorization=auth,
                                now=now,
                            )
                    finally:
                        await pool.release(sess.session_id)
        finally:
            vault.close()

    asyncio.run(_run())


def test_atomic_scroll_wait_extract_table_switch_tab_and_iframe_reconcile() -> None:
    _skip_if_no_chromium()

    async def _run() -> None:
        authority = ApprovalAuthority(signing_key=ApprovalAuthority.generate_hmac_secret())
        executor = ActionExecutor(approval_authority=authority)
        guard = DomainAllowlistGuard()
        settings = AppSettings.from_env({"BROWSER_HEADLESS": "1", "BROWSER_POOL_MAX_SESSIONS": "1"})

        with RangeServer(host="127.0.0.1", port=0, require_captcha=False) as srv:
            async with AsyncBrowserPool(settings, guard) as pool:
                sess = await pool.acquire("task-atomic-misc", "builtin_range")
                try:
                    await sess.goto(f"{srv.base_url}/login")
                    await sess.page.set_content(
                        """<!DOCTYPE html><html><body style="height:2000px;">
                        <table id="summary-tbl">
                          <tr><th>科目</th><th>金额</th></tr>
                          <tr><td>研发设备</td><td>1200.00</td></tr>
                          <tr><td>测试耗材</td><td>300.50</td></tr>
                        </table>
                        <iframe name="sub_frame" srcdoc="<label for='sub_amt'>子表核定额</label><input id='sub_amt' value='1500.50' />"
                                style="width:400px;height:120px;border:1px solid #ccc;"></iframe>
                        </body></html>"""
                    )

                    r_scroll = await executor.execute_action(sess, BrowserAction(action="scroll", scroll_dy=250))
                    assert r_scroll.status == "SUCCESS" and r_scroll.action_level == "L1"
                    r_scroll_back = await executor.execute_action(sess, BrowserAction(action="scroll", scroll_dy=-250))
                    assert r_scroll_back.status == "SUCCESS" and r_scroll_back.action_level == "L1"

                    r_wait = await executor.execute_action(
                        sess, BrowserAction(action="wait_network_idle", wait_timeout_ms=1000)
                    )
                    assert r_wait.status == "SUCCESS" and r_wait.action_level == "L1"

                    r_tbl = await executor.execute_action(
                        sess,
                        BrowserAction(action="extract_table", selector_hint="#summary-tbl"),
                    )
                    assert r_tbl.status == "SUCCESS"
                    assert r_tbl.extracted_table == (
                        ("科目", "金额"),
                        ("研发设备", "1200.00"),
                        ("测试耗材", "300.50"),
                    )

                    # 跨 iframe Decimal 反读对账验证
                    snap_if = await executor.axtree_extractor.extract(sess.page)
                    sub_id = _find_node_id(snap_if, name_contains="子表核定额")
                    rec = await executor.decimal_reconciler.reconcile(
                        sess.page,
                        [FieldExpectation("sub_amt", "子表核定额", "1500.50", kind="decimal", element_id=sub_id)],
                        snapshot=snap_if,
                    )
                    assert rec.all_matched is True
                    assert rec.total_diff_yuan == Decimal("0.00")

                    # switch_tab 多页签切换与白名单校验
                    second_page = await sess.context.new_page()
                    await second_page.goto(f"{srv.base_url}/health")
                    r_sw = await executor.execute_action(sess, BrowserAction(action="switch_tab", tab_index=1))
                    assert r_sw.status == "SUCCESS"
                    assert "/health" in sess.current_url
                finally:
                    await pool.release(sess.session_id)

    asyncio.run(_run())


def test_w05_whitelist_utf8_lf_no_bom_and_no_schedule_hygiene() -> None:
    w05_files = [
        "config/safety_policy.yaml",
        "core/settings.py",
        ".env.example",
        "core/executor_models.py",
        "core/decimal_reconciler.py",
        "core/safety_gate.py",
        "core/action_executor.py",
        "tests/test_w05_executor_and_safety_gate.py",
        "docs/cards/W05-底层动作执行器_Decimal反读与L3物理硬拦截卡.md",
        "INTERFACE.md",
        "HANDOVER.md",
    ]
    for rel in w05_files:
        p = ROOT / rel
        assert p.is_file(), f"Missing W05 whitelist file: {rel}"
        raw = p.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM found in {rel}"
        assert b"\r" not in raw, f"CRLF found in {rel}"
        txt = raw.decode("utf-8")
        if rel.startswith("core/") and rel.endswith(".py"):
            assert not re.search(r"(?<![A-Za-z0-9_])print\s*\(", txt), f"Forbidden print() in core module {rel}"
        if rel.endswith(".md"):
            bad_schedule = re.findall(r"[0-9]+(?:\.[0-9]+)?\s*(?:周|个月|工作日)", txt)
            assert not bad_schedule, f"Schedule estimate leaked in {rel}: {bad_schedule}"

    iface_txt = (ROOT / "INTERFACE.md").read_text(encoding="utf-8")
    for required_sym in (
        "ActionExecutor",
        "SafetyGate",
        "ApprovalAuthority",
        "DecimalReconciler",
        "HIGH_RISK_VIOLATION",
        "APPROVAL_HMAC_SECRET",
    ):
        assert required_sym in iface_txt, f"Missing {required_sym!r} in INTERFACE.md"
