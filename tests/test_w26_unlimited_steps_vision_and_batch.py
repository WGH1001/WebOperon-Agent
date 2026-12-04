# -*- coding: utf-8 -*-
"""W26 · 解除单任务步数/看图与批量上限（支持全项 0=不设限）全面验收测试。"""
from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import datetime, timezone
from decimal import Decimal
import io
from pathlib import Path
from typing import Any, Callable
import zipfile

from fastapi.testclient import TestClient
from PIL import Image
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.batch_manager import to_batch_job_summary
from backend.models import (
    BatchResumeRequest,
    TenantModelConfigUpdateRequest,
    UserModelConfigUpdateRequest,
)
from backend.task_manager import resolve_effective_model_snapshot
from core.attachment_parser import (
    MAX_TABLE_ROWS,
    AttachmentParseError,
    parse_tabular_rows_for_batch,
)
from core.browser_pool import AsyncBrowserPool
from core.llm_gateway import LLMGateway, TenantLLMContext
from core.perception_models import VLMTriggerDecision
from core.planner_models import AgentRunState
from core.safety_gate import ApprovalAuthority
from core.credential_vault import CredentialVault
from core.settings import AppSettings
from core.task_planner import AgentOrchestrator
from core.tier_controller import TierCircuitBreaker, TierPolicyStore
from scripts import seed_dev_accounts


def _make_settings(tmp_path: Path, **extra_env: str) -> AppSettings:
    env = {
        "MODEL_ENV": "demo",
        "SILICONFLOW_API_KEY": "sf_platform_secret_key_w26_test",
        "PRIVATE_API_KEY": "priv_platform_secret_key_w26_test",
        "BROWSER_POOL_MAX_SESSIONS": "2",
        "BROWSER_HEADLESS": "1",
        "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
        "AUDIT_DB_PATH": str(tmp_path / "audit" / "audit.db"),
        "VAULT_DB_PATH": str(tmp_path / "vault" / "vault.db"),
        "BACKEND_DB_PATH": str(tmp_path / "backend" / "backend.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
        "SUSPENDED_TASK_MAX_HOLD_SEC": "60",
        "BATCH_MAX_CONCURRENCY": "1",
        "BATCH_ROW_MAX_RETRIES": "1",
        "BATCH_PARKED_TTL_SEC": "3600",
        **extra_env,
    }
    return AppSettings.from_env(env)


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _portal_run(client: TestClient, fn: Callable[[], Any]) -> Any:
    assert client.portal is not None
    return client.portal.call(fn)


class _StubPage:
    def __init__(self, url: str = "http://127.0.0.1:18900/declare") -> None:
        self.url = url

    async def screenshot(self, **_kwargs: Any) -> bytes:
        im = Image.new("RGB", (64, 48), (240, 240, 240))
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        return buf.getvalue()

    async def evaluate(self, _script: str, _arg: Any = None) -> dict[str, Any]:
        return {"found": False, "value": "", "blocked_secret": False}


class _StubSession:
    def __init__(self, task_id: str, profile_id: str) -> None:
        self.session_id = f"sess_{task_id}"
        self.task_id = task_id
        self.profile_id = profile_id
        self.current_url = "http://127.0.0.1:18900/declare"
        self.page = _StubPage(self.current_url)
        self._alive = True

    def is_alive(self) -> bool:
        return self._alive

    def touch(self) -> None:
        pass

    async def goto(self, url: str) -> None:
        self.current_url = url
        self.page.url = url


class _StubPool(AsyncBrowserPool):
    def __init__(self, settings: AppSettings, allowlist_guard: Any) -> None:
        super().__init__(settings, allowlist_guard)
        self.active_sessions: dict[str, _StubSession] = {}

    async def acquire(self, task_id: str, profile_id: str) -> Any:
        self.allowlist_guard.get_profile(profile_id)
        sess = _StubSession(task_id, profile_id)
        self.active_sessions[sess.session_id] = sess
        return sess

    async def release(self, session_id: str) -> None:
        sess = self.active_sessions.pop(session_id, None)
        if sess is not None:
            sess._alive = False

    def pool_status(self) -> dict[str, Any]:
        return {
            "max_sessions": self.settings.browser_pool_max_sessions,
            "active_sessions": len(self.active_sessions),
        }


def _make_run_state(
    *,
    task_id: str,
    tier: str,
    instruction: str,
    total_cost_rmb: Decimal,
    tenant_id: str = "tenant_a",
) -> AgentRunState:
    return AgentRunState(
        task_id=task_id,
        tenant_id=tenant_id,
        instruction=instruction,
        credential_id=None,
        attachment_paths=(),
        attachments=(),
        plan=None,
        expected_fields=(),
        tier=tier,  # type: ignore[arg-type]
        status="COMPLETED",
        steps_used=2,
        consecutive_heals=0,
        vision_calls_used=0,
        total_prompt_tokens=100,
        total_completion_tokens=40,
        total_cost_rmb=total_cost_rmb,
        tenant_cost_status="UNKNOWN",
        model_source="CATALOG",
        receipt_summary={"step": "done"},
    )


def _make_xlsx_bytes(headers: list[str], rows: list[list[str]]) -> bytes:
    sheet_rows: list[str] = []
    hdr_cells = "".join(
        f'<c r="{chr(ord("A") + ci)}1" t="inlineStr"><is><t>{h}</t></is></c>'
        for ci, h in enumerate(headers)
    )
    sheet_rows.append(f'<row r="1">{hdr_cells}</row>')
    for ri, row in enumerate(rows, start=2):
        cells = "".join(
            f'<c r="{chr(ord("A") + ci)}{ri}" t="inlineStr"><is><t>{val}</t></is></c>'
            for ci, val in enumerate(row)
        )
        sheet_rows.append(f'<row r="{ri}">{cells}</row>')
    worksheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"<sheetData>{''.join(sheet_rows)}</sheetData></worksheet>"
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/worksheets/sheet1.xml", worksheet_xml)
    return buf.getvalue()


def test_w26_01_tier_breaker_zero_unlimited_and_positive_limits(tmp_path: Path) -> None:
    """步数/看图设为 0 时绝不熔断；设正数时精准按正数触发 STEP_LIMIT / VISION_LIMIT，并去除 min() 截断。"""
    yaml_path = tmp_path / "tier_zero.yaml"
    yaml_path.write_text(
        """
tiers:
  fast:
    description: "zero-ok"
    max_steps: 0
    max_vision_calls: 0
    max_consecutive_heals: 2
    max_total_tokens: 0
    max_cost_rmb: "0.0000"
    step_timeout_sec: 15
    stagnation_threshold: 2
    allow_proactive_vision: false
    vision_mode: "roi_only"
  balanced:
    description: "pos"
    max_steps: 5
    max_vision_calls: 3
    max_consecutive_heals: 2
    max_total_tokens: 1000
    max_cost_rmb: "0.5000"
    step_timeout_sec: 15
    stagnation_threshold: 2
    allow_proactive_vision: false
    vision_mode: "roi_first"
  precision:
    description: "prec"
    max_steps: 50
    max_vision_calls: 15
    max_consecutive_heals: 4
    max_total_tokens: 600000
    max_cost_rmb: "1.0000"
    step_timeout_sec: 20
    stagnation_threshold: 1
    allow_proactive_vision: true
    vision_mode: "full_and_roi"
""".strip()
        + "\n",
        encoding="utf-8",
    )
    store = TierPolicyStore(yaml_path)
    zero_spec = store.get_spec("fast")
    assert zero_spec.max_steps == 0
    assert zero_spec.max_vision_calls == 0

    cb_zero = TierCircuitBreaker(zero_spec)
    cb_zero.steps_used = 9_999
    cb_zero.vision_calls_used = 888
    assert cb_zero.check_before_step().broken is False
    allowed_z, dec_z = cb_zero.check_vision_allowed(
        VLMTriggerDecision(
            should_trigger=True,
            reasons=("SEMANTIC_VACUUM",),
            focus_element_ids=(1,),
            prefer_roi=True,
        )
    )
    assert allowed_z is True and dec_z.broken is False

    # Negative steps must still be rejected
    bad_yaml = tmp_path / "tier_neg.yaml"
    bad_yaml.write_text(yaml_path.read_text(encoding="utf-8").replace("max_steps: 0", "max_steps: -1"), encoding="utf-8")
    with pytest.raises(ValueError):
        TierPolicyStore(bad_yaml)

    # Positive thresholds enforce exact breaks
    pos_spec = store.get_spec("balanced")
    cb_pos = TierCircuitBreaker(pos_spec)
    cb_pos.steps_used = 4
    assert cb_pos.check_before_step().broken is False
    cb_pos.steps_used = 5
    d_step = cb_pos.check_before_step()
    assert d_step.broken is True and d_step.reason == "STEP_LIMIT"

    cb_pos.steps_used = 0
    cb_pos.vision_calls_used = 2
    assert (
        cb_pos.check_vision_allowed(
            VLMTriggerDecision(should_trigger=True, reasons=("SEMANTIC_VACUUM",), focus_element_ids=(1,), prefer_roi=True)
        )[0]
        is True
    )
    cb_pos.vision_calls_used = 3
    allow_p, d_vis = cb_pos.check_vision_allowed(
        VLMTriggerDecision(should_trigger=True, reasons=("SEMANTIC_VACUUM",), focus_element_ids=(1,), prefer_roi=True)
    )
    assert allow_p is False and d_vis.broken is True and d_vis.reason == "VISION_LIMIT"

    # Gateway & Orchestrator adopt explicit 0 and >base overrides directly without min()
    cfg = _make_settings(tmp_path)
    gw = LLMGateway(cfg)
    base_store = TierPolicyStore(cfg.tier_budgets_path)
    eff_desc = gw.describe_effective_tenant_config(
        TenantLLMContext(tenant_id="t1", enabled=True, config_source="TENANT_CUSTOM"),
        tier_policy_store=base_store,
        default_tier_override="fast",
        budget_overrides={
            "default_max_steps": 500,
            "default_max_vision_calls": 100,
            "default_max_total_tokens": 0,
            "default_max_cost_rmb": Decimal("0.0000"),
        },
    )
    assert eff_desc["default_max_steps"] == 500
    assert eff_desc["default_max_vision_calls"] == 100
    assert eff_desc["default_max_total_tokens"] == 0
    assert eff_desc["default_max_cost_rmb"] == "0.0000"

    class _MinExec:
        som_renderer = object()

    orch = AgentOrchestrator(
        llm_gateway=gw,
        action_executor=_MinExec(),  # type: ignore[arg-type]
        som_renderer=object(),  # type: ignore[arg-type]
        tier_policy_store=base_store,
    )
    state = _make_run_state(task_id="task_w26_spec", tier="fast", instruction="test", total_cost_rmb=Decimal("0"))
    spec_500 = orch._resolve_effective_tier_spec(
        state,
        budget_overrides={"default_max_steps": 500, "default_max_vision_calls": 100},
    )
    assert spec_500.max_steps == 500
    assert spec_500.max_vision_calls == 100
    spec_zero = orch._resolve_effective_tier_spec(
        state,
        budget_overrides={"default_max_steps": 0, "default_max_vision_calls": 0},
    )
    assert spec_zero.max_steps == 0
    assert spec_zero.max_vision_calls == 0


def test_w26_02_model_config_boundaries_user_override_and_admin_unrestricted(tmp_path: Path) -> None:
    """请求模型校验、移除档位默认 422 拦截、USER 正数覆盖租户 0、ADMIN 不受限。"""
    for cls in (TenantModelConfigUpdateRequest, UserModelConfigUpdateRequest):
        req0 = cls(default_max_steps=0, default_max_vision_calls=0)
        assert req0.default_max_steps == 0
        assert req0.default_max_vision_calls == 0
        req_cap = cls(default_max_steps=10000, default_max_vision_calls=5000)
        assert req_cap.default_max_steps == 10000
        assert req_cap.default_max_vision_calls == 5000
        for bad_steps in (-1, 10001, True, 12.5):
            with pytest.raises(ValueError):
                cls(default_max_steps=bad_steps)  # type: ignore[arg-type]
        for bad_vis in (-1, 5001, False, 3.5):
            with pytest.raises(ValueError):
                cls(default_max_vision_calls=bad_vis)  # type: ignore[arg-type]

    cfg = _make_settings(tmp_path)
    app = create_backend_app(
        settings=cfg,
        jwt_secret="W26_Jwt_Secret_Key_32_Bytes_Minimum!!",
        approval_hmac_secret="W26_Hmac_Secret_Key_32_Bytes_Minimum!",
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant("tenant_a")
    ctx.auth_store.create_user(tenant_id="tenant_a", username="admin1", password="Pass_admin1_2026!", role="ADMIN")
    ctx.auth_store.create_user(tenant_id="tenant_a", username="op1", password="Pass_op1_2026!", role="USER")

    with TestClient(app) as client:
        tok_admin = _login(client, "tenant_a", "admin1", "Pass_admin1_2026!")
        tok_op = _login(client, "tenant_a", "op1", "Pass_op1_2026!")

        # Previously blocked with 422 under fast tier (25/2); now accepted cleanly
        r_high = client.put(
            "/api/v1/tenant/model-config",
            headers=_hdr(tok_admin),
            json={"default_tier": "fast", "default_max_steps": 500, "default_max_vision_calls": 100},
        )
        assert r_high.status_code == 200, r_high.text
        assert r_high.json()["effective"]["default_max_steps"] == 500
        assert r_high.json()["effective"]["default_max_vision_calls"] == 100

        # Tenant sets all 4 limits to 0 (unlimited)
        r_unlim = client.put(
            "/api/v1/tenant/model-config",
            headers=_hdr(tok_admin),
            json={
                "default_tier": "fast",
                "default_max_steps": 0,
                "default_max_vision_calls": 0,
                "default_max_total_tokens": 0,
                "default_max_cost_rmb": "0.0000",
            },
        )
        assert r_unlim.status_code == 200, r_unlim.text
        eff_t = r_unlim.json()["effective"]
        assert eff_t["default_max_steps"] == 0
        assert eff_t["default_max_vision_calls"] == 0
        assert eff_t["default_max_total_tokens"] == 0
        assert eff_t["default_max_cost_rmb"] == "0.0000"

        # Normal USER sets positive budgets overriding Tenant 0
        r_user_pos = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_op),
            json={
                "default_max_steps": 120,
                "default_max_vision_calls": 18,
                "default_max_total_tokens": 250000,
                "default_max_cost_rmb": "1.2500",
            },
        )
        assert r_user_pos.status_code == 200, r_user_pos.text
        eff_u = r_user_pos.json()["effective"]
        assert eff_u["default_max_steps"] == 120
        assert eff_u["default_max_vision_calls"] == 18
        assert eff_u["default_max_total_tokens"] == 250000
        assert eff_u["default_max_cost_rmb"] == "1.2500"

        # Tenant tightens Token/Cost ceilings: USER stays Plan-A clamped for Token/Cost,
        # NOT clamped on steps/vision; ADMIN remains unrestricted across all four
        client.put(
            "/api/v1/tenant/model-config",
            headers=_hdr(tok_admin),
            json={
                "default_tier": "fast",
                "default_max_steps": 10,
                "default_max_vision_calls": 1,
                "default_max_total_tokens": 100000,
                "default_max_cost_rmb": "0.5000",
            },
        )
        op_id = next(u.user_id for u in ctx.auth_store.list_users("tenant_a") if u.username == "op1")
        admin_id = next(u.user_id for u in ctx.auth_store.list_users("tenant_a") if u.username == "admin1")

        _, _, op_ov, _ = resolve_effective_model_snapshot(
            ctx.auth_store,
            tenant_id="tenant_a",
            default_tier="balanced",
            user_id=op_id,
        )
        assert op_ov["default_max_steps"] == 120
        assert op_ov["default_max_vision_calls"] == 18
        assert op_ov["default_max_total_tokens"] == 100000
        assert op_ov["default_max_cost_rmb"] == Decimal("0.5000")

        r_admin_self = client.put(
            "/api/v1/user/model-config",
            headers=_hdr(tok_admin),
            json={
                "default_max_steps": 0,
                "default_max_vision_calls": 0,
                "default_max_total_tokens": 0,
                "default_max_cost_rmb": "0.0000",
            },
        )
        assert r_admin_self.status_code == 200, r_admin_self.text
        _, _, adm_ov, _ = resolve_effective_model_snapshot(
            ctx.auth_store,
            tenant_id="tenant_a",
            default_tier="balanced",
            user_id=admin_id,
        )
        assert adm_ov["default_max_steps"] == 0
        assert adm_ov["default_max_vision_calls"] == 0
        assert adm_ov["default_max_total_tokens"] == 0
        assert adm_ov["default_max_cost_rmb"] == Decimal("0.0000")


def test_w26_03_seed_dev_accounts_unlimited_default_and_never_overwrites(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """种子仅在 tenant_a 无模型配置时写四项 0 + model_source=None；已有配置或 --reset 绝不覆盖。"""
    signing_key = ApprovalAuthority.generate_hmac_secret()
    demo_pw = f"DemoSeed-{ApprovalAuthority.generate_hmac_secret()[:8]}"
    for key, val in (
        ("MODEL_ENV", "demo"),
        ("AUDIT_FRAMES_DIR", str(tmp_path / "audit_frames")),
        ("AUDIT_DB_PATH", str(tmp_path / "audit" / "audit.db")),
        ("BACKEND_DB_PATH", str(tmp_path / "backend" / "backend.db")),
        ("VAULT_DB_PATH", str(tmp_path / "vault" / "vault.db")),
        ("UPLOAD_DIR", str(tmp_path / "uploads")),
        ("DISTILLED_SCRIPTS_DIR", str(tmp_path / "scripts")),
        ("JWT_SECRET_KEY", signing_key),
        ("VAULT_MASTER_KEY", CredentialVault.generate_master_key()),
        ("APPROVAL_HMAC_SECRET", ApprovalAuthority.generate_hmac_secret()),
        ("DEMO_LOGIN_ENABLED", "1"),
        ("DEMO_LOGIN_TENANT_ID", "tenant_a"),
        ("DEMO_LOGIN_PASSWORD", demo_pw),
    ):
        monkeypatch.setenv(key, val)

    assert seed_dev_accounts.main([]) == 0
    store = AuthStore(db_path=tmp_path / "backend" / "backend.db", jwt_secret=signing_key)
    seeded = store.get_tenant_model_config("tenant_a")
    assert seeded is not None
    assert seeded.enabled is True
    assert seeded.model_source is None
    assert seeded.default_max_steps == 0
    assert seeded.default_max_vision_calls == 0
    assert seeded.default_max_total_tokens == 0
    assert seeded.default_max_cost_rmb == "0.0000"

    # Simulate admin customization -> repeated runs & --reset must preserve admin config
    store.upsert_tenant_model_config(
        tenant_id="tenant_a",
        enabled=True,
        preferred_channel_env="prod",
        model_source="BYOK",
        custom_base_url="https://custom.example.com/v1",
        text_model="custom-text",
        vision_model="custom-vision",
        default_tier="balanced",
        default_max_steps=88,
        default_max_vision_calls=12,
        default_max_total_tokens=200000,
        default_max_cost_rmb=Decimal("3.5000"),
        updated_by="admin1",
    )
    assert seed_dev_accounts.main([]) == 0
    assert seed_dev_accounts.main(["--reset"]) == 0
    preserved = store.get_tenant_model_config("tenant_a")
    assert preserved is not None
    assert preserved.model_source == "BYOK"
    assert preserved.custom_base_url == "https://custom.example.com/v1"
    assert preserved.default_max_steps == 88
    assert preserved.default_max_vision_calls == 12
    assert preserved.default_max_total_tokens == 200000
    assert preserved.default_max_cost_rmb == "3.5000"


def test_w26_04_batch_row_parser_unlimited_and_100k_cap(tmp_path: Path) -> None:
    """parser max_rows=0 不截断（绝不按 1 行拦截），MAX_TABLE_ROWS=100000 可达上限，超上限仍拒。"""
    assert MAX_TABLE_ROWS == 100_000
    assert AppSettings.from_env({"MODEL_ENV": "demo"}).batch_max_rows == 500
    assert _make_settings(tmp_path, BATCH_MAX_ROWS="0").batch_max_rows == 0
    assert _make_settings(tmp_path, BATCH_MAX_ROWS="100000").batch_max_rows == 100_000
    with pytest.raises(ValueError):
        _make_settings(tmp_path, BATCH_MAX_ROWS="-1")
    with pytest.raises(ValueError):
        _make_settings(tmp_path, BATCH_MAX_ROWS="100001")

    csv_600 = ("company,amount\n" + "".join(f"C{i},10.00\n" for i in range(600))).encode("utf-8")
    parsed_unlim = parse_tabular_rows_for_batch(csv_600, filename="b.csv", max_rows=0)
    assert len(parsed_unlim.rows) == 600

    xlsx_60 = _make_xlsx_bytes(["company", "amount"], [[f"X{i}", "20.00"] for i in range(60)])
    parsed_xlsx = parse_tabular_rows_for_batch(xlsx_60, filename="b.xlsx", max_rows=0)
    assert len(parsed_xlsx.rows) == 60

    csv_100k = ("company,amount\n" + "".join("A,1.00\n" for _ in range(100_000))).encode("utf-8")
    parsed_100k = parse_tabular_rows_for_batch(csv_100k, filename="full100k.csv", max_rows=100_000)
    assert len(parsed_100k.rows) == 100_000

    csv_100k_over = ("company,amount\n" + "".join("A,1.00\n" for _ in range(100_001))).encode("utf-8")
    with pytest.raises(AttachmentParseError):
        parse_tabular_rows_for_batch(csv_100k_over, filename="over100k.csv", max_rows=100_000)

    # max_rows <= 0 skips row cap even above 100,000 rows while remaining protected by 200MB upload cap
    parsed_above_100k = parse_tabular_rows_for_batch(csv_100k_over, filename="unlim_over.csv", max_rows=0)
    assert len(parsed_above_100k.rows) == 100_001


def test_w26_05_batch_cost_combinations_and_runtime_no_budget_break(tmp_path: Path) -> None:
    """批量费用校验 0+0 / 100+0 / 0+25 / 100+150，且 0+0 运行期不会触发 BATCH_BUDGET_EXCEEDED。"""
    assert AppSettings.from_env({"MODEL_ENV": "demo"}).batch_max_cost_rmb == Decimal("100.0000")
    assert _make_settings(tmp_path, BATCH_MAX_COST_RMB="0.0000").batch_max_cost_rmb == Decimal("0.0000")
    with pytest.raises(ValueError):
        _make_settings(tmp_path, BATCH_MAX_COST_RMB="-0.0001")
    with pytest.raises(ValueError):
        BatchResumeRequest(max_cost_rmb="-0.0100")  # type: ignore[arg-type]
    assert BatchResumeRequest(max_cost_rmb="0.0000").max_cost_rmb == Decimal("0.0000")  # type: ignore[arg-type]

    from core.domain_allowlist import DomainAllowlistGuard

    # Case A: Platform > 0 (100.0000) + Batch 0 -> clamped to platform cap; >100 rejected 422
    cfg_pos = _make_settings(tmp_path / "pos", BATCH_MAX_COST_RMB="100.0000")
    guard_pos = DomainAllowlistGuard()
    pool_pos = _StubPool(cfg_pos, guard_pos)
    app_pos = create_backend_app(
        settings=cfg_pos,
        jwt_secret="W26_Jwt_Pos_Key_32_Bytes_Minimum!!!!!",
        approval_hmac_secret="W26_Hmac_Pos_Key_32_Bytes_Minimum!!!!",
        vault_master_key=CredentialVault.generate_master_key(),
        allowlist_guard=guard_pos,
        browser_pool=pool_pos,
        start_background_reaper=False,
    )
    app_pos.state.backend_ctx.auth_store.ensure_tenant("tenant_a")
    app_pos.state.backend_ctx.auth_store.create_user(
        tenant_id="tenant_a", username="op1", password="Pass_op1_2026!", role="USER"
    )
    with TestClient(app_pos) as client_pos:
        tok = _login(client_pos, "tenant_a", "op1", "Pass_op1_2026!")
        r_100_0 = client_pos.post(
            "/api/v1/batches",
            headers=_hdr(tok),
            data={
                "execution_mode": "instruction",
                "schedule_mode": "immediate",
                "profile_id": "builtin_range",
                "instruction_column": "req",
                "max_cost_rmb": "0.0000",
            },
            files={"file": ("b.csv", "req\nR1\n".encode("utf-8"), "text/csv")},
        )
        assert r_100_0.status_code == 201, r_100_0.text
        assert r_100_0.json()["max_cost_rmb"] == "100.0000"

        r_100_150 = client_pos.post(
            "/api/v1/batches",
            headers=_hdr(tok),
            data={
                "execution_mode": "instruction",
                "schedule_mode": "immediate",
                "profile_id": "builtin_range",
                "instruction_column": "req",
                "max_cost_rmb": "150.0000",
            },
            files={"file": ("b2.csv", "req\nR1\n".encode("utf-8"), "text/csv")},
        )
        assert r_100_150.status_code == 422
        assert r_100_150.json()["error_code"] == "BATCH_BUDGET_EXCEEDS_PLATFORM_CAP"

        r_res_over = client_pos.post(
            f"/api/v1/batches/{r_100_0.json()['batch_id']}/resume",
            headers=_hdr(tok),
            json={"retry_failed": False, "max_cost_rmb": "150.0000"},
        )
        assert r_res_over.status_code == 422
        assert r_res_over.json()["error_code"] == "BATCH_BUDGET_EXCEEDS_PLATFORM_CAP"

    # Case B: Platform 0 + Batch 0 -> truly unlimited (execution completes multiple costly rows without PENDING_BUDGET)
    cfg_zero = _make_settings(tmp_path / "zero", BATCH_MAX_COST_RMB="0.0000", BATCH_MAX_ROWS="0")
    guard_z = DomainAllowlistGuard()
    pool_z = _StubPool(cfg_zero, guard_z)
    app_zero = create_backend_app(
        settings=cfg_zero,
        jwt_secret="W26_Jwt_Zero_Key_32_Bytes_Minimum!!!!",
        approval_hmac_secret="W26_Hmac_Zero_Key_32_Bytes_Minimum!!!",
        vault_master_key=CredentialVault.generate_master_key(),
        allowlist_guard=guard_z,
        browser_pool=pool_z,
        start_background_reaper=False,
    )
    ctx_z = app_zero.state.backend_ctx
    ctx_z.auth_store.ensure_tenant("tenant_a")
    ctx_z.auth_store.create_user(tenant_id="tenant_a", username="op1", password="Pass_op1_2026!", role="USER")

    async def _costly_run(_session: Any, **kwargs: Any) -> AgentRunState:
        return _make_run_state(
            task_id=kwargs["task_id"],
            tier="balanced",
            instruction=kwargs["instruction"],
            total_cost_rmb=Decimal("0.4000"),
            tenant_id=kwargs["tenant_id"],
        )

    ctx_z.orchestrator.run_task = _costly_run  # type: ignore[method-assign]

    with TestClient(app_zero) as client_z:
        tok_z = _login(client_z, "tenant_a", "op1", "Pass_op1_2026!")

        r_explicit_pos = client_z.post(
            "/api/v1/batches",
            headers=_hdr(tok_z),
            data={
                "execution_mode": "instruction",
                "schedule_mode": "immediate",
                "profile_id": "builtin_range",
                "instruction_column": "req",
                "max_cost_rmb": "0.4000",
            },
            files={"file": ("cap2.csv", "req\nR1\nR2\n".encode("utf-8"), "text/csv")},
        )
        assert r_explicit_pos.status_code == 201, r_explicit_pos.text
        bid_pos = r_explicit_pos.json()["batch_id"]
        assert r_explicit_pos.json()["max_cost_rmb"] == "0.4000"

        async def _drive_once() -> None:
            await ctx_z.batch_manager.tick()
            await ctx_z.batch_manager.drain_active_workers()

        _portal_run(client_z, _drive_once)
        det_cap = client_z.get(f"/api/v1/batches/{bid_pos}", headers=_hdr(tok_z)).json()
        assert det_cap["status"] == "PENDING_BUDGET", det_cap["items"]
        assert det_cap["platform_cost_rmb"] == "0.4000"

        # Resume with 0.0000 under platform 0.0000 -> clears budget ceiling and finishes row 2
        r_res_unlim = client_z.post(
            f"/api/v1/batches/{bid_pos}/resume",
            headers=_hdr(tok_z),
            json={"retry_failed": False, "max_cost_rmb": "0.0000"},
        )
        assert r_res_unlim.status_code == 200, r_res_unlim.text
        assert r_res_unlim.json()["max_cost_rmb"] == "0.0000"
        _portal_run(client_z, _drive_once)
        det_done = client_z.get(f"/api/v1/batches/{bid_pos}", headers=_hdr(tok_z)).json()
        assert det_done["status"] == "COMPLETED", [
            (it["row_index"], it["status"], it.get("error_code"), it.get("error_message"))
            for it in det_done["items"]
        ]
        assert det_done["completed_rows"] == 2
        assert det_done["platform_cost_rmb"] == "0.8000"

        # Create fresh batch omitting max_cost_rmb -> inherits platform 0.0000 and finishes all rows
        r_0_0 = client_z.post(
            "/api/v1/batches",
            headers=_hdr(tok_z),
            data={
                "execution_mode": "instruction",
                "schedule_mode": "immediate",
                "profile_id": "builtin_range",
                "instruction_column": "req",
            },
            files={"file": ("unlim.csv", "req\nU1\nU2\n".encode("utf-8"), "text/csv")},
        )
        assert r_0_0.status_code == 201, r_0_0.text
        bid_unlim = r_0_0.json()["batch_id"]
        assert r_0_0.json()["max_cost_rmb"] == "0.0000"
        _portal_run(client_z, _drive_once)
        _portal_run(client_z, _drive_once)
        det_u = client_z.get(f"/api/v1/batches/{bid_unlim}", headers=_hdr(tok_z)).json()
        assert det_u["status"] == "COMPLETED"
        assert det_u["completed_rows"] == 2
        assert det_u["platform_cost_rmb"] == "0.8000"

        job_row = ctx_z.state_store.get_batch_job_for_tenant(bid_unlim, tenant_id="tenant_a")
        assert to_batch_job_summary(job_row, default_max_cost_rmb=Decimal("100.0000")).max_cost_rmb == "100.0000"
        assert to_batch_job_summary(job_row, default_max_cost_rmb=Decimal("0.0000")).max_cost_rmb == "0.0000"
