# -*- coding: utf-8 -*-
"""W13 · 模型配置、Excel/CSV 批量预览并发、L3 停靠重放、夜间低谷调度与合规审计导出全离线测试。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import io
import json
from pathlib import Path
from typing import Any, Callable
import zipfile

from fastapi.testclient import TestClient
from PIL import Image
import pytest

from backend.app import create_backend_app
from backend.report_exporter import PdfRendererUnavailableError
from core.audit_models import AuditEventKind
from core.browser_pool import AsyncBrowserPool
from core.executor_models import (
    ApprovalChallenge,
    BrowserAction,
    FieldComparison,
    FieldExpectation,
    GateDecision,
    HumanTakeoverPacket,
    L3ApprovalPacket,
    ReconciliationReport,
)
from core.llm_gateway import LLMGateway, LLMResponse, RouteSelection
from core.perception_models import AXNode, AXSnapshot, BoundingBox, VisionFrame
from core.planner_models import (
    AgentRunState,
    NextActionDecisionSchema,
    TaskPlanSchema,
)
from core.script_models import (
    DistilledScriptVersion,
    DistilledStep,
    ExpectedFieldTemplate,
    RequiredParamSpec,
    ScriptDiffSummary,
    SemanticLocator,
    compute_script_content_sha256,
)
from core.settings import AppSettings

_BJ_TZ = timezone(timedelta(hours=8))


def _make_settings(tmp_path: Path, **extra_env: str) -> AppSettings:
    env = {
        "MODEL_ENV": "demo",
        "SILICONFLOW_API_KEY": "sf_platform_secret_key_w13_test",
        "PRIVATE_API_KEY": "priv_platform_secret_key_w13_test",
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
        "BATCH_MAX_ROWS": "50",
        "BATCH_ROW_MAX_RETRIES": "1",
        "BATCH_MAX_COST_RMB": "10.0000",
        "BATCH_PARKED_TTL_SEC": "3600",
        **extra_env,
    }
    return AppSettings.from_env(env)


def _seed_tenant_users(app: Any, tenant_id: str, prefix: str = "") -> dict[str, tuple[str, str]]:
    """W13.4 两角色模型：保留旧角色名作为「逻辑槽位」键，实际落库为 USER/ADMIN。

    原审计员槽位（AUDITOR）改为 ADMIN——新矩阵下全量导出与完整链详情由 ADMIN 承担。
    """
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant(tenant_id, name=f"租户-{tenant_id}")
    out: dict[str, tuple[str, str]] = {}
    for role_key, actual_role, uname in (
        ("OPERATOR", "USER", f"{prefix}op"),
        ("APPROVER", "USER", f"{prefix}apr"),
        ("SCRIPT_ADMIN", "ADMIN", f"{prefix}admin"),
        ("AUDITOR", "ADMIN", f"{prefix}aud"),
    ):
        pw = f"Pass_{uname}_2026!"
        ctx.auth_store.create_user(
            tenant_id=tenant_id,
            username=uname,
            password=pw,
            role=actual_role,
        )
        out[role_key] = (uname, pw)
    return out


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    r = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _auth_hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _portal_run(client: TestClient, fn: Callable[[], Any]) -> Any:
    assert client.portal is not None
    return client.portal.call(fn)


class _W13StubPage:
    def __init__(self, url: str = "http://127.0.0.1:18900/declare") -> None:
        self.url = url

    async def screenshot(self, **_kwargs: Any) -> bytes:
        im = Image.new("RGB", (320, 200), (242, 245, 250))
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        return buf.getvalue()

    async def evaluate(self, _script: str, arg: Any = None) -> dict[str, Any]:
        if isinstance(arg, dict) and (arg.get("field_key") == "amount_yuan" or arg.get("label") == "申报金额"):
            return {"found": True, "value": "100.00", "blocked_secret": False}
        return {"found": False, "value": "", "blocked_secret": False}


class _W13StubSession:
    def __init__(self, task_id: str, profile_id: str, page_url: str = "http://127.0.0.1:18900/declare") -> None:
        self.session_id = f"sess_{task_id}"
        self.task_id = task_id
        self.profile_id = profile_id
        self.current_url = page_url
        self.page = _W13StubPage(page_url)
        self._alive = True

    def is_alive(self) -> bool:
        return self._alive

    def touch(self) -> None:
        pass

    async def goto(self, url: str) -> None:
        self.current_url = url
        self.page.url = url


class _W13StubPool(AsyncBrowserPool):
    def __init__(self, settings: AppSettings, allowlist_guard: Any) -> None:
        super().__init__(settings, allowlist_guard)
        self.acquire_calls = 0
        self.active_sessions: dict[str, _W13StubSession] = {}
        self.max_observed_active = 0

    async def acquire(self, task_id: str, profile_id: str) -> Any:
        self.allowlist_guard.get_profile(profile_id)
        self.acquire_calls += 1
        sess = _W13StubSession(task_id, profile_id)
        self.active_sessions[sess.session_id] = sess
        if len(self.active_sessions) > self.max_observed_active:
            self.max_observed_active = len(self.active_sessions)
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


class _FakePdfRenderer:
    def __init__(self, *, unavailable: bool = False) -> None:
        self.unavailable = unavailable
        self.calls: list[dict[str, Any]] = []

    async def render_html_to_pdf(self, html_content: str, *, title: str = "") -> bytes:
        self.calls.append({"title": title, "html_len": len(html_content), "html": html_content})
        if self.unavailable:
            raise PdfRendererUnavailableError("模拟 Chromium PDF 渲染器离线")
        return b"%PDF-1.4\n%WebOperonFakePDF\n%%EOF\n"


def _make_xlsx_bytes(headers: list[str], rows: list[list[Any]], *, formula_no_v: bool = False) -> bytes:
    def _col(idx: int) -> str:
        return chr(ord("A") + idx)

    sheet_rows: list[str] = []
    hdr_cells = "".join(
        f'<c r="{_col(ci)}1" t="inlineStr"><is><t>{h}</t></is></c>' for ci, h in enumerate(headers)
    )
    sheet_rows.append(f'<row r="1">{hdr_cells}</row>')
    for ri, row in enumerate(rows, start=2):
        cells: list[str] = []
        for ci, val in enumerate(row):
            if formula_no_v and ci == len(row) - 1:
                cells.append(f'<c r="{_col(ci)}{ri}" t="n"><f>B{ri}*2</f></c>')
            else:
                cells.append(f'<c r="{_col(ci)}{ri}" t="inlineStr"><is><t>{val}</t></is></c>')
        sheet_rows.append(f'<row r="{ri}">{"".join(cells)}</row>')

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
    wb = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("xl/workbook.xml", wb)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/worksheets/sheet1.xml", worksheet_xml)
    return buf.getvalue()


def _make_zip_bomb_xlsx_bytes() -> bytes:
    from core.attachment_parser import MAX_ZIP_UNCOMPRESSED_BYTES

    buf = io.BytesIO()
    bomb_chunks = (MAX_ZIP_UNCOMPRESSED_BYTES // (1024 * 1024)) + 2
    zero_mb = b"A" * (1024 * 1024)
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        with zf.open("xl/worksheets/sheet1.xml", "w") as out:
            for _ in range(bomb_chunks):
                out.write(zero_mb)
    return buf.getvalue()


def _seed_published_script(
    app: Any,
    tenant_id: str,
    script_id: str,
    *,
    version: int = 1,
    owner_username: str = "op",
) -> DistilledScriptVersion:
    """落盘并发布剧本；W13.4 起剧本带归属，默认归属该租户 op（USER），便于 USER 复用剧本建批次。"""
    ctx = app.state.backend_ctx
    owner_user_id = next(
        (u.user_id for u in ctx.auth_store.list_users(tenant_id) if u.username == owner_username),
        None,
    )
    now_iso = "2026-11-28T00:00:00+00:00"
    steps = (
        DistilledStep(
            step_index=1,
            action="fill",
            locator=SemanticLocator(role="textbox", accessible_name="企业名称", expected_phase="BUSINESS"),
            action_value_template="{{param.company_name}}",
            recorded_action_level="L1",
        ),
        DistilledStep(
            step_index=2,
            action="fill",
            locator=SemanticLocator(role="textbox", accessible_name="申报金额", expected_phase="BUSINESS"),
            action_value_template="{{param.amount_yuan}}",
            recorded_action_level="L1",
        ),
    )
    req_params = (
        RequiredParamSpec(field_key="company_name", label="企业名称", kind="text"),
        RequiredParamSpec(field_key="amount_yuan", label="申报金额", kind="decimal"),
    )
    exp_tpls = (
        ExpectedFieldTemplate(field_key="company_name", label="企业名称", expected_value_template="{{param.company_name}}", kind="text"),
        ExpectedFieldTemplate(field_key="amount_yuan", label="申报金额", expected_value_template="{{param.amount_yuan}}", kind="decimal"),
    )
    sha = compute_script_content_sha256(
        profile_id="builtin_range",
        allow_business_vault_fields=False,
        required_params=req_params,
        amount_columns=(),
        quantity_columns=(),
        steps=steps,
        expected_field_templates=exp_tpls,
    )
    draft = DistilledScriptVersion(
        script_id=script_id,
        tenant_id=tenant_id,
        name=f"剧本-{script_id}",
        profile_id="builtin_range",
        created_by_user_id=owner_user_id,
        version=version,
        status="DRAFT",
        parent_version=None,
        source_task_id="task_src_w13",
        last_seen_task_id="task_src_w13",
        occurrence_count=1,
        required_params=req_params,
        amount_columns=(),
        quantity_columns=(),
        allow_business_vault_fields=False,
        steps=steps,
        expected_field_templates=exp_tpls,
        diff_summary=ScriptDiffSummary(parent_version=None),
        content_sha256=sha,
        created_at_iso=now_iso,
        updated_at_iso=now_iso,
    )
    saved = ctx.script_store.save_draft(draft)
    pub, _, _ = ctx.script_store.apply_publish_transition(tenant_id, script_id, saved.version)
    return pub


def _make_run_state(
    *,
    task_id: str,
    status: Any,
    instruction: str,
    tenant_id: str,
    credential_id: str | None = None,
    **kwargs: Any,
) -> AgentRunState:
    return AgentRunState(
        task_id=task_id,
        status=status,
        tier=kwargs.pop("tier", "balanced"),
        instruction=instruction,
        credential_id=credential_id,
        attachment_paths=kwargs.pop("attachment_paths", ()),
        attachments=kwargs.pop("attachments", ()),
        plan=kwargs.pop("plan", None),
        expected_fields=kwargs.pop("expected_fields", ()),
        tenant_id=tenant_id,
        **kwargs,
    )


def _make_stub_l3_packet(
    task_id: str,
    approval_id: str,
    authority: Any = None,
    *,
    initiator_id: str = "u_op",
    initiator_role: str = "USER",
) -> L3ApprovalPacket:
    im = Image.new("RGB", (240, 120), (255, 255, 255))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    png_bytes = buf.getvalue()
    roi = VisionFrame(
        mode="roi",
        clean_png_bytes=png_bytes,
        som_png_bytes=png_bytes,
        source_size=(1280, 800),
        output_size=(240, 120),
        crop_box=BoundingBox(x=0, y=0, width=240, height=120),
        visible_element_ids=(9,),
        pixel_reduction_ratio=Decimal("0.05"),
    )
    comp = FieldComparison(
        field_key="amount_yuan",
        label="申报金额",
        kind="decimal",
        expected_value="100.00",
        actual_value="100.00",
        matched=True,
        diff_yuan=Decimal("0.00"),
    )
    rec = ReconciliationReport(
        checked_at_iso="2026-11-29T01:00:00+00:00",
        all_matched=True,
        comparisons=(comp,),
        mismatched_fields=(),
        total_diff_yuan=Decimal("0.00"),
        readback_digest="rb_digest_w13",
    )
    pending_action = BrowserAction(
        action="click",
        target_id=9,
        expected_fields=(FieldExpectation(field_key="amount_yuan", label="申报金额", expected_value="100.00", kind="decimal"),),
        reason="submit",
    )
    if authority is not None:
        challenge = authority.issue_challenge(
            task_id=task_id,
            profile_id="builtin_range",
            initiator_id=initiator_id,
            initiator_role=initiator_role,
            action=pending_action,
            target_element_id=9,
            target_label="确认提交",
            page_url="http://127.0.0.1:18900/declare",
            dom_hash="dom_hash_w13",
            reconciliation_digest="rb_digest_w13",
            ttl_sec=3600,
        )
    else:
        challenge = ApprovalChallenge(
            approval_id=approval_id,
            task_id=task_id,
            profile_id="builtin_range",
            initiator_id=initiator_id,
            initiator_role=initiator_role,
            action_fingerprint="fp_w13_submit",
            target_element_id=9,
            target_label="确认提交",
            page_url="http://127.0.0.1:18900/declare",
            dom_hash="dom_hash_w13",
            reconciliation_digest="rb_digest_w13",
            issued_at_iso="2026-11-29T01:00:00+00:00",
            expires_at_iso="2099-01-01T00:00:00+00:00",
            hmac_digest="hmac_secret_digest_w13",
        )
    decision = GateDecision(
        level="L3",
        requires_approval=True,
        requires_takeover=False,
        matched_rules=("HIGH_RISK_SUBMIT",),
        target_element_id=9,
        target_label="确认提交",
        phase="BUSINESS",
        reason="HIGH_RISK_SUBMIT",
    )
    return L3ApprovalPacket(
        challenge=challenge,
        gate_decision=decision,
        reconciliation=rec,
        roi_frame=roi,
        pending_action=pending_action,
    )


def test_w13_01_csv_encoding_xlsx_guards_and_two_stage_preview(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_backend_app(
        settings=cfg,
        jwt_secret="W13_Jwt_Secret_Key_32_Bytes_Minimum!!",
        approval_hmac_secret="W13_Hmac_Secret_Key_32_Bytes_Minimum!",
        vault_master_key="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        start_background_reaper=False,
    )
    users = _seed_tenant_users(app, "tenant_a")
    _seed_published_script(app, "tenant_a", "sc_decl", version=1)

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users["OPERATOR"])
        tok_admin = _login(client, "tenant_a", *users["SCRIPT_ADMIN"])
        # W13.4 两角色矩阵：ADMIN 亦拥有建批次/预览权限；越权 403 改由「非剧本 owner 的 USER」验证
        ctx = app.state.backend_ctx
        ctx.auth_store.create_user(tenant_id="tenant_a", username="op2", password="Pass_op2_2026!", role="USER")
        tok_op2 = _login(client, "tenant_a", "op2", "Pass_op2_2026!")

        # 1) ADMIN 预览 200；非剧本 owner 的 USER 预览 -> 403（剧本归属隔离）
        r_admin_preview = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_admin),
            data={"execution_mode": "script", "script_id": "sc_decl"},
            files={"file": ("ok.csv", "company_name,amount_yuan\nA,10.00\n".encode("utf-8-sig"), "text/csv")},
        )
        assert r_admin_preview.status_code == 200, r_admin_preview.text
        r_forbid = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_op2),
            data={"execution_mode": "script", "script_id": "sc_decl"},
            files={"file": ("ok.csv", "company_name,amount_yuan\nA,10.00\n".encode("utf-8-sig"), "text/csv")},
        )
        assert r_forbid.status_code == 403

        # 2) GB18030 中文表头：首次无显式映射固定 200，精确同名不模糊匹配，给出 missing_params + unused_headers
        gb_bytes = "公司名称,申报金额,备注\n甲公司,100.00,第一行\n乙公司,200.00,第二行\n".encode("gb18030")
        r_p1 = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_op),
            data={"execution_mode": "script", "script_id": "sc_decl"},
            files={"file": ("batch_gb.csv", gb_bytes, "text/csv")},
        )
        assert r_p1.status_code == 200, r_p1.text
        b_p1 = r_p1.json()
        assert b_p1["detected_encoding"] == "gb18030"
        assert b_p1["valid"] is False
        assert b_p1["suggested_mapping"] == {}
        assert b_p1["missing_params"] == ["company_name", "amount_yuan"]
        assert b_p1["unused_headers"] == ["公司名称", "申报金额", "备注"]
        assert len(b_p1["sample_rows"]) == 2

        # 3) 显式映射缺必填参数 -> 422 且 detail 为完整预览对象
        r_p2 = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_op),
            data={
                "execution_mode": "script",
                "script_id": "sc_decl",
                "column_mapping": json.dumps({"company_name": "公司名称"}, ensure_ascii=False),
            },
            files={"file": ("batch_gb.csv", gb_bytes, "text/csv")},
        )
        assert r_p2.status_code == 422
        b_p2 = r_p2.json()
        assert b_p2["error_code"] == "BATCH_PREVIEW_INVALID"
        assert b_p2["detail"]["missing_params"] == ["amount_yuan"]
        assert b_p2["detail"]["headers"] == ["公司名称", "申报金额", "备注"]

        # 4) 映射目标不在表头 -> 422
        r_bad_col = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_op),
            data={
                "execution_mode": "script",
                "script_id": "sc_decl",
                "column_mapping": json.dumps({"company_name": "不存在列", "amount_yuan": "申报金额"}, ensure_ascii=False),
            },
            files={"file": ("batch_gb.csv", gb_bytes, "text/csv")},
        )
        assert r_bad_col.status_code == 422

        # 5) 手工调整映射后复验通过 -> 200 valid=True，unused_headers=["备注"]
        r_ok = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_op),
            data={
                "execution_mode": "script",
                "script_id": "sc_decl",
                "column_mapping": json.dumps({"company_name": "公司名称", "amount_yuan": "申报金额"}, ensure_ascii=False),
            },
            files={"file": ("batch_gb.csv", gb_bytes, "text/csv")},
        )
        assert r_ok.status_code == 200, r_ok.text
        assert r_ok.json()["valid"] is True
        assert r_ok.json()["unused_headers"] == ["备注"]

        # 6) UTF-8-SIG 识别、重复表头 422、数据行缺必填值 422（含行号）、0 数据行 422、非法编码 400
        utf8_bytes = "company_name,amount_yuan,extra\n甲,10.00,x\n".encode("utf-8-sig")
        r_utf = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_op),
            data={"execution_mode": "script", "script_id": "sc_decl"},
            files={"file": ("utf.csv", utf8_bytes, "text/csv")},
        )
        assert r_utf.status_code == 200
        assert r_utf.json()["detected_encoding"] == "utf-8-sig"
        assert r_utf.json()["suggested_mapping"] == {"company_name": "company_name", "amount_yuan": "amount_yuan"}

        r_dup = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_op),
            data={"execution_mode": "script", "script_id": "sc_decl"},
            files={"file": ("dup.csv", "company_name,company_name,amount_yuan\nA,B,1\n".encode("utf-8"), "text/csv")},
        )
        assert r_dup.status_code == 422
        assert r_dup.json()["detail"]["duplicate_headers"] == ["company_name"]

        r_empty_row = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_op),
            data={"execution_mode": "script", "script_id": "sc_decl"},
            files={"file": ("row_miss.csv", "company_name,amount_yuan\nA,10.00\nB,\n".encode("utf-8"), "text/csv")},
        )
        assert r_empty_row.status_code == 422
        assert r_empty_row.json()["detail"]["invalid_row_numbers"] == [2]

        r_zero_rows = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_op),
            data={"execution_mode": "script", "script_id": "sc_decl"},
            files={"file": ("hdr_only.csv", "company_name,amount_yuan\n".encode("utf-8"), "text/csv")},
        )
        assert r_zero_rows.status_code == 422

        r_bad_enc = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_op),
            data={"execution_mode": "script", "script_id": "sc_decl"},
            files={"file": ("bad.csv", b"\x80\x81\xfe\xff\xff\x80", "text/csv")},
        )
        assert r_bad_enc.status_code == 400

        # 7) instruction 缺 instruction_column -> 422
        r_inst_miss = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_op),
            data={"execution_mode": "instruction", "instruction_column": ""},
            files={"file": ("inst.csv", "col1\nhello\n".encode("utf-8"), "text/csv")},
        )
        assert r_inst_miss.status_code == 422

        # 8) XLSX 解析、Zip Bomb 拦截、无 <v> 公式单元格拦截
        xlsx_ok = _make_xlsx_bytes(["company_name", "amount_yuan"], [["X公司", "88.00"]])
        r_xlsx = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_op),
            data={"execution_mode": "script", "script_id": "sc_decl"},
            files={"file": ("ok.xlsx", xlsx_ok, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
        )
        assert r_xlsx.status_code == 200
        assert r_xlsx.json()["detected_encoding"] == "ooxml"

        r_bomb = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_op),
            data={"execution_mode": "script", "script_id": "sc_decl"},
            files={"file": ("bomb.xlsx", _make_zip_bomb_xlsx_bytes(), "application/zip")},
        )
        assert r_bomb.status_code == 400

        r_formula = client.post(
            "/api/v1/batches/preview",
            headers=_auth_hdr(tok_op),
            data={"execution_mode": "script", "script_id": "sc_decl"},
            files={"file": ("formula.xlsx", _make_xlsx_bytes(["company_name", "amount_yuan"], [["X", "1"]], formula_no_v=True), "application/zip")},
        )
        assert r_formula.status_code == 400

        # 9) POST /api/v1/batches：ADMIN 具备建批次权限，但非剧本 owner 的 USER -> 403
        r_other_create = client.post(
            "/api/v1/batches",
            headers=_auth_hdr(tok_op2),
            data={"execution_mode": "script", "profile_id": "builtin_range", "script_id": "sc_decl"},
            files={"file": ("utf.csv", utf8_bytes, "text/csv")},
        )
        assert r_other_create.status_code == 403


def test_w13_02_dual_mode_concurrency_version_pinning_and_placeholder_isolation(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path, BROWSER_POOL_MAX_SESSIONS="2", BATCH_MAX_CONCURRENCY="1")
    app = create_backend_app(
        settings=cfg,
        jwt_secret="W13_Jwt_Secret_Key_32_Bytes_Minimum!!",
        approval_hmac_secret="W13_Hmac_Secret_Key_32_Bytes_Minimum!",
        vault_master_key="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    pool = _W13StubPool(cfg, ctx.browser_pool.allowlist_guard)
    ctx.browser_pool = pool
    ctx.task_manager.browser_pool = pool

    users = _seed_tenant_users(app, "tenant_a")
    _seed_published_script(app, "tenant_a", "sc_pin", version=1)

    async def _fake_replay_start(session: Any, script: Any, **kwargs: Any) -> Any:
        from core.script_models import HybridReplayState

        params = kwargs.get("script_params") or {}
        if params.get("company_name") == "BAD_PLACEHOLDER":
            run_state = _make_run_state(
                task_id=kwargs["task_id"],
                status="FAILED",
                tier="balanced",
                instruction=kwargs.get("instruction", ""),
                error_message="PLACEHOLDER_UNRESOLVED: 未物化占位符",
                tenant_id=kwargs["tenant_id"],
            )
            return HybridReplayState(
                script_id=script.script_id,
                script_version=script.version,
                tenant_id=kwargs["tenant_id"],
                profile_id=kwargs["profile_id"],
                next_step_index=1,
                script_params=dict(params),
                run_state=run_state,
                mode="REPLAYING",
                block_reason="PLACEHOLDER_UNRESOLVED",
            )
        await asyncio.sleep(0.01)
        run_state = _make_run_state(
            task_id=kwargs["task_id"],
            status="COMPLETED",
            tier="balanced",
            instruction=kwargs.get("instruction", ""),
            total_cost_rmb=Decimal("0.0000"),
            receipt_summary={"receipt_no": f"REC_{params.get('company_name')}"},
            tenant_id=kwargs["tenant_id"],
        )
        return HybridReplayState(
            script_id=script.script_id,
            script_version=script.version,
            tenant_id=kwargs["tenant_id"],
            profile_id=kwargs["profile_id"],
            next_step_index=2,
            script_params=dict(params),
            run_state=run_state,
            mode="REPLAYING",
            replay_steps_hit=2,
        )

    async def _fake_orch_run(session: Any, **kwargs: Any) -> AgentRunState:
        tid = kwargs["task_id"]
        with ctx.orchestrator.bind_task_runtime(tid, tenant_llm_context=kwargs.get("tenant_llm_context"), is_batch=kwargs.get("is_batch", False), now_local=kwargs.get("now_local")):
            return _make_run_state(
                task_id=tid,
                status="COMPLETED",
                tier="balanced",
                instruction=kwargs["instruction"],
                total_cost_rmb=Decimal("0.0250"),
                model_source="CATALOG",
                tenant_cost_status="UNKNOWN",
                receipt_summary={"mode": "instruction", "ok": "true"},
                tenant_id=kwargs["tenant_id"],
            )

    ctx.task_manager.replay_runner.start_replay = _fake_replay_start  # type: ignore[method-assign]
    ctx.orchestrator.run_task = _fake_orch_run  # type: ignore[method-assign]

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users["OPERATOR"])
        csv_bytes = "company_name,amount_yuan\nGOOD_1,10.00\nBAD_PLACEHOLDER,20.00\nGOOD_2,30.00\n".encode("utf-8-sig")
        r_create = client.post(
            "/api/v1/batches",
            headers=_auth_hdr(tok_op),
            data={
                "execution_mode": "script",
                "schedule_mode": "immediate",
                "profile_id": "builtin_range",
                "script_id": "sc_pin",
                "column_mapping": json.dumps({"company_name": "company_name", "amount_yuan": "amount_yuan"}),
            },
            files={"file": ("rows.csv", csv_bytes, "text/csv")},
        )
        assert r_create.status_code == 201, r_create.text
        created = r_create.json()
        assert created["script_version"] == 1
        assert created["source_encoding"] == "utf-8-sig"

        async def _run_to_end() -> None:
            await ctx.batch_manager.tick()
            await ctx.batch_manager.drain_active_workers()

        _portal_run(client, _run_to_end)

        r_det = client.get(f"/api/v1/batches/{created['batch_id']}", headers=_auth_hdr(tok_op))
        assert r_det.status_code == 200
        det = r_det.json()
        assert det["status"] == "PARTIAL_FAILED"
        assert det["completed_rows"] == 2
        assert det["failed_rows"] == 1
        items = det["items"]
        assert items[0]["status"] == "COMPLETED"
        assert items[1]["status"] == "FAILED"
        assert items[1]["error_code"] == "PLACEHOLDER_UNRESOLVED"
        assert items[1]["error_retryable"] is False
        assert items[2]["status"] == "COMPLETED"
        # 验证 BATCH_MAX_CONCURRENCY=1 时最大同时占用池席位严格 <= 1（为交互任务保留席位）
        assert pool.max_observed_active <= 1

        # 版本钉死：创建第 2 批钉死 v1（延后调度避免并发抢跑），然后发布 v2，v1 被撤回/取代 -> 行失败 SCRIPT_NOT_PUBLISHED
        op_user = ctx.task_manager.auth_store.authenticate_user("tenant_a", *users["OPERATOR"])
        assert op_user is not None
        b2_detail = ctx.batch_manager.create_batch(
            user=op_user,
            filename="v1_pin.csv",
            raw_bytes="company_name,amount_yuan\nPIN_TEST,50.00\n".encode("utf-8"),
            execution_mode="script",
            schedule_mode="immediate",
            profile_id="builtin_range",
            script_id="sc_pin",
            column_mapping_raw=json.dumps({"company_name": "company_name", "amount_yuan": "amount_yuan"}),
            schedule_background=False,
        )
        assert b2_detail.script_version == 1
        b2_id = b2_detail.batch_id
        _seed_published_script(app, "tenant_a", "sc_pin", version=2)
        _portal_run(client, _run_to_end)

        det_b2 = client.get(f"/api/v1/batches/{b2_id}", headers=_auth_hdr(tok_op)).json()
        assert det_b2["items"][0]["status"] == "FAILED"
        assert det_b2["items"][0]["error_code"] == "SCRIPT_NOT_PUBLISHED"

        # expected_script_version=None 保持现有取最新已发布版本 (v2)
        r_single = client.post(
            "/api/v1/tasks",
            headers=_auth_hdr(tok_op),
            data={
                "instruction": "单任务默认取最新",
                "profile_id": "builtin_range",
                "script_id": "sc_pin",
                "script_params": json.dumps({"company_name": "SINGLE", "amount_yuan": "1.00"}),
            },
        )
        assert r_single.status_code == 201

        # instruction 次路径 + task_cost_ledgers 落账
        inst_csv = "req\n填报A企业\n".encode("utf-8")
        r_inst = client.post(
            "/api/v1/batches",
            headers=_auth_hdr(tok_op),
            data={
                "execution_mode": "instruction",
                "schedule_mode": "immediate",
                "profile_id": "builtin_range",
                "instruction_column": "req",
            },
            files={"file": ("inst.csv", inst_csv, "text/csv")},
        )
        assert r_inst.status_code == 201, r_inst.text
        b3_id = r_inst.json()["batch_id"]
        _portal_run(client, _run_to_end)
        det_b3 = client.get(f"/api/v1/batches/{b3_id}", headers=_auth_hdr(tok_op)).json()
        assert det_b3["status"] == "COMPLETED"
        assert det_b3["platform_cost_rmb"] == "0.0250"
        assert ctx.state_store.get_task_cost_ledger(det_b3["items"][0]["task_id"]) is not None


def test_w13_03_l3_parking_snapshot_replay_takeover_cancel_restart_ttl(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path, BATCH_ROW_MAX_RETRIES="1", BATCH_PARKED_TTL_SEC="3600", SUSPENDED_TASK_MAX_HOLD_SEC="10")
    app = create_backend_app(
        settings=cfg,
        jwt_secret="W13_Jwt_Secret_Key_32_Bytes_Minimum!!",
        approval_hmac_secret="W13_Hmac_Secret_Key_32_Bytes_Minimum!",
        vault_master_key="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    pool = _W13StubPool(cfg, ctx.browser_pool.allowlist_guard)
    ctx.browser_pool = pool
    ctx.task_manager.browser_pool = pool

    users_a = _seed_tenant_users(app, "tenant_a")
    users_b = _seed_tenant_users(app, "tenant_b", prefix="b_")
    _seed_published_script(app, "tenant_a", "sc_l3", version=1)

    ctx.task_manager.register_tenant_authorization(
        tenant_id="tenant_a",
        authorization_id="auth_w13",
        grantor_name="法人",
        allowlist_profile_id="builtin_range",
        max_single_amount_yuan="5000.00",
        valid_from=datetime(2025, 1, 1, tzinfo=timezone.utc),
        valid_until=datetime(2099, 1, 1, tzinfo=timezone.utc),
    )
    ctx.task_manager.register_tenant_credential(
        tenant_id="tenant_a",
        credential_id="cred_w13",
        display_name="靶场账号",
        allowlist_profile_id="builtin_range",
        authorization_id="auth_w13",
        login_url_pattern="http://127.0.0.1:18900/login",
        username="range_user_w13",
        password="SuperSecretPasswordW13!",
    )

    async def _fake_run_task(session: Any, **kwargs: Any) -> AgentRunState:
        tid = kwargs["task_id"]
        inst = kwargs["instruction"]
        if "HIT_L3" in inst:
            pkt = _make_stub_l3_packet(
                tid,
                f"apr_{tid}",
                authority=ctx.executor.approval_authority,
                initiator_id=str(kwargs.get("actor_id") or "u_op"),
            )
            return _make_run_state(
                task_id=tid,
                status="PENDING_HUMAN_APPROVAL",
                tier="balanced",
                instruction=inst,
                credential_id=kwargs.get("credential_id"),
                pending_l3_packet=pkt,
                tenant_id=kwargs["tenant_id"],
            )
        if "HIT_TAKEOVER" in inst:
            im_t = Image.new("RGB", (200, 100), (255, 255, 255))
            b_t = io.BytesIO()
            im_t.save(b_t, format="PNG")
            tp = HumanTakeoverPacket(
                takeover_id=f"tk_{tid}",
                task_id=tid,
                profile_id="builtin_range",
                page_url="http://127.0.0.1:18900/login",
                dom_hash="dom_tk_w13",
                captcha_element_ids=(1,),
                roi_frame=VisionFrame(
                    mode="roi",
                    clean_png_bytes=b_t.getvalue(),
                    som_png_bytes=b_t.getvalue(),
                    source_size=(1280, 800),
                    output_size=(200, 100),
                    crop_box=BoundingBox(x=0, y=0, width=200, height=100),
                    visible_element_ids=(1,),
                    pixel_reduction_ratio=Decimal("0.04"),
                ),
                reason="SLIDER_CAPTCHA",
            )
            return _make_run_state(
                task_id=tid,
                status="WAITING_HUMAN_TAKEOVER",
                tier="balanced",
                instruction=inst,
                credential_id=kwargs.get("credential_id"),
                pending_takeover_packet=tp,
                tenant_id=kwargs["tenant_id"],
            )
        return _make_run_state(
            task_id=tid,
            status="COMPLETED",
            tier="balanced",
            instruction=inst,
            credential_id=kwargs.get("credential_id"),
            receipt_summary={"done": "ok"},
            tenant_id=kwargs["tenant_id"],
        )

    async def _fake_extract(_page: Any) -> AXSnapshot:
        return AXSnapshot(
            url="http://127.0.0.1:18900/declare",
            title="Declare",
            viewport_width=1280,
            viewport_height=800,
            nodes=(
                AXNode(element_id=9, role="button", name="确认提交", tag_name="button", bbox=BoundingBox(x=10, y=10, width=80, height=30)),
                AXNode(element_id=10, role="textbox", name="申报金额", value="100.00", tag_name="input", bbox=BoundingBox(x=10, y=50, width=120, height=30)),
            ),
            compact_text='[9] button "确认提交"',
            dom_hash="dom_hash_w13",
            semantic_vacuum_ids=(),
            has_canvas=False,
            has_captcha_challenge=False,
            captcha_element_ids=(),
            frame_count=1,
            cdp_node_count=1,
        )

    resume_l3_calls = 0

    async def _fake_resume_l3(session: Any, state: AgentRunState, sig: Any, **kwargs: Any) -> AgentRunState:
        nonlocal resume_l3_calls
        resume_l3_calls += 1
        return _make_run_state(
            task_id=state.task_id,
            status="COMPLETED",
            tier=state.tier,
            instruction=state.instruction,
            credential_id=state.credential_id,
            receipt_summary={"receipt_no": f"SIGNED_{sig.approval_id}"},
            tenant_id=state.tenant_id,
        )

    ctx.orchestrator.run_task = _fake_run_task  # type: ignore[method-assign]
    ctx.executor.axtree_extractor.extract = _fake_extract  # type: ignore[method-assign]
    ctx.orchestrator.resume_after_l3_decision = _fake_resume_l3  # type: ignore[method-assign]

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users_a["OPERATOR"])
        tok_admin = _login(client, "tenant_a", *users_a["SCRIPT_ADMIN"])
        tok_apr = _login(client, "tenant_a", *users_a["APPROVER"])
        tok_aud = _login(client, "tenant_a", *users_a["AUDITOR"])
        tok_b_op = _login(client, "tenant_b", *users_b["OPERATOR"])

        # 另一位本租户 OPERATOR 测试跨用户属主隔离
        ctx.auth_store.create_user(tenant_id="tenant_a", username="op2", password="Pass_op2_2026!", role="USER")
        tok_op2 = _login(client, "tenant_a", "op2", "Pass_op2_2026!")

        csv_l3 = "req\nHIT_L3 申请一\nNORMAL 申请二\n".encode("utf-8")
        r_b = client.post(
            "/api/v1/batches",
            headers=_auth_hdr(tok_op),
            data={
                "execution_mode": "instruction",
                "schedule_mode": "immediate",
                "profile_id": "builtin_range",
                "credential_id": "cred_w13",
                "instruction_column": "req",
            },
            files={"file": ("l3.csv", csv_l3, "text/csv")},
        )
        assert r_b.status_code == 201
        bid = r_b.json()["batch_id"]

        async def _drive() -> None:
            await ctx.batch_manager.tick()
            await ctx.batch_manager.drain_active_workers()

        _portal_run(client, _drive)

        # 行1 L3_PARKED 并立即归还席位；行2 正常 COMPLETED；旧审批单 EXPIRED_OR_STALE
        assert pool.pool_status()["active_sessions"] == 0
        det = client.get(f"/api/v1/batches/{bid}", headers=_auth_hdr(tok_op)).json()
        it1, it2 = det["items"][0], det["items"][1]
        assert it1["status"] == "SUSPENDED"
        assert it1["suspended_kind"] == "L3_PARKED"
        old_apr_id = it1["parked_approval_id"]
        assert old_apr_id
        assert ctx.state_store.get_approval_for_tenant(old_apr_id, tenant_id="tenant_a").status == "EXPIRED_OR_STALE"
        assert ctx.state_store.get_task_for_tenant(it1["task_id"], tenant_id="tenant_a").status == "NEEDS_RERUN"
        assert it2["status"] == "COMPLETED"
        done_task_id_row2 = it2["task_id"]

        # parked-snapshot 只读脱敏投影：批次创建者 / ADMIN（原 SCRIPT_ADMIN 槽位）可读，
        # 零 Key/hmac_digest/dom_hash/reconciliation_digest
        for tok in (tok_op, tok_admin, tok_aud):
            r_snap = client.get(f"/api/v1/batches/{bid}/items/1/parked-snapshot", headers=_auth_hdr(tok))
            assert r_snap.status_code == 200, r_snap.text
            snap_txt = r_snap.text
            assert "SuperSecretPasswordW13!" not in snap_txt
            assert "hmac_digest" not in snap_txt
            assert "dom_hash" not in snap_txt
            assert "reconciliation_digest" not in snap_txt
            assert r_snap.json()["original_approval_status"] == "EXPIRED_OR_STALE"

        # 权限越权（W13.4）：非创建者 USER / 其他 USER / 跨租户 -> 403
        assert client.get(f"/api/v1/batches/{bid}/items/1/parked-snapshot", headers=_auth_hdr(tok_apr)).status_code == 403
        assert client.get(f"/api/v1/batches/{bid}/items/1/parked-snapshot", headers=_auth_hdr(tok_op2)).status_code == 403
        assert client.get(f"/api/v1/batches/{bid}/items/1/parked-snapshot", headers=_auth_hdr(tok_b_op)).status_code == 403
        # 已完结（EXPIRED_OR_STALE）审批单仅发起人或 ADMIN 可读；同租户 USER 可读取但非 owner 403
        assert client.get(f"/api/v1/approvals/{old_apr_id}", headers=_auth_hdr(tok_op)).status_code == 200
        assert client.get(f"/api/v1/approvals/{old_apr_id}", headers=_auth_hdr(tok_admin)).status_code == 200
        assert client.get(f"/api/v1/approvals/{old_apr_id}", headers=_auth_hdr(tok_apr)).status_code == 403

        # 重放签批：创建者 replay 后产生新 task_id 与新鲜活 PENDING 审批单；鲜活审批待签时严禁二次重放
        r_rep = client.post(f"/api/v1/batches/{bid}/items/1/replay", headers=_auth_hdr(tok_op))
        assert r_rep.status_code == 200, r_rep.text
        rep_item = r_rep.json()
        assert rep_item["task_id"] != it1["task_id"]
        assert rep_item["attempts"] == 2
        assert rep_item["error_code"] == "PENDING_FRESH_L3_APPROVAL"

        r_rep2 = client.post(f"/api/v1/batches/{bid}/items/1/replay", headers=_auth_hdr(tok_op))
        assert r_rep2.status_code == 409, r_rep2.text
        assert r_rep2.json()["error_code"] == "ITEM_AWAITING_LIVE_APPROVAL"

        fresh_aprs = [a for a in client.get("/api/v1/approvals/pending", headers=_auth_hdr(tok_apr)).json() if a["task_id"] == rep_item["task_id"]]
        assert len(fresh_aprs) == 1
        fresh_apr_id = fresh_aprs[0]["approval_id"]
        assert fresh_apr_id != old_apr_id

        r_dec = client.post(
            f"/api/v1/approvals/{fresh_apr_id}/decision",
            headers=_auth_hdr(tok_apr),
            json={"decision": "APPROVE", "comment": "鲜活复核放行"},
        )
        assert r_dec.status_code == 200, r_dec.text
        assert resume_l3_calls == 1
        det_after = client.get(f"/api/v1/batches/{bid}", headers=_auth_hdr(tok_op)).json()
        assert det_after["items"][0]["status"] == "COMPLETED"
        assert det_after["status"] == "COMPLETED"

        # resume 绝不重跑已完成行（行 2 task_id 保持不变）
        r_res = client.post(f"/api/v1/batches/{bid}/resume", headers=_auth_hdr(tok_op), json={"retry_failed": True})
        assert r_res.status_code == 200
        assert r_res.json()["items"][1]["task_id"] == done_task_id_row2

        # TAKEOVER_HOLD 占席位 + 超时强释转 FAILED(TAKEOVER_TIMEOUT, error_retryable=True)
        r_to = client.post(
            "/api/v1/batches",
            headers=_auth_hdr(tok_op),
            data={"execution_mode": "instruction", "schedule_mode": "immediate", "profile_id": "builtin_range", "instruction_column": "req"},
            files={"file": ("to.csv", "req\nHIT_TAKEOVER\n".encode("utf-8"), "text/csv")},
        )
        to_bid = r_to.json()["batch_id"]
        _portal_run(client, _drive)
        det_to = client.get(f"/api/v1/batches/{to_bid}", headers=_auth_hdr(tok_op)).json()
        assert det_to["items"][0]["status"] == "SUSPENDED"
        assert det_to["items"][0]["suspended_kind"] == "TAKEOVER_HOLD"
        assert pool.pool_status()["active_sessions"] == 1

        _portal_run(
            client,
            lambda: ctx.task_manager.reap_expired_suspended_tasks(now=datetime.now(timezone.utc) + timedelta(seconds=120)),
        )
        assert pool.pool_status()["active_sessions"] == 0
        det_to2 = client.get(f"/api/v1/batches/{to_bid}", headers=_auth_hdr(tok_op)).json()
        assert det_to2["items"][0]["status"] == "FAILED"
        assert det_to2["items"][0]["error_code"] == "TAKEOVER_TIMEOUT"
        assert det_to2["items"][0]["error_retryable"] is True

        # 安全取消：pending 行 CANCELLED，已存在批次 cancel_requested=True
        op_user_w13 = ctx.task_manager.auth_store.authenticate_user("tenant_a", *users_a["OPERATOR"])
        assert op_user_w13 is not None
        c_detail = ctx.batch_manager.create_batch(
            user=op_user_w13,
            filename="c.csv",
            raw_bytes="req\nNORMAL A\nNORMAL B\n".encode("utf-8"),
            execution_mode="instruction",
            schedule_mode="immediate",
            profile_id="builtin_range",
            instruction_column_raw="req",
            schedule_background=False,
        )
        c_bid = c_detail.batch_id
        r_can = client.post(f"/api/v1/batches/{c_bid}/cancel", headers=_auth_hdr(tok_op))
        assert r_can.status_code == 200
        assert r_can.json()["status"] == "CANCELLED"
        assert all(i["status"] == "CANCELLED" for i in r_can.json()["items"])

        # 重启恢复 reconcile_interrupted_batches：RUNNING -> PENDING (attempts+1)，超限 -> FAILED
        rec_detail = ctx.batch_manager.create_batch(
            user=op_user_w13,
            filename="rec.csv",
            raw_bytes="req\nNORMAL R1\nNORMAL R2\n".encode("utf-8"),
            execution_mode="instruction",
            schedule_mode="immediate",
            profile_id="builtin_range",
            instruction_column_raw="req",
            schedule_background=False,
        )
        rec_bid = rec_detail.batch_id
        it_r1 = ctx.state_store.claim_next_pending_batch_item(rec_bid)
        it_r2 = ctx.state_store.claim_next_pending_batch_item(rec_bid)
        assert it_r1 is not None and it_r2 is not None
        ctx.state_store.update_batch_item_and_recompute(it_r2.item_id, attempts=2)
        ctx.batch_manager.reconcile_interrupted_batches()
        det_rec = client.get(f"/api/v1/batches/{rec_bid}", headers=_auth_hdr(tok_op)).json()
        assert det_rec["items"][0]["status"] == "PENDING"
        assert det_rec["items"][0]["attempts"] == 2
        assert det_rec["items"][1]["status"] == "FAILED"
        assert det_rec["items"][1]["error_code"] == "SERVER_RESTART_RETRIES_EXHAUSTED"

        # 停靠 TTL 到期转 EXPIRED (PARKED_TTL_EXPIRED)
        r_ttl = client.post(
            "/api/v1/batches",
            headers=_auth_hdr(tok_op),
            data={"execution_mode": "instruction", "schedule_mode": "immediate", "profile_id": "builtin_range", "instruction_column": "req"},
            files={"file": ("ttl.csv", "req\nHIT_L3 过期测试\n".encode("utf-8"), "text/csv")},
        )
        ttl_bid = r_ttl.json()["batch_id"]
        _portal_run(client, _drive)
        ctx.state_store.expire_parked_batch_items(
            parked_ttl_sec=cfg.batch_parked_ttl_sec,
            now=datetime.now(timezone.utc) + timedelta(seconds=cfg.batch_parked_ttl_sec + 60),
        )
        det_ttl = client.get(f"/api/v1/batches/{ttl_bid}", headers=_auth_hdr(tok_op)).json()
        assert det_ttl["items"][0]["status"] == "EXPIRED"
        assert det_ttl["items"][0]["error_code"] == "PARKED_TTL_EXPIRED"


def test_w13_04_budget_circuit_break_and_three_state_tenant_cost(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path, BATCH_MAX_COST_RMB="1.0000")
    app = create_backend_app(
        settings=cfg,
        jwt_secret="W13_Jwt_Secret_Key_32_Bytes_Minimum!!",
        approval_hmac_secret="W13_Hmac_Secret_Key_32_Bytes_Minimum!",
        vault_master_key="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    pool = _W13StubPool(cfg, ctx.browser_pool.allowlist_guard)
    ctx.browser_pool = pool
    ctx.task_manager.browser_pool = pool
    users = _seed_tenant_users(app, "tenant_a")

    async def _costly_run(session: Any, **kwargs: Any) -> AgentRunState:
        return _make_run_state(
            task_id=kwargs["task_id"],
            status="COMPLETED",
            tier="balanced",
            instruction=kwargs["instruction"],
            total_cost_rmb=Decimal("0.3000"),
            model_source="CATALOG",
            tenant_cost_status="UNKNOWN",
            receipt_summary={"step": "done"},
            tenant_id=kwargs["tenant_id"],
        )

    ctx.orchestrator.run_task = _costly_run  # type: ignore[method-assign]

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users["OPERATOR"])
        r_b = client.post(
            "/api/v1/batches",
            headers=_auth_hdr(tok_op),
            data={
                "execution_mode": "instruction",
                "schedule_mode": "immediate",
                "profile_id": "builtin_range",
                "instruction_column": "req",
                "max_cost_rmb": "0.3000",
            },
            files={"file": ("budget.csv", "req\nR1\nR2\n".encode("utf-8"), "text/csv")},
        )
        assert r_b.status_code == 201
        bid = r_b.json()["batch_id"]

        async def _step() -> None:
            await ctx.batch_manager.tick()
            await ctx.batch_manager.drain_active_workers()

        _portal_run(client, _step)
        det1 = client.get(f"/api/v1/batches/{bid}", headers=_auth_hdr(tok_op)).json()
        assert det1["status"] == "PENDING_BUDGET"
        assert det1["platform_cost_rmb"] == "0.3000"
        assert det1["completed_rows"] == 1
        assert det1["pending_rows"] == 1
        assert det1["tenant_cost_status"] == "UNKNOWN"
        assert det1["tenant_cost_rmb"] is None

        # float / 超平台上限拒绝
        r_flt = client.post(
            f"/api/v1/batches/{bid}/resume",
            headers=_auth_hdr(tok_op),
            content=json.dumps({"max_cost_rmb": 0.8}),
        )
        assert r_flt.status_code == 422

        r_over = client.post(
            f"/api/v1/batches/{bid}/resume",
            headers=_auth_hdr(tok_op),
            json={"max_cost_rmb": "5.0000"},
        )
        assert r_over.status_code == 422

        # 合法提高 Decimal 上限后继续跑完
        r_ok = client.post(
            f"/api/v1/batches/{bid}/resume",
            headers=_auth_hdr(tok_op),
            json={"max_cost_rmb": "0.9000"},
        )
        assert r_ok.status_code == 200
        _portal_run(client, _step)
        det2 = client.get(f"/api/v1/batches/{bid}", headers=_auth_hdr(tok_op)).json()
        assert det2["status"] == "COMPLETED"
        assert det2["platform_cost_rmb"] == "0.6000"


def test_w13_05_offpeak_scheduler_and_llm_gateway_v2_no_model_swap(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_backend_app(
        settings=cfg,
        jwt_secret="W13_Jwt_Secret_Key_32_Bytes_Minimum!!",
        approval_hmac_secret="W13_Hmac_Secret_Key_32_Bytes_Minimum!",
        vault_master_key="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    pool = _W13StubPool(cfg, ctx.browser_pool.allowlist_guard)
    ctx.browser_pool = pool
    ctx.task_manager.browser_pool = pool
    users = _seed_tenant_users(app, "tenant_a")

    recorded_routes: list[RouteSelection] = []

    def _fake_transport(route: RouteSelection, messages: list[dict[str, Any]], temp: float, timeout: float) -> dict[str, Any]:
        recorded_routes.append(route)
        return {
            "content": json.dumps(
                {
                    "status": "READY",
                    "objective_summary": "ok",
                    "missing_info_questions": [],
                    "amount_columns": [],
                    "quantity_columns": [],
                    "planned_steps": [{"step_no": 1, "goal": "执行填报", "expected_phase": "BUSINESS", "target_field_keys": []}],
                    "expected_fields": [],
                }
            ),
            "prompt_tokens": 1000,
            "vision_tokens": 0,
            "completion_tokens": 1000,
        }

    ctx.llm_gateway._transport = _fake_transport  # type: ignore[assignment]

    # 1) Direct gateway checks: chat_structured_with_repair passthrough + GLM offpeak fallback
    dt_0230 = datetime(2026, 11, 29, 2, 30, tzinfo=_BJ_TZ)
    dt_0805 = datetime(2026, 11, 29, 8, 5, tzinfo=_BJ_TZ)
    dt_1400 = datetime(2026, 11, 29, 14, 0, tzinfo=_BJ_TZ)

    _, resps = ctx.llm_gateway.chat_structured_with_repair(
        [{"role": "user", "content": "hi"}],
        TaskPlanSchema,
        is_batch=True,
        now_local=dt_0230,
    )
    assert resps[0].route.channel == "batch_offpeak"
    assert resps[0].route.is_offpeak_active is True
    assert resps[0].route.price_in_per_1k == Decimal("0.0010")
    assert resps[0].route.price_out_per_1k == Decimal("0.0040")

    # 显式 GLM-5.3-Flash 在窗内不换成 DeepSeek、不抛 KeyError，回落 text 频道
    from core.llm_gateway import TenantLLMContext

    r_glm_ctx = ctx.llm_gateway.resolve_route(
        "text",
        is_batch=True,
        now_local=dt_0230,
        tenant_llm_context=TenantLLMContext(
            tenant_id="t_glm",
            enabled=True,
            model_source="CATALOG",
            text_model="zai-org/GLM-5.3-Flash",
        ),
    )
    assert r_glm_ctx.model_name == "zai-org/GLM-5.3-Flash"
    assert r_glm_ctx.channel == "text"
    assert r_glm_ctx.is_offpeak_active is False

    r_glm_ov = ctx.llm_gateway.resolve_route(
        "text",
        model_override="zai-org/GLM-5.3-Flash",
        is_batch=True,
        now_local=dt_0230,
    )
    assert r_glm_ov.model_name == "zai-org/GLM-5.3-Flash"
    assert r_glm_ov.channel == "text"
    assert r_glm_ov.is_offpeak_active is False

    # 2) Offpeak 调度端到端（全注入 now_local，0 sleep）
    async def _fake_run_offpeak(session: Any, **kwargs: Any) -> AgentRunState:
        tid = kwargs["task_id"]
        with ctx.orchestrator.bind_task_runtime(
            tid,
            tenant_llm_context=kwargs.get("tenant_llm_context"),
            is_batch=kwargs.get("is_batch", False),
            now_local=kwargs.get("now_local"),
        ):
            _, call_resps = ctx.orchestrator.task_planner.create_plan(
                kwargs["instruction"],
                is_batch=kwargs.get("is_batch", False),
                now_local=kwargs.get("now_local"),
                tenant_llm_context=kwargs.get("tenant_llm_context"),
            )
            ctx.orchestrator._record_offpeak_responses(tid, call_resps)
            return _make_run_state(
                task_id=tid,
                status="COMPLETED",
                tier="balanced",
                instruction=kwargs["instruction"],
                total_cost_rmb=call_resps[0].cost_rmb,
                receipt_summary={"channel": call_resps[0].route.channel},
                tenant_id=kwargs["tenant_id"],
            )

    ctx.orchestrator.run_task = _fake_run_offpeak  # type: ignore[method-assign]

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users["OPERATOR"])
        detail = ctx.batch_manager.create_batch(
            user=ctx.task_manager.auth_store.authenticate_user("tenant_a", *users["OPERATOR"]),  # type: ignore[arg-type]
            filename="offpeak.csv",
            raw_bytes="req\n第1行\n第2行\n".encode("utf-8"),
            execution_mode="instruction",
            schedule_mode="offpeak",
            profile_id="builtin_range",
            instruction_column_raw="req",
            now_local=dt_1400,
            schedule_background=False,
        )
        bid = detail.batch_id
        assert detail.status == "WAITING_OFFPEAK"

        # 窗外 tick(14:00) 不领行
        assert _portal_run(client, lambda: ctx.batch_manager.tick(now_local=dt_1400, max_dispatches=1)) == 0

        # 02:30 窗内启动第 1 行 -> batch_offpeak 半价
        assert _portal_run(client, lambda: ctx.batch_manager.tick(now_local=dt_0230, max_dispatches=1)) == 1
        _portal_run(client, ctx.batch_manager.drain_active_workers)

        # 跨 08:05 窗外继续跑完第 2 行（不掐断），且第 2 行回落 text 频道
        assert _portal_run(client, lambda: ctx.batch_manager.tick(now_local=dt_0805, max_dispatches=1)) == 1
        _portal_run(client, ctx.batch_manager.drain_active_workers)

        det_done = client.get(f"/api/v1/batches/{bid}", headers=_auth_hdr(tok_op)).json()
        assert det_done["status"] == "COMPLETED"
        it1, it2 = det_done["items"][0], det_done["items"][1]
        assert it1["is_offpeak_routed"] is True
        assert it1["receipt_summary"]["channel"] == "batch_offpeak"
        assert it1["platform_cost_rmb"] == "0.0050"
        assert it2["is_offpeak_routed"] is False
        assert it2["receipt_summary"]["channel"] == "text"
        assert Decimal(it2["platform_cost_rmb"]) > Decimal(it1["platform_cost_rmb"])


def test_w13_06_compliance_report_export_security_pdf_zip_and_synthetic_ids(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    fake_pdf = _FakePdfRenderer(unavailable=False)
    app = create_backend_app(
        settings=cfg,
        jwt_secret="W13_Jwt_Secret_Key_32_Bytes_Minimum!!",
        approval_hmac_secret="W13_Hmac_Secret_Key_32_Bytes_Minimum!",
        vault_master_key="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        start_background_reaper=False,
        pdf_renderer=fake_pdf,
    )
    ctx = app.state.backend_ctx
    pool = _W13StubPool(cfg, ctx.browser_pool.allowlist_guard)
    ctx.browser_pool = pool
    ctx.task_manager.browser_pool = pool

    users_a = _seed_tenant_users(app, "tenant_a")
    users_b = _seed_tenant_users(app, "tenant_b", prefix="b_")

    # 保存 BYOK API key 确认报告不泄露密钥明文
    ctx.auth_store.upsert_tenant_model_config(
        tenant_id="tenant_a",
        enabled=True,
        preferred_channel_env=None,
        text_model="byok-model-x",
        vision_model=None,
        model_source="BYOK",
        require_byok_vision=False,
        custom_base_url="https://llm.example.com/v1",
        api_key="BYOK_SUPER_SECRET_KEY_1234",
        api_key_action="set",
        default_tier=None,
        default_max_steps=None,
        default_max_vision_calls=None,
        default_max_cost_rmb=None,
        tenant_price_in_per_1k="0.0020",
        tenant_price_out_per_1k="0.0040",
        updated_by="admin",
    )

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users_a["OPERATOR"])
        tok_admin = _login(client, "tenant_a", *users_a["SCRIPT_ADMIN"])
        tok_aud = _login(client, "tenant_a", *users_a["AUDITOR"])
        tok_b_aud = _login(client, "tenant_b", *users_b["AUDITOR"])

        ctx.auth_store.create_user(tenant_id="tenant_a", username="op2", password="Pass_op2_2026!", role="USER")
        tok_op2 = _login(client, "tenant_a", "op2", "Pass_op2_2026!")

        async def _fake_exec_for_export(session: Any, **kwargs: Any) -> AgentRunState:
            return _make_run_state(
                task_id=kwargs["task_id"],
                status="COMPLETED",
                tier="balanced",
                instruction=kwargs["instruction"],
                total_cost_rmb=Decimal("0.0100"),
                model_source="BYOK",
                has_byok_usage=True,
                tenant_cost_rmb=Decimal("0.0060"),
                tenant_cost_status="MEASURED",
                receipt_summary={
                    "receipt_no": "EXP_001",
                    "comparisons": [
                        {
                            "field_key": "amount_yuan",
                            "label": "申报金额",
                            "kind": "decimal",
                            "expected_value": "100.00",
                            "actual_value": "100.00",
                            "matched": True,
                            "diff_yuan": "0.00",
                        }
                    ],
                },
                tenant_id=kwargs["tenant_id"],
            )

        ctx.orchestrator.run_task = _fake_exec_for_export  # type: ignore[method-assign]

        r_b = client.post(
            "/api/v1/batches",
            headers=_auth_hdr(tok_op),
            data={"execution_mode": "instruction", "schedule_mode": "immediate", "profile_id": "builtin_range", "instruction_column": "req"},
            files={"file": ("exp.csv", "req\n导出测试行\n".encode("utf-8"), "text/csv")},
        )
        assert r_b.status_code == 201
        bid = r_b.json()["batch_id"]
        _portal_run(client, ctx.batch_manager.tick)
        _portal_run(client, ctx.batch_manager.drain_active_workers)

        det = client.get(f"/api/v1/batches/{bid}", headers=_auth_hdr(tok_op)).json()
        tid = det["items"][0]["task_id"]

        # 写入 1 帧 ON_DISK 截图帧（模拟任务帧与保留状态）
        im = Image.new("RGB", (64, 64), (10, 20, 30))
        img_buf = io.BytesIO()
        im.save(img_buf, format="PNG")
        import hashlib

        rel_p = f"{tid}/step_0.webp"
        abs_p = ctx.frame_store.resolve_frame_path(rel_p)
        abs_p.parent.mkdir(parents=True, exist_ok=True)
        abs_p.write_bytes(img_buf.getvalue())
        sha = hashlib.sha256(img_buf.getvalue()).hexdigest()
        ctx.audit_gateway.append_tenant_event(
            tenant_id="tenant_a",
            task_id=tid,
            actor_role="SYSTEM",
            actor_id="w13-test",
            event_kind=AuditEventKind.FRAME_CAPTURED,
            payload={"step_index": 0},
            frame_id="frm_w13_ok",
            frame_rel_path=rel_p,
            frame_sha256=sha,
        )

        # 1) HTML / PDF / ZIP 导出含 7 项，非 AUDITOR 链校验仅 valid: bool，业务池未被调用
        pool_acquire_before = pool.acquire_calls
        r_html_op = client.get(f"/api/v1/audit/tasks/{tid}/export?format=html", headers=_auth_hdr(tok_op))
        assert r_html_op.status_code == 200
        assert "SELF_REPORTED" in r_html_op.text
        assert "100.00" in r_html_op.text
        assert "first_broken_seq" not in r_html_op.text
        assert "BYOK_SUPER_SECRET_KEY_1234" not in r_html_op.text
        assert str(tmp_path) not in r_html_op.text

        r_zip_aud = client.get(f"/api/v1/audit/tasks/{tid}/export?format=zip", headers=_auth_hdr(tok_aud))
        assert r_zip_aud.status_code == 200
        assert pool.acquire_calls == pool_acquire_before  # 独立 PdfRenderer 未占业务池席位
        with zipfile.ZipFile(io.BytesIO(r_zip_aud.content), "r") as zf:
            names = zf.namelist()
            assert names == sorted(names)
            assert "manifest.json" in names and "report.html" in names and "report.pdf" in names
            assert "frames/frm_w13_ok.webp" in names
            for info in zf.infolist():
                assert info.date_time == (2026, 1, 1, 0, 0, 0)
            manifest_aud = json.loads(zf.read("manifest.json").decode("utf-8"))
            assert "first_broken_seq" in manifest_aud["chain_verification"]

        r_zip_op = client.get(f"/api/v1/batches/{bid}/export?format=zip", headers=_auth_hdr(tok_op))
        assert r_zip_op.status_code == 200
        with zipfile.ZipFile(io.BytesIO(r_zip_op.content), "r") as zf:
            manifest_op = json.loads(zf.read("manifest.json").decode("utf-8"))
            assert manifest_op["chain_verification"] == {"valid": True}
            assert "first_broken_seq" not in manifest_op["chain_verification"]

        # 2) 审计链记录 AUDIT_REPORT_EXPORTED
        tl_entries = ctx.chain_store.list_entries(task_id=tid)
        assert any(
            e.event_kind == AuditEventKind.ACTION_EXECUTED and "AUDIT_REPORT_EXPORTED" in e.payload_json
            for e in tl_entries
        )

        # 3) 越权角色 / 跨租户拦截 / 合成 ID 404
        assert client.get(f"/api/v1/batches/{bid}/export?format=html", headers=_auth_hdr(tok_op2)).status_code == 403
        assert client.get(f"/api/v1/batches/{bid}/export?format=html", headers=_auth_hdr(tok_b_aud)).status_code == 403
        assert client.get("/api/v1/audit/tasks/model_config:tenant_a/export?format=html", headers=_auth_hdr(tok_aud)).status_code == 404
        assert client.get("/api/v1/audit/tasks/script-gov:sc_1/export?format=html", headers=_auth_hdr(tok_aud)).status_code == 404

        # 4) PDF 渲染不可用返回 503 PDF_RENDERER_UNAVAILABLE（绝不静默降级或占池）
        fake_pdf.unavailable = True
        r_503 = client.get(f"/api/v1/audit/tasks/{tid}/export?format=pdf", headers=_auth_hdr(tok_aud))
        assert r_503.status_code == 503
        assert r_503.json()["error_code"] == "PDF_RENDERER_UNAVAILABLE"
        assert pool.acquire_calls == pool_acquire_before
        fake_pdf.unavailable = False

        # 5) 磁盘帧被篡改 -> 409 AUDIT_FRAME_TAMPERED + SECURITY_ALERT
        abs_p.write_bytes(b"TAMPERED_BYTES")
        r_tamper = client.get(f"/api/v1/audit/tasks/{tid}/export?format=zip", headers=_auth_hdr(tok_admin))
        assert r_tamper.status_code == 409
        assert r_tamper.json()["error_code"] == "AUDIT_FRAME_TAMPERED"
        assert any(e.event_kind == AuditEventKind.SECURITY_ALERT for e in ctx.chain_store.list_entries(task_id=tid))


def test_w13_07_replay_double_submit_guard_cancelled_guard_and_offpeak_config_integrity(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_backend_app(
        settings=cfg,
        jwt_secret="W13_Jwt_Secret_Key_32_Bytes_Minimum!!",
        approval_hmac_secret="W13_Hmac_Secret_Key_32_Bytes_Minimum!",
        vault_master_key="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        start_background_reaper=False,
    )
    ctx = app.state.backend_ctx
    pool = _W13StubPool(cfg, ctx.browser_pool.allowlist_guard)
    ctx.browser_pool = pool
    ctx.task_manager.browser_pool = pool
    users = _seed_tenant_users(app, "tenant_a")

    async def _park_only_run(session: Any, **kwargs: Any) -> AgentRunState:
        tid = kwargs["task_id"]
        pkt = _make_stub_l3_packet(
            tid,
            f"apr_{tid}",
            authority=ctx.executor.approval_authority,
            initiator_id=str(kwargs.get("actor_id") or "u_op"),
        )
        return _make_run_state(
            task_id=tid,
            status="PENDING_HUMAN_APPROVAL",
            tier="balanced",
            instruction=kwargs["instruction"],
            pending_l3_packet=pkt,
            tenant_id=kwargs["tenant_id"],
        )

    ctx.orchestrator.run_task = _park_only_run  # type: ignore[method-assign]

    with TestClient(app) as client:
        tok_op = _login(client, "tenant_a", *users["OPERATOR"])
        op_user = ctx.task_manager.auth_store.authenticate_user("tenant_a", *users["OPERATOR"])
        assert op_user is not None
        detail = ctx.batch_manager.create_batch(
            user=op_user,
            filename="cancel_parked.csv",
            raw_bytes="req\n停靠后取消\n未开始行\n".encode("utf-8"),
            execution_mode="instruction",
            schedule_mode="immediate",
            profile_id="builtin_range",
            instruction_column_raw="req",
            schedule_background=False,
        )
        bid = detail.batch_id
        _portal_run(client, lambda: ctx.batch_manager.tick(max_dispatches=1))
        _portal_run(client, ctx.batch_manager.drain_active_workers)

        r_can = client.post(f"/api/v1/batches/{bid}/cancel", headers=_auth_hdr(tok_op))
        assert r_can.status_code == 200
        assert r_can.json()["status"] == "CANCELLED"

        # 已取消批次即便含 L3_PARKED 行，重放与续跑均必须 409 BATCH_CANCELLED 拒绝
        r_rep = client.post(f"/api/v1/batches/{bid}/items/1/replay", headers=_auth_hdr(tok_op))
        assert r_rep.status_code == 409
        assert r_rep.json()["error_code"] == "BATCH_CANCELLED"

        r_res = client.post(f"/api/v1/batches/{bid}/resume", headers=_auth_hdr(tok_op), json={"retry_failed": True})
        assert r_res.status_code == 409
        assert r_res.json()["error_code"] == "BATCH_CANCELLED"

    # batch_offpeak 配置损坏（缺少 default_model）不得被吞掉误回落 text
    broken_cfg = ctx.llm_gateway._get_config()
    orig_default = broken_cfg["environments"]["demo"]["channels"]["batch_offpeak"].pop("default_model")
    try:
        dt_0230 = datetime(2026, 11, 29, 2, 30, tzinfo=_BJ_TZ)
        with pytest.raises(KeyError):
            ctx.llm_gateway.resolve_route(
                "text",
                model_override="zai-org/GLM-5.3-Flash",
                is_batch=True,
                now_local=dt_0230,
            )
    finally:
        broken_cfg["environments"]["demo"]["channels"]["batch_offpeak"]["default_model"] = orig_default
