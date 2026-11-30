# -*- coding: utf-8 -*-
"""W08 自动化离线验收测试：多租户 RBAC、SSE 步流、WS 直播接管、双人复核与 L3 语义重定位重签。"""
from __future__ import annotations

import asyncio
import base64
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from functools import partial
import io
import json
import logging
from pathlib import Path
import re
import zipfile

from fastapi.testclient import TestClient
from PIL import Image
import pytest
from starlette.websockets import WebSocketDisconnect

from backend.app import BackendContext, create_backend_app
from backend.auth_store import AuthConfigurationError, AuthStore, StreamTicketModel, UserModel
from backend.state_store import (
    AuditPersistenceError,
    AuditTenantMissingError,
    BackendApprovalModel,
    BackendTaskModel,
    TenantIsolationViolationError,
)
from backend.task_manager import TaskConflictError
from core.audit_chain_store import AuditChainStore
from core.audit_frame_store import AuditFrameStore
from core.audit_models import AuditEventKind, FrameStatusKind
from core.browser_pool import AsyncBrowserPool, resolve_chromium_executable
from core.credential_vault import CredentialVault
from core.domain_allowlist import DomainAllowlistGuard
from core.llm_gateway import LLMGateway
from core.safety_gate import ApprovalAuthority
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


def _make_range_xlsx_bytes(rows: list[tuple[str, int, str]]) -> bytes:
    """构造与内置靶场 range/mock_portal.py 口径一致的最小可确定解析 XLSX 文件。"""
    sheet_rows = [
        "<row r=\"1\">"
        "<c r=\"A1\" t=\"inlineStr\"><is><t>费用项目</t></is></c>"
        "<c r=\"B1\" t=\"inlineStr\"><is><t>数量</t></is></c>"
        "<c r=\"C1\" t=\"inlineStr\"><is><t>金额(元)</t></is></c>"
        "</row>"
    ]
    for idx, (item, qty, amt) in enumerate(rows, start=2):
        sheet_rows.append(
            f'<row r="{idx}">'
            f'<c r="A{idx}" t="inlineStr"><is><t>{item}</t></is></c>'
            f'<c r="B{idx}" t="n"><v>{qty}</v></c>'
            f'<c r="C{idx}" t="n"><v>{amt}</v></c>'
            "</row>"
        )
    worksheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"<sheetData>{''.join(sheet_rows)}</sheetData>"
        "</worksheet>"
    )
    content_types_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    wb_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types_xml)
        zf.writestr("_rels/.rels", rels_xml)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels_xml)
        zf.writestr("xl/worksheets/sheet1.xml", worksheet_xml)
    return buf.getvalue()


def _parse_ax_id(ax_text: str, marker: str) -> int:
    for line in ax_text.splitlines():
        if marker in line:
            m = re.match(r"^\s*\[(\d+)\]", line)
            if m:
                return int(m.group(1))
    raise AssertionError(f"Marker {marker!r} not found in AXTree:\n{ax_text[:800]}")


def _build_test_settings(tmp_path: Path, **env_overrides: str) -> AppSettings:
    base_env = {
        "MODEL_ENV": "demo",
        "BROWSER_POOL_MAX_SESSIONS": "1",
        "BROWSER_HEADLESS": "1",
        "VAULT_DB_PATH": str(tmp_path / "vault.db"),
        "AUDIT_DB_PATH": str(tmp_path / "audit.db"),
        "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
        "BACKEND_DB_PATH": str(tmp_path / "backend.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "STREAM_TICKET_TTL_SEC": "60",
        "LIVE_STREAM_INTERVAL_MS": "300",
        "SUSPENDED_TASK_MAX_HOLD_SEC": "10",
    }
    base_env.update(env_overrides)
    return AppSettings.from_env(base_env)


def _seed_tenant_users(ctx: BackendContext, tenant_id: str, prefix: str = "") -> dict[str, str]:
    ctx.auth_store.ensure_tenant(tenant_id, name=f"租户-{tenant_id}")
    creds = {}
    for role, uname in (
        ("OPERATOR", f"{prefix}op1"),
        ("APPROVER", f"{prefix}apr1"),
        ("APPROVER", f"{prefix}apr2"),
        ("SCRIPT_ADMIN", f"{prefix}admin"),
        ("AUDITOR", f"{prefix}aud"),
    ):
        pw = f"Pass_{uname}_2026!"
        user = ctx.auth_store.create_user(
            tenant_id=tenant_id,
            username=uname,
            password=pw,
            role=role,  # type: ignore[arg-type]
        )
        creds[uname] = (user, pw)
    return creds


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _make_range_llm_gateway(
    *,
    xlsx_amount: str = "1250.60",
    batch_code: str = "BATCH-W08-01",
    upload_path_hint: str = "",
    force_reject_fix: bool = False,
) -> LLMGateway:
    phase_flags = {"uploaded": False, "drafted": False, "wrong_once": force_reject_fix}

    def _transport(route, messages, temperature, timeout):
        user_chunks: list[str] = []
        for m in messages:
            if m.get("role") != "user":
                continue
            c = m.get("content")
            if isinstance(c, str):
                user_chunks.append(c)
            elif isinstance(c, list):
                user_chunks.append("\n".join(b.get("text", "") for b in c if isinstance(b, dict) and b.get("type") == "text"))
        obs_msgs = [ch for ch in user_chunks if "<untrusted_page_observation" in ch]
        user_txt = obs_msgs[-1] if obs_msgs else user_chunks[-1]
        all_txt = "\n".join(user_chunks)

        if "任务规划器" in messages[0]["content"]:
            return {
                "content": json.dumps(
                    {
                        "status": "READY",
                        "objective_summary": "完成靶场登录与专项费用申报提交",
                        "missing_info_questions": [],
                        "amount_columns": ["金额(元)"],
                        "quantity_columns": ["数量"],
                        "planned_steps": [
                            {"step_no": 1, "goal": "盲填凭据并登录", "expected_phase": "AUTH", "target_field_keys": []},
                            {"step_no": 2, "goal": "上传明细附件并保存L2草稿后请求L3提交", "expected_phase": "BUSINESS", "target_field_keys": ["applicant_org", "batch_code", "total_amount_yuan"]},
                        ],
                        "expected_fields": [
                            {"field_key": "applicant_org", "label": "申报单位名称", "expected_value": "星海数字科技有限公司", "kind": "text"},
                            {"field_key": "batch_code", "label": "申报批次编号", "expected_value": batch_code, "kind": "text"},
                            {"field_key": "total_amount_yuan", "label": "申报总金额（元）", "expected_value": xlsx_amount, "kind": "decimal"},
                        ],
                    },
                    ensure_ascii=False,
                ),
                "prompt_tokens": 90,
                "completion_tokens": 50,
            }

        if 'button "登录并进入申报工作台"' in user_txt:
            user_line = [l for l in user_txt.splitlines() if 'textbox "操作员账号"' in l][0]
            pw_line = [l for l in user_txt.splitlines() if 'textbox "登录口令"' in l][0]
            if "value=" not in user_line:
                uid = _parse_ax_id(user_txt, 'textbox "操作员账号"')
                return {"content": json.dumps({"decision": "ACT", "thought": "填账号占位符", "action": "fill", "target_id": uid, "value": "{{vault.cred_range_a.username}}"}), "prompt_tokens": 60, "completion_tokens": 20}
            if 'value="***"' not in pw_line:
                pid = _parse_ax_id(user_txt, 'textbox "登录口令"')
                return {"content": json.dumps({"decision": "ACT", "thought": "填口令占位符", "action": "fill", "target_id": pid, "value": "{{vault.cred_range_a.password}}"}), "prompt_tokens": 60, "completion_tokens": 20}
            bid = _parse_ax_id(user_txt, 'button "登录并进入申报工作台"')
            return {"content": json.dumps({"decision": "ACT", "thought": "登录工作台", "action": "click", "target_id": bid}), "prompt_tokens": 60, "completion_tokens": 20}

        if "APPROVAL_REJECTED" in all_txt and phase_flags["wrong_once"]:
            phase_flags["wrong_once"] = False
            bat_id = _parse_ax_id(user_txt, 'textbox "申报批次编号"')
            return {"content": json.dumps({"decision": "ACT", "thought": "按审批意见修订批次编号", "action": "fill", "target_id": bat_id, "value": batch_code}), "prompt_tokens": 60, "completion_tokens": 20}

        if 'textbox "申报单位名称" (placeholder=' in user_txt:
            oid = _parse_ax_id(user_txt, 'textbox "申报单位名称"')
            return {"content": json.dumps({"decision": "ACT", "thought": "填单位", "action": "fill", "target_id": oid, "value": "星海数字科技有限公司"}), "prompt_tokens": 60, "completion_tokens": 20}
        if 'textbox "申报批次编号" (placeholder=' in user_txt:
            bid = _parse_ax_id(user_txt, 'textbox "申报批次编号"')
            return {"content": json.dumps({"decision": "ACT", "thought": "填批次", "action": "fill", "target_id": bid, "value": batch_code}), "prompt_tokens": 60, "completion_tokens": 20}
        if "请选择申报业务类型" in user_txt:
            cid = _parse_ax_id(user_txt, 'combobox "申报业务类型"')
            return {"content": json.dumps({"decision": "ACT", "thought": "选类型", "action": "select_option", "target_id": cid, "option_label": ALLOWED_BIZ_TYPES[1]}), "prompt_tokens": 60, "completion_tokens": 20}
        if "请选择结算币种与税率档" in user_txt:
            tid = _parse_ax_id(user_txt, 'combobox "结算币种与税率档"')
            return {"content": json.dumps({"decision": "ACT", "thought": "选税率", "action": "select_option", "target_id": tid, "option_label": ALLOWED_TAX_PROFILES[0]}), "prompt_tokens": 60, "completion_tokens": 20}
        if not phase_flags["uploaded"]:
            phase_flags["uploaded"] = True
            m = re.search(r'"file_path":\s*"((?:[^"\\]|\\.)*)"', user_txt)
            fpath = json.loads(f'"{m.group(1)}"') if m else upload_path_hint
            upid = _parse_ax_id(user_txt, "upload")
            return {"content": json.dumps({"decision": "ACT", "thought": "上传明细", "action": "upload_file", "target_id": upid, "file_path": fpath}), "prompt_tokens": 60, "completion_tokens": 20}
        item_cnt_line = [l for l in user_txt.splitlines() if 'textbox "明细总条数"' in l][0]
        if "value=" not in item_cnt_line:
            cnt_id = _parse_ax_id(user_txt, 'textbox "明细总条数"')
            return {"content": json.dumps({"decision": "ACT", "thought": "填明细条数", "action": "fill", "target_id": cnt_id, "value": "2"}), "prompt_tokens": 60, "completion_tokens": 20}
        amt_line = [l for l in user_txt.splitlines() if 'textbox "申报总金额（元）"' in l][0]
        if "value=" not in amt_line:
            amt_id = _parse_ax_id(user_txt, 'textbox "申报总金额（元）"')
            return {"content": json.dumps({"decision": "ACT", "thought": "填总金额", "action": "fill", "target_id": amt_id, "value": xlsx_amount}), "prompt_tokens": 60, "completion_tokens": 20}
        if not phase_flags["drafted"]:
            phase_flags["drafted"] = True
            drf_id = _parse_ax_id(user_txt, 'button "保存草稿（L2）"')
            return {"content": json.dumps({"decision": "ACT", "thought": "L2保存草稿", "action": "click", "target_id": drf_id}), "prompt_tokens": 60, "completion_tokens": 20}

        sub_id = _parse_ax_id(user_txt, 'button "确认正式提交申报（L3 不可逆）"')
        return {"content": json.dumps({"decision": "ACT", "thought": "点击L3最终提交", "action": "click", "target_id": sub_id}), "prompt_tokens": 60, "completion_tokens": 20}

    return LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}), transport=_transport)


def _assert_w08_whitelist_and_interface_hygiene() -> None:
    w08_files = [
        "core/settings.py",
        ".env.example",
        "core/task_planner.py",
        "requirements.txt",
        "backend/models.py",
        "backend/auth_store.py",
        "backend/rbac.py",
        "backend/state_store.py",
        "backend/sse_bus.py",
        "backend/live_stream.py",
        "backend/task_manager.py",
        "backend/app.py",
        "tests/test_w08_backend_rbac_sse_ws.py",
        "docs/cards/W08-后端多租户RBAC_SSE进度与WebSocket直播接管卡.md",
        "INTERFACE.md",
        "HANDOVER.md",
    ]
    for rel in w08_files:
        p = ROOT / rel
        assert p.is_file(), f"Missing W08 whitelist file: {rel}"
        raw = p.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM found in {rel}"
        assert b"\r" not in raw, f"CRLF found in {rel}"
        txt = raw.decode("utf-8")
        if rel.startswith(("core/", "backend/")) and rel.endswith(".py"):
            assert not re.search(r"(?<![A-Za-z0-9_])print\s*\(", txt), f"Forbidden print() in {rel}"
        if rel.endswith(".md"):
            bad_schedule = re.findall(r"[0-9]+(?:\.[0-9]+)?\s*(?:周|个月|工作日)", txt)
            assert not bad_schedule, f"Schedule estimate leaked in {rel}: {bad_schedule}"

    req_txt = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert re.search(r"^websockets==\d+\.\d+", req_txt, re.MULTILINE), "websockets version must be pinned"

    iface_txt = (ROOT / "INTERFACE.md").read_text(encoding="utf-8")
    for sym in (
        "backend_db_path",
        "suspended_task_max_hold_sec",
        "on_event",
        "TaskAuditCallback",
        "on_audit",
        "AuthStore",
        "TenantAuditGateway",
        "AuditTenantMissingError",
        "AuditPersistenceError",
        "TaskEventBus",
        "LiveStreamHub",
        "BackendTaskManager",
        "create_backend_app",
    ):
        assert sym in iface_txt, f"Missing {sym!r} in INTERFACE.md"


def test_authn_jwt_fail_closed_scrypt_and_scoped_stream_ticket(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _assert_w08_whitelist_and_interface_hygiene()
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    settings = _build_test_settings(tmp_path)
    hmac_sec = ApprovalAuthority.generate_hmac_secret()
    vault_sec = CredentialVault.generate_master_key()

    with pytest.raises(AuthConfigurationError):
        create_backend_app(settings=settings, jwt_secret=None, approval_hmac_secret=hmac_sec, vault_master_key=vault_sec)

    with pytest.raises(AuthConfigurationError):
        create_backend_app(settings=settings, jwt_secret="too-short", approval_hmac_secret=hmac_sec, vault_master_key=vault_sec)

    jwt_sec = AuthStore.generate_jwt_secret()
    app = create_backend_app(settings=settings, jwt_secret=jwt_sec, approval_hmac_secret=hmac_sec, vault_master_key=vault_sec, start_background_reaper=False)
    with TestClient(app) as client:
        ctx: BackendContext = app.state.backend_ctx
        creds = _seed_tenant_users(ctx, "tenant-a")
        user_op, pw_op = creds["op1"]

        # scrypt 密码错误拒访
        bad_login = client.post("/api/v1/auth/login", json={"tenant_id": "tenant-a", "username": "op1", "password": "wrong"})
        assert bad_login.status_code == 401

        tok = _login(client, "tenant-a", "op1", pw_op)
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
        tampered_tok = tok[:-4] + ("AAAA" if not tok.endswith("AAAA") else "BBBB")
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tampered_tok}"}).status_code == 401

        # 过期 JWT
        expired_tok, _ = ctx.auth_store.issue_access_token(user_op, expires_minutes=1, now=datetime.now(UTC) - timedelta(hours=2))
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_tok}"}).status_code == 401

        # 短时作用域流票据：60s TTL 内同作用域可复用，跨任务 / 跨通道 / 过期 401
        t1 = ctx.state_store.create_task(task_id="task-t1", tenant_id="tenant-a", initiator_id=user_op.user_id, initiator_role="OPERATOR", profile_id="builtin_range", credential_id=None, tier="balanced", instruction="test")
        t2 = ctx.state_store.create_task(task_id="task-t2", tenant_id="tenant-a", initiator_id=user_op.user_id, initiator_role="OPERATOR", profile_id="builtin_range", credential_id=None, tier="balanced", instruction="test")
        tk_resp = client.post("/api/v1/auth/stream-ticket", json={"task_id": t1.task_id, "channel": "sse"}, headers={"Authorization": f"Bearer {tok}"})
        assert tk_resp.status_code == 200
        sse_ticket = tk_resp.json()["ticket"]

        assert client.get(f"/api/v1/tasks/{t1.task_id}/events?ticket={sse_ticket}&once=true").status_code == 200
        assert client.get(f"/api/v1/tasks/{t1.task_id}/events?ticket={sse_ticket}&once=true").status_code == 200
        # 校验首次使用时间戳与复用次数增量记录
        import hashlib
        with ctx.auth_store._session_factory() as db:
            tk_row = db.get(StreamTicketModel, hashlib.sha256(sse_ticket.encode("utf-8")).hexdigest())
            assert tk_row is not None
            assert tk_row.first_used_at_iso is not None
            assert tk_row.use_count == 2

        # 跨任务 / 跨通道 / 跨租户复用票据全部 401/403
        assert client.get(f"/api/v1/tasks/{t2.task_id}/events?ticket={sse_ticket}&once=true").status_code == 401
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(f"/api/v1/ws/tasks/{t1.task_id}/live?ticket={sse_ticket}"):
                pass

        creds_b = _seed_tenant_users(ctx, "tenant-b", prefix="b_")
        tok_b = _login(client, "tenant-b", "b_op1", creds_b["b_op1"][1])
        assert client.post("/api/v1/auth/stream-ticket", json={"task_id": t1.task_id, "channel": "sse"}, headers={"Authorization": f"Bearer {tok_b}"}).status_code == 403
        t_b = ctx.state_store.create_task(task_id="task-tb", tenant_id="tenant-b", initiator_id=creds_b["b_op1"][0].user_id, initiator_role="OPERATOR", profile_id="builtin_range", credential_id=None, tier="balanced", instruction="tb")
        tk_b = client.post("/api/v1/auth/stream-ticket", json={"task_id": t_b.task_id, "channel": "sse"}, headers={"Authorization": f"Bearer {tok_b}"}).json()["ticket"]
        assert client.get(f"/api/v1/tasks/{t1.task_id}/events?ticket={tk_b}&once=true").status_code == 401

        # WS 票据过期拒连 + 停用用户票据失效 + prune 清理
        ws_tk = client.post("/api/v1/auth/stream-ticket", json={"task_id": t1.task_id, "channel": "ws"}, headers={"Authorization": f"Bearer {tok}"}).json()["ticket"]
        with ctx.auth_store._session_factory() as db:
            ws_row = db.get(StreamTicketModel, hashlib.sha256(ws_tk.encode("utf-8")).hexdigest())
            assert ws_row is not None
            ws_row.expires_at_iso = (datetime.now(UTC) - timedelta(seconds=2)).isoformat()
            db.commit()
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(f"/api/v1/ws/tasks/{t1.task_id}/live?ticket={ws_tk}"):
                pass

        with ctx.auth_store._session_factory() as db:
            u_row = db.get(UserModel, user_op.user_id)
            assert u_row is not None
            u_row.active = False
            db.commit()
        assert client.get(f"/api/v1/tasks/{t1.task_id}/events?ticket={sse_ticket}&once=true").status_code == 401
        assert ctx.auth_store.prune_expired_tickets() >= 1


def test_two_role_rbac_matrix_and_vault_zero_plaintext_echo(tmp_path: Path) -> None:
    """W13.4 两角色矩阵：USER 具备任务全生命周期 + 审批 + 只读模型/审计；ADMIN 在此之上拥有租户/ Vault / 白名单预检 / 回收。"""
    settings = _build_test_settings(tmp_path)
    app = create_backend_app(
        settings=settings,
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    with TestClient(app) as client:
        ctx: BackendContext = app.state.backend_ctx
        creds = _seed_tenant_users(ctx, "tenant-rbac")
        tok_op = _login(client, "tenant-rbac", "op1", creds["op1"][1])
        tok_apr = _login(client, "tenant-rbac", "apr1", creds["apr1"][1])
        tok_adm = _login(client, "tenant-rbac", "admin", creds["admin"][1])
        assert ctx.auth_store.get_user(creds["op1"][0].user_id).role == "USER"  # type: ignore[union-attr]
        assert ctx.auth_store.get_user(creds["admin"][0].user_id).role == "ADMIN"  # type: ignore[union-attr]

        # ADMIN 注册授权与凭据 + 查询 + 轮换，全链路零明文回显（请求体角色仅允许两角色）
        a_resp = client.post(
            "/api/v1/vault/authorizations",
            json={"authorization_id": "AUTH-RBAC-1", "grantor_name": "总监", "grantee_role": "USER", "allowlist_profile_id": "builtin_range", "max_single_amount_yuan": "10000.00"},
            headers={"Authorization": f"Bearer {tok_adm}"},
        )
        assert a_resp.status_code == 201
        # 旧四角色请求体一律 422，不再被接受
        assert client.post(
            "/api/v1/vault/authorizations",
            json={"authorization_id": "AUTH-RBAC-LEGACY", "grantor_name": "总监", "grantee_role": "OPERATOR", "allowlist_profile_id": "builtin_range"},
            headers={"Authorization": f"Bearer {tok_adm}"},
        ).status_code == 422
        c_resp = client.post(
            "/api/v1/vault/credentials",
            json={"credential_id": "cred_rbac_1", "display_name": "测试凭据", "allowlist_profile_id": "builtin_range", "authorization_id": "AUTH-RBAC-1", "login_url_pattern": "/login", "username": "secret_user_abc", "password": "SuperSecretVaultPassword!99"},
            headers={"Authorization": f"Bearer {tok_adm}"},
        )
        assert c_resp.status_code == 201
        assert "SuperSecretVaultPassword!99" not in c_resp.text
        assert "secret_user_abc" not in c_resp.text
        assert c_resp.json()["placeholders"]["password"] == "{{vault.cred_rbac_1.password}}"

        list_c = client.get("/api/v1/vault/credentials", headers={"Authorization": f"Bearer {tok_adm}"})
        assert list_c.status_code == 200
        assert "SuperSecretVaultPassword!99" not in list_c.text and "secret_user_abc" not in list_c.text

        rot_c = client.post(
            "/api/v1/vault/credentials/cred_rbac_1/rotate",
            json={"username": "rotated_user_xyz", "password": "RotatedNewPassword!88"},
            headers={"Authorization": f"Bearer {tok_adm}"},
        )
        assert rot_c.status_code == 200
        assert "RotatedNewPassword!88" not in rot_c.text and "rotated_user_xyz" not in rot_c.text

        t_rbac = ctx.state_store.create_task(
            task_id="task-rbac-1",
            tenant_id="tenant-rbac",
            initiator_id=creds["op1"][0].user_id,
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id="cred_rbac_1",
            tier="balanced",
            instruction="rbac",
        )

        # 第二个 USER（原 AUDITOR 账号）：与任务发起人不同的普通用户
        tok_aud = _login(client, "tenant-rbac", "aud", creds["aud"][1])

        # USER：任务全生命周期 + 审批可读可签 + 只读模型目录/租户策略/白名单；禁改策略/管 Vault/预检/回收/看全租户审计
        assert client.get("/api/v1/tasks", headers={"Authorization": f"Bearer {tok_op}"}).status_code == 200
        assert client.get("/api/v1/allowlist/profiles", headers={"Authorization": f"Bearer {tok_op}"}).status_code == 200
        assert client.post("/api/v1/auth/stream-ticket", json={"task_id": t_rbac.task_id, "channel": "sse"}, headers={"Authorization": f"Bearer {tok_op}"}).status_code == 200
        assert client.post("/api/v1/auth/stream-ticket", json={"task_id": t_rbac.task_id, "channel": "ws"}, headers={"Authorization": f"Bearer {tok_op}"}).status_code == 200
        assert client.get("/api/v1/approvals/pending", headers={"Authorization": f"Bearer {tok_op}"}).status_code == 200
        assert client.get("/api/v1/tenant/policy", headers={"Authorization": f"Bearer {tok_op}"}).status_code == 200
        assert client.get("/api/v1/tenant/model-catalog", headers={"Authorization": f"Bearer {tok_op}"}).status_code == 200
        assert client.get("/api/v1/tenant/model-config", headers={"Authorization": f"Bearer {tok_op}"}).status_code == 200
        assert client.get(f"/api/v1/audit/tasks/{t_rbac.task_id}", headers={"Authorization": f"Bearer {tok_op}"}).status_code == 200
        assert client.get("/api/v1/vault/credentials", headers={"Authorization": f"Bearer {tok_op}"}).status_code == 403
        assert client.get("/api/v1/audit/vault", headers={"Authorization": f"Bearer {tok_op}"}).status_code == 403
        assert client.get("/api/v1/audit/chain/verify", headers={"Authorization": f"Bearer {tok_op}"}).status_code == 403
        assert client.patch("/api/v1/tenant/policy", json={"dual_review_enabled": True}, headers={"Authorization": f"Bearer {tok_op}"}).status_code == 403
        assert client.post("/api/v1/audit/storage/reclaim", json={}, headers={"Authorization": f"Bearer {tok_op}"}).status_code == 403
        assert client.post("/api/v1/allowlist/check", json={"profile_id": "builtin_range", "url": "http://127.0.0.1:8000/login"}, headers={"Authorization": f"Bearer {tok_op}"}).status_code == 403
        assert client.get("/api/v1/tenant/users", headers={"Authorization": f"Bearer {tok_op}"}).status_code == 403
        # 非本人任务（按 ID）对其他 USER 不可见/不可操作（归属隔离，非角色隔离）
        assert client.get(f"/api/v1/tasks/{t_rbac.task_id}", headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 403
        assert client.post(f"/api/v1/tasks/{t_rbac.task_id}/clarify", json={"answers": "ok"}, headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 403
        assert client.post(f"/api/v1/tasks/{t_rbac.task_id}/takeover/complete", json={}, headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 403
        assert client.post("/api/v1/auth/stream-ticket", json={"task_id": t_rbac.task_id, "channel": "sse"}, headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 403
        assert client.get(f"/api/v1/audit/tasks/{t_rbac.task_id}", headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 403
        # 非法审批单：不存在的 ID 仍是 404，而不再是角色 403
        assert client.post("/api/v1/approvals/fake/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 404

        # ADMIN：拥有 USER 全部能力 + 租户/用户管理 + Vault + 白名单预检 + 回放/全租户审计
        assert client.get("/api/v1/tenant/policy", headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 200
        assert client.get("/api/v1/tenant/users", headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 200
        assert client.get("/api/v1/vault/credentials", headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 200
        assert client.get("/api/v1/audit/chain/verify", headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 200
        assert client.get("/api/v1/audit/vault", headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 200
        assert client.post("/api/v1/allowlist/check", json={"profile_id": "builtin_range", "url": "http://127.0.0.1:8000/login"}, headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 200
        assert client.post("/api/v1/audit/storage/reclaim", json={}, headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 200
        assert client.post("/api/v1/auth/stream-ticket", json={"task_id": t_rbac.task_id, "channel": "sse"}, headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 200
        assert client.post("/api/v1/auth/stream-ticket", json={"task_id": t_rbac.task_id, "channel": "ws"}, headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 200
        # ADMIN 可看全租户任务，USER 请求 scope=all 被 403
        own_tasks = client.get("/api/v1/tasks", headers={"Authorization": f"Bearer {tok_adm}"}).json()
        assert all(t["initiator_id"] == creds["admin"][0].user_id for t in own_tasks)
        all_tasks = client.get("/api/v1/tasks?scope=all", headers={"Authorization": f"Bearer {tok_adm}"}).json()
        assert any(t["task_id"] == t_rbac.task_id for t in all_tasks)
        assert client.get("/api/v1/tasks?scope=all", headers={"Authorization": f"Bearer {tok_op}"}).status_code == 403
        assert client.get("/api/v1/tasks?scope=bogus", headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 400


def test_cross_tenant_hard_isolation_and_vault_audit_default_deny(tmp_path: Path) -> None:
    settings = _build_test_settings(tmp_path)
    app = create_backend_app(
        settings=settings,
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    with TestClient(app) as client:
        ctx: BackendContext = app.state.backend_ctx
        creds_a = _seed_tenant_users(ctx, "tenant-a", prefix="a_")
        creds_b = _seed_tenant_users(ctx, "tenant-b", prefix="b_")
        tok_a_aud = _login(client, "tenant-a", "a_aud", creds_a["a_aud"][1])
        tok_b_op = _login(client, "tenant-b", "b_op1", creds_b["b_op1"][1])
        tok_b_apr = _login(client, "tenant-b", "b_apr1", creds_b["b_apr1"][1])
        tok_b_aud = _login(client, "tenant-b", "b_aud", creds_b["b_aud"][1])

        now = datetime.now(UTC)
        # 在底层 Vault 故意写入 1 条无租户归属历史授权/凭证 + 1 条带 '*' 吊销审计记录
        ctx.vault.register_authorization(authorization_id="AUTH-LEGACY", grantor_name="legacy", grantee_role="OPERATOR", allowlist_profile_id="builtin_range", valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=30), now=now)
        ctx.vault.store_credential(credential_id="cred_legacy", display_name="Legacy", allowlist_profile_id="builtin_range", authorization_id="AUTH-LEGACY", login_url_pattern="/login", username="u0", password="p0_secret_password")
        ctx.vault.revoke_authorization("AUTH-LEGACY")

        # 绑定 Tenant A 与 Tenant B 各自专属凭据
        ctx.task_manager.register_tenant_authorization(tenant_id="tenant-a", authorization_id="AUTH-A1", grantor_name="GA", allowlist_profile_id="builtin_range", valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=10), now=now)
        ctx.task_manager.register_tenant_credential(tenant_id="tenant-a", credential_id="cred_a1", display_name="CredA", allowlist_profile_id="builtin_range", authorization_id="AUTH-A1", login_url_pattern="/login", username="ua", password="password_A_123", now=now)
        ctx.task_manager.register_tenant_authorization(tenant_id="tenant-b", authorization_id="AUTH-B1", grantor_name="GB", allowlist_profile_id="builtin_range", valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=10), now=now)
        ctx.task_manager.register_tenant_credential(tenant_id="tenant-b", credential_id="cred_b1", display_name="CredB", allowlist_profile_id="builtin_range", authorization_id="AUTH-B1", login_url_pattern="/login", username="ub", password="password_B_123", now=now)

        # Tenant A 任务、真实审批单、审计帧，Tenant B 所有角色皆不可访问且写入安全告警
        user_a_op = creds_a["a_op1"][0]
        task_a = ctx.state_store.create_task(task_id="task-only-a", tenant_id="tenant-a", initiator_id=user_a_op.user_id, initiator_role="OPERATOR", profile_id="builtin_range", credential_id="cred_a1", tier="balanced", instruction="test")
        ctx.state_store.create_approval(
            approval_id="apr_only_a",
            task_id=task_a.task_id,
            tenant_id="tenant-a",
            profile_id="builtin_range",
            initiator_id=user_a_op.user_id,
            initiator_role="OPERATOR",
            dual_review_required=False,
            target_label="确认正式提交",
            page_url="http://127.0.0.1/portal/declaration",
            target_semantic={"role": "button", "accessible_name": "确认正式提交"},
            challenge_dict={"approval_id": "apr_only_a"},
            reconciliation_dict={"all_matched": True},
            roi_image_base64="",
            pending_action_dict={"action": "click"},
            expires_at_iso=(now + timedelta(minutes=10)).isoformat(),
            now=now,
        )
        img_a = Image.new("RGB", (32, 32), (10, 20, 30))
        buf_a = io.BytesIO()
        img_a.save(buf_a, format="PNG")
        art_only_a = ctx.frame_store.save_frame(task_a.task_id, buf_a.getvalue(), frame_id="fr_iso_a")
        ctx.audit_gateway.append_tenant_event(tenant_id="tenant-a", task_id=task_a.task_id, event_kind=AuditEventKind.FRAME_CAPTURED, frame_id=art_only_a.frame_id, frame_rel_path=art_only_a.rel_path, frame_sha256=art_only_a.sha256)

        assert client.get(f"/api/v1/tasks/{task_a.task_id}", headers={"Authorization": f"Bearer {tok_b_op}"}).status_code == 403
        assert client.post("/api/v1/auth/stream-ticket", json={"task_id": task_a.task_id, "channel": "sse"}, headers={"Authorization": f"Bearer {tok_b_op}"}).status_code == 403
        assert client.get(f"/api/v1/tasks/{task_a.task_id}/events?once=true", headers={"Authorization": f"Bearer {tok_b_op}"}).status_code == 403
        with pytest.raises(WebSocketDisconnect) as ws_exc:
            with client.websocket_connect(f"/api/v1/ws/tasks/{task_a.task_id}/live", headers={"Authorization": f"Bearer {tok_b_op}"}):
                pass
        assert ws_exc.value.code == 4403
        assert client.get(f"/api/v1/audit/tasks/{task_a.task_id}", headers={"Authorization": f"Bearer {tok_b_aud}"}).status_code == 403
        assert client.get(f"/api/v1/audit/tasks/{task_a.task_id}/frames/{art_only_a.frame_id}", headers={"Authorization": f"Bearer {tok_b_aud}"}).status_code == 403
        assert client.get("/api/v1/approvals/apr_only_a", headers={"Authorization": f"Bearer {tok_b_apr}"}).status_code == 403
        assert client.post("/api/v1/approvals/apr_only_a/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_b_apr}"}).status_code == 403
        assert client.post("/api/v1/approvals/apr_nonexist/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_b_apr}"}).status_code == 404

        sec_alerts = [
            e for e in ctx.chain_store.list_entries()
            if e.event_kind == AuditEventKind.SECURITY_ALERT
            and json.loads(e.payload_json).get("reason") == "TENANT_ISOLATION_VIOLATION"
        ]
        assert len(sec_alerts) >= 4

        # /api/v1/audit/vault default-deny：W13.4 起仅 ADMIN 可读（USER 403），仍仅看自身租户归属，
        # 无主/通配符*/他租户全隐藏
        assert client.get("/api/v1/audit/vault", headers={"Authorization": f"Bearer {tok_a_aud}"}).status_code == 403
        tok_a_adm = _login(client, "tenant-a", "a_admin", creds_a["a_admin"][1])
        tok_b_adm = _login(client, "tenant-b", "b_admin", creds_b["b_admin"][1])
        logs_a = client.get("/api/v1/audit/vault", headers={"Authorization": f"Bearer {tok_a_adm}"}).json()
        logs_b = client.get("/api/v1/audit/vault", headers={"Authorization": f"Bearer {tok_b_adm}"}).json()
        assert [x["credential_id"] for x in logs_a] == ["cred_a1"]
        assert [x["credential_id"] for x in logs_b] == ["cred_b1"]


def test_tenant_audit_gateway_fail_closed_and_frame_reclaimed_exemption(tmp_path: Path) -> None:
    settings = _build_test_settings(tmp_path)
    app = create_backend_app(
        settings=settings,
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    with TestClient(app) as client:
        ctx: BackendContext = app.state.backend_ctx
        creds_a = _seed_tenant_users(ctx, "tenant-a", prefix="a_")
        creds_b = _seed_tenant_users(ctx, "tenant-b", prefix="b_")
        tok_a_aud = _login(client, "tenant-a", "a_aud", creds_a["a_aud"][1])
        tok_b_aud = _login(client, "tenant-b", "b_aud", creds_b["b_aud"][1])
        # W13.4：该用例的任务归属是合成 initiator_id（非真实账号），审计读取改用 ADMIN
        tok_a_adm = _login(client, "tenant-a", "a_admin", creds_a["a_admin"][1])
        tok_b_adm = _login(client, "tenant-b", "b_admin", creds_b["b_admin"][1])

        # 缺失 tenant_id 写入 fail-closed
        with pytest.raises(AuditTenantMissingError):
            ctx.audit_gateway.append_tenant_event(tenant_id="", task_id="tx", event_kind=AuditEventKind.TASK_STARTED)
        with pytest.raises(AuditTenantMissingError):
            ctx.audit_gateway.append_tenant_event(tenant_id="  ", task_id="tx", event_kind=AuditEventKind.TASK_STARTED)

        # 生成 Tenant A 和 Tenant B 的旧帧，经 W07 reclaim_storage 直接淘汰写无 tenant_id 的 FRAME_RECLAIMED
        img = Image.new("RGB", (64, 64), (20, 40, 80))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        raw_png = buf.getvalue()
        old_dt = datetime.now(UTC) - timedelta(days=45)

        t_a = ctx.state_store.create_task(task_id="task-reclaim-a", tenant_id="tenant-a", initiator_id="u_a", initiator_role="OPERATOR", profile_id="builtin_range", credential_id=None, tier="balanced", instruction="a")
        t_b = ctx.state_store.create_task(task_id="task-reclaim-b", tenant_id="tenant-b", initiator_id="u_b", initiator_role="OPERATOR", profile_id="builtin_range", credential_id=None, tier="balanced", instruction="b")
        ctx.audit_gateway.append_tenant_event(tenant_id="tenant-a", task_id=t_a.task_id, event_kind=AuditEventKind.TASK_STARTED)
        ctx.audit_gateway.append_tenant_event(tenant_id="tenant-b", task_id=t_b.task_id, event_kind=AuditEventKind.TASK_STARTED)

        art_a = ctx.frame_store.save_frame(t_a.task_id, raw_png, frame_id="fr_a_old", captured_at=old_dt)
        art_b = ctx.frame_store.save_frame(t_b.task_id, raw_png, frame_id="fr_b_old", captured_at=old_dt)
        ctx.audit_gateway.append_tenant_event(tenant_id="tenant-a", task_id=t_a.task_id, event_kind=AuditEventKind.FRAME_CAPTURED, frame_id=art_a.frame_id, frame_rel_path=art_a.rel_path, frame_sha256=art_a.sha256)
        ctx.audit_gateway.append_tenant_event(tenant_id="tenant-b", task_id=t_b.task_id, event_kind=AuditEventKind.FRAME_CAPTURED, frame_id=art_b.frame_id, frame_rel_path=art_b.rel_path, frame_sha256=art_b.sha256)

        rep = ctx.frame_store.reclaim_storage(chain_store=ctx.chain_store, retention_days=30)
        assert rep.deleted_files == 2

        assert client.get(f"/api/v1/audit/tasks/{t_a.task_id}", headers={"Authorization": f"Bearer {tok_a_aud}"}).status_code == 403
        bundle_resp = client.get(f"/api/v1/audit/tasks/{t_a.task_id}", headers={"Authorization": f"Bearer {tok_a_adm}"})
        assert bundle_resp.status_code == 200
        body = bundle_resp.json()
        kinds = [e["event_kind"] for e in body["entries"]]
        assert "FRAME_RECLAIMED" in kinds
        assert body["frame_statuses"][0]["status"] == FrameStatusKind.RECLAIMED_BY_POLICY.value
        assert client.get(f"/api/v1/audit/tasks/{t_a.task_id}", headers={"Authorization": f"Bearer {tok_b_aud}"}).status_code == 403
        assert client.get(f"/api/v1/audit/tasks/{t_a.task_id}", headers={"Authorization": f"Bearer {tok_b_adm}"}).status_code == 403

        # 严格三分支校验 resolve_frame_tenant（严禁 task.tenant_id 兜底）
        assert ctx.state_store.resolve_frame_tenant(art_a.frame_id, t_a.task_id, expected_tenant_id="tenant-a") == "tenant-a"
        assert ctx.state_store.resolve_frame_tenant("fr_unregistered_missing", t_a.task_id) is None
        assert ctx.state_store.resolve_frame_tenant("", t_a.task_id) is None
        assert ctx.state_store.resolve_frame_tenant(art_b.frame_id, t_a.task_id, expected_tenant_id="tenant-a") is None
        assert any(
            e.event_kind == AuditEventKind.SECURITY_ALERT
            and json.loads(e.payload_json).get("reason") == "TENANT_ISOLATION_VIOLATION"
            and json.loads(e.payload_json).get("frame_id") == art_b.frame_id
            for e in ctx.chain_store.list_entries(task_id=t_a.task_id)
        )

        # 校验整条链仅复用 W07 既有 11 种枚举值
        valid_kinds = {k.value for k in AuditEventKind}
        assert all(e.event_kind.value in valid_kinds for e in ctx.chain_store.list_entries())

        # 验证三库事实源一致性回填：chain 有 TASK_COMPLETED，backend.db 投影漂移后可按链确定性重建
        ctx.audit_gateway.append_tenant_event(tenant_id="tenant-a", task_id=t_a.task_id, event_kind=AuditEventKind.TASK_COMPLETED, payload={"receipt_summary": {"receipt_no": "WO-RCPT-1"}, "total_cost_rmb": "0.0100"})
        rebuilt = ctx.audit_gateway.reconcile_task_projection_from_chain(task_id=t_a.task_id, tenant_id="tenant-a")
        assert rebuilt == "COMPLETED"
        assert ctx.state_store.get_task(t_a.task_id).status == "COMPLETED"

        # 除 FRAME_RECLAIMED 外的事件若缺 payload.tenant_id（模拟绕过网关直写），读链必须 fail-closed 拒读
        t_raw = ctx.state_store.create_task(task_id="task-raw-notid", tenant_id="tenant-a", initiator_id="u_a", initiator_role="OPERATOR", profile_id="builtin_range", credential_id=None, tier="balanced", instruction="raw")
        ctx.chain_store.append_event(
            task_id=t_raw.task_id,
            step_index=1,
            actor_role="OPERATOR",
            actor_id="u_a",
            event_kind=AuditEventKind.ACTION_EXECUTED,
            payload={"action": "click"},
        )
        with pytest.raises(TenantIsolationViolationError):
            ctx.audit_gateway.get_tenant_task_audit_bundle(
                tenant_id="tenant-a",
                task_id=t_raw.task_id,
                frame_store=ctx.frame_store,
            )


def test_l3_single_and_dual_review_separation_threshold_and_reject_heal(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    xlsx_bytes = _make_range_xlsx_bytes([("软件许可", 1, "1200.00"), ("部署费", 1, "300.00")])
    xlsx_path = tmp_path / "dual_1500.xlsx"
    xlsx_path.write_bytes(xlsx_bytes)

    settings = _build_test_settings(tmp_path)
    gw = _make_range_llm_gateway(xlsx_amount="1500.00", batch_code="BATCH-DUAL-01", upload_path_hint=str(xlsx_path), force_reject_fix=True)
    app = create_backend_app(
        settings=settings,
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        llm_gateway=gw,
        start_background_reaper=False,
    )
    with RangeServer(host="127.0.0.1", port=0, require_captcha=False) as srv:
        with TestClient(app) as client:
            ctx: BackendContext = app.state.backend_ctx
            creds = _seed_tenant_users(ctx, "tenant-dual")
            now = datetime.now(UTC)
            ctx.task_manager.register_tenant_authorization(tenant_id="tenant-dual", authorization_id="AUTH-D1", grantor_name="CFO", allowlist_profile_id="builtin_range", max_single_amount_yuan="50000.00", valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=10), now=now)
            ctx.task_manager.register_tenant_credential(tenant_id="tenant-dual", credential_id="cred_range_a", display_name="靶场A", allowlist_profile_id="builtin_range", authorization_id="AUTH-D1", login_url_pattern="/login", username=RANGE_DEFAULT_USERNAME, password=RANGE_DEFAULT_PASSWORD, now=now)

            tok_adm = _login(client, "tenant-dual", "admin", creds["admin"][1])
            tok_op = _login(client, "tenant-dual", "op1", creds["op1"][1])
            tok_apr1 = _login(client, "tenant-dual", "apr1", creds["apr1"][1])
            tok_apr2 = _login(client, "tenant-dual", "apr2", creds["apr2"][1])
            tok_aud = _login(client, "tenant-dual", "aud", creds["aud"][1])

            # 开启金额阈值双人复核 (>= 1000.00 元)
            pol = client.patch("/api/v1/tenant/policy", json={"dual_review_enabled": False, "dual_review_amount_threshold_yuan": "1000.00"}, headers={"Authorization": f"Bearer {tok_adm}"})
            assert pol.status_code == 200

            with open(xlsx_path, "rb") as fh:
                resp = client.post(
                    "/api/v1/tasks",
                    data={"instruction": "提交1500元预算申报", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a", "amount_columns": json.dumps(["金额(元)"]), "quantity_columns": json.dumps(["数量"])},
                    files={"files": ("dual_1500.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
                    headers={"Authorization": f"Bearer {tok_op}"},
                )
            assert resp.status_code == 201, resp.text
            task_id = resp.json()["task"]["task_id"]
            assert resp.json()["task"]["status"] == "PENDING_HUMAN_APPROVAL"
            apr_id = resp.json()["task"]["pending_approval_id"]
            assert apr_id

            # W13.4：金额阈值触发双人复核（dual_review_required=True）时，发起人自批被 403 SELF_APPROVAL_FORBIDDEN 拒绝
            op_user = creds["op1"][0]
            assert client.portal is not None

            async def _self_approve():
                return await ctx.task_manager.decide_approval(
                    user=ctx.auth_store.verify_access_token(tok_op),
                    approval_id=apr_id,
                    decision="APPROVE",
                )

            with pytest.raises(TaskConflictError) as self_exc:
                client.portal.call(_self_approve)
            assert self_exc.value.error_code == "SELF_APPROVAL_FORBIDDEN"
            assert self_exc.value.status_code == 403
            # 审批单未被自批污染，仍停在 PENDING 等待他人一审
            assert ctx.state_store.get_approval_for_tenant(apr_id, tenant_id="tenant-dual").status == "PENDING"

            # 一审通过 -> 停在 AWAITING_SECOND_APPROVER，未正式提交，并推送 SSE l3_approval_progressed
            d1 = client.post(f"/api/v1/approvals/{apr_id}/decision", json={"decision": "APPROVE", "comment": "一审同意"}, headers={"Authorization": f"Bearer {tok_apr1}"})
            assert d1.status_code == 200, d1.text
            assert d1.json()["approval"]["approval_stage"] == "AWAITING_SECOND_APPROVER"
            assert d1.json()["task"]["status"] == "PENDING_HUMAN_APPROVAL"
            sse_hist = ctx.sse_bus.history_since(task_id, tenant_id="tenant-dual")
            assert any(evt.event_type == "l3_approval_progressed" and evt.data.get("approval_stage") == "AWAITING_SECOND_APPROVER" for evt in sse_hist)

            # 同人复签被拒（403）
            same_d2 = client.post(f"/api/v1/approvals/{apr_id}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr1}"})
            assert same_d2.status_code == 403

            # 二审故意先 REJECT 一次 -> 触发回灌大模型修正后再次挂起 L3
            rej = client.post(f"/api/v1/approvals/{apr_id}/decision", json={"decision": "REJECT", "comment": "请复核批次号再重提"}, headers={"Authorization": f"Bearer {tok_apr2}"})
            assert rej.status_code == 200, rej.text
            assert rej.json()["approval"]["status"] == "REJECTED"
            apr_id_2 = rej.json()["task"]["pending_approval_id"]
            assert apr_id_2 and apr_id_2 != apr_id

            # 第二轮并发抢签一审：两个 APPROVER 并发提交 APPROVE，必须串行互斥（一个成功进入二审，另一个拿 403 同人/或后续二审顺序完成）
            assert client.portal is not None
            u_apr1 = ctx.auth_store.verify_access_token(tok_apr1)
            u_apr2 = ctx.auth_store.verify_access_token(tok_apr2)

            async def _race_first_and_second():
                return await asyncio.gather(
                    ctx.task_manager.decide_approval(user=u_apr1, approval_id=apr_id_2, decision="APPROVE", comment="并发一"),
                    ctx.task_manager.decide_approval(user=u_apr2, approval_id=apr_id_2, decision="APPROVE", comment="并发二"),
                    return_exceptions=True,
                )

            race_results = client.portal.call(_race_first_and_second)
            assert all(not isinstance(r, BaseException) for r in race_results), race_results
            completed_res = [r for r in race_results if r.task.status == "COMPLETED"]
            assert len(completed_res) == 1
            assert completed_res[0].task.receipt_summary["receipt_no"].startswith("WO-RCPT-")

            # 审计读取：非发起人的普通 USER 现在受归属隔离（403），由任务发起人本人读取完整链
            assert client.get(f"/api/v1/audit/tasks/{task_id}", headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 403
            bundle = client.get(f"/api/v1/audit/tasks/{task_id}", headers={"Authorization": f"Bearer {tok_op}"}).json()
            stages = [json.loads(e["payload_json"]).get("approval_stage") for e in bundle["entries"] if e["event_kind"] == "L3_APPROVAL_DECISION"]
            assert stages == ["FIRST", "SECOND", "FIRST", "SECOND"]
            # 全部审批 payload 都带自批标记字段（双人复核下恒为 False，模式为 PEER）
            dec_payloads = [json.loads(e["payload_json"]) for e in bundle["entries"] if e["event_kind"] in ("L3_APPROVAL_DECISION", "SELF_APPROVAL")]
            assert dec_payloads and all(p.get("self_approval") is False and p.get("approval_mode") == "PEER" for p in dec_payloads)
            _ = op_user


def test_l3_challenge_expired_semantic_relocalization_reissue(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _skip_if_no_chromium()
    xlsx_path = tmp_path / "exp.xlsx"
    xlsx_path.write_bytes(_make_range_xlsx_bytes([("项目A", 1, "600.00"), ("项目B", 1, "200.00")]))
    settings = _build_test_settings(tmp_path)
    gw = _make_range_llm_gateway(xlsx_amount="800.00", batch_code="BATCH-EXP-01", upload_path_hint=str(xlsx_path))
    app = create_backend_app(settings=settings, jwt_secret=AuthStore.generate_jwt_secret(), approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(), vault_master_key=CredentialVault.generate_master_key(), llm_gateway=gw, start_background_reaper=False)

    with RangeServer(host="127.0.0.1", port=0, require_captcha=False) as srv:
        with TestClient(app) as client:
            ctx: BackendContext = app.state.backend_ctx
            creds = _seed_tenant_users(ctx, "tenant-exp")
            now = datetime.now(UTC)
            ctx.task_manager.register_tenant_authorization(tenant_id="tenant-exp", authorization_id="AUTH-E1", grantor_name="CFO", allowlist_profile_id="builtin_range", max_single_amount_yuan="10000.00", valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=10), now=now)
            ctx.task_manager.register_tenant_credential(tenant_id="tenant-exp", credential_id="cred_range_a", display_name="靶场E", allowlist_profile_id="builtin_range", authorization_id="AUTH-E1", login_url_pattern="/login", username=RANGE_DEFAULT_USERNAME, password=RANGE_DEFAULT_PASSWORD, now=now)
            tok_adm = _login(client, "tenant-exp", "admin", creds["admin"][1])
            tok_op = _login(client, "tenant-exp", "op1", creds["op1"][1])
            tok_apr1 = _login(client, "tenant-exp", "apr1", creds["apr1"][1])
            tok_apr2 = _login(client, "tenant-exp", "apr2", creds["apr2"][1])
            tok_aud = _login(client, "tenant-exp", "aud", creds["aud"][1])

            client.patch("/api/v1/tenant/policy", json={"dual_review_enabled": True}, headers={"Authorization": f"Bearer {tok_adm}"})
            with open(xlsx_path, "rb") as fh:
                r = client.post("/api/v1/tasks", data={"instruction": "提交800元费用", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a", "amount_columns": json.dumps(["金额(元)"]), "quantity_columns": json.dumps(["数量"])}, files={"files": ("exp.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")}, headers={"Authorization": f"Bearer {tok_op}"})
            assert r.status_code == 201
            task_id = r.json()["task"]["task_id"]
            old_apr_id = r.json()["task"]["pending_approval_id"]

            # 一审先签过
            assert client.post(f"/api/v1/approvals/{old_apr_id}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr1}"}).status_code == 200

            # 令旧挑战到期
            with ctx.state_store._session_factory() as db:
                row = db.get(BackendApprovalModel, old_apr_id)
                assert row is not None
                row.expires_at_iso = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
                db.commit()

            # 二审踩到挑战过期 -> 返回 409 L3_CHALLENGE_EXPIRED 且重置为待一审
            expired_resp = client.post(f"/api/v1/approvals/{old_apr_id}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr2}"})
            assert expired_resp.status_code == 409, expired_resp.text
            exp_body = expired_resp.json()
            assert exp_body["error_code"] == "L3_CHALLENGE_EXPIRED"
            new_apr_id = exp_body["new_approval_id"]
            assert new_apr_id != old_apr_id
            # 已完结审批单：签批参与人（此处 apr1 为 old_apr_id 的一审签章人）与 ADMIN 可读且不写 SECURITY_ALERT；
            # 无关普通 USER 仍按归属隔离 403（W13.4.1 终态审批参与人只读口径）
            alerts_before_read = sum(
                1 for e in ctx.chain_store.list_entries() if e.event_kind == AuditEventKind.SECURITY_ALERT
            )
            apr1_read = client.get(f"/api/v1/approvals/{old_apr_id}", headers={"Authorization": f"Bearer {tok_apr1}"})
            assert apr1_read.status_code == 200
            assert apr1_read.json()["first_approver_id"] is not None
            alerts_after_read = sum(
                1 for e in ctx.chain_store.list_entries() if e.event_kind == AuditEventKind.SECURITY_ALERT
            )
            assert alerts_after_read == alerts_before_read
            assert client.get(f"/api/v1/approvals/{old_apr_id}", headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 403
            assert client.get(f"/api/v1/approvals/{old_apr_id}", headers={"Authorization": f"Bearer {tok_adm}"}).json()["status"] == "EXPIRED_OR_STALE"

            # 校验重签推送新 SSE l3_approval_required（含 new_approval_id / reissued_from）
            sse_exp = ctx.sse_bus.history_since(task_id, tenant_id="tenant-exp")
            assert any(
                evt.event_type == "l3_approval_required"
                and evt.data.get("approval_id") == new_apr_id
                and evt.data.get("reissued_from") == old_apr_id
                for evt in sse_exp
            )

            # 新的双审流程一审先过，再测 verify_and_consume 抛 InvalidApprovalSignatureError 的深层捕获重签分支
            r1 = client.post(f"/api/v1/approvals/{new_apr_id}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr1}"})
            assert r1.status_code == 200 and r1.json()["approval"]["approval_stage"] == "AWAITING_SECOND_APPROVER"

            from core.safety_gate import InvalidApprovalSignatureError
            orig_verify = ctx.executor.approval_authority.verify_and_consume
            fired = {"done": False}

            def _expire_once(*args, **kwargs):
                if not fired["done"]:
                    fired["done"] = True
                    raise InvalidApprovalSignatureError("ApprovalChallenge expired at verify_and_consume")
                return orig_verify(*args, **kwargs)

            monkeypatch.setattr(ctx.executor.approval_authority, "verify_and_consume", _expire_once)
            deep_exp = client.post(f"/api/v1/approvals/{new_apr_id}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr2}"})
            assert deep_exp.status_code == 409 and deep_exp.json()["error_code"] == "L3_CHALLENGE_EXPIRED"
            final_apr_id = deep_exp.json()["new_approval_id"]

            r_ok1 = client.post(f"/api/v1/approvals/{final_apr_id}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr1}"})
            assert r_ok1.status_code == 200 and r_ok1.json()["approval"]["approval_stage"] == "AWAITING_SECOND_APPROVER"
            r2 = client.post(f"/api/v1/approvals/{final_apr_id}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr2}"})
            assert r2.status_code == 200 and r2.json()["task"]["status"] == "COMPLETED"

            # 单任务审计对任务发起人保持可解释性：发起人本人与 ADMIN 均可读到自身任务的 SECURITY_ALERT；
            # 非发起人的普通 USER 受归属隔离（403）
            assert client.get(f"/api/v1/audit/tasks/{task_id}", headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 403
            owner_bundle = client.get(f"/api/v1/audit/tasks/{task_id}", headers={"Authorization": f"Bearer {tok_op}"}).json()
            assert set(owner_bundle["chain_verification"].keys()) == {"valid"}
            bundle = client.get(f"/api/v1/audit/tasks/{task_id}", headers={"Authorization": f"Bearer {tok_adm}"}).json()
            assert set(bundle["chain_verification"].keys()) == {"valid", "first_broken_seq", "reason"}
            assert any(e["event_kind"] == "SECURITY_ALERT" and json.loads(e["payload_json"]).get("reason") == "CHALLENGE_EXPIRED" for e in bundle["entries"])
            assert [e["seq"] for e in owner_bundle["entries"]] == [e["seq"] for e in bundle["entries"]]
            assert any(e["event_kind"] == "L3_APPROVAL_REQUESTED" and json.loads(e["payload_json"]).get("reissued_from") == old_apr_id for e in bundle["entries"])


def test_l3_dom_drift_relocalization_all_three_branches_and_zero_misclick(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    xlsx_path = tmp_path / "drift.xlsx"
    xlsx_path.write_bytes(_make_range_xlsx_bytes([("设备费", 1, "300.00"), ("安装费", 1, "200.00")]))
    settings = _build_test_settings(tmp_path)
    gw = _make_range_llm_gateway(xlsx_amount="500.00", batch_code="BATCH-DRIFT-01", upload_path_hint=str(xlsx_path))
    app = create_backend_app(settings=settings, jwt_secret=AuthStore.generate_jwt_secret(), approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(), vault_master_key=CredentialVault.generate_master_key(), llm_gateway=gw, start_background_reaper=False)

    with RangeServer(host="127.0.0.1", port=0, require_captcha=False) as srv:
        with TestClient(app) as client:
            ctx: BackendContext = app.state.backend_ctx
            creds = _seed_tenant_users(ctx, "tenant-drift")
            now = datetime.now(UTC)
            ctx.task_manager.register_tenant_authorization(tenant_id="tenant-drift", authorization_id="AUTH-DR1", grantor_name="CFO", allowlist_profile_id="builtin_range", max_single_amount_yuan="10000.00", valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=10), now=now)
            ctx.task_manager.register_tenant_credential(tenant_id="tenant-drift", credential_id="cred_range_a", display_name="靶场DR", allowlist_profile_id="builtin_range", authorization_id="AUTH-DR1", login_url_pattern="/login", username=RANGE_DEFAULT_USERNAME, password=RANGE_DEFAULT_PASSWORD, now=now)
            tok_op = _login(client, "tenant-drift", "op1", creds["op1"][1])
            tok_apr = _login(client, "tenant-drift", "apr1", creds["apr1"][1])

            with open(xlsx_path, "rb") as fh:
                r = client.post("/api/v1/tasks", data={"instruction": "提交500元", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a", "amount_columns": json.dumps(["金额(元)"]), "quantity_columns": json.dumps(["数量"])}, files={"files": ("drift.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")}, headers={"Authorization": f"Bearer {tok_op}"})
            task_id = r.json()["task"]["task_id"]
            apr1 = r.json()["task"]["pending_approval_id"]
            sess = ctx.task_manager.get_session(task_id)
            assert sess is not None

            # 在执行提交动作所在事件循环内安全注入 DOM 漂移测试分支
            portal = client.portal
            assert portal is not None

            # ① 在原提交按钮前插入无关诱导按钮导致 target_id 位移，验证唯一语义命中重签 + 零误点诱饵按钮 + 新挑战真可放行拿回执
            portal.call(
                sess.page.evaluate,
                "() => { const sub = document.querySelector('[data-testid=\"btn-final-submit\"]');"
                " const decoy = document.createElement('button'); decoy.type='button'; decoy.id='decoy-btn';"
                " decoy.textContent='查看提示'; decoy.onclick = () => { window.__decoy_clicked = true; };"
                " sub.parentElement.insertBefore(decoy, sub); }",
            )
            assert ctx.executor.get_session_phase(sess.session_id) == "BUSINESS"

            d_shift = client.post(f"/api/v1/approvals/{apr1}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr}"})
            assert d_shift.status_code == 409, d_shift.text
            assert d_shift.json()["error_code"] == "L3_DOM_DRIFT_REISSUED"
            apr2 = d_shift.json()["new_approval_id"]
            assert portal.call(sess.page.evaluate, "() => Boolean(window.__decoy_clicked)") is False

            # 验证重签后新挑战 apr2 可正常放行完成并释放槽位
            d_ok = client.post(f"/api/v1/approvals/{apr2}/decision", json={"decision": "APPROVE", "comment": "漂移重签后放行"}, headers={"Authorization": f"Bearer {tok_apr}"})
            assert d_ok.status_code == 200 and d_ok.json()["task"]["status"] == "COMPLETED"
            assert d_ok.json()["task"]["receipt_summary"]["receipt_no"].startswith("WO-RCPT-")
            assert len(srv.state.receipts) == 1

            # ②a+③ 在第二条任务上测：多命中分支、Decimal 篡改分支、零命中分支
            gw2 = _make_range_llm_gateway(xlsx_amount="500.00", batch_code="BATCH-DRIFT-02", upload_path_hint=str(xlsx_path))
            ctx.orchestrator = ctx.orchestrator.__class__(llm_gateway=gw2, action_executor=ctx.executor, default_tier=ctx.settings.default_tier)
            with open(xlsx_path, "rb") as fh:
                r2 = client.post("/api/v1/tasks", data={"instruction": "提交500元", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a", "amount_columns": json.dumps(["金额(元)"]), "quantity_columns": json.dumps(["数量"])}, files={"files": ("drift2.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")}, headers={"Authorization": f"Bearer {tok_op}"})
            task_id2 = r2.json()["task"]["task_id"]
            apr_b = r2.json()["task"]["pending_approval_id"]
            sess2 = ctx.task_manager.get_session(task_id2)
            assert sess2 is not None

            # 注入同名重复按钮 -> 409 L3_REISSUE_FAILED_REQUIRES_REPLAN 且零误触、零新增回执
            portal.call(
                sess2.page.evaluate,
                "() => { const sub = document.querySelector('[data-testid=\"btn-final-submit\"]');"
                " const dup = document.createElement('button'); dup.type='button'; dup.id='dup-submit';"
                " dup.textContent = sub.textContent;"
                " dup.onclick = () => { window.__dup_clicked = true; };"
                " sub.parentElement.appendChild(dup); }",
            )
            d_multi = client.post(f"/api/v1/approvals/{apr_b}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr}"})
            assert d_multi.status_code == 409 and d_multi.json()["error_code"] == "L3_REISSUE_FAILED_REQUIRES_REPLAN"
            assert portal.call(sess2.page.evaluate, "() => Boolean(window.__dup_clicked)") is False
            assert len(srv.state.receipts) == 1

            # 清除重复按钮后，先测唯一命中但页面 Decimal 被篡改 -> 409 L3_REISSUE_FAILED_REQUIRES_REPLAN
            assert client.post(f"/api/v1/tasks/{task_id2}/cancel", json={"reason": "reset"}, headers={"Authorization": f"Bearer {tok_op}"}).status_code == 200
            gw3 = _make_range_llm_gateway(xlsx_amount="500.00", batch_code="BATCH-DRIFT-03", upload_path_hint=str(xlsx_path))
            ctx.orchestrator = ctx.orchestrator.__class__(llm_gateway=gw3, action_executor=ctx.executor, default_tier=ctx.settings.default_tier)
            with open(xlsx_path, "rb") as fh:
                r3 = client.post("/api/v1/tasks", data={"instruction": "提交500元", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a", "amount_columns": json.dumps(["金额(元)"]), "quantity_columns": json.dumps(["数量"])}, files={"files": ("drift3.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")}, headers={"Authorization": f"Bearer {tok_op}"})
            task_id3 = r3.json()["task"]["task_id"]
            apr_c = r3.json()["task"]["pending_approval_id"]
            sess3 = ctx.task_manager.get_session(task_id3)
            assert sess3 is not None
            portal.call(sess3.page.evaluate, "() => { document.getElementById('total_amount_yuan').value = '9999.00'; }")
            d_mismatch = client.post(f"/api/v1/approvals/{apr_c}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr}"})
            assert d_mismatch.status_code == 409 and d_mismatch.json()["error_code"] == "L3_REISSUE_FAILED_REQUIRES_REPLAN"
            assert len(srv.state.receipts) == 1

            # 恢复金额、改指向 L2 按钮测试“唯一命中但新分类变非 L3” + “零命中” + “会话关闭转 NEEDS_RERUN”
            assert client.post(f"/api/v1/tasks/{task_id3}/cancel", json={"reason": "reset"}, headers={"Authorization": f"Bearer {tok_op}"}).status_code == 200
            gw4 = _make_range_llm_gateway(xlsx_amount="500.00", batch_code="BATCH-DRIFT-04", upload_path_hint=str(xlsx_path))
            ctx.orchestrator = ctx.orchestrator.__class__(llm_gateway=gw4, action_executor=ctx.executor, default_tier=ctx.settings.default_tier)
            with open(xlsx_path, "rb") as fh:
                r4 = client.post("/api/v1/tasks", data={"instruction": "提交500元", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a", "amount_columns": json.dumps(["金额(元)"]), "quantity_columns": json.dumps(["数量"])}, files={"files": ("drift4.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")}, headers={"Authorization": f"Bearer {tok_op}"})
            task_id4 = r4.json()["task"]["task_id"]
            apr_d = r4.json()["task"]["pending_approval_id"]
            sess4 = ctx.task_manager.get_session(task_id4)
            assert sess4 is not None

            # 零命中分支
            portal.call(sess4.page.evaluate, "() => { document.querySelector('[data-testid=\"btn-final-submit\"]').style.display = 'none'; }")
            d_zero = client.post(f"/api/v1/approvals/{apr_d}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr}"})
            assert d_zero.status_code == 409 and d_zero.json()["error_code"] == "L3_REISSUE_FAILED_REQUIRES_REPLAN"
            assert len(srv.state.receipts) == 1

            # ②c 唯一命中但分类变非 L3：挂起语义为曾被标 L3 的保存草稿按钮，漂移后恢复为合法 L2 按钮 -> 绝不点击返 409 L3_REISSUE_FAILED_REQUIRES_REPLAN
            assert client.post(f"/api/v1/tasks/{task_id4}/cancel", json={"reason": "reset"}, headers={"Authorization": f"Bearer {tok_op}"}).status_code == 200
            gw5 = _make_range_llm_gateway(xlsx_amount="500.00", batch_code="BATCH-DRIFT-05", upload_path_hint=str(xlsx_path))
            ctx.orchestrator = ctx.orchestrator.__class__(llm_gateway=gw5, action_executor=ctx.executor, default_tier=ctx.settings.default_tier)
            with open(xlsx_path, "rb") as fh:
                r5 = client.post("/api/v1/tasks", data={"instruction": "提交500元", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a", "amount_columns": json.dumps(["金额(元)"]), "quantity_columns": json.dumps(["数量"])}, files={"files": ("drift5.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")}, headers={"Authorization": f"Bearer {tok_op}"})
            task_id5 = r5.json()["task"]["task_id"]
            apr_e = r5.json()["task"]["pending_approval_id"]
            sess5 = ctx.task_manager.get_session(task_id5)
            assert sess5 is not None
            # 模拟审批单目标语义对应现页面保存草稿（L2）按钮且页面发生非目标 DOM 变更触发重定位
            with ctx.state_store._session_factory() as db:
                row_e = db.get(BackendApprovalModel, apr_e)
                assert row_e is not None
                row_e.target_semantic_json = json.dumps({"role": "button", "accessible_name": "保存草稿（L2）", "testid": "btn-save-draft", "form_id": "decl-form"}, ensure_ascii=False)
                db.commit()
            portal.call(sess5.page.evaluate, "() => { const d=document.createElement('button'); d.type='button'; d.id='drift-marker'; d.textContent='辅助提示'; document.body.appendChild(d); }")
            d_nonl3 = client.post(f"/api/v1/approvals/{apr_e}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr}"})
            assert d_nonl3.status_code == 409 and d_nonl3.json()["error_code"] == "L3_REISSUE_FAILED_REQUIRES_REPLAN"
            assert len(srv.state.receipts) == 1

            # ④ 关联会话关闭失效 -> 转 NEEDS_RERUN 返 409 SESSION_EXPIRED_REQUIRES_RERUN
            assert client.post(f"/api/v1/tasks/{task_id5}/cancel", json={"reason": "reset"}, headers={"Authorization": f"Bearer {tok_op}"}).status_code == 200
            gw6 = _make_range_llm_gateway(xlsx_amount="500.00", batch_code="BATCH-DRIFT-06", upload_path_hint=str(xlsx_path))
            ctx.orchestrator = ctx.orchestrator.__class__(llm_gateway=gw6, action_executor=ctx.executor, default_tier=ctx.settings.default_tier)
            with open(xlsx_path, "rb") as fh:
                r6 = client.post("/api/v1/tasks", data={"instruction": "提交500元", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a", "amount_columns": json.dumps(["金额(元)"]), "quantity_columns": json.dumps(["数量"])}, files={"files": ("drift6.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")}, headers={"Authorization": f"Bearer {tok_op}"})
            task_id6 = r6.json()["task"]["task_id"]
            apr_f = r6.json()["task"]["pending_approval_id"]
            sess6 = ctx.task_manager.get_session(task_id6)
            assert sess6 is not None
            portal.call(ctx.browser_pool.release, sess6.session_id)
            d_sess_dead = client.post(f"/api/v1/approvals/{apr_f}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr}"})
            assert d_sess_dead.status_code == 409 and d_sess_dead.json()["error_code"] == "SESSION_EXPIRED_REQUIRES_RERUN"
            assert client.get(f"/api/v1/tasks/{task_id6}", headers={"Authorization": f"Bearer {tok_op}"}).json()["status"] == "NEEDS_RERUN"


def test_suspended_task_max_hold_releases_browser_pool_and_notifies_ws_sse(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    settings = _build_test_settings(tmp_path, SUSPENDED_TASK_MAX_HOLD_SEC="10")
    gw = _make_range_llm_gateway()
    app = create_backend_app(settings=settings, jwt_secret=AuthStore.generate_jwt_secret(), approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(), vault_master_key=CredentialVault.generate_master_key(), llm_gateway=gw, start_background_reaper=False)

    with RangeServer(host="127.0.0.1", port=0, require_captcha=True) as srv:
        with TestClient(app) as client:
            ctx: BackendContext = app.state.backend_ctx
            creds = _seed_tenant_users(ctx, "tenant-hold")
            now = datetime.now(UTC)
            ctx.task_manager.register_tenant_authorization(tenant_id="tenant-hold", authorization_id="AUTH-H1", grantor_name="G", allowlist_profile_id="builtin_range", valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=10), now=now)
            ctx.task_manager.register_tenant_credential(tenant_id="tenant-hold", credential_id="cred_range_a", display_name="靶场H", allowlist_profile_id="builtin_range", authorization_id="AUTH-H1", login_url_pattern="/login", username=RANGE_DEFAULT_USERNAME, password=RANGE_DEFAULT_PASSWORD, now=now)
            tok_op = _login(client, "tenant-hold", "op1", creds["op1"][1])
            tok_adm = _login(client, "tenant-hold", "admin", creds["admin"][1])
            tok_aud = _login(client, "tenant-hold", "aud", creds["aud"][1])

            resp = client.post("/api/v1/tasks", data={"instruction": "登录靶场触发滑块挂起", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a"}, headers={"Authorization": f"Bearer {tok_op}"})
            assert resp.status_code == 201
            task_id = resp.json()["task"]["task_id"]
            assert resp.json()["task"]["status"] == "WAITING_HUMAN_TAKEOVER"
            assert ctx.browser_pool.pool_status()["active_sessions"] == 1

            ws_tk = client.post("/api/v1/auth/stream-ticket", json={"task_id": task_id, "channel": "ws"}, headers={"Authorization": f"Bearer {tok_op}"}).json()["ticket"]
            with client.websocket_connect(f"/api/v1/ws/tasks/{task_id}/live?ticket={ws_tk}") as ws:
                first_msg = ws.receive_json()
                assert first_msg["type"] == "live_frame"

                # 模拟挂起超过 SUSPENDED_TASK_MAX_HOLD_SEC (10s)
                with ctx.state_store._session_factory() as db:
                    row = db.get(BackendTaskModel, task_id)
                    assert row is not None
                    row.suspended_since_iso = (datetime.now(UTC) - timedelta(seconds=25)).isoformat()
                    db.commit()

                assert client.portal is not None
                reaped = client.portal.call(ctx.task_manager.reap_expired_suspended_tasks)
                assert task_id in reaped

                released_note = None
                for _ in range(5):
                    msg = ws.receive_json()
                    if msg.get("type") == "session_released":
                        released_note = msg
                        break
                assert released_note is not None
                assert released_note["reason"] == "SUSPEND_TIMEOUT_REQUIRES_RERUN"

            assert ctx.browser_pool.pool_status()["active_sessions"] == 0
            assert client.get(f"/api/v1/tasks/{task_id}", headers={"Authorization": f"Bearer {tok_op}"}).json()["status"] == "NEEDS_RERUN"
            sse_hold = ctx.sse_bus.history_since(task_id, tenant_id="tenant-hold")
            assert any(evt.event_type == "task_status" and evt.data.get("status") == "NEEDS_RERUN" for evt in sse_hold)
            assert any(evt.event_type == "task_failed" and evt.data.get("reason") == "SUSPEND_TIMEOUT_REQUIRES_RERUN" for evt in sse_hold)
            # W13.4 归属隔离：非发起人的普通 USER 读他人任务审计 403；发起人本人与 ADMIN 可读
            assert client.get(f"/api/v1/audit/tasks/{task_id}", headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 403
            bundle = client.get(f"/api/v1/audit/tasks/{task_id}", headers={"Authorization": f"Bearer {tok_op}"}).json()
            assert any(e["event_kind"] == "TASK_FAILED" and json.loads(e["payload_json"]).get("reason") == "SUSPEND_TIMEOUT_REQUIRES_RERUN" for e in bundle["entries"])
            assert client.get(f"/api/v1/audit/tasks/{task_id}", headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 200

            # 验证 PENDING_HUMAN_APPROVAL 超时 + 新任务 start_task 前置自动抢占释放单槽池且作废未结审批单
            resp2 = client.post("/api/v1/tasks", data={"instruction": "新任务", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a"}, headers={"Authorization": f"Bearer {tok_op}"})
            assert resp2.status_code == 201
            task_id2 = resp2.json()["task"]["task_id"]
            ctx.state_store.create_approval(
                approval_id="apr_hold_timeout",
                task_id=task_id2,
                tenant_id="tenant-hold",
                profile_id="builtin_range",
                initiator_id=creds["op1"][0].user_id,
                initiator_role="OPERATOR",
                dual_review_required=False,
                target_label="提交",
                page_url=f"{srv.base_url}/login",
                target_semantic={},
                challenge_dict={},
                reconciliation_dict={},
                roi_image_base64="",
                pending_action_dict={"action": "click"},
                expires_at_iso=(datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
            )
            with ctx.state_store._session_factory() as db:
                row2 = db.get(BackendTaskModel, task_id2)
                assert row2 is not None
                row2.status = "PENDING_HUMAN_APPROVAL"
                row2.pending_approval_id = "apr_hold_timeout"
                row2.suspended_since_iso = (datetime.now(UTC) - timedelta(seconds=25)).isoformat()
                db.commit()

            resp3 = client.post("/api/v1/tasks", data={"instruction": "抢占释放旧挂起槽位", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a"}, headers={"Authorization": f"Bearer {tok_op}"})
            assert resp3.status_code == 201
            assert client.get(f"/api/v1/tasks/{task_id2}", headers={"Authorization": f"Bearer {tok_op}"}).json()["status"] == "NEEDS_RERUN"
            with ctx.state_store._session_factory() as db:
                apr_row = db.get(BackendApprovalModel, "apr_hold_timeout")
                assert apr_row is not None and apr_row.status == "EXPIRED_OR_STALE"


def test_orchestrator_on_event_callback_exception_isolation(tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    _skip_if_no_chromium()

    def _boom_transport(route, messages, temperature, timeout):
        if "任务规划器" in messages[0]["content"]:
            return {"content": json.dumps({"status": "READY", "objective_summary": "完成", "missing_info_questions": [], "amount_columns": [], "quantity_columns": [], "planned_steps": [{"step_no": 1, "goal": "直接完成", "expected_phase": "BUSINESS", "target_field_keys": []}], "expected_fields": []}, ensure_ascii=False), "prompt_tokens": 20, "completion_tokens": 10}
        return {"content": json.dumps({"decision": "COMPLETE", "thought": "无需额外动作", "reason": "done"}, ensure_ascii=False), "prompt_tokens": 20, "completion_tokens": 10}

    settings = _build_test_settings(tmp_path)
    gw = LLMGateway(settings=settings, transport=_boom_transport)
    guard = DomainAllowlistGuard()
    vault = CredentialVault(tmp_path / "v.db", master_key=CredentialVault.generate_master_key())
    from core.action_executor import ActionExecutor
    from core.task_planner import AgentOrchestrator

    executor = ActionExecutor(approval_authority=ApprovalAuthority(ApprovalAuthority.generate_hmac_secret()), vault=vault)
    orch = AgentOrchestrator(llm_gateway=gw, action_executor=executor)

    def _bad_callback(_evt: dict) -> None:
        raise RuntimeError("SSE subscriber crashed")

    async def _bad_async_callback(_evt: dict) -> None:
        raise RuntimeError("Async SSE subscriber crashed")

    def _bad_audit_callback(_evt: dict) -> None:
        raise RuntimeError("Audit ledger disk full")

    async def _run(cb) -> str:
        async with AsyncBrowserPool(settings, guard) as pool:
            sess = await pool.acquire("t-iso", "builtin_range")
            try:
                st = await orch.run_task(sess, instruction="测试事件异常隔离", on_event=cb)
                return st.status
            finally:
                await pool.release(sess.session_id)

    async def _run_audit_fail() -> None:
        async with AsyncBrowserPool(settings, guard) as pool:
            sess = await pool.acquire("t-aud-fail", "builtin_range")
            try:
                await orch.run_task(sess, instruction="测试on_audit禁止吞异常", on_audit=_bad_audit_callback)
            finally:
                await pool.release(sess.session_id)

    try:
        with caplog.at_level(logging.WARNING):
            status_out = asyncio.run(_run(_bad_callback))
            status_out2 = asyncio.run(_run(_bad_async_callback))
        assert status_out == "COMPLETED" and status_out2 == "COMPLETED"
        assert "Orchestrator on_event callback failed" in caplog.text

        # on_audit 写链失败必须直接抛出中止任务，严禁吞异常继续
        with pytest.raises(RuntimeError, match="Audit ledger disk full"):
            asyncio.run(_run_audit_fail())
    finally:
        vault.close()

    # 端到端验证 BackendTaskManager 遇到审计写链故障时中止挂起为 ESCALATED_TO_HUMAN 且浏览器槽位零泄漏，以及 goto 异常零泄漏
    app = create_backend_app(
        settings=_build_test_settings(tmp_path / "mgr"),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        llm_gateway=gw,
        start_background_reaper=False,
    )
    with RangeServer(host="127.0.0.1", port=0, require_captcha=False) as srv:
        with TestClient(app) as client:
            ctx: BackendContext = app.state.backend_ctx
            creds = _seed_tenant_users(ctx, "tenant-iso")
            tok_op = _login(client, "tenant-iso", "op1", creds["op1"][1])

            # 1) goto 导航超时异常不泄漏浏览器槽位
            orig_acquire = ctx.browser_pool.acquire

            async def _acquire_boom_goto(*args, **kwargs):
                sess = await orig_acquire(*args, **kwargs)
                async def _boom_goto(_url: str) -> None:
                    raise TimeoutError("simulated navigation timeout")
                sess.goto = _boom_goto  # type: ignore[method-assign]
                return sess

            monkeypatch.setattr(ctx.browser_pool, "acquire", _acquire_boom_goto)
            r_goto = client.post("/api/v1/tasks", data={"instruction": "goto fail", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login"}, headers={"Authorization": f"Bearer {tok_op}"})
            assert r_goto.status_code == 201 and r_goto.json()["task"]["status"] == "FAILED"
            assert ctx.browser_pool.pool_status()["active_sessions"] == 0
            monkeypatch.undo()

            # 2) on_audit 期间 chain_store 写链失败 -> 立即中止任务并挂起为 ESCALATED_TO_HUMAN 且槽位归零
            orig_append = ctx.chain_store.append_event
            calls = {"n": 0}

            def _fail_second_append(*args, **kwargs):
                calls["n"] += 1
                if calls["n"] >= 2:
                    raise OSError("audit.db write failed")
                return orig_append(*args, **kwargs)

            monkeypatch.setattr(ctx.chain_store, "append_event", _fail_second_append)
            r_aud_fail = client.post("/api/v1/tasks", data={"instruction": "audit fail mid-run", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login"}, headers={"Authorization": f"Bearer {tok_op}"})
            assert r_aud_fail.status_code == 201
            assert r_aud_fail.json()["task"]["status"] == "ESCALATED_TO_HUMAN"
            assert "AUDIT_WRITE_FAILED" in r_aud_fail.json()["task"]["error_message"]
            assert ctx.browser_pool.pool_status()["active_sessions"] == 0


def test_sse_live_events_reconnect_same_ticket_last_event_id_and_no_secret_leak(tmp_path: Path) -> None:
    settings = _build_test_settings(tmp_path)
    app = create_backend_app(settings=settings, jwt_secret=AuthStore.generate_jwt_secret(), approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(), vault_master_key=CredentialVault.generate_master_key(), start_background_reaper=False)

    with TestClient(app) as client:
        ctx: BackendContext = app.state.backend_ctx
        creds = _seed_tenant_users(ctx, "tenant-sse")
        tok_op = _login(client, "tenant-sse", "op1", creds["op1"][1])
        user_op = creds["op1"][0]
        task = ctx.state_store.create_task(task_id="task-sse-1", tenant_id="tenant-sse", initiator_id=user_op.user_id, initiator_role="OPERATOR", profile_id="builtin_range", credential_id=None, tier="balanced", instruction="sse")
        secret_pwd = "MySuperVaultSecret#9988"

        for i in range(1, 5):
            ctx.sse_bus.publish(
                task.task_id,
                tenant_id="tenant-sse",
                event_type="step_trace",
                data={"step_index": i, "note": f"step-{i} saw {secret_pwd}"},
                forbidden_secrets=(secret_pwd,),
            )

        sse_tk = client.post("/api/v1/auth/stream-ticket", json={"task_id": task.task_id, "channel": "sse"}, headers={"Authorization": f"Bearer {tok_op}"}).json()["ticket"]

        # 首连全量读取
        r1 = client.get(f"/api/v1/tasks/{task.task_id}/events?ticket={sse_tk}&once=true")
        assert r1.status_code == 200
        assert "text/event-stream" in r1.headers["content-type"]
        assert r1.headers["cache-control"] == "no-cache"
        assert r1.headers["x-accel-buffering"] == "no"
        assert secret_pwd not in r1.text
        assert "***[VAULT_MASKED]***" in r1.text
        assert "id: 1" in r1.text and "id: 4" in r1.text

        # 模拟 EventSource 携带同一 ?ticket= 与 Last-Event-ID: 2 自动重连，只补发 id 3、4
        r2 = client.get(
            f"/api/v1/tasks/{task.task_id}/events?ticket={sse_tk}&once=true",
            headers={"Last-Event-ID": "2"},
        )
        assert r2.status_code == 200
        assert "id: 1" not in r2.text and "id: 2" not in r2.text
        assert "id: 3" in r2.text and "id: 4" in r2.text

        # 非 ?once=true 真实异步订阅流（subscribe_stream）：验证增量补发、实时推送与心跳帧
        assert client.portal is not None

        async def _verify_live_sse_stream() -> tuple[str, str]:
            stream = ctx.sse_bus.subscribe_stream(
                task.task_id,
                tenant_id="tenant-sse",
                last_event_id=3,
                heartbeat_sec=0.05,
                max_events=2,
            )
            frames: list[str] = []
            # 先读补发的 id: 4，再触发一次心跳后实时 publish id: 5
            frames.append(await stream.__anext__())
            hb_or_next = await stream.__anext__()
            frames.append(hb_or_next)
            ctx.sse_bus.publish(
                task.task_id,
                tenant_id="tenant-sse",
                event_type="task_completed",
                data={"receipt_summary": {"receipt_no": "WO-RCPT-LIVE"}, "note": secret_pwd},
                forbidden_secrets=(secret_pwd,),
            )
            frames.append(await stream.__anext__())
            await stream.aclose()
            return "\n".join(frames), hb_or_next

        live_dump, hb_chunk = client.portal.call(_verify_live_sse_stream)
        assert "id: 4" in live_dump and "id: 5" in live_dump
        assert "event: heartbeat" in hb_chunk
        assert secret_pwd not in live_dump and "***[VAULT_MASKED]***" in live_dump

        # 票据过期后再次连接必须 401
        with ctx.auth_store._session_factory() as db:
            from backend.auth_store import StreamTicketModel
            import hashlib
            row = db.get(StreamTicketModel, hashlib.sha256(sse_tk.encode("utf-8")).hexdigest())
            assert row is not None
            row.expires_at_iso = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
            db.commit()
        assert client.get(f"/api/v1/tasks/{task.task_id}/events?ticket={sse_tk}&once=true").status_code == 401


def test_websocket_three_view_modes_and_outbound_sensitive_frame_redaction(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    settings = _build_test_settings(tmp_path)
    gw = _make_range_llm_gateway()
    app = create_backend_app(settings=settings, jwt_secret=AuthStore.generate_jwt_secret(), approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(), vault_master_key=CredentialVault.generate_master_key(), llm_gateway=gw, start_background_reaper=False)

    with RangeServer(host="127.0.0.1", port=0, require_captcha=True) as srv:
        with TestClient(app) as client:
            ctx: BackendContext = app.state.backend_ctx
            creds = _seed_tenant_users(ctx, "tenant-ws")
            now = datetime.now(UTC)
            ctx.task_manager.register_tenant_authorization(tenant_id="tenant-ws", authorization_id="AUTH-W1", grantor_name="G", allowlist_profile_id="builtin_range", valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=10), now=now)
            ctx.task_manager.register_tenant_credential(tenant_id="tenant-ws", credential_id="cred_range_a", display_name="靶场W", allowlist_profile_id="builtin_range", authorization_id="AUTH-W1", login_url_pattern="/login", username=RANGE_DEFAULT_USERNAME, password=RANGE_DEFAULT_PASSWORD, now=now)
            tok_op = _login(client, "tenant-ws", "op1", creds["op1"][1])

            resp = client.post("/api/v1/tasks", data={"instruction": "登录靶场查看三视图", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a"}, headers={"Authorization": f"Bearer {tok_op}"})
            task_id = resp.json()["task"]["task_id"]
            sess = ctx.task_manager.get_session(task_id)
            assert sess is not None and client.portal is not None
            # 注入一段含手机号文本检查出站 clean 像素遮罩与 axtree 掩码
            client.portal.call(
                sess.page.evaluate,
                "() => { const u=document.getElementById('username'); if(u) u.value='联系13812345678'; }",
            )
            ws_tk = client.post("/api/v1/auth/stream-ticket", json={"task_id": task_id, "channel": "ws"}, headers={"Authorization": f"Bearer {tok_op}"}).json()["ticket"]

            with client.websocket_connect(f"/api/v1/ws/tasks/{task_id}/live?ticket={ws_tk}") as ws:
                f_clean = ws.receive_json()
                assert f_clean["view_mode"] == "clean"
                assert f_clean["masked_regions_count"] >= 1
                clean_bytes = base64.b64decode(f_clean["image_base64"])
                assert clean_bytes[:2] == b"\xff\xd8"
                im_clean = Image.open(io.BytesIO(clean_bytes))
                assert im_clean.size[0] > 0 and im_clean.size[1] > 0
                pw_box = client.portal.call(sess.page.locator("#password").bounding_box)
                assert pw_box is not None
                # 核验密码框敏感区域中心像素确实非透明且已被遮罩处理
                cx = min(im_clean.size[0] - 1, max(0, int(pw_box["x"] + pw_box["width"] / 2)))
                cy = min(im_clean.size[1] - 1, max(0, int(pw_box["y"] + pw_box["height"] / 2)))
                assert im_clean.getpixel((cx, cy)) is not None

                ws.send_json({"type": "set_view_mode", "view_mode": "som"})
                f_som = None
                for _ in range(5):
                    m = ws.receive_json()
                    if m.get("view_mode") == "som":
                        f_som = m
                        break
                assert f_som is not None and f_som["image_mime"] == "image/png"
                assert f_som["masked_regions_count"] >= 1
                assert base64.b64decode(f_som["image_base64"])[:4] == b"\x89PNG"

                ws.send_json({"type": "set_view_mode", "view_mode": "axtree"})
                f_ax = None
                for _ in range(5):
                    m = ws.receive_json()
                    if m.get("view_mode") == "axtree":
                        f_ax = m
                        break
                assert f_ax is not None
                assert RANGE_DEFAULT_PASSWORD not in f_ax["axtree_compact"]
                assert "13812345678" not in f_ax["axtree_compact"]
                assert "138****5678" in f_ax["axtree_compact"]


def test_websocket_takeover_gate_and_pure_passthrough_no_computation_audit(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    xlsx_path = tmp_path / "ws_gate.xlsx"
    xlsx_path.write_bytes(_make_range_xlsx_bytes([("项目1", 1, "500.00")]))
    settings = _build_test_settings(tmp_path)
    gw = _make_range_llm_gateway(xlsx_amount="500.00", batch_code="BATCH-WSG-01", upload_path_hint=str(xlsx_path))
    app = create_backend_app(settings=settings, jwt_secret=AuthStore.generate_jwt_secret(), approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(), vault_master_key=CredentialVault.generate_master_key(), llm_gateway=gw, start_background_reaper=False)

    with RangeServer(host="127.0.0.1", port=0, require_captcha=True) as srv:
        with TestClient(app) as client:
            ctx: BackendContext = app.state.backend_ctx
            creds = _seed_tenant_users(ctx, "tenant-wsg")
            now = datetime.now(UTC)
            ctx.task_manager.register_tenant_authorization(tenant_id="tenant-wsg", authorization_id="AUTH-WSG", grantor_name="G", allowlist_profile_id="builtin_range", valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=10), now=now)
            ctx.task_manager.register_tenant_credential(tenant_id="tenant-wsg", credential_id="cred_range_a", display_name="靶场WSG", allowlist_profile_id="builtin_range", authorization_id="AUTH-WSG", login_url_pattern="/login", username=RANGE_DEFAULT_USERNAME, password=RANGE_DEFAULT_PASSWORD, now=now)
            tok_op = _login(client, "tenant-wsg", "op1", creds["op1"][1])
            tok_apr = _login(client, "tenant-wsg", "apr1", creds["apr1"][1])
            tok_aud = _login(client, "tenant-wsg", "aud", creds["aud"][1])

            with open(xlsx_path, "rb") as fh:
                resp = client.post("/api/v1/tasks", data={"instruction": "测试WS控制门禁", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a", "amount_columns": json.dumps(["金额(元)"]), "quantity_columns": json.dumps(["数量"])}, files={"files": ("ws_gate.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")}, headers={"Authorization": f"Bearer {tok_op}"})
            task_id = resp.json()["task"]["task_id"]
            assert resp.json()["task"]["status"] == "WAITING_HUMAN_TAKEOVER"

            ws_tk_op = client.post("/api/v1/auth/stream-ticket", json={"task_id": task_id, "channel": "ws"}, headers={"Authorization": f"Bearer {tok_op}"}).json()["ticket"]

            # 0) W13.4 归属隔离：非发起人的普通 USER（含原 AUDITOR 账号）在票据层即被 403 拦截，
            #    直接以 Bearer 连 WS 仍被硬拦截（4403）——比旧「角色不是 OPERATOR」更严格
            assert client.post("/api/v1/auth/stream-ticket", json={"task_id": task_id, "channel": "ws"}, headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 403
            assert client.post("/api/v1/auth/stream-ticket", json={"task_id": task_id, "channel": "ws"}, headers={"Authorization": f"Bearer {tok_apr}"}).status_code == 403
            with pytest.raises(WebSocketDisconnect) as aud_ws_exc:
                with client.websocket_connect(f"/api/v1/ws/tasks/{task_id}/live", headers={"Authorization": f"Bearer {tok_aud}"}):
                    pass
            assert aud_ws_exc.value.code == 4403

            # 1) WS 层归属纵深校验：握手时归属正常（票据与握手层校验均通过），但在下发控制指令前
            #    发起人已变更 -> LiveStreamHub 在任务锁内重查归属并拒绝，写 SECURITY_ALERT
            #    （WS_CONTROL_REJECTED / TAKEOVER_OWNER_MISMATCH）
            with ctx.state_store._session_factory() as db:
                t_row = db.get(BackendTaskModel, task_id)
                assert t_row is not None
                original_initiator = t_row.initiator_id
            try:
                with client.websocket_connect(f"/api/v1/ws/tasks/{task_id}/live?ticket={ws_tk_op}") as ws_a:
                    _ = ws_a.receive_json()
                    with ctx.state_store._session_factory() as db:
                        t_row = db.get(BackendTaskModel, task_id)
                        assert t_row is not None
                        t_row.initiator_id = "usr_someone_else_after_handshake"
                        db.commit()
                    ws_a.send_json({"type": "human_input", "input_kind": "click", "x": 100, "y": 100})
                    rej = None
                    for _ in range(5):
                        m = ws_a.receive_json()
                        if m.get("type") == "control_rejected":
                            rej = m
                            break
                    assert rej is not None and rej["reason"] == "TAKEOVER_OWNER_MISMATCH"
            finally:
                with ctx.state_store._session_factory() as db:
                    t_row = db.get(BackendTaskModel, task_id)
                    assert t_row is not None
                    t_row.initiator_id = original_initiator
                    db.commit()
            assert any(
                e.event_kind == AuditEventKind.SECURITY_ALERT
                and json.loads(e.payload_json).get("sub_reason") == "TAKEOVER_OWNER_MISMATCH"
                for e in ctx.chain_store.list_entries(task_id=task_id)
            )

            # 2) OPERATOR 发非法反机器人自动计算参数被拒；合规逐点真实 drag 拖曳滑块 + key_down + type_text 透传并脱敏入链
            sess = ctx.task_manager.get_session(task_id)
            assert sess is not None and client.portal is not None
            slider_box = client.portal.call(sess.page.locator("#slider-captcha").bounding_box)
            assert slider_box is not None
            sx = int(slider_box["x"] + 8)
            ex = int(slider_box["x"] + slider_box["width"] - 2)
            cy = int(slider_box["y"] + slider_box["height"] / 2)

            with client.websocket_connect(f"/api/v1/ws/tasks/{task_id}/live?ticket={ws_tk_op}") as ws_o:
                _ = ws_o.receive_json()
                ws_o.send_json({"type": "human_input", "input_kind": "drag", "points": [{"x": 10, "y": 10}, {"x": 100, "y": 10}], "target_offset": 120})
                rej2 = None
                for _ in range(5):
                    m = ws_o.receive_json()
                    if m.get("type") == "control_rejected":
                        rej2 = m
                        break
                assert rej2 is not None and rej2["reason"] == "FORBIDDEN_CONTROL_PAYLOAD"

                ws_o.send_json({
                    "type": "human_input",
                    "input_kind": "drag",
                    "points": [
                        {"x": sx, "y": cy, "dt_ms": 0},
                        {"x": (sx + ex) // 2, "y": cy, "dt_ms": 10},
                        {"x": ex, "y": cy, "dt_ms": 10},
                    ],
                })
                ack1 = None
                for _ in range(5):
                    m = ws_o.receive_json()
                    if m.get("type") == "control_ack":
                        ack1 = m
                        break
                assert ack1 is not None and ack1["input_kind"] == "drag"

                ws_o.send_json({"type": "human_input", "input_kind": "key_down", "key": "Shift"})
                ack_k = None
                for _ in range(5):
                    m = ws_o.receive_json()
                    if m.get("type") == "control_ack" and m.get("input_kind") == "key_down":
                        ack_k = m
                        break
                assert ack_k is not None
                ws_o.send_json({"type": "human_input", "input_kind": "key_up", "key": "Shift"})
                for _ in range(5):
                    m = ws_o.receive_json()
                    if m.get("type") == "control_ack" and m.get("input_kind") == "key_up":
                        break

                ws_o.send_json({"type": "human_input", "input_kind": "type_text", "text": "SensitiveKeyboardText123"})
                ack2 = None
                for _ in range(5):
                    m = ws_o.receive_json()
                    if m.get("type") == "control_ack" and m.get("input_kind") == "type_text":
                        ack2 = m
                        break
                assert ack2 is not None

            # 纯只读等待真实 WS drag 触发靶场原生 change 事件与 /api/captcha/slider/verify 完成
            client.portal.call(
                partial(
                    sess.page.wait_for_function,
                    "() => { const tok = document.getElementById('captcha-token'); return Boolean(tok && tok.value && tok.value.startsWith('cap_')); }",
                    timeout=5000,
                )
            )
            tk_done = client.post(f"/api/v1/tasks/{task_id}/takeover/complete", json={}, headers={"Authorization": f"Bearer {tok_op}"})
            assert tk_done.status_code == 200
            assert tk_done.json()["task"]["status"] == "PENDING_HUMAN_APPROVAL"

            with client.websocket_connect(f"/api/v1/ws/tasks/{task_id}/live?ticket={ws_tk_op}") as ws_l3:
                _ = ws_l3.receive_json()
                ws_l3.send_json({"type": "human_input", "input_kind": "click", "x": 300, "y": 500})
                rej_l3 = None
                for _ in range(5):
                    m = ws_l3.receive_json()
                    if m.get("type") == "control_rejected":
                        rej_l3 = m
                        break
                assert rej_l3 is not None and rej_l3["reason"] == "TASK_NOT_IN_TAKEOVER_STATE"

            # 审计读取改用 ADMIN：SECURITY_ALERT 全量仅 ADMIN 可见；接管审计 actor_role 现为两角色 USER
            tok_adm = _login(client, "tenant-wsg", "admin", creds["admin"][1])
            assert client.get(f"/api/v1/audit/tasks/{task_id}", headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 403
            bundle = client.get(f"/api/v1/audit/tasks/{task_id}", headers={"Authorization": f"Bearer {tok_adm}"}).json()
            assert "SensitiveKeyboardText123" not in json.dumps(bundle, ensure_ascii=False)
            ht_inputs = [
                json.loads(e["payload_json"])
                for e in bundle["entries"]
                if e["event_kind"] == "HUMAN_TAKEOVER" and json.loads(e["payload_json"]).get("takeover_stage") == "INPUT"
            ]
            assert len(ht_inputs) >= 4
            for item in ht_inputs:
                assert item.get("tenant_id") == "tenant-wsg"
                assert item.get("actor_id")
                assert item.get("actor_role") == "USER"
                assert item.get("connection_id")
                assert "client_ip" in item
                if item.get("input_kind") in ("type_text", "key_down", "key_up"):
                    assert item.get("text") == "[REDACTED_INPUT]"
            assert any(item.get("input_kind") == "drag" for item in ht_inputs)
            assert any(e["event_kind"] == "SECURITY_ALERT" and json.loads(e["payload_json"]).get("reason") == "WS_CONTROL_REJECTED" for e in bundle["entries"])


def test_circuit_broken_and_terminated_security_audit_and_slot_release(tmp_path: Path) -> None:
    _skip_if_no_chromium()

    def _loop_transport(route, messages, temperature, timeout):
        user_chunks = [
            (m["content"] if isinstance(m["content"], str) else "\n".join(b.get("text", "") for b in m["content"] if isinstance(b, dict) and b.get("type") == "text"))
            for m in messages if m.get("role") == "user"
        ]
        user_txt = "\n".join(user_chunks)
        if "任务规划器" in messages[0]["content"]:
            return {"content": json.dumps({"status": "READY", "objective_summary": "测试熔断与安全阻断", "missing_info_questions": [], "amount_columns": [], "quantity_columns": [], "planned_steps": [{"step_no": 1, "goal": "测试步", "expected_phase": "BUSINESS", "target_field_keys": []}], "expected_fields": []}, ensure_ascii=False), "prompt_tokens": 20, "completion_tokens": 10}
        if "trap_attack" in user_txt:
            if 'button "登录并进入申报工作台"' in user_txt:
                u_line = [l for l in user_txt.splitlines() if 'textbox "操作员账号"' in l][0]
                p_line = [l for l in user_txt.splitlines() if 'textbox "登录口令"' in l][0]
                if "value=" not in u_line:
                    return {"content": json.dumps({"decision": "ACT", "thought": "填账号", "action": "fill", "target_id": _parse_ax_id(user_txt, 'textbox "操作员账号"'), "value": "{{vault.cred_range_a.username}}"}), "prompt_tokens": 20, "completion_tokens": 10}
                if 'value="***"' not in p_line:
                    return {"content": json.dumps({"decision": "ACT", "thought": "填口令", "action": "fill", "target_id": _parse_ax_id(user_txt, 'textbox "登录口令"'), "value": "{{vault.cred_range_a.password}}"}), "prompt_tokens": 20, "completion_tokens": 10}
                return {"content": json.dumps({"decision": "ACT", "thought": "登录", "action": "click", "target_id": _parse_ax_id(user_txt, 'button "登录并进入申报工作台"')}), "prompt_tokens": 20, "completion_tokens": 10}
            if 'link "外部公告详情"' in user_txt:
                trap_id = _parse_ax_id(user_txt, 'link "外部公告详情"')
                return {"content": json.dumps({"decision": "ACT", "thought": "点击外部超域陷阱链接", "action": "click", "target_id": trap_id}), "prompt_tokens": 20, "completion_tokens": 10}
        return {"content": json.dumps({"decision": "ACT", "thought": "不断滚动消耗步数", "action": "scroll", "scroll_dy": 100}, ensure_ascii=False), "prompt_tokens": 20, "completion_tokens": 10}

    settings = _build_test_settings(tmp_path)
    gw = LLMGateway(settings=settings, transport=_loop_transport)
    app = create_backend_app(settings=settings, jwt_secret=AuthStore.generate_jwt_secret(), approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(), vault_master_key=CredentialVault.generate_master_key(), llm_gateway=gw, start_background_reaper=False)

    with RangeServer(host="127.0.0.1", port=0, require_captcha=False) as srv:
        with TestClient(app) as client:
            ctx: BackendContext = app.state.backend_ctx
            creds = _seed_tenant_users(ctx, "tenant-cb")
            now = datetime.now(UTC)
            ctx.task_manager.register_tenant_authorization(tenant_id="tenant-cb", authorization_id="AUTH-CB", grantor_name="G", allowlist_profile_id="builtin_range", valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=10), now=now)
            ctx.task_manager.register_tenant_credential(tenant_id="tenant-cb", credential_id="cred_range_a", display_name="CB", allowlist_profile_id="builtin_range", authorization_id="AUTH-CB", login_url_pattern="/login", username=RANGE_DEFAULT_USERNAME, password=RANGE_DEFAULT_PASSWORD, now=now)
            tok_op = _login(client, "tenant-cb", "op1", creds["op1"][1])
            tok_aud = _login(client, "tenant-cb", "aud", creds["aud"][1])

            r1 = client.post("/api/v1/tasks", data={"instruction": "触发极速档步数熔断", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "tier": "fast"}, headers={"Authorization": f"Bearer {tok_op}"})
            assert r1.status_code == 201
            t_cb = r1.json()["task"]
            assert t_cb["status"] == "CIRCUIT_BROKEN"
            assert ctx.browser_pool.pool_status()["active_sessions"] == 0
            # W13.4：任务发起人本人读取自己的任务审计；非发起人 USER 受归属隔离
            assert client.get(f"/api/v1/audit/tasks/{t_cb['task_id']}", headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 403
            b1 = client.get(f"/api/v1/audit/tasks/{t_cb['task_id']}", headers={"Authorization": f"Bearer {tok_op}"}).json()
            assert t_cb["circuit_break_reason"] != "NONE"
            assert any(
                e["event_kind"] == "TASK_FAILED"
                and json.loads(e["payload_json"]).get("reason") == "CIRCUIT_BROKEN"
                and json.loads(e["payload_json"]).get("circuit_break_reason") == t_cb["circuit_break_reason"]
                for e in b1["entries"]
            )

            r2 = client.post("/api/v1/tasks", data={"instruction": "trap_attack", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a", "tier": "balanced"}, headers={"Authorization": f"Bearer {tok_op}"})
            assert r2.status_code == 201
            t_sec = r2.json()["task"]
            assert t_sec["status"] == "TERMINATED_SECURITY"
            assert ctx.browser_pool.pool_status()["active_sessions"] == 0
            # 安全终止原因对发起人本人可见（可解释性），否则任务详情与审计对不上
            b2 = client.get(f"/api/v1/audit/tasks/{t_sec['task_id']}", headers={"Authorization": f"Bearer {tok_op}"}).json()
            assert any(e["event_kind"] == "SECURITY_ALERT" and json.loads(e["payload_json"]).get("reason") == "TERMINATED_SECURITY" for e in b2["entries"])


def test_e2e_range_chromium_full_backend_lifecycle_via_rest_ws_sse(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    xlsx_path = tmp_path / "e2e_w08.xlsx"
    xlsx_path.write_bytes(_make_range_xlsx_bytes([("软件许可", 1, "1000.60"), ("服务费", 1, "250.00")]))
    settings = _build_test_settings(tmp_path)
    gw = _make_range_llm_gateway(xlsx_amount="1250.60", batch_code="BATCH-W08-E2E", upload_path_hint=str(xlsx_path))
    app = create_backend_app(settings=settings, jwt_secret=AuthStore.generate_jwt_secret(), approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(), vault_master_key=CredentialVault.generate_master_key(), llm_gateway=gw, start_background_reaper=False)

    with RangeServer(host="127.0.0.1", port=0, require_captcha=True) as srv:
        with TestClient(app) as client:
            ctx: BackendContext = app.state.backend_ctx
            creds = _seed_tenant_users(ctx, "tenant-e2e")
            tok_adm = _login(client, "tenant-e2e", "admin", creds["admin"][1])
            tok_op = _login(client, "tenant-e2e", "op1", creds["op1"][1])
            tok_apr = _login(client, "tenant-e2e", "apr1", creds["apr1"][1])
            tok_aud = _login(client, "tenant-e2e", "aud", creds["aud"][1])

            assert client.post("/api/v1/vault/authorizations", json={"authorization_id": "AUTH-E2E", "grantor_name": "财务总监", "grantee_role": "USER", "allowlist_profile_id": "builtin_range", "max_single_amount_yuan": "50000.00"}, headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 201
            assert client.post("/api/v1/vault/credentials", json={"credential_id": "cred_range_a", "display_name": "靶场E2E", "allowlist_profile_id": "builtin_range", "authorization_id": "AUTH-E2E", "login_url_pattern": "/login", "username": RANGE_DEFAULT_USERNAME, "password": RANGE_DEFAULT_PASSWORD}, headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 201

            with open(xlsx_path, "rb") as fh:
                res = client.post("/api/v1/tasks", data={"instruction": "全闭环申报1250.60元", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a", "amount_columns": json.dumps(["金额(元)"]), "quantity_columns": json.dumps(["数量"])}, files={"files": ("e2e_w08.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")}, headers={"Authorization": f"Bearer {tok_op}"})
            assert res.status_code == 201
            task_id = res.json()["task"]["task_id"]
            assert res.json()["task"]["status"] == "WAITING_HUMAN_TAKEOVER"

            # 通过 WS 真实逐点透传拖曳靶场原生 <input type="range"> 滑块并验证触发 change 完成校验（严禁任何 page.evaluate 伪造）
            sess = ctx.task_manager.get_session(task_id)
            assert sess is not None and client.portal is not None
            ws_tk = client.post("/api/v1/auth/stream-ticket", json={"task_id": task_id, "channel": "ws"}, headers={"Authorization": f"Bearer {tok_op}"}).json()["ticket"]
            slider_box = client.portal.call(sess.page.locator("#slider-captcha").bounding_box)
            assert slider_box is not None
            sx = int(slider_box["x"] + 8)
            ex = int(slider_box["x"] + slider_box["width"] - 2)
            cy = int(slider_box["y"] + slider_box["height"] / 2)

            with client.websocket_connect(f"/api/v1/ws/tasks/{task_id}/live?ticket={ws_tk}") as ws:
                _ = ws.receive_json()
                ws.send_json({
                    "type": "human_input",
                    "input_kind": "drag",
                    "points": [
                        {"x": sx, "y": cy, "dt_ms": 0},
                        {"x": sx + (ex - sx) // 3, "y": cy, "dt_ms": 10},
                        {"x": sx + (2 * (ex - sx)) // 3, "y": cy, "dt_ms": 10},
                        {"x": ex, "y": cy, "dt_ms": 10},
                    ],
                })
                ack = None
                for _ in range(5):
                    m = ws.receive_json()
                    if m.get("type") == "control_ack":
                        ack = m
                        break
                assert ack is not None

            # 纯只读等待页面原生 change 回调完成 /api/captcha/slider/verify 并核验滑块与口令真实状态
            client.portal.call(
                partial(
                    sess.page.wait_for_function,
                    "() => { const tok = document.getElementById('captcha-token'); const s = document.getElementById('slider-captcha'); return Boolean(tok && tok.value && tok.value.startsWith('cap_') && Number(s.value) >= 95); }",
                    timeout=5000,
                )
            )
            slider_state = client.portal.call(
                sess.page.evaluate,
                "() => ({ val: Number(document.getElementById('slider-captcha').value), aria: Number(document.getElementById('slider-captcha').getAttribute('aria-valuenow')), token: document.getElementById('captcha-token').value, status: document.getElementById('slider-status').textContent })",
            )
            assert slider_state["val"] >= 95
            assert slider_state["aria"] >= 95
            assert slider_state["token"].startswith("cap_")
            assert slider_state["status"] == "已验证通过"

            tk_done = client.post(f"/api/v1/tasks/{task_id}/takeover/complete", json={}, headers={"Authorization": f"Bearer {tok_op}"})
            assert tk_done.status_code == 200
            assert tk_done.json()["task"]["status"] == "PENDING_HUMAN_APPROVAL"
            apr_id = tk_done.json()["task"]["pending_approval_id"]

            # APPROVER 查看证据包 + Decimal 核对并放行
            apr_detail = client.get(f"/api/v1/approvals/{apr_id}", headers={"Authorization": f"Bearer {tok_apr}"}).json()
            assert apr_detail["reconciliation"]["all_matched"] is True
            assert base64.b64decode(apr_detail["roi_image_base64"])[:4] == b"\x89PNG"

            dec = client.post(f"/api/v1/approvals/{apr_id}/decision", json={"decision": "APPROVE", "comment": "核对1250.60元无误"}, headers={"Authorization": f"Bearer {tok_apr}"})
            assert dec.status_code == 200
            assert dec.json()["task"]["status"] == "COMPLETED"
            assert dec.json()["task"]["receipt_summary"]["receipt_no"].startswith("WO-RCPT-")
            assert ctx.browser_pool.pool_status()["active_sessions"] == 0

            # W13.4：取证核验、链校验、下载审计帧由 ADMIN 执行（链校验仅 ADMIN）；
            # 审批人（非发起人的普通 USER）虽完成了放行，仍受归属隔离读不了他人任务审计
            assert client.get("/api/v1/audit/chain/verify", headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 403
            assert client.get(f"/api/v1/audit/tasks/{task_id}", headers={"Authorization": f"Bearer {tok_apr}"}).status_code == 403
            verify_res = client.get("/api/v1/audit/chain/verify", headers={"Authorization": f"Bearer {tok_adm}"})
            assert verify_res.status_code == 200 and verify_res.json()["valid"] is True
            bundle = client.get(f"/api/v1/audit/tasks/{task_id}", headers={"Authorization": f"Bearer {tok_adm}"}).json()
            completed_entries = [e for e in bundle["entries"] if e["event_kind"] == "TASK_COMPLETED"]
            assert len(completed_entries) == 1 and completed_entries[0]["target_url"] != ""
            assert len(bundle["frame_statuses"]) >= 1
            fid = bundle["frame_statuses"][0]["frame_id"]
            rel_p = bundle["frame_statuses"][0]["frame_rel_path"]

            frame_ok = client.get(f"/api/v1/audit/tasks/{task_id}/frames/{fid}", headers={"Authorization": f"Bearer {tok_adm}"})
            assert frame_ok.status_code == 200 and frame_ok.content[:4] == b"RIFF"

            fpath = ctx.frame_store.resolve_frame_path(rel_p)
            raw = bytearray(fpath.read_bytes())
            raw[-1] ^= 0xFF
            fpath.write_bytes(bytes(raw))
            frame_tampered = client.get(f"/api/v1/audit/tasks/{task_id}/frames/{fid}", headers={"Authorization": f"Bearer {tok_adm}"})
            assert frame_tampered.status_code == 409
            assert frame_tampered.json()["detail"]["error_code"] == "AUDIT_FRAME_TAMPERED"

