# -*- coding: utf-8 -*-
"""W10 · 轨迹蒸馏编译器、0-Token 混合回放自愈与脚本版本治理全离线验收测试。"""
from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import io
import json
from pathlib import Path
import re
import zipfile

from fastapi.testclient import TestClient
import pytest

from backend.auth_store import AuthStore
from backend.app import BackendContext, create_backend_app
from core.action_executor import ActionExecutor
from core.audit_models import AuditEventKind
from core.browser_pool import AsyncBrowserPool
from core.credential_vault import AuthorizationSpec, CredentialVault
from core.domain_allowlist import DomainAllowlistGuard
from core.executor_models import BrowserAction, FieldExpectation
from core.hybrid_replay import HybridReplayRunner
from core.llm_gateway import LLMGateway
from core.perception_models import AXNode, AXSnapshot
from core.planner_models import (
    AgentRunState,
    NextActionDecisionSchema,
    StepTraceRecord,
)
from core.safety_gate import ApprovalAuthority, SafetyGateBlockedError
from core.script_models import (
    DistilledScriptVersion,
    DistilledStep,
    ExpectedFieldTemplate,
    RequiredParamSpec,
    SemanticLocator,
    StepAssertion,
    TaskSourceTraceRecord,
    compute_script_content_sha256,
)
from core.script_store import DistilledScriptStore
from core.settings import AppSettings
from core.task_planner import AgentOrchestrator
from core.trajectory_distiller import DistillationError, TrajectoryDistiller
from range.mock_portal import ALLOWED_BIZ_TYPES, ALLOWED_TAX_PROFILES, RANGE_DEFAULT_PASSWORD, RANGE_DEFAULT_USERNAME
from range.server import RangeServer

ROOT = Path(__file__).resolve().parent.parent


def _skip_if_no_chromium() -> None:
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            if Path(pw.chromium.executable_path).is_file():
                return
    except Exception:
        pass
    pytest.skip("Chromium binary unavailable in current environment")


def _make_range_xlsx_bytes(rows: list[tuple[str, int, str]]) -> bytes:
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
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.relationships+xml"/>'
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
        "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
        "TASK_SOURCE_TRACE_TTL_DAYS": "30",
        "STREAM_TICKET_TTL_SEC": "60",
        "LIVE_STREAM_INTERVAL_MS": "250",
        "SUSPENDED_TASK_MAX_HOLD_SEC": "30",
    }
    base_env.update(env_overrides)
    return AppSettings.from_env(base_env)


def _seed_tenant_users(ctx: BackendContext, tenant_id: str, prefix: str = "") -> dict[str, tuple[object, str]]:
    """W13.4 两角色模型：op/apr/aud 均为 USER，仅 admin 为 ADMIN（账号仍按用户名键存取）。"""
    creds: dict[str, tuple[object, str]] = {}
    for role, uname in (
        ("USER", f"{prefix}op1"),
        ("USER", f"{prefix}apr1"),
        ("USER", f"{prefix}apr2"),
        ("ADMIN", f"{prefix}admin"),
        ("USER", f"{prefix}aud"),
    ):
        pw = f"Pass_{uname}_2026!"
        user = ctx.auth_store.create_user(
            tenant_id=tenant_id,
            username=uname,
            password=pw,
            role=role,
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
    credential_id: str = "cred_range_a",
    xlsx_amount: str = "1250.60",
    item_count: str = "2",
    batch_code: str = "BATCH-W10-01",
    upload_path_hint: str = "",
    call_counter: dict[str, int] | None = None,
    heal_btn_name: str = "",
) -> LLMGateway:
    phase_flags = {"uploaded": False, "drafted": False}

    def _transport(route, messages, temperature, timeout):
        if call_counter is not None:
            call_counter["n"] += 1
        user_chunks: list[str] = []
        for m in messages:
            if m.get("role") != "user":
                continue
            c = m.get("content")
            if isinstance(c, str):
                user_chunks.append(c)
            elif isinstance(c, list):
                user_chunks.append(
                    "\n".join(b.get("text", "") for b in c if isinstance(b, dict) and b.get("type") == "text")
                )
        obs_msgs = [ch for ch in user_chunks if "<untrusted_page_observation" in ch]
        user_txt = obs_msgs[-1] if obs_msgs else user_chunks[-1]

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
                            {
                                "step_no": 2,
                                "goal": "上传明细附件并保存L2草稿后请求L3提交",
                                "expected_phase": "BUSINESS",
                                "target_field_keys": ["applicant_org", "batch_code", "item_count", "total_amount_yuan"],
                            },
                        ],
                        "expected_fields": [
                            {"field_key": "applicant_org", "label": "申报单位名称", "expected_value": "星海数字科技有限公司", "kind": "text"},
                            {"field_key": "batch_code", "label": "申报批次编号", "expected_value": batch_code, "kind": "text"},
                            {"field_key": "item_count", "label": "明细总条数", "expected_value": item_count, "kind": "int"},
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
                return {
                    "content": json.dumps(
                        {
                            "decision": "ACT",
                            "thought": "填账号占位符",
                            "action": "fill",
                            "target_id": uid,
                            "value": f"{{{{vault.{credential_id}.username}}}}",
                        }
                    ),
                    "prompt_tokens": 60,
                    "completion_tokens": 20,
                }
            if 'value="***"' not in pw_line:
                pid = _parse_ax_id(user_txt, 'textbox "登录口令"')
                return {
                    "content": json.dumps(
                        {
                            "decision": "ACT",
                            "thought": "填口令占位符",
                            "action": "fill",
                            "target_id": pid,
                            "value": f"{{{{vault.{credential_id}.password}}}}",
                        }
                    ),
                    "prompt_tokens": 60,
                    "completion_tokens": 20,
                }
            bid = _parse_ax_id(user_txt, 'button "登录并进入申报工作台"')
            return {
                "content": json.dumps({"decision": "ACT", "thought": "登录工作台", "action": "click", "target_id": bid}),
                "prompt_tokens": 60,
                "completion_tokens": 20,
            }

        if heal_btn_name and f'button "{heal_btn_name}"' in user_txt:
            pass

        if 'textbox "申报单位名称" (placeholder=' in user_txt:
            oid = _parse_ax_id(user_txt, 'textbox "申报单位名称"')
            return {
                "content": json.dumps(
                    {
                        "decision": "ACT",
                        "thought": "填单位",
                        "action": "fill",
                        "target_id": oid,
                        "target_field_key": "applicant_org",
                        "value": "星海数字科技有限公司",
                    }
                ),
                "prompt_tokens": 60,
                "completion_tokens": 20,
            }
        if 'textbox "申报批次编号" (placeholder=' in user_txt:
            bid = _parse_ax_id(user_txt, 'textbox "申报批次编号"')
            return {
                "content": json.dumps(
                    {
                        "decision": "ACT",
                        "thought": "填批次",
                        "action": "fill",
                        "target_id": bid,
                        "target_field_key": "batch_code",
                        "value": batch_code,
                    }
                ),
                "prompt_tokens": 60,
                "completion_tokens": 20,
            }
        if "请选择申报业务类型" in user_txt:
            cid = _parse_ax_id(user_txt, 'combobox "申报业务类型"')
            return {
                "content": json.dumps(
                    {
                        "decision": "ACT",
                        "thought": "选类型",
                        "action": "select_option",
                        "target_id": cid,
                        "option_label": ALLOWED_BIZ_TYPES[1],
                    }
                ),
                "prompt_tokens": 60,
                "completion_tokens": 20,
            }
        if "请选择结算币种与税率档" in user_txt:
            tid = _parse_ax_id(user_txt, 'combobox "结算币种与税率档"')
            return {
                "content": json.dumps(
                    {
                        "decision": "ACT",
                        "thought": "选税率",
                        "action": "select_option",
                        "target_id": tid,
                        "option_label": ALLOWED_TAX_PROFILES[0],
                    }
                ),
                "prompt_tokens": 60,
                "completion_tokens": 20,
            }
        if not phase_flags["uploaded"]:
            phase_flags["uploaded"] = True
            m = re.search(r'"file_path":\s*"((?:[^"\\]|\\.)*)"', user_txt)
            fpath = json.loads(f'"{m.group(1)}"') if m else upload_path_hint
            upid = _parse_ax_id(user_txt, "upload")
            return {
                "content": json.dumps({"decision": "ACT", "thought": "上传明细", "action": "upload_file", "target_id": upid, "file_path": fpath}),
                "prompt_tokens": 60,
                "completion_tokens": 20,
            }
        item_cnt_line = [l for l in user_txt.splitlines() if 'textbox "明细总条数"' in l][0]
        if "value=" not in item_cnt_line:
            cnt_id = _parse_ax_id(user_txt, 'textbox "明细总条数"')
            return {
                "content": json.dumps(
                    {
                        "decision": "ACT",
                        "thought": "填明细条数",
                        "action": "fill",
                        "target_id": cnt_id,
                        "target_field_key": "item_count",
                        "value": item_count,
                    }
                ),
                "prompt_tokens": 60,
                "completion_tokens": 20,
            }
        amt_line = [l for l in user_txt.splitlines() if 'textbox "申报总金额（元）"' in l][0]
        if "value=" not in amt_line:
            amt_id = _parse_ax_id(user_txt, 'textbox "申报总金额（元）"')
            return {
                "content": json.dumps(
                    {
                        "decision": "ACT",
                        "thought": "填总金额",
                        "action": "fill",
                        "target_id": amt_id,
                        "target_field_key": "total_amount_yuan",
                        "value": xlsx_amount,
                    }
                ),
                "prompt_tokens": 60,
                "completion_tokens": 20,
            }
        if heal_btn_name and f'button "{heal_btn_name}"' in user_txt:
            sub_id = _parse_ax_id(user_txt, f'button "{heal_btn_name}"')
            return {
                "content": json.dumps({"decision": "ACT", "thought": "自愈匹配新提交按钮", "action": "click", "target_id": sub_id}),
                "prompt_tokens": 60,
                "completion_tokens": 20,
            }
        if not phase_flags["drafted"] and 'button "保存草稿（L2）"' in user_txt:
            phase_flags["drafted"] = True
            drf_id = _parse_ax_id(user_txt, 'button "保存草稿（L2）"')
            return {
                "content": json.dumps({"decision": "ACT", "thought": "L2保存草稿", "action": "click", "target_id": drf_id}),
                "prompt_tokens": 60,
                "completion_tokens": 20,
            }

        sub_id = _parse_ax_id(user_txt, 'button "确认正式提交申报（L3 不可逆）"')
        return {
            "content": json.dumps({"decision": "ACT", "thought": "点击L3最终提交", "action": "click", "target_id": sub_id}),
            "prompt_tokens": 60,
            "completion_tokens": 20,
        }

    return LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}), transport=_transport)


def _drag_range_slider_via_ws(
    client: TestClient,
    ctx: BackendContext,
    *,
    task_id: str,
    token: str,
) -> None:
    sess = ctx.task_manager.get_session(task_id)
    assert sess is not None and client.portal is not None
    tk_resp = client.post(
        "/api/v1/auth/stream-ticket",
        json={"task_id": task_id, "channel": "ws"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert tk_resp.status_code == 200, tk_resp.text
    ws_ticket = tk_resp.json()["ticket"]

    slider_box = client.portal.call(sess.page.locator("#slider-captcha").bounding_box)
    assert slider_box is not None
    sx = int(slider_box["x"] + 8)
    ex = int(slider_box["x"] + slider_box["width"] - 2)
    cy = int(slider_box["y"] + slider_box["height"] / 2)

    with client.websocket_connect(f"/api/v1/ws/tasks/{task_id}/live?ticket={ws_ticket}") as ws:
        _ = ws.receive_json()
        ws.send_json(
            {
                "type": "human_input",
                "input_kind": "drag",
                "points": [
                    {"x": sx, "y": cy, "dt_ms": 0},
                    {"x": (sx + ex) // 2, "y": cy, "dt_ms": 10},
                    {"x": ex, "y": cy, "dt_ms": 10},
                ],
            }
        )
        ws.send_json({"type": "ping"})
        for _ in range(15):
            msg = ws.receive_json()
            if msg.get("type") == "pong":
                break


def test_w10_1_persisted_source_trace_distill_purity_and_guards(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    xlsx_path = tmp_path / "w10_src.xlsx"
    xlsx_path.write_bytes(_make_range_xlsx_bytes([("软件采购", 1, "1000.00"), ("实施费", 1, "250.60")]))

    settings = _build_test_settings(tmp_path)
    gw = _make_range_llm_gateway(xlsx_amount="1250.60", item_count="2", batch_code="BATCH-SRC-01", upload_path_hint=str(xlsx_path))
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
            creds = _seed_tenant_users(ctx, "tenant-d")
            now = datetime.now(UTC)
            ctx.task_manager.register_tenant_authorization(
                tenant_id="tenant-d",
                authorization_id="AUTH-D1",
                grantor_name="CFO",
                allowlist_profile_id="builtin_range",
                max_single_amount_yuan="50000.00",
                valid_from=now - timedelta(days=1),
                valid_until=now + timedelta(days=10),
                now=now,
            )
            ctx.task_manager.register_tenant_credential(
                tenant_id="tenant-d",
                credential_id="cred_range_a",
                display_name="靶场A",
                allowlist_profile_id="builtin_range",
                authorization_id="AUTH-D1",
                login_url_pattern="/login",
                username=RANGE_DEFAULT_USERNAME,
                password=RANGE_DEFAULT_PASSWORD,
                now=now,
            )
            tok_op = _login(client, "tenant-d", "op1", creds["op1"][1])
            tok_apr = _login(client, "tenant-d", "apr1", creds["apr1"][1])
            tok_adm = _login(client, "tenant-d", "admin", creds["admin"][1])

            with open(xlsx_path, "rb") as fh:
                r = client.post(
                    "/api/v1/tasks",
                    data={
                        "instruction": "登录靶场提交采购申报",
                        "profile_id": "builtin_range",
                        "start_url": f"{srv.base_url}/login",
                        "credential_id": "cred_range_a",
                        "amount_columns": json.dumps(["金额(元)"]),
                        "quantity_columns": json.dumps(["数量"]),
                    },
                    files={"files": ("w10_src.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
                    headers={"Authorization": f"Bearer {tok_op}"},
                )
            assert r.status_code == 201, r.text
            src_task_id = r.json()["task"]["task_id"]
            apr_id = r.json()["task"]["pending_approval_id"]
            assert apr_id

            d_ok = client.post(f"/api/v1/approvals/{apr_id}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr}"})
            assert d_ok.status_code == 200 and d_ok.json()["task"]["status"] == "COMPLETED"
            # cleanup_state=True 已释放内存态 run_state，必须靠磁盘 task_source_traces 蒸馏
            assert ctx.task_manager.get_run_state(src_task_id) is None

            # 写入一条超期 40 天前源轨迹以测 TTL 清理
            old_rec = TaskSourceTraceRecord(
                task_id="task_expired_old",
                tenant_id="tenant-d",
                profile_id="builtin_range",
                credential_id="cred_range_a",
                origin_script_id=None,
                origin_script_version=None,
                has_replay_steps=False,
                status="COMPLETED",
                security_reason="",
                amount_columns=("金额(元)",),
                quantity_columns=("数量",),
                expected_fields=(),
                attachments_meta=(),
                trace=(),
                created_at_iso=(now - timedelta(days=40)).isoformat(),
            )
            ctx.script_store.save_task_source_trace(old_rec)

            dist_resp = client.post(
                "/api/v1/scripts/distill",
                json={"task_id": src_task_id, "script_id": "expense_flow", "name": "靶场标准费用申报"},
                headers={"Authorization": f"Bearer {tok_adm}"},
            )
            assert dist_resp.status_code == 201, dist_resp.text
            body = dist_resp.json()
            assert body["status"] == "DRAFT"
            assert body["version"] == 1
            assert body["amount_columns"] == ["金额(元)"]
            assert body["quantity_columns"] == ["数量"]

            actions = [s["action"] for s in body["steps"]]
            assert set(["fill", "select_option", "upload_file", "click"]).issubset(set(actions))
            assert "pause_for_human" not in actions
            tpl_values = [s["action_value_template"] for s in body["steps"]]
            assert "{{vault_field.username}}" in tpl_values
            assert "{{vault_field.password}}" in tpl_values
            upload_steps = [s for s in body["steps"] if s["action"] == "upload_file"]
            assert len(upload_steps) == 1 and upload_steps[0]["file_path_template"] == "{{attachment.0}}"
            assert any(s["action_value_template"] == "{{param.batch_code}}" for s in body["steps"])

            dumped = json.dumps(body, ensure_ascii=False)
            assert RANGE_DEFAULT_PASSWORD not in dumped
            assert str(tmp_path) not in dumped
            assert "xpath=" not in dumped and ":nth-child(" not in dumped

            # 超期轨迹在蒸馏触发或显式 prune 后应被清除，未超期源轨迹仍可读，且落盘数据不含密码或宿主机临时路径
            kept_src = ctx.script_store.get_task_source_trace(src_task_id, tenant_id="tenant-d")
            assert kept_src.task_id == src_task_id
            with ctx.script_store._lock:
                raw_row = ctx.script_store._conn.execute(
                    "SELECT security_reason, expected_fields_json, attachments_meta_json, trace_json FROM task_source_traces WHERE task_id = ?",
                    (src_task_id,),
                ).fetchone()
            assert raw_row is not None
            raw_joined = "|".join(str(raw_row[k]) for k in raw_row.keys())
            assert RANGE_DEFAULT_PASSWORD not in raw_joined
            assert str(tmp_path) not in raw_joined
            with pytest.raises(KeyError):
                ctx.script_store.get_task_source_trace("task_expired_old", tenant_id="tenant-d")

            # 多凭证轨迹禁止蒸馏 (409 MULTI_CREDENTIAL_TRAJECTORY_UNSUPPORTED)
            multi_trace = (
                StepTraceRecord(
                    step_index=1, phase="AUTH", decision="ACT", action="fill", target_id=1,
                    execution_status="SUCCESS", action_level="L1", url_before=f"{srv.base_url}/login",
                    url_after=f"{srv.base_url}/login", dom_hash_before="h1", dom_hash_after="h1",
                    used_vision=False, prompt_tokens=1, vision_tokens=0, completion_tokens=1,
                    cost_rmb=Decimal("0.0001"), target_role="textbox", target_name="账号1",
                    action_value_template="{{vault.cred_a.username}}",
                ),
                StepTraceRecord(
                    step_index=2, phase="AUTH", decision="ACT", action="fill", target_id=2,
                    execution_status="SUCCESS", action_level="L1", url_before=f"{srv.base_url}/login",
                    url_after=f"{srv.base_url}/login", dom_hash_before="h1", dom_hash_after="h1",
                    used_vision=False, prompt_tokens=1, vision_tokens=0, completion_tokens=1,
                    cost_rmb=Decimal("0.0001"), target_role="textbox", target_name="账号2",
                    action_value_template="{{vault.cred_b.username}}",
                ),
            )
            with pytest.raises(DistillationError) as derr:
                TrajectoryDistiller().distill_from_run_state(
                    AgentRunState(
                        task_id="t_multi", status="COMPLETED", tier="balanced", instruction="x",
                        credential_id=None, attachment_paths=(), attachments=(), plan=None,
                        expected_fields=(), trace=multi_trace,
                    ),
                    tenant_id="tenant-d", profile_id="builtin_range", script_id="s_multi",
                )
            assert derr.value.error_code == "MULTI_CREDENTIAL_TRAJECTORY_UNSUPPORTED"

            ctx.state_store.create_task(
                task_id="t_multi_api", tenant_id="tenant-d", initiator_id=creds["op1"][0].user_id,
                initiator_role="OPERATOR", profile_id="builtin_range", credential_id="cred_range_a",
                tier="balanced", instruction="multi",
            )
            ctx.state_store.update_task("t_multi_api", status="COMPLETED")
            ctx.script_store.save_task_source_trace(
                TaskSourceTraceRecord(
                    task_id="t_multi_api", tenant_id="tenant-d", profile_id="builtin_range",
                    credential_id="cred_range_a", origin_script_id=None, origin_script_version=None,
                    has_replay_steps=False, status="COMPLETED", security_reason="",
                    amount_columns=(), quantity_columns=(), expected_fields=(), attachments_meta=(),
                    trace=multi_trace, created_at_iso=now.isoformat(),
                )
            )
            r_multi = client.post("/api/v1/scripts/distill", json={"task_id": "t_multi_api", "script_id": "s_multi_api"}, headers={"Authorization": f"Bearer {tok_adm}"})
            assert r_multi.status_code == 409 and r_multi.json()["error_code"] == "MULTI_CREDENTIAL_TRAJECTORY_UNSUPPORTED"

            # 回放源任务禁二次蒸馏 (409 REPLAY_TASK_CANNOT_REDISTILL)
            ctx.state_store.create_task(
                task_id="t_replay_src", tenant_id="tenant-d", initiator_id=creds["op1"][0].user_id,
                initiator_role="OPERATOR", profile_id="builtin_range", credential_id="cred_range_a",
                tier="balanced", instruction="replay",
            )
            ctx.state_store.update_task("t_replay_src", status="COMPLETED")
            ctx.script_store.save_task_source_trace(
                TaskSourceTraceRecord(
                    task_id="t_replay_src", tenant_id="tenant-d", profile_id="builtin_range",
                    credential_id="cred_range_a", origin_script_id="expense_flow", origin_script_version=1,
                    has_replay_steps=True, status="COMPLETED", security_reason="",
                    amount_columns=(), quantity_columns=(), expected_fields=(), attachments_meta=(),
                    trace=multi_trace[:1], created_at_iso=now.isoformat(),
                )
            )
            r_re = client.post("/api/v1/scripts/distill", json={"task_id": "t_replay_src", "script_id": "s_redistill"}, headers={"Authorization": f"Bearer {tok_adm}"})
            assert r_re.status_code == 409 and r_re.json()["error_code"] == "REPLAY_TASK_CANNOT_REDISTILL"


def test_w10_2_zero_token_replay_real_captcha_ws_drag_recalc_and_l3_gate(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    src_xlsx = tmp_path / "src_2rows.xlsx"
    src_xlsx.write_bytes(_make_range_xlsx_bytes([("服务器", 1, "1000.00"), ("运维", 1, "250.60")]))
    new_xlsx = tmp_path / "batch2_3rows.xlsx"
    new_xlsx.write_bytes(_make_range_xlsx_bytes([("云主控", 2, "1000.00"), ("存储池", 1, "845.67"), ("监控", 1, "500.00")]))

    settings = _build_test_settings(tmp_path)
    llm_calls = {"n": 0}
    gw = _make_range_llm_gateway(
        credential_id="cred_range_a",
        xlsx_amount="1250.60",
        item_count="2",
        batch_code="BATCH-SEED-01",
        upload_path_hint=str(src_xlsx),
        call_counter=llm_calls,
    )
    app = create_backend_app(
        settings=settings,
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        llm_gateway=gw,
        start_background_reaper=False,
    )

    with RangeServer(host="127.0.0.1", port=0, require_captcha=True) as srv:
        with TestClient(app) as client:
            ctx: BackendContext = app.state.backend_ctx
            creds = _seed_tenant_users(ctx, "tenant-r")
            now = datetime.now(UTC)
            ctx.task_manager.register_tenant_authorization(
                tenant_id="tenant-r",
                authorization_id="AUTH-R1",
                grantor_name="CFO",
                allowlist_profile_id="builtin_range",
                max_single_amount_yuan="50000.00",
                valid_from=now - timedelta(days=1),
                valid_until=now + timedelta(days=10),
                now=now,
            )
            ctx.task_manager.register_tenant_credential(
                tenant_id="tenant-r",
                credential_id="cred_range_a",
                display_name="靶场A",
                allowlist_profile_id="builtin_range",
                authorization_id="AUTH-R1",
                login_url_pattern="/login",
                username=RANGE_DEFAULT_USERNAME,
                password=RANGE_DEFAULT_PASSWORD,
                now=now,
            )
            # 同租户、同 profile 的第二套新凭证 cred_range_b
            ctx.task_manager.register_tenant_credential(
                tenant_id="tenant-r",
                credential_id="cred_range_b",
                display_name="靶场B(换凭证)",
                allowlist_profile_id="builtin_range",
                authorization_id="AUTH-R1",
                login_url_pattern="/login",
                username=RANGE_DEFAULT_USERNAME,
                password=RANGE_DEFAULT_PASSWORD,
                now=now,
            )
            # 另一白名单模板及跨模板凭证（测 PROFILE_MISMATCH）
            ctx.task_manager.register_tenant_authorization(
                tenant_id="tenant-r",
                authorization_id="AUTH-BID",
                grantor_name="CFO",
                allowlist_profile_id="bidguard_demo",
                valid_from=now - timedelta(days=1),
                valid_until=now + timedelta(days=10),
                now=now,
            )
            ctx.task_manager.register_tenant_credential(
                tenant_id="tenant-r",
                credential_id="cred_other_prof",
                display_name="异模板凭证",
                allowlist_profile_id="bidguard_demo",
                authorization_id="AUTH-BID",
                login_url_pattern="/login",
                username="bidguard_user_99",
                password="bidguard_pw_99_secret",
                now=now,
            )

            tok_op = _login(client, "tenant-r", "op1", creds["op1"][1])
            tok_apr = _login(client, "tenant-r", "apr1", creds["apr1"][1])
            tok_adm = _login(client, "tenant-r", "admin", creds["admin"][1])
            # W13.4：/audit/tasks/{id} 仅任务发起人或 ADMIN 可读，审计读取改用 ADMIN 账号
            tok_aud = _login(client, "tenant-r", "admin", creds["admin"][1])

            # 1) 在 require_captcha=True 靶场跑通首单自主执行并完成 WS 真实滑块，随后蒸馏并发布 v1
            with open(src_xlsx, "rb") as fh:
                r1 = client.post(
                    "/api/v1/tasks",
                    data={
                        "instruction": "首单自主申报",
                        "profile_id": "builtin_range",
                        "start_url": f"{srv.base_url}/login",
                        "credential_id": "cred_range_a",
                        "amount_columns": json.dumps(["金额(元)"]),
                        "quantity_columns": json.dumps(["数量"]),
                    },
                    files={"files": ("src_2rows.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
                    headers={"Authorization": f"Bearer {tok_op}"},
                )
            assert r1.status_code == 201 and r1.json()["task"]["status"] == "WAITING_HUMAN_TAKEOVER"
            t1 = r1.json()["task"]["task_id"]
            _drag_range_slider_via_ws(client, ctx, task_id=t1, token=tok_op)
            tk1 = client.post(f"/api/v1/tasks/{t1}/takeover/complete", json={}, headers={"Authorization": f"Bearer {tok_op}"})
            assert tk1.status_code == 200 and tk1.json()["task"]["status"] == "PENDING_HUMAN_APPROVAL"
            apr1 = tk1.json()["task"]["pending_approval_id"]
            d1 = client.post(f"/api/v1/approvals/{apr1}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr}"})
            assert d1.status_code == 200 and d1.json()["task"]["status"] == "COMPLETED"

            dist = client.post("/api/v1/scripts/distill", json={"task_id": t1, "script_id": "range_replay", "name": "靶场通用回放"}, headers={"Authorization": f"Bearer {tok_adm}"})
            assert dist.status_code == 201
            pub = client.post("/api/v1/scripts/range_replay/versions/1/approve", json={"comment": "准予发布"}, headers={"Authorization": f"Bearer {tok_adm}"})
            assert pub.status_code == 200 and pub.json()["status"] == "PUBLISHED"

            # 2) 安装严格 0-Token 守卫 gateway（若调用 LLM 立即失败），换新凭证 cred_range_b + 新 3 行 2345.67 附件 + 新批次参数
            replay_llm_calls = {"n": 0}

            def _forbid_llm_transport(route, messages, temperature, timeout):
                replay_llm_calls["n"] += 1
                raise AssertionError(f"0-Token replay unexpectedly called LLM! ({replay_llm_calls['n']})")

            ctx.orchestrator.llm_gateway._transport = _forbid_llm_transport

            with open(new_xlsx, "rb") as fh:
                r2 = client.post(
                    "/api/v1/tasks",
                    data={
                        "instruction": "第2批0-Token复用回放",
                        "profile_id": "builtin_range",
                        "start_url": f"{srv.base_url}/login",
                        "credential_id": "cred_range_b",
                        "script_id": "range_replay",
                        "script_params": json.dumps({"batch_code": "BATCH-NEW-02", "applicant_org": "星海数字科技有限公司"}),
                    },
                    files={"files": ("batch2_3rows.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
                    headers={"Authorization": f"Bearer {tok_op}"},
                )
            assert r2.status_code == 201, r2.text
            t2 = r2.json()["task"]["task_id"]
            if r2.json()["task"]["status"] != "WAITING_HUMAN_TAKEOVER":
                aud2 = client.get(f"/api/v1/audit/tasks/{t2}", headers={"Authorization": f"Bearer {tok_aud}"}).json()
                fb = [json.loads(e["payload_json"]) for e in aud2["entries"] if "FALLBACK" in e["payload_json"] or "script_event" in e["payload_json"]]
                raise AssertionError(f"r2 failed: task={r2.json()['task']} | audit={fb} | dist_params={dist.json()['required_params']} | steps={[(s['action'], s['action_value_template'], s['option_label_template'], s['file_path_template']) for s in dist.json()['steps']]}")
            assert replay_llm_calls["n"] == 0

            _drag_range_slider_via_ws(client, ctx, task_id=t2, token=tok_op)
            tk2 = client.post(f"/api/v1/tasks/{t2}/takeover/complete", json={}, headers={"Authorization": f"Bearer {tok_op}"})
            assert tk2.status_code == 200, tk2.text
            assert tk2.json()["task"]["status"] == "PENDING_HUMAN_APPROVAL"
            assert Decimal(tk2.json()["task"]["total_cost_rmb"]) == Decimal("0.0000")
            assert replay_llm_calls["n"] == 0

            apr2 = tk2.json()["task"]["pending_approval_id"]
            det2 = client.get(f"/api/v1/approvals/{apr2}", headers={"Authorization": f"Bearer {tok_apr}"}).json()
            comps = {c["field_key"]: c for c in det2["reconciliation"]["comparisons"]}
            assert comps["total_amount_yuan"]["expected_value"] == "2345.67"
            assert comps["total_amount_yuan"]["actual_value"] == "2345.67"
            assert comps["batch_code"]["actual_value"] == "BATCH-NEW-02"
            assert det2["reconciliation"]["all_matched"] is True

            d2 = client.post(f"/api/v1/approvals/{apr2}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr}"})
            assert d2.status_code == 200 and d2.json()["task"]["status"] == "COMPLETED"
            assert d2.json()["task"]["receipt_summary"]["receipt_no"].startswith("WO-RCPT-")
            assert Decimal(d2.json()["task"]["total_cost_rmb"]) == Decimal("0.0000")
            assert replay_llm_calls["n"] == 0

            # 3) PROFILE_MISMATCH（任务 profile_id 与凭证 allowlist_profile_id 不匹配）均前置拦截并写 SECURITY_ALERT
            r_pm1 = client.post(
                "/api/v1/tasks",
                data={"instruction": "profile不匹配", "profile_id": "bidguard_demo", "script_id": "range_replay"},
                headers={"Authorization": f"Bearer {tok_op}"},
            )
            assert r_pm1.status_code == 201 and r_pm1.json()["task"]["status"] == "TERMINATED_SECURITY"
            r_pm2 = client.post(
                "/api/v1/tasks",
                data={"instruction": "cred profile不匹配", "profile_id": "builtin_range", "credential_id": "cred_other_prof", "script_id": "range_replay"},
                headers={"Authorization": f"Bearer {tok_op}"},
            )
            assert r_pm2.status_code == 201 and r_pm2.json()["task"]["status"] == "TERMINATED_SECURITY"
            aud_b1 = client.get(f"/api/v1/audit/tasks/{r_pm1.json()['task']['task_id']}", headers={"Authorization": f"Bearer {tok_aud}"}).json()
            assert any(e["event_kind"] == "SECURITY_ALERT" for e in aud_b1["entries"])

            # 4) UNAUTHORIZED_UPLOAD_PATH / MISSING_REQUIRED_PARAM / MISSING_ATTACHMENT + 篡改 recorded_action_level="L1" 不得绕过 SafetyGate
            pub_obj = ctx.script_store.get_published_version_verified("tenant-r", "range_replay")
            assert pub_obj is not None
            bad_up_steps = tuple(
                DistilledStep(
                    step_index=s.step_index,
                    locator=s.locator,
                    action=s.action,
                    action_value_template=s.action_value_template,
                    option_label_template=s.option_label_template,
                    file_path_template="/etc/passwd_unauthorized.xlsx" if s.action == "upload_file" else s.file_path_template,
                    matched_field_key=s.matched_field_key,
                    scroll_dx=s.scroll_dx,
                    scroll_dy=s.scroll_dy,
                    wait_timeout_ms=s.wait_timeout_ms,
                    recorded_action_level=s.recorded_action_level,
                    assertion=s.assertion,
                )
                for s in pub_obj.steps
            )
            bad_up_script = DistilledScriptVersion(
                **{
                    **pub_obj.__dict__,
                    "script_id": "bad_up_flow",
                    "steps": bad_up_steps,
                    "content_sha256": compute_script_content_sha256(
                        profile_id=pub_obj.profile_id,
                        required_params=pub_obj.required_params,
                        amount_columns=pub_obj.amount_columns,
                        quantity_columns=pub_obj.quantity_columns,
                        allow_business_vault_fields=pub_obj.allow_business_vault_fields,
                        steps=bad_up_steps,
                        expected_field_templates=pub_obj.expected_field_templates,
                    ),
                }
            )
            saved_bad_up = ctx.script_store.save_draft(bad_up_script)
            pub_bad_up, _, _ = ctx.script_store.apply_publish_transition("tenant-r", "bad_up_flow", saved_bad_up.version)
            res_plan = ctx.task_manager.replay_runner._prepare_and_validate_script(
                pub_bad_up,
                tenant_id="tenant-r",
                profile_id="builtin_range",
                credential_id="cred_range_b",
                attachment_paths=(str(new_xlsx),),
                script_params={"batch_code": "X", "applicant_org": "星海数字科技有限公司"},
                extra_expected_fields=(),
            )
            assert res_plan[3] == "UNAUTHORIZED_UPLOAD_PATH"

            # 缺失 script_params 与 缺失附件均只触发 FallbackReason，非 SECURITY_ALERT
            res_mp = ctx.task_manager.replay_runner._prepare_and_validate_script(
                pub_obj,
                tenant_id="tenant-r",
                profile_id="builtin_range",
                credential_id="cred_range_b",
                attachment_paths=(str(new_xlsx),),
                script_params={},
                extra_expected_fields=(),
            )
            assert res_mp[3] is None and res_mp[4] == "MISSING_REQUIRED_PARAM"

            res_ma = ctx.task_manager.replay_runner._prepare_and_validate_script(
                pub_obj,
                tenant_id="tenant-r",
                profile_id="builtin_range",
                credential_id="cred_range_b",
                attachment_paths=(),
                script_params={"batch_code": "X", "applicant_org": "星海数字科技有限公司"},
                extra_expected_fields=(),
            )
            assert res_ma[3] is None and res_ma[4] in ("MISSING_REQUIRED_PARAM", "MISSING_ATTACHMENT")

            # 篡改最后一击 recorded_action_level="L1" 仍必经 SafetyGate 拦截
            tampered_l1_steps = tuple(
                DistilledStep(
                    step_index=s.step_index,
                    locator=s.locator,
                    action=s.action,
                    action_value_template=s.action_value_template,
                    option_label_template=s.option_label_template,
                    file_path_template=s.file_path_template,
                    matched_field_key=s.matched_field_key,
                    scroll_dx=s.scroll_dx,
                    scroll_dy=s.scroll_dy,
                    wait_timeout_ms=s.wait_timeout_ms,
                    recorded_action_level="L1",
                    assertion=s.assertion,
                )
                for s in pub_obj.steps
            )
            l1_script = DistilledScriptVersion(
                **{
                    **pub_obj.__dict__,
                    "script_id": "l1_forge",
                    "steps": tampered_l1_steps,
                    "content_sha256": compute_script_content_sha256(
                        profile_id=pub_obj.profile_id,
                        required_params=pub_obj.required_params,
                        amount_columns=pub_obj.amount_columns,
                        quantity_columns=pub_obj.quantity_columns,
                        allow_business_vault_fields=pub_obj.allow_business_vault_fields,
                        steps=tampered_l1_steps,
                        expected_field_templates=pub_obj.expected_field_templates,
                    ),
                }
            )
            saved_l1 = ctx.script_store.save_draft(l1_script)
            ctx.script_store.apply_publish_transition("tenant-r", "l1_forge", saved_l1.version)
            with open(new_xlsx, "rb") as fh:
                r_l1 = client.post(
                    "/api/v1/tasks",
                    data={
                        "instruction": "篡改L1绕过测试",
                        "profile_id": "builtin_range",
                        "start_url": f"{srv.base_url}/login",
                        "credential_id": "cred_range_b",
                        "script_id": "l1_forge",
                        "script_params": json.dumps({"batch_code": "BATCH-L1", "applicant_org": "星海数字科技有限公司"}),
                    },
                    files={"files": ("batch2_3rows.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
                    headers={"Authorization": f"Bearer {tok_op}"},
                )
            assert r_l1.status_code == 201 and r_l1.json()["task"]["status"] == "WAITING_HUMAN_TAKEOVER"
            t_l1 = r_l1.json()["task"]["task_id"]
            _drag_range_slider_via_ws(client, ctx, task_id=t_l1, token=tok_op)
            tk_l1 = client.post(f"/api/v1/tasks/{t_l1}/takeover/complete", json={}, headers={"Authorization": f"Bearer {tok_op}"})
            assert tk_l1.status_code == 200 and tk_l1.json()["task"]["status"] == "PENDING_HUMAN_APPROVAL"
            client.post(f"/api/v1/tasks/{t_l1}/cancel", json={"reason": "cleanup"}, headers={"Authorization": f"Bearer {tok_op}"})


def test_w10_3_placeholder_prescan_egress_spy_and_vault_binding_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _build_test_settings(tmp_path)
    vault = CredentialVault(settings.vault_db_path, master_key=CredentialVault.generate_master_key())
    store = DistilledScriptStore(settings=settings)
    guard = DomainAllowlistGuard()
    now = datetime.now(UTC)
    auth = vault.register_authorization(
        authorization_id="AUTH-S3",
        grantor_name="CFO",
        grantee_role="OPERATOR",
        allowlist_profile_id="builtin_range",
        valid_from=now - timedelta(days=1),
        valid_until=now + timedelta(days=5),
        now=now,
    )
    vault.store_credential(
        credential_id="cred_b",
        display_name="B账号",
        allowlist_profile_id="builtin_range",
        authorization_id="AUTH-S3",
        login_url_pattern="/login",
        username="user_b",
        password="secret_b_password",
    )
    executor = ActionExecutor(approval_authority=ApprovalAuthority(ApprovalAuthority.generate_hmac_secret()), vault=vault)
    orch = AgentOrchestrator(llm_gateway=LLMGateway(settings=settings, transport=lambda *_: {}), action_executor=executor)
    runner = HybridReplayRunner(action_executor=executor, orchestrator=orch, script_store=store, vault=vault)

    illegal_braced_calls: list[BrowserAction] = []
    orig_execute = executor.execute_action

    async def _spy_execute(session, action: BrowserAction, **kwargs):
        for val in (action.value, action.option_label, action.file_path, action.selector_hint):
            if "{{" in (val or "") or "}}" in (val or ""):
                if not re.fullmatch(r"\{\{vault\.cred_b\.(?:username|password)\}\}", val or ""):
                    illegal_braced_calls.append(action)
        return await orig_execute(session, action, **kwargs)

    monkeypatch.setattr(executor, "execute_action", _spy_execute)

    def _mk_script(sid: str, steps: tuple[DistilledStep, ...], *, allow_biz: bool = False) -> DistilledScriptVersion:
        sha = compute_script_content_sha256(
            profile_id="builtin_range",
            required_params=(),
            amount_columns=(),
            quantity_columns=(),
            allow_business_vault_fields=allow_biz,
            steps=steps,
            expected_field_templates=(),
        )
        raw = DistilledScriptVersion(
            script_id=sid, tenant_id="t3", name=sid, profile_id="builtin_range",
            version=1, status="DRAFT", parent_version=None, source_task_id="src3",
            last_seen_task_id="src3", occurrence_count=1, required_params=(),
            amount_columns=(), quantity_columns=(), allow_business_vault_fields=allow_biz,
            steps=steps, expected_field_templates=(),
            diff_summary=TrajectoryDistiller().distill_from_run_state(
                AgentRunState(
                    task_id="tmp", status="COMPLETED", tier="balanced", instruction="x",
                    credential_id="cred_b", attachment_paths=(), attachments=(), plan=None, expected_fields=(),
                    trace=(
                        StepTraceRecord(
                            step_index=1, phase="AUTH", decision="ACT", action="fill", target_id=1,
                            execution_status="SUCCESS", action_level="L1", url_before="http://127.0.0.1/login",
                            url_after="http://127.0.0.1/login", dom_hash_before="d", dom_hash_after="d",
                            used_vision=False, prompt_tokens=0, vision_tokens=0, completion_tokens=0,
                            cost_rmb=Decimal("0.0000"), target_role="textbox", target_name="账号",
                            action_value_template="{{vault.cred_b.username}}",
                        ),
                    ),
                ),
                tenant_id="t3", profile_id="builtin_range", script_id="helper",
            ).diff_summary,
            content_sha256=sha, created_at_iso=now.isoformat(), updated_at_iso=now.isoformat(),
        )
        saved = store.save_draft(raw)
        pub, _, _ = store.apply_publish_transition("t3", sid, saved.version, now=now)
        return pub

    class _FakePage:
        url = "http://127.0.0.1:18900/login"

    class _FakeSess:
        session_id = "sess_fake"
        current_url = "http://127.0.0.1:18900/login"
        page = _FakePage()

    audit_events: list[dict] = []

    async def _cap_audit(evt: dict) -> None:
        audit_events.append(evt)

    async def _run_cases() -> None:
        # 1) 未宣告参数 {{param.unknown}} / select_option.option_label 带槽 / upload_file.file_path 带未物化槽
        s_unres = _mk_script(
            "s_unres",
            (
                DistilledStep(
                    step_index=1,
                    locator=SemanticLocator(role="textbox", accessible_name="批次", url_path_prefix="/login", expected_phase="BUSINESS"),
                    action="fill", action_value_template="{{param.unknown_slot}}", recorded_action_level="L1",
                ),
            ),
        )
        st1 = await runner.start_replay(
            _FakeSess(), s_unres, task_id="tk_1", tenant_id="t3", profile_id="builtin_range",
            instruction="test", credential_id="cred_b", actor_role="OPERATOR", actor_id="op", authorization=auth, now=now, on_audit=_cap_audit,
        )
        assert st1.block_reason == "PLACEHOLDER_UNRESOLVED" and st1.run_state.status == "TERMINATED_SECURITY"

        s_sel_brace = _mk_script(
            "s_sel_brace",
            (
                DistilledStep(
                    step_index=1,
                    locator=SemanticLocator(role="combobox", accessible_name="类型", url_path_prefix="/login", expected_phase="AUTH"),
                    action="select_option", option_label_template="{{vault_field.username}}", recorded_action_level="L1",
                ),
            ),
        )
        st2 = await runner.start_replay(
            _FakeSess(), s_sel_brace, task_id="tk_2", tenant_id="t3", profile_id="builtin_range",
            instruction="test", credential_id="cred_b", actor_role="OPERATOR", actor_id="op", authorization=auth, now=now, on_audit=_cap_audit,
        )
        assert st2.block_reason == "PLACEHOLDER_UNRESOLVED"

        # 2) reason 含 {{debug}} 不应触发误报；出口扫描直接拦截含未物化花括号 Action
        bad_act = BrowserAction(action="fill", target_id=1, value="{{param.leak}}", reason="meta={{debug}}")
        assert runner._scan_action_for_unresolved_placeholders(
            bad_act, phase="BUSINESS", allow_business_vault=False, bound_credential_id="cred_b", allowed_field_names={"username", "password"}
        ) is True
        clean_act = BrowserAction(action="fill", target_id=1, value="plain_val", reason="meta={{debug}}")
        assert runner._scan_action_for_unresolved_placeholders(
            clean_act, phase="BUSINESS", allow_business_vault=False, bound_credential_id="cred_b", allowed_field_names={"username", "password"}
        ) is False

        # 3) 具名越权、缺失字段、未授权 BUSINESS Vault 槽均阻断为 CREDENTIAL_BINDING_MISMATCH
        s_named = _mk_script(
            "s_named",
            (
                DistilledStep(
                    step_index=1,
                    locator=SemanticLocator(role="textbox", accessible_name="账号", url_path_prefix="/login", expected_phase="AUTH"),
                    action="fill", action_value_template="{{vault.other_cred.username}}", recorded_action_level="L1",
                ),
            ),
        )
        st_named = await runner.start_replay(
            _FakeSess(), s_named, task_id="tk_3", tenant_id="t3", profile_id="builtin_range",
            instruction="test", credential_id="cred_b", actor_role="OPERATOR", actor_id="op", authorization=auth, now=now, on_audit=_cap_audit,
        )
        assert st_named.block_reason == "CREDENTIAL_BINDING_MISMATCH"

        s_miss_field = _mk_script(
            "s_miss_field",
            (
                DistilledStep(
                    step_index=1,
                    locator=SemanticLocator(role="textbox", accessible_name="密钥", url_path_prefix="/login", expected_phase="AUTH"),
                    action="fill", action_value_template="{{vault_field.nonexistent_field}}", recorded_action_level="L1",
                ),
            ),
        )
        st_mf = await runner.start_replay(
            _FakeSess(), s_miss_field, task_id="tk_4", tenant_id="t3", profile_id="builtin_range",
            instruction="test", credential_id="cred_b", actor_role="OPERATOR", actor_id="op", authorization=auth, now=now, on_audit=_cap_audit,
        )
        assert st_mf.block_reason == "CREDENTIAL_BINDING_MISMATCH"

        biz_step = (
            DistilledStep(
                step_index=1,
                locator=SemanticLocator(role="textbox", accessible_name="经办", url_path_prefix="/portal", expected_phase="BUSINESS"),
                action="fill", action_value_template="{{vault_field.username}}", recorded_action_level="L1",
            ),
        )
        s_biz_deny = _mk_script("s_biz_deny", biz_step, allow_biz=False)
        st_bd = await runner.start_replay(
            _FakeSess(), s_biz_deny, task_id="tk_5", tenant_id="t3", profile_id="builtin_range",
            instruction="test", credential_id="cred_b", actor_role="OPERATOR", actor_id="op", authorization=auth, now=now, on_audit=_cap_audit,
        )
        assert st_bd.block_reason == "CREDENTIAL_BINDING_MISMATCH"

        s_biz_allow = _mk_script("s_biz_allow", biz_step, allow_biz=True)
        plan_ok = runner._prepare_and_validate_script(
            s_biz_allow, tenant_id="t3", profile_id="builtin_range", credential_id="cred_b",
            attachment_paths=(), script_params={}, extra_expected_fields=(),
        )
        assert plan_ok[3] is None and plan_ok[0] is not None
        assert plan_ok[0][0].value == "{{vault.cred_b.username}}"

    try:
        asyncio.run(_run_cases())
        assert len(illegal_braced_calls) == 0
        assert any(e.get("reason") == "PLACEHOLDER_UNRESOLVED" for e in audit_events)
    finally:
        store.close()
        vault.close()


def test_w10_4_deterministic_mismatch_auth_guard_heal_and_vnext_dedup(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    xlsx_path = tmp_path / "heal.xlsx"
    xlsx_path.write_bytes(_make_range_xlsx_bytes([("设计费", 1, "600.00")]))
    settings = _build_test_settings(tmp_path)

    llm_calls = {"n": 0}
    gw = _make_range_llm_gateway(
        credential_id="cred_range_a",
        xlsx_amount="600.00",
        item_count="1",
        batch_code="BATCH-H1",
        upload_path_hint=str(xlsx_path),
        call_counter=llm_calls,
    )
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
            creds = _seed_tenant_users(ctx, "tenant-h")
            now = datetime.now(UTC)
            auth = ctx.task_manager.register_tenant_authorization(
                tenant_id="tenant-h", authorization_id="AUTH-H1", grantor_name="CFO",
                allowlist_profile_id="builtin_range", max_single_amount_yuan="50000.00",
                valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=10), now=now,
            )
            ctx.task_manager.register_tenant_credential(
                tenant_id="tenant-h", credential_id="cred_range_a", display_name="靶场H",
                allowlist_profile_id="builtin_range", authorization_id="AUTH-H1",
                login_url_pattern="/login", username=RANGE_DEFAULT_USERNAME, password=RANGE_DEFAULT_PASSWORD, now=now,
            )
            tok_op = _login(client, "tenant-h", "op1", creds["op1"][1])
            tok_apr = _login(client, "tenant-h", "apr1", creds["apr1"][1])
            tok_adm = _login(client, "tenant-h", "admin", creds["admin"][1])
            # W13.4：/audit/tasks/{id} 仅任务发起人或 ADMIN 可读，审计读取改用 ADMIN 账号
            tok_aud = _login(client, "tenant-h", "admin", creds["admin"][1])

            # 1) 先跑一单完整 LLM 任务并蒸馏+发布 v1（改按钮定位名使回放命中 NODE_NOT_FOUND）
            with open(xlsx_path, "rb") as fh:
                r0 = client.post(
                    "/api/v1/tasks",
                    data={"instruction": "首单生成轨迹", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a", "amount_columns": json.dumps(["金额(元)"]), "quantity_columns": json.dumps(["数量"])},
                    files={"files": ("heal.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
                    headers={"Authorization": f"Bearer {tok_op}"},
                )
            t0 = r0.json()["task"]["task_id"]
            client.post(f"/api/v1/approvals/{r0.json()['task']['pending_approval_id']}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr}"})
            client.post("/api/v1/scripts/distill", json={"task_id": t0, "script_id": "heal_flow", "name": "自愈流"}, headers={"Authorization": f"Bearer {tok_adm}"})
            v1 = ctx.script_store.load_version_verified("tenant-h", "heal_flow", 1)

            # 构造 v1_drift 并发布为 v2 线上基线：将最后一步按钮改为已下线按钮名以触发 NODE_NOT_FOUND
            drifted_steps = tuple(
                DistilledStep(
                    step_index=s.step_index,
                    locator=SemanticLocator(
                        role=s.locator.role,
                        accessible_name="旧版已下线提交按钮" if i == len(v1.steps) - 1 else s.locator.accessible_name,
                        testid="",
                        url_path_prefix=s.locator.url_path_prefix,
                        expected_phase=s.locator.expected_phase,
                    ),
                    action=s.action, action_value_template=s.action_value_template,
                    option_label_template=s.option_label_template, file_path_template=s.file_path_template,
                    matched_field_key=s.matched_field_key, recorded_action_level=s.recorded_action_level,
                    assertion=s.assertion,
                )
                for i, s in enumerate(v1.steps)
            )
            base_draft = ctx.script_store.save_draft(
                DistilledScriptVersion(
                    **{
                        **v1.__dict__,
                        "steps": drifted_steps,
                        "content_sha256": compute_script_content_sha256(
                            profile_id=v1.profile_id, required_params=v1.required_params,
                            amount_columns=v1.amount_columns, quantity_columns=v1.quantity_columns,
                            allow_business_vault_fields=v1.allow_business_vault_fields,
                            steps=drifted_steps, expected_field_templates=v1.expected_field_templates,
                        ),
                    }
                )
            )
            pub_base = client.post(f"/api/v1/scripts/heal_flow/versions/{base_draft.version}/approve", json={}, headers={"Authorization": f"Bearer {tok_adm}"}).json()
            assert pub_base["status"] == "PUBLISHED"
            pub_ver = pub_base["version"]

            # 2) 验证 AMBIGUOUS_MATCH 确定性检测 (0 LLM calls)
            dup_snap = AXSnapshot(
                url="http://127.0.0.1/portal",
                title="t",
                viewport_width=1280,
                viewport_height=800,
                nodes=(
                    AXNode(element_id=1, role="button", name="重复按钮", tag_name="button"),
                    AXNode(element_id=2, role="button", name="重复按钮", tag_name="button"),
                ),
                compact_text="",
                dom_hash="h",
                semantic_vacuum_ids=(),
                has_canvas=False,
                has_captcha_challenge=False,
                captcha_element_ids=(),
                frame_count=1,
                cdp_node_count=2,
            )
            from core.hybrid_replay import _match_semantic_node
            node_amb, err_amb = _match_semantic_node(dup_snap, SemanticLocator(role="button", accessible_name="重复按钮"))
            assert node_amb is None and err_amb == "AMBIGUOUS_MATCH"

            # 3) 授权守卫：start_replay 与 continue_from_state 传 authorization=None 或已吊销授权必须在执行前阻断
            portal = client.portal
            assert portal is not None

            async def _check_auth_guards() -> None:
                pub_obj = ctx.script_store.get_published_version_verified("tenant-h", "heal_flow")
                assert pub_obj is not None
                sess_g = await ctx.browser_pool.acquire("t_guard", "builtin_range")
                try:
                    await sess_g.goto(f"{srv.base_url}/login")
                    with pytest.raises(SafetyGateBlockedError):
                        await ctx.task_manager.replay_runner.start_replay(
                            sess_g, pub_obj, task_id="tg1", tenant_id="tenant-h", profile_id="builtin_range",
                            instruction="g", credential_id="cred_range_a", actor_role="OPERATOR", actor_id="op1", authorization=None, now=now,
                        )
                    with pytest.raises(SafetyGateBlockedError):
                        await ctx.orchestrator.continue_from_state(
                            sess_g,
                            AgentRunState(
                                task_id="tg2", status="RUNNING", tier="balanced", instruction="g",
                                credential_id="cred_range_a", attachment_paths=(), attachments=(), plan=None, expected_fields=(),
                            ),
                            actor_role="OPERATOR", actor_id="op1", authorization=None, now=now,
                        )
                    revoked_auth = AuthorizationSpec(
                        authorization_id="AUTH-REV", grantor_name="CFO", grantee_role="OPERATOR",
                        allowlist_profile_id="builtin_range", allowed_actions=("login", "declare"),
                        max_single_amount_yuan=Decimal("50000.00"), valid_from=now - timedelta(days=2),
                        valid_until=now - timedelta(days=1), revoked=True, created_at=now,
                    )
                    with pytest.raises(SafetyGateBlockedError):
                        await ctx.task_manager.replay_runner.start_replay(
                            sess_g, pub_obj, task_id="tg3", tenant_id="tenant-h", profile_id="builtin_range",
                            instruction="g", credential_id="cred_range_a", attachment_paths=(str(xlsx_path),),
                            script_params={"batch_code": "BATCH-H1", "applicant_org": "星海数字科技有限公司"},
                            actor_role="OPERATOR", actor_id="op1", authorization=revoked_auth, now=now,
                        )
                finally:
                    await ctx.browser_pool.release(sess_g.session_id)

            portal.call(_check_auth_guards)

            # 4) 两次相同失配自愈 -> 仅 1 个 PROPOSAL_PENDING 且 occurrence_count == 2
            for run_idx in range(2):
                ctx.orchestrator.llm_gateway = _make_range_llm_gateway(
                    credential_id="cred_range_a", xlsx_amount="600.00", item_count="1",
                    batch_code="BATCH-H1", upload_path_hint=str(xlsx_path),
                )
                ctx.task_manager.replay_runner.orchestrator = ctx.orchestrator
                with open(xlsx_path, "rb") as fh:
                    rh = client.post(
                        "/api/v1/tasks",
                        data={
                            "instruction": f"自愈回放{run_idx}",
                            "profile_id": "builtin_range",
                            "start_url": f"{srv.base_url}/login",
                            "credential_id": "cred_range_a",
                            "script_id": "heal_flow",
                            "script_params": json.dumps({"batch_code": "BATCH-H1", "applicant_org": "星海数字科技有限公司"}),
                        },
                        files={"files": ("heal.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
                        headers={"Authorization": f"Bearer {tok_op}"},
                    )
                assert rh.status_code == 201 and rh.json()["task"]["status"] == "PENDING_HUMAN_APPROVAL"
                tid_h = rh.json()["task"]["task_id"]
                dh = client.post(f"/api/v1/approvals/{rh.json()['task']['pending_approval_id']}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr}"})
                assert dh.status_code == 200 and dh.json()["task"]["status"] == "COMPLETED", dh.text
                aud_h = client.get(f"/api/v1/audit/tasks/{tid_h}", headers={"Authorization": f"Bearer {tok_aud}"}).json()
                assert any(json.loads(e["payload_json"]).get("script_event") == "REPLAY_MISMATCH_FALLBACK" for e in aud_h["entries"])

            pending_vers = ctx.script_store.list_pending_proposal_versions("tenant-h", "heal_flow")
            assert len(pending_vers) == 1
            prop_a = ctx.script_store.load_version_verified("tenant-h", "heal_flow", pending_vers[0])
            assert prop_a.occurrence_count == 2
            assert ctx.script_store.get_published_version_verified("tenant-h", "heal_flow").version == pub_ver

            # 5) 不同 diff 自愈 -> 继承频次变为 3，并原子将旧提案置 REJECTED(SUPERSEDED_BY_NEWER_PROPOSAL)
            base_gw3 = _make_range_llm_gateway(
                credential_id="cred_range_a", xlsx_amount="600.00", item_count="1",
                batch_code="BATCH-H1", upload_path_hint=str(xlsx_path),
            )
            diff_scroll_done = {"done": False}
            orig_diff_tp = base_gw3._transport

            def _diff_transport(route, messages, temperature, timeout):
                if not diff_scroll_done["done"] and messages and "任务规划器" not in messages[0]["content"]:
                    diff_scroll_done["done"] = True
                    return {
                        "content": json.dumps({"decision": "ACT", "thought": "滚动定位", "action": "scroll", "scroll_dx": 0, "scroll_dy": 40}),
                        "prompt_tokens": 50,
                        "completion_tokens": 15,
                    }
                return orig_diff_tp(route, messages, temperature, timeout)

            base_gw3._transport = _diff_transport
            ctx.orchestrator.llm_gateway = base_gw3
            ctx.task_manager.replay_runner.orchestrator = ctx.orchestrator
            with open(xlsx_path, "rb") as fh:
                rh3 = client.post(
                    "/api/v1/tasks",
                    data={
                        "instruction": "新diff自愈",
                        "profile_id": "builtin_range",
                        "start_url": f"{srv.base_url}/login",
                        "credential_id": "cred_range_a",
                        "script_id": "heal_flow",
                        "script_params": json.dumps({"batch_code": "BATCH-H1", "applicant_org": "星海数字科技有限公司"}),
                    },
                    files={"files": ("heal.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
                    headers={"Authorization": f"Bearer {tok_op}"},
                )
            assert rh3.status_code == 201 and rh3.json()["task"]["status"] == "PENDING_HUMAN_APPROVAL"
            dh3 = client.post(f"/api/v1/approvals/{rh3.json()['task']['pending_approval_id']}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr}"})
            assert dh3.status_code == 200 and dh3.json()["task"]["status"] == "COMPLETED"

            pending_after = ctx.script_store.list_pending_proposal_versions("tenant-h", "heal_flow")
            assert len(pending_after) == 1 and pending_after[0] != prop_a.version
            prop_b = ctx.script_store.load_version_verified("tenant-h", "heal_flow", pending_after[0])
            old_prop_reloaded = ctx.script_store.load_version_verified("tenant-h", "heal_flow", prop_a.version)
            assert prop_b.occurrence_count == 3
            assert old_prop_reloaded.status == "REJECTED"
            assert ctx.script_store.get_published_version_verified("tenant-h", "heal_flow").version == pub_ver


def test_w10_5_post_step_decimal_and_url_assertions_with_mid_heal_l3_resume(tmp_path: Path) -> None:
    _skip_if_no_chromium()
    xlsx_path = tmp_path / "post5.xlsx"
    xlsx_path.write_bytes(_make_range_xlsx_bytes([("服务费", 1, "500.00")]))
    settings = _build_test_settings(tmp_path)
    gw = _make_range_llm_gateway(credential_id="cred_range_a", xlsx_amount="500.00", item_count="1", batch_code="BATCH-P5", upload_path_hint=str(xlsx_path))
    app = create_backend_app(
        settings=settings, jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(), vault_master_key=CredentialVault.generate_master_key(),
        llm_gateway=gw, start_background_reaper=False,
    )

    with RangeServer(host="127.0.0.1", port=0, require_captcha=False) as srv:
        with TestClient(app) as client:
            ctx: BackendContext = app.state.backend_ctx
            creds = _seed_tenant_users(ctx, "tenant-p5")
            now = datetime.now(UTC)
            ctx.task_manager.register_tenant_authorization(
                tenant_id="tenant-p5", authorization_id="AUTH-P5", grantor_name="CFO",
                allowlist_profile_id="builtin_range", valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=10), now=now,
            )
            ctx.task_manager.register_tenant_credential(
                tenant_id="tenant-p5", credential_id="cred_range_a", display_name="靶场P5",
                allowlist_profile_id="builtin_range", authorization_id="AUTH-P5",
                login_url_pattern="/login", username=RANGE_DEFAULT_USERNAME, password=RANGE_DEFAULT_PASSWORD, now=now,
            )
            tok_op = _login(client, "tenant-p5", "op1", creds["op1"][1])
            tok_apr = _login(client, "tenant-p5", "apr1", creds["apr1"][1])
            tok_adm = _login(client, "tenant-p5", "admin", creds["admin"][1])
            # W13.4：/audit/tasks/{id} 仅任务发起人或 ADMIN 可读，审计读取改用 ADMIN 账号
            tok_aud = _login(client, "tenant-p5", "admin", creds["admin"][1])

            # 先单元校验 _check_post_step_assertion 对 DECIMAL_MISMATCH 与 ASSERTION_FAILED 的确定性判定
            class _FakeRes:
                url_after = "http://127.0.0.1/actual-path"
            fake_run = AgentRunState(
                task_id="t5", status="RUNNING", tier="balanced", instruction="x",
                credential_id=None, attachment_paths=(), attachments=(), plan=None,
                expected_fields=(FieldExpectation(field_key="total_amount_yuan", label="总金额", expected_value="500.00", kind="decimal"),),
            )
            dec_reason, _ = HybridReplayRunner._check_post_step_assertion(
                step=DistilledStep(step_index=1, locator=SemanticLocator(role="textbox", accessible_name="总金额"), action="fill", assertion=StepAssertion(expected_decimal_param="total_amount_yuan")),
                exec_res=_FakeRes(),  # type: ignore[arg-type]
                effective_params={},
                run_state=fake_run,
                browser_action=BrowserAction(action="fill", target_id=1, value="100.00"),
            )
            assert dec_reason == "DECIMAL_MISMATCH"

            url_reason, _ = HybridReplayRunner._check_post_step_assertion(
                step=DistilledStep(step_index=1, locator=SemanticLocator(role="button", accessible_name="登录"), action="click", assertion=StepAssertion(expected_url_path_prefix="/expected-only")),
                exec_res=_FakeRes(),  # type: ignore[arg-type]
                effective_params={},
                run_state=fake_run,
                browser_action=BrowserAction(action="click", target_id=1),
            )
            assert url_reason == "ASSERTION_FAILED"

            # 真实回放期触发 url 步后断言 ASSERTION_FAILED -> 回落大模型续跑到 L3 挂起 -> 审批签章完成并产生提案
            with open(xlsx_path, "rb") as fh:
                r0 = client.post(
                    "/api/v1/tasks",
                    data={"instruction": "首单", "profile_id": "builtin_range", "start_url": f"{srv.base_url}/login", "credential_id": "cred_range_a", "amount_columns": json.dumps(["金额(元)"]), "quantity_columns": json.dumps(["数量"])},
                    files={"files": ("post5.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
                    headers={"Authorization": f"Bearer {tok_op}"},
                )
            t0 = r0.json()["task"]["task_id"]
            client.post(f"/api/v1/approvals/{r0.json()['task']['pending_approval_id']}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr}"})
            client.post("/api/v1/scripts/distill", json={"task_id": t0, "script_id": "assert_flow"}, headers={"Authorization": f"Bearer {tok_adm}"})
            v1 = ctx.script_store.load_version_verified("tenant-p5", "assert_flow", 1)
            bad_assert_steps = tuple(
                DistilledStep(
                    step_index=s.step_index, locator=s.locator, action=s.action,
                    action_value_template=s.action_value_template, option_label_template=s.option_label_template,
                    file_path_template=s.file_path_template, matched_field_key=s.matched_field_key,
                    recorded_action_level=s.recorded_action_level,
                    assertion=StepAssertion(expected_url_path_prefix="/nonexistent-next-path") if i == 2 else s.assertion,
                )
                for i, s in enumerate(v1.steps)
            )
            v2 = ctx.script_store.save_draft(
                DistilledScriptVersion(
                    **{
                        **v1.__dict__,
                        "steps": bad_assert_steps,
                        "content_sha256": compute_script_content_sha256(
                            profile_id=v1.profile_id, required_params=v1.required_params,
                            amount_columns=v1.amount_columns, quantity_columns=v1.quantity_columns,
                            allow_business_vault_fields=v1.allow_business_vault_fields,
                            steps=bad_assert_steps, expected_field_templates=v1.expected_field_templates,
                        ),
                    }
                )
            )
            client.post(f"/api/v1/scripts/assert_flow/versions/{v2.version}/approve", json={}, headers={"Authorization": f"Bearer {tok_adm}"})

            ctx.orchestrator.llm_gateway = _make_range_llm_gateway(
                credential_id="cred_range_a", xlsx_amount="500.00", item_count="1",
                batch_code="BATCH-P5", upload_path_hint=str(xlsx_path),
            )
            ctx.task_manager.replay_runner.orchestrator = ctx.orchestrator
            with open(xlsx_path, "rb") as fh:
                r5 = client.post(
                    "/api/v1/tasks",
                    data={
                        "instruction": "断言回落与L3恢复",
                        "profile_id": "builtin_range",
                        "start_url": f"{srv.base_url}/login",
                        "credential_id": "cred_range_a",
                        "script_id": "assert_flow",
                        "script_params": json.dumps({"batch_code": "BATCH-P5", "applicant_org": "星海数字科技有限公司"}),
                    },
                    files={"files": ("post5.xlsx", fh, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
                    headers={"Authorization": f"Bearer {tok_op}"},
                )
            if not (r5.status_code == 201 and r5.json()["task"]["status"] == "PENDING_HUMAN_APPROVAL"):
                aud5_dbg = client.get(f"/api/v1/audit/tasks/{r5.json()['task']['task_id']}", headers={"Authorization": f"Bearer {tok_aud}"}).json()
                raise AssertionError(f"r5 status mismatch: task={r5.json()['task']} | entries={[ (e['event_kind'], json.loads(e['payload_json'])) for e in aud5_dbg['entries'] ]}")
            t5 = r5.json()["task"]["task_id"]
            d5 = client.post(f"/api/v1/approvals/{r5.json()['task']['pending_approval_id']}/decision", json={"decision": "APPROVE"}, headers={"Authorization": f"Bearer {tok_apr}"})
            assert d5.status_code == 200 and d5.json()["task"]["status"] == "COMPLETED", d5.text
            aud5 = client.get(f"/api/v1/audit/tasks/{t5}", headers={"Authorization": f"Bearer {tok_aud}"}).json()
            assert any(json.loads(e["payload_json"]).get("mismatch_reason") == "ASSERTION_FAILED" for e in aud5["entries"])
            assert len(ctx.script_store.list_pending_proposal_versions("tenant-p5", "assert_flow")) == 1


def test_w10_6_script_governance_rbac_tenant_isolation_sweep_and_rollback(tmp_path: Path) -> None:
    settings = _build_test_settings(tmp_path)
    app = create_backend_app(
        settings=settings, jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(), vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    with TestClient(app) as client:
        ctx: BackendContext = app.state.backend_ctx
        creds_a = _seed_tenant_users(ctx, "tenant-gov-a", prefix="a_")
        creds_b = _seed_tenant_users(ctx, "tenant-gov-b", prefix="b_")
        now = datetime.now(UTC)

        tok_a_op = _login(client, "tenant-gov-a", "a_op1", creds_a["a_op1"][1])
        tok_a_apr = _login(client, "tenant-gov-a", "a_apr1", creds_a["a_apr1"][1])
        tok_a_aud = _login(client, "tenant-gov-a", "a_aud", creds_a["a_aud"][1])
        tok_a_adm = _login(client, "tenant-gov-a", "a_admin", creds_a["a_admin"][1])
        tok_b_adm = _login(client, "tenant-gov-b", "b_admin", creds_b["b_admin"][1])

        # 造一条已完成源轨迹于 tenant-gov-a
        t_row = ctx.state_store.create_task(
            task_id="task_gov_1", tenant_id="tenant-gov-a", initiator_id=creds_a["a_op1"][0].user_id,
            initiator_role="OPERATOR", profile_id="builtin_range", credential_id=None, tier="balanced", instruction="gov",
        )
        ctx.state_store.update_task(t_row.task_id, status="COMPLETED")
        ctx.script_store.save_task_source_trace(
            TaskSourceTraceRecord(
                task_id=t_row.task_id, tenant_id="tenant-gov-a", profile_id="builtin_range", credential_id=None,
                origin_script_id=None, origin_script_version=None, has_replay_steps=False,
                status="COMPLETED", security_reason="", amount_columns=(), quantity_columns=(),
                expected_fields=(), attachments_meta=(),
                trace=(
                    StepTraceRecord(
                        step_index=1, phase="BUSINESS", decision="ACT", action="click", target_id=1,
                        execution_status="SUCCESS", action_level="L1", url_before="http://127.0.0.1/a",
                        url_after="http://127.0.0.1/b", dom_hash_before="h1", dom_hash_after="h2",
                        used_vision=False, prompt_tokens=1, vision_tokens=0, completion_tokens=1,
                        cost_rmb=Decimal("0.0001"), target_role="button", target_name="下一步",
                    ),
                ),
                created_at_iso=now.isoformat(),
            )
        )

        # RBAC（W13.4 两角色）：USER 拥有 script:manage，但蒸馏绑定源任务归属；
        # 非发起人 USER 蒸馏他人任务 -> 403；同租户只读 GET /scripts 仍 200（默认 scope=own）
        for tok_non_owner in (tok_a_apr, tok_a_aud):
            assert client.get("/api/v1/scripts", headers={"Authorization": f"Bearer {tok_non_owner}"}).status_code == 200
            assert client.post("/api/v1/scripts/distill", json={"task_id": "task_gov_1", "script_id": "gov_s"}, headers={"Authorization": f"Bearer {tok_non_owner}"}).status_code == 403

        # ADMIN 蒸馏并发布 v1（剧本归属自动落到源任务发起人 a_op1）
        assert client.post("/api/v1/scripts/distill", json={"task_id": "task_gov_1", "script_id": "gov_s"}, headers={"Authorization": f"Bearer {tok_a_adm}"}).status_code == 201
        assert client.post("/api/v1/scripts/gov_s/versions/1/approve", json={"comment": "pub v1"}, headers={"Authorization": f"Bearer {tok_a_adm}"}).status_code == 200

        # 剧本治理动作按归属校验：发起人 USER 可读自己的剧本；非 owner USER 一律 403
        assert client.get("/api/v1/scripts/gov_s", headers={"Authorization": f"Bearer {tok_a_op}"}).status_code == 200
        for tok_non_owner in (tok_a_apr, tok_a_aud):
            for method, url, payload in (
                ("get", "/api/v1/scripts/gov_s", None),
                ("post", "/api/v1/scripts/gov_s/versions/1/approve", {}),
                ("post", "/api/v1/scripts/gov_s/versions/1/reject", {}),
                ("post", "/api/v1/scripts/gov_s/rollback", {"to_version": 1}),
            ):
                resp = getattr(client, method)(url, **({} if payload is None else {"json": payload}), headers={"Authorization": f"Bearer {tok_non_owner}"})
                assert resp.status_code == 403, f"{method.upper()} {url} expected 403, got {resp.status_code}"

        # 造 v2 与 v3（分别为另一个 DRAFT/PROPOSAL_PENDING），发布 v2 后 v1->SUPERSEDED，其余 PROPOSAL_PENDING->REJECTED
        v1 = ctx.script_store.load_version_verified("tenant-gov-a", "gov_s", 1)
        p2, _, _ = ctx.script_store.save_or_deduplicate_proposal(
            DistilledScriptVersion(**{**v1.__dict__, "version": 0, "status": "PROPOSAL_PENDING", "parent_version": 1})
        )
        # 再造 v3 DRAFT，审批发布 v3 -> 待批 p2 应被原子清扫为 REJECTED，v1 转 SUPERSEDED
        d3 = ctx.script_store.save_draft(DistilledScriptVersion(**{**v1.__dict__, "version": 0, "status": "DRAFT"}))
        assert client.post(f"/api/v1/scripts/gov_s/versions/{d3.version}/approve", json={"comment": "pub v3"}, headers={"Authorization": f"Bearer {tok_a_adm}"}).status_code == 200
        assert ctx.script_store.load_version_verified("tenant-gov-a", "gov_s", 1).status == "SUPERSEDED"
        assert ctx.script_store.load_version_verified("tenant-gov-a", "gov_s", p2.version).status == "REJECTED"

        # 造 v4 PROPOSAL_PENDING 测独立驳回 -> REJECTED
        p4, _, _ = ctx.script_store.save_or_deduplicate_proposal(
            DistilledScriptVersion(**{**v1.__dict__, "version": 0, "status": "PROPOSAL_PENDING", "parent_version": d3.version})
        )
        rej4 = client.post(f"/api/v1/scripts/gov_s/versions/{p4.version}/reject", json={"comment": "no need"}, headers={"Authorization": f"Bearer {tok_a_adm}"})
        assert rej4.status_code == 200 and rej4.json()["status"] == "REJECTED"

        # 回滚到 v1 -> v3 变 ROLLED_BACK，v1 恢复 PUBLISHED
        rb = client.post("/api/v1/scripts/gov_s/rollback", json={"to_version": 1, "reason": "rollback verify"}, headers={"Authorization": f"Bearer {tok_a_adm}"})
        assert rb.status_code == 200 and rb.json()["status"] == "PUBLISHED"
        assert ctx.script_store.load_version_verified("tenant-gov-a", "gov_s", d3.version).status == "ROLLED_BACK"

        # 跨租户探测全返 403 并写 SECURITY_ALERT：任务读取与各剧本端点都必须各自写 TENANT_ISOLATION_VIOLATION
        # （剧本端点经 _map_script_error：租户越权分支必须先于通用 PermissionError 分支，否则告警会丢失）
        assert client.get("/api/v1/tasks/task_gov_1", headers={"Authorization": f"Bearer {tok_b_adm}"}).status_code == 403
        for method, url, payload in (
            ("get", "/api/v1/scripts/gov_s", None),
            ("get", "/api/v1/scripts/gov_s/versions/1", None),
            ("post", "/api/v1/scripts/distill", {"task_id": "task_gov_1", "script_id": "steal_s"}),
            ("post", "/api/v1/scripts/gov_s/versions/1/approve", {}),
            ("post", "/api/v1/scripts/gov_s/versions/1/reject", {}),
            ("post", "/api/v1/scripts/gov_s/rollback", {"to_version": 1}),
        ):
            resp = getattr(client, method)(url, **({} if payload is None else {"json": payload}), headers={"Authorization": f"Bearer {tok_b_adm}"})
            assert resp.status_code == 403, f"{method.upper()} {url} expected 403, got {resp.status_code}"
        alerts = [json.loads(e.payload_json) for e in ctx.chain_store.list_entries() if e.event_kind == AuditEventKind.SECURITY_ALERT]
        # 跨租户访问写 TENANT_ISOLATION_VIOLATION（1 条任务 + 6 条剧本端点，逐条入链不合并）；同租户归属越权写 OWNER_ISOLATION_VIOLATION
        tenant_alerts = [a for a in alerts if a.get("reason") == "TENANT_ISOLATION_VIOLATION"]
        assert len(tenant_alerts) >= 7, alerts
        assert any(a.get("reason") == "OWNER_ISOLATION_VIOLATION" and a.get("resource_id") == "gov_s" for a in alerts), alerts


def test_w10_7_tamper_sha256_reconciliation_and_audit_chain_11_enums(tmp_path: Path) -> None:
    settings = _build_test_settings(tmp_path)
    app = create_backend_app(
        settings=settings, jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(), vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    with TestClient(app) as client:
        ctx: BackendContext = app.state.backend_ctx
        creds = _seed_tenant_users(ctx, "tenant-t7")
        tok_op = _login(client, "tenant-t7", "op1", creds["op1"][1])
        tok_adm = _login(client, "tenant-t7", "admin", creds["admin"][1])
        now = datetime.now(UTC)

        t_row = ctx.state_store.create_task(
            task_id="t_tamper_src", tenant_id="tenant-t7", initiator_id=creds["op1"][0].user_id,
            initiator_role="OPERATOR", profile_id="builtin_range", credential_id=None, tier="balanced", instruction="t7",
        )
        ctx.state_store.update_task(t_row.task_id, status="COMPLETED")
        ctx.script_store.save_task_source_trace(
            TaskSourceTraceRecord(
                task_id="t_tamper_src", tenant_id="tenant-t7", profile_id="builtin_range", credential_id=None,
                origin_script_id=None, origin_script_version=None, has_replay_steps=False,
                status="COMPLETED", security_reason="", amount_columns=(), quantity_columns=(),
                expected_fields=(), attachments_meta=(),
                trace=(
                    StepTraceRecord(
                        step_index=1, phase="BUSINESS", decision="ACT", action="click", target_id=1,
                        execution_status="SUCCESS", action_level="L1", url_before="http://127.0.0.1/a",
                        url_after="http://127.0.0.1/b", dom_hash_before="h1", dom_hash_after="h2",
                        used_vision=False, prompt_tokens=1, vision_tokens=0, completion_tokens=1,
                        cost_rmb=Decimal("0.0001"), target_role="button", target_name="保存",
                    ),
                ),
                created_at_iso=now.isoformat(),
            )
        )
        assert client.post("/api/v1/scripts/distill", json={"task_id": "t_tamper_src", "script_id": "tamper_s"}, headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 201
        assert client.post("/api/v1/scripts/tamper_s/versions/1/approve", json={}, headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 200

        # 破坏 scripts.db 投影状态为 DRAFT 后，启动对账必须按 audit.db 纠正回 PUBLISHED
        with ctx.script_store._lock:
            ctx.script_store._conn.execute("UPDATE script_versions SET status = 'DRAFT' WHERE script_id = 'tamper_s' AND version = 1")
            ctx.script_store._conn.commit()
        fixed = ctx.script_store.reconcile_script_states_from_audit(ctx.chain_store)
        assert fixed >= 1
        assert ctx.script_store.load_version_verified("tenant-t7", "tamper_s", 1).status == "PUBLISHED"

        # 盘上改坏 v1.json 任意 1 字节 -> 回放启动 / get / rollback 必报 409 SCRIPT_INTEGRITY_TAMPERED 并写 SECURITY_ALERT
        rel_path = ctx.script_store._resolve_script_rel_path("tenant-t7", "tamper_s", 1)
        abs_file = ctx.script_store.resolve_version_abs_path(str(rel_path))
        orig_bytes = abs_file.read_bytes()
        tampered_bytes = orig_bytes[:-2] + (b"X}" if not orig_bytes.endswith(b"X}") else b"Y}")
        abs_file.write_bytes(tampered_bytes)

        r_replay = client.post(
            "/api/v1/tasks",
            data={"instruction": "run tampered", "profile_id": "builtin_range", "script_id": "tamper_s"},
            headers={"Authorization": f"Bearer {tok_op}"},
        )
        assert r_replay.status_code == 409 and r_replay.json()["error_code"] == "SCRIPT_INTEGRITY_TAMPERED"
        r_rb = client.post("/api/v1/scripts/tamper_s/rollback", json={"to_version": 1}, headers={"Authorization": f"Bearer {tok_adm}"})
        assert r_rb.status_code == 409 and r_rb.json()["error_code"] == "SCRIPT_INTEGRITY_TAMPERED"

        entries = ctx.chain_store.list_entries()
        assert any(
            e.event_kind == AuditEventKind.SECURITY_ALERT and json.loads(e.payload_json).get("reason") == "SCRIPT_INTEGRITY_TAMPERED"
            for e in entries
        )
        valid_kinds = set(AuditEventKind)
        assert all(e.event_kind in valid_kinds for e in entries)
        assert ctx.chain_store.verify_chain().valid is True


def test_w10_8_backward_compat_scripts_api_no_plaintext_and_hygiene(tmp_path: Path) -> None:
    # 1) NextActionDecisionSchema 与 StepTraceRecord 默认兼容 W05/W06 旧调用方
    dec = NextActionDecisionSchema(decision="ACT", thought="ok", action="click", target_id=3)
    assert dec.target_field_key == ""
    rec = StepTraceRecord(
        step_index=1, phase="BUSINESS", decision="ACT", action="click", target_id=3,
        execution_status="SUCCESS", action_level="L1", url_before="u1", url_after="u2",
        dom_hash_before="d1", dom_hash_after="d2", used_vision=False,
        prompt_tokens=1, vision_tokens=0, completion_tokens=1, cost_rmb=Decimal("0.0001"),
    )
    assert rec.execution_mode == "LLM" and rec.target_role == "" and rec.action_value_template == ""

    # 2) GET /api/v1/scripts 与前端 DistilledScriptSummary 契约及零明文检查
    settings = _build_test_settings(tmp_path)
    app = create_backend_app(
        settings=settings, jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(), vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )
    with TestClient(app) as client:
        ctx: BackendContext = app.state.backend_ctx
        creds = _seed_tenant_users(ctx, "tenant-c8")
        tok_op = _login(client, "tenant-c8", "op1", creds["op1"][1])
        tok_adm = _login(client, "tenant-c8", "admin", creds["admin"][1])
        now = datetime.now(UTC)

        ctx.task_manager.register_tenant_authorization(
            tenant_id="tenant-c8", authorization_id="AUTH-C8", grantor_name="CFO",
            allowlist_profile_id="builtin_range", valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=5), now=now,
        )
        ctx.task_manager.register_tenant_credential(
            tenant_id="tenant-c8", credential_id="cred_c8", display_name="C8", allowlist_profile_id="builtin_range",
            authorization_id="AUTH-C8", login_url_pattern="/login", username="c8_user", password="super_secret_pw_c8", now=now,
        )
        draft = TrajectoryDistiller().distill_from_run_state(
            AgentRunState(
                task_id="t_c8", status="COMPLETED", tier="balanced", instruction="c8", credential_id="cred_c8",
                attachment_paths=(), attachments=(), plan=None, expected_fields=(),
                trace=(
                    StepTraceRecord(
                        step_index=1, phase="AUTH", decision="ACT", action="fill", target_id=1,
                        execution_status="SUCCESS", action_level="L1", url_before="http://127.0.0.1/login",
                        url_after="http://127.0.0.1/login", dom_hash_before="h", dom_hash_after="h",
                        used_vision=False, prompt_tokens=1, vision_tokens=0, completion_tokens=1,
                        cost_rmb=Decimal("0.0001"), target_role="textbox", target_name="账号",
                        action_value_template="{{vault.cred_c8.username}}",
                    ),
                    StepTraceRecord(
                        step_index=2, phase="BUSINESS", decision="ACT", action="fill", target_id=2,
                        execution_status="SUCCESS", action_level="L1", url_before="http://127.0.0.1/portal",
                        url_after="http://127.0.0.1/portal", dom_hash_before="h", dom_hash_after="h",
                        used_vision=False, prompt_tokens=1, vision_tokens=0, completion_tokens=1,
                        cost_rmb=Decimal("0.0001"), target_role="textbox", target_name="经办人",
                        matched_field_key="operator_name", action_value_template="王五",
                    ),
                ),
            ),
            tenant_id="tenant-c8", profile_id="builtin_range", script_id="s_c8", name="C8契约",
        )
        saved = ctx.script_store.save_draft(draft)
        assert client.post(f"/api/v1/scripts/s_c8/versions/{saved.version}/approve", json={}, headers={"Authorization": f"Bearer {tok_adm}"}).status_code == 200

        # W13.4：该剧本经 save_draft 直落无归属，按新矩阵仅 ADMIN（scope=all）可见；
        # 普通 USER 默认 scope=own 不得看到无归属历史剧本。
        lst_op = client.get("/api/v1/scripts", headers={"Authorization": f"Bearer {tok_op}"})
        assert lst_op.status_code == 200
        assert lst_op.json() == []
        lst = client.get("/api/v1/scripts?scope=all", headers={"Authorization": f"Bearer {tok_adm}"})
        assert lst.status_code == 200
        rows = lst.json()
        assert len(rows) == 1
        item = rows[0]
        for key in ("script_id", "tenant_id", "name", "profile_id", "created_by_user_id", "published_version", "latest_version", "pending_proposal_version", "required_params", "updated_at_iso"):
            assert key in item
        assert item["created_by_user_id"] is None
        assert item["published_version"] == 1
        assert "super_secret_pw_c8" not in lst.text
        assert "c8_user" not in lst.text

    # 3) W10 白名单文件工程卫生（UTF-8 无 BOM + LF + 零 print + 零排期时长词）
    w10_files = [
        ".env.example",
        "core/settings.py",
        "core/planner_models.py",
        "core/task_planner.py",
        "core/script_models.py",
        "core/trajectory_distiller.py",
        "core/script_store.py",
        "core/hybrid_replay.py",
        "backend/rbac.py",
        "backend/models.py",
        "backend/task_manager.py",
        "backend/app.py",
        "frontend/src/types/api.ts",
        "frontend/src/api/client.ts",
        "frontend/src/stores/cockpit.ts",
        "frontend/src/components/TaskSubmitPanel.vue",
        "frontend/tests/task_submit_and_clarify.spec.ts",
        "tests/test_w10_distill_and_hybrid_replay.py",
        "docs/cards/W10-轨迹蒸馏编译器与0-Token混合回放自愈卡.md",
        "INTERFACE.md",
        "HANDOVER.md",
    ]
    for rel in w10_files:
        p = ROOT / rel
        assert p.is_file(), f"Missing W10 file: {rel}"
        raw = p.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {rel}"
        assert b"\r" not in raw, f"CRLF found in {rel}"
        txt = raw.decode("utf-8")
        if rel.startswith(("core/", "backend/")) and rel.endswith(".py"):
            assert not re.search(r"(?<![A-Za-z0-9_])print\s*\(", txt), f"Forbidden print() in {rel}"
        if rel.endswith(".md"):
            bad = re.findall(r"[0-9]+(?:\.[0-9]+)?\s*(?:天|周|个月|工作日)", txt)
            assert not bad, f"Duration commitment leaked in {rel}: {bad}"


def test_w10_9_non_published_replay_blocks_and_source_trace_sanitization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A. 回放 runner 全入口强制 PUBLISHED + 双对象漂移硬阻断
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
        creds = _seed_tenant_users(ctx, "tenant-w10-9")
        now = datetime.now(UTC)
        secret_pw = "MyVaultPass_9988!"

        auth = ctx.task_manager.register_tenant_authorization(
            tenant_id="tenant-w10-9",
            authorization_id="AUTH-W10-9",
            grantor_name="CFO",
            allowlist_profile_id="builtin_range",
            max_single_amount_yuan="50000.00",
            valid_from=now - timedelta(days=1),
            valid_until=now + timedelta(days=5),
            now=now,
        )
        ctx.task_manager.register_tenant_credential(
            tenant_id="tenant-w10-9",
            credential_id="cred_w10_9",
            display_name="脱敏阻断测试凭证",
            allowlist_profile_id="builtin_range",
            authorization_id="AUTH-W10-9",
            login_url_pattern="/login",
            username="w10_9_user",
            password=secret_pw,
            now=now,
        )

        # 准备一份带步骤的合法脚本与多个状态版本 (DRAFT / PROPOSAL_PENDING / PUBLISHED -> SUPERSEDED / ROLLED_BACK)
        sample_steps = (
            DistilledStep(
                step_index=1,
                locator=SemanticLocator(
                    role="button",
                    accessible_name="确认提交",
                    url_path_prefix="/portal",
                    expected_phase="BUSINESS",
                ),
                action="click",
                recorded_action_level="L3",
            ),
        )
        sha_v1 = compute_script_content_sha256(
            profile_id="builtin_range",
            required_params=(),
            amount_columns=(),
            quantity_columns=(),
            allow_business_vault_fields=False,
            steps=sample_steps,
            expected_field_templates=(),
        )
        base_diff = TrajectoryDistiller().distill_from_run_state(
            AgentRunState(
                task_id="seed_t",
                status="COMPLETED",
                tier="balanced",
                instruction="seed",
                credential_id="cred_w10_9",
                attachment_paths=(),
                attachments=(),
                plan=None,
                expected_fields=(),
                trace=(
                    StepTraceRecord(
                        step_index=1,
                        phase="AUTH",
                        decision="ACT",
                        action="fill",
                        target_id=1,
                        execution_status="SUCCESS",
                        action_level="L1",
                        url_before="http://127.0.0.1/login",
                        url_after="http://127.0.0.1/login",
                        dom_hash_before="d",
                        dom_hash_after="d",
                        used_vision=False,
                        prompt_tokens=0,
                        vision_tokens=0,
                        completion_tokens=0,
                        cost_rmb=Decimal("0.0000"),
                        target_role="textbox",
                        target_name="账号",
                        action_value_template="{{vault.cred_w10_9.username}}",
                    ),
                ),
            ),
            tenant_id="tenant-w10-9",
            profile_id="builtin_range",
            script_id="seed_helper",
        ).diff_summary

        v1_draft = ctx.script_store.save_draft(
            DistilledScriptVersion(
                script_id="pub_gate_flow",
                tenant_id="tenant-w10-9",
                name="发布门禁测试",
                profile_id="builtin_range",
                version=1,
                status="DRAFT",
                parent_version=None,
                source_task_id="src_1",
                last_seen_task_id="src_1",
                occurrence_count=1,
                required_params=(),
                amount_columns=(),
                quantity_columns=(),
                allow_business_vault_fields=False,
                steps=sample_steps,
                expected_field_templates=(),
                diff_summary=base_diff,
                content_sha256=sha_v1,
                created_at_iso=now.isoformat(),
                updated_at_iso=now.isoformat(),
            )
        )
        prop_pending, _, _ = ctx.script_store.save_or_deduplicate_proposal(
            DistilledScriptVersion(
                **{
                    **v1_draft.__dict__,
                    "version": 0,
                    "status": "PROPOSAL_PENDING",
                    "parent_version": 1,
                }
            )
        )

        exec_calls = {"n": 0}
        l3_resume_calls = {"n": 0}
        takeover_resume_calls = {"n": 0}
        orig_exec = ctx.executor.execute_action
        orig_l3 = ctx.executor.resume_l3_approved
        orig_takeover = ctx.executor.resume_after_human_takeover

        async def _spy_exec(*args, **kwargs):
            exec_calls["n"] += 1
            return await orig_exec(*args, **kwargs)

        async def _spy_l3(*args, **kwargs):
            l3_resume_calls["n"] += 1
            return await orig_l3(*args, **kwargs)

        async def _spy_takeover(*args, **kwargs):
            takeover_resume_calls["n"] += 1
            return await orig_takeover(*args, **kwargs)

        monkeypatch.setattr(ctx.executor, "execute_action", _spy_exec)
        monkeypatch.setattr(ctx.executor, "resume_l3_approved", _spy_l3)
        monkeypatch.setattr(ctx.executor, "resume_after_human_takeover", _spy_takeover)

        class _FakePage:
            url = "http://127.0.0.1:18900/portal"

        class _FakeSession:
            session_id = "fake_s9"
            current_url = "http://127.0.0.1:18900/portal"
            page = _FakePage()

        from dataclasses import replace as dc_replace
        from types import SimpleNamespace
        from core.script_models import HybridReplayState

        audit_evts: list[dict[str, object]] = []

        async def _cap_audit(evt: dict[str, object]) -> None:
            audit_evts.append(evt)

        async def _verify_replay_gates() -> None:
            runner = ctx.task_manager.replay_runner
            sess = _FakeSession()

            # 1) DRAFT 直接调用 start_replay -> SCRIPT_NOT_PUBLISHED & 执行器调用 0
            st_draft = await runner.start_replay(
                sess,
                v1_draft,
                task_id="tk_draft",
                tenant_id="tenant-w10-9",
                profile_id="builtin_range",
                instruction="run draft",
                credential_id="cred_w10_9",
                actor_role="OPERATOR",
                actor_id="op1",
                authorization=auth,
                now=now,
                on_audit=_cap_audit,
            )
            assert st_draft.block_reason == "SCRIPT_NOT_PUBLISHED"
            assert st_draft.run_state.status == "TERMINATED_SECURITY"

            # 2) PROPOSAL_PENDING 直接调用 start_replay -> SCRIPT_NOT_PUBLISHED & 执行器调用 0
            st_prop = await runner.start_replay(
                sess,
                prop_pending,
                task_id="tk_prop",
                tenant_id="tenant-w10-9",
                profile_id="builtin_range",
                instruction="run proposal",
                credential_id="cred_w10_9",
                actor_role="OPERATOR",
                actor_id="op1",
                authorization=auth,
                now=now,
                on_audit=_cap_audit,
            )
            assert st_prop.block_reason == "SCRIPT_NOT_PUBLISHED"
            assert st_prop.run_state.status == "TERMINATED_SECURITY"

            # 发布 v1 后构造内存态 SHA-256 漂移 -> SCRIPT_INTEGRITY_TAMPERED
            v1_pub, _, _ = ctx.script_store.apply_publish_transition("tenant-w10-9", "pub_gate_flow", v1_draft.version, now=now)
            drifted_mem = dc_replace(v1_pub, content_sha256="0" * 64)
            st_drift = await runner.start_replay(
                sess,
                drifted_mem,
                task_id="tk_drift",
                tenant_id="tenant-w10-9",
                profile_id="builtin_range",
                instruction="run drift",
                credential_id="cred_w10_9",
                actor_role="OPERATOR",
                actor_id="op1",
                authorization=auth,
                now=now,
                on_audit=_cap_audit,
            )
            assert st_drift.block_reason == "SCRIPT_INTEGRITY_TAMPERED"
            assert st_drift.run_state.status == "TERMINATED_SECURITY"

            # 3) 接管挂起期间脚本被后续版本 SUPERSEDED -> resume_after_takeover 返回 SCRIPT_NOT_PUBLISHED 且零继续执行
            v2_draft = ctx.script_store.save_draft(
                DistilledScriptVersion(
                    **{
                        **v1_pub.__dict__,
                        "version": 0,
                        "status": "DRAFT",
                    }
                )
            )
            v2_pub, _, _ = ctx.script_store.apply_publish_transition("tenant-w10-9", "pub_gate_flow", v2_draft.version, now=now)
            suspended_tk = HybridReplayState(
                run_state=AgentRunState(
                    task_id="tk_takeover_superseded",
                    status="WAITING_HUMAN_TAKEOVER",
                    tier="balanced",
                    instruction="takeover",
                    credential_id="cred_w10_9",
                    attachment_paths=(),
                    attachments=(),
                    plan=None,
                    expected_fields=(),
                    pending_takeover_packet=SimpleNamespace(takeover_id="tk_1"),  # type: ignore[arg-type]
                ),
                tenant_id="tenant-w10-9",
                profile_id="builtin_range",
                script_id="pub_gate_flow",
                script_version=v1_pub.version,
                next_step_index=0,
                script_params={},
                mode="REPLAYING",
            )
            res_tk = await runner.resume_after_takeover(
                sess,
                suspended_tk,
                actor_role="OPERATOR",
                actor_id="op1",
                authorization=auth,
                now=now,
                on_audit=_cap_audit,
            )
            assert res_tk.block_reason == "SCRIPT_NOT_PUBLISHED"
            assert res_tk.run_state.status == "TERMINATED_SECURITY"

            # 4) L3 审批挂起期间当前 PUBLISHED v2 回滚至 v1（v2 -> ROLLED_BACK）-> resume_after_l3_decision 直接阻断且未调用 resume_l3_approved
            ctx.script_store.apply_rollback_transition("tenant-w10-9", "pub_gate_flow", v1_pub.version, now=now)
            suspended_l3 = HybridReplayState(
                run_state=AgentRunState(
                    task_id="tk_l3_rolled_back",
                    status="PENDING_HUMAN_APPROVAL",
                    tier="balanced",
                    instruction="l3",
                    credential_id="cred_w10_9",
                    attachment_paths=(),
                    attachments=(),
                    plan=None,
                    expected_fields=(),
                    pending_l3_packet=SimpleNamespace(pending_action=SimpleNamespace(target_id=1)),  # type: ignore[arg-type]
                ),
                tenant_id="tenant-w10-9",
                profile_id="builtin_range",
                script_id="pub_gate_flow",
                script_version=v2_pub.version,
                next_step_index=0,
                script_params={},
                mode="REPLAYING",
            )
            res_l3 = await runner.resume_after_l3_decision(
                sess,
                suspended_l3,
                signature=SimpleNamespace(approval_id="apr_x", decision="APPROVE", approver_id="apr1"),  # type: ignore[arg-type]
                actor_role="OPERATOR",
                actor_id="op1",
                authorization=auth,
                now=now,
                on_audit=_cap_audit,
            )
            assert res_l3.block_reason == "SCRIPT_NOT_PUBLISHED"
            assert res_l3.run_state.status == "TERMINATED_SECURITY"

        assert client.portal is not None
        client.portal.call(_verify_replay_gates)
        assert exec_calls["n"] == 0
        assert l3_resume_calls["n"] == 0
        assert takeover_resume_calls["n"] == 0
        assert any(
            e.get("event_type") == "replay_security_block" and e.get("reason") == "SCRIPT_NOT_PUBLISHED"
            for e in audit_evts
        )

        # B. 源轨迹落盘全量脱敏 + 未匹配上传路径置空
        from core.planner_models import AttachmentSummary

        id_card_raw = "11010519491231002X"
        bank_card_raw = "6222021234567890123"
        orig_trace = (
            StepTraceRecord(
                step_index=1,
                phase="BUSINESS",
                decision="ACT",
                action="fill",
                target_id=5,
                execution_status="SUCCESS",
                action_level="L1",
                url_before=f"http://127.0.0.1/portal?tok={secret_pw}",
                url_after="http://127.0.0.1/portal",
                dom_hash_before="h1",
                dom_hash_after="h2",
                used_vision=False,
                prompt_tokens=10,
                vision_tokens=0,
                completion_tokens=5,
                cost_rmb=Decimal("0.0001"),
                note=f"身份证 {id_card_raw} 银行卡：{bank_card_raw}",
                target_role="textbox",
                target_name=f"密码框({secret_pw})",
                target_testid="field-1",
                action_value_template=f"银行卡:{bank_card_raw}",
                option_label_template=f"选项-{id_card_raw}",
                file_path_template=f"/host/tmp/{secret_pw}.xlsx",
            ),
        )
        orig_expected = (
            FieldExpectation(
                field_key="id_no",
                label="身份证号",
                expected_value=id_card_raw,
                kind="text",
            ),
            FieldExpectation(
                field_key="total_amount_yuan",
                label="总金额",
                expected_value="1250.60",
                kind="decimal",
            ),
        )
        orig_atts = (
            AttachmentSummary(
                file_path=str(tmp_path / f"{secret_pw}_bill.xlsx"),
                filename=f"报销_{id_card_raw}_{secret_pw}.xlsx",
                file_format="xlsx",
                sha256="abc",
                size_bytes=1024,
                row_count=2,
                headers=("项目", "金额(元)"),
                rows=(),
                computed_total_yuan=Decimal("1250.60"),
                computed_quantity_total=None,
                column_totals={},
                text_preview="",
            ),
        )
        ctx.state_store.create_task(
            task_id="t_sanitize_src",
            tenant_id="tenant-w10-9",
            initiator_id=creds["op1"][0].user_id,
            initiator_role="OPERATOR",
            profile_id="builtin_range",
            credential_id="cred_w10_9",
            tier="balanced",
            instruction="sanitize check",
        )
        dirty_state = AgentRunState(
            task_id="t_sanitize_src",
            status="COMPLETED",
            tier="balanced",
            instruction="sanitize check",
            credential_id="cred_w10_9",
            attachment_paths=(orig_atts[0].file_path,),
            attachments=orig_atts,
            plan=None,
            expected_fields=orig_expected,
            amount_columns=("金额(元)",),
            quantity_columns=("数量",),
            trace=orig_trace,
            security_reason=f"异常泄露:{secret_pw}",
        )
        ctx.task_manager._persist_source_trace_best_effort(
            tenant_id="tenant-w10-9",
            state=dirty_state,
            now=now,
        )

        stored_src = ctx.script_store.get_task_source_trace("t_sanitize_src", tenant_id="tenant-w10-9")
        with ctx.script_store._lock:
            db_row = ctx.script_store._conn.execute(
                "SELECT security_reason, expected_fields_json, attachments_meta_json, trace_json FROM task_source_traces WHERE task_id = ?",
                ("t_sanitize_src",),
            ).fetchone()
        assert db_row is not None
        serialized_all = "|".join(str(db_row[k]) for k in db_row.keys())
        assert secret_pw not in serialized_all
        assert id_card_raw not in serialized_all
        assert bank_card_raw not in serialized_all
        assert "[REDACTED]" in stored_src.security_reason
        assert "[REDACTED]" in stored_src.trace[0].target_name
        assert "[REDACTED]" in stored_src.trace[0].url_before
        assert "[REDACTED]" in stored_src.trace[0].file_path_template
        assert "1101**********002X" in stored_src.trace[0].note
        assert "6222***********0123" in stored_src.trace[0].note
        assert stored_src.expected_fields[0].expected_value == "1101**********002X"
        assert stored_src.expected_fields[1].expected_value == "1250.60"
        assert "[REDACTED]" in str(stored_src.attachments_meta[0]["filename"])
        # 原内存对象未被修改
        assert dirty_state.trace[0].target_name == f"密码框({secret_pw})"

        # AgentOrchestrator._resolve_trace_metadata 对未匹配当前任务附件路径的 upload 置空 file_path_template
        from core.perception_models import BoundingBox

        snap_up = AXSnapshot(
            url="http://127.0.0.1/portal",
            title="p",
            viewport_width=1280,
            viewport_height=800,
            nodes=(
                AXNode(
                    element_id=9,
                    role="button",
                    name="上传附件",
                    tag_name="input",
                    bbox=BoundingBox(0, 0, 10, 10),
                ),
            ),
            compact_text="",
            dom_hash="h_up",
            semantic_vacuum_ids=(),
            has_canvas=False,
            has_captcha_challenge=False,
            captcha_element_ids=(),
            frame_count=1,
            cdp_node_count=1,
        )
        meta_up = AgentOrchestrator._resolve_trace_metadata(
            dirty_state,
            snap_up,
            NextActionDecisionSchema(decision="ACT", thought="up", action="upload_file", target_id=9, file_path="/etc/unmatched.xlsx"),
            BrowserAction(action="upload_file", target_id=9, file_path="/etc/unmatched.xlsx"),
            forbidden_secrets=(),
        )
        assert meta_up["file_path_template"] == ""
