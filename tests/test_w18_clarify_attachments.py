# -*- coding: utf-8 -*-
"""W18 · 澄清挂起支持纯 JSON 向后兼容 + multipart/form-data 补传附件全链路离线回归测试。"""
from __future__ import annotations

from datetime import UTC, datetime
import io
import json
from pathlib import Path
import secrets
from types import SimpleNamespace
from typing import Any
import zipfile

from fastapi.testclient import TestClient
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.models import AuthenticatedUser
from backend.task_manager import TaskConflictError
from core.browser_pool import AsyncBrowserPool
from core.credential_vault import CredentialVault
from core.domain_allowlist import DomainAllowlistGuard
from core.llm_gateway import LLMGateway
from core.perception_models import AXNode, AXSnapshot
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings


def _make_xlsx_bytes(rows: list[tuple[str, int, str]]) -> bytes:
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


_MIN_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc```\x00\x00"
    b"\x00\x04\x00\x01\xf6\x178U\x00\x00\x00\x00IEND\xaeB`\x82"
)


class _FakePage:
    def __init__(self, url: str) -> None:
        self.url = url
        self.context = SimpleNamespace()
        self._closed = False

    def is_closed(self) -> bool:
        return self._closed

    async def goto(self, url: str, **kwargs: Any) -> None:
        self.url = url

    async def screenshot(self, **kwargs: Any) -> bytes:
        return _MIN_PNG

    async def evaluate(self, *args: Any, **kwargs: Any) -> Any:
        return None

    async def wait_for_load_state(self, *args: Any, **kwargs: Any) -> None:
        return None


class _FakeSession:
    def __init__(self, session_id: str, profile_id: str, start_url: str) -> None:
        self.session_id = session_id
        self.profile_id = profile_id
        self.page = _FakePage(start_url)
        self._alive = True

    @property
    def current_url(self) -> str:
        return str(self.page.url)

    def touch(self) -> None:
        pass

    def is_alive(self) -> bool:
        return self._alive

    async def goto(self, url: str, **kwargs: Any) -> None:
        self.page.url = url


class _FakeBrowserPool:
    def __init__(self, allowlist_guard: DomainAllowlistGuard) -> None:
        self.allowlist_guard = allowlist_guard
        self._guard_resolver: Any = None
        self._sessions: dict[str, _FakeSession] = {}

    def set_guard_resolver(self, resolver: Any) -> None:
        self._guard_resolver = resolver

    async def acquire(
        self,
        task_id: str,
        profile_id: str,
        *,
        timeout_sec: float = 10.0,
    ) -> _FakeSession:
        eff_url = "http://127.0.0.1:18900/portal"
        guard = self._guard_resolver(task_id, profile_id) if self._guard_resolver else self.allowlist_guard
        guard.assert_allowed(eff_url, profile_id=profile_id)
        sid = f"fake_sess_{secrets.token_hex(4)}"
        sess = _FakeSession(sid, profile_id, eff_url)
        self._sessions[sid] = sess
        return sess

    async def release(self, session_id: str) -> None:
        sess = self._sessions.pop(session_id, None)
        if sess is not None:
            sess._alive = False

    async def close(self) -> None:
        for sid in list(self._sessions):
            await self.release(sid)

    async def shutdown(self) -> None:
        await self.close()


class _StubAXTreeExtractor:
    async def extract(self, page: Any) -> AXSnapshot:
        return AXSnapshot(
            url=str(page.url),
            title="工作台",
            viewport_width=1280,
            viewport_height=800,
            nodes=(
                AXNode(
                    element_id=1,
                    role="button",
                    name="确认",
                    tag_name="button",
                ),
            ),
            compact_text='[1] button "确认"',
            dom_hash="hash_w18_clarify",
            semantic_vacuum_ids=(),
            has_canvas=False,
            has_captcha_challenge=False,
            captcha_element_ids=(),
            frame_count=1,
            cdp_node_count=1,
        )


def _build_clarify_app(tmp_path: Path, captured_plans: list[str], **extra_env: str) -> Any:
    settings = AppSettings.from_env(
        {
            "MODEL_ENV": "demo",
            "BACKEND_DB_PATH": str(tmp_path / "backend" / "backend.db"),
            "VAULT_DB_PATH": str(tmp_path / "vault" / "vault.db"),
            "AUDIT_DB_PATH": str(tmp_path / "audit" / "audit.db"),
            "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
            "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
            "UPLOAD_DIR": str(tmp_path / "uploads"),
            "MAX_UPLOAD_FILE_MB": extra_env.get("MAX_UPLOAD_FILE_MB", "5"),
            "SUSPENDED_TASK_MAX_HOLD_SEC": "60",
        }
    )

    def _transport(route: Any, messages: list[dict[str, Any]], temperature: float, timeout: float) -> dict[str, Any]:
        sys_prompt = str(messages[0].get("content") or "")
        user_txt = "\n".join(str(m.get("content") or "") for m in messages if m.get("role") == "user")
        if "任务规划器" in sys_prompt:
            captured_plans.append(user_txt)
            # 只要包含非空 clarification_answers 即判定为 READY，否则进入 NEEDS_CLARIFICATION
            has_clarify = '"clarification_answers": [' in user_txt and '"clarification_answers": []' not in user_txt
            if has_clarify:
                return {
                    "content": json.dumps(
                        {
                            "status": "READY",
                            "objective_summary": "已拿到澄清信息与附件并完成",
                            "missing_info_questions": [],
                            "amount_columns": [],
                            "quantity_columns": [],
                            "planned_steps": [
                                {"step_no": 1, "goal": "直接结束任务", "expected_phase": "BUSINESS", "target_field_keys": []}
                            ],
                            "expected_fields": [],
                        },
                        ensure_ascii=False,
                    ),
                    "prompt_tokens": 20,
                    "completion_tokens": 15,
                }
            return {
                "content": json.dumps(
                    {
                        "status": "NEEDS_CLARIFICATION",
                        "objective_summary": "需要补充材料",
                        "missing_info_questions": ["请补充说明或上传附件"],
                        "amount_columns": [],
                        "quantity_columns": [],
                        "planned_steps": [],
                        "expected_fields": [],
                    },
                    ensure_ascii=False,
                ),
                "prompt_tokens": 20,
                "completion_tokens": 15,
            }
        return {
            "content": json.dumps(
                {
                    "decision": "COMPLETE",
                    "thought": "澄清材料齐备，任务完成",
                    "reason": "澄清与附件已生效",
                },
                ensure_ascii=False,
            ),
            "prompt_tokens": 15,
            "completion_tokens": 10,
        }

    guard = DomainAllowlistGuard()
    pool = _FakeBrowserPool(guard)
    gw = LLMGateway(settings=settings, transport=_transport)
    app = create_backend_app(
        settings=settings,
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        browser_pool=pool,  # type: ignore[arg-type]
        llm_gateway=gw,
        start_background_reaper=False,
    )
    app.state.backend_ctx.task_manager.orchestrator.action_executor.axtree_extractor = _StubAXTreeExtractor()
    app.state.backend_ctx.auth_store.ensure_tenant("tenant_a", name="租户A")
    pw = f"W18Pw-{secrets.token_urlsafe(8)}"
    app.state.backend_ctx.auth_store.create_user(
        tenant_id="tenant_a",
        username="op1",
        password=pw,
        role="USER",
    )
    return app, pw


def test_w18_clarify_backward_compat_json_and_multipart_attachments(tmp_path: Path) -> None:
    captured_plans: list[str] = []
    app, pw = _build_clarify_app(tmp_path, captured_plans, MAX_UPLOAD_FILE_MB="1")

    with TestClient(app) as client:
        tok = client.post(
            "/api/v1/auth/login",
            json={"tenant_id": "tenant_a", "username": "op1", "password": pw},
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        # 1) 纯 JSON 向后兼容，且 extra 字段继续返回 422
        r1 = client.post(
            "/api/v1/tasks",
            headers=hdr,
            data={"instruction": "提交月度材料", "profile_id": "builtin_range"},
        )
        assert r1.status_code == 201, r1.text
        t1 = r1.json()["task"]["task_id"]
        assert r1.json()["task"]["status"] == "NEEDS_CLARIFICATION"

        bad_json = client.post(
            f"/api/v1/tasks/{t1}/clarify",
            headers=hdr,
            json={"answers": "补充", "extra_field": "forbid"},
        )
        assert bad_json.status_code == 422

        ok_json = client.post(
            f"/api/v1/tasks/{t1}/clarify",
            headers=hdr,
            json={"answers": {"联系人": "张三"}},
        )
        assert ok_json.status_code == 200, ok_json.text
        assert ok_json.json()["task"]["status"] == "COMPLETED"

        # 2) multipart/form-data 校验失败不破坏挂起态与活会话，且不残留临时目录
        r2 = client.post(
            "/api/v1/tasks",
            headers=hdr,
            data={"instruction": "核验补传附件", "profile_id": "builtin_range"},
        )
        assert r2.status_code == 201
        t2 = r2.json()["task"]["task_id"]
        upload_tenant_dir = Path(app.state.backend_ctx.settings.upload_dir) / "tenant_a"

        # 空说明且空文件 / 空 dict / 全空白 dict -> 均返回 422 且不误杀挂起任务与活会话
        for bad_json_answers in [{}, {"请补充说明或上传附件": "   "}, "   "]:
            bad_res = client.post(
                f"/api/v1/tasks/{t2}/clarify",
                headers=hdr,
                json={"answers": bad_json_answers},
            )
            assert bad_res.status_code == 422
            assert app.state.backend_ctx.state_store.get_task_for_tenant(t2, tenant_id="tenant_a").status == "NEEDS_CLARIFICATION"
            live_sess = app.state.backend_ctx.task_manager.get_session(t2)
            assert live_sess is not None and live_sess.is_alive() is True

        for empty_mp_answers in ["   ", json.dumps({"请补充说明或上传附件": "  "}, ensure_ascii=False)]:
            empty_mp = client.post(
                f"/api/v1/tasks/{t2}/clarify",
                headers=hdr,
                data={"answers": empty_mp_answers},
            )
            assert empty_mp.status_code == 422
            assert app.state.backend_ctx.state_store.get_task_for_tenant(t2, tenant_id="tenant_a").status == "NEEDS_CLARIFICATION"
            live_sess = app.state.backend_ctx.task_manager.get_session(t2)
            assert live_sess is not None and live_sess.is_alive() is True

        # 直接调用 submit_clarification 传入空 dict 也必须 422 防护且保持 NEEDS_CLARIFICATION + 活会话
        op_row = app.state.backend_ctx.auth_store.authenticate_user("tenant_a", "op1", pw)
        op_user = AuthenticatedUser(
            user_id=op_row.user_id,
            username=op_row.username,
            tenant_id=op_row.tenant_id,
            role="USER",
            display_name=op_row.display_name,
            jti="jti_w18_direct",
        )
        with pytest.raises(TaskConflictError) as exc_info:
            assert client.portal is not None
            client.portal.call(
                lambda: app.state.backend_ctx.task_manager.submit_clarification(
                    user=op_user,
                    task_id=t2,
                    answers={"请补充说明或上传附件": "   "},
                )
            )
        assert exc_info.value.status_code == 422
        assert app.state.backend_ctx.state_store.get_task_for_tenant(t2, tenant_id="tenant_a").status == "NEEDS_CLARIFICATION"
        live_sess = app.state.backend_ctx.task_manager.get_session(t2)
        assert live_sess is not None and live_sess.is_alive() is True

        # 禁用扩展名 -> 400 且无残留目录
        before_dirs = set(upload_tenant_dir.iterdir()) if upload_tenant_dir.exists() else set()
        bad_ext = client.post(
            f"/api/v1/tasks/{t2}/clarify",
            headers=hdr,
            data={"answers": "补充说明"},
            files=[("files", ("malware.exe", b"MZ...", "application/octet-stream"))],
        )
        assert bad_ext.status_code == 400
        after_bad_ext = set(upload_tenant_dir.iterdir()) if upload_tenant_dir.exists() else set()
        assert after_bad_ext == before_dirs

        # 超大文件 (> 1MB) -> 413 且无残留目录
        oversize = client.post(
            f"/api/v1/tasks/{t2}/clarify",
            headers=hdr,
            data={"answers": "超大附件"},
            files=[("files", ("big.txt", b"x" * (1024 * 1024 + 128), "text/plain"))],
        )
        assert oversize.status_code == 413
        after_oversize = set(upload_tenant_dir.iterdir()) if upload_tenant_dir.exists() else set()
        assert after_oversize == before_dirs

        # 损坏的 xlsx (AttachmentParseError) -> 400、任务保持 NEEDS_CLARIFICATION、会话仍存活且无残留目录
        corrupt_xlsx = client.post(
            f"/api/v1/tasks/{t2}/clarify",
            headers=hdr,
            data={"answers": "损坏表格"},
            files=[("files", ("broken.xlsx", b"not-a-zip", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"))],
        )
        assert corrupt_xlsx.status_code == 400
        after_corrupt = set(upload_tenant_dir.iterdir()) if upload_tenant_dir.exists() else set()
        assert after_corrupt == before_dirs
        assert app.state.backend_ctx.state_store.get_task_for_tenant(t2, tenant_id="tenant_a").status == "NEEDS_CLARIFICATION"

        # 3) 合法多文件（含路径穿越前缀清洗 + 仅传文件不写文字）单遍解析合并进规划输入、持久化 attachment_paths_json 并完成
        orch = app.state.backend_ctx.task_manager.orchestrator
        orig_prepare = orch._prepare_attachments
        prepare_calls = 0

        def _counting_prepare(*args: Any, **kwargs: Any) -> Any:
            nonlocal prepare_calls
            prepare_calls += 1
            return orig_prepare(*args, **kwargs)

        orch._prepare_attachments = _counting_prepare  # type: ignore[method-assign]
        xlsx_bytes = _make_xlsx_bytes([("数据库压测服务", 1, "880.50")])
        try:
            ok_mp = client.post(
                f"/api/v1/tasks/{t2}/clarify",
                headers=hdr,
                data={"answers": ""},
                files=[
                    ("files", ("../../evil_note.txt", "补传合同补充条款：总价 880.50".encode("utf-8"), "text/plain")),
                    (
                        "files",
                        (
                            "quote.xlsx",
                            xlsx_bytes,
                            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        ),
                    ),
                ],
            )
        finally:
            orch._prepare_attachments = orig_prepare  # type: ignore[method-assign]
        assert ok_mp.status_code == 200, ok_mp.text
        assert ok_mp.json()["task"]["status"] == "COMPLETED"
        assert prepare_calls == 1
        clr_dirs = sorted(p for p in upload_tenant_dir.iterdir() if p.is_dir() and p.name.startswith("upl_clr_"))
        assert len(clr_dirs) == 1
        saved_names = sorted(p.name for p in clr_dirs[0].iterdir())
        assert "evil_note.txt" in saved_names
        assert "quote.xlsx" in saved_names
        persisted_paths = json.loads(
            app.state.backend_ctx.state_store.get_task_for_tenant(t2, tenant_id="tenant_a").attachment_paths_json
        )
        assert any("evil_note.txt" in p for p in persisted_paths)
        assert any("quote.xlsx" in p for p in persisted_paths)
        assert "已补充上传附件" in captured_plans[-1]
        assert "evil_note.txt" in captured_plans[-1]
        assert "quote.xlsx" in captured_plans[-1]
        assert "880.50" in captured_plans[-1]
