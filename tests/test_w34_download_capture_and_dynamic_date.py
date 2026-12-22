# -*- coding: utf-8 -*-
"""W34 · 浏览器文件下载捕获落盘、预设目录、当前日期注入、动态日期宏与防熔断测试。"""
from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import secrets
from types import SimpleNamespace
import zipfile

from fastapi.testclient import TestClient
import pytest

from backend.app import create_backend_app
from core.action_executor import ActionExecutor
from core.browser_pool import (
    BrowserSession,
    resolve_task_download_dir,
    validate_download_subdir,
)
from core.domain_allowlist import AllowlistProfile, DomainAllowlistGuard, HostRule
from core.executor_models import BrowserAction
from core.hybrid_replay import HybridReplayRunner, resolve_dynamic_date_macros
from core.llm_gateway import LLMGateway
from core.perception_models import AXNode, AXSnapshot, BoundingBox
from core.script_models import (
    DistilledScriptVersion,
    DistilledStep,
    ScriptDiffSummary,
    SemanticLocator,
    compute_script_content_sha256,
)
from core.script_store import DistilledScriptStore
from core.settings import AppSettings
from core.task_planner import (
    AgentOrchestrator,
    TaskPlanner,
    format_date_context_prompt,
    get_beijing_date_context,
)


class _FakeDownload:
    def __init__(self, *, suggested_filename: str, content: bytes, url: str = "http://127.0.0.1:9000/export") -> None:
        self.suggested_filename = suggested_filename
        self._content = content
        self.url = url
        self.cancelled = False

    async def save_as(self, path: str) -> None:
        await asyncio.sleep(0.01)
        Path(path).write_bytes(self._content)

    async def cancel(self) -> None:
        self.cancelled = True


class _FakeEventEmitter:
    def __init__(self) -> None:
        self._handlers: dict[str, list] = {}

    def on(self, event: str, handler) -> None:
        self._handlers.setdefault(event, []).append(handler)

    def remove_listener(self, event: str, handler) -> None:
        if event in self._handlers:
            self._handlers[event] = [h for h in self._handlers[event] if h is not handler]

    def emit(self, event: str, payload) -> None:
        for h in list(self._handlers.get(event, ())):
            h(payload)


class _FakePage(_FakeEventEmitter):
    def __init__(self, url: str = "http://127.0.0.1:9000/portal") -> None:
        super().__init__()
        self.url = url
        self.closed = False

    def is_closed(self) -> bool:
        return self.closed


class _FakeContext(_FakeEventEmitter):
    def __init__(self, pages: list[_FakePage]) -> None:
        super().__init__()
        self.pages = pages

    async def close(self) -> None:
        for p in self.pages:
            p.closed = True


def _make_settings(tmp_path: Path) -> AppSettings:
    data_dir = tmp_path / "data"
    return AppSettings(
        backend_db_path=str(data_dir / "backend.db"),
        audit_db_path=str(data_dir / "audit.db"),
        vault_db_path=str(data_dir / "vault.db"),
        scripts_db_path=str(data_dir / "scripts.db"),
        audit_frames_dir=str(data_dir / "audit_frames"),
        upload_dir=str(data_dir / "uploads"),
        distilled_scripts_dir=str(data_dir / "distilled_scripts"),
        login_captcha_required=False,
        login_agreement_required=False,
    )


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _seed_users(app) -> dict[str, tuple[str, str]]:
    ctx = app.state.backend_ctx
    creds: dict[str, tuple[str, str]] = {}
    for key, tenant, uname, role in (
        ("a_user", "tenant_a", "alice", "USER"),
        ("a_other", "tenant_a", "bob", "USER"),
        ("a_admin", "tenant_a", "admin_a", "ADMIN"),
        ("b_admin", "tenant_b", "admin_b", "ADMIN"),
    ):
        pw = f"Pw_{secrets.token_hex(6)}!"
        ctx.auth_store.ensure_tenant(tenant, name=tenant)
        ctx.auth_store.create_user(
            user_id=f"u_{uname}",
            tenant_id=tenant,
            username=uname,
            password=pw,
            role=role,
        )
        creds[key] = (uname, pw)
    return creds


def test_w34_01_download_subdir_validation_and_traversal_blocking(tmp_path: Path) -> None:
    """合法相对路径段放行；.. / 绝对路径 / 盘符 / 反斜杠 / 空段 / 符号链接逃逸全部拦截。"""
    assert validate_download_subdir("") == ""
    assert validate_download_subdir("  eeka_weekly/2026-12  ") == "eeka_weekly/2026-12"
    assert validate_download_subdir("周报/2026-12") == "周报/2026-12"

    for bad in (
        "../escape",
        "a/../b",
        "a/..",
        "/etc/passwd",
        "eeka_weekly/",
        "a//b",
        "C:/Windows/System32",
        "a\\b",
        ".hidden",
        "dir/.secret",
        "a/b/c/d/e/f/g",
        "x\x00y",
    ):
        with pytest.raises(ValueError):
            validate_download_subdir(bad)

    dl_root = tmp_path / "data" / "downloads"
    resolved, rel = resolve_task_download_dir(
        dl_root,
        tenant_id="tenant_a",
        task_id="task_123",
        download_subdir="eeka_weekly/2026-12",
    )
    assert rel == "downloads/tenant_a/eeka_weekly/2026-12"
    assert resolved == (dl_root / "tenant_a" / "eeka_weekly" / "2026-12").resolve()

    default_dir, default_rel = resolve_task_download_dir(
        dl_root,
        tenant_id="tenant_a",
        task_id="task_123",
        download_subdir="",
    )
    assert default_rel == "downloads/tenant_a/task_123"
    assert default_dir == (dl_root / "tenant_a" / "task_123").resolve()


def _make_test_guard() -> DomainAllowlistGuard:
    return DomainAllowlistGuard(
        profiles=(
            AllowlistProfile(
                profile_id="builtin_range",
                name="测试靶场",
                track="automated_range",
                enabled=True,
                authorization_id="auth_test_w34",
                valid_until=datetime(2099, 12, 31, tzinfo=UTC),
                allowed_hosts=(HostRule(pattern="127.0.0.1", ports=(9000,)),),
            ),
        )
    )


def test_w34_02_session_download_capture_popup_dedup_and_manifest(tmp_path: Path) -> None:
    """主页面 + context.on('page') 新弹窗页面均捕获下载、同名 _1 防覆盖并原子更新 manifest.json。"""
    guard = _make_test_guard()
    main_page = _FakePage("http://127.0.0.1:9000/portal")
    ctx = _FakeContext([main_page])
    sess = BrowserSession(
        session_id="bs_test",
        task_id="task_dl_1",
        profile_id="builtin_range",
        context=ctx,
        page=main_page,
        allowlist_guard=guard,
        clock=lambda: 0.0,
    )
    captured_cb: list[str] = []

    async def _run() -> None:
        dl_root = tmp_path / "data" / "downloads"
        target_dir = sess.configure_downloads(
            downloads_root=dl_root,
            tenant_id="tenant_a",
            download_subdir="eeka_weekly/2026-12",
            on_download_captured=lambda r: captured_cb.append(r.filename),
        )
        # 主页面触发下载
        content_1 = b"xlsx-week1-content"
        main_page.emit("download", _FakeDownload(suggested_filename="周报.xlsx", content=content_1))
        await sess.wait_for_downloads(timeout_sec=5.0)

        # 模拟帆软 BI 点击导出弹出新页签并触发同名下载
        popup_page = _FakePage("http://127.0.0.1:9000/bi/popup")
        ctx.pages.append(popup_page)
        ctx.emit("page", popup_page)
        content_2 = b"xlsx-week1-popup-content"
        popup_page.emit("download", _FakeDownload(suggested_filename="周报.xlsx", content=content_2))
        await sess.wait_for_downloads(timeout_sec=5.0)

        # 不在白名单域名的下载必须被物理阻断
        bad_dl = _FakeDownload(
            suggested_filename="evil.exe",
            content=b"bad",
            url="https://evil.example.invalid/malware.exe",
        )
        popup_page.emit("download", bad_dl)
        await sess.wait_for_downloads(timeout_sec=5.0)
        assert bad_dl.cancelled is True

        assert len(sess.downloaded_files) == 2
        assert captured_cb == ["周报.xlsx", "周报_1.xlsx"]
        f1, f2 = sess.downloaded_files
        assert (target_dir / "周报.xlsx").read_bytes() == content_1
        assert (target_dir / "周报_1.xlsx").read_bytes() == content_2
        assert f1.sha256 == hashlib.sha256(content_1).hexdigest()
        assert f2.size_bytes == len(content_2)
        assert f1.rel_path == "tenant_a/eeka_weekly/2026-12/周报.xlsx"
        assert f2.rel_path == "tenant_a/eeka_weekly/2026-12/周报_1.xlsx"

        manifest_path = target_dir / "manifest.json"
        assert manifest_path.is_file()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["tenant_id"] == "tenant_a"
        assert manifest["download_dir"] == "downloads/tenant_a/eeka_weekly/2026-12"
        assert [item["filename"] for item in manifest["files"]] == ["周报.xlsx", "周报_1.xlsx"]

    asyncio.run(_run())


def test_w34_03_action_executor_waits_for_export_download(tmp_path: Path) -> None:
    """点击「导出 Excel」按钮后短暂等待异步下载完成，并将新文件写入 ExecutionResult.downloaded_files。"""
    guard = _make_test_guard()
    page = _FakePage("http://127.0.0.1:9000/portal")
    ctx = _FakeContext([page])
    sess = BrowserSession(
        session_id="bs_exec",
        task_id="task_exec_dl",
        profile_id="builtin_range",
        context=ctx,
        page=page,
        allowlist_guard=guard,
        clock=lambda: 0.0,
    )
    snap = AXSnapshot(
        url="http://127.0.0.1:9000/portal",
        title="BI 报表中心",
        viewport_width=1280,
        viewport_height=800,
        dom_hash="h_init",
        nodes=(
            AXNode(
                element_id=7,
                role="button",
                name="导出 Excel",
                tag_name="button",
                bbox=BoundingBox(10, 10, 100, 32),
            ),
        ),
        compact_text='[7] button "导出 Excel"',
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=1,
    )

    class _FakeExtractor:
        async def extract(self, _page, **_kwargs):
            return snap

    from core.safety_gate import SafetyPolicyStore

    class _FakeGate:
        policy = SafetyPolicyStore()

        async def detect_human_takeover(self, *_args, **_kwargs):
            return False, (), ""

        async def classify_action(self, *_args, **_kwargs):
            return SimpleNamespace(
                level="L2",
                requires_approval=False,
                requires_takeover=False,
                matched_rules=("verified_reversible_ui_click_l2",),
                target_element_id=7,
                target_label="导出 Excel",
                phase="BUSINESS",
                reason="export",
            )

        async def _inspect_click_dom(self, *_args, **_kwargs):
            return {}

        def check_post_action_violation(self, *_args, **_kwargs):
            return None

    executor = ActionExecutor(
        axtree_extractor=_FakeExtractor(),  # type: ignore[arg-type]
        safety_gate=_FakeGate(),  # type: ignore[arg-type]
        approval_authority=SimpleNamespace(),  # type: ignore[arg-type]
    )

    async def _fake_perform(session, *_args, **_kwargs):
        # 模拟点击后 0.12s 才触发下载事件
        async def _delayed():
            await asyncio.sleep(0.12)
            page.emit("download", _FakeDownload(suggested_filename="销售明细.csv", content=b"a,b\n1,2\n"))

        asyncio.create_task(_delayed())
        return None, ()

    executor._perform_playwright_action = _fake_perform  # type: ignore[method-assign]

    async def _run() -> None:
        sess.configure_downloads(
            downloads_root=tmp_path / "data" / "downloads",
            tenant_id="tenant_a",
            download_subdir="sales/2026-12",
        )
        res = await executor.execute_action(
            sess,
            BrowserAction(action="click", target_id=7, reason="导出报表"),
            snapshot_before=snap,
        )
        assert res.status == "SUCCESS"
        assert len(res.downloaded_files) == 1
        assert res.downloaded_files[0].filename == "销售明细.csv"
        assert res.downloaded_files[0].size_bytes == len(b"a,b\n1,2\n")

    asyncio.run(_run())


def test_w34_04_beijing_date_prompt_and_dynamic_date_macros(tmp_path: Path) -> None:
    """Prompt 顶部注入当前北京时间日期上下文与防重复导出规则；回放正确解析 {{date.*}} 宏。"""
    tz_bj = timezone(timedelta(hours=8))
    # 2026-03-01 00:30 北京时间（UTC 仍是 2026-02-28 16:30，验证必须按北京时间计算）
    sample_utc = datetime(2026, 2, 28, 16, 30, 0, tzinfo=UTC)
    d = get_beijing_date_context(sample_utc)
    assert d["today"] == "2026-03-01"
    assert d["yesterday"] == "2026-02-28"
    assert d["month_start"] == "2026-03-01"
    assert d["prev_month_start"] == "2026-02-01"
    assert d["prev_month_end"] == "2026-02-28"

    # 闰年校验：2024-03-10 -> 上月止于 2024-02-29
    leap = get_beijing_date_context(datetime(2024, 3, 10, 9, 0, 0, tzinfo=tz_bj))
    assert leap["prev_month_start"] == "2024-02-01"
    assert leap["prev_month_end"] == "2024-02-29"

    # 跨年校验：2027-01-05 -> 上月 2026-12-01 ~ 2026-12-31
    new_year = get_beijing_date_context(datetime(2027, 1, 5, 9, 0, 0, tzinfo=tz_bj))
    assert new_year["prev_month_start"] == "2026-12-01"
    assert new_year["prev_month_end"] == "2026-12-31"

    prompt_text = format_date_context_prompt(sample_utc)
    assert "2026-03-01" in prompt_text
    assert "2026-02-28" in prompt_text
    assert "2024" in prompt_text

    settings = _make_settings(tmp_path)
    gw = LLMGateway(settings=settings, transport=lambda *a, **k: {"content": "{}"})
    planner = TaskPlanner(gw)
    plan_msgs, _, _ = planner._build_planning_messages("导出本月最新周报", now_local=sample_utc)
    assert "2026-03-01" in plan_msgs[0]["content"]
    assert "已成功捕获并保存下载文件" in plan_msgs[0]["content"]
    assert '"date_context"' in plan_msgs[1]["content"]

    orch = AgentOrchestrator(
        llm_gateway=gw,
        action_executor=SimpleNamespace(vault=None, som_renderer=None),  # type: ignore[arg-type]
    )
    from core.planner_models import AgentRunState

    st = AgentRunState(
        task_id="t_prompt",
        status="RUNNING",
        tier="balanced",
        instruction="导出当月报表",
        credential_id=None,
        attachment_paths=(),
        attachments=(),
        plan=None,
        expected_fields=(),
        receipt_summary={"downloaded_files": [{"filename": "周报.xlsx", "size_bytes": 128}]},
    )
    snap = AXSnapshot(
        url="http://127.0.0.1:9000/bi",
        title="BI",
        viewport_width=1280,
        viewport_height=800,
        dom_hash="h1",
        nodes=(),
        compact_text="",
        semantic_vacuum_ids=(),
        has_canvas=False,
        has_captcha_challenge=False,
        captcha_element_ids=(),
        frame_count=1,
        cdp_node_count=0,
    )
    step_msgs = orch._build_step_messages(st, snap, "BUSINESS", None, None, now_local=sample_utc)
    assert "2026-03-01" in step_msgs[0]["content"]
    assert "已成功捕获并保存下载文件" in step_msgs[0]["content"]
    assert "严禁重复点击导出" in step_msgs[0]["content"]
    assert "周报.xlsx" in step_msgs[1]["content"]

    # 动态日期宏确定性解析
    resolved = resolve_dynamic_date_macros(
        "start={{date.month_start}}&end={{date.yesterday}}&today={{date.today}}"
        "&prev={{date.prev_month_start}}..{{date.prev_month_end}}",
        now=sample_utc,
    )
    assert resolved == "start=2026-03-01&end=2026-02-28&today=2026-03-01&prev=2026-02-01..2026-02-28"

    # HybridReplayRunner 物化校验
    script_store = DistilledScriptStore(settings=settings)
    steps = (
        DistilledStep(
            step_index=1,
            action="fill",
            locator=SemanticLocator(role="textbox", accessible_name="开始日期"),
            action_value_template="{{date.month_start}}",
        ),
        DistilledStep(
            step_index=2,
            action="fill",
            locator=SemanticLocator(role="textbox", accessible_name="结束日期"),
            action_value_template="{{date.yesterday}}",
        ),
    )
    sha = compute_script_content_sha256(
        profile_id="builtin_range",
        required_params=(),
        amount_columns=(),
        quantity_columns=(),
        allow_business_vault_fields=False,
        steps=steps,
        expected_field_templates=(),
    )
    ver = DistilledScriptVersion(
        script_id="sc_date_macro",
        tenant_id="tenant_a",
        name="跨月报表",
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
        steps=steps,
        expected_field_templates=(),
        diff_summary=ScriptDiffSummary(parent_version=None),
        content_sha256=sha,
        created_at_iso=datetime.now(UTC).isoformat(),
        updated_at_iso=datetime.now(UTC).isoformat(),
    )
    saved = script_store.save_draft(ver)
    pub_res = script_store.apply_publish_transition("tenant_a", "sc_date_macro", saved.version)
    pub = pub_res[0] if isinstance(pub_res, tuple) else pub_res

    runner = HybridReplayRunner(
        action_executor=SimpleNamespace(vault=None),  # type: ignore[arg-type]
        orchestrator=orch,
        script_store=script_store,
    )
    planned, _, _, block, fallback, msg, _ = runner._prepare_and_validate_script(
        pub,
        tenant_id="tenant_a",
        profile_id="builtin_range",
        credential_id=None,
        attachment_paths=(),
        script_params={},
        extra_expected_fields=(),
        now_local=sample_utc,
    )
    assert block is None and fallback is None, msg
    assert planned is not None
    assert planned[0].value == "2026-03-01"
    assert planned[1].value == "2026-02-28"
    script_store.close()


def test_w34_05_download_apis_isolation_zip_and_unlimited_budget(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST 校验 download_subdir 422、unlimited_budget 受租户硬上限约束；3 个下载接口严格隔离并支持单文件与 ZIP。"""
    monkeypatch.setenv("VAULT_MASTER_KEY", secrets.token_hex(32))
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_hex(32))
    monkeypatch.setenv("APPROVAL_HMAC_SECRET", secrets.token_hex(32))

    app = create_backend_app(settings=_make_settings(tmp_path))
    creds = _seed_users(app)
    ctx = app.state.backend_ctx

    with TestClient(app) as client:
        tok_alice = _login(client, "tenant_a", *creds["a_user"])
        tok_bob = _login(client, "tenant_a", *creds["a_other"])
        tok_admin_a = _login(client, "tenant_a", *creds["a_admin"])
        tok_admin_b = _login(client, "tenant_b", *creds["b_admin"])

        # 1) 非法 download_subdir 返回 HTTP 422
        for bad_sub in ("../hack", "/abs/path", "C:/temp", "a\\b"):
            bad_resp = client.post(
                "/api/v1/tasks",
                headers={"Authorization": f"Bearer {tok_alice}"},
                data={
                    "instruction": "导出报表",
                    "profile_id": "builtin_range",
                    "download_subdir": bad_sub,
                    "wait_for_initial_pause": "false",
                },
            )
            assert bad_resp.status_code == 422, f"{bad_sub}: {bad_resp.status_code} {bad_resp.text}"

        # 2) unlimited_budget 权限与租户硬上限校验
        ctx.auth_store.upsert_tenant_model_config(
            tenant_id="tenant_a",
            enabled=True,
            default_max_steps=12,
            default_max_vision_calls=3,
        )
        # USER 即使传 unlimited_budget=True，仍受租户正数硬上限 12 / 3 约束
        ov_user = ctx.task_manager._apply_unlimited_budget_overrides(
            tenant_id="tenant_a",
            user_role="USER",
            base_budget_ov={"default_max_steps": 12, "default_max_vision_calls": 3},
        )
        assert ov_user["default_max_steps"] == 12
        assert ov_user["default_max_vision_calls"] == 3
        # ADMIN 可跳过步数/看图上限置 0
        ov_admin = ctx.task_manager._apply_unlimited_budget_overrides(
            tenant_id="tenant_a",
            user_role="ADMIN",
            base_budget_ov={"default_max_steps": 12, "default_max_vision_calls": 3},
        )
        assert ov_admin["default_max_steps"] == 0
        assert ov_admin["default_max_vision_calls"] == 0
        # 租户未设上限（0 / None）时 USER 也可置 0 防长任务熔断
        ctx.auth_store.upsert_tenant_model_config(
            tenant_id="tenant_a",
            enabled=True,
            default_max_steps=0,
            default_max_vision_calls=0,
        )
        ov_user_free = ctx.task_manager._apply_unlimited_budget_overrides(
            tenant_id="tenant_a",
            user_role="USER",
            base_budget_ov={},
        )
        assert ov_user_free["default_max_steps"] == 0
        assert ov_user_free["default_max_vision_calls"] == 0

        # 3) 模拟任务落盘两份文件（含中文文件名）验证 3 个下载接口 + 租户/归属隔离
        task_row = ctx.state_store.create_task(
            task_id="task_dl_api",
            tenant_id="tenant_a",
            initiator_id="u_alice",
            initiator_role="USER",
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="导出周报",
        )
        dl_dir = ctx.task_manager.downloads_root() / "tenant_a" / "eeka_weekly" / "2026-12"
        dl_dir.mkdir(parents=True, exist_ok=True)
        content_a = b"PK-excel-bytes-1"
        content_b = b"col1,col2\n10,20\n"
        (dl_dir / "销售周报.xlsx").write_bytes(content_a)
        (dl_dir / "门店明细.csv").write_bytes(content_b)
        files_meta = [
            {
                "file_id": "dl_001",
                "filename": "销售周报.xlsx",
                "rel_path": "tenant_a/eeka_weekly/2026-12/销售周报.xlsx",
                "size_bytes": len(content_a),
                "sha256": hashlib.sha256(content_a).hexdigest(),
                "source_url": "http://127.0.0.1:9000/export/1",
                "captured_at_iso": datetime.now(UTC).isoformat(),
            },
            {
                "file_id": "dl_002",
                "filename": "门店明细.csv",
                "rel_path": "tenant_a/eeka_weekly/2026-12/门店明细.csv",
                "size_bytes": len(content_b),
                "sha256": hashlib.sha256(content_b).hexdigest(),
                "source_url": "http://127.0.0.1:9000/export/2",
                "captured_at_iso": datetime.now(UTC).isoformat(),
            },
        ]
        ctx.state_store.update_task(
            task_row.task_id,
            status="COMPLETED",
            receipt_summary={
                "download_dir": "downloads/tenant_a/eeka_weekly/2026-12",
                "downloaded_files": files_meta,
            },
        )

        # 本人列表查询
        list_resp = client.get(
            f"/api/v1/tasks/{task_row.task_id}/downloads",
            headers={"Authorization": f"Bearer {tok_alice}"},
        )
        assert list_resp.status_code == 200, list_resp.text
        list_body = list_resp.json()
        assert list_body["download_dir"] == "downloads/tenant_a/eeka_weekly/2026-12"
        assert [f["file_id"] for f in list_body["files"]] == ["dl_001", "dl_002"]

        # 单文件下载（带 Content-Disposition attachment 与 UTF-8 文件名）
        single_resp = client.get(
            f"/api/v1/tasks/{task_row.task_id}/downloads/dl_001",
            headers={"Authorization": f"Bearer {tok_alice}"},
        )
        assert single_resp.status_code == 200
        assert single_resp.content == content_a
        assert "attachment;" in single_resp.headers.get("content-disposition", "")
        assert "filename*=" in single_resp.headers.get("content-disposition", "")

        # ZIP 打包下载（含两份文件与 manifest.json）
        zip_resp = client.get(
            f"/api/v1/tasks/{task_row.task_id}/downloads/archive.zip",
            headers={"Authorization": f"Bearer {tok_alice}"},
        )
        assert zip_resp.status_code == 200
        assert "application/zip" in zip_resp.headers.get("content-type", "")
        with zipfile.ZipFile(io.BytesIO(zip_resp.content), "r") as zf:
            names = set(zf.namelist())
            assert names == {"销售周报.xlsx", "门店明细.csv", "manifest.json"}
            assert zf.read("销售周报.xlsx") == content_a
            assert zf.read("门店明细.csv") == content_b
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            assert len(manifest["files"]) == 2

        # 同租户 ADMIN 可读
        assert (
            client.get(
                f"/api/v1/tasks/{task_row.task_id}/downloads",
                headers={"Authorization": f"Bearer {tok_admin_a}"},
            ).status_code
            == 200
        )
        # 同租户非归属 USER 严格 403
        for path_suffix in ("", "/dl_001", "/archive.zip"):
            assert (
                client.get(
                    f"/api/v1/tasks/{task_row.task_id}/downloads{path_suffix}",
                    headers={"Authorization": f"Bearer {tok_bob}"},
                ).status_code
                == 403
            )
        # 跨租户 ADMIN 严格 403
        for path_suffix in ("", "/dl_001", "/archive.zip"):
            assert (
                client.get(
                    f"/api/v1/tasks/{task_row.task_id}/downloads{path_suffix}",
                    headers={"Authorization": f"Bearer {tok_admin_b}"},
                ).status_code
                == 403
            )
