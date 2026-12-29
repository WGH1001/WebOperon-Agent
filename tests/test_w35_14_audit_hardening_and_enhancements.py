# -*- coding: utf-8 -*-
"""W35.14 · 安全与稳定性收口（P0/P1/P2）及批量直采方案 B 增强专项回归测试。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import secrets
import time
from types import SimpleNamespace
from typing import Any
import zipfile

from fastapi.testclient import TestClient
import httpx
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.bulk_collector import BulkJob, _default_target_month
from core.browser_pool import AsyncBrowserPool, _PlaywrightDriver
from core.credential_vault import CredentialVault
import core.direct_collector as dc
from core.direct_collector import (
    AREA_CODE_TO_REGION_NAME,
    BEIJING_TZ,
    REPORT_CATALOG,
    build_manifest,
    build_output_filename,
    fetch_ec_report_http,
    new_item_state,
    resolve_batch_dir,
    resolve_collection_period,
    resolve_region_name,
    run_collect_batch,
    write_manifest_atomic,
)
from core.domain_allowlist import DomainAllowlistGuard, DomainNotAllowedError
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings


def _xlsx_bytes(rows: int = 3) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            "</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            "</Relationships>",
        )
        row_xml = "".join(
            f'<row r="{i + 1}"><c r="A{i + 1}"><v>{i + 1}</v></c></row>' for i in range(rows)
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f"<sheetData>{row_xml}</sheetData></worksheet>",
        )
    return buf.getvalue()


def _settings(tmp_path: Path, **overrides: Any) -> AppSettings:
    env = {
        "MODEL_ENV": "demo",
        "BACKEND_DB_PATH": str(tmp_path / "backend" / "backend.db"),
        "VAULT_DB_PATH": str(tmp_path / "vault" / "vault.db"),
        "AUDIT_DB_PATH": str(tmp_path / "audit" / "audit.db"),
        "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
        "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
        "UPLOAD_DIR": str(tmp_path / "data" / "uploads"),
        "SUSPENDED_TASK_MAX_HOLD_SEC": "30",
    }
    env.update({k: str(v) for k, v in overrides.items()})
    return AppSettings.from_env(env)


def _build_app(
    tmp_path: Path,
    *,
    jwt_secret: str | None = None,
    approval_hmac_secret: str | None = None,
    vault_master_key: str | None = None,
    **env_overrides: Any,
) -> Any:
    return create_backend_app(
        settings=_settings(tmp_path, **env_overrides),
        jwt_secret=jwt_secret or AuthStore.generate_jwt_secret(),
        approval_hmac_secret=approval_hmac_secret or ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=vault_master_key or CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )


def _seed_tenant(ctx: Any, tenant_id: str = "tenant_a") -> dict[str, tuple[Any, str]]:
    ctx.auth_store.ensure_tenant(tenant_id, name=f"租户-{tenant_id}")
    out: dict[str, tuple[Any, str]] = {}
    for uname, role in (("adm", "ADMIN"), ("usr", "USER")):
        pw = f"W3514-{uname}-{secrets.token_hex(4)}Aa1!"
        user = ctx.auth_store.create_user(tenant_id=tenant_id, username=uname, password=pw, role=role)
        out[uname] = (user, pw)
    return out


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _create_credential(client: TestClient, adm_hdr: dict[str, str], adm_pw: str, cid: str) -> None:
    r = client.post(
        "/api/v1/tenant/vault/credentials",
        json={
            "current_password": adm_pw,
            "credential_id": cid,
            "display_name": f"账号-{cid}",
            "allowlist_profile_id": "builtin_range",
            "login_url_pattern": "/",
            "username": f"u_{cid}",
            "password": f"Pw_{cid}_Secret123!",
            "allowed_roles": ["USER", "ADMIN"],
            "valid_days": 60,
        },
        headers=adm_hdr,
    )
    assert r.status_code == 201, r.text


def _wait_terminal(client: TestClient, job_id: str, hdr: dict[str, str], timeout_sec: float = 5.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        r = client.get(f"/api/v1/bulk-collect/jobs/{job_id}", headers=hdr)
        assert r.status_code == 200, r.text
        last = r.json()
        if last["status"] in ("completed", "partial_failed", "failed", "cancelled"):
            return last
        time.sleep(0.02)
    raise AssertionError(f"等待作业 {job_id} 终态超时: {last}")


def test_w35_14_01_browser_pool_cancel_reconnect_and_release_timeout(tmp_path: Path) -> None:
    """P0.1 · 浏览器池 acquire 取消必释信号量、driver 断连自动重建、new_context 异常关 context、release 超时不卡死。"""
    guard = DomainAllowlistGuard(Path("config/domain_allowlist.yaml"))
    cfg = _settings(tmp_path, BROWSER_POOL_MAX_SESSIONS="1")

    async def _run() -> None:
        # 1. acquire 在 new_context 中途被 CancelledError 中断时，信号量必须释放归还
        entered = asyncio.Event()

        class _CancelDriver:
            async def start(self) -> None:
                return None

            async def new_context(self, _pid: str, _g: Any) -> tuple[Any, Any]:
                entered.set()
                await asyncio.sleep(10.0)
                return None, None  # pragma: no cover

            async def close(self) -> None:
                return None

        pool = AsyncBrowserPool(cfg, guard, driver_factory=lambda _s: _CancelDriver())
        await pool.start()
        try:
            t = asyncio.create_task(pool.acquire("task_cancel", "builtin_range"))
            await entered.wait()
            t.cancel()
            with pytest.raises(asyncio.CancelledError):
                await t
            assert pool._sem._value == 1  # 信号量无泄漏
        finally:
            await pool.close()

        # 2. _PlaywrightDriver.new_context 在断连时自动重建，且 route()/new_page() 异常时兜底关闭 context
        closed_contexts: list[str] = []
        restarted = {"starts": 0}

        class _FailingCtx:
            def __init__(self, tag: str, fail_on_page: bool = False) -> None:
                self.tag = tag
                self.fail_on_page = fail_on_page

            async def route(self, _pat: str, _cb: Any) -> None:
                if not self.fail_on_page:
                    raise RuntimeError("route exploded")

            async def new_page(self) -> Any:
                if self.fail_on_page:
                    raise asyncio.CancelledError()
                return SimpleNamespace(url="about:blank", is_closed=lambda: False)

            async def close(self) -> None:
                closed_contexts.append(self.tag)

        class _FakeBrowser:
            def __init__(self, connected: bool, ctx: Any) -> None:
                self._connected = connected
                self._ctx = ctx

            def is_connected(self) -> bool:
                return self._connected

            async def new_context(self, **_kw: Any) -> Any:
                return self._ctx

            async def close(self) -> None:
                return None

        driver = _PlaywrightDriver(cfg)
        good_ctx = SimpleNamespace(
            route=lambda *_a, **_k: asyncio.sleep(0),
            new_page=lambda: asyncio.sleep(0, result=SimpleNamespace(url="about:blank", is_closed=lambda: False)),
            close=lambda: asyncio.sleep(0),
        )

        async def _fake_start() -> None:
            restarted["starts"] += 1
            driver._browser = _FakeBrowser(True, good_ctx)

        driver.start = _fake_start  # type: ignore[method-assign]
        driver._browser = _FakeBrowser(False, good_ctx)  # 初始模拟远端断连
        ctx_out, _page_out = await driver.new_context("builtin_range", guard)
        assert ctx_out is good_ctx
        assert restarted["starts"] == 1

        # route() 抛异常 -> 兜底关闭 context
        driver._browser = _FakeBrowser(True, _FailingCtx("ctx_route_err", fail_on_page=False))
        with pytest.raises(RuntimeError, match="route exploded"):
            await driver.new_context("builtin_range", guard)
        assert "ctx_route_err" in closed_contexts

        # new_page() 遇 CancelledError -> 兜底关闭 context
        driver._browser = _FakeBrowser(True, _FailingCtx("ctx_page_cancel", fail_on_page=True))
        with pytest.raises(asyncio.CancelledError):
            await driver.new_context("builtin_range", guard)
        assert "ctx_page_cancel" in closed_contexts

        # 3. release() 遇僵死 context.close() 限时返回且必定释放 _sem
        class _HangCtx:
            async def close(self) -> None:
                await asyncio.sleep(30.0)

        class _HangDriver:
            async def start(self) -> None:
                return None

            async def new_context(self, _pid: str, _g: Any) -> tuple[Any, Any]:
                return _HangCtx(), SimpleNamespace(url="about:blank", is_closed=lambda: False)

            async def close(self) -> None:
                return None

        pool2 = AsyncBrowserPool(cfg, guard, driver_factory=lambda _s: _HangDriver())
        await pool2.start()
        sess = await pool2.acquire("t_hang", "builtin_range")
        assert pool2._sem._value == 0
        # 缩短 asyncio.wait_for 实测超时路径，避免单测等满 5s
        orig_wait_for = asyncio.wait_for

        async def _fast_wait_for(aw: Any, timeout: float | None = None) -> Any:
            return await orig_wait_for(aw, timeout=0.05 if timeout == 5.0 else timeout)

        import core.browser_pool as bp_mod

        bp_mod.asyncio.wait_for = _fast_wait_for  # type: ignore[assignment]
        try:
            await pool2.release(sess.session_id)
        finally:
            bp_mod.asyncio.wait_for = orig_wait_for  # type: ignore[assignment]
        assert pool2._sem._value == 1
        await pool2.close()

    asyncio.run(_run())


def test_w35_14_02_subdir_leaf_batch_id_and_shared_dir_delete_protection(tmp_path: Path) -> None:
    """P0.3 · resolve_batch_dir 始终以 batch_id 为末级防止同 subdir 覆写；共享目录删除受保护。"""
    cfg = _settings(tmp_path)
    dir1, rel1 = resolve_batch_dir(cfg, tenant_id="tenant_a", batch_id="bc_20261229_aaa111", subdir="eeka/2026-12")
    dir2, rel2 = resolve_batch_dir(cfg, tenant_id="tenant_a", batch_id="bc_20261229_bbb222", subdir="eeka/2026-12")
    assert rel1 == "downloads/tenant_a/eeka/2026-12/bc_20261229_aaa111"
    assert rel2 == "downloads/tenant_a/eeka/2026-12/bc_20261229_bbb222"
    assert dir1 != dir2 and dir1.is_dir() and dir2.is_dir()

    # 最多 5 级 subdir（含 batch_id 共 6 级）允许；6 级 subdir 拒绝
    dir5, rel5 = resolve_batch_dir(cfg, tenant_id="tenant_a", batch_id="bc_depth5", subdir="l1/l2/l3/l4/l5")
    assert rel5 == "downloads/tenant_a/l1/l2/l3/l4/l5/bc_depth5"
    assert dir5.is_dir()
    with pytest.raises(ValueError, match="5 层"):
        resolve_batch_dir(cfg, tenant_id="tenant_a", batch_id="bc_depth6", subdir="l1/l2/l3/l4/l5/l6")

    # 共享目录保护：两笔遗留作业若指向同一物理目录，删除其一（delete_files=true）时绝不删磁盘目录并返 warning
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    svc = ctx.bulk_collector
    users = _seed_tenant(ctx, "tenant_a")
    adm, _ = users["adm"]
    adm_hdr = _hdr(ctx.auth_store.issue_access_token(adm)[0])

    shared_dir = dir1
    (shared_dir / "keep.xlsx").write_bytes(_xlsx_bytes(3))
    for jid in ("bc_shared_1", "bc_shared_2"):
        svc._jobs[jid] = BulkJob(
            job_id=jid,
            tenant_id="tenant_a",
            owner_user_id=adm.user_id,
            actor_role="ADMIN",
            target_month="2026-12",
            area_code="QY1201",
            subdir="eeka/2026-12",
            download_dir=rel1,
            batch_dir=shared_dir,
            status="completed",
            created_at=datetime.now(timezone.utc).isoformat(),
            finished_at=datetime.now(timezone.utc).isoformat(),
            reports=[new_item_state(REPORT_CATALOG[0], "2026-12", "QY1201")],
            summary={"total": 1, "success": 1, "failed": 0, "pending": 0},
        )
    with TestClient(app) as client:
        r = client.delete("/api/v1/bulk-collect/jobs/bc_shared_1?delete_files=true", headers=adm_hdr)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["deleted"] is True
        assert body["files_deleted"] is False
        assert "共享" in (body.get("warning") or "")
        assert shared_dir.is_dir() and (shared_dir / "keep.xlsx").is_file()


def test_w35_14_03_browser_context_early_close_and_tenant_mutex_409(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P0.4 · 登录页立即关闭、POS/EC 与纯 FineReport 取票后即关 context；同租户并发 409、跨租户不互斥。"""
    xlsx = _xlsx_bytes(3)
    events: list[str] = []

    class _TrackedCtx:
        def __init__(self, tag: str) -> None:
            self.tag = tag
            self.closed = False

        async def close(self) -> None:
            self.closed = True
            events.append(f"ctx_close:{self.tag}")

    class _FakeBrowser:
        async def close(self) -> None:
            events.append("browser_close")

    class _FakePwCm:
        async def __aenter__(self) -> Any:
            return SimpleNamespace()

        async def __aexit__(self, *_a: Any) -> bool:
            return False

    monkeypatch.setattr("playwright.async_api.async_playwright", lambda: _FakePwCm())

    async def _fake_launch(_pw: Any, _s: Any) -> Any:
        return _FakeBrowser()

    async def _fake_secrets(*_a: Any, **_k: Any) -> tuple[str, str]:
        return "u1", "Pass123!"

    async def _fake_login_bi(*_a: Any, **_k: Any) -> tuple[Any, dict[str, str], str]:
        events.append("login:bi")
        return _TrackedCtx("bi"), {"fine_auth_token": "tok"}, "tok"

    async def _fake_login_pos(*_a: Any, **_k: Any) -> tuple[Any, dict[str, str]]:
        events.append("login:pos")
        return _TrackedCtx("pos"), {"ASP.NET_SessionId": "ck"}

    async def _fake_login_ec(*_a: Any, **_k: Any) -> tuple[Any, dict[str, str], str]:
        events.append("login:ec")
        return _TrackedCtx("ec"), {"ec": "1"}, "ec-tok"

    async def _fake_fr(*_a: Any, **_k: Any) -> bytes:
        events.append("http:fr")
        return xlsx

    async def _fake_pos(*_a: Any, **_k: Any) -> bytes:
        events.append("http:pos")
        return xlsx

    async def _fake_ec(*_a: Any, **_k: Any) -> tuple[bytes, str | None]:
        events.append("http:ec")
        return xlsx, None

    monkeypatch.setattr(dc, "_launch_browser", _fake_launch)
    monkeypatch.setattr(dc, "_resolve_login_secrets", _fake_secrets)
    monkeypatch.setattr(dc, "_login_bi", _fake_login_bi)
    monkeypatch.setattr(dc, "_login_pos", _fake_login_pos)
    monkeypatch.setattr(dc, "_login_ec", _fake_login_ec)
    monkeypatch.setattr(dc, "fetch_bi_finereport_http", _fake_fr)
    monkeypatch.setattr(dc, "fetch_pos_export_http", _fake_pos)
    monkeypatch.setattr(dc, "fetch_ec_report_http", _fake_ec)

    class _FakeVault:
        def get_credential_summary(self, _cid: str) -> Any:
            return SimpleNamespace(allowlist_profile_id="prof")

    class _FakeAllow:
        def assert_allowed(self, *_a: Any, **_k: Any) -> None:
            return None

    bdir = tmp_path / "downloads" / "tenant_a" / "bc_slim"
    bdir.mkdir(parents=True, exist_ok=True)
    # 仅选 FineReport + POS + EC（不含 FineBI），三系统均应在 HTTP 下载前即关闭 context
    asyncio.run(
        run_collect_batch(
            settings=_settings(tmp_path, BULK_COLLECT_SERIAL_SYSTEMS="1"),
            vault=_FakeVault(),  # type: ignore[arg-type]
            allowlist_guard=_FakeAllow(),  # type: ignore[arg-type]
            tenant_id="tenant_a",
            actor_role="ADMIN",
            job_id="bc_slim",
            target_month="2025-12",
            area_code="QY1201",
            credentials={"bi": "c_bi", "pos": "c_pos", "ec": "c_ec"},
            batch_dir=bdir,
            download_dir="downloads/tenant_a/bc_slim",
            only_report_keys=["bi_4204_current", "pos_recharge_current", "ec_moment_current"],
            login_stagger_sec=0.0,
        )
    )
    assert events.index("ctx_close:bi") < events.index("http:fr")
    assert events.index("ctx_close:pos") < events.index("http:pos")
    assert events.index("ctx_close:ec") < events.index("http:ec")

    # 同租户并发互斥 409 + 跨租户并行放行 201
    app = _build_app(tmp_path / "mutex")
    ctx = app.state.backend_ctx
    users_a = _seed_tenant(ctx, "tenant_a")
    users_b = _seed_tenant(ctx, "tenant_b")
    adm_a, adm_a_pw = users_a["adm"]
    usr_a, _ = users_a["usr"]
    adm_b, adm_b_pw = users_b["adm"]
    adm_a_hdr = _hdr(ctx.auth_store.issue_access_token(adm_a)[0])
    usr_a_hdr = _hdr(ctx.auth_store.issue_access_token(usr_a)[0])
    adm_b_hdr = _hdr(ctx.auth_store.issue_access_token(adm_b)[0])

    gate_a = asyncio.Event()

    async def _slow_runner(**kwargs: Any) -> dict[str, Any]:
        if kwargs["tenant_id"] == "tenant_a":
            await gate_a.wait()
        batch_dir = Path(kwargs["batch_dir"])
        items = [dict(new_item_state(s, kwargs["target_month"], kwargs["area_code"]), status="success") for s in REPORT_CATALOG]
        return build_manifest(
            job_id=kwargs["job_id"],
            tenant_id=kwargs["tenant_id"],
            target_month=kwargs["target_month"],
            area_code=kwargs["area_code"],
            download_dir=kwargs["download_dir"],
            items=items,
        )

    ctx.bulk_collector.runner = _slow_runner
    with TestClient(app) as client:
        for cid in ("c_bi", "c_pos", "c_ec"):
            _create_credential(client, adm_a_hdr, adm_a_pw, cid)
        for cid in ("b_bi", "b_pos", "b_ec"):
            _create_credential(client, adm_b_hdr, adm_b_pw, cid)

        p_a = {"target_month": "2025-12", "area_code": "QY1201", "subdir": "", "credentials": {"bi": "c_bi", "pos": "c_pos", "ec": "c_ec"}}
        p_b = {"target_month": "2025-12", "area_code": "QY1201", "subdir": "", "credentials": {"bi": "b_bi", "pos": "b_pos", "ec": "b_ec"}}
        r1 = client.post("/api/v1/bulk-collect/jobs", json=p_a, headers=adm_a_hdr)
        assert r1.status_code == 201, r1.text
        jid1 = r1.json()["job_id"]
        time.sleep(0.05)

        # 同租户再次创建返回 409
        r_dup = client.post("/api/v1/bulk-collect/jobs", json=p_a, headers=usr_a_hdr)
        assert r_dup.status_code == 409
        # 不同租户 tenant_b 并发创建正常 201
        r_b = client.post("/api/v1/bulk-collect/jobs", json=p_b, headers=adm_b_hdr)
        assert r_b.status_code == 201, r_b.text
        _wait_terminal(client, r_b.json()["job_id"], adm_b_hdr)

        # 取消 jid1 释锁
        assert client.post(f"/api/v1/bulk-collect/jobs/{jid1}/cancel", headers=adm_a_hdr).status_code == 200


def test_w35_14_04_multi_area_anchors_and_user_auto_cleanup_scope(tmp_path: Path) -> None:
    """P0.5 · 按 (month_key, area_code) 双维留锚点；普通 USER 完工自动清理不得越权删 ADMIN 锚点。"""
    app = _build_app(
        tmp_path,
        BULK_COLLECT_AUTO_CLEANUP_ENABLED="1",
        BULK_COLLECT_KEEP_CURRENT_MONTH="1",
        BULK_COLLECT_KEEP_HISTORY_MONTH="1",
    )
    ctx = app.state.backend_ctx
    svc = ctx.bulk_collector
    users = _seed_tenant(ctx, "tenant_a")
    adm, adm_pw = users["adm"]
    usr, _ = users["usr"]
    adm_hdr = _hdr(ctx.auth_store.issue_access_token(adm)[0])
    usr_hdr = _hdr(ctx.auth_store.issue_access_token(usr)[0])
    now_bj = datetime(2026, 12, 29, 12, 0, tzinfo=BEIJING_TZ)

    def _seed_done(jid: str, owner: str, month: str, area: str, dt: datetime) -> BulkJob:
        bdir, rel = resolve_batch_dir(svc.settings, tenant_id="tenant_a", batch_id=jid)
        reports = [dict(new_item_state(s, month, area), status="success", filename=f"{s.report_key}.xlsx") for s in REPORT_CATALOG]
        (bdir / "d.bin").write_bytes(b"1" * 1024)
        j = BulkJob(
            job_id=jid,
            tenant_id="tenant_a",
            owner_user_id=owner,
            actor_role="ADMIN" if owner == adm.user_id else "USER",
            target_month=month,
            area_code=area,
            subdir="",
            download_dir=rel,
            batch_dir=bdir,
            status="completed",
            created_at=dt.astimezone(timezone.utc).isoformat(),
            finished_at=dt.astimezone(timezone.utc).isoformat(),
            reports=reports,
            summary={"total": len(reports), "success": len(reports), "failed": 0, "pending": 0},
        )
        svc._write_job_manifest(j)
        svc._jobs[jid] = j
        return j

    # 1. 双区域同历史月 2026-11：QY1201 有 2 份、QY9901 有 1 份 -> 仅清 QY1201 最旧 1 份，保留两区域各自锚点
    j_a1 = _seed_done("bc_hist_a1", adm.user_id, "2026-11", "QY1201", now_bj - timedelta(days=40))
    j_a2 = _seed_done("bc_hist_a2", adm.user_id, "2026-11", "QY1201", now_bj - timedelta(days=39))
    j_b1 = _seed_done("bc_hist_b1", adm.user_id, "2026-11", "QY9901", now_bj - timedelta(days=41))
    plan = svc.plan_retention_cleanup(tenant_id="tenant_a", now=now_bj)
    assert [c["job_id"] for c in plan["candidates"]] == ["bc_hist_a1"]
    assert j_a2.job_id in svc._jobs and j_b1.job_id in svc._jobs

    # 2. USER 作业完工自动清理：当月 KEEP=1，已有 ADMIN 的 2 份与 USER 的 1 份旧批次 -> 仅清 USER 旧批次，不碰 ADMIN！
    cur_m = datetime.now(BEIJING_TZ).strftime("%Y-%m")
    adm_cur1 = _seed_done("bc_adm_cur1", adm.user_id, cur_m, "QY1201", datetime.now(BEIJING_TZ) - timedelta(hours=5))
    adm_cur2 = _seed_done("bc_adm_cur2", adm.user_id, cur_m, "QY1201", datetime.now(BEIJING_TZ) - timedelta(hours=4))
    usr_cur1 = _seed_done("bc_usr_cur1", usr.user_id, cur_m, "QY1201", datetime.now(BEIJING_TZ) - timedelta(hours=3))

    xlsx = _xlsx_bytes(3)

    async def _ok_runner(**kwargs: Any) -> dict[str, Any]:
        bdir = Path(kwargs["batch_dir"])
        items = []
        for s in REPORT_CATALOG:
            st = new_item_state(s, kwargs["target_month"], kwargs["area_code"])
            fname = build_output_filename(s, kwargs["target_month"], kwargs["area_code"])
            (bdir / fname).write_bytes(xlsx)
            st.update({"status": "success", "filename": fname, "size_bytes": len(xlsx), "row_count": 3})
            items.append(st)
        return build_manifest(
            job_id=kwargs["job_id"],
            tenant_id=kwargs["tenant_id"],
            target_month=kwargs["target_month"],
            area_code=kwargs["area_code"],
            download_dir=kwargs["download_dir"],
            items=items,
        )

    svc.runner = _ok_runner
    with TestClient(app) as client:
        for cid in ("c_bi", "c_pos", "c_ec"):
            _create_credential(client, adm_hdr, adm_pw, cid)
        r = client.post(
            "/api/v1/bulk-collect/jobs",
            json={"target_month": cur_m, "area_code": "QY1201", "subdir": "", "credentials": {"bi": "c_bi", "pos": "c_pos", "ec": "c_ec"}},
            headers=usr_hdr,
        )
        assert r.status_code == 201, r.text
        _wait_terminal(client, r.json()["job_id"], usr_hdr)
        # USER 自己的旧批次被自动清理，ADMIN 的 2 份批次毫发无损！
        assert usr_cur1.job_id not in svc._jobs and not usr_cur1.batch_dir.exists()
        assert adm_cur1.job_id in svc._jobs and adm_cur1.batch_dir.is_dir()
        assert adm_cur2.job_id in svc._jobs and adm_cur2.batch_dir.is_dir()
        assert j_a1.job_id in svc._jobs


def test_w35_14_05_first_day_default_month_period_anchor_and_area_422(tmp_path: Path) -> None:
    """P1.1/P1.2/P1.6 · 1 号/元旦默认上月、跨零点/跨月重采锚定创建时间、未登记区域码 422。"""
    assert _default_target_month(datetime(2026, 12, 1, 9, 0, tzinfo=BEIJING_TZ)) == "2026-11"
    assert _default_target_month(datetime(2027, 1, 1, 0, 5, tzinfo=BEIJING_TZ)) == "2026-12"
    assert _default_target_month(datetime(2027, 1, 2, 9, 0, tzinfo=BEIJING_TZ)) == "2027-01"
    assert AREA_CODE_TO_REGION_NAME["QY1201"] == "东北区域"
    assert resolve_region_name("QY1201") == "东北区域"
    with pytest.raises(ValueError, match="暂不支持的区域编码"):
        resolve_region_name("QY9999")

    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users = _seed_tenant(ctx, "tenant_a")
    adm, adm_pw = users["adm"]
    adm_hdr = _hdr(ctx.auth_store.issue_access_token(adm)[0])

    seen_nows: list[datetime | None] = []
    xlsx = _xlsx_bytes(3)

    async def _anchor_runner(**kwargs: Any) -> dict[str, Any]:
        seen_nows.append(kwargs.get("now"))
        only_keys = kwargs.get("only_report_keys")
        bdir = Path(kwargs["batch_dir"])
        items = []
        for idx, s in enumerate(REPORT_CATALOG):
            st = new_item_state(s, kwargs["target_month"], kwargs["area_code"])
            if only_keys is None and idx == 0:
                st.update({"status": "failed", "error": "首轮模拟失败"})
            else:
                fname = build_output_filename(s, kwargs["target_month"], kwargs["area_code"])
                (bdir / fname).write_bytes(xlsx)
                st.update({"status": "success", "filename": fname, "size_bytes": len(xlsx), "row_count": 3})
            items.append(st)
        return build_manifest(
            job_id=kwargs["job_id"],
            tenant_id=kwargs["tenant_id"],
            target_month=kwargs["target_month"],
            area_code=kwargs["area_code"],
            download_dir=kwargs["download_dir"],
            items=items,
        )

    ctx.bulk_collector.runner = _anchor_runner
    with TestClient(app) as client:
        for cid in ("c_bi", "c_pos", "c_ec"):
            _create_credential(client, adm_hdr, adm_pw, cid)
        # 未登记区域码创建作业 & 保存定时配置均直接 422
        r_bad_job = client.post(
            "/api/v1/bulk-collect/jobs",
            json={"target_month": "2026-12", "area_code": "QY9999", "subdir": "", "credentials": {"bi": "c_bi", "pos": "c_pos", "ec": "c_ec"}},
            headers=adm_hdr,
        )
        assert r_bad_job.status_code == 422
        r_bad_sched = client.put(
            "/api/v1/bulk-collect/schedule",
            json={"enabled": False, "run_times": ["09:30"], "area_code": "QY9999", "credentials": {"bi": "", "pos": "", "ec": ""}, "month_strategy": "auto_t_minus_1"},
            headers=adm_hdr,
        )
        assert r_bad_sched.status_code == 422

        # 模拟 2026-12-31 23:55 创建，跨年后手动重采仍透传原 period_anchor_at
        anchor_dt = datetime(2026, 12, 31, 23, 55, 0, tzinfo=BEIJING_TZ)
        from backend.bulk_collector import BulkCollectCreateRequest, BulkCredentialsPayload

        job = ctx.bulk_collector.create_job(
            user=adm,
            payload=BulkCollectCreateRequest(
                target_month="2026-12",
                area_code="QY1201",
                subdir="",
                credentials=BulkCredentialsPayload(bi="c_bi", pos="c_pos", ec="c_ec"),
            ),
            now=anchor_dt,
        )
        assert job.period_anchor_at == anchor_dt.isoformat()
        assert job.period_window == {
            "current_start": "2026-12-01",
            "current_end": "2026-12-30",
            "prior_start": "2025-12-01",
            "prior_end": "2025-12-30",
            "natural_month_end": "2026-12-31",
        }
        job.status = "partial_failed"
        job.reports[0]["status"] = "failed"
        for rec in job.reports[1:]:
            rec["status"] = "success"
        job.summary = {
            "total": len(REPORT_CATALOG),
            "success": len(REPORT_CATALOG) - 1,
            "failed": 1,
            "pending": 0,
        }

        r_retry = client.post(
            f"/api/v1/bulk-collect/jobs/{job.job_id}/retry",
            json={"mode": "failed_only"},
            headers=adm_hdr,
        )
        assert r_retry.status_code == 200, r_retry.text
        _wait_terminal(client, job.job_id, adm_hdr)
        assert len(seen_nows) == 1 and seen_nows[0] == anchor_dt


def test_w35_14_06_manifest_preserve_shutdown_orphan_trim_partial_exc_and_part_cleanup(tmp_path: Path) -> None:
    """P1.3/P1.5/P2.2 · 中途 manifest 保留元数据、停机取消在途任务、异常保底 partial_failed、_trim_jobs 保锚点与 .part 清理。"""
    # 1. 配置与 Compose/.env 透传校验
    assert AppSettings.from_env({}).bulk_collect_job_max_duration_sec == 3600
    assert AppSettings.from_env({"BULK_COLLECT_JOB_MAX_DURATION_SEC": "120"}).bulk_collect_job_max_duration_sec == 120
    repo_root = Path(__file__).resolve().parents[1]
    for cf in (repo_root / "docker-compose.yml", repo_root / "docker-compose.prod.yml"):
        assert "BULK_COLLECT_JOB_MAX_DURATION_SEC: ${BULK_COLLECT_JOB_MAX_DURATION_SEC:-3600}" in cf.read_text(encoding="utf-8")
    for ef in (repo_root / ".env.example", repo_root / "deploy/.env.docker.example", repo_root / "deploy/.env.docker.dev.example"):
        assert "\nBULK_COLLECT_JOB_MAX_DURATION_SEC=3600" in ("\n" + ef.read_text(encoding="utf-8"))

    # 2. _run_job 中途异常但已有 1 张表成功 -> 必须标记为 partial_failed 而非全失败 failed
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    svc = ctx.bulk_collector
    users = _seed_tenant(ctx, "tenant_a")
    adm, adm_pw = users["adm"]
    adm_hdr = _hdr(ctx.auth_store.issue_access_token(adm)[0])

    async def _crash_after_one(**kwargs: Any) -> dict[str, Any]:
        assert "manifest_extra" in kwargs
        assert kwargs["manifest_extra"]["owner_user_id"] == adm.user_id
        assert kwargs["manifest_extra"]["credential_ids"] == {"bi": "c_bi", "pos": "c_pos", "ec": "c_ec"}
        cb = kwargs["progress_cb"]
        cb({"report_key": REPORT_CATALOG[0].report_key, "status": "success", "filename": "ok.xlsx"})
        raise RuntimeError("模拟中途崩溃")

    svc.runner = _crash_after_one
    with TestClient(app) as client:
        for cid in ("c_bi", "c_pos", "c_ec"):
            _create_credential(client, adm_hdr, adm_pw, cid)
        r = client.post(
            "/api/v1/bulk-collect/jobs",
            json={"target_month": "2025-12", "area_code": "QY1201", "subdir": "", "credentials": {"bi": "c_bi", "pos": "c_pos", "ec": "c_ec"}},
            headers=adm_hdr,
        )
        assert r.status_code == 201
        fin = _wait_terminal(client, r.json()["job_id"], adm_hdr)
        assert fin["status"] == "partial_failed"
        assert fin["summary"]["success"] == 1
        assert "RuntimeError" in (fin["error"] or "")

    # 3. stop_scheduler() 取消运行中 _tasks 并标 cancelled 落盘
    async def _verify_stop() -> None:
        started = asyncio.Event()

        async def _forever(**_kw: Any) -> dict[str, Any]:
            started.set()
            await asyncio.sleep(60.0)
            return {}

        svc.runner = _forever
        from backend.bulk_collector import BulkCollectCreateRequest, BulkCredentialsPayload

        j_run = svc.create_job(
            user=adm,
            payload=BulkCollectCreateRequest(
                target_month="2025-11",
                area_code="QY1201",
                subdir="",
                credentials=BulkCredentialsPayload(bi="c_bi", pos="c_pos", ec="c_ec"),
            ),
        )
        svc.start_job(j_run.job_id, j_run.credential_ids)
        await started.wait()
        await svc.stop_scheduler()
        assert j_run.status == "cancelled"
        assert j_run.job_id not in svc._tasks
        saved = json.loads((j_run.batch_dir / "manifest.json").read_text(encoding="utf-8"))
        assert saved["status"] == "cancelled"

    asyncio.run(_verify_stop())

    # 4. _trim_jobs(max_jobs=2) 淘汰旧记录时保留每个 (month, area) 最新完整锚点
    svc.max_jobs = 2
    svc._jobs.clear()
    now_iso = datetime.now(timezone.utc).isoformat()
    for idx, (jid, month, st) in enumerate(
        [
            ("bc_anchor_oct", "2025-10", "completed"),
            ("bc_fail_1", "2025-11", "failed"),
            ("bc_fail_2", "2025-11", "failed"),
            ("bc_anchor_nov", "2025-11", "completed"),
        ]
    ):
        bdir, rel = resolve_batch_dir(svc.settings, tenant_id="tenant_a", batch_id=jid)
        rep = [dict(new_item_state(REPORT_CATALOG[0], month, "QY1201"), status="success" if st == "completed" else "failed")]
        svc._jobs[jid] = BulkJob(
            job_id=jid,
            tenant_id="tenant_a",
            owner_user_id=adm.user_id,
            actor_role="ADMIN",
            target_month=month,
            area_code="QY1201",
            subdir="",
            download_dir=rel,
            batch_dir=bdir,
            status=st,
            created_at=f"2026-01-0{idx + 1}T00:00:00+00:00",
            finished_at=now_iso,
            reports=rep,
            summary={"total": 1, "success": 1 if st == "completed" else 0, "failed": 0 if st == "completed" else 1, "pending": 0},
        )
    svc._trim_jobs()
    assert {"bc_anchor_oct", "bc_anchor_nov"} <= set(svc._jobs.keys())

    # 5. FineBI download.save_as 异常时自动清理 batch_dir 内 .part 残片
    part_dir = tmp_path / "finebi_parts"
    part_dir.mkdir(parents=True, exist_ok=True)

    class _FailDownload:
        async def save_as(self, dst: str) -> None:
            Path(dst).write_bytes(b"partial-junk")
            raise RuntimeError("disk interrupted")

    class _FakeFineBIPage:
        def __init__(self) -> None:
            self.cbs: list[Any] = []
            self.mouse = SimpleNamespace(click=self._click)
            self.keyboard = SimpleNamespace(press=self._noop, type=self._noop)

        async def _noop(self, *_a: Any, **_k: Any) -> None:
            return None

        async def _click(self, x: float, _y: float) -> None:
            if int(x) == 410:
                for cb in self.cbs:
                    cb(_FailDownload())

        def on(self, ev: str, cb: Any) -> None:
            if ev == "download":
                self.cbs.append(cb)

        async def goto(self, *_a: Any, **_k: Any) -> None:
            return None

        async def wait_for_timeout(self, _ms: int) -> None:
            return None

        async def evaluate(self, script: str, arg: Any = None) -> Any:
            if "dateRe" in script:
                return [{"t": "2025-12-01", "x": 100, "y": 210, "isInput": False}, {"t": "2025-12-31", "x": 220, "y": 210, "isInput": False}]
            if isinstance(arg, list) and arg:
                if arg[0] == "导出":
                    return {"x": 400, "y": 80}
                if arg[0] == "导出Excel":
                    return {"x": 410, "y": 110}
            return None

        async def close(self) -> None:
            return None

    spec_no_region = type(dc.CATALOG_BY_KEY["bi_4105_current"])(
        **{**dc.CATALOG_BY_KEY["bi_4105_current"].__dict__, "tab": None, "needs_region_filter": False}
    )
    period = resolve_collection_period("2025-12", now=datetime(2026, 1, 5, tzinfo=BEIJING_TZ))
    with pytest.raises(RuntimeError, match="disk interrupted"):
        asyncio.run(
            dc._collect_finebi_dashboard(
                SimpleNamespace(new_page=lambda: asyncio.sleep(0, result=_FakeFineBIPage())),
                spec_no_region,
                period,
                area_code="QY1201",
                wait_secs=1.0,
                init_wait_ms=0,
                tab_wait_ms=0,
                post_filter_wait_ms=0,
                query_wait_ms=0,
                date_settle_ms=0,
                temp_dir=part_dir,
            )
        )
    assert list(part_dir.glob("*.part")) == []


def test_w35_14_07_ec_redirect_whitelist_and_cross_origin_header_strip() -> None:
    """P1.4 · EC 下载禁自动重定向、逐跳走白名单校验、跨源剥离 Cookie/Authorization、超 5 跳报错。"""
    xlsx = _xlsx_bytes(4)
    spec = dc.CATALOG_BY_KEY["ec_moment_current"]
    period = resolve_collection_period("2025-12", now=datetime(2026, 1, 5, tzinfo=BEIJING_TZ))

    class _PolicyGuard:
        def __init__(self, allowed_hosts: set[str]) -> None:
            self.allowed = allowed_hosts
            self.checked: list[str] = []

        def check(self, url: str, *, context: str = "api_call") -> None:
            self.checked.append(url)
            from urllib.parse import urlsplit

            host = (urlsplit(url).hostname or "").lower()
            if host not in self.allowed:
                from core.domain_allowlist import AllowlistDecision, DomainViolationAlert

                decision = AllowlistDecision(
                    allowed=False,
                    url=url,
                    normalized_host=host,
                    port=None,
                    profile_id="test_ec",
                    track="customer_prod",
                    authorization_id="auth_test",
                    matched_scope="none",
                    reason=f"blocked host: {host}",
                )
                alert = DomainViolationAlert(
                    timestamp_iso="2026-01-05T00:00:00+00:00",
                    profile_id="test_ec",
                    authorization_id="auth_test",
                    url=url,
                    context="api_call",
                    reason=f"blocked host: {host}",
                )
                raise DomainNotAllowedError(decision, alert)

    # 1. 跨源重定向至白名单 CDN -> 剥离 Cookie 与 Authorization 头后成功下载
    seen_reqs: list[httpx.Request] = []

    def _handler_cross_ok(req: httpx.Request) -> httpx.Response:
        seen_reqs.append(req)
        url = str(req.url)
        if "/report-requests/user" in url:
            if len([r for r in seen_reqs if "/report-requests/user" in str(r.url)]) == 1:
                return httpx.Response(200, json={"content": []})
            return httpx.Response(
                200,
                json={"content": [{"requestId": "req-1", "reportCode": spec.ec_code, "requestStatus": "F", "fileUrl": "https://ec-api-b.eeka.com/dl/start"}]},
            )
        if "/reports/export/" in url:
            return httpx.Response(200, json={"ok": True})
        if url == "https://ec-api-b.eeka.com/dl/start":
            return httpx.Response(302, headers={"Location": "https://cdn.eeka.com/files/out.xlsx"})
        if url == "https://cdn.eeka.com/files/out.xlsx":
            return httpx.Response(200, content=xlsx)
        return httpx.Response(404)

    guard_ok = _PolicyGuard({"ec-api-b.eeka.com", "cdn.eeka.com"})

    async def _run_cross() -> bytes:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_handler_cross_ok),
            cookies={"ec_session": "TOP_SECRET_COOKIE"},
            follow_redirects=False,
        ) as cli:
            data, _ = await fetch_ec_report_http(
                spec,
                period,
                cookies={"ec_session": "TOP_SECRET_COOKIE"},
                access_token="TOP_SECRET_TOKEN",
                url_guard=guard_ok,  # type: ignore[arg-type]
                poll_interval_sec=0.01,
                poll_timeout_sec=2.0,
                client=cli,
            )
            return data

    out_bytes = asyncio.run(_run_cross())
    assert out_bytes == xlsx
    cdn_req = next(r for r in seen_reqs if str(r.url) == "https://cdn.eeka.com/files/out.xlsx")
    assert "authorization" not in {k.lower() for k in cdn_req.headers.keys()}
    assert "cookie" not in {k.lower() for k in cdn_req.headers.keys()}
    assert "https://cdn.eeka.com/files/out.xlsx" in guard_ok.checked

    # 2. 重定向至非白名单域名 -> 立即抛 DomainNotAllowedError，严禁发请求至恶意主机
    evil_hits: list[str] = []

    def _handler_evil(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "evil.attacker.test" in url:
            evil_hits.append(url)
        if "/report-requests/user" in url:
            return httpx.Response(
                200,
                json={"content": [{"requestId": "req-2", "reportCode": spec.ec_code, "requestStatus": "F", "fileUrl": "https://ec-api-b.eeka.com/dl/evil"}]},
            )
        if "/reports/export/" in url:
            return httpx.Response(200, json={"ok": True})
        if url == "https://ec-api-b.eeka.com/dl/evil":
            return httpx.Response(302, headers={"Location": "https://evil.attacker.test/steal"})
        return httpx.Response(200, content=xlsx)

    guard_strict = _PolicyGuard({"ec-api-b.eeka.com"})

    async def _run_evil() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler_evil), follow_redirects=False) as cli:
            await dc._safe_http_get_with_redirects(
                cli,
                "https://ec-api-b.eeka.com/dl/evil",
                url_guard=guard_strict,  # type: ignore[arg-type]
            )

    with pytest.raises(DomainNotAllowedError):
        asyncio.run(_run_evil())
    assert evil_hits == []

    # 3. 超过 5 跳重定向报错
    def _handler_loop(req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://ec-api-b.eeka.com/dl/loop"})

    async def _run_loop() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler_loop), follow_redirects=False) as cli:
            await dc._safe_http_get_with_redirects(
                cli,
                "https://ec-api-b.eeka.com/dl/loop",
                url_guard=guard_strict,  # type: ignore[arg-type]
                max_hops=5,
            )

    with pytest.raises(ValueError, match="5 跳"):
        asyncio.run(_run_loop())


def test_w35_14_08_scheme_b_single_report_retry_restart_creds_empty_warning_and_latest_disk_verify(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """方案 B · 单表精准重采、跨重启凭据恢复/定时回退/请求体补填、仅表头预警、period_window 与 latest 磁盘完整性校验。"""
    jwt_sec = AuthStore.generate_jwt_secret()
    hmac_sec = ApprovalAuthority.generate_hmac_secret()
    vault_key = CredentialVault.generate_master_key()

    # 1. 验证 _run_spec 仅表头（1 行）标注 data_warning="EMPTY_DATA_ROWS" 且仍保持 status="success"
    header_only_xlsx = _xlsx_bytes(1)
    normal_xlsx = _xlsx_bytes(4)

    class _FakeBrowser:
        async def close(self) -> None:
            return None

    class _FakeCtx:
        async def close(self) -> None:
            return None

    class _FakePwCm:
        async def __aenter__(self) -> Any:
            return SimpleNamespace()

        async def __aexit__(self, *_a: Any) -> bool:
            return False

    monkeypatch.setattr("playwright.async_api.async_playwright", lambda: _FakePwCm())
    monkeypatch.setattr(dc, "_launch_browser", lambda *_a, **_k: asyncio.sleep(0, result=_FakeBrowser()))
    monkeypatch.setattr(dc, "_resolve_login_secrets", lambda *_a, **_k: asyncio.sleep(0, result=("u", "p")))
    monkeypatch.setattr(dc, "_login_bi", lambda *_a, **_k: asyncio.sleep(0, result=(_FakeCtx(), {"fine_auth_token": "t"}, "t")))

    async def _fetch_fr_warn(spec: Any, *_a: Any, **_k: Any) -> bytes:
        return header_only_xlsx if spec.report_key == "bi_4204_current" else normal_xlsx

    monkeypatch.setattr(dc, "fetch_bi_finereport_http", _fetch_fr_warn)
    bdir_w = tmp_path / "warn_dir"
    bdir_w.mkdir(parents=True, exist_ok=True)
    man_w = asyncio.run(
        run_collect_batch(
            settings=_settings(tmp_path),
            vault=SimpleNamespace(get_credential_summary=lambda _c: SimpleNamespace(allowlist_profile_id="p")),  # type: ignore[arg-type]
            allowlist_guard=SimpleNamespace(assert_allowed=lambda *_a, **_k: None),  # type: ignore[arg-type]
            tenant_id="tenant_a",
            actor_role="ADMIN",
            job_id="bc_warn",
            target_month="2025-12",
            area_code="QY1201",
            credentials={"bi": "c_bi", "pos": "c_pos", "ec": "c_ec"},
            batch_dir=bdir_w,
            download_dir="downloads/tenant_a/bc_warn",
            only_report_keys=["bi_4204_current", "bi_4203_current"],
            login_stagger_sec=0.0,
        )
    )
    by_k = {r["report_key"]: r for r in man_w["reports"]}
    assert by_k["bi_4204_current"]["status"] == "success"
    assert by_k["bi_4204_current"]["row_count"] == 1
    assert by_k["bi_4204_current"]["data_warning"] == "EMPTY_DATA_ROWS"
    assert by_k["bi_4203_current"]["data_warning"] is None
    assert man_w["period_window"]["current_start"] == "2025-12-01"
    assert man_w["period_window"]["natural_month_end"] == "2025-12-31"

    # 2. 单表重采 + 跨重启 manifest 凭据恢复 / 定时配置回退 / 请求体补填 + /latest?complete_only=true 缺文件降级
    app1 = _build_app(tmp_path / "srv", jwt_secret=jwt_sec, approval_hmac_secret=hmac_sec, vault_master_key=vault_key)
    ctx1 = app1.state.backend_ctx
    users = _seed_tenant(ctx1, "tenant_a")
    adm, adm_pw = users["adm"]
    adm_hdr = _hdr(ctx1.auth_store.issue_access_token(adm)[0])

    seen_retry: list[list[str] | None] = []

    async def _full_runner(**kwargs: Any) -> dict[str, Any]:
        only_keys = kwargs.get("only_report_keys")
        seen_retry.append(list(only_keys) if only_keys is not None else None)
        target_keys = set(only_keys) if only_keys is not None else {s.report_key for s in REPORT_CATALOG}
        prev = {str(it["report_key"]): dict(it) for it in (kwargs.get("initial_items") or [])}
        bdir = Path(kwargs["batch_dir"])
        items = []
        for s in REPORT_CATALOG:
            if s.report_key not in target_keys and s.report_key in prev:
                items.append(prev[s.report_key])
                continue
            st = new_item_state(s, kwargs["target_month"], kwargs["area_code"])
            fname = build_output_filename(s, kwargs["target_month"], kwargs["area_code"])
            (bdir / fname).write_bytes(normal_xlsx)
            st.update({"status": "success", "filename": fname, "size_bytes": len(normal_xlsx), "sha256": f"sha-{len(seen_retry)}", "row_count": 4})
            items.append(st)
        return build_manifest(
            job_id=kwargs["job_id"],
            tenant_id=kwargs["tenant_id"],
            target_month=kwargs["target_month"],
            area_code=kwargs["area_code"],
            download_dir=kwargs["download_dir"],
            items=items,
        )

    ctx1.bulk_collector.runner = _full_runner
    with TestClient(app1) as client1:
        for cid in ("c_bi", "c_pos", "c_ec"):
            _create_credential(client1, adm_hdr, adm_pw, cid)
        creds = {"bi": "c_bi", "pos": "c_pos", "ec": "c_ec"}
        # 创建两笔 24/24 完整批次（job1 较旧，job2 较新）
        j1 = client1.post("/api/v1/bulk-collect/jobs", json={"target_month": "2025-12", "area_code": "QY1201", "subdir": "", "credentials": creds}, headers=adm_hdr).json()["job_id"]
        _wait_terminal(client1, j1, adm_hdr)
        time.sleep(0.05)
        j2 = client1.post("/api/v1/bulk-collect/jobs", json={"target_month": "2025-12", "area_code": "QY1201", "subdir": "", "credentials": creds}, headers=adm_hdr).json()["job_id"]
        fin2 = _wait_terminal(client1, j2, adm_hdr)
        assert fin2["period_window"]["current_start"] == "2025-12-01"

        # 确认磁盘 manifest.json 仅保存 credential_ids（绝无明文密码！）
        man2_text = (ctx1.bulk_collector._jobs[j2].batch_dir / "manifest.json").read_text(encoding="utf-8")
        assert "Secret123!" not in man2_text
        assert json.loads(man2_text)["credential_ids"] == creds

        # 破坏 job2 的 1 份磁盘文件 -> /latest?complete_only=true 必须跳过脏批次 job2，返回完整的 job1！
        target_del = ctx1.bulk_collector._jobs[j2].batch_dir / build_output_filename(REPORT_CATALOG[0], "2025-12", "QY1201")
        target_del.unlink()
        r_latest = client1.get("/api/v1/bulk-collect/latest?target_month=2025-12&complete_only=true", headers=adm_hdr)
        assert r_latest.status_code == 200, r_latest.text
        assert r_latest.json()["job_id"] == j1

    # 模拟服务重启：新实例从磁盘重载，验证跨重启单表精准重采（自动恢复 credential_ids 补齐 job2 缺失文件）
    app2 = _build_app(tmp_path / "srv", jwt_secret=jwt_sec, approval_hmac_secret=hmac_sec, vault_master_key=vault_key)
    ctx2 = app2.state.backend_ctx
    ctx2.bulk_collector.runner = _full_runner
    with TestClient(app2) as client2:
        # 非法 report_key 返回 422
        assert (
            client2.post(
                f"/api/v1/bulk-collect/jobs/{j2}/retry",
                json={"mode": "failed_only", "report_keys": ["unknown_report_key"]},
                headers=adm_hdr,
            ).status_code
            == 422
        )
        # 单表精准重采 bi_4204_current -> 原地补齐 job2 的缺失文件
        r_single = client2.post(
            f"/api/v1/bulk-collect/jobs/{j2}/retry",
            json={"mode": "failed_only", "report_keys": ["bi_4204_current"]},
            headers=adm_hdr,
        )
        assert r_single.status_code == 200, r_single.text
        _wait_terminal(client2, j2, adm_hdr)
        assert seen_retry[-1] == ["bi_4204_current"]
        # 补齐后 /latest?complete_only=true 恢复返回最新 job2
        r_latest2 = client2.get("/api/v1/bulk-collect/latest?target_month=2025-12&complete_only=true", headers=adm_hdr)
        assert r_latest2.status_code == 200 and r_latest2.json()["job_id"] == j2

        # 模拟重启前旧清单无 credential_ids：可显式在请求体补填 credentials，或自动回退定时配置账号
        ctx2.bulk_collector._jobs[j1].credential_ids = {}
        r_no_cred = client2.post(
            f"/api/v1/bulk-collect/jobs/{j1}/retry",
            json={"mode": "failed_only", "report_keys": ["bi_4204_current"]},
            headers=adm_hdr,
        )
        assert r_no_cred.status_code == 409

        r_explicit = client2.post(
            f"/api/v1/bulk-collect/jobs/{j1}/retry",
            json={"mode": "failed_only", "report_keys": ["bi_4204_current"], "credentials": creds},
            headers=adm_hdr,
        )
        assert r_explicit.status_code == 200, r_explicit.text
        _wait_terminal(client2, j1, adm_hdr)

        # 清空 credential_ids 后配置定时账号，验证自动回退定时账号生效
        ctx2.bulk_collector._jobs[j1].credential_ids = {}
        assert (
            client2.put(
                "/api/v1/bulk-collect/schedule",
                json={"enabled": True, "run_times": ["09:30"], "area_code": "QY1201", "credentials": creds, "month_strategy": "auto_t_minus_1"},
                headers=adm_hdr,
            ).status_code
            == 200
        )
        r_fallback = client2.post(
            f"/api/v1/bulk-collect/jobs/{j1}/retry",
            json={"mode": "failed_only", "report_keys": ["bi_4203_current"]},
            headers=adm_hdr,
        )
        assert r_fallback.status_code == 200, r_fallback.text
        _wait_terminal(client2, j1, adm_hdr)
        assert seen_retry[-1] == ["bi_4203_current"]
