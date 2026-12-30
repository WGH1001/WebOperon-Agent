# -*- coding: utf-8 -*-
"""W35.17 · 历史列表「仅表头无数据」黄标预警汇总 + 原生串行「一键补采全部缺失月」队列专项测试。"""
from __future__ import annotations

import asyncio
import io
import json
from pathlib import Path
import secrets
import time
from typing import Any
import zipfile

from fastapi.testclient import TestClient

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from core.browser_pool import resolve_downloads_root
from core.credential_vault import CredentialVault
from core.direct_collector import (
    CATALOG_BY_KEY,
    REPORT_CATALOG,
    build_manifest,
    build_output_filename,
    new_item_state,
    write_manifest_atomic,
)
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings


def _settings(tmp_path: Path, **overrides: str) -> AppSettings:
    env: dict[str, str] = {
        "MODEL_ENV": "demo",
        "BACKEND_DB_PATH": str(tmp_path / "backend" / "backend.db"),
        "VAULT_DB_PATH": str(tmp_path / "vault" / "vault.db"),
        "AUDIT_DB_PATH": str(tmp_path / "audit" / "audit.db"),
        "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
        "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
        "UPLOAD_DIR": str(tmp_path / "data" / "uploads"),
        "SUSPENDED_TASK_MAX_HOLD_SEC": "30",
        "DEMO_LOGIN_ENABLED": "false",
        "LOGIN_CAPTCHA_ENABLED": "false",
        "LOGIN_AGREEMENT_REQUIRED": "false",
        "BULK_COLLECT_SCHEDULER_ENABLED": "0",
        "BULK_COLLECT_AUTO_RETRY_ROUNDS": "0",
        "BULK_COLLECT_AUTO_CLEANUP_ENABLED": "0",
    }
    env.update(overrides)
    return AppSettings.from_env(env)


def _build_app(tmp_path: Path, **overrides: str):
    return create_backend_app(
        settings=_settings(tmp_path, **overrides),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )


def _seed_tenant(ctx: Any, tenant_id: str) -> dict[str, tuple[Any, str]]:
    ctx.auth_store.ensure_tenant(tenant_id, name=f"租户 {tenant_id}")
    adm_pw = f"AdmPass_{secrets.token_hex(4)}!1"
    usr_pw = f"UsrPass_{secrets.token_hex(4)}!1"
    adm = ctx.auth_store.create_user(tenant_id=tenant_id, username="adm", password=adm_pw, role="ADMIN")
    usr = ctx.auth_store.create_user(tenant_id=tenant_id, username="usr", password=usr_pw, role="USER")
    return {"adm": (adm, adm_pw), "usr": (usr, usr_pw)}


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _create_credential(client: TestClient, hdr: dict[str, str], adm_pw: str, cid: str) -> None:
    resp = client.post(
        "/api/v1/tenant/vault/credentials",
        headers=hdr,
        json={
            "current_password": adm_pw,
            "credential_id": cid,
            "display_name": f"账号 {cid}",
            "allowlist_profile_id": "builtin_range",
            "login_url_pattern": "/",
            "username": f"u_{cid}",
            "password": f"p_{cid}_Sec!9",
            "allowed_roles": ["USER", "ADMIN"],
            "valid_days": 30,
        },
    )
    assert resp.status_code == 201, resp.text


def _xlsx_bytes(rows: int = 4) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        row_xml = "".join(f'<row r="{i}"><c r="A{i}"><v>{i}</v></c></row>' for i in range(1, rows + 1))
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            f'<?xml version="1.0" encoding="UTF-8"?><worksheet><sheetData>{row_xml}</sheetData></worksheet>',
        )
    return buf.getvalue()


def _seed_disk_batch(
    ctx: Any,
    *,
    job_id: str,
    tenant_id: str,
    owner_user_id: str,
    target_month: str,
    area_code: str = "QY1201",
    omit_keys: set[str] | None = None,
    credential_ids: dict[str, str] | None = None,
    created_at: str = "2026-12-20T01:00:00+00:00",
    finished_at: str = "2026-12-20T01:03:00+00:00",
    status_val: str = "completed",
    item_overrides: dict[str, dict[str, Any]] | None = None,
) -> Path:
    xlsx = _xlsx_bytes(5)
    dl_root = resolve_downloads_root(ctx.settings)
    batch_dir = dl_root / tenant_id / job_id
    batch_dir.mkdir(parents=True, exist_ok=True)
    omit = omit_keys or set()
    overrides = item_overrides or {}
    items: list[dict[str, Any]] = []
    for sp in REPORT_CATALOG:
        if sp.report_key in omit:
            continue
        fname = build_output_filename(sp, target_month, area_code)
        (batch_dir / fname).write_bytes(xlsx)
        rec = new_item_state(sp, target_month, area_code)
        rec.update(
            {
                "status": "success",
                "filename": fname,
                "size_bytes": len(xlsx),
                "sha256": f"old-sha-{sp.report_key}",
                "row_count": 5,
                "attempts": 1,
                "duration_ms": 100,
            }
        )
        if sp.report_key in overrides:
            rec.update(overrides[sp.report_key])
        items.append(rec)

    extra: dict[str, Any] = {
        "owner_user_id": owner_user_id,
        "status": status_val,
        "created_at": created_at,
        "started_at": created_at,
        "finished_at": finished_at,
        "total_duration_ms": 60_000,
    }
    if credential_ids is not None:
        extra["credential_ids"] = dict(credential_ids)
    write_manifest_atomic(
        batch_dir,
        build_manifest(
            job_id=job_id,
            tenant_id=tenant_id,
            target_month=target_month,
            area_code=area_code,
            download_dir=f"downloads/{tenant_id}/{job_id}",
            items=items,
            extra=extra,
        ),
    )
    return batch_dir


def _wait_backfill_done(
    client: TestClient, hdr: dict[str, str], timeout_sec: float = 8.0
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        r = client.get("/api/v1/bulk-collect/backfill-missing-all/status", headers=hdr)
        assert r.status_code == 200, r.text
        last = r.json()
        if not last.get("running"):
            return last
        time.sleep(0.02)
    raise AssertionError(f"等待批量补采队列结束超时: {last}")


def test_w35_17_01_empty_data_count_and_reports_summary(tmp_path: Path) -> None:
    """验证 BulkJob.to_dict() 正确输出 empty_data_count 与 empty_data_reports（兼容旧清单 row_count<=1，排除 failed）。"""
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    seeded = _seed_tenant(ctx, "tenant_a")
    adm_user, adm_pw = seeded["adm"]

    _seed_disk_batch(
        ctx,
        job_id="bc_20261220_emptywarn",
        tenant_id="tenant_a",
        owner_user_id=adm_user.user_id,
        target_month="2026-12",
        status_val="partial_failed",
        item_overrides={
            # 1. 带 EMPTY_DATA_ROWS 标记的成功表
            "ec_chat_current": {"status": "success", "row_count": 1, "data_warning": "EMPTY_DATA_ROWS"},
            # 2. 旧清单无 data_warning 但 row_count == 1 的成功表
            "bi_4406_current": {"status": "success", "row_count": 1, "data_warning": None},
            # 3. row_count == 0 的成功表
            "bi_4407_current": {"status": "success", "row_count": 0, "data_warning": None},
            # 4. failed 状态即使 row_count == 0 也不计入无数据表
            "ec_moment_current": {"status": "failed", "row_count": 0, "error": "timeout"},
        },
    )
    _seed_disk_batch(
        ctx,
        job_id="bc_20261120_healthy",
        tenant_id="tenant_a",
        owner_user_id=adm_user.user_id,
        target_month="2026-11",
    )
    assert ctx.bulk_collector.reload_from_disk() == 2

    with TestClient(app) as client:
        adm_hdr = _hdr(_login(client, "tenant_a", "adm", adm_pw))
        r_warn = client.get("/api/v1/bulk-collect/jobs/bc_20261220_emptywarn", headers=adm_hdr)
        assert r_warn.status_code == 200, r_warn.text
        d_warn = r_warn.json()
        assert d_warn["empty_data_count"] == 3
        assert d_warn["empty_data_reports"] == [
            CATALOG_BY_KEY["bi_4406_current"].name,
            CATALOG_BY_KEY["bi_4407_current"].name,
            CATALOG_BY_KEY["ec_chat_current"].name,
        ]

        r_ok = client.get("/api/v1/bulk-collect/jobs/bc_20261120_healthy", headers=adm_hdr)
        assert r_ok.status_code == 200
        assert r_ok.json()["empty_data_count"] == 0
        assert r_ok.json()["empty_data_reports"] == []

        # /jobs 列表同步携带该字段
        r_list = client.get("/api/v1/bulk-collect/jobs", headers=adm_hdr)
        assert r_list.status_code == 200
        by_id = {j["job_id"]: j for j in r_list.json()["jobs"]}
        assert by_id["bc_20261220_emptywarn"]["empty_data_count"] == 3
        assert by_id["bc_20261120_healthy"]["empty_data_count"] == 0


def test_w35_17_02_backfill_missing_all_dedup_strict_serial_and_continue_on_failure(
    tmp_path: Path,
) -> None:
    """验证按 (month, area_code) 去重跳过满表月、各月取最新、按月倒序严格串行（并发=1）且单月失败继续下一月。"""
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    seeded = _seed_tenant(ctx, "tenant_a")
    adm_user, adm_pw = seeded["adm"]
    creds = {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"}

    # 2026-12：既有旧 24/24，又有新 25/25 completed -> 必须整体跳过
    _seed_disk_batch(
        ctx,
        job_id="bc_20261205_old24",
        tenant_id="tenant_a",
        owner_user_id=adm_user.user_id,
        target_month="2026-12",
        omit_keys={"bi_4409_current"},
        credential_ids=creds,
        created_at="2026-12-05T01:00:00+00:00",
        finished_at="2026-12-05T01:03:00+00:00",
    )
    _seed_disk_batch(
        ctx,
        job_id="bc_20261228_full25",
        tenant_id="tenant_a",
        owner_user_id=adm_user.user_id,
        target_month="2026-12",
        omit_keys=set(),
        credential_ids=creds,
        created_at="2026-12-28T01:00:00+00:00",
        finished_at="2026-12-28T01:03:00+00:00",
    )
    # 2026-11：两笔 24/24 -> 仅取最新一笔 bc_20261125_newer
    _seed_disk_batch(
        ctx,
        job_id="bc_20261110_older",
        tenant_id="tenant_a",
        owner_user_id=adm_user.user_id,
        target_month="2026-11",
        omit_keys={"bi_4409_current"},
        credential_ids=creds,
        created_at="2026-11-10T01:00:00+00:00",
        finished_at="2026-11-10T01:03:00+00:00",
    )
    _seed_disk_batch(
        ctx,
        job_id="bc_20261125_newer",
        tenant_id="tenant_a",
        owner_user_id=adm_user.user_id,
        target_month="2026-11",
        omit_keys={"bi_4409_current"},
        credential_ids=creds,
        created_at="2026-11-25T01:00:00+00:00",
        finished_at="2026-11-25T01:03:00+00:00",
    )
    # 2026-10：模拟 4409 失败 -> 记 failed 且继续下一月 2026-09
    _seed_disk_batch(
        ctx,
        job_id="bc_20261020_fail10",
        tenant_id="tenant_a",
        owner_user_id=adm_user.user_id,
        target_month="2026-10",
        omit_keys={"bi_4409_current"},
        credential_ids=creds,
        created_at="2026-10-20T01:00:00+00:00",
        finished_at="2026-10-20T01:03:00+00:00",
    )
    # 2026-09：正常补齐至 25/25
    _seed_disk_batch(
        ctx,
        job_id="bc_20260920_ok09",
        tenant_id="tenant_a",
        owner_user_id=adm_user.user_id,
        target_month="2026-09",
        omit_keys={"bi_4409_current"},
        credential_ids=creds,
        created_at="2026-09-20T01:00:00+00:00",
        finished_at="2026-09-20T01:03:00+00:00",
    )
    assert ctx.bulk_collector.reload_from_disk() == 6

    tracker = {"active": 0, "max_active": 0, "order": []}
    xlsx = _xlsx_bytes(6)

    async def _serial_runner(**kwargs: Any) -> dict[str, Any]:
        tracker["active"] += 1
        tracker["max_active"] = max(tracker["max_active"], tracker["active"])
        tracker["order"].append((kwargs["target_month"], kwargs["job_id"], list(kwargs.get("only_report_keys") or [])))
        try:
            await asyncio.sleep(0.05)
            only_keys = set(kwargs.get("only_report_keys") or [])
            items = [dict(it) for it in (kwargs.get("initial_items") or [])]
            for it in items:
                if it["report_key"] in only_keys:
                    if kwargs["target_month"] == "2026-10":
                        it.update({"status": "failed", "error": "模拟 2026-10 临时超时"})
                    else:
                        spec = CATALOG_BY_KEY[it["report_key"]]
                        fname = build_output_filename(spec, kwargs["target_month"], kwargs["area_code"])
                        (kwargs["batch_dir"] / fname).write_bytes(xlsx)
                        it.update(
                            {
                                "status": "success",
                                "filename": fname,
                                "size_bytes": len(xlsx),
                                "sha256": f"ok-{kwargs['target_month']}",
                                "row_count": 6,
                            }
                        )
            man = build_manifest(
                job_id=kwargs["job_id"],
                tenant_id=kwargs["tenant_id"],
                target_month=kwargs["target_month"],
                area_code=kwargs["area_code"],
                download_dir=kwargs["download_dir"],
                items=items,
                extra=kwargs.get("manifest_extra"),
            )
            write_manifest_atomic(kwargs["batch_dir"], man)
            return man
        finally:
            tracker["active"] -= 1

    ctx.bulk_collector.runner = _serial_runner

    with TestClient(app) as client:
        adm_hdr = _hdr(_login(client, "tenant_a", "adm", adm_pw))
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client, adm_hdr, adm_pw, cid)

        r_start = client.post("/api/v1/bulk-collect/backfill-missing-all", json={}, headers=adm_hdr)
        assert r_start.status_code == 200, r_start.text
        init_st = r_start.json()
        assert init_st["running"] is True
        assert init_st["total"] == 3
        assert [(it["target_month"], it["job_id"]) for it in init_st["items"]] == [
            ("2026-11", "bc_20261125_newer"),
            ("2026-10", "bc_20261020_fail10"),
            ("2026-09", "bc_20260920_ok09"),
        ]

        # 运行期间重复启动队列或新建单次采集均返回 HTTP 409 互斥
        assert client.post("/api/v1/bulk-collect/backfill-missing-all", json={}, headers=adm_hdr).status_code == 409
        assert (
            client.post(
                "/api/v1/bulk-collect/jobs",
                json={"target_month": "2026-08", "area_code": "QY1201", "subdir": "", "credentials": creds},
                headers=adm_hdr,
            ).status_code
            == 409
        )

        final_st = _wait_backfill_done(client, adm_hdr)
        assert final_st["running"] is False
        assert final_st["total"] == 3
        assert final_st["completed_count"] == 2
        assert final_st["failed_count"] == 1
        assert final_st["cancelled_count"] == 0
        # 严格串行：最大并发数必须恒等于 1，顺序为 2026-11 -> 2026-10 -> 2026-09，每笔仅采 bi_4409_current
        assert tracker["max_active"] == 1
        assert tracker["order"] == [
            ("2026-11", "bc_20261125_newer", ["bi_4409_current"]),
            ("2026-10", "bc_20261020_fail10", ["bi_4409_current"]),
            ("2026-09", "bc_20260920_ok09", ["bi_4409_current"]),
        ]
        by_month = {it["target_month"]: it for it in final_st["items"]}
        assert by_month["2026-11"]["status"] == "completed"
        assert by_month["2026-10"]["status"] == "failed" and by_month["2026-10"]["error"]
        assert by_month["2026-09"]["status"] == "completed"

        # 旧 2026-11 较老那笔 bc_20261110_older 未被重跑，bc_20261125_newer 与 bc_20260920_ok09 已升至 25/25
        j11 = client.get("/api/v1/bulk-collect/jobs/bc_20261125_newer", headers=adm_hdr).json()
        j09 = client.get("/api/v1/bulk-collect/jobs/bc_20260920_ok09", headers=adm_hdr).json()
        assert j11["summary"] == {"total": 25, "success": 25, "failed": 0, "pending": 0}
        assert j11["missing_catalog_keys"] == []
        assert j09["summary"] == {"total": 25, "success": 25, "failed": 0, "pending": 0}
        assert j09["missing_catalog_keys"] == []

        # 2026-10 已追加了 bi_4409_current（失败态，missing_catalog_keys == []），此时所有月份均已含最新目录表 -> 409
        r_empty = client.post("/api/v1/bulk-collect/backfill-missing-all", json={}, headers=adm_hdr)
        assert r_empty.status_code == 409
        assert "已包含最新目录报表" in r_empty.text


def test_w35_17_03_backfill_missing_all_cancel_rbac_and_readonly_key_blocked(
    tmp_path: Path,
) -> None:
    """验证队列中止（同时 cancel 当前月与剩余队列）、USER 归属隔离、只读 X-API-Key 拦截与 stop_scheduler 收口。"""
    api_key = f"w35_17_ro_{secrets.token_hex(12)}"
    app = _build_app(
        tmp_path,
        BULK_COLLECT_READ_API_KEY=api_key,
        BULK_COLLECT_READ_API_TENANT_ID="tenant_a",
    )
    ctx = app.state.backend_ctx
    seeded = _seed_tenant(ctx, "tenant_a")
    adm_user, adm_pw = seeded["adm"]
    usr_user, usr_pw = seeded["usr"]
    creds = {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"}

    # ADMIN 拥有 3 个缺失月；USER 名下无任何缺失月
    for m in ("2026-11", "2026-10", "2026-09"):
        _seed_disk_batch(
            ctx,
            job_id=f"bc_{m.replace('-', '')}15_adm",
            tenant_id="tenant_a",
            owner_user_id=adm_user.user_id,
            target_month=m,
            omit_keys={"bi_4409_current"},
            credential_ids=creds,
        )
    assert ctx.bulk_collector.reload_from_disk() == 3

    started_months: list[str] = []

    async def _slow_runner(**kwargs: Any) -> dict[str, Any]:
        started_months.append(kwargs["target_month"])
        await asyncio.sleep(5.0)
        return {}

    ctx.bulk_collector.runner = _slow_runner

    with TestClient(app) as client:
        adm_hdr = _hdr(_login(client, "tenant_a", "adm", adm_pw))
        usr_hdr = _hdr(_login(client, "tenant_a", "usr", usr_pw))
        ro_hdr = {"X-API-Key": api_key}

        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client, adm_hdr, adm_pw, cid)

        # 1. 只读 X-API-Key 严禁访问全部 3 个批量补采端点（401）
        assert client.post("/api/v1/bulk-collect/backfill-missing-all", json={}, headers=ro_hdr).status_code == 401
        assert client.get("/api/v1/bulk-collect/backfill-missing-all/status", headers=ro_hdr).status_code == 401
        assert client.post("/api/v1/bulk-collect/backfill-missing-all/cancel", headers=ro_hdr).status_code == 401

        # 2. USER 仅能扫描本人作业，看不到 ADMIN 的 3 个月 -> 返回 409 无可补采月份
        r_usr_empty = client.post("/api/v1/bulk-collect/backfill-missing-all", json={}, headers=usr_hdr)
        assert r_usr_empty.status_code == 409

        # 3. ADMIN 启动串行队列 -> 第 1 个月 2026-11 进入运行
        r_start = client.post("/api/v1/bulk-collect/backfill-missing-all", json={}, headers=adm_hdr)
        assert r_start.status_code == 200, r_start.text
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and not started_months:
            time.sleep(0.02)
        assert started_months == ["2026-11"]

        # USER 不可查看他人队列详情（返回空态）且不可中止 ADMIN 队列（403）
        r_usr_st = client.get("/api/v1/bulk-collect/backfill-missing-all/status", headers=usr_hdr)
        assert r_usr_st.status_code == 200
        assert r_usr_st.json()["running"] is False
        assert r_usr_st.json()["total"] == 0
        assert client.post("/api/v1/bulk-collect/backfill-missing-all/cancel", headers=usr_hdr).status_code == 403

        # 4. ADMIN 中止队列 -> 同时 cancel 正在跑的 2026-11 与剩余 2026-10 / 2026-09，后两个月绝不被启动
        r_cancel = client.post("/api/v1/bulk-collect/backfill-missing-all/cancel", headers=adm_hdr)
        assert r_cancel.status_code == 200, r_cancel.text
        st_cancelled = r_cancel.json()
        assert st_cancelled["running"] is False
        assert st_cancelled["cancelled_count"] == 3
        assert started_months == ["2026-11"]
        j11 = client.get("/api/v1/bulk-collect/jobs/bc_20261115_adm", headers=adm_hdr).json()
        assert j11["status"] == "cancelled"

        # 已停止后再次 cancel 返回 409
        assert client.post("/api/v1/bulk-collect/backfill-missing-all/cancel", headers=adm_hdr).status_code == 409

        # 5. 验证 USER 自己的缺失月可正常启动并在 stop_scheduler() 停机时被安全取消
        _seed_disk_batch(
            ctx,
            job_id="bc_20260815_usr",
            tenant_id="tenant_a",
            owner_user_id=usr_user.user_id,
            target_month="2026-08",
            omit_keys={"bi_4409_current"},
            credential_ids=creds,
        )
        assert ctx.bulk_collector.reload_from_disk() == 1
        r_usr_start = client.post("/api/v1/bulk-collect/backfill-missing-all", json={}, headers=usr_hdr)
        assert r_usr_start.status_code == 200, r_usr_start.text
        assert r_usr_start.json()["total"] == 1
        # TestClient 退出 lifespan 自动调用 stop_scheduler()，验证无挂起任务报错
    assert ctx.bulk_collector.has_active_backfill_batch("tenant_a") is False
