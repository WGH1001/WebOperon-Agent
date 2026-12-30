# -*- coding: utf-8 -*-
"""W35.16 · 历史批次通用「一键补采新增表（mode='missing_catalog'）」专项回归测试。"""
from __future__ import annotations

from datetime import datetime
import io
import json
from pathlib import Path
import secrets
import time
from typing import Any
import zipfile

from fastapi.testclient import TestClient
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from core.browser_pool import resolve_downloads_root
from core.credential_vault import CredentialVault
from core.direct_collector import (
    BEIJING_TZ,
    CATALOG_BY_KEY,
    REPORT_CATALOG,
    ReportSpec,
    build_manifest,
    build_output_filename,
    new_item_state,
    write_manifest_atomic,
)
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings


def _settings(tmp_path: Path, **overrides: str) -> AppSettings:
    base_env: dict[str, str] = {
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
    base_env.update(overrides)
    return AppSettings.from_env(base_env)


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


def _seed_disk_batch(
    ctx: Any,
    *,
    job_id: str,
    tenant_id: str,
    owner_user_id: str,
    target_month: str,
    area_code: str = "QY1201",
    omit_keys: set[str],
    credential_ids: dict[str, str] | None = None,
    period_anchor_at: str | None = None,
    status_val: str = "completed",
) -> Path:
    xlsx = _xlsx_bytes(5)
    dl_root = resolve_downloads_root(ctx.settings)
    batch_dir = dl_root / tenant_id / job_id
    batch_dir.mkdir(parents=True, exist_ok=True)
    items: list[dict[str, Any]] = []
    for sp in REPORT_CATALOG:
        if sp.report_key in omit_keys:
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
                "duration_ms": 120,
            }
        )
        items.append(rec)

    extra: dict[str, Any] = {
        "owner_user_id": owner_user_id,
        "status": status_val,
        "created_at": "2026-12-20T01:00:00+00:00",
        "started_at": "2026-12-20T01:00:01+00:00",
        "finished_at": "2026-12-20T01:03:00+00:00",
        "total_duration_ms": 179_000,
    }
    if credential_ids is not None:
        extra["credential_ids"] = dict(credential_ids)
    if period_anchor_at is not None:
        extra["period_anchor_at"] = period_anchor_at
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


def test_w35_16_01_missing_catalog_keys_dynamic_calculation_and_extensibility(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 BulkJob.to_dict().missing_catalog_keys 按 REPORT_CATALOG 动态计算，扩展至 26 表自动识别。"""
    import backend.bulk_collector as bc_mod

    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    seeded = _seed_tenant(ctx, "tenant_a")
    adm_user, _ = seeded["adm"]

    # 1. 历史 24/24 批次（缺 bi_4409_current）
    _seed_disk_batch(
        ctx,
        job_id="bc_20261220_legacy24",
        tenant_id="tenant_a",
        owner_user_id=adm_user.user_id,
        target_month="2026-11",
        omit_keys={"bi_4409_current"},
    )
    # 2. 更早期 22/22 批次（缺 3 张表）
    _seed_disk_batch(
        ctx,
        job_id="bc_20261120_legacy22",
        tenant_id="tenant_a",
        owner_user_id=adm_user.user_id,
        target_month="2026-10",
        omit_keys={"bi_4409_current", "bi_4406_current", "bi_2106_prior"},
    )
    # 3. 当前 25/25 完整批次
    _seed_disk_batch(
        ctx,
        job_id="bc_20261229_full25",
        tenant_id="tenant_a",
        owner_user_id=adm_user.user_id,
        target_month="2026-12",
        omit_keys=set(),
    )

    assert ctx.bulk_collector.reload_from_disk() == 3

    d24 = ctx.bulk_collector._jobs["bc_20261220_legacy24"].to_dict()
    assert d24["total"] == 24
    assert d24["missing_catalog_keys"] == ["bi_4409_current"]

    d22 = ctx.bulk_collector._jobs["bc_20261120_legacy22"].to_dict()
    assert d22["total"] == 22
    assert d22["missing_catalog_keys"] == ["bi_4409_current", "bi_4406_current", "bi_2106_prior"]

    d25 = ctx.bulk_collector._jobs["bc_20261229_full25"].to_dict()
    assert d25["total"] == 25
    assert d25["missing_catalog_keys"] == []

    # 4. 模拟未来目录扩展至 26 表：原有 25/25 批次自动计算缺失第 26 张表
    future_spec = ReportSpec(
        report_key="bi_9999_future",
        name="9999-未来新增报表",
        system="bi_finereport",
        period="current",
        area_policy="region",
        file_stem="9999_未来新增报表",
        entry_id="00000000-0000-4000-8000-000000009999",
        engine="v10",
    )
    monkeypatch.setattr(bc_mod, "REPORT_CATALOG", (*REPORT_CATALOG, future_spec))
    assert ctx.bulk_collector._jobs["bc_20261229_full25"].to_dict()["missing_catalog_keys"] == ["bi_9999_future"]
    assert ctx.bulk_collector._jobs["bc_20261220_legacy24"].to_dict()["missing_catalog_keys"] == [
        "bi_4409_current",
        "bi_9999_future",
    ]


def test_w35_16_02_mode_missing_catalog_backfills_only_new_reports_preserves_old_and_anchor(
    tmp_path: Path,
) -> None:
    """验证 mode='missing_catalog' 仅采新增表、保留旧 24 表与原 period_anchor_at，原地升至 25/25 且重复调用返回 409。"""
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    seeded = _seed_tenant(ctx, "tenant_a")
    adm_user, adm_pw = seeded["adm"]

    anchor_iso = "2026-12-20T10:00:00+08:00"
    anchor_dt = datetime.fromisoformat(anchor_iso)
    batch_dir = _seed_disk_batch(
        ctx,
        job_id="bc_20261220_backfill1",
        tenant_id="tenant_a",
        owner_user_id=adm_user.user_id,
        target_month="2026-12",
        area_code="QY1201",
        omit_keys={"bi_4409_current"},
        credential_ids={"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
        period_anchor_at=anchor_iso,
    )
    assert ctx.bulk_collector.reload_from_disk() == 1

    captured: list[dict[str, Any]] = []
    xlsx_new = _xlsx_bytes(9)

    async def _backfill_runner(**kwargs: Any) -> dict[str, Any]:
        only_keys = list(kwargs.get("only_report_keys") or [])
        init_items = [dict(it) for it in (kwargs.get("initial_items") or [])]
        captured.append(
            {
                "job_id": kwargs["job_id"],
                "target_month": kwargs["target_month"],
                "area_code": kwargs["area_code"],
                "batch_dir": kwargs["batch_dir"],
                "only_report_keys": only_keys,
                "now": kwargs.get("now"),
                "initial_count": len(init_items),
                "credentials": dict(kwargs["credentials"]),
            }
        )
        progress_cb = kwargs.get("progress_cb")
        for it in init_items:
            if it["report_key"] in only_keys:
                spec = CATALOG_BY_KEY[it["report_key"]]
                fname = build_output_filename(spec, kwargs["target_month"], kwargs["area_code"])
                (kwargs["batch_dir"] / fname).write_bytes(xlsx_new)
                it.update(
                    {
                        "status": "success",
                        "filename": fname,
                        "size_bytes": len(xlsx_new),
                        "sha256": f"new-sha-{spec.report_key}",
                        "row_count": 9,
                        "attempts": 1,
                        "duration_ms": 88,
                    }
                )
                if progress_cb:
                    progress_cb(dict(it))
        man = build_manifest(
            job_id=kwargs["job_id"],
            tenant_id=kwargs["tenant_id"],
            target_month=kwargs["target_month"],
            area_code=kwargs["area_code"],
            download_dir=kwargs["download_dir"],
            items=init_items,
            extra=kwargs.get("manifest_extra"),
        )
        write_manifest_atomic(kwargs["batch_dir"], man)
        return man

    ctx.bulk_collector.runner = _backfill_runner

    with TestClient(app) as client:
        adm_hdr = _hdr(_login(client, "tenant_a", "adm", adm_pw))
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client, adm_hdr, adm_pw, cid)

        # 补采前校验：24/24 且暴露 missing_catalog_keys=["bi_4409_current"]
        before = client.get("/api/v1/bulk-collect/jobs/bc_20261220_backfill1", headers=adm_hdr)
        assert before.status_code == 200, before.text
        assert before.json()["summary"] == {"total": 24, "success": 24, "failed": 0, "pending": 0}
        assert before.json()["missing_catalog_keys"] == ["bi_4409_current"]

        # 触发一键补采新增表
        r_start = client.post(
            "/api/v1/bulk-collect/jobs/bc_20261220_backfill1/retry",
            json={"mode": "missing_catalog"},
            headers=adm_hdr,
        )
        assert r_start.status_code == 200, r_start.text
        assert r_start.json()["job_id"] == "bc_20261220_backfill1"
        assert r_start.json()["missing_catalog_keys"] == []

        done = _wait_terminal(client, "bc_20261220_backfill1", adm_hdr)
        assert done["status"] == "completed"
        assert done["summary"] == {"total": 25, "success": 25, "failed": 0, "pending": 0}
        assert done["total"] == 25
        assert done["missing_catalog_keys"] == []
        assert done["period_anchor_at"] == anchor_iso
        assert done["total_duration_ms"] >= 179_000

        # 校验 runner 仅采集了 bi_4409_current，原批次参数与时间窗锚点完全一致
        assert len(captured) == 1
        call = captured[0]
        assert call["job_id"] == "bc_20261220_backfill1"
        assert call["target_month"] == "2026-12"
        assert call["area_code"] == "QY1201"
        assert call["batch_dir"] == batch_dir
        assert call["only_report_keys"] == ["bi_4409_current"]
        assert call["initial_count"] == 25
        assert call["now"] == anchor_dt

        # 校验旧 24 表 sha256 与磁盘文件 100% 未被重跑覆盖，新表 4409 已原地落盘并写入 manifest.json
        by_key = {r["report_key"]: r for r in done["reports"]}
        assert len(by_key) == 25
        for sp in REPORT_CATALOG:
            fname = build_output_filename(sp, "2026-12", "QY1201")
            assert (batch_dir / fname).is_file()
            if sp.report_key == "bi_4409_current":
                assert by_key[sp.report_key]["sha256"] == "new-sha-bi_4409_current"
                assert by_key[sp.report_key]["row_count"] == 9
            else:
                assert by_key[sp.report_key]["sha256"] == f"old-sha-{sp.report_key}"

        disk_manifest = json.loads((batch_dir / "manifest.json").read_text(encoding="utf-8"))
        assert disk_manifest["summary"] == {"total": 25, "success": 25, "failed": 0, "pending": 0}
        assert len(disk_manifest["reports"]) == 25
        assert disk_manifest["period_anchor_at"] == anchor_iso

        # 补齐后再次调用 mode='missing_catalog' 返回 HTTP 409
        r_again = client.post(
            "/api/v1/bulk-collect/jobs/bc_20261220_backfill1/retry",
            json={"mode": "missing_catalog"},
            headers=adm_hdr,
        )
        assert r_again.status_code == 409
        assert "已包含全部最新目录报表" in r_again.text


def test_w35_16_03_missing_catalog_credential_fallback_rbac_and_readonly_key_blocked(
    tmp_path: Path,
) -> None:
    """验证 missing_catalog 凭据优先级（请求体 -> 作业 -> 定时配置兜底）、归属/租户隔离与只读 Key 拦截。"""
    api_key = f"w35_16_ro_{secrets.token_hex(12)}"
    app = _build_app(
        tmp_path,
        BULK_COLLECT_READ_API_KEY=api_key,
        BULK_COLLECT_READ_API_TENANT_ID="tenant_a",
    )
    ctx = app.state.backend_ctx
    seeded_a = _seed_tenant(ctx, "tenant_a")
    seeded_b = _seed_tenant(ctx, "tenant_b")
    adm_a, adm_a_pw = seeded_a["adm"]
    usr_a, usr_a_pw = seeded_a["usr"]
    _, adm_b_pw = seeded_b["adm"]

    # 无 credential_ids 的两笔历史 24/24 批次（模拟 W35.14 之前落盘的旧清单）
    _seed_disk_batch(
        ctx,
        job_id="bc_20261015_nocred1",
        tenant_id="tenant_a",
        owner_user_id=adm_a.user_id,
        target_month="2026-10",
        omit_keys={"bi_4409_current"},
        credential_ids=None,
    )
    _seed_disk_batch(
        ctx,
        job_id="bc_20261115_nocred2",
        tenant_id="tenant_a",
        owner_user_id=adm_a.user_id,
        target_month="2026-11",
        omit_keys={"bi_4409_current"},
        credential_ids=None,
    )
    assert ctx.bulk_collector.reload_from_disk() == 2

    used_creds: list[dict[str, str]] = []
    xlsx = _xlsx_bytes(3)

    async def _fast_runner(**kwargs: Any) -> dict[str, Any]:
        used_creds.append(dict(kwargs["credentials"]))
        only_keys = set(kwargs.get("only_report_keys") or [])
        items = [dict(it) for it in (kwargs.get("initial_items") or [])]
        for it in items:
            if it["report_key"] in only_keys:
                spec = CATALOG_BY_KEY[it["report_key"]]
                fname = build_output_filename(spec, kwargs["target_month"], kwargs["area_code"])
                (kwargs["batch_dir"] / fname).write_bytes(xlsx)
                it.update(
                    {
                        "status": "success",
                        "filename": fname,
                        "size_bytes": len(xlsx),
                        "sha256": "ok",
                        "row_count": 3,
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

    ctx.bulk_collector.runner = _fast_runner

    with TestClient(app) as client:
        adm_a_hdr = _hdr(_login(client, "tenant_a", "adm", adm_a_pw))
        usr_a_hdr = _hdr(_login(client, "tenant_a", "usr", usr_a_pw))
        adm_b_hdr = _hdr(_login(client, "tenant_b", "adm", adm_b_pw))
        ro_hdr = {"X-API-Key": api_key}

        for cid in ("cred_bi_1", "cred_pos_1", "cred_ec_1", "cred_bi_sched", "cred_pos_sched", "cred_ec_sched"):
            _create_credential(client, adm_a_hdr, adm_a_pw, cid)

        # 1. 安全边界：只读 X-API-Key -> 401；同租户非发起人 USER -> 403；跨租户 ADMIN -> 404
        assert (
            client.post(
                "/api/v1/bulk-collect/jobs/bc_20261015_nocred1/retry",
                json={"mode": "missing_catalog"},
                headers=ro_hdr,
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/api/v1/bulk-collect/jobs/bc_20261015_nocred1/retry",
                json={"mode": "missing_catalog"},
                headers=usr_a_hdr,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/bulk-collect/jobs/bc_20261015_nocred1/retry",
                json={"mode": "missing_catalog"},
                headers=adm_b_hdr,
            ).status_code
            == 404
        )

        # 2. 无凭据且未配定时账号 -> 409 提示缺少托管账号
        r_no_cred = client.post(
            "/api/v1/bulk-collect/jobs/bc_20261015_nocred1/retry",
            json={"mode": "missing_catalog"},
            headers=adm_a_hdr,
        )
        assert r_no_cred.status_code == 409
        assert "托管账号" in r_no_cred.text

        # 3. 请求体显式补填凭据 -> 成功补采至 25/25
        r_explicit = client.post(
            "/api/v1/bulk-collect/jobs/bc_20261015_nocred1/retry",
            json={
                "mode": "missing_catalog",
                "credentials": {"bi": "cred_bi_1", "pos": "cred_pos_1", "ec": "cred_ec_1"},
            },
            headers=adm_a_hdr,
        )
        assert r_explicit.status_code == 200, r_explicit.text
        done1 = _wait_terminal(client, "bc_20261015_nocred1", adm_a_hdr)
        assert done1["summary"]["success"] == 25
        assert used_creds[-1] == {"bi": "cred_bi_1", "pos": "cred_pos_1", "ec": "cred_ec_1"}

        # 4. 配置租户定时采集账号后，对无凭据旧批次不传 credentials -> 自动回退使用定时配置账号补采成功
        r_sched = client.put(
            "/api/v1/bulk-collect/schedule",
            headers=adm_a_hdr,
            json={
                "enabled": False,
                "run_times": ["09:30"],
                "area_code": "QY1201",
                "credentials": {
                    "bi": "cred_bi_sched",
                    "pos": "cred_pos_sched",
                    "ec": "cred_ec_sched",
                },
                "month_strategy": "auto_t_minus_1",
            },
        )
        assert r_sched.status_code == 200, r_sched.text

        r_fallback = client.post(
            "/api/v1/bulk-collect/jobs/bc_20261115_nocred2/retry",
            json={"mode": "missing_catalog"},
            headers=adm_a_hdr,
        )
        assert r_fallback.status_code == 200, r_fallback.text
        done2 = _wait_terminal(client, "bc_20261115_nocred2", adm_a_hdr)
        assert done2["summary"]["success"] == 25
        assert done2["missing_catalog_keys"] == []
        assert used_creds[-1] == {
            "bi": "cred_bi_sched",
            "pos": "cred_pos_sched",
            "ec": "cred_ec_sched",
        }
