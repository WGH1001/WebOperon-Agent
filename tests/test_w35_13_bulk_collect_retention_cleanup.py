# -*- coding: utf-8 -*-
"""W35.13 · 批量直采「按月留锚点 + 当月滚动窗口」自动/手动预览清理专项测试。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import io
from pathlib import Path
import secrets
import time
from typing import Any
import zipfile

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from backend.bulk_collector import BulkJob
from core.credential_vault import CredentialVault
from core.direct_collector import (
    BEIJING_TZ,
    REPORT_CATALOG,
    build_manifest,
    build_output_filename,
    new_item_state,
    resolve_batch_dir,
    write_manifest_atomic,
)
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


def _build_app(tmp_path: Path, **env_overrides: Any) -> Any:
    return create_backend_app(
        settings=_settings(tmp_path, **env_overrides),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )


def _seed_tenant(ctx: Any, tenant_id: str = "tenant_a") -> dict[str, tuple[Any, str]]:
    ctx.auth_store.ensure_tenant(tenant_id, name=f"租户-{tenant_id}")
    out: dict[str, tuple[Any, str]] = {}
    for uname, role in (("adm", "ADMIN"), ("usr", "USER")):
        pw = f"W3513-{uname}-{secrets.token_hex(4)}Aa1!"
        user = ctx.auth_store.create_user(
            tenant_id=tenant_id,
            username=uname,
            password=pw,
            role=role,
        )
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
            "password": f"Pw_{cid}_123!",
            "allowed_roles": ["USER", "ADMIN"],
            "valid_days": 60,
        },
        headers=adm_hdr,
    )
    assert r.status_code == 201, r.text


def _seed_disk_job(
    service: Any,
    *,
    job_id: str,
    tenant_id: str = "tenant_a",
    owner_user_id: str = "u_adm",
    target_month: str = "2026-12",
    status: str = "completed",
    finished_at: datetime,
    payload_bytes: int = 4096,
    auto_retry_scheduled_at: str | None = None,
) -> BulkJob:
    batch_dir, rel_dir = resolve_batch_dir(
        service.settings,
        tenant_id=tenant_id,
        batch_id=job_id,
        subdir="",
    )
    reports = [new_item_state(spec, target_month, "QY1201") for spec in REPORT_CATALOG]
    total = len(reports)
    if status == "completed":
        for rec in reports:
            rec["status"] = "success"
            rec["filename"] = f"{rec['report_key']}.xlsx"
            rec["size_bytes"] = 128
        summary = {"total": total, "success": total, "failed": 0, "pending": 0}
    elif status == "partial_failed":
        for rec in reports[:-1]:
            rec["status"] = "success"
        reports[-1]["status"] = "failed"
        summary = {"total": total, "success": total - 1, "failed": 1, "pending": 0}
    elif status == "cancelled":
        for rec in reports:
            rec["status"] = "cancelled"
        summary = {"total": total, "success": 0, "failed": 0, "pending": 0, "cancelled": total}
    elif status in ("running", "queued"):
        summary = {"total": total, "success": 0, "failed": 0, "pending": total}
    else:
        for rec in reports:
            rec["status"] = "failed"
        summary = {"total": total, "success": 0, "failed": total, "pending": 0}

    (batch_dir / "payload.bin").write_bytes(b"X" * payload_bytes)
    fin_iso = None if status in ("running", "queued") else finished_at.astimezone(timezone.utc).isoformat()
    created_iso = (finished_at - timedelta(minutes=2)).astimezone(timezone.utc).isoformat()
    job = BulkJob(
        job_id=job_id,
        tenant_id=tenant_id,
        owner_user_id=owner_user_id,
        actor_role="ADMIN",
        target_month=target_month,
        area_code="QY1201",
        subdir="",
        download_dir=rel_dir,
        batch_dir=batch_dir,
        status=status,
        created_at=created_iso,
        started_at=created_iso,
        finished_at=fin_iso,
        total_duration_ms=12000,
        reports=reports,
        summary=summary,
        auto_retry_scheduled_at=auto_retry_scheduled_at,
    )
    service._write_job_manifest(job)
    service._jobs[job_id] = job
    return job


def test_w35_13_01_settings_and_compose_passthrough() -> None:
    """校验 W35.13 保留清理配置默认值、范围约束与双 Compose / 三份 .env 模板透传。"""
    default_cfg = AppSettings.from_env({})
    assert default_cfg.bulk_collect_auto_cleanup_enabled is False
    assert default_cfg.bulk_collect_keep_current_month == 3
    assert default_cfg.bulk_collect_keep_history_month == 1
    assert default_cfg.bulk_collect_incomplete_ttl_days == 3

    custom_cfg = AppSettings.from_env(
        {
            "BULK_COLLECT_AUTO_CLEANUP_ENABLED": "1",
            "BULK_COLLECT_KEEP_CURRENT_MONTH": "5",
            "BULK_COLLECT_KEEP_HISTORY_MONTH": "2",
            "BULK_COLLECT_INCOMPLETE_TTL_DAYS": "7",
        }
    )
    assert custom_cfg.bulk_collect_auto_cleanup_enabled is True
    assert custom_cfg.bulk_collect_keep_current_month == 5
    assert custom_cfg.bulk_collect_keep_history_month == 2
    assert custom_cfg.bulk_collect_incomplete_ttl_days == 7

    with pytest.raises(ValidationError):
        AppSettings.from_env({"BULK_COLLECT_KEEP_CURRENT_MONTH": "0"})
    with pytest.raises(ValidationError):
        AppSettings.from_env({"BULK_COLLECT_KEEP_CURRENT_MONTH": "31"})
    with pytest.raises(ValidationError):
        AppSettings.from_env({"BULK_COLLECT_KEEP_HISTORY_MONTH": "0"})
    with pytest.raises(ValidationError):
        AppSettings.from_env({"BULK_COLLECT_KEEP_HISTORY_MONTH": "13"})
    with pytest.raises(ValidationError):
        AppSettings.from_env({"BULK_COLLECT_INCOMPLETE_TTL_DAYS": "-1"})
    with pytest.raises(ValidationError):
        AppSettings.from_env({"BULK_COLLECT_INCOMPLETE_TTL_DAYS": "91"})

    repo_root = Path(__file__).resolve().parents[1]
    expected_pairs = (
        ("BULK_COLLECT_AUTO_CLEANUP_ENABLED", "1"),
        ("BULK_COLLECT_KEEP_CURRENT_MONTH", "3"),
        ("BULK_COLLECT_KEEP_HISTORY_MONTH", "1"),
        ("BULK_COLLECT_INCOMPLETE_TTL_DAYS", "3"),
    )
    for cf in (repo_root / "docker-compose.yml", repo_root / "docker-compose.prod.yml"):
        content = cf.read_text(encoding="utf-8")
        for key, default_val in expected_pairs:
            assert f"{key}: ${{{key}:-{default_val}}}" in content, (cf.name, key)

    for ef in (
        repo_root / ".env.example",
        repo_root / "deploy" / ".env.docker.example",
        repo_root / "deploy" / ".env.docker.dev.example",
    ):
        lines = ef.read_text(encoding="utf-8").splitlines()
        kv_lines = {
            ln.split("=", 1)[0]: ln
            for ln in lines
            if ln and not ln.lstrip().startswith("#") and "=" in ln
        }
        for key, default_val in expected_pairs:
            assert kv_lines.get(key) == f"{key}={default_val}", (ef.as_posix(), key, kv_lines.get(key))
            assert "#" not in kv_lines[key], (ef.as_posix(), kv_lines[key])


def test_w35_13_02_current_month_keep_3_history_keep_1_and_dry_run_vs_execute(tmp_path: Path) -> None:
    """验证当月留最新 3 份、历史月各留最新 1 份、单月仅存 1 份绝不删；dry_run 零删除，执行同步删磁盘与注册表。"""
    app = _build_app(tmp_path)
    svc = app.state.backend_ctx.bulk_collector
    now_bj = datetime(2026, 12, 29, 12, 0, tzinfo=BEIJING_TZ)

    # 当月 2026-12：5 份完整批次（保留最新 3 份：c3/c4/c5，清理 c1/c2）
    cur_jobs = [
        _seed_disk_job(
            svc,
            job_id=f"bc_202612_c{i}",
            target_month="2026-12",
            status="completed",
            finished_at=now_bj - timedelta(hours=10 - i),
            payload_bytes=1000 * i,
        )
        for i in range(1, 6)
    ]
    # 历史月 2026-11：3 份完整批次（保留最新 1 份：n3，清理 n1/n2）
    nov_jobs = [
        _seed_disk_job(
            svc,
            job_id=f"bc_202611_n{i}",
            target_month="2026-11",
            status="completed",
            finished_at=now_bj - timedelta(days=30 - i),
            payload_bytes=2000 * i,
        )
        for i in range(1, 4)
    ]
    # 历史月 2026-10：仅存 1 份完整批次（绝不删除）
    oct_job = _seed_disk_job(
        svc,
        job_id="bc_202610_o1",
        target_month="2026-10",
        status="completed",
        finished_at=now_bj - timedelta(days=60),
        payload_bytes=5000,
    )

    # 1. dry_run=True：零删除，精确列出 4 份候选与预计释放字节数
    preview = svc.execute_retention_cleanup(tenant_id="tenant_a", dry_run=True, now=now_bj)
    assert preview["dry_run"] is True
    assert preview["current_month"] == "2026-12"
    assert preview["deleted_count"] == 0
    assert preview["kept_count"] == 5  # c3, c4, c5, n3, o1
    cand_ids = {c["job_id"] for c in preview["candidates"]}
    assert cand_ids == {"bc_202612_c1", "bc_202612_c2", "bc_202611_n1", "bc_202611_n2"}
    assert preview["reclaimable_bytes"] == sum(c["size_bytes"] for c in preview["candidates"])
    assert preview["reclaimable_bytes"] > 9000
    for j in (*cur_jobs, *nov_jobs, oct_job):
        assert j.job_id in svc._jobs
        assert j.batch_dir.is_dir()

    # 2. dry_run=False：同步清理磁盘目录与内存注册表，锚点与当月窗口完整保留
    executed = svc.execute_retention_cleanup(tenant_id="tenant_a", dry_run=False, now=now_bj)
    assert executed["dry_run"] is False
    assert executed["deleted_count"] == 4
    assert set(executed["deleted_job_ids"]) == cand_ids
    assert executed["freed_bytes"] == preview["reclaimable_bytes"]
    for jid in cand_ids:
        assert jid not in svc._jobs
    for j in (cur_jobs[0], cur_jobs[1], nov_jobs[0], nov_jobs[1]):
        assert not j.batch_dir.exists()
    for kept in (cur_jobs[2], cur_jobs[3], cur_jobs[4], nov_jobs[2], oct_job):
        assert kept.job_id in svc._jobs
        assert kept.batch_dir.is_dir()

    # 3. 二次清理：无冗余可清，单月仅存 1 份仍绝不删
    second = svc.execute_retention_cleanup(tenant_id="tenant_a", dry_run=False, now=now_bj)
    assert second["candidates"] == []
    assert second["deleted_count"] == 0
    assert second["kept_count"] == 5


def test_w35_13_03_protected_active_auto_retry_incomplete_ttl_and_symlink_safety(tmp_path: Path) -> None:
    """验证 4 条防误删红线：运行/排队/自动补采中绝不删、残缺超期清理、未超期保留、越界目录拒删。"""
    app = _build_app(tmp_path)
    svc = app.state.backend_ctx.bulk_collector
    now_bj = datetime(2026, 12, 29, 12, 0, tzinfo=BEIJING_TZ)

    # 1. 运行中 / 排队中 / 自动补采等待中（即使 10 天前结束）绝不删
    j_running = _seed_disk_job(
        svc, job_id="bc_running_1", status="running", finished_at=now_bj - timedelta(days=10)
    )
    j_queued = _seed_disk_job(
        svc, job_id="bc_queued_1", status="queued", finished_at=now_bj - timedelta(days=10)
    )
    j_auto_retry = _seed_disk_job(
        svc,
        job_id="bc_autoretry_1",
        status="partial_failed",
        finished_at=now_bj - timedelta(days=10),
        auto_retry_scheduled_at=(now_bj + timedelta(minutes=3)).astimezone(timezone.utc).isoformat(),
    )

    # 2. 残缺/失败/已中断终态：超过 3 天可清，未超过 3 天保留
    j_old_partial = _seed_disk_job(
        svc, job_id="bc_old_partial", status="partial_failed", finished_at=now_bj - timedelta(days=4)
    )
    j_old_failed = _seed_disk_job(
        svc, job_id="bc_old_failed", status="failed", finished_at=now_bj - timedelta(days=5)
    )
    j_old_cancelled = _seed_disk_job(
        svc, job_id="bc_old_cancelled", status="cancelled", finished_at=now_bj - timedelta(days=3, minutes=1)
    )
    j_fresh_partial = _seed_disk_job(
        svc, job_id="bc_fresh_partial", status="partial_failed", finished_at=now_bj - timedelta(days=1)
    )

    # 3. 路径逃逸红线 ④：构造指向 downloads 外部目录的非法 batch_dir，必须被拒删且外部目录完好
    outside_dir = tmp_path / "outside_precious_dir"
    outside_dir.mkdir(parents=True, exist_ok=True)
    precious_file = outside_dir / "keep_me.txt"
    precious_file.write_text("do not delete", encoding="utf-8")
    j_escape = _seed_disk_job(
        svc, job_id="bc_escape_dir", status="failed", finished_at=now_bj - timedelta(days=10)
    )
    j_escape.batch_dir = outside_dir

    result = svc.execute_retention_cleanup(tenant_id="tenant_a", dry_run=False, now=now_bj)
    assert set(result["deleted_job_ids"]) == {"bc_old_partial", "bc_old_failed", "bc_old_cancelled"}
    assert result["deleted_count"] == 3
    for removed in (j_old_partial, j_old_failed, j_old_cancelled):
        assert removed.job_id not in svc._jobs
        assert not removed.batch_dir.exists()
    for kept in (j_running, j_queued, j_auto_retry, j_fresh_partial, j_escape):
        assert kept.job_id in svc._jobs
    assert j_running.batch_dir.is_dir()
    assert j_queued.batch_dir.is_dir()
    assert j_auto_retry.batch_dir.is_dir()
    assert j_fresh_partial.batch_dir.is_dir()
    assert outside_dir.is_dir() and precious_file.is_file()


def test_w35_13_04_auto_cleanup_on_completed_and_exception_isolated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证开启自动清理后仅在 completed(24/24) 时自动清理旧批次，且清理异常不影响主采集结果。"""
    app = _build_app(
        tmp_path,
        BULK_COLLECT_AUTO_CLEANUP_ENABLED="1",
        BULK_COLLECT_KEEP_CURRENT_MONTH="2",
        BULK_COLLECT_KEEP_HISTORY_MONTH="1",
    )
    ctx = app.state.backend_ctx
    svc = ctx.bulk_collector
    users = _seed_tenant(ctx, "tenant_a")
    adm_user, adm_pw = users["adm"]
    adm_tok, _ = ctx.auth_store.issue_access_token(adm_user)
    adm_hdr = _hdr(adm_tok)
    xlsx = _xlsx_bytes(3)
    now_bj = datetime.now(BEIJING_TZ)
    cur_month = now_bj.strftime("%Y-%m")

    # 预先在当月落盘 2 份完整旧批次
    old_1 = _seed_disk_job(
        svc,
        job_id="bc_auto_old_1",
        owner_user_id=adm_user.user_id,
        target_month=cur_month,
        status="completed",
        finished_at=now_bj - timedelta(hours=4),
    )
    old_2 = _seed_disk_job(
        svc,
        job_id="bc_auto_old_2",
        owner_user_id=adm_user.user_id,
        target_month=cur_month,
        status="completed",
        finished_at=now_bj - timedelta(hours=2),
    )

    fail_switch = {"partial": False}

    async def _runner(**kwargs: Any) -> dict[str, Any]:
        batch_dir = Path(kwargs["batch_dir"])
        batch_dir.mkdir(parents=True, exist_ok=True)
        items: list[dict[str, Any]] = []
        for idx, spec in enumerate(REPORT_CATALOG):
            st = new_item_state(spec, kwargs["target_month"], kwargs["area_code"])
            if fail_switch["partial"] and idx == 0:
                st.update({"status": "failed", "attempts": 3, "error": "模拟失败"})
            else:
                fname = build_output_filename(spec, kwargs["target_month"], kwargs["area_code"])
                (batch_dir / fname).write_bytes(xlsx)
                st.update({"status": "success", "filename": fname, "size_bytes": len(xlsx), "row_count": 3})
            items.append(st)
        manifest = build_manifest(
            job_id=kwargs["job_id"],
            tenant_id=kwargs["tenant_id"],
            target_month=kwargs["target_month"],
            area_code=kwargs["area_code"],
            download_dir=kwargs["download_dir"],
            items=items,
        )
        write_manifest_atomic(batch_dir, manifest)
        return manifest

    svc.runner = _runner

    with TestClient(app) as client:
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client, adm_hdr, adm_pw, cid)
        payload = {
            "target_month": cur_month,
            "area_code": "QY1201",
            "subdir": "",
            "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
        }

        # 1. partial_failed 结束时不触发自动清理（old_1 / old_2 均仍在）
        fail_switch["partial"] = True
        j_part = client.post("/api/v1/bulk-collect/jobs", json=payload, headers=adm_hdr).json()["job_id"]
        for _ in range(100):
            if client.get(f"/api/v1/bulk-collect/jobs/{j_part}", headers=adm_hdr).json()["status"] == "partial_failed":
                break
            time.sleep(0.02)
        assert old_1.job_id in svc._jobs and old_1.batch_dir.is_dir()
        assert old_2.job_id in svc._jobs and old_2.batch_dir.is_dir()

        # 2. completed(24/24) 结束时自动触发清理：当月 keep=2，清理最旧的 old_1，保留 old_2 与新批次
        fail_switch["partial"] = False
        j_new = client.post("/api/v1/bulk-collect/jobs", json=payload, headers=adm_hdr).json()["job_id"]
        for _ in range(100):
            st = client.get(f"/api/v1/bulk-collect/jobs/{j_new}", headers=adm_hdr).json()
            if st["status"] == "completed":
                break
            time.sleep(0.02)
        assert old_1.job_id not in svc._jobs
        assert not old_1.batch_dir.exists()
        assert old_2.job_id in svc._jobs and old_2.batch_dir.is_dir()
        assert j_new in svc._jobs

        # 3. 自动清理内部异常必须被捕获隔离，绝不影响主采数 completed 结果
        def _boom(**_kw: Any) -> dict[str, Any]:
            raise RuntimeError("模拟磁盘清理异常")

        monkeypatch.setattr(svc, "execute_retention_cleanup", _boom)
        j_safe = client.post("/api/v1/bulk-collect/jobs", json=payload, headers=adm_hdr).json()["job_id"]
        for _ in range(100):
            st_safe = client.get(f"/api/v1/bulk-collect/jobs/{j_safe}", headers=adm_hdr).json()
            if st_safe["status"] == "completed":
                break
            time.sleep(0.02)
        assert st_safe["status"] == "completed"
        assert st_safe["summary"]["success"] == len(REPORT_CATALOG)


def test_w35_13_05_cleanup_api_rbac_isolation_and_readonly_key_blocked(tmp_path: Path) -> None:
    """验证 POST /api/v1/bulk-collect/cleanup：干跑/执行、租户与归属隔离、只读 X-API-Key 返回 401。"""
    api_key = f"w35_13_read_{secrets.token_hex(12)}"
    app = _build_app(
        tmp_path,
        BULK_COLLECT_READ_API_KEY=api_key,
        BULK_COLLECT_READ_API_TENANT_ID="tenant_a",
        BULK_COLLECT_KEEP_HISTORY_MONTH="1",
    )
    ctx = app.state.backend_ctx
    svc = ctx.bulk_collector
    users_a = _seed_tenant(ctx, "tenant_a")
    users_b = _seed_tenant(ctx, "tenant_b")
    adm_a, _ = users_a["adm"]
    usr_a, _ = users_a["usr"]
    adm_b, _ = users_b["adm"]

    adm_a_hdr = _hdr(ctx.auth_store.issue_access_token(adm_a)[0])
    usr_a_hdr = _hdr(ctx.auth_store.issue_access_token(usr_a)[0])
    adm_b_hdr = _hdr(ctx.auth_store.issue_access_token(adm_b)[0])
    now_bj = datetime.now(BEIJING_TZ)

    # tenant_a / USER 拥有 2 份 2025-08 历史月完整批次（u1 冗余，u2 保留）
    u1 = _seed_disk_job(
        svc, job_id="bc_ta_u1", tenant_id="tenant_a", owner_user_id=usr_a.user_id,
        target_month="2025-08", status="completed", finished_at=now_bj - timedelta(days=90),
    )
    u2 = _seed_disk_job(
        svc, job_id="bc_ta_u2", tenant_id="tenant_a", owner_user_id=usr_a.user_id,
        target_month="2025-08", status="completed", finished_at=now_bj - timedelta(days=89),
    )
    # tenant_a / ADMIN 拥有 2 份 2025-07 历史月完整批次（a1 冗余，a2 保留）
    a1 = _seed_disk_job(
        svc, job_id="bc_ta_a1", tenant_id="tenant_a", owner_user_id=adm_a.user_id,
        target_month="2025-07", status="completed", finished_at=now_bj - timedelta(days=120),
    )
    a2 = _seed_disk_job(
        svc, job_id="bc_ta_a2", tenant_id="tenant_a", owner_user_id=adm_a.user_id,
        target_month="2025-07", status="completed", finished_at=now_bj - timedelta(days=119),
    )
    # tenant_b 拥有 2 份 2025-07 历史月完整批次（跨租户绝不受 tenant_a 清理影响）
    b1 = _seed_disk_job(
        svc, job_id="bc_tb_b1", tenant_id="tenant_b", owner_user_id=adm_b.user_id,
        target_month="2025-07", status="completed", finished_at=now_bj - timedelta(days=120),
    )
    b2 = _seed_disk_job(
        svc, job_id="bc_tb_b2", tenant_id="tenant_b", owner_user_id=adm_b.user_id,
        target_month="2025-07", status="completed", finished_at=now_bj - timedelta(days=119),
    )

    with TestClient(app) as client:
        # 1. 只读 X-API-Key 禁止访问清理写接口（401）
        r_key = client.post(
            "/api/v1/bulk-collect/cleanup",
            json={"dry_run": True},
            headers={"X-API-Key": api_key},
        )
        assert r_key.status_code == 401
        assert api_key not in r_key.text

        # 2. 非法额外字段拒绝（422）
        assert (
            client.post(
                "/api/v1/bulk-collect/cleanup",
                json={"dry_run": True, "unknown": 1},
                headers=adm_a_hdr,
            ).status_code
            == 422
        )

        # 3. USER 仅可预览与清理自己的冗余批次，不影响 ADMIN 与 tenant_b
        r_usr_dry = client.post("/api/v1/bulk-collect/cleanup", json={"dry_run": True}, headers=usr_a_hdr)
        assert r_usr_dry.status_code == 200, r_usr_dry.text
        d_usr_dry = r_usr_dry.json()
        assert [c["job_id"] for c in d_usr_dry["candidates"]] == ["bc_ta_u1"]
        assert d_usr_dry["deleted_count"] == 0
        assert u1.batch_dir.is_dir()

        r_usr_exec = client.post("/api/v1/bulk-collect/cleanup", json={"dry_run": False}, headers=usr_a_hdr)
        assert r_usr_exec.status_code == 200, r_usr_exec.text
        assert r_usr_exec.json()["deleted_count"] == 1
        assert not u1.batch_dir.exists()
        assert u2.batch_dir.is_dir()
        assert a1.batch_dir.is_dir() and a2.batch_dir.is_dir()
        assert b1.batch_dir.is_dir() and b2.batch_dir.is_dir()

        # 4. ADMIN 清理 tenant_a 剩余冗余批次，仍完全隔离 tenant_b
        r_adm_exec = client.post("/api/v1/bulk-collect/cleanup", json={"dry_run": False}, headers=adm_a_hdr)
        assert r_adm_exec.status_code == 200, r_adm_exec.text
        assert r_adm_exec.json()["deleted_count"] == 1
        assert r_adm_exec.json()["deleted_job_ids"] == ["bc_ta_a1"]
        assert not a1.batch_dir.exists()
        assert a2.batch_dir.is_dir()
        assert b1.batch_dir.is_dir() and b2.batch_dir.is_dir()

        # 5. tenant_b 自身批次仍完好可被 tenant_b 管理员预览
        r_b_dry = client.post("/api/v1/bulk-collect/cleanup", json={"dry_run": True}, headers=adm_b_hdr)
        assert r_b_dry.status_code == 200
        assert [c["job_id"] for c in r_b_dry.json()["candidates"]] == ["bc_tb_b1"]
