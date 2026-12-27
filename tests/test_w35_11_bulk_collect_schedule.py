# -*- coding: utf-8 -*-
"""W35.11 · 批量直采定时自动采集调度与配置 API 单元测试。"""
from __future__ import annotations

import asyncio
from datetime import date, datetime, timezone
import io
import json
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
from backend.bulk_collector import (
    BulkCollectScheduleUpdateRequest,
    compute_next_run_at,
    normalize_schedule_run_times,
    resolve_scheduled_target_month,
)
from core.credential_vault import CredentialVault
from core.direct_collector import (
    BEIJING_TZ,
    REPORT_CATALOG,
    build_manifest,
    build_output_filename,
    resolve_collection_period,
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


def _seed_tenant(ctx: Any, tenant_id: str) -> dict[str, tuple[Any, str]]:
    ctx.auth_store.ensure_tenant(tenant_id, name=f"租户-{tenant_id}")
    out: dict[str, tuple[Any, str]] = {}
    for uname, role in (("adm", "ADMIN"), ("usr", "USER")):
        pw = f"W3511-{uname}-{secrets.token_hex(4)}Aa1!"
        user = ctx.auth_store.create_user(
            tenant_id=tenant_id,
            username=uname,
            password=pw,
            role=role,
            display_name=f"{tenant_id}-{uname}",
        )
        out[uname] = (user, pw)
    return out


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _create_credential(
    client: TestClient,
    admin_hdr: dict[str, str],
    admin_pw: str,
    credential_id: str,
    username: str,
    password: str,
) -> None:
    resp = client.post(
        "/api/v1/tenant/vault/credentials",
        json={
            "current_password": admin_pw,
            "credential_id": credential_id,
            "display_name": f"定时账号-{credential_id}",
            "allowlist_profile_id": "builtin_range",
            "login_url_pattern": "/",
            "username": username,
            "password": password,
            "allowed_roles": ["USER", "ADMIN"],
            "valid_days": 60,
        },
        headers=admin_hdr,
    )
    assert resp.status_code == 201, resp.text


def _fast_success_runner(recorded_calls: list[dict[str, Any]], *, block_event: asyncio.Event | None = None):
    xlsx = _xlsx_bytes(4)

    async def _runner(**kwargs: Any) -> dict[str, Any]:
        recorded_calls.append(
            {
                "job_id": kwargs["job_id"],
                "tenant_id": kwargs["tenant_id"],
                "target_month": kwargs["target_month"],
                "area_code": kwargs["area_code"],
                "credentials": dict(kwargs["credentials"]),
            }
        )
        if block_event is not None:
            await block_event.wait()
        batch_dir: Path = kwargs["batch_dir"]
        manifest0 = json.loads((batch_dir / "manifest.json").read_text(encoding="utf-8"))
        items = manifest0["reports"]
        for spec, it in zip(REPORT_CATALOG, items):
            fname = build_output_filename(spec, kwargs["target_month"], kwargs["area_code"])
            (batch_dir / fname).write_bytes(xlsx)
            it.update(
                {
                    "status": "success",
                    "filename": fname,
                    "size_bytes": len(xlsx),
                    "sha256": "ok",
                    "row_count": 4,
                    "attempts": 1,
                    "duration_ms": 5,
                }
            )
            if kwargs.get("progress_cb"):
                kwargs["progress_cb"](dict(it))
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

    return _runner


def test_w35_11_01_month_strategy_cross_month_and_cross_year() -> None:
    """W35.11 · 跨月推导：1 号推上月（含 1 月 1 日跨年推上年 12 月），2 号至月底推当月。"""
    # 1 月 1 日跨年推上年 12 月（且 resolve_collection_period 采完整 12 月月结）
    jan1 = datetime(2026, 1, 1, 9, 30, tzinfo=BEIJING_TZ)
    m_jan1 = resolve_scheduled_target_month(jan1)
    assert m_jan1 == "2025-12"
    p_jan1 = resolve_collection_period(m_jan1, now=jan1)
    assert (p_jan1.current_start, p_jan1.current_end) == (date(2025, 12, 1), date(2025, 12, 31))

    # 3 月 1 日推 2 月（平年 28 天 / 闰年 29 天）
    mar1_2026 = datetime(2026, 3, 1, 9, 30, tzinfo=BEIJING_TZ)
    assert resolve_scheduled_target_month(mar1_2026) == "2026-02"
    p_feb = resolve_collection_period("2026-02", now=mar1_2026)
    assert (p_feb.current_start, p_feb.current_end) == (date(2026, 2, 1), date(2026, 2, 28))

    mar1_2024 = datetime(2024, 3, 1, 9, 30, tzinfo=BEIJING_TZ)
    assert resolve_scheduled_target_month(mar1_2024) == "2024-02"

    # 12 月 1 日推 11 月
    assert resolve_scheduled_target_month(datetime(2026, 12, 1, 16, 30, tzinfo=BEIJING_TZ)) == "2026-11"

    # 2 号起推当月（采月初至昨日 T-1）
    dec2 = datetime(2026, 12, 2, 9, 30, tzinfo=BEIJING_TZ)
    m_dec2 = resolve_scheduled_target_month(dec2)
    assert m_dec2 == "2026-12"
    p_dec2 = resolve_collection_period(m_dec2, now=dec2)
    assert (p_dec2.current_start, p_dec2.current_end) == (date(2026, 12, 1), date(2026, 12, 1))

    # 月末推当月
    assert resolve_scheduled_target_month(datetime(2026, 12, 31, 16, 30, tzinfo=BEIJING_TZ)) == "2026-12"

    # UTC 跨零点（2026-12-31 16:30 UTC == 北京 2027-01-01 00:30+08:00 -> 1 月 1 日 -> 2026-12）
    utc_cross_year = datetime(2026, 12, 31, 16, 30, tzinfo=timezone.utc)
    assert resolve_scheduled_target_month(utc_cross_year) == "2026-12"


def test_w35_11_02_run_times_validation_schema_and_next_run_at() -> None:
    """W35.11 · 执行时刻校验去重排序、extra='forbid' 与下次预计触发时间（北京时间）。"""
    assert normalize_schedule_run_times(["16:30", "09:30", "09:30"]) == ["09:30", "16:30"]
    assert normalize_schedule_run_times(["23:59", "00:00", "12:15", "08:05"]) == [
        "00:00",
        "08:05",
        "12:15",
        "23:59",
    ]
    for bad in ([], ["9:30"], ["24:00"], ["12:60"], ["abc"], ["08:00", "09:00", "10:00", "11:00", "12:00"]):
        with pytest.raises(ValueError):
            normalize_schedule_run_times(bad)

    # extra="forbid" 拦截未知字段
    with pytest.raises(ValidationError):
        BulkCollectScheduleUpdateRequest.model_validate(
            {
                "enabled": False,
                "run_times": ["09:30"],
                "area_code": "QY1201",
                "credentials": {"bi": "", "pos": "", "ec": ""},
                "unknown_extra": 123,
            }
        )

    # 启用态缺凭证拒绝
    with pytest.raises(ValidationError):
        BulkCollectScheduleUpdateRequest.model_validate(
            {
                "enabled": True,
                "run_times": ["09:30"],
                "area_code": "QY1201",
                "credentials": {"bi": "c1", "pos": "", "ec": "c3"},
            }
        )

    # next_run_at 计算
    assert compute_next_run_at(["09:30", "16:30"], enabled=False) is None
    now_morning = datetime(2026, 12, 27, 8, 15, tzinfo=BEIJING_TZ)
    assert compute_next_run_at(["09:30", "16:30"], enabled=True, now=now_morning) == "2026-12-27T09:30:00+08:00"
    now_at_slot = datetime(2026, 12, 27, 9, 30, 12, tzinfo=BEIJING_TZ)
    assert (
        compute_next_run_at(
            ["09:30", "16:30"],
            enabled=True,
            last_slot_key="2026-12-27 09:30",
            now=now_at_slot,
        )
        == "2026-12-27T16:30:00+08:00"
    )
    now_night = datetime(2026, 12, 27, 20, 0, tzinfo=BEIJING_TZ)
    assert compute_next_run_at(["09:30", "16:30"], enabled=True, now=now_night) == "2026-12-28T09:30:00+08:00"


def test_w35_11_03_scheduler_env_defaults_and_compose_passthrough() -> None:
    """W35.11 · 调度器环境变量：代码默认关闭（不污染单测），容器编排与 .env 模板默认开启且无行尾注释。"""
    assert AppSettings.from_env({}).bulk_collect_scheduler_enabled is False
    assert AppSettings.from_env({"BULK_COLLECT_SCHEDULER_ENABLED": "1"}).bulk_collect_scheduler_enabled is True
    assert AppSettings.from_env({"BULK_COLLECT_SCHEDULER_ENABLED": "0"}).bulk_collect_scheduler_enabled is False

    repo_root = Path(__file__).resolve().parents[1]
    for compose_name in ("docker-compose.yml", "docker-compose.prod.yml"):
        raw = (repo_root / compose_name).read_text(encoding="utf-8")
        assert "BULK_COLLECT_SCHEDULER_ENABLED: ${BULK_COLLECT_SCHEDULER_ENABLED:-1}" in raw, compose_name

    for env_path in (
        repo_root / ".env.example",
        repo_root / "deploy" / ".env.docker.example",
        repo_root / "deploy" / ".env.docker.dev.example",
    ):
        lines = env_path.read_text(encoding="utf-8").splitlines()
        kv = {
            ln.split("=", 1)[0]: ln
            for ln in lines
            if ln and not ln.lstrip().startswith("#") and "=" in ln
        }
        assert kv["BULK_COLLECT_SCHEDULER_ENABLED"] == "BULK_COLLECT_SCHEDULER_ENABLED=1", env_path.as_posix()
        assert "#" not in kv["BULK_COLLECT_SCHEDULER_ENABLED"]


def test_w35_11_04_schedule_api_rbac_readonly_key_blocked_and_disk_reload(tmp_path: Path) -> None:
    """W35.11 · 定时配置 REST API：RBAC（USER 只读、只读 X-API-Key 401）、凭证归属校验、落盘重载与立即试跑。"""
    jwt_secret = AuthStore.generate_jwt_secret()
    hmac_secret = ApprovalAuthority.generate_hmac_secret()
    vault_key = CredentialVault.generate_master_key()
    api_key = f"w35_11_ro_key_{secrets.token_hex(12)}"

    app1 = _build_app(
        tmp_path,
        jwt_secret=jwt_secret,
        approval_hmac_secret=hmac_secret,
        vault_master_key=vault_key,
        BULK_COLLECT_READ_API_KEY=api_key,
        BULK_COLLECT_READ_API_TENANT_ID="tenant_a",
    )
    ctx1 = app1.state.backend_ctx
    users_a = _seed_tenant(ctx1, "tenant_a")
    users_b = _seed_tenant(ctx1, "tenant_b")
    adm_a_user, adm_a_pw = users_a["adm"]
    usr_a_user, _ = users_a["usr"]
    adm_b_user, adm_b_pw = users_b["adm"]

    adm_a_hdr = _hdr(ctx1.auth_store.issue_access_token(adm_a_user)[0])
    usr_a_hdr = _hdr(ctx1.auth_store.issue_access_token(usr_a_user)[0])
    adm_b_hdr = _hdr(ctx1.auth_store.issue_access_token(adm_b_user)[0])
    key_hdr = {"X-API-Key": api_key}

    recorded: list[dict[str, Any]] = []
    ctx1.bulk_collector.runner = _fast_success_runner(recorded)
    secret_pass = "SCHED-SECRET-PASS-8899!"

    with TestClient(app1) as client:
        for cid in ("sched_bi", "sched_pos", "sched_ec"):
            _create_credential(client, adm_a_hdr, adm_a_pw, cid, "u_sched_a", secret_pass)
        for cid in ("sched_bi_b", "sched_pos_b", "sched_ec_b"):
            _create_credential(client, adm_b_hdr, adm_b_pw, cid, "u_sched_b", secret_pass)

        # 1. 默认未配置状态
        r_default = client.get("/api/v1/bulk-collect/schedule", headers=adm_a_hdr)
        assert r_default.status_code == 200, r_default.text
        body0 = r_default.json()
        assert body0["enabled"] is False
        assert body0["run_times"] == ["09:30", "16:30"]
        assert body0["area_code"] == "QY1201"
        assert body0["month_strategy"] == "auto_t_minus_1"
        assert body0["next_run_at"] is None
        assert body0["scheduler_enabled"] is False

        # 2. 安全边界：未登录 & 只读 X-API-Key 对全部 3 个定时端点均返回 401
        valid_put_body = {
            "enabled": True,
            "run_times": ["16:30", "09:30", "09:30"],
            "area_code": "QY1201",
            "credentials": {"bi": "sched_bi", "pos": "sched_pos", "ec": "sched_ec"},
            "month_strategy": "auto_t_minus_1",
        }
        for hdrs in ({}, key_hdr):
            assert client.get("/api/v1/bulk-collect/schedule", headers=hdrs).status_code == 401
            assert client.put("/api/v1/bulk-collect/schedule", json=valid_put_body, headers=hdrs).status_code == 401
            assert client.post("/api/v1/bulk-collect/schedule/run-now", headers=hdrs).status_code == 401

        # 3. RBAC：普通用户可读不可写/不可试跑
        assert client.get("/api/v1/bulk-collect/schedule", headers=usr_a_hdr).status_code == 200
        assert client.put("/api/v1/bulk-collect/schedule", json=valid_put_body, headers=usr_a_hdr).status_code == 403
        assert client.post("/api/v1/bulk-collect/schedule/run-now", headers=usr_a_hdr).status_code == 403

        # 4. 启用态跨租户凭证与不存在凭证被拒绝（404）
        cross_body = dict(
            valid_put_body,
            credentials={"bi": "sched_bi_b", "pos": "sched_pos", "ec": "sched_ec"},
        )
        assert client.put("/api/v1/bulk-collect/schedule", json=cross_body, headers=adm_a_hdr).status_code == 404
        missing_body = dict(
            valid_put_body,
            credentials={"bi": "no_such_cred", "pos": "sched_pos", "ec": "sched_ec"},
        )
        assert client.put("/api/v1/bulk-collect/schedule", json=missing_body, headers=adm_a_hdr).status_code == 404

        # 5. ADMIN 保存合法启用配置（去重排序、落盘 JSON 且零明文密码）
        r_save = client.put("/api/v1/bulk-collect/schedule", json=valid_put_body, headers=adm_a_hdr)
        assert r_save.status_code == 200, r_save.text
        saved = r_save.json()
        assert saved["enabled"] is True
        assert saved["run_times"] == ["09:30", "16:30"]
        assert saved["credentials"] == {"bi": "sched_bi", "pos": "sched_pos", "ec": "sched_ec"}
        assert saved["next_run_at"] is not None and saved["next_run_at"].endswith("+08:00")
        assert secret_pass not in r_save.text

        sched_file = tmp_path / "data" / "bulk_collect_schedules" / "tenant_a.json"
        assert sched_file.is_file()
        disk_raw = sched_file.read_text(encoding="utf-8")
        assert secret_pass not in disk_raw
        assert "u_sched_a" not in disk_raw
        assert not sched_file.read_bytes().startswith(b"\xef\xbb\xbf")
        assert b"\r" not in sched_file.read_bytes()

        # 6. ADMIN 立即试跑一次并自动同步终态
        r_run = client.post("/api/v1/bulk-collect/schedule/run-now", headers=adm_a_hdr)
        assert r_run.status_code == 200, r_run.text
        run_data = r_run.json()
        run_job_id = run_data["job"]["job_id"]
        assert run_data["target_month"] == resolve_scheduled_target_month()
        assert run_data["schedule"]["last_job_id"] == run_job_id

        for _ in range(100):
            cur_job = client.get(f"/api/v1/bulk-collect/jobs/{run_job_id}", headers=adm_a_hdr).json()
            if cur_job["status"] in ("completed", "partial_failed", "failed"):
                break
            time.sleep(0.02)

        r_after = client.get("/api/v1/bulk-collect/schedule", headers=adm_a_hdr).json()
        assert r_after["last_job_id"] == run_job_id
        assert r_after["last_status"] == "completed"
        assert r_after["last_triggered_at"] is not None

        # 租户隔离：tenant_b 看不到 tenant_a 的定时配置
        r_b = client.get("/api/v1/bulk-collect/schedule", headers=adm_b_hdr).json()
        assert r_b["tenant_id"] == "tenant_b"
        assert r_b["enabled"] is False
        assert r_b["last_job_id"] is None

    # 7. 容器重启模拟：新建应用从磁盘自动重载定时配置与最近执行状态
    app2 = _build_app(
        tmp_path,
        jwt_secret=jwt_secret,
        approval_hmac_secret=hmac_secret,
        vault_master_key=vault_key,
    )
    with TestClient(app2) as client2:
        r_reloaded = client2.get("/api/v1/bulk-collect/schedule", headers=adm_a_hdr)
        assert r_reloaded.status_code == 200, r_reloaded.text
        reloaded = r_reloaded.json()
        assert reloaded["enabled"] is True
        assert reloaded["run_times"] == ["09:30", "16:30"]
        assert reloaded["credentials"] == {"bi": "sched_bi", "pos": "sched_pos", "ec": "sched_ec"}
        assert reloaded["last_job_id"] == run_job_id
        assert reloaded["last_status"] == "completed"
        assert reloaded["next_run_at"] is not None


def test_w35_11_05_scheduler_tick_same_slot_once_anti_reentry_and_lifecycle(tmp_path: Path) -> None:
    """W35.11 · 调度触发：跨年 1 月 1 日/2 号推导、同槽位防重、运行中防重入跳过及后台循环启停。"""
    jwt_secret = AuthStore.generate_jwt_secret()
    hmac_secret = ApprovalAuthority.generate_hmac_secret()
    vault_key = CredentialVault.generate_master_key()

    app = _build_app(
        tmp_path,
        jwt_secret=jwt_secret,
        approval_hmac_secret=hmac_secret,
        vault_master_key=vault_key,
        BULK_COLLECT_SCHEDULER_ENABLED="1",
    )
    ctx = app.state.backend_ctx
    users_a = _seed_tenant(ctx, "tenant_a")
    adm_a_user, adm_a_pw = users_a["adm"]
    adm_a_hdr = _hdr(ctx.auth_store.issue_access_token(adm_a_user)[0])

    # 验证开启 BULK_COLLECT_SCHEDULER_ENABLED=1 时，lifespan 自动启动并在退出时优雅停止后台循环
    with TestClient(app) as client:
        assert ctx.bulk_collector._scheduler_task is not None
        assert not ctx.bulk_collector._scheduler_task.done()
        for cid in ("t_bi", "t_pos", "t_ec"):
            _create_credential(client, adm_a_hdr, adm_a_pw, cid, "u_tick", "TickPass1!")
        save_resp = client.put(
            "/api/v1/bulk-collect/schedule",
            json={
                "enabled": True,
                "run_times": ["09:30", "16:30"],
                "area_code": "QY1201",
                "credentials": {"bi": "t_bi", "pos": "t_pos", "ec": "t_ec"},
                "month_strategy": "auto_t_minus_1",
            },
            headers=adm_a_hdr,
        )
        assert save_resp.status_code == 200, save_resp.text
        assert save_resp.json()["scheduler_enabled"] is True
    assert ctx.bulk_collector._scheduler_task is None

    # 在可控事件循环内确定性测试：1 月 1 日跨年、同槽位不重复、2 号当月、运行中防重入跳过
    async def _run_ticks() -> None:
        svc = ctx.bulk_collector
        calls: list[dict[str, Any]] = []
        svc.runner = _fast_success_runner(calls)

        # 1. 未到时刻不触发
        ev_none = svc.tick_schedules(now=datetime(2027, 1, 1, 9, 29, tzinfo=BEIJING_TZ))
        assert ev_none == []
        assert len(calls) == 0

        # 2. 2027-01-01 09:30 跨年触发 -> 采集 2026-12 全月
        ev_jan1 = svc.tick_schedules(now=datetime(2027, 1, 1, 9, 30, 5, tzinfo=BEIJING_TZ))
        assert len(ev_jan1) == 1
        assert ev_jan1[0]["action"] == "triggered"
        assert ev_jan1[0]["target_month"] == "2026-12"
        assert ev_jan1[0]["slot_key"] == "2027-01-01 09:30"
        job1_id = ev_jan1[0]["job_id"]
        if job1_id in svc._tasks:
            await svc._tasks[job1_id]
        assert len(calls) == 1
        assert calls[0]["target_month"] == "2026-12"
        assert svc.get_schedule_dict("tenant_a")["last_status"] == "completed"

        # 3. 同一天同一 HH:MM 槽位再次 tick 不重复触发（含重载磁盘后防重）
        assert svc.tick_schedules(now=datetime(2027, 1, 1, 9, 30, 45, tzinfo=BEIJING_TZ)) == []
        assert len(calls) == 1
        svc._schedules.clear()
        assert svc.reload_schedules_from_disk() == 1
        assert svc.tick_schedules(now=datetime(2027, 1, 1, 9, 30, 55, tzinfo=BEIJING_TZ)) == []
        assert len(calls) == 1

        # 4. 2027-01-02 09:30 触发 -> 推导当月 2027-01（配合阻塞事件模拟运行中防重入）
        block_ev = asyncio.Event()
        svc.runner = _fast_success_runner(calls, block_event=block_ev)
        ev_jan2 = svc.tick_schedules(now=datetime(2027, 1, 2, 9, 30, 0, tzinfo=BEIJING_TZ))
        assert len(ev_jan2) == 1
        assert ev_jan2[0]["action"] == "triggered"
        assert ev_jan2[0]["target_month"] == "2027-01"
        job2_id = ev_jan2[0]["job_id"]
        await asyncio.sleep(0.02)
        assert svc.find_running_job("tenant_a") is not None

        # 5. 运行中到达下一槽位 16:30 -> 跳过并记录 skipped_running（不新起作业）
        ev_skip = svc.tick_schedules(now=datetime(2027, 1, 2, 16, 30, 0, tzinfo=BEIJING_TZ))
        assert len(ev_skip) == 1
        assert ev_skip[0]["action"] == "skipped_running"
        assert ev_skip[0]["running_job_id"] == job2_id
        snap_skip = svc.get_schedule_dict("tenant_a", now=datetime(2027, 1, 2, 16, 30, 10, tzinfo=BEIJING_TZ))
        assert snap_skip["last_status"] == "skipped_running"
        assert snap_skip["last_slot_key"] == "2027-01-02 16:30"
        assert snap_skip["next_run_at"] == "2027-01-03T09:30:00+08:00"
        assert len(calls) == 2

        # 6. 运行中手动试跑返回 409 Conflict
        with pytest.raises(Exception) as conflict_exc:
            svc.trigger_schedule_run_now(user=adm_a_user, now=datetime(2027, 1, 2, 16, 31, tzinfo=BEIJING_TZ))
        assert getattr(conflict_exc.value, "status_code", None) == 409

        # 释放阻塞任务完成收尾
        block_ev.set()
        if job2_id in svc._tasks:
            await svc._tasks[job2_id]

    asyncio.run(_run_ticks())
