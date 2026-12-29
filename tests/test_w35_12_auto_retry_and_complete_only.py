# -*- coding: utf-8 -*-
"""W35.12 · 批量直采双层容错重试（单表递增退避 + 批次自动补采）、pending 兜底重试与 latest?complete_only=true 专项测试。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import secrets
import time
from types import SimpleNamespace
from typing import Any
import zipfile

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from core.credential_vault import CredentialVault
import core.direct_collector as dc
from core.direct_collector import (
    DEFAULT_REPORT_MAX_ATTEMPTS,
    DEFAULT_RETRY_BACKOFF_SEC,
    REPORT_CATALOG,
    build_manifest,
    build_output_filename,
    new_item_state,
    parse_retry_delays_sec,
    resolve_bulk_collect_retry_options,
    run_collect_batch,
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
        pw = f"W3512-{uname}-{secrets.token_hex(4)}Aa1!"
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


def _create_credential(
    client: TestClient,
    adm_hdr: dict[str, str],
    adm_pw: str,
    cid: str,
) -> None:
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


def _wait_job(
    client: TestClient,
    job_id: str,
    hdr: dict[str, str],
    predicate: Any,
    *,
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        resp = client.get(f"/api/v1/bulk-collect/jobs/{job_id}", headers=hdr)
        assert resp.status_code == 200, resp.text
        last = resp.json()
        if predicate(last):
            return last
        time.sleep(0.02)
    raise AssertionError(f"等待作业 {job_id} 状态超时，最后快照: {last}")


def test_w35_12_01_settings_retry_options_and_compose_passthrough() -> None:
    """校验 W35.12 配置默认值、参数边界、解析函数以及 Compose / .env 模板透传。"""
    default_cfg = AppSettings.from_env({})
    assert default_cfg.bulk_collect_report_max_attempts == 3
    assert default_cfg.bulk_collect_retry_backoff_sec == "5,15"
    assert default_cfg.bulk_collect_auto_retry_rounds == 0
    assert default_cfg.bulk_collect_auto_retry_delays_sec == "60,180"
    assert DEFAULT_REPORT_MAX_ATTEMPTS == 3
    assert DEFAULT_RETRY_BACKOFF_SEC == (5.0, 15.0)
    assert resolve_bulk_collect_retry_options(default_cfg) == (3, (5.0, 15.0))

    custom_cfg = AppSettings.from_env(
        {
            "BULK_COLLECT_REPORT_MAX_ATTEMPTS": "4",
            "BULK_COLLECT_RETRY_BACKOFF_SEC": "0.5, 1.5, 3",
            "BULK_COLLECT_AUTO_RETRY_ROUNDS": "2",
            "BULK_COLLECT_AUTO_RETRY_DELAYS_SEC": "30, 90",
        }
    )
    assert custom_cfg.bulk_collect_report_max_attempts == 4
    assert custom_cfg.bulk_collect_retry_backoff_sec == "0.5,1.5,3"
    assert custom_cfg.bulk_collect_auto_retry_rounds == 2
    assert custom_cfg.bulk_collect_auto_retry_delays_sec == "30,90"
    assert resolve_bulk_collect_retry_options(custom_cfg) == (4, (0.5, 1.5, 3.0))
    assert resolve_bulk_collect_retry_options(custom_cfg, max_attempts=2, retry_backoff_sec="0.01,0.02") == (
        2,
        (0.01, 0.02),
    )
    assert parse_retry_delays_sec("0, 0") == (0.0, 0.0)
    assert parse_retry_delays_sec([2, 4.5]) == (2.0, 4.5)

    # 非法范围或格式拒收
    with pytest.raises(ValidationError):
        AppSettings.from_env({"BULK_COLLECT_REPORT_MAX_ATTEMPTS": "0"})
    with pytest.raises(ValidationError):
        AppSettings.from_env({"BULK_COLLECT_REPORT_MAX_ATTEMPTS": "6"})
    with pytest.raises(ValidationError):
        AppSettings.from_env({"BULK_COLLECT_AUTO_RETRY_ROUNDS": "6"})
    with pytest.raises(ValidationError):
        AppSettings.from_env({"BULK_COLLECT_RETRY_BACKOFF_SEC": "-1,5"})
    with pytest.raises(ValidationError):
        AppSettings.from_env({"BULK_COLLECT_AUTO_RETRY_DELAYS_SEC": "abc"})

    # 双 Compose 与三份 .env 模板校验（严禁行尾 # 注释）
    repo_root = Path(__file__).resolve().parents[1]
    compose_expected = (
        ("BULK_COLLECT_REPORT_MAX_ATTEMPTS", "3"),
        ("BULK_COLLECT_RETRY_BACKOFF_SEC", "5,15"),
        ("BULK_COLLECT_AUTO_RETRY_ROUNDS", "2"),
        ("BULK_COLLECT_AUTO_RETRY_DELAYS_SEC", "60,180"),
    )
    for cf in (repo_root / "docker-compose.yml", repo_root / "docker-compose.prod.yml"):
        content = cf.read_text(encoding="utf-8")
        for key, default_val in compose_expected:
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
        for key, default_val in compose_expected:
            assert kv_lines.get(key) == f"{key}={default_val}", (ef.as_posix(), key, kv_lines.get(key))
            assert "#" not in kv_lines[key], (ef.as_posix(), kv_lines[key])


def test_w35_12_02_single_report_3_attempts_escalating_backoff(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 _run_spec 默认 3 次尝试与 5s / 15s 递增退避，首试成功零等待，且支持自定义极速退避。"""
    xlsx = _xlsx_bytes(4)
    recorded_sleeps: list[float] = []
    call_counts: dict[str, int] = {}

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

    async def _fake_launch(_pw: Any, _settings: Any) -> Any:
        return _FakeBrowser()

    async def _fake_resolve_secrets(*_a: Any, **_kw: Any) -> tuple[str, str]:
        return "u_test", "PassSecret1!"

    async def _fake_login_bi(*_a: Any, **_kw: Any) -> tuple[Any, dict[str, str], str]:
        return _FakeCtx(), {"fine_auth_token": "tok"}, "tok"

    async def _fake_fetch_fr(spec: Any, *_a: Any, **_kw: Any) -> bytes:
        rk = spec.report_key
        call_counts[rk] = call_counts.get(rk, 0) + 1
        # bi_4204_current: 首次即成功 -> 零等待
        if rk == "bi_4204_current":
            return xlsx
        # bi_4302_prior: 前 2 次失败，第 3 次成功 -> 依次等待 5s, 15s
        if rk == "bi_4302_prior":
            if call_counts[rk] < 3:
                raise RuntimeError(f"瞬时超时 attempt={call_counts[rk]}")
            return xlsx
        # bi_4203_current: 3 次全失败 -> 依次等待 5s, 15s，第 3 次失败后不再等待
        raise TimeoutError(f"持续失败 attempt={call_counts[rk]}")

    real_sleep = asyncio.sleep

    async def _spy_sleep(sec: float) -> None:
        recorded_sleeps.append(float(sec))
        await real_sleep(0)

    monkeypatch.setattr(dc, "_launch_browser", _fake_launch)
    monkeypatch.setattr(dc, "_resolve_login_secrets", _fake_resolve_secrets)
    monkeypatch.setattr(dc, "_login_bi", _fake_login_bi)
    monkeypatch.setattr(dc, "fetch_bi_finereport_http", _fake_fetch_fr)
    monkeypatch.setattr(dc.asyncio, "sleep", _spy_sleep)

    class _FakeVault:
        def get_credential_summary(self, _cid: str) -> Any:
            return SimpleNamespace(allowlist_profile_id="prof_1")

    class _FakeAllowlist:
        def assert_allowed(self, *_a: Any, **_kw: Any) -> None:
            return None

    # 1. 首试成功表：不调用任何 sleep
    batch_dir_ok = tmp_path / "downloads" / "tenant_a" / "bc_ok"
    batch_dir_ok.mkdir(parents=True, exist_ok=True)
    default_settings = AppSettings.from_env({})
    manifest_ok = asyncio.run(
        run_collect_batch(
            settings=default_settings,
            vault=_FakeVault(),  # type: ignore[arg-type]
            allowlist_guard=_FakeAllowlist(),  # type: ignore[arg-type]
            tenant_id="tenant_a",
            actor_role="ADMIN",
            job_id="bc_ok",
            target_month="2025-12",
            area_code="QY1201",
            credentials={"bi": "c_bi", "pos": "c_pos", "ec": "c_ec"},
            batch_dir=batch_dir_ok,
            download_dir="downloads/tenant_a/bc_ok",
            only_report_keys=["bi_4204_current"],
            login_stagger_sec=0.0,
        )
    )
    by_key_ok = {r["report_key"]: r for r in manifest_ok["reports"]}
    assert by_key_ok["bi_4204_current"]["status"] == "success"
    assert by_key_ok["bi_4204_current"]["attempts"] == 1
    assert recorded_sleeps == []

    # 2. 第 3 次才成功表：默认 3 次尝试，睡眠序列严格为 [5.0, 15.0]
    batch_dir_rec = tmp_path / "downloads" / "tenant_a" / "bc_rec"
    batch_dir_rec.mkdir(parents=True, exist_ok=True)
    manifest_rec = asyncio.run(
        run_collect_batch(
            settings=default_settings,
            vault=_FakeVault(),  # type: ignore[arg-type]
            allowlist_guard=_FakeAllowlist(),  # type: ignore[arg-type]
            tenant_id="tenant_a",
            actor_role="ADMIN",
            job_id="bc_rec",
            target_month="2025-12",
            area_code="QY1201",
            credentials={"bi": "c_bi", "pos": "c_pos", "ec": "c_ec"},
            batch_dir=batch_dir_rec,
            download_dir="downloads/tenant_a/bc_rec",
            only_report_keys=["bi_4302_prior"],
            login_stagger_sec=0.0,
        )
    )
    by_key_rec = {r["report_key"]: r for r in manifest_rec["reports"]}
    assert by_key_rec["bi_4302_prior"]["status"] == "success"
    assert by_key_rec["bi_4302_prior"]["attempts"] == 3
    assert recorded_sleeps == [5.0, 15.0]

    # 3. 3 次全失败表：自定义 settings 退避 [0.01, 0.02]，第 3 次失败后不再等待
    recorded_sleeps.clear()
    batch_dir_fail = tmp_path / "downloads" / "tenant_a" / "bc_fail"
    batch_dir_fail.mkdir(parents=True, exist_ok=True)
    fast_settings = AppSettings.from_env(
        {
            "BULK_COLLECT_REPORT_MAX_ATTEMPTS": "3",
            "BULK_COLLECT_RETRY_BACKOFF_SEC": "0.01,0.02",
        }
    )
    manifest_fail = asyncio.run(
        run_collect_batch(
            settings=fast_settings,
            vault=_FakeVault(),  # type: ignore[arg-type]
            allowlist_guard=_FakeAllowlist(),  # type: ignore[arg-type]
            tenant_id="tenant_a",
            actor_role="ADMIN",
            job_id="bc_fail",
            target_month="2025-12",
            area_code="QY1201",
            credentials={"bi": "c_bi", "pos": "c_pos", "ec": "c_ec"},
            batch_dir=batch_dir_fail,
            download_dir="downloads/tenant_a/bc_fail",
            only_report_keys=["bi_4203_current"],
            login_stagger_sec=0.0,
        )
    )
    by_key_fail = {r["report_key"]: r for r in manifest_fail["reports"]}
    assert by_key_fail["bi_4203_current"]["status"] == "failed"
    assert by_key_fail["bi_4203_current"]["attempts"] == 3
    assert recorded_sleeps == [0.01, 0.02]


def test_w35_12_03_auto_retry_recovers_partial_failed_in_place(tmp_path: Path) -> None:
    """验证非人工中断 partial_failed 自动触发延迟补采，原地仅重采未成功项并最终 completed。"""
    app = _build_app(
        tmp_path,
        BULK_COLLECT_AUTO_RETRY_ROUNDS="2",
        BULK_COLLECT_AUTO_RETRY_DELAYS_SEC="0.12,0.12",
    )
    ctx = app.state.backend_ctx
    users = _seed_tenant(ctx, "tenant_a")
    adm_user, adm_pw = users["adm"]
    adm_tok, _ = ctx.auth_store.issue_access_token(adm_user)
    adm_hdr = _hdr(adm_tok)

    xlsx = _xlsx_bytes(4)
    seen_calls: list[dict[str, Any]] = []
    fail_keys_by_round = [
        {"bi_4302_prior", "ec_task_store_current"},  # 首轮失败 2 张
        {"ec_task_store_current"},  # 第 1 轮自动补采修复 1 张、仍失败 1 张
        set(),  # 第 2 轮自动补采全部修复
    ]

    async def _runner(**kwargs: Any) -> dict[str, Any]:
        round_idx = len(seen_calls)
        only_keys = kwargs.get("only_report_keys")
        seen_calls.append({"round": round_idx, "only_keys": list(only_keys) if only_keys is not None else None})
        fail_set = fail_keys_by_round[min(round_idx, len(fail_keys_by_round) - 1)]
        target_keys = set(only_keys) if only_keys is not None else {s.report_key for s in REPORT_CATALOG}
        prev_by_key = {str(it["report_key"]): dict(it) for it in (kwargs.get("initial_items") or [])}
        batch_dir = Path(kwargs["batch_dir"])
        batch_dir.mkdir(parents=True, exist_ok=True)
        items: list[dict[str, Any]] = []
        await asyncio.sleep(0.02)
        for spec in REPORT_CATALOG:
            if spec.report_key not in target_keys and spec.report_key in prev_by_key:
                items.append(prev_by_key[spec.report_key])
                continue
            st = new_item_state(spec, kwargs["target_month"], kwargs["area_code"])
            if spec.report_key in fail_set:
                st.update({"status": "failed", "attempts": 3, "error": f"模拟弱网失败 r={round_idx}"})
            else:
                fname = build_output_filename(spec, kwargs["target_month"], kwargs["area_code"])
                (batch_dir / fname).write_bytes(xlsx)
                st.update(
                    {
                        "status": "success",
                        "filename": fname,
                        "size_bytes": len(xlsx),
                        "sha256": f"sha-r{round_idx}-{spec.report_key}",
                        "row_count": 4,
                        "attempts": 1,
                        "duration_ms": 20,
                    }
                )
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

    ctx.bulk_collector.runner = _runner

    with TestClient(app) as client:
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client, adm_hdr, adm_pw, cid)

        resp = client.post(
            "/api/v1/bulk-collect/jobs",
            json={
                "target_month": "2025-12",
                "area_code": "QY1201",
                "subdir": "",
                "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
            },
            headers=adm_hdr,
        )
        assert resp.status_code == 201, resp.text
        job_id = resp.json()["job_id"]

        # 首轮结束后立即可观察到 partial_failed 且已排程第 1/2 轮自动补采
        mid = _wait_job(
            client,
            job_id,
            adm_hdr,
            lambda j: j["status"] == "partial_failed" and j.get("auto_retry_scheduled_at") is not None,
        )
        assert mid["auto_retry_count"] == 0
        assert mid["auto_retry_max"] == 2
        assert mid["summary"]["success"] == len(REPORT_CATALOG) - 2
        assert mid["summary"]["failed"] == 2
        manifest_mid = client.get(f"/api/v1/bulk-collect/jobs/{job_id}/manifest", headers=adm_hdr).json()
        assert manifest_mid["auto_retry_max"] == 2
        assert manifest_mid["auto_retry_scheduled_at"] is not None

        # 等待两轮自动补采完成，最终全部成功
        done = _wait_job(client, job_id, adm_hdr, lambda j: j["status"] == "completed", timeout_sec=5.0)
        assert done["job_id"] == job_id
        assert done["summary"]["success"] == len(REPORT_CATALOG)
        assert done["summary"]["failed"] == 0
        assert done["auto_retry_count"] == 2
        assert done["auto_retry_max"] == 2
        assert done["auto_retry_scheduled_at"] is None
        assert done["total_duration_ms"] > 0

        # 确认第 1 轮仅补采 2 张、第 2 轮仅补采 1 张，且首轮已成功表未被覆盖
        assert len(seen_calls) == 3
        assert seen_calls[0]["only_keys"] is None
        assert set(seen_calls[1]["only_keys"]) == {"bi_4302_prior", "ec_task_store_current"}
        assert seen_calls[2]["only_keys"] == ["ec_task_store_current"]
        by_key = {r["report_key"]: r for r in done["reports"]}
        assert by_key["bi_4204_current"]["sha256"] == "sha-r0-bi_4204_current"
        assert by_key["bi_4302_prior"]["sha256"] == "sha-r1-bi_4302_prior"
        assert by_key["ec_task_store_current"]["sha256"] == "sha-r2-ec_task_store_current"


def test_w35_12_04_auto_retry_stops_at_max_rounds_and_ignores_full_failure(tmp_path: Path) -> None:
    """验证自动补采达到最大轮数后停止，且全表失败（failed）不触发自动补采。"""
    app = _build_app(
        tmp_path,
        BULK_COLLECT_AUTO_RETRY_ROUNDS="2",
        BULK_COLLECT_AUTO_RETRY_DELAYS_SEC="0.03,0.03",
    )
    ctx = app.state.backend_ctx
    users = _seed_tenant(ctx, "tenant_a")
    adm_user, adm_pw = users["adm"]
    adm_tok, _ = ctx.auth_store.issue_access_token(adm_user)
    adm_hdr = _hdr(adm_tok)
    xlsx = _xlsx_bytes(3)

    mode_box = {"fail_all": False, "calls": 0}

    async def _runner(**kwargs: Any) -> dict[str, Any]:
        mode_box["calls"] += 1
        only_keys = kwargs.get("only_report_keys")
        target_keys = set(only_keys) if only_keys is not None else {s.report_key for s in REPORT_CATALOG}
        prev_by_key = {str(it["report_key"]): dict(it) for it in (kwargs.get("initial_items") or [])}
        batch_dir = Path(kwargs["batch_dir"])
        batch_dir.mkdir(parents=True, exist_ok=True)
        items: list[dict[str, Any]] = []
        for spec in REPORT_CATALOG:
            if spec.report_key not in target_keys and spec.report_key in prev_by_key:
                items.append(prev_by_key[spec.report_key])
                continue
            st = new_item_state(spec, kwargs["target_month"], kwargs["area_code"])
            if mode_box["fail_all"] or spec.report_key == "ec_task_store_current":
                st.update({"status": "failed", "attempts": 3, "error": "持续失败"})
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

    ctx.bulk_collector.runner = _runner

    with TestClient(app) as client:
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client, adm_hdr, adm_pw, cid)

        payload = {
            "target_month": "2025-12",
            "area_code": "QY1201",
            "subdir": "",
            "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
        }
        job1_id = client.post("/api/v1/bulk-collect/jobs", json=payload, headers=adm_hdr).json()["job_id"]
        done1 = _wait_job(
            client,
            job1_id,
            adm_hdr,
            lambda j: j["status"] == "partial_failed"
            and j["auto_retry_count"] == 2
            and j["auto_retry_scheduled_at"] is None,
        )
        time.sleep(0.15)
        still_done1 = client.get(f"/api/v1/bulk-collect/jobs/{job1_id}", headers=adm_hdr).json()
        assert mode_box["calls"] == 3  # 1 次首跑 + 2 轮自动补采
        assert still_done1["auto_retry_count"] == 2
        assert still_done1["auto_retry_scheduled_at"] is None
        assert done1["summary"]["success"] == len(REPORT_CATALOG) - 1

        # 全表失败不排程自动补采
        mode_box["fail_all"] = True
        mode_box["calls"] = 0
        job2_id = client.post("/api/v1/bulk-collect/jobs", json=payload, headers=adm_hdr).json()["job_id"]
        done2 = _wait_job(client, job2_id, adm_hdr, lambda j: j["status"] == "failed")
        time.sleep(0.12)
        assert mode_box["calls"] == 1
        assert done2["auto_retry_count"] == 0
        assert done2["auto_retry_scheduled_at"] is None


def test_w35_12_05_manual_cancel_retry_delete_interrupts_auto_retry_timer(tmp_path: Path) -> None:
    """验证自动补采倒计时期间：人工取消、手动立即重试、删除作业均立刻终止定时器无竞态；运行中人工中断不排程补采。"""
    app = _build_app(
        tmp_path,
        BULK_COLLECT_AUTO_RETRY_ROUNDS="2",
        BULK_COLLECT_AUTO_RETRY_DELAYS_SEC="5,5",
    )
    ctx = app.state.backend_ctx
    users = _seed_tenant(ctx, "tenant_a")
    adm_user, adm_pw = users["adm"]
    adm_tok, _ = ctx.auth_store.issue_access_token(adm_user)
    adm_hdr = _hdr(adm_tok)
    xlsx = _xlsx_bytes(3)

    ctrl: dict[str, Any] = {"succeed_on_retry": False, "hang_running": False, "calls_by_job": {}}

    async def _runner(**kwargs: Any) -> dict[str, Any]:
        jid = kwargs["job_id"]
        ctrl["calls_by_job"][jid] = ctrl["calls_by_job"].get(jid, 0) + 1
        if ctrl["hang_running"]:
            await asyncio.sleep(10.0)
        only_keys = kwargs.get("only_report_keys")
        target_keys = set(only_keys) if only_keys is not None else {s.report_key for s in REPORT_CATALOG}
        prev_by_key = {str(it["report_key"]): dict(it) for it in (kwargs.get("initial_items") or [])}
        batch_dir = Path(kwargs["batch_dir"])
        batch_dir.mkdir(parents=True, exist_ok=True)
        items: list[dict[str, Any]] = []
        for spec in REPORT_CATALOG:
            if spec.report_key not in target_keys and spec.report_key in prev_by_key:
                items.append(prev_by_key[spec.report_key])
                continue
            st = new_item_state(spec, kwargs["target_month"], kwargs["area_code"])
            should_fail = (spec.report_key == "ec_task_store_current") and not (
                ctrl["succeed_on_retry"] and only_keys is not None
            )
            if should_fail:
                st.update({"status": "failed", "attempts": 3, "error": "模拟失败"})
            else:
                fname = build_output_filename(spec, kwargs["target_month"], kwargs["area_code"])
                (batch_dir / fname).write_bytes(xlsx)
                st.update({"status": "success", "filename": fname, "size_bytes": len(xlsx), "row_count": 3})
            items.append(st)
        manifest = build_manifest(
            job_id=jid,
            tenant_id=kwargs["tenant_id"],
            target_month=kwargs["target_month"],
            area_code=kwargs["area_code"],
            download_dir=kwargs["download_dir"],
            items=items,
        )
        write_manifest_atomic(batch_dir, manifest)
        return manifest

    ctx.bulk_collector.runner = _runner

    with TestClient(app) as client:
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client, adm_hdr, adm_pw, cid)
        payload = {
            "target_month": "2025-12",
            "area_code": "QY1201",
            "subdir": "",
            "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
        }

        # A. 倒计时期间人工点击「取消自动补采」：取消定时器，保留 partial_failed 与已有结果，再次 cancel 返回 409
        job_a = client.post("/api/v1/bulk-collect/jobs", json=payload, headers=adm_hdr).json()["job_id"]
        _wait_job(client, job_a, adm_hdr, lambda j: j["status"] == "partial_failed" and j["auto_retry_scheduled_at"])
        assert ctx.bulk_collector._has_active_auto_retry_timer(job_a) is True
        c_resp = client.post(f"/api/v1/bulk-collect/jobs/{job_a}/cancel", headers=adm_hdr)
        assert c_resp.status_code == 200, c_resp.text
        c_data = c_resp.json()
        assert c_data["status"] == "partial_failed"
        assert c_data["auto_retry_scheduled_at"] is None
        assert c_data["summary"]["success"] == len(REPORT_CATALOG) - 1
        assert ctx.bulk_collector._has_active_auto_retry_timer(job_a) is False
        assert client.post(f"/api/v1/bulk-collect/jobs/{job_a}/cancel", headers=adm_hdr).status_code == 409

        # B. 倒计时期间人工点击「立即重试失败项」：取消 5s 定时器并立刻补采成功
        ctrl["succeed_on_retry"] = True
        job_b = client.post("/api/v1/bulk-collect/jobs", json=payload, headers=adm_hdr).json()["job_id"]
        _wait_job(client, job_b, adm_hdr, lambda j: j["status"] == "partial_failed" and j["auto_retry_scheduled_at"])
        assert ctx.bulk_collector._has_active_auto_retry_timer(job_b) is True
        t0 = time.monotonic()
        r_resp = client.post(
            f"/api/v1/bulk-collect/jobs/{job_b}/retry",
            json={"mode": "failed_only"},
            headers=adm_hdr,
        )
        assert r_resp.status_code == 200, r_resp.text
        done_b = _wait_job(client, job_b, adm_hdr, lambda j: j["status"] == "completed", timeout_sec=2.0)
        assert time.monotonic() - t0 < 2.0
        assert done_b["summary"]["success"] == len(REPORT_CATALOG)
        assert done_b["auto_retry_scheduled_at"] is None
        assert ctx.bulk_collector._has_active_auto_retry_timer(job_b) is False

        # C. 倒计时期间删除作业：立刻取消定时器并删除记录与文件
        ctrl["succeed_on_retry"] = False
        job_c = client.post("/api/v1/bulk-collect/jobs", json=payload, headers=adm_hdr).json()["job_id"]
        _wait_job(client, job_c, adm_hdr, lambda j: j["status"] == "partial_failed" and j["auto_retry_scheduled_at"])
        assert ctx.bulk_collector._has_active_auto_retry_timer(job_c) is True
        batch_dir_c = ctx.bulk_collector._jobs[job_c].batch_dir
        d_resp = client.delete(f"/api/v1/bulk-collect/jobs/{job_c}?delete_files=true", headers=adm_hdr)
        assert d_resp.status_code == 200, d_resp.text
        assert d_resp.json()["files_deleted"] is True
        assert not batch_dir_c.exists()
        assert ctx.bulk_collector._has_active_auto_retry_timer(job_c) is False

        # D. 运行中被人工中断：状态为 cancelled，严禁触发自动补采
        ctrl["hang_running"] = True
        job_d = client.post("/api/v1/bulk-collect/jobs", json=payload, headers=adm_hdr).json()["job_id"]
        _wait_job(client, job_d, adm_hdr, lambda j: j["status"] == "running")
        cd_resp = client.post(f"/api/v1/bulk-collect/jobs/{job_d}/cancel", headers=adm_hdr)
        assert cd_resp.status_code == 200, cd_resp.text
        assert cd_resp.json()["status"] == "cancelled"
        assert cd_resp.json()["auto_retry_scheduled_at"] is None
        assert ctx.bulk_collector._has_active_auto_retry_timer(job_d) is False


def test_w35_12_06_manual_retry_covers_residual_pending_items(tmp_path: Path) -> None:
    """验证终态下若个别报表异常残留为 pending，retry(mode=failed_only) 仍可覆盖并原地补采。"""
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users = _seed_tenant(ctx, "tenant_a")
    adm_user, adm_pw = users["adm"]
    adm_tok, _ = ctx.auth_store.issue_access_token(adm_user)
    adm_hdr = _hdr(adm_tok)
    xlsx = _xlsx_bytes(3)
    seen_retry_keys: list[list[str]] = []

    async def _runner(**kwargs: Any) -> dict[str, Any]:
        only_keys = kwargs.get("only_report_keys")
        if only_keys is not None:
            seen_retry_keys.append(list(only_keys))
        target_keys = set(only_keys) if only_keys is not None else {s.report_key for s in REPORT_CATALOG}
        prev_by_key = {str(it["report_key"]): dict(it) for it in (kwargs.get("initial_items") or [])}
        batch_dir = Path(kwargs["batch_dir"])
        batch_dir.mkdir(parents=True, exist_ok=True)
        items: list[dict[str, Any]] = []
        for spec in REPORT_CATALOG:
            if spec.report_key not in target_keys and spec.report_key in prev_by_key:
                items.append(prev_by_key[spec.report_key])
                continue
            st = new_item_state(spec, kwargs["target_month"], kwargs["area_code"])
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

    ctx.bulk_collector.runner = _runner

    with TestClient(app) as client:
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client, adm_hdr, adm_pw, cid)
        payload = {
            "target_month": "2025-12",
            "area_code": "QY1201",
            "subdir": "",
            "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
        }
        job_id = client.post("/api/v1/bulk-collect/jobs", json=payload, headers=adm_hdr).json()["job_id"]
        _wait_job(client, job_id, adm_hdr, lambda j: j["status"] == "completed")

        # 构造终态作业但仅残留 1 条 pending（无 failed、无 cancelled）的异常场景
        job_obj = ctx.bulk_collector._jobs[job_id]
        target_key = REPORT_CATALOG[-1].report_key
        job_obj.reports[-1]["status"] = "pending"
        job_obj.reports[-1]["filename"] = None
        job_obj.status = "partial_failed"
        job_obj.summary = {"total": len(REPORT_CATALOG), "success": len(REPORT_CATALOG) - 1, "failed": 0, "pending": 1}

        retry_resp = client.post(
            f"/api/v1/bulk-collect/jobs/{job_id}/retry",
            json={"mode": "failed_only"},
            headers=adm_hdr,
        )
        assert retry_resp.status_code == 200, retry_resp.text
        done = _wait_job(client, job_id, adm_hdr, lambda j: j["status"] == "completed")
        assert done["summary"]["success"] == len(REPORT_CATALOG)
        assert done["summary"]["pending"] == 0
        assert seen_retry_keys == [[target_key]]


def test_w35_12_07_latest_complete_only_filters_partial_failed_batches(tmp_path: Path) -> None:
    """验证 GET /api/v1/bulk-collect/latest?complete_only=true 严格跳过 partial_failed 返回上一份完整批次（Bearer 与 X-API-Key 均生效）。"""
    api_key = f"w35_12_read_{secrets.token_hex(12)}"
    app = _build_app(
        tmp_path,
        BULK_COLLECT_READ_API_KEY=api_key,
        BULK_COLLECT_READ_API_TENANT_ID="tenant_a",
        BULK_COLLECT_AUTO_RETRY_ROUNDS="2",
        BULK_COLLECT_AUTO_RETRY_DELAYS_SEC="5,5",
    )
    ctx = app.state.backend_ctx
    users = _seed_tenant(ctx, "tenant_a")
    adm_user, adm_pw = users["adm"]
    adm_tok, _ = ctx.auth_store.issue_access_token(adm_user)
    adm_hdr = _hdr(adm_tok)
    key_hdr = {"X-API-Key": api_key}
    xlsx = _xlsx_bytes(3)

    fail_flag = {"fail_one": False}

    async def _runner(**kwargs: Any) -> dict[str, Any]:
        only_keys = kwargs.get("only_report_keys")
        target_keys = set(only_keys) if only_keys is not None else {s.report_key for s in REPORT_CATALOG}
        prev_by_key = {str(it["report_key"]): dict(it) for it in (kwargs.get("initial_items") or [])}
        batch_dir = Path(kwargs["batch_dir"])
        batch_dir.mkdir(parents=True, exist_ok=True)
        items: list[dict[str, Any]] = []
        for spec in REPORT_CATALOG:
            if spec.report_key not in target_keys and spec.report_key in prev_by_key:
                items.append(prev_by_key[spec.report_key])
                continue
            st = new_item_state(spec, kwargs["target_month"], kwargs["area_code"])
            if fail_flag["fail_one"] and spec.report_key == "ec_task_store_current":
                st.update({"status": "failed", "attempts": 3, "error": "失败 1 张"})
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

    ctx.bulk_collector.runner = _runner

    with TestClient(app) as client:
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client, adm_hdr, adm_pw, cid)
        creds = {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"}

        # 1. 创建第 1 笔完整批次（2025-12，24/24 completed）
        fail_flag["fail_one"] = False
        job_complete = client.post(
            "/api/v1/bulk-collect/jobs",
            json={"target_month": "2025-12", "area_code": "QY1201", "subdir": "", "credentials": creds},
            headers=adm_hdr,
        ).json()["job_id"]
        _wait_job(client, job_complete, adm_hdr, lambda j: j["status"] == "completed")
        time.sleep(0.05)

        # 2. 创建第 2 笔更新的半成品批次（2025-12，23/24 partial_failed 且处于自动补采倒计时）
        fail_flag["fail_one"] = True
        job_partial = client.post(
            "/api/v1/bulk-collect/jobs",
            json={"target_month": "2025-12", "area_code": "QY1201", "subdir": "", "credentials": creds},
            headers=adm_hdr,
        ).json()["job_id"]
        _wait_job(
            client,
            job_partial,
            adm_hdr,
            lambda j: j["status"] == "partial_failed" and j["auto_retry_scheduled_at"] is not None,
        )

        # 默认 complete_only=false 向后兼容返回最新 partial_failed；complete_only=true 严格跳过返回上一份 completed
        for hdr in (adm_hdr, key_hdr):
            r_default = client.get("/api/v1/bulk-collect/latest?target_month=2025-12", headers=hdr)
            assert r_default.status_code == 200, r_default.text
            assert r_default.json()["job_id"] == job_partial
            assert r_default.json()["status"] == "partial_failed"

            r_complete = client.get(
                "/api/v1/bulk-collect/latest?target_month=2025-12&complete_only=true",
                headers=hdr,
            )
            assert r_complete.status_code == 200, r_complete.text
            assert r_complete.json()["job_id"] == job_complete
            assert r_complete.json()["status"] == "completed"
            assert r_complete.json()["summary"]["success"] == len(REPORT_CATALOG)

        # 3. 仅有 partial_failed 的月份：默认 200，complete_only=true 返回 404
        job_nov_partial = client.post(
            "/api/v1/bulk-collect/jobs",
            json={"target_month": "2025-11", "area_code": "QY1201", "subdir": "", "credentials": creds},
            headers=adm_hdr,
        ).json()["job_id"]
        _wait_job(client, job_nov_partial, adm_hdr, lambda j: j["status"] == "partial_failed")
        assert client.get("/api/v1/bulk-collect/latest?target_month=2025-11", headers=key_hdr).status_code == 200
        assert (
            client.get(
                "/api/v1/bulk-collect/latest?target_month=2025-11&complete_only=true",
                headers=key_hdr,
            ).status_code
            == 404
        )

        # 4. 当第 2 笔半成品批次补采全部成功后，complete_only=true 切换返回该最新完整批次
        fail_flag["fail_one"] = False
        assert (
            client.post(
                f"/api/v1/bulk-collect/jobs/{job_partial}/retry",
                json={"mode": "failed_only"},
                headers=adm_hdr,
            ).status_code
            == 200
        )
        _wait_job(client, job_partial, adm_hdr, lambda j: j["status"] == "completed")
        r_after = client.get(
            "/api/v1/bulk-collect/latest?target_month=2025-12&complete_only=true",
            headers=key_hdr,
        )
        assert r_after.status_code == 200, r_after.text
        assert r_after.json()["job_id"] == job_partial
        assert r_after.json()["status"] == "completed"
        assert r_after.json()["summary"]["success"] == len(REPORT_CATALOG)
