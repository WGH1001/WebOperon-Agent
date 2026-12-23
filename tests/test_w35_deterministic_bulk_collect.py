# -*- coding: utf-8 -*-
"""W35 · 确定性批量直采通道单元测试（目录口径、日期窗口、清单校验与 API 闭环）。"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import asyncio
import io
import json
from pathlib import Path
import secrets
import time
from types import SimpleNamespace
from typing import Any
import zipfile

from fastapi.testclient import TestClient
import pytest

from backend.app import create_backend_app
from backend.auth_store import AuthStore
from core.credential_vault import CredentialVault
from core.direct_collector import (
    BEIJING_TZ,
    CATALOG_BY_KEY,
    REPORT_CATALOG,
    _launch_browser,
    build_manifest,
    build_output_filename,
    build_pos_request_json,
    count_biff_rows,
    count_xlsx_rows,
    inspect_table_bytes,
    new_item_state,
    resolve_batch_dir,
    resolve_collection_period,
    write_manifest_atomic,
)
from core.domain_allowlist import DomainAllowlistGuard
from core.domain_allowlist import DomainAllowlistGuard
from core.safety_gate import ApprovalAuthority
from core.settings import AppSettings


def _xlsx_bytes(rows: int, cols: int = 2) -> bytes:
    """生成最小可解析 .xlsx（无样式，仅首个工作表）。"""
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
        row_xml = []
        for i in range(rows):
            cells = "".join(
                f'<c r="{chr(65 + c)}{i + 1}"><v>{i * cols + c}</v></c>' for c in range(cols)
            )
            row_xml.append(f'<row r="{i + 1}">{cells}</row>')
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f"<sheetData>{''.join(row_xml)}</sheetData></worksheet>",
        )
    return buf.getvalue()


def _biff_workbook(rows_per_sheet: int, sheets: int = 1) -> bytes:
    def rec(rtype: int, body: bytes) -> bytes:
        return rtype.to_bytes(2, "little") + len(body).to_bytes(2, "little") + body

    out = bytearray()
    # globals substream
    out += rec(0x0809, b"\x00\x06\x05\x00" + b"\x00" * 12)
    out += rec(0x000A, b"")
    for _ in range(sheets):
        out += rec(0x0809, b"\x00\x06\x10\x00" + b"\x00" * 12)
        for r in range(rows_per_sheet):
            out += rec(0x0208, r.to_bytes(2, "little") + b"\x00" * 14)
        out += rec(0x000A, b"")
    return bytes(out)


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


def _build_app(tmp_path: Path) -> Any:
    return create_backend_app(
        settings=_settings(tmp_path),
        jwt_secret=AuthStore.generate_jwt_secret(),
        approval_hmac_secret=ApprovalAuthority.generate_hmac_secret(),
        vault_master_key=CredentialVault.generate_master_key(),
        start_background_reaper=False,
    )


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _seed_tenant(ctx: Any, tenant_id: str) -> dict[str, tuple[Any, str]]:
    ctx.auth_store.ensure_tenant(tenant_id, name=f"租户-{tenant_id}")
    out: dict[str, tuple[Any, str]] = {}
    for uname, role in (("adm", "ADMIN"), ("usr", "USER")):
        pw = f"W35-{uname}-{secrets.token_hex(4)}Aa1!"
        user = ctx.auth_store.create_user(
            tenant_id=tenant_id,
            username=uname,
            password=pw,
            role=role,
            display_name=f"{tenant_id}-{uname}",
        )
        out[uname] = (user, pw)
    return out


def _create_credential(
    client: TestClient,
    admin_hdr: dict[str, str],
    admin_pw: str,
    credential_id: str,
    username: str,
    password: str,
    profile_id: str = "builtin_range",
) -> None:
    resp = client.post(
        "/api/v1/tenant/vault/credentials",
        json={
            "current_password": admin_pw,
            "credential_id": credential_id,
            "display_name": f"采集账号-{credential_id}",
            "allowlist_profile_id": profile_id,
            "login_url_pattern": "/",
            "username": username,
            "password": password,
            "allowed_roles": ["USER", "ADMIN"],
            "valid_days": 60,
        },
        headers=admin_hdr,
    )
    assert resp.status_code == 201, resp.text


# ---------------------------------------------------------------------------
# 目录、日期与清单纯函数
# ---------------------------------------------------------------------------


def test_w35_01_catalog_has_20_locked_reports_and_policies() -> None:
    assert len(REPORT_CATALOG) == 20
    keys = [s.report_key for s in REPORT_CATALOG]
    assert len(set(keys)) == 20
    assert set(keys) == {
        "bi_4204_current",
        "bi_4203_current",
        "bi_4302_current",
        "bi_4302_prior",
        "bi_4112_current",
        "bi_4112_prior",
        "bi_4113_current",
        "bi_4411_current",
        "bi_4105_current",
        "bi_4105_prior",
        "bi_4404_current",
        "bi_2101_area_current",
        "bi_2101_store_current",
        "bi_2106_current",
        "bi_4104_current",
        "bi_4115_current",
        "pos_recharge_current",
        "ec_moment_current",
        "ec_chat_current",
        "ec_task_store_current",
    }
    systems = [s.system for s in REPORT_CATALOG]
    assert systems.count("bi_finereport") == 8
    assert systems.count("bi_finebi") == 8
    assert systems.count("pos") == 1
    assert systems.count("ec") == 3

    # 区域口径锁定：东北过滤 / 全区域
    region_keys = {s.report_key for s in REPORT_CATALOG if s.area_policy == "region"}
    assert region_keys == {
        "bi_4204_current",
        "bi_4113_current",
        "bi_4411_current",
        "bi_4105_current",
        "bi_4105_prior",
        "bi_4404_current",
        "bi_2101_store_current",
        "bi_2106_current",
        "bi_4104_current",
        "pos_recharge_current",
    }
    # 4105 当期与同期统一主维护店铺 Tab + 东北区域过滤
    for key in ("bi_4105_current", "bi_4105_prior"):
        spec = CATALOG_BY_KEY[key]
        assert spec.system == "bi_finebi"
        assert spec.tab == "新开发及消费-主维护店铺"
        assert spec.needs_region_filter is True
        assert spec.filter_label == "主维护区域"
        assert spec.effective_area("QY1201") == "QY1201"
    # 4104 仅保留东北过滤 1 份，不再重复全区域
    assert [s.report_key for s in REPORT_CATALOG if "4104" in s.report_key] == ["bi_4104_current"]
    assert CATALOG_BY_KEY["bi_4104_current"].area_policy == "region"
    # 4115 自然月整月 + 区域积分消化 Tab + 全区域
    s4115 = CATALOG_BY_KEY["bi_4115_current"]
    assert s4115.tab == "区域积分消化"
    assert s4115.date_mode == "natural_month"
    assert s4115.area_policy == "all"
    # 4302 双期且需要 P_DATE_RANGE
    assert CATALOG_BY_KEY["bi_4302_current"].requires_p_date_range is True
    assert CATALOG_BY_KEY["bi_4302_prior"].requires_p_date_range is True
    # 4411 走 v10 新引擎
    assert CATALOG_BY_KEY["bi_4411_current"].engine == "v10"
    # 4302/4112 同期成对存在
    for base in ("4302", "4112"):
        assert f"bi_{base}_current" in CATALOG_BY_KEY
        assert f"bi_{base}_prior" in CATALOG_BY_KEY


def test_w35_02_period_windows_4302_anchor_and_4115_natural_month() -> None:
    now = datetime(2026, 12, 23, 10, 0, tzinfo=BEIJING_TZ)
    p = resolve_collection_period("2026-12", now=now)
    assert p.target_month == "2026-12"
    assert (p.current_start, p.current_end) == (date(2026, 12, 1), date(2026, 12, 22))
    assert (p.prior_start, p.prior_end) == (date(2025, 12, 1), date(2025, 12, 31))
    assert (p.natural_start, p.natural_end) == (date(2026, 12, 1), date(2026, 12, 31))
    assert p.current_p_date_range == date(2026, 11, 30)
    assert p.prior_p_date_range == date(2025, 11, 30)
    # 4115 固定自然月整月；其余常规表当期 1 号至昨日、同期去年整月
    assert p.window_for(CATALOG_BY_KEY["bi_4115_current"]) == (date(2026, 12, 1), date(2026, 12, 31))
    assert p.window_for(CATALOG_BY_KEY["bi_4105_current"]) == (date(2026, 12, 1), date(2026, 12, 22))
    assert p.window_for(CATALOG_BY_KEY["bi_4105_prior"]) == (date(2025, 12, 1), date(2025, 12, 31))
    assert p.window_for(CATALOG_BY_KEY["pos_recharge_current"]) == (date(2026, 12, 1), date(2026, 12, 22))

    # 历史月份：整月 + 1 月跨年锚点
    p_hist = resolve_collection_period("2026-01", now=datetime(2026, 3, 5, tzinfo=BEIJING_TZ))
    assert (p_hist.current_start, p_hist.current_end) == (date(2026, 1, 1), date(2026, 1, 31))
    assert p_hist.current_p_date_range == date(2025, 12, 31)
    assert p_hist.prior_p_date_range == date(2024, 12, 31)
    assert (p_hist.prior_start, p_hist.prior_end) == (date(2025, 1, 1), date(2025, 1, 31))


def test_w35_03_period_rejects_invalid_future_and_first_day() -> None:
    now = datetime(2026, 12, 23, 10, 0, tzinfo=BEIJING_TZ)
    for bad in ("2026/12", "2026-13", "2026-00", "", "202612", "1999-12", "2027-01"):
        with pytest.raises(ValueError):
            resolve_collection_period(bad, now=now)
    with pytest.raises(ValueError, match="1 号"):
        resolve_collection_period("2026-12", now=datetime(2026, 12, 1, 8, 0, tzinfo=BEIJING_TZ))
    # 当月 1 号仍可采上一月
    prev = resolve_collection_period("2026-11", now=datetime(2026, 12, 1, 8, 0, tzinfo=BEIJING_TZ))
    assert (prev.current_start, prev.current_end) == (date(2026, 11, 1), date(2026, 11, 30))


def test_w35_04_manifest_and_filename_and_row_counters(tmp_path: Path) -> None:
    spec = CATALOG_BY_KEY["bi_4105_current"]
    assert build_output_filename(spec, "2026-12", "QY1201") == "bi_4105_current_2026-12_QY1201.xlsx"
    spec_all = CATALOG_BY_KEY["bi_4203_current"]
    assert build_output_filename(spec_all, "2026-12", "QY1201") == "bi_4203_current_2026-12_ALL.xlsx"

    xlsx = _xlsx_bytes(5)
    assert count_xlsx_rows(xlsx) == 5
    assert inspect_table_bytes(xlsx, ".xlsx") == 5
    with pytest.raises(ValueError):
        inspect_table_bytes(b"not an excel", ".xlsx")
    with pytest.raises(ValueError):
        inspect_table_bytes(b"", ".xlsx")

    biff = _biff_workbook(rows_per_sheet=4, sheets=2)
    assert count_biff_rows(biff) == 8

    period = resolve_collection_period("2026-12", now=datetime(2026, 12, 23, tzinfo=BEIJING_TZ))
    items = [new_item_state(s, "2026-12", "QY1201") for s in REPORT_CATALOG]
    batch_dir, rel = resolve_batch_dir(
        _settings(tmp_path), tenant_id="tenant_a", batch_id="bc_20261223_abc123"
    )
    assert rel == "downloads/tenant_a/bc_20261223_abc123"
    assert batch_dir.exists()
    items[0].update(
        {
            "status": "success",
            "filename": "x.xlsx",
            "size_bytes": len(xlsx),
            "sha256": "abc",
            "row_count": 5,
        }
    )
    items[1].update({"status": "failed", "error": "boom"})
    manifest = build_manifest(
        job_id="bc_20261223_abc123",
        tenant_id="tenant_a",
        target_month="2026-12",
        area_code="QY1201",
        download_dir=rel,
        items=items,
    )
    assert manifest["summary"] == {"total": 20, "success": 1, "failed": 1, "pending": 18}
    assert len(manifest["reports"]) == 20
    assert len(manifest["files"]) == 1
    for required in ("report_key", "system", "period", "area_code", "filename", "size_bytes", "sha256", "row_count", "status"):
        assert required in manifest["reports"][0]
    path = write_manifest_atomic(batch_dir, manifest)
    raw = path.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    assert b"\r\n" not in raw
    loaded = json.loads(raw.decode("utf-8"))
    assert loaded["reports"][0]["report_key"] == "bi_4204_current"

    # 路径安全：非法子目录 / 符号链接逃逸
    with pytest.raises(ValueError):
        resolve_batch_dir(_settings(tmp_path), tenant_id="tenant_a", batch_id="bc_x", subdir="../escape")
    # POS 固化过滤条件
    pos_json = build_pos_request_json(
        period, area_code="QY1201", spec=CATALOG_BY_KEY["pos_recharge_current"]
    )
    assert pos_json["FMTypeCode"] == "40"
    assert pos_json["CardCategory"] == "10"
    assert pos_json["chargeCardType"] == "0"
    assert pos_json["SaleOfficeCode"] == "QY1201"
    assert pos_json["DocumentDate"] == "2026-12-01 ~ 2026-12-22"
    pos_prior = build_pos_request_json(
        period, area_code="QY1201", spec=CATALOG_BY_KEY["pos_recharge_current"], include_fixed_filters=False
    )
    assert pos_prior["FMTypeCode"] == "" and pos_prior["CardCategory"] == ""


# ---------------------------------------------------------------------------
# API 闭环（使用假执行器，不触网）
# ---------------------------------------------------------------------------


def _fake_runner_factory(counter: dict[str, int]):
    xlsx = _xlsx_bytes(3)

    async def _fake_runner(**kwargs: Any) -> dict[str, Any]:
        counter["calls"] += 1
        batch_dir: Path = kwargs["batch_dir"]
        progress_cb = kwargs.get("progress_cb")
        manifest0 = json.loads((batch_dir / "manifest.json").read_text(encoding="utf-8"))
        items = manifest0["reports"]
        items[0].update(
            {
                "status": "success",
                "filename": "bi_4204_current_2025-12_QY1201.xlsx",
                "size_bytes": len(xlsx),
                "sha256": "deadbeef",
                "row_count": 3,
                "attempts": 1,
                "duration_ms": 12,
            }
        )
        (batch_dir / "bi_4204_current_2025-12_QY1201.xlsx").write_bytes(xlsx)
        if progress_cb:
            progress_cb(dict(items[0]))
        items[1].update(
            {
                "status": "failed",
                "attempts": 2,
                "duration_ms": 25,
                "error": "TimeoutError: mock failure",
            }
        )
        if progress_cb:
            progress_cb(dict(items[1]))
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

    return _fake_runner


def _extract_zip_names(data: bytes) -> set[str]:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        return set(zf.namelist())


def test_w35_05_api_create_job_poll_manifest_archive_and_download(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    seeded = _seed_tenant(ctx, "tenant_a")
    _, adm_pw = seeded["adm"]
    _, usr_pw = seeded["usr"]
    counter = {"calls": 0}
    ctx.bulk_collector.runner = _fake_runner_factory(counter)

    with TestClient(app) as client:
        adm_hdr = _hdr(_login(client, "tenant_a", "adm", adm_pw))
        usr_hdr = _hdr(_login(client, "tenant_a", "usr", usr_pw))
        secret_user = "PROBE-SECRET-USER-93"
        secret_pass = "PROBE-SECRET-PASS-41"
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client, adm_hdr, adm_pw, cid, secret_user, secret_pass)

        # 目录接口
        cat_resp = client.get("/api/v1/bulk-collect/catalog", headers=usr_hdr)
        assert cat_resp.status_code == 200, cat_resp.text
        cat = cat_resp.json()
        assert cat["total"] == 20
        assert len(cat["reports"]) == 20
        assert cat["area_code_default"] == "QY1201"

        payload = {
            "target_month": "2025-12",
            "area_code": "QY1201",
            "subdir": "",
            "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
        }
        create_resp = client.post("/api/v1/bulk-collect/jobs", json=payload, headers=usr_hdr)
        assert create_resp.status_code == 201, create_resp.text
        created = create_resp.json()
        job_id = created["job_id"]
        assert job_id.startswith("bc_")
        assert created["download_dir"] == f"downloads/tenant_a/{job_id}"
        assert created["target_month"] == "2025-12"
        assert created["total"] == 20
        assert len(created["reports"]) == 20
        # 创建回执严禁泄露账号密码
        assert secret_user not in create_resp.text and secret_pass not in create_resp.text

        # 轮询直到终态
        final: dict[str, Any] = {}
        for _ in range(100):
            resp = client.get(f"/api/v1/bulk-collect/jobs/{job_id}", headers=usr_hdr)
            assert resp.status_code == 200, resp.text
            final = resp.json()
            if final["status"] in ("completed", "partial_failed", "failed"):
                break
            time.sleep(0.05)
        assert final["status"] == "partial_failed"
        assert final["summary"]["success"] == 1
        assert final["summary"]["failed"] == 1
        assert final["summary"]["total"] == 20
        assert final["archive_ready"] is True
        assert len(final["reports"]) == 20
        assert final["reports"][0]["row_count"] == 3
        assert secret_user not in json.dumps(final, ensure_ascii=False)
        assert secret_pass not in json.dumps(final, ensure_ascii=False)
        assert counter["calls"] == 1

        # 清单接口
        man_resp = client.get(f"/api/v1/bulk-collect/jobs/{job_id}/manifest", headers=usr_hdr)
        assert man_resp.status_code == 200, man_resp.text
        manifest = man_resp.json()
        assert manifest["schema_version"] == "w35.manifest.v1"
        assert len(manifest["reports"]) == 20
        assert manifest["reports"][0]["report_key"] == "bi_4204_current"
        assert manifest["summary"]["success"] == 1

        # 单文件下载与 ZIP 打包
        file_resp = client.get(
            f"/api/v1/bulk-collect/jobs/{job_id}/files/bi_4204_current", headers=usr_hdr
        )
        assert file_resp.status_code == 200
        assert file_resp.content[:4] == b"PK\x03\x04"
        zip_resp = client.get(f"/api/v1/bulk-collect/jobs/{job_id}/archive.zip", headers=usr_hdr)
        assert zip_resp.status_code == 200
        assert zip_resp.headers["content-type"].startswith("application/zip")
        names = _extract_zip_names(zip_resp.content)
        assert "manifest.json" in names
        assert "bi_4204_current_2025-12_QY1201.xlsx" in names

        # 列表接口（USER 仅见自己；ADMIN 可见）
        list_usr = client.get("/api/v1/bulk-collect/jobs", headers=usr_hdr)
        assert list_usr.status_code == 200
        assert any(j["job_id"] == job_id for j in list_usr.json()["jobs"])
        # 同租户 ADMIN 创建作业后，USER 不可越权访问 ADMIN 的作业
        adm_job = client.post("/api/v1/bulk-collect/jobs", json=payload, headers=adm_hdr)
        assert adm_job.status_code == 201, adm_job.text
        adm_job_id = adm_job.json()["job_id"]
        assert client.get(f"/api/v1/bulk-collect/jobs/{adm_job_id}", headers=usr_hdr).status_code == 403


def test_w35_06_api_validation_tenant_isolation_and_security(tmp_path: Path) -> None:
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users_a = _seed_tenant(ctx, "tenant_a")
    users_b = _seed_tenant(ctx, "tenant_b")
    _, adm_a_pw = users_a["adm"]
    _, usr_a_pw = users_a["usr"]
    _, adm_b_pw = users_b["adm"]

    with TestClient(app) as client:
        adm_a_hdr = _hdr(_login(client, "tenant_a", "adm", adm_a_pw))
        usr_a_hdr = _hdr(_login(client, "tenant_a", "usr", usr_a_pw))
        adm_b_hdr = _hdr(_login(client, "tenant_b", "adm", adm_b_pw))
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client, adm_a_hdr, adm_a_pw, cid, "u", "p" * 8)
        for cid in ("cred_bi_b", "cred_pos_b", "cred_ec_b"):
            _create_credential(client, adm_b_hdr, adm_b_pw, cid, "u2", "q" * 8)

        base_payload = {
            "target_month": "2025-12",
            "area_code": "QY1201",
            "subdir": "",
            "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
        }
        # 路径穿越
        bad_sub = dict(base_payload, subdir="../escape")
        assert client.post("/api/v1/bulk-collect/jobs", json=bad_sub, headers=usr_a_hdr).status_code == 422
        # 非法/未来月份
        assert client.post(
            "/api/v1/bulk-collect/jobs", json=dict(base_payload, target_month="2026/12"), headers=usr_a_hdr
        ).status_code == 422
        future_month = (datetime.now(BEIJING_TZ) + timedelta(days=70)).strftime("%Y-%m")
        assert client.post(
            "/api/v1/bulk-collect/jobs", json=dict(base_payload, target_month=future_month), headers=usr_a_hdr
        ).status_code == 422
        # 缺少系统账号 / 引用他租户账号
        missing_slot = dict(base_payload, credentials={"bi": "cred_bi", "pos": "cred_pos"})
        assert client.post("/api/v1/bulk-collect/jobs", json=missing_slot, headers=usr_a_hdr).status_code == 422
        cross_cred = dict(
            base_payload,
            credentials={"bi": "cred_bi_b", "pos": "cred_pos", "ec": "cred_ec"},
        )
        assert client.post("/api/v1/bulk-collect/jobs", json=cross_cred, headers=usr_a_hdr).status_code == 404
        # 未登录不可访问
        assert client.get("/api/v1/bulk-collect/jobs").status_code == 401

        # 创建成功作业后跨租户访问一律 404
        ctx.bulk_collector.runner = _fake_runner_factory({"calls": 0})
        created = client.post("/api/v1/bulk-collect/jobs", json=base_payload, headers=usr_a_hdr)
        assert created.status_code == 201, created.text
        job_id = created.json()["job_id"]
        assert client.get(f"/api/v1/bulk-collect/jobs/{job_id}", headers=adm_b_hdr).status_code == 404
        assert client.get(f"/api/v1/bulk-collect/jobs/{job_id}/manifest", headers=adm_b_hdr).status_code == 404
        assert client.get(f"/api/v1/bulk-collect/jobs/{job_id}/archive.zip", headers=adm_b_hdr).status_code == 404


def test_w35_07_custom_tenant_allowlist_guard_and_vault_in_bulk_collect(tmp_path: Path) -> None:
    """W35.1 · 租户自定义白名单写入 state_store 后，批量直采作业按租户动态放行且 Vault 解密成功。"""
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    seeded = _seed_tenant(ctx, "tenant_a")
    _, adm_pw = seeded["adm"]
    _, usr_pw = seeded["usr"]

    # 静态守卫仅含内置模板；自定义规则须由按租户解析器注入
    assert ctx.bulk_collector.allowlist_guard_resolver is not None
    assert "site_eeka_all" not in {p.profile_id for p in ctx.browser_pool.allowlist_guard.list_profiles()}

    seen: dict[str, Any] = {}
    xlsx = _xlsx_bytes(4)

    async def _custom_runner(**kwargs: Any) -> dict[str, Any]:
        guard = kwargs["allowlist_guard"]
        assert isinstance(guard, DomainAllowlistGuard)
        seen["profiles"] = sorted(p.profile_id for p in guard.list_profiles())
        assert {p.profile_id for p in guard.list_profiles()} >= {"site_eeka_all"}
        targets = {
            "bi": "https://fbi.eeka.com:47797/webroot/decision",
            "pos": "https://pos.eeka.info:2022/Login/Index",
            "ec": "https://ec-console.eeka.com/workplace",
        }
        for url in targets.values():
            guard.assert_allowed(url, profile_id="site_eeka_all", context="navigation")
        vault = kwargs["vault"]
        resolved: dict[str, str] = {}
        for slot, url in targets.items():
            for field_name in ("username", "password"):
                value, _meta = vault.resolve_secret_for_injection(
                    kwargs["credentials"][slot],
                    field_name=field_name,
                    target_url=url,
                    actor_role=kwargs["actor_role"],
                    task_id=kwargs["job_id"],
                    allowlist_guard=guard,
                )
                resolved[f"{slot}.{field_name}"] = value
        seen["resolved"] = resolved

        batch_dir: Path = kwargs["batch_dir"]
        manifest0 = json.loads((batch_dir / "manifest.json").read_text(encoding="utf-8"))
        items = manifest0["reports"]
        for it in items:
            fname = f"{it['report_key']}_2025-12.xlsx"
            (batch_dir / fname).write_bytes(xlsx)
            it.update(
                {
                    "status": "success",
                    "filename": fname,
                    "size_bytes": len(xlsx),
                    "sha256": "abc",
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

    ctx.bulk_collector.runner = _custom_runner

    with TestClient(app) as client:
        adm_hdr = _hdr(_login(client, "tenant_a", "adm", adm_pw))
        usr_hdr = _hdr(_login(client, "tenant_a", "usr", usr_pw))
        prof_resp = client.post(
            "/api/v1/tenant/allowlist/profiles",
            json={
                "current_password": adm_pw,
                "profile_id": "site_eeka_all",
                "name": "EEKA 业务站点",
                "track": "live_demo",
                "valid_days": 30,
                "grantee_role": "USER",
                "allowed_hosts": [
                    {"pattern": "fbi.eeka.com", "ports": [], "allow_any_port": True, "schemes": ["https"]},
                    {"pattern": "pos.eeka.info", "ports": [], "allow_any_port": True, "schemes": ["https"]},
                    {"pattern": "ec-console.eeka.com", "ports": [], "allow_any_port": True, "schemes": ["https"]},
                    {"pattern": "ec-api-b.eeka.com", "ports": [], "allow_any_port": True, "schemes": ["https"]},
                ],
                "auth_redirect_hosts": [],
                "path_prefixes": ["/"],
            },
            headers=adm_hdr,
        )
        assert prof_resp.status_code == 201, prof_resp.text

        secret_user = "CUSTOM-PROFILE-USER-77"
        secret_pass = "CUSTOM-PROFILE-PASS-88"
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(
                client, adm_hdr, adm_pw, cid, secret_user, secret_pass, profile_id="site_eeka_all"
            )

        create_resp = client.post(
            "/api/v1/bulk-collect/jobs",
            json={
                "target_month": "2025-12",
                "area_code": "QY1201",
                "subdir": "",
                "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
            },
            headers=usr_hdr,
        )
        assert create_resp.status_code == 201, create_resp.text
        job_id = create_resp.json()["job_id"]
        final: dict[str, Any] = {}
        for _ in range(150):
            resp = client.get(f"/api/v1/bulk-collect/jobs/{job_id}", headers=usr_hdr)
            assert resp.status_code == 200, resp.text
            final = resp.json()
            if final["status"] in ("completed", "partial_failed", "failed"):
                break
            time.sleep(0.05)
        assert final["status"] == "completed", final
        assert final["summary"]["success"] == 20
        assert secret_user not in json.dumps(final, ensure_ascii=False)
        assert secret_pass not in json.dumps(final, ensure_ascii=False)

    assert "site_eeka_all" in seen["profiles"]
    assert seen["resolved"]["bi.username"] == secret_user
    assert seen["resolved"]["bi.password"] == secret_pass
    assert seen["resolved"]["pos.username"] == secret_user
    assert seen["resolved"]["ec.password"] == secret_pass


def test_w35_08_launch_browser_remote_ws_and_local_launch_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """W35.1 · 配置 browser_ws_endpoint 时连接远程 browser-farm，否则回落本地启动。"""

    class _FakeChromium:
        def __init__(self) -> None:
            self.calls: list[tuple[str, Any]] = []
            self.executable_path = ""

        async def connect(self, ws_endpoint: str) -> Any:
            self.calls.append(("connect", ws_endpoint))
            return SimpleNamespace(kind="remote", endpoint=ws_endpoint)

        async def launch(self, **kwargs: Any) -> Any:
            self.calls.append(("launch", kwargs))
            return SimpleNamespace(kind="local", kwargs=kwargs)

    class _FakePlaywright:
        def __init__(self) -> None:
            self.chromium = _FakeChromium()

    monkeypatch.setattr(
        "core.direct_collector.resolve_chromium_executable",
        lambda *_a, **_k: "/opt/chromium/chrome",
    )

    async def _run() -> None:
        remote_pw = _FakePlaywright()
        remote_settings = _settings(tmp_path, BROWSER_WS_ENDPOINT="ws://browser-farm:3001")
        remote = await _launch_browser(remote_pw, remote_settings)
        assert remote.kind == "remote"
        assert remote_pw.chromium.calls == [("connect", "ws://browser-farm:3001")]

        local_pw = _FakePlaywright()
        local_settings = _settings(tmp_path)
        local = await _launch_browser(local_pw, local_settings)
        assert local.kind == "local"
        assert len(local_pw.chromium.calls) == 1
        method, launch_kwargs = local_pw.chromium.calls[0]
        assert method == "launch"
        assert launch_kwargs["headless"] is True
        assert launch_kwargs["executable_path"] == "/opt/chromium/chrome"

    asyncio.run(_run())
