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
from backend.bulk_collector import build_archive_filename
from core.credential_vault import CredentialVault
from core.direct_collector import (
    BEIJING_TZ,
    CATALOG_BY_KEY,
    DEFAULT_FINEBI_MAX_CONCURRENCY,
    REPORT_CATALOG,
    _apply_finebi_region_filter,
    _clear_finebi_filter,
    _collect_finebi_dashboard,
    _ec_filter_params,
    _fr_params_for,
    _launch_browser,
    _login_bi,
    _login_ec,
    _login_pos,
    _normalize_spec_result,
    _set_finebi_dates,
    _UrlGuard,
    _wait_finebi_controls_ready,
    build_manifest,
    build_output_filename,
    build_pos_request_json,
    compute_duration_ms,
    count_biff_rows,
    count_xlsx_rows,
    group_specs_by_entry_id,
    inspect_table_bytes,
    new_item_state,
    resolve_batch_dir,
    resolve_bulk_collect_runtime_options,
    resolve_collection_period,
    run_collect_batch,
    run_finebi_grouped_specs,
    write_manifest_atomic,
)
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


def _build_app(tmp_path: Path, **env_overrides: Any) -> Any:
    return create_backend_app(
        settings=_settings(tmp_path, **env_overrides),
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
    assert len(REPORT_CATALOG) == 25
    keys = [s.report_key for s in REPORT_CATALOG]
    assert len(set(keys)) == 25
    assert set(keys) == {
        "bi_4204_current",
        "bi_4203_current",
        "bi_4302_current",
        "bi_4302_prior",
        "bi_4112_current",
        "bi_4112_prior",
        "bi_4113_current",
        "bi_4113_prior",
        "bi_4411_current",
        "bi_4409_current",
        "bi_4406_current",
        "bi_4407_current",
        "bi_4105_current",
        "bi_4105_prior",
        "bi_4404_current",
        "bi_2101_area_current",
        "bi_2101_store_current",
        "bi_2106_current",
        "bi_2106_prior",
        "bi_4104_current",
        "bi_4115_current",
        "pos_recharge_current",
        "ec_moment_current",
        "ec_chat_current",
        "ec_task_store_current",
    }
    systems = [s.system for s in REPORT_CATALOG]
    assert systems.count("bi_finereport") == 12
    assert systems.count("bi_finebi") == 9
    assert systems.count("pos") == 1
    assert systems.count("ec") == 3

    # 区域口径锁定：东北过滤 / 全区域（W35.15 新增 bi_4409_current，锁定 25 份）
    region_keys = {s.report_key for s in REPORT_CATALOG if s.area_policy == "region"}
    assert region_keys == {
        "bi_4204_current",
        "bi_4113_current",
        "bi_4113_prior",
        "bi_4411_current",
        "bi_4409_current",
        "bi_4406_current",
        "bi_4407_current",
        "bi_4105_current",
        "bi_4105_prior",
        "bi_4404_current",
        "bi_2101_store_current",
        "bi_2106_current",
        "bi_2106_prior",
        "bi_4104_current",
        "bi_4115_current",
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
    # 2106 当期与同期均复用同一 entry_id、销售区域过滤并清空商品品牌/商品二级
    s2106 = CATALOG_BY_KEY["bi_2106_current"]
    s2106_pri = CATALOG_BY_KEY["bi_2106_prior"]
    assert s2106.filter_label == "销售区域"
    assert s2106.needs_region_filter is True
    assert s2106.clear_filter_labels == ("商品品牌", "商品二级")
    assert s2106_pri.system == "bi_finebi"
    assert s2106_pri.period == "prior"
    assert s2106_pri.area_policy == "region"
    assert s2106_pri.entry_id == s2106.entry_id
    assert s2106_pri.filter_label == "销售区域"
    assert s2106_pri.needs_region_filter is True
    assert s2106_pri.clear_filter_labels == ("商品品牌", "商品二级")
    # 4406 / 4407 礼品核销 legacy FineReport + 东北区域过滤
    s4406 = CATALOG_BY_KEY["bi_4406_current"]
    s4407 = CATALOG_BY_KEY["bi_4407_current"]
    assert (s4406.system, s4406.engine, s4406.period, s4406.area_policy) == ("bi_finereport", "legacy", "current", "region")
    assert s4406.entry_id == "26016b2e-4e6b-4553-947b-ff8c1f43dd14"
    assert (s4407.system, s4407.engine, s4407.period, s4407.area_policy) == ("bi_finereport", "legacy", "current", "region")
    assert s4407.entry_id == "6c83ebc3-352b-4ad6-97a5-fb37a8962522"
    # 4104 仅保留东北过滤 1 份，不再重复全区域
    assert [s.report_key for s in REPORT_CATALOG if "4104" in s.report_key] == ["bi_4104_current"]
    assert CATALOG_BY_KEY["bi_4104_current"].area_policy == "region"
    # 4115 自然月整月 + 区域积分消化 Tab + 主维护区域过滤（W35.7）
    s4115 = CATALOG_BY_KEY["bi_4115_current"]
    assert s4115.tab == "区域积分消化"
    assert s4115.date_mode == "natural_month"
    assert s4115.area_policy == "region"
    assert s4115.needs_region_filter is True
    assert s4115.filter_label == "主维护区域"
    # 4113 当期与同期复用同一 entry_id，均走东北过滤
    s4113_cur = CATALOG_BY_KEY["bi_4113_current"]
    s4113_pri = CATALOG_BY_KEY["bi_4113_prior"]
    assert s4113_pri.system == "bi_finereport"
    assert s4113_pri.period == "prior"
    assert s4113_pri.area_policy == "region"
    assert s4113_pri.entry_id == s4113_cur.entry_id
    # 4302 双期且需要 P_DATE_RANGE
    assert CATALOG_BY_KEY["bi_4302_current"].requires_p_date_range is True
    assert CATALOG_BY_KEY["bi_4302_prior"].requires_p_date_range is True
    # 4411 与 4409 均走 v10 新引擎
    assert CATALOG_BY_KEY["bi_4411_current"].engine == "v10"
    assert CATALOG_BY_KEY["bi_4409_current"].engine == "v10"
    # 4302/4112/4113 同期成对存在
    for base in ("4302", "4112", "4113"):
        assert f"bi_{base}_current" in CATALOG_BY_KEY
        assert f"bi_{base}_prior" in CATALOG_BY_KEY


def test_w35_02_period_windows_4302_anchor_and_4115_natural_month() -> None:
    now = datetime(2026, 12, 23, 10, 0, tzinfo=BEIJING_TZ)
    p = resolve_collection_period("2026-12", now=now)
    assert p.target_month == "2026-12"
    assert (p.current_start, p.current_end) == (date(2026, 12, 1), date(2026, 12, 22))
    # W35.4：月中当期同期对齐去年同月同日（2025-12-22）
    assert (p.prior_start, p.prior_end) == (date(2025, 12, 1), date(2025, 12, 22))
    assert (p.natural_start, p.natural_end) == (date(2026, 12, 1), date(2026, 12, 31))
    assert p.current_p_date_range == date(2026, 11, 30)
    assert p.prior_p_date_range == date(2025, 11, 30)
    # 4115 固定自然月整月；其余常规表当期 1 号至昨日、同期去年同月同日
    assert p.window_for(CATALOG_BY_KEY["bi_4115_current"]) == (date(2026, 12, 1), date(2026, 12, 31))
    assert p.window_for(CATALOG_BY_KEY["bi_4105_current"]) == (date(2026, 12, 1), date(2026, 12, 22))
    assert p.window_for(CATALOG_BY_KEY["bi_4105_prior"]) == (date(2025, 12, 1), date(2025, 12, 22))
    assert p.window_for(CATALOG_BY_KEY["pos_recharge_current"]) == (date(2026, 12, 1), date(2026, 12, 22))

    # W35.4：EC 邀约任务 start_end 取当月 1 日至次月 2 日（兼容跨年），creation 仍取当期窗口
    ec_task_params = _ec_filter_params(CATALOG_BY_KEY["ec_task_store_current"], p)
    assert ec_task_params == {
        "startTime": "2026-12-01 00:00:00",
        "endTime": "2027-01-02 23:59:59",
    }
    ec_moment_params = _ec_filter_params(CATALOG_BY_KEY["ec_moment_current"], p)
    assert ec_moment_params == {
        "creationDateStart": "2026-12-01 00:00:00",
        "creationDateEnd": "2026-12-22 23:59:59",
    }

    # 历史月份：整月 + 同期整月末 + 1 月跨年锚点
    p_hist = resolve_collection_period("2026-01", now=datetime(2026, 3, 5, tzinfo=BEIJING_TZ))
    assert (p_hist.current_start, p_hist.current_end) == (date(2026, 1, 1), date(2026, 1, 31))
    assert p_hist.current_p_date_range == date(2025, 12, 31)
    assert p_hist.prior_p_date_range == date(2024, 12, 31)
    assert (p_hist.prior_start, p_hist.prior_end) == (date(2025, 1, 1), date(2025, 1, 31))
    assert _ec_filter_params(CATALOG_BY_KEY["ec_task_store_current"], p_hist) == {
        "startTime": "2026-01-01 00:00:00",
        "endTime": "2026-02-02 23:59:59",
    }

    # 闰年 2 月安全截断（历史整月 2024-02 -> 2023-02-28；月中 2024-02-29 -> 2023-02-28）
    p_leap_hist = resolve_collection_period("2024-02", now=datetime(2024, 3, 5, tzinfo=BEIJING_TZ))
    assert (p_leap_hist.current_start, p_leap_hist.current_end) == (date(2024, 2, 1), date(2024, 2, 29))
    assert (p_leap_hist.prior_start, p_leap_hist.prior_end) == (date(2023, 2, 1), date(2023, 2, 28))
    p_leap_mid = resolve_collection_period("2024-02", now=datetime(2024, 2, 29, 12, 0, tzinfo=BEIJING_TZ))
    assert (p_leap_mid.current_start, p_leap_mid.current_end) == (date(2024, 2, 1), date(2024, 2, 28))
    assert (p_leap_mid.prior_start, p_leap_mid.prior_end) == (date(2023, 2, 1), date(2023, 2, 28))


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
    assert (
        build_output_filename(spec, "2026-12", "QY1201")
        == "4105_新开发及消费_主维护店铺_当期_2026-12_QY1201.xlsx"
    )
    spec_all = CATALOG_BY_KEY["bi_4203_current"]
    assert (
        build_output_filename(spec_all, "2026-12", "QY1201")
        == "4203_新老顾客消费行为分析_区域_2026-12_ALL.xlsx"
    )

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
    assert manifest["summary"] == {
        "total": len(REPORT_CATALOG),
        "success": 1,
        "failed": 1,
        "pending": len(REPORT_CATALOG) - 2,
    }
    assert len(manifest["reports"]) == len(REPORT_CATALOG)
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
        fname0 = build_output_filename(REPORT_CATALOG[0], kwargs["target_month"], kwargs["area_code"])
        items[0].update(
            {
                "status": "success",
                "filename": fname0,
                "size_bytes": len(xlsx),
                "sha256": "deadbeef",
                "row_count": 3,
                "attempts": 1,
                "duration_ms": 12,
            }
        )
        (batch_dir / fname0).write_bytes(xlsx)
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
        assert cat["total"] == len(REPORT_CATALOG)
        assert len(cat["reports"]) == len(REPORT_CATALOG)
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
        assert created["total"] == len(REPORT_CATALOG)
        assert len(created["reports"]) == len(REPORT_CATALOG)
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
        assert final["summary"]["total"] == len(REPORT_CATALOG)
        assert final["archive_ready"] is True
        assert len(final["reports"]) == len(REPORT_CATALOG)
        assert final["reports"][0]["row_count"] == 3
        assert secret_user not in json.dumps(final, ensure_ascii=False)
        assert secret_pass not in json.dumps(final, ensure_ascii=False)
        assert counter["calls"] == 1

        # 清单接口
        man_resp = client.get(f"/api/v1/bulk-collect/jobs/{job_id}/manifest", headers=usr_hdr)
        assert man_resp.status_code == 200, man_resp.text
        manifest = man_resp.json()
        assert manifest["schema_version"] == "w35.manifest.v1"
        assert len(manifest["reports"]) == len(REPORT_CATALOG)
        assert manifest["reports"][0]["report_key"] == "bi_4204_current"
        assert manifest["summary"]["success"] == 1

        # 单文件下载与 ZIP 打包（验证中文可读文件名与 RFC 5987 响应头）
        expected_cn_name = "4204_新老顾客消费行为分析_门店_2025-12_QY1201.xlsx"
        file_resp = client.get(
            f"/api/v1/bulk-collect/jobs/{job_id}/files/bi_4204_current", headers=usr_hdr
        )
        assert file_resp.status_code == 200
        assert file_resp.content[:4] == b"PK\x03\x04"
        assert "filename*=UTF-8''" in file_resp.headers["content-disposition"]
        zip_resp = client.get(f"/api/v1/bulk-collect/jobs/{job_id}/archive.zip", headers=usr_hdr)
        assert zip_resp.status_code == 200
        assert zip_resp.headers["content-type"].startswith("application/zip")
        names = _extract_zip_names(zip_resp.content)
        assert "manifest.json" in names
        assert expected_cn_name in names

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
        assert final["summary"]["success"] == len(REPORT_CATALOG)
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


def test_w35_09_unpack_compat_ec_js_fix_and_polling_logins() -> None:
    """W35.3 · 验证单值 bytes/二元组兼容、EC 登录 JS 修正与三系统轮询登录及脱敏诊断。"""
    # 1. _normalize_spec_result 兼容单值 bytes 与 (bytes, note) 二元组
    assert _normalize_spec_result(b"PK\x03\x04abc") == (b"PK\x03\x04abc", None)
    assert _normalize_spec_result((b"PK\x03\x04abc", "fallback note")) == (b"PK\x03\x04abc", "fallback note")
    assert _normalize_spec_result((bytearray(b"abc"), None)) == (b"abc", None)
    with pytest.raises(ValueError):
        _normalize_spec_result("not-bytes")

    class _NoopGuard:
        def check(self, url: str, *, context: str = "api_call") -> None:
            return None

    class _FakeNavCtx:
        async def __aenter__(self) -> None:
            return None

        async def __aexit__(self, *_a: Any) -> bool:
            return False

    class _FakeLocator:
        def __init__(self, on_click: Any = None, texts: list[str] | None = None) -> None:
            self._on_click = on_click
            self._texts = texts or []
            self.first = self
            self.last = self

        async def click(self, **_k: Any) -> None:
            if self._on_click:
                self._on_click()

        async def all_inner_texts(self) -> list[str]:
            return list(self._texts)

    # 2. BI：已登录直接跳入 /decision 时无需重复填表；延迟下发令牌时轮询成功；超时附脱敏 URL/标题不泄密
    async def _run() -> None:
        # 2a. BI 已登录直接进 /decision
        filled: list[str] = []

        class _BiAlreadyLoggedPage:
            url = "https://fbi.eeka.com:47797/webroot/decision#/directory"

            async def goto(self, *_a: Any, **_k: Any) -> None:
                return None

            async def query_selector(self, _sel: str) -> Any:
                return None

            async def fill(self, sel: str, _v: str) -> None:
                filled.append(sel)

            async def title(self) -> str:
                return "帆软决策系统"

        class _BiAlreadyLoggedCtx:
            def __init__(self) -> None:
                self.closed = False

            async def route(self, *_a: Any, **_k: Any) -> None:
                return None

            async def new_page(self) -> Any:
                return _BiAlreadyLoggedPage()

            async def cookies(self) -> list[dict[str, str]]:
                return [{"name": "fine_auth_token", "value": "tok-already"}]

            async def close(self) -> None:
                self.closed = True

        class _BiAlreadyLoggedBrowser:
            async def new_context(self, **_k: Any) -> Any:
                return _BiAlreadyLoggedCtx()

        ctx_bi, cks, tok = await _login_bi(
            _BiAlreadyLoggedBrowser(),
            username="bi_u",
            password="bi_secret_password_99",
            url_guard=_NoopGuard(),  # type: ignore[arg-type]
            blocked_out=[],
            timeout_sec=1.0,
            poll_interval_sec=0.05,
        )
        assert tok == "tok-already" and cks["fine_auth_token"] == "tok-already"
        assert filled == []
        assert ctx_bi.closed is False

        # 2b. BI 登录后延迟 3 次探测拿到 token；超时场景脱敏诊断无账密/query
        poll_count = {"bi": 0}

        class _BiPollPage:
            url = "https://fbi.eeka.com:47797/webroot/decision/login?token=LEAK_QUERY&user=bi_u"

            async def goto(self, *_a: Any, **_k: Any) -> None:
                return None

            async def query_selector(self, sel: str) -> Any:
                return object() if sel == "#username" else None

            async def fill(self, *_a: Any, **_k: Any) -> None:
                return None

            def expect_navigation(self, **_k: Any) -> Any:
                return _FakeNavCtx()

            async def click(self, *_a: Any, **_k: Any) -> None:
                return None

            async def title(self) -> str:
                return "BI 登录页 bi_secret_password_99"

        class _BiPollCtx:
            def __init__(self, succeed_after: int | None) -> None:
                self.succeed_after = succeed_after
                self.closed = False

            async def route(self, *_a: Any, **_k: Any) -> None:
                return None

            async def new_page(self) -> Any:
                return _BiPollPage()

            async def cookies(self) -> list[dict[str, str]]:
                poll_count["bi"] += 1
                if self.succeed_after is not None and poll_count["bi"] >= self.succeed_after:
                    return [{"name": "fine_auth_token", "value": "tok-delayed"}]
                return []

            async def close(self) -> None:
                self.closed = True

        class _BiPollBrowser:
            def __init__(self, succeed_after: int | None) -> None:
                self.ctx = _BiPollCtx(succeed_after)

            async def new_context(self, **_k: Any) -> Any:
                return self.ctx

        _ctx2, _cks2, tok2 = await _login_bi(
            _BiPollBrowser(succeed_after=4),
            username="bi_u",
            password="bi_secret_password_99",
            url_guard=_NoopGuard(),  # type: ignore[arg-type]
            blocked_out=[],
            timeout_sec=1.5,
            poll_interval_sec=0.05,
        )
        assert tok2 == "tok-delayed"

        timeout_browser = _BiPollBrowser(succeed_after=None)
        with pytest.raises(ValueError) as bi_exc:
            await _login_bi(
                timeout_browser,
                username="bi_u",
                password="bi_secret_password_99",
                url_guard=_NoopGuard(),  # type: ignore[arg-type]
                blocked_out=[],
                timeout_sec=0.2,
                poll_interval_sec=0.05,
            )
        msg = str(bi_exc.value)
        assert "url=https://fbi.eeka.com:47797/webroot/decision/login" in msg
        assert "LEAK_QUERY" not in msg
        assert "bi_secret_password_99" not in msg
        assert timeout_browser.ctx.closed is True

        # 3. EC：验证 JS 无 `r.width*h` 笔误（改用 `r.width*r.height`），轮询等待 localStorage 令牌
        ec_scripts: list[str] = []
        ec_polls = {"n": 0}

        class _EcMouse:
            async def click(self, *_a: Any) -> None:
                return None

        class _EcPage:
            url = "https://ec-console.eeka.com/login?secret=EC_QUERY_SECRET"
            mouse = _EcMouse()

            async def goto(self, *_a: Any, **_k: Any) -> None:
                return None

            async def wait_for_selector(self, *_a: Any, **_k: Any) -> None:
                return None

            async def fill(self, *_a: Any, **_k: Any) -> None:
                return None

            async def evaluate(self, script: str, *_a: Any) -> Any:
                ec_scripts.append(script)
                if "querySelectorAll" in script:
                    assert "r.width*r.height" in script
                    assert "r.width*h" not in script
                    return [{"x": 100, "y": 200, "w": 4000}]
                ec_polls["n"] += 1
                if ec_polls["n"] >= 3:
                    return {"UVYC3FE78": "ec-tok-ok"}
                return {}

            async def title(self) -> str:
                return "EC 控制台"

        class _EcCtx:
            async def route(self, *_a: Any, **_k: Any) -> None:
                return None

            async def new_page(self) -> Any:
                return _EcPage()

            async def cookies(self) -> list[dict[str, str]]:
                return [{"name": "sid", "value": "c1", "domain": ".eeka.com"}]

            async def close(self) -> None:
                return None

        class _EcBrowser:
            async def new_context(self, **_k: Any) -> Any:
                return _EcCtx()

        _ec_ctx, ec_cks, ec_tok = await _login_ec(
            _EcBrowser(),
            username="ec_u",
            password="ec_secret_password_88",
            url_guard=_NoopGuard(),  # type: ignore[arg-type]
            timeout_sec=1.5,
            poll_interval_sec=0.05,
        )
        assert ec_tok == "ec-tok-ok"
        assert ec_cks["sid"] == "c1"
        assert ec_polls["n"] >= 3

        # 4. POS：轮询处理门店区域弹窗并等待离开登录页拿到 Cookie；超时脱敏不泄密
        pos_state = {"step": 0, "saved": False}

        class _PosPage:
            url = "https://pos.eeka.info:2022/Login/Index?pwd=POS_QUERY_LEAK"

            async def goto(self, *_a: Any, **_k: Any) -> None:
                return None

            async def wait_for_selector(self, *_a: Any, **_k: Any) -> None:
                return None

            async def fill(self, *_a: Any, **_k: Any) -> None:
                return None

            def get_by_text(self, text: str, **_k: Any) -> Any:
                def _on_click() -> None:
                    if text == "保存":
                        pos_state["saved"] = True
                        self.url = "https://pos.eeka.info:2022/Home/Index?pwd=POS_QUERY_LEAK"

                return _FakeLocator(on_click=_on_click)

            def locator(self, sel: str) -> Any:
                if sel == "dd":
                    return _FakeLocator(texts=["请选择", "东北区域"])
                return _FakeLocator()

            async def wait_for_timeout(self, _ms: int) -> None:
                return None

            async def evaluate(self, _script: str) -> str:
                pos_state["step"] += 1
                if not pos_state["saved"] and pos_state["step"] == 2:
                    return "请选择门店区域"
                return "POS 首页"

            async def title(self) -> str:
                return "POS 系统"

        class _PosCtx:
            def __init__(self, page: Any, allow_cookie: bool) -> None:
                self.page = page
                self.allow_cookie = allow_cookie
                self.closed = False

            async def route(self, *_a: Any, **_k: Any) -> None:
                return None

            async def new_page(self) -> Any:
                return self.page

            async def cookies(self) -> list[dict[str, str]]:
                if self.allow_cookie and pos_state["saved"]:
                    return [{"name": "ASP.NET_SessionId", "value": "pos-cookie-1"}]
                return []

            async def close(self) -> None:
                self.closed = True

        class _PosBrowser:
            def __init__(self, allow_cookie: bool) -> None:
                self.page = _PosPage()
                self.ctx = _PosCtx(self.page, allow_cookie)

            async def new_context(self, **_k: Any) -> Any:
                return self.ctx

        _pos_ctx, pos_cks = await _login_pos(
            _PosBrowser(allow_cookie=True),
            username="pos_u",
            password="pos_secret_password_77",
            url_guard=_NoopGuard(),  # type: ignore[arg-type]
            region_name="东北区域",
            timeout_sec=1.5,
            poll_interval_sec=0.05,
        )
        assert pos_cks["ASP.NET_SessionId"] == "pos-cookie-1"

        pos_state["step"] = 0
        pos_state["saved"] = False
        timeout_pos = _PosBrowser(allow_cookie=False)
        with pytest.raises(ValueError) as pos_exc:
            await _login_pos(
                timeout_pos,
                username="pos_u",
                password="pos_secret_password_77",
                url_guard=_NoopGuard(),  # type: ignore[arg-type]
                region_name="东北区域",
                timeout_sec=0.2,
                poll_interval_sec=0.05,
            )
        pmsg = str(pos_exc.value)
        assert "url=https://pos.eeka.info:2022/Home/Index" in pmsg
        assert "POS_QUERY_LEAK" not in pmsg
        assert "pos_secret_password_77" not in pmsg
        assert timeout_pos.ctx.closed is True

    asyncio.run(_run())


def test_w35_10_finebi_region_filter_polling_search_and_retry() -> None:
    """W35.3 · FineBI 区域下拉筛选：延迟渲染轮询、搜索框过滤与最多 1 次重试展开。"""

    class _FakeMouse:
        def __init__(self, owner: Any) -> None:
            self.owner = owner

        async def click(self, x: float, y: float) -> None:
            self.owner.clicks.append((x, y))
            if (x, y) == (10.0, 20.0):
                self.owner.open_count += 1

    class _FakeKeyboard:
        def __init__(self, owner: Any) -> None:
            self.owner = owner

        async def press(self, key: str) -> None:
            self.owner.keys.append(key)

        async def type(self, text: str) -> None:
            self.owner.typed.append(text)

    class _FakeFineBiPage:
        def __init__(self, mode: str) -> None:
            self.mode = mode
            self.clicks: list[tuple[float, float]] = []
            self.keys: list[str] = []
            self.typed: list[str] = []
            self.open_count = 0
            self.option_checks = 0
            self.mouse = _FakeMouse(self)
            self.keyboard = _FakeKeyboard(self)

        async def wait_for_timeout(self, _ms: int) -> None:
            return None

        async def evaluate(self, script: str, arg: Any = None) -> Any:
            if "select-trigger" in script:
                return {"x": 10.0, "y": 20.0}
            if "return Boolean(fn())" in script:
                return True
            if "'清空'" in script:
                return False
            if "querySelectorAll('input')" in script:
                if self.mode == "search":
                    return {"x": 50.0, "y": 60.0}
                return None
            if "'确定'" in script:
                return {"x": 90.0, "y": 100.0}
            if arg == "东北区域":
                self.option_checks += 1
                if self.mode == "delayed" and self.option_checks >= 3:
                    return {"x": 30.0, "y": 40.0}
                if self.mode == "search" and "东北区域" in self.typed:
                    return {"x": 30.0, "y": 40.0}
                if self.mode == "retry_open" and self.open_count >= 2:
                    return {"x": 30.0, "y": 40.0}
                return None
            return None

    async def _run() -> None:
        p1 = _FakeFineBiPage("delayed")
        err1 = await _apply_finebi_region_filter(
            p1, "主维护区域", "东北区域", option_wait_sec=0.5, poll_interval_sec=0.05, settle_ms=0
        )
        assert err1 is None
        assert p1.open_count == 1 and p1.option_checks >= 3

        p2 = _FakeFineBiPage("search")
        err2 = await _apply_finebi_region_filter(
            p2, "主维护区域", "东北区域", option_wait_sec=0.15, poll_interval_sec=0.05, settle_ms=0
        )
        assert err2 is None
        assert "东北区域" in p2.typed

        p3 = _FakeFineBiPage("retry_open")
        err3 = await _apply_finebi_region_filter(
            p3, "主维护区域", "东北区域", option_wait_sec=0.12, poll_interval_sec=0.05, max_open_retries=1, settle_ms=0
        )
        assert err3 is None
        assert p3.open_count == 2 and "Escape" in p3.keys

        p4 = _FakeFineBiPage("never")
        err4 = await _apply_finebi_region_filter(
            p4, "主维护区域", "东北区域", option_wait_sec=0.12, poll_interval_sec=0.05, max_open_retries=1, settle_ms=0
        )
        assert err4 == "筛选下拉中未找到选项「东北区域」"
        assert p4.open_count == 2

    asyncio.run(_run())


def test_w35_11_api_cancel_retry_failed_only_all_and_delete(tmp_path: Path) -> None:
    """W35.3 · 后端中断、仅重试失败项、全量重采、删除记录/文件及租户与状态隔离校验。"""
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    users_a = _seed_tenant(ctx, "tenant_a")
    users_b = _seed_tenant(ctx, "tenant_b")
    _, adm_a_pw = users_a["adm"]
    _, usr_a_pw = users_a["usr"]
    _, adm_b_pw = users_b["adm"]

    xlsx = _xlsx_bytes(4)
    state: dict[str, Any] = {
        "call_count": 0,
        "cleanup_count": 0,
        "started_evt": None,
        "seen_only_keys": [],
        "block_first": True,
    }

    async def _controllable_runner(**kwargs: Any) -> dict[str, Any]:
        state["call_count"] += 1
        call_no = state["call_count"]
        only_keys = kwargs.get("only_report_keys")
        state["seen_only_keys"].append(list(only_keys) if only_keys is not None else None)
        batch_dir: Path = kwargs["batch_dir"]
        progress_cb = kwargs.get("progress_cb")
        manifest0 = json.loads((batch_dir / "manifest.json").read_text(encoding="utf-8"))
        items = manifest0["reports"]
        try:
            if call_no == 1 and state["block_first"]:
                # 首项先落盘成功，随后阻塞等待被中断
                fname0 = build_output_filename(REPORT_CATALOG[0], kwargs["target_month"], kwargs["area_code"])
                (batch_dir / fname0).write_bytes(xlsx)
                items[0].update(
                    {
                        "status": "success",
                        "filename": fname0,
                        "size_bytes": len(xlsx),
                        "sha256": "first-ok",
                        "row_count": 4,
                        "attempts": 1,
                        "duration_ms": 10,
                    }
                )
                if progress_cb:
                    progress_cb(dict(items[0]))
                if state["started_evt"] is not None:
                    state["started_evt"].set()
                await asyncio.sleep(30.0)
            else:
                target_set = set(only_keys) if only_keys is not None else {it["report_key"] for it in items}
                for it in items:
                    if it["report_key"] not in target_set:
                        continue
                    spec = CATALOG_BY_KEY[it["report_key"]]
                    fname = build_output_filename(spec, kwargs["target_month"], kwargs["area_code"])
                    (batch_dir / fname).write_bytes(xlsx)
                    it.update(
                        {
                            "status": "success",
                            "filename": fname,
                            "size_bytes": len(xlsx),
                            "sha256": f"sha-{call_no}",
                            "row_count": 4,
                            "attempts": 1,
                            "duration_ms": 8,
                        }
                    )
                    if progress_cb:
                        progress_cb(dict(it))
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
        finally:
            state["cleanup_count"] += 1

    ctx.bulk_collector.runner = _controllable_runner

    with TestClient(app) as client:
        adm_a_hdr = _hdr(_login(client, "tenant_a", "adm", adm_a_pw))
        usr_a_hdr = _hdr(_login(client, "tenant_a", "usr", usr_a_pw))
        adm_b_hdr = _hdr(_login(client, "tenant_b", "adm", adm_b_pw))
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client, adm_a_hdr, adm_a_pw, cid, "u_a", "PassW353!Aa")

        payload = {
            "target_month": "2025-12",
            "area_code": "QY1201",
            "subdir": "",
            "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
        }
        created = client.post("/api/v1/bulk-collect/jobs", json=payload, headers=usr_a_hdr)
        assert created.status_code == 201, created.text
        job_id = created.json()["job_id"]

        # 等待首项成功进入运行中阻塞态
        for _ in range(100):
            cur = client.get(f"/api/v1/bulk-collect/jobs/{job_id}", headers=usr_a_hdr).json()
            if cur["status"] == "running" and cur["summary"]["success"] == 1:
                break
            time.sleep(0.03)
        assert cur["status"] == "running"

        # 运行中禁止删除（409）与禁止重试（409）
        assert client.delete(f"/api/v1/bulk-collect/jobs/{job_id}", headers=usr_a_hdr).status_code == 409
        assert (
            client.post(
                f"/api/v1/bulk-collect/jobs/{job_id}/retry",
                json={"mode": "failed_only"},
                headers=usr_a_hdr,
            ).status_code
            == 409
        )
        # 跨租户不可中断/重试/删除
        assert client.post(f"/api/v1/bulk-collect/jobs/{job_id}/cancel", headers=adm_b_hdr).status_code == 404
        assert client.delete(f"/api/v1/bulk-collect/jobs/{job_id}", headers=adm_b_hdr).status_code == 404

        # 中断运行中的作业
        cancel_resp = client.post(f"/api/v1/bulk-collect/jobs/{job_id}/cancel", headers=usr_a_hdr)
        assert cancel_resp.status_code == 200, cancel_resp.text
        cancelled = cancel_resp.json()
        assert cancelled["status"] == "cancelled"
        assert cancelled["summary"]["success"] == 1
        assert cancelled["summary"]["cancelled"] == len(REPORT_CATALOG) - 1
        assert cancelled["summary"]["pending"] == 0
        assert cancelled["archive_ready"] is True
        assert state["cleanup_count"] == 1
        # 磁盘 manifest 已同步为 cancelled 且首项成功文件保留
        man_after_cancel = client.get(f"/api/v1/bulk-collect/jobs/{job_id}/manifest", headers=usr_a_hdr).json()
        assert man_after_cancel["status"] == "cancelled"
        assert man_after_cancel["summary"]["success"] == 1
        assert man_after_cancel["summary"]["cancelled"] == len(REPORT_CATALOG) - 1
        batch_dir = ctx.bulk_collector._jobs[job_id].batch_dir
        first_file = batch_dir / build_output_filename(REPORT_CATALOG[0], "2025-12", "QY1201")
        assert first_file.is_file()
        # 再次中断已终态作业返回 409
        assert client.post(f"/api/v1/bulk-collect/jobs/{job_id}/cancel", headers=usr_a_hdr).status_code == 409

        # 仅重试失败/中断项：复用原 job_id 与 batch_dir，仅重跑 23 项并合并 manifest
        retry_failed_resp = client.post(
            f"/api/v1/bulk-collect/jobs/{job_id}/retry",
            json={"mode": "failed_only"},
            headers=usr_a_hdr,
        )
        assert retry_failed_resp.status_code == 200, retry_failed_resp.text
        assert retry_failed_resp.json()["job_id"] == job_id
        for _ in range(100):
            done = client.get(f"/api/v1/bulk-collect/jobs/{job_id}", headers=usr_a_hdr).json()
            if done["status"] in ("completed", "partial_failed", "failed", "cancelled"):
                break
            time.sleep(0.03)
        assert done["status"] == "completed", done
        assert done["summary"]["success"] == len(REPORT_CATALOG)
        assert done["reports"][0]["sha256"] == "first-ok"
        assert done["reports"][1]["sha256"] == "sha-2"
        assert len(state["seen_only_keys"][1]) == len(REPORT_CATALOG) - 1
        assert "bi_4204_current" not in state["seen_only_keys"][1]
        # 全部完成后再调 failed_only 返回 409
        assert (
            client.post(
                f"/api/v1/bulk-collect/jobs/{job_id}/retry",
                json={"mode": "failed_only"},
                headers=usr_a_hdr,
            ).status_code
            == 409
        )

        # 重新全量采集：按原参数新建一笔作业
        retry_all_resp = client.post(
            f"/api/v1/bulk-collect/jobs/{job_id}/retry",
            json={"mode": "all"},
            headers=usr_a_hdr,
        )
        assert retry_all_resp.status_code == 200, retry_all_resp.text
        job2_id = retry_all_resp.json()["job_id"]
        assert job2_id != job_id
        for _ in range(100):
            done2 = client.get(f"/api/v1/bulk-collect/jobs/{job2_id}", headers=usr_a_hdr).json()
            if done2["status"] in ("completed", "partial_failed", "failed", "cancelled"):
                break
            time.sleep(0.03)
        assert done2["status"] == "completed"
        assert state["seen_only_keys"][2] is None
        batch_dir_2 = ctx.bulk_collector._jobs[job2_id].batch_dir
        assert batch_dir_2.is_dir()

        # 仅删除记录（默认 delete_files=False）：记录移除、磁盘文件保留
        del1 = client.delete(f"/api/v1/bulk-collect/jobs/{job_id}", headers=usr_a_hdr)
        assert del1.status_code == 200, del1.text
        assert del1.json() == {"deleted": True, "job_id": job_id, "files_deleted": False}
        assert client.get(f"/api/v1/bulk-collect/jobs/{job_id}", headers=usr_a_hdr).status_code == 404
        assert batch_dir.is_dir() and first_file.is_file()

        # 删除记录并清理文件（delete_files=True）：记录与 batch_dir 均删除
        del2 = client.delete(f"/api/v1/bulk-collect/jobs/{job2_id}?delete_files=true", headers=usr_a_hdr)
        assert del2.status_code == 200, del2.text
        assert del2.json() == {"deleted": True, "job_id": job2_id, "files_deleted": True}
        assert client.get(f"/api/v1/bulk-collect/jobs/{job2_id}", headers=usr_a_hdr).status_code == 404
        assert not batch_dir_2.exists()

        # 同租户非本人 USER 不可删除/操作 ADMIN 的作业（403）
        adm_job = client.post("/api/v1/bulk-collect/jobs", json=payload, headers=adm_a_hdr)
        assert adm_job.status_code == 201, adm_job.text
        adm_jid = adm_job.json()["job_id"]
        for _ in range(100):
            st = client.get(f"/api/v1/bulk-collect/jobs/{adm_jid}", headers=adm_a_hdr).json()
            if st["status"] in ("completed", "partial_failed", "failed", "cancelled"):
                break
            time.sleep(0.03)
        assert client.delete(f"/api/v1/bulk-collect/jobs/{adm_jid}", headers=usr_a_hdr).status_code == 403
        assert (
            client.post(
                f"/api/v1/bulk-collect/jobs/{adm_jid}/retry",
                json={"mode": "all"},
                headers=usr_a_hdr,
            ).status_code
            == 403
        )


def test_w35_12_finebi_tab_before_dates_verify_retry_and_bi_cas_retry() -> None:
    """W35.4 · FineBI 先切 Tab 后改日期顺序、日期回读校验/input 重试/同期未生效报错及 BI CAS 自动重试。"""

    # 1. _set_finebi_dates：首轮键盘输入不生效时通过 <input> fill + Enter 重试生效；同期仍未生效则显式抛错
    class _DateInputLocator:
        def __init__(self, page_obj: Any, idx: int) -> None:
            self._page = page_obj
            self._idx = idx
            self.first = self

        async def fill(self, val: str) -> None:
            self._page.input_fills.append((self._idx, val))
            if self._page.allow_input_retry_success:
                self._page.current_dates[self._idx] = val

        async def press(self, key: str) -> None:
            self._page.input_presses.append((self._idx, key))

    class _FakeDateMouse:
        def __init__(self, page_obj: Any) -> None:
            self._page = page_obj

        async def click(self, x: float, y: float) -> None:
            self._page.events.append(f"click:{int(x)},{int(y)}")

    class _FakeDateKeyboard:
        def __init__(self, page_obj: Any) -> None:
            self._page = page_obj

        async def press(self, key: str) -> None:
            self._page.events.append(f"key:{key}")

        async def type(self, text: str) -> None:
            self._page.events.append(f"type:{text}")

    class _FakeDatePage:
        def __init__(self, *, allow_input_retry_success: bool) -> None:
            self.current_dates = ["2026-12-01", "2026-12-22"]
            self.allow_input_retry_success = allow_input_retry_success
            self.events: list[str] = []
            self.input_fills: list[tuple[int, str]] = []
            self.input_presses: list[tuple[int, str]] = []
            self.mouse = _FakeDateMouse(self)
            self.keyboard = _FakeDateKeyboard(self)

        async def wait_for_timeout(self, _ms: int) -> None:
            return None

        def locator(self, sel: str) -> Any:
            if 'data-w35-date-idx="0"' in sel:
                return _DateInputLocator(self, 0)
            if 'data-w35-date-idx="1"' in sel:
                return _DateInputLocator(self, 1)
            return _DateInputLocator(self, 0)

        async def evaluate(self, script: str, *_a: Any) -> Any:
            if "data-w35-date-idx" in script:
                return 2
            if "dateRe" in script:
                return [
                    {"t": self.current_dates[0], "x": 120, "y": 240, "isInput": True},
                    {"t": self.current_dates[1], "x": 260, "y": 240, "isInput": True},
                ]
            return None

    async def _run() -> None:
        # 1a. 首轮不生效，第二轮 <input> fill + Enter 成功
        p_retry_ok = _FakeDatePage(allow_input_retry_success=True)
        ok = await _set_finebi_dates(
            p_retry_ok, date(2025, 12, 1), date(2025, 12, 22), period="prior", settle_ms=0
        )
        assert ok is True
        assert p_retry_ok.input_fills == [(0, "2025-12-01"), (1, "2025-12-22")]
        assert p_retry_ok.current_dates == ["2025-12-01", "2025-12-22"]

        # 1b. 两轮均未生效且 period == "prior" 必须报错（绝不静默导出当期冒充同期）
        p_stuck = _FakeDatePage(allow_input_retry_success=False)
        with pytest.raises(ValueError, match="同期日期修改未生效"):
            await _set_finebi_dates(
                p_stuck, date(2025, 12, 1), date(2025, 12, 22), period="prior", settle_ms=0
            )

        # 2. _collect_finebi_dashboard：验证严格先切 Tab，再设置日期，再筛选区域，再导出
        order_log: list[str] = []
        xlsx = _xlsx_bytes(3)

        class _FakeDownload:
            async def save_as(self, dst: str) -> None:
                Path(dst).write_bytes(xlsx)

        class _DashboardMouse:
            def __init__(self, page_obj: Any) -> None:
                self._p = page_obj

            async def click(self, x: float, y: float) -> None:
                tag = self._p.coord_map.get((int(x), int(y)), f"xy:{int(x)},{int(y)}")
                order_log.append(f"click:{tag}")
                if tag == "tab:新开发及消费-主维护店铺":
                    self._p.tab_switched = True
                    # 模拟切 Tab 会把日期筛选栏重置为当期
                    self._p.dates = ["2026-12-01", "2026-12-22"]
                elif tag == "date0":
                    self._p.active_date_idx = 0
                elif tag == "date1":
                    self._p.active_date_idx = 1
                elif tag == "menu:导出Excel":
                    for cb in self._p.download_cbs:
                        cb(_FakeDownload())

        class _DashboardKeyboard:
            def __init__(self, page_obj: Any) -> None:
                self._p = page_obj

            async def press(self, _k: str) -> None:
                return None

            async def type(self, text: str) -> None:
                if self._p.active_date_idx is not None:
                    self._p.dates[self._p.active_date_idx] = text
                    order_log.append(f"set_date[{self._p.active_date_idx}]={text}")

        class _DashboardPage:
            def __init__(self) -> None:
                self.tab_switched = False
                self.dates = ["2026-12-01", "2026-12-22"]
                self.active_date_idx: int | None = None
                self.download_cbs: list[Any] = []
                self.coord_map = {
                    (11, 22): "tab:新开发及消费-主维护店铺",
                    (100, 210): "date0",
                    (220, 210): "date1",
                    (300, 120): "btn:查询",
                    (400, 80): "btn:导出",
                    (410, 110): "menu:导出Excel",
                }
                self.mouse = _DashboardMouse(self)
                self.keyboard = _DashboardKeyboard(self)

            def on(self, event: str, cb: Any) -> None:
                if event == "download":
                    self.download_cbs.append(cb)

            async def goto(self, *_a: Any, **_k: Any) -> None:
                order_log.append("goto")

            async def wait_for_timeout(self, _ms: int) -> None:
                return None

            async def evaluate(self, script: str, arg: Any = None) -> Any:
                if "dateRe" in script:
                    return [
                        {"t": self.dates[0], "x": 100, "y": 210, "isInput": False},
                        {"t": self.dates[1], "x": 220, "y": 210, "isInput": False},
                    ]
                if isinstance(arg, list) and arg:
                    txt = arg[0]
                    if txt == "新开发及消费-主维护店铺":
                        return {"x": 11, "y": 22}
                    if txt == "查询":
                        return {"x": 300, "y": 120}
                    if txt == "导出":
                        return {"x": 400, "y": 80}
                    if txt == "导出Excel":
                        return {"x": 410, "y": 110}
                return None

            async def close(self) -> None:
                return None

        class _DashboardCtx:
            async def new_page(self) -> Any:
                return _DashboardPage()

        # 复用 4105_prior 但关闭区域筛选以专注验证 Tab -> Date -> Query -> Export 顺序
        spec_4105_prior = CATALOG_BY_KEY["bi_4105_prior"]
        spec_no_region = type(spec_4105_prior)(
            **{**spec_4105_prior.__dict__, "needs_region_filter": False}
        )
        period = resolve_collection_period("2026-12", now=datetime(2026, 12, 23, 10, 0, tzinfo=BEIJING_TZ))
        raw_bytes, _note = await _collect_finebi_dashboard(
            _DashboardCtx(),
            spec_no_region,
            period,
            area_code="QY1201",
            wait_secs=1.0,
            init_wait_ms=0,
            tab_wait_ms=0,
            post_filter_wait_ms=0,
            query_wait_ms=0,
            date_settle_ms=0,
        )
        assert raw_bytes == xlsx
        tab_idx = order_log.index("click:tab:新开发及消费-主维护店铺")
        date0_idx = order_log.index("set_date[0]=2025-12-01")
        date1_idx = order_log.index("set_date[1]=2025-12-22")
        query_idx = order_log.index("click:btn:查询")
        assert tab_idx < date0_idx < date1_idx < query_idx

        # 3. _login_bi：首次提交停在 /cas/login 无令牌时自动重进入口重试第 2 次并成功
        bi_state = {"gotos": 0, "submits": 0}

        class _NoopGuard:
            def check(self, url: str, *, context: str = "api_call") -> None:
                return None

        class _NavCtx:
            async def __aenter__(self) -> None:
                return None

            async def __aexit__(self, *_a: Any) -> bool:
                return False

        class _CasRetryPage:
            url = "https://sso.eeka.com/cas/login"

            async def goto(self, *_a: Any, **_k: Any) -> None:
                bi_state["gotos"] += 1
                self.url = "https://sso.eeka.com/cas/login"

            async def query_selector(self, sel: str) -> Any:
                return object() if sel == "#username" else None

            async def wait_for_selector(self, *_a: Any, **_k: Any) -> None:
                return None

            async def fill(self, *_a: Any, **_k: Any) -> None:
                return None

            def expect_navigation(self, **_k: Any) -> Any:
                return _NavCtx()

            async def click(self, *_a: Any, **_k: Any) -> None:
                bi_state["submits"] += 1
                if bi_state["submits"] >= 2:
                    self.url = "https://fbi.eeka.com:47797/webroot/decision#/directory"

            async def title(self) -> str:
                return "CAS 登录"

        class _CasRetryCtx:
            async def route(self, *_a: Any, **_k: Any) -> None:
                return None

            async def new_page(self) -> Any:
                return _CasRetryPage()

            async def cookies(self) -> list[dict[str, str]]:
                if bi_state["submits"] >= 2:
                    return [{"name": "fine_auth_token", "value": "tok-cas-retry-ok"}]
                return []

            async def close(self) -> None:
                return None

        class _CasRetryBrowser:
            async def new_context(self, **_k: Any) -> Any:
                return _CasRetryCtx()

        _ctx, _cks, tok = await _login_bi(
            _CasRetryBrowser(),
            username="bi_u",
            password="bi_p",
            url_guard=_NoopGuard(),  # type: ignore[arg-type]
            blocked_out=[],
            timeout_sec=0.3,
            poll_interval_sec=0.05,
            max_login_attempts=2,
            submit_stabilize_sec=0.01,
        )
        assert tok == "tok-cas-retry-ok"
        assert bi_state["gotos"] == 2 and bi_state["submits"] == 2

    asyncio.run(_run())


def test_w35_13_disk_manifest_reload_and_latest_api_tenant_isolation(tmp_path: Path) -> None:
    """W35.4 · 重启从磁盘重载终态 manifest.json、忽略未完成/篡改清单、以及 /latest 租户隔离查询。"""
    app1 = _build_app(tmp_path)
    ctx1 = app1.state.backend_ctx
    users_a = _seed_tenant(ctx1, "tenant_a")
    users_b = _seed_tenant(ctx1, "tenant_b")
    users_c = _seed_tenant(ctx1, "tenant_c")
    _, adm_a_pw = users_a["adm"]
    _, usr_a_pw = users_a["usr"]
    _, adm_b_pw = users_b["adm"]
    _, adm_c_pw = users_c["adm"]

    xlsx = _xlsx_bytes(5)
    mode_queue = ["completed", "partial_failed", "failed", "completed"]

    async def _scripted_runner(**kwargs: Any) -> dict[str, Any]:
        mode = mode_queue.pop(0)
        batch_dir: Path = kwargs["batch_dir"]
        manifest0 = json.loads((batch_dir / "manifest.json").read_text(encoding="utf-8"))
        items = manifest0["reports"]
        if mode == "completed":
            for it in items:
                spec = CATALOG_BY_KEY[it["report_key"]]
                fname = build_output_filename(spec, kwargs["target_month"], kwargs["area_code"])
                (batch_dir / fname).write_bytes(xlsx)
                it.update(
                    {
                        "status": "success",
                        "filename": fname,
                        "size_bytes": len(xlsx),
                        "sha256": "ok-sha",
                        "row_count": 5,
                        "attempts": 1,
                        "duration_ms": 5,
                    }
                )
        elif mode == "partial_failed":
            spec0 = CATALOG_BY_KEY[items[0]["report_key"]]
            fname0 = build_output_filename(spec0, kwargs["target_month"], kwargs["area_code"])
            (batch_dir / fname0).write_bytes(xlsx)
            items[0].update(
                {
                    "status": "success",
                    "filename": fname0,
                    "size_bytes": len(xlsx),
                    "sha256": "part-sha",
                    "row_count": 5,
                    "attempts": 1,
                    "duration_ms": 5,
                }
            )
            for it in items[1:]:
                it.update({"status": "failed", "error": "mock err", "attempts": 2})
        else:
            for it in items:
                it.update({"status": "failed", "error": "all failed", "attempts": 2})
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

    ctx1.bulk_collector.runner = _scripted_runner
    job_ids: dict[str, str] = {}

    with TestClient(app1) as client1:
        adm_a_hdr = _hdr(_login(client1, "tenant_a", "adm", adm_a_pw))
        usr_a_hdr = _hdr(_login(client1, "tenant_a", "usr", usr_a_pw))
        adm_b_hdr = _hdr(_login(client1, "tenant_b", "adm", adm_b_pw))
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client1, adm_a_hdr, adm_a_pw, cid, "ua", "PassA123!")
        for cid in ("cred_bi_b", "cred_pos_b", "cred_ec_b"):
            _create_credential(client1, adm_b_hdr, adm_b_pw, cid, "ub", "PassB123!")

        def _create_and_wait(hdr: dict[str, str], body: dict[str, Any]) -> str:
            r = client1.post("/api/v1/bulk-collect/jobs", json=body, headers=hdr)
            assert r.status_code == 201, r.text
            jid = r.json()["job_id"]
            for _ in range(100):
                cur = client1.get(f"/api/v1/bulk-collect/jobs/{jid}", headers=hdr).json()
                if cur["status"] in ("completed", "partial_failed", "failed", "cancelled"):
                    break
                time.sleep(0.02)
            return jid

        # 1) tenant_a 2025-11 completed (by usr)
        job_ids["a_nov_ok"] = _create_and_wait(
            usr_a_hdr,
            {
                "target_month": "2025-11",
                "area_code": "QY1201",
                "subdir": "",
                "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
            },
        )
        time.sleep(0.05)
        # 2) tenant_a 2025-12 partial_failed (by usr)
        job_ids["a_dec_part"] = _create_and_wait(
            usr_a_hdr,
            {
                "target_month": "2025-12",
                "area_code": "QY1201",
                "subdir": "",
                "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
            },
        )
        time.sleep(0.05)
        # 3) tenant_a 2025-12 failed (by adm) — 不应被 /latest 选中
        job_ids["a_dec_fail"] = _create_and_wait(
            adm_a_hdr,
            {
                "target_month": "2025-12",
                "area_code": "QY1201",
                "subdir": "",
                "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
            },
        )
        # 4) tenant_b 2025-12 completed (by adm_b)
        job_ids["b_dec_ok"] = _create_and_wait(
            adm_b_hdr,
            {
                "target_month": "2025-12",
                "area_code": "QY1201",
                "subdir": "",
                "credentials": {"bi": "cred_bi_b", "pos": "cred_pos_b", "ec": "cred_ec_b"},
            },
        )

    # 在 tenant_a 下载目录写入两份不应被重载的异常清单：1) 跨租户篡改；2) 未终态初始清单
    dl_root = tmp_path / "data" / "downloads"
    tampered_dir = dl_root / "tenant_a" / "bc_tampered_001"
    tampered_dir.mkdir(parents=True, exist_ok=True)
    write_manifest_atomic(
        tampered_dir,
        build_manifest(
            job_id="bc_tampered_001",
            tenant_id="tenant_b",
            target_month="2025-12",
            area_code="QY1201",
            download_dir="downloads/tenant_a/bc_tampered_001",
            items=[{**new_item_state(REPORT_CATALOG[0], "2025-12", "QY1201"), "status": "success"}],
            extra={"status": "completed", "finished_at": "2099-01-01T00:00:00+00:00"},
        ),
    )
    unfinished_dir = dl_root / "tenant_a" / "bc_unfinished_001"
    unfinished_dir.mkdir(parents=True, exist_ok=True)
    write_manifest_atomic(
        unfinished_dir,
        build_manifest(
            job_id="bc_unfinished_001",
            tenant_id="tenant_a",
            target_month="2025-12",
            area_code="QY1201",
            download_dir="downloads/tenant_a/bc_unfinished_001",
            items=[new_item_state(REPORT_CATALOG[0], "2025-12", "QY1201")],
            extra={"status": "queued"},
        ),
    )

    # 模拟容器重启：新建全新应用实例（内存 _jobs 为空），验证 __init__ 自动从磁盘重载
    app2 = _build_app(tmp_path)
    with TestClient(app2) as client2:
        adm_a_hdr2 = _hdr(_login(client2, "tenant_a", "adm", adm_a_pw))
        usr_a_hdr2 = _hdr(_login(client2, "tenant_a", "usr", usr_a_pw))
        adm_b_hdr2 = _hdr(_login(client2, "tenant_b", "adm", adm_b_pw))
        adm_c_hdr2 = _hdr(_login(client2, "tenant_c", "adm", adm_c_pw))

        # 重启后历史列表恢复：跨租户篡改清单仍拒载，未终态孤儿清单转为 failed("服务重启中断") 便于可见与回收
        listed_a = client2.get("/api/v1/bulk-collect/jobs", headers=adm_a_hdr2).json()["jobs"]
        listed_ids_a = {j["job_id"] for j in listed_a}
        assert {job_ids["a_nov_ok"], job_ids["a_dec_part"], job_ids["a_dec_fail"]} <= listed_ids_a
        assert "bc_tampered_001" not in listed_ids_a
        assert "bc_unfinished_001" in listed_ids_a
        rec_unfin = next(j for j in listed_a if j["job_id"] == "bc_unfinished_001")
        assert rec_unfin["status"] == "failed"
        assert rec_unfin["error"] == "服务重启中断"

        # 重启后单文件与 ZIP 下载依然可用
        dl_resp = client2.get(
            f"/api/v1/bulk-collect/jobs/{job_ids['a_dec_part']}/files/bi_4204_current",
            headers=usr_a_hdr2,
        )
        assert dl_resp.status_code == 200 and dl_resp.content[:4] == b"PK\x03\x04"

        # /latest 返回本租户最新 completed / partial_failed（跳过最新的 failed！）
        latest_a = client2.get("/api/v1/bulk-collect/latest", headers=adm_a_hdr2)
        assert latest_a.status_code == 200, latest_a.text
        la = latest_a.json()
        assert la["job_id"] == job_ids["a_dec_part"]
        assert la["status"] == "partial_failed"
        assert la["manifest_url"] == f"/api/v1/bulk-collect/jobs/{job_ids['a_dec_part']}/manifest"
        assert la["archive_url"] == f"/api/v1/bulk-collect/jobs/{job_ids['a_dec_part']}/archive.zip"

        # 按 target_month / area_code 精准筛选
        latest_a_nov = client2.get(
            "/api/v1/bulk-collect/latest?target_month=2025-11&area_code=QY1201",
            headers=usr_a_hdr2,
        )
        assert latest_a_nov.status_code == 200
        assert latest_a_nov.json()["job_id"] == job_ids["a_nov_ok"]

        # 无匹配月份返回 404
        assert (
            client2.get("/api/v1/bulk-collect/latest?target_month=2020-01", headers=adm_a_hdr2).status_code
            == 404
        )
        # 租户隔离：tenant_b 只能拿到 tenant_b 自己的 latest；无记录的 tenant_c 返回 404
        latest_b = client2.get("/api/v1/bulk-collect/latest", headers=adm_b_hdr2)
        assert latest_b.status_code == 200
        assert latest_b.json()["job_id"] == job_ids["b_dec_ok"]
        assert latest_b.json()["tenant_id"] == "tenant_b"
        assert client2.get("/api/v1/bulk-collect/latest", headers=adm_c_hdr2).status_code == 404


def test_w35_14_total_duration_ms_calculation_and_disk_reload(tmp_path: Path) -> None:
    """W35.5 · total_duration_ms 纯函数计算、运行中动态耗时、落盘与重启重载恢复（含旧清单回推）。"""
    assert compute_duration_ms("2026-12-23T08:00:00Z", "2026-12-23T08:02:48Z") == 168_000
    assert compute_duration_ms("2026-12-23T08:00:00+00:00", None, now=datetime(2026, 12, 23, 8, 1, 24, tzinfo=timezone.utc)) == 84_000
    assert compute_duration_ms(None, "2026-12-23T08:02:48Z") == 0
    assert compute_duration_ms("bad-ts", "2026-12-23T08:02:48Z") == 0

    app1 = _build_app(tmp_path)
    ctx1 = app1.state.backend_ctx
    seeded = _seed_tenant(ctx1, "tenant_a")
    _, adm_pw = seeded["adm"]
    _, usr_pw = seeded["usr"]
    xlsx = _xlsx_bytes(3)

    async def _timed_runner(**kwargs: Any) -> dict[str, Any]:
        await asyncio.sleep(0.12)
        batch_dir: Path = kwargs["batch_dir"]
        manifest0 = json.loads((batch_dir / "manifest.json").read_text(encoding="utf-8"))
        items = manifest0["reports"]
        for it in items:
            spec = CATALOG_BY_KEY[it["report_key"]]
            fname = build_output_filename(spec, kwargs["target_month"], kwargs["area_code"])
            (batch_dir / fname).write_bytes(xlsx)
            it.update(
                {
                    "status": "success",
                    "filename": fname,
                    "size_bytes": len(xlsx),
                    "sha256": "dur-sha",
                    "row_count": 3,
                    "attempts": 1,
                    "duration_ms": 10,
                }
            )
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

    ctx1.bulk_collector.runner = _timed_runner

    with TestClient(app1) as client1:
        adm_hdr = _hdr(_login(client1, "tenant_a", "adm", adm_pw))
        usr_hdr = _hdr(_login(client1, "tenant_a", "usr", usr_pw))
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client1, adm_hdr, adm_pw, cid, "u_dur", "PassDur1!")

        create_resp = client1.post(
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

        seen_running_dur = None
        final: dict[str, Any] = {}
        for _ in range(100):
            cur = client1.get(f"/api/v1/bulk-collect/jobs/{job_id}", headers=usr_hdr).json()
            if cur["status"] == "running" and seen_running_dur is None:
                seen_running_dur = cur["total_duration_ms"]
            if cur["status"] in ("completed", "partial_failed", "failed", "cancelled"):
                final = cur
                break
            time.sleep(0.02)
        assert final["status"] == "completed"
        assert isinstance(final["total_duration_ms"], int)
        assert final["total_duration_ms"] >= 100
        if seen_running_dur is not None:
            assert isinstance(seen_running_dur, int) and seen_running_dur >= 0

        man = client1.get(f"/api/v1/bulk-collect/jobs/{job_id}/manifest", headers=usr_hdr).json()
        assert man["total_duration_ms"] == final["total_duration_ms"]

    # 同时放一份无显式 total_duration_ms 的历史旧清单，验证重启回推 started_at -> finished_at
    legacy_dir = tmp_path / "data" / "downloads" / "tenant_a" / "bc_legacy_dur_01"
    legacy_dir.mkdir(parents=True, exist_ok=True)
    write_manifest_atomic(
        legacy_dir,
        build_manifest(
            job_id="bc_legacy_dur_01",
            tenant_id="tenant_a",
            target_month="2025-11",
            area_code="QY1201",
            download_dir="downloads/tenant_a/bc_legacy_dur_01",
            items=[{**new_item_state(REPORT_CATALOG[0], "2025-11", "QY1201"), "status": "success"}],
            extra={
                "status": "completed",
                "created_at": "2026-12-20T01:00:00+00:00",
                "started_at": "2026-12-20T01:00:05+00:00",
                "finished_at": "2026-12-20T01:02:53+00:00",
            },
        ),
    )

    # 重启恢复：新老清单均恢复真实 total_duration_ms
    app2 = _build_app(tmp_path)
    with TestClient(app2) as client2:
        adm_hdr2 = _hdr(_login(client2, "tenant_a", "adm", adm_pw))
        reloaded = client2.get(f"/api/v1/bulk-collect/jobs/{job_id}", headers=adm_hdr2).json()
        assert reloaded["total_duration_ms"] == final["total_duration_ms"]
        reloaded_legacy = client2.get("/api/v1/bulk-collect/jobs/bc_legacy_dur_01", headers=adm_hdr2).json()
        assert reloaded_legacy["total_duration_ms"] == 168_000


def test_w35_15_finebi_grouped_concurrency_and_smart_wait() -> None:
    """W35.5 · FineBI 同 entry_id 组内严格串行、不同 entry_id 支持 2 路并发及控件就绪早停。"""
    finebi_specs = [s for s in REPORT_CATALOG if s.system == "bi_finebi"]
    groups = group_specs_by_entry_id(finebi_specs)
    assert len(groups) == 6
    by_entry = {entry_id: [s.report_key for s in gs] for entry_id, gs in groups}
    assert by_entry[CATALOG_BY_KEY["bi_4105_current"].entry_id] == ["bi_4105_current", "bi_4105_prior"]
    assert by_entry[CATALOG_BY_KEY["bi_2101_area_current"].entry_id] == [
        "bi_2101_area_current",
        "bi_2101_store_current",
    ]
    assert by_entry[CATALOG_BY_KEY["bi_2106_current"].entry_id] == [
        "bi_2106_current",
        "bi_2106_prior",
    ]

    async def _run() -> None:
        in_flight = 0
        max_in_flight = 0
        active_entries: set[str] = set()
        same_entry_overlap = False
        order_by_entry: dict[str, list[str]] = {}

        async def _run_one(spec: Any) -> None:
            nonlocal in_flight, max_in_flight, same_entry_overlap
            if spec.entry_id in active_entries:
                same_entry_overlap = True
            active_entries.add(spec.entry_id)
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
            order_by_entry.setdefault(spec.entry_id, []).append(f"start:{spec.report_key}")
            try:
                await asyncio.sleep(0.04)
            finally:
                order_by_entry[spec.entry_id].append(f"end:{spec.report_key}")
                in_flight -= 1
                active_entries.discard(spec.entry_id)

        await run_finebi_grouped_specs(finebi_specs, _run_one, max_concurrency=2)
        assert max_in_flight == 2
        assert same_entry_overlap is False
        assert order_by_entry[CATALOG_BY_KEY["bi_4105_current"].entry_id] == [
            "start:bi_4105_current",
            "end:bi_4105_current",
            "start:bi_4105_prior",
            "end:bi_4105_prior",
        ]
        assert order_by_entry[CATALOG_BY_KEY["bi_2101_area_current"].entry_id] == [
            "start:bi_2101_area_current",
            "end:bi_2101_area_current",
            "start:bi_2101_store_current",
            "end:bi_2101_store_current",
        ]

        # 控件就绪轮询：第 2 次探测即就绪应立刻返回，远快于 15s 上限
        polls = {"n": 0}
        settle_waits: list[int] = []

        class _SmartPage:
            async def evaluate(self, _script: str, _arg: Any = None) -> bool:
                polls["n"] += 1
                return polls["n"] >= 2

            async def wait_for_timeout(self, ms: int) -> None:
                settle_waits.append(ms)

        t0 = time.monotonic()
        ready = await _wait_finebi_controls_ready(
            _SmartPage(),
            target_texts=("导出",),
            check_dates=True,
            max_wait_ms=15000,
            poll_ms=50,
            settle_ms=10,
        )
        elapsed = time.monotonic() - t0
        assert ready is True
        assert polls["n"] == 2
        assert settle_waits == [10]
        assert elapsed < 1.0

    asyncio.run(_run())


def test_w35_16_unified_login_auto_retry_fresh_context_and_ec_reclick() -> None:
    """W35.6 · BI/POS/EC 统一 3 次自动重试（关旧 context 开新 context）与 EC 5s 补点登录按钮。"""

    class _NoopGuard:
        def check(self, url: str, *, context: str = "api_call") -> None:
            return None

    class _NavCtx:
        async def __aenter__(self) -> None:
            return None

        async def __aexit__(self, *_a: Any) -> bool:
            return False

    class _FakeLoc:
        def __init__(self, on_click: Any = None) -> None:
            self._on_click = on_click
            self.first = self
            self.last = self

        async def click(self, **_k: Any) -> None:
            if self._on_click:
                self._on_click()

    async def _run() -> None:
        # 1. BI：第 1 次非 CAS 网络抖动失败 -> 关闭旧 context -> 第 2 次开启全新 context 成功
        bi_ctxs: list[Any] = []

        class _BiFlakyPage:
            def __init__(self, attempt_no: int) -> None:
                self.attempt_no = attempt_no
                self.url = "https://fbi.eeka.com:47797/webroot/decision/login"

            async def goto(self, *_a: Any, **_k: Any) -> None:
                if self.attempt_no == 1:
                    raise RuntimeError("transient net jitter")

            async def query_selector(self, sel: str) -> Any:
                return object() if sel == "#username" else None

            async def wait_for_selector(self, *_a: Any, **_k: Any) -> None:
                return None

            async def fill(self, *_a: Any, **_k: Any) -> None:
                return None

            def expect_navigation(self, **_k: Any) -> Any:
                return _NavCtx()

            async def click(self, *_a: Any, **_k: Any) -> None:
                self.url = "https://fbi.eeka.com:47797/webroot/decision#/directory"

            async def title(self) -> str:
                return "BI"

        class _BiFlakyCtx:
            def __init__(self, attempt_no: int) -> None:
                self.attempt_no = attempt_no
                self.closed = False

            async def route(self, *_a: Any, **_k: Any) -> None:
                return None

            async def new_page(self) -> Any:
                return _BiFlakyPage(self.attempt_no)

            async def cookies(self) -> list[dict[str, str]]:
                if self.attempt_no >= 2:
                    return [{"name": "fine_auth_token", "value": "tok-bi-retry-2"}]
                return []

            async def close(self) -> None:
                self.closed = True

        class _BiFlakyBrowser:
            async def new_context(self, **_k: Any) -> Any:
                c = _BiFlakyCtx(len(bi_ctxs) + 1)
                bi_ctxs.append(c)
                return c

        ctx_bi, _cks_bi, tok_bi = await _login_bi(
            _BiFlakyBrowser(),
            username="u",
            password="p",
            url_guard=_NoopGuard(),  # type: ignore[arg-type]
            blocked_out=[],
            timeout_sec=0.4,
            poll_interval_sec=0.05,
            max_login_attempts=3,
            submit_stabilize_sec=0.01,
            retry_backoff_sec=0.02,
        )
        assert tok_bi == "tok-bi-retry-2"
        assert len(bi_ctxs) == 2
        assert bi_ctxs[0].closed is True and ctx_bi is bi_ctxs[1] and bi_ctxs[1].closed is False

        # 2. POS：第 1 次无 Cookie 超时 -> 关闭旧 context -> 第 2 次全新 context 登录成功
        pos_ctxs: list[Any] = []

        class _PosFlakyPage:
            def __init__(self, attempt_no: int) -> None:
                self.attempt_no = attempt_no
                self.url = "https://pos.eeka.info:2022/Login/Index"

            async def goto(self, *_a: Any, **_k: Any) -> None:
                return None

            async def wait_for_selector(self, *_a: Any, **_k: Any) -> None:
                return None

            async def fill(self, *_a: Any, **_k: Any) -> None:
                return None

            def get_by_text(self, *_a: Any, **_k: Any) -> Any:
                def _click() -> None:
                    if self.attempt_no >= 2:
                        self.url = "https://pos.eeka.info:2022/Home/Index"

                return _FakeLoc(_click)

            async def evaluate(self, _script: str) -> str:
                return "POS 首页"

            async def title(self) -> str:
                return "POS"

        class _PosFlakyCtx:
            def __init__(self, attempt_no: int) -> None:
                self.attempt_no = attempt_no
                self.closed = False

            async def route(self, *_a: Any, **_k: Any) -> None:
                return None

            async def new_page(self) -> Any:
                return _PosFlakyPage(self.attempt_no)

            async def cookies(self) -> list[dict[str, str]]:
                if self.attempt_no >= 2:
                    return [{"name": "ASP.NET_SessionId", "value": "pos-retry-ok"}]
                return []

            async def close(self) -> None:
                self.closed = True

        class _PosFlakyBrowser:
            async def new_context(self, **_k: Any) -> Any:
                c = _PosFlakyCtx(len(pos_ctxs) + 1)
                pos_ctxs.append(c)
                return c

        ctx_pos, cks_pos = await _login_pos(
            _PosFlakyBrowser(),
            username="u",
            password="p",
            url_guard=_NoopGuard(),  # type: ignore[arg-type]
            region_name="东北区域",
            timeout_sec=0.25,
            poll_interval_sec=0.05,
            max_login_attempts=3,
            retry_backoff_sec=0.02,
        )
        assert cks_pos["ASP.NET_SessionId"] == "pos-retry-ok"
        assert len(pos_ctxs) == 2
        assert pos_ctxs[0].closed is True and ctx_pos is pos_ctxs[1] and pos_ctxs[1].closed is False

        # 3a. EC：首次点击未触发，超过 reclick_after_sec 且按钮仍可见时补点一次即成功
        ec_reclick_clicks = {"n": 0}

        class _EcReclickMouse:
            async def click(self, *_a: Any) -> None:
                ec_reclick_clicks["n"] += 1

        class _EcReclickPage:
            url = "https://ec-console.eeka.com/login"
            mouse = _EcReclickMouse()

            async def goto(self, *_a: Any, **_k: Any) -> None:
                return None

            async def wait_for_selector(self, *_a: Any, **_k: Any) -> None:
                return None

            async def fill(self, *_a: Any, **_k: Any) -> None:
                return None

            async def evaluate(self, script: str, *_a: Any) -> Any:
                if "querySelectorAll" in script:
                    return [{"x": 100, "y": 200, "w": 4000}]
                if ec_reclick_clicks["n"] >= 2:
                    return {"UVYC3FE78": "ec-reclick-ok"}
                return {}

            async def title(self) -> str:
                return ""

        class _EcReclickCtx:
            async def route(self, *_a: Any, **_k: Any) -> None:
                return None

            async def new_page(self) -> Any:
                return _EcReclickPage()

            async def cookies(self) -> list[dict[str, str]]:
                return [{"name": "sid", "value": "c", "domain": ".eeka.com"}]

            async def close(self) -> None:
                return None

        class _EcReclickBrowser:
            async def new_context(self, **_k: Any) -> Any:
                return _EcReclickCtx()

        _ctx_ec1, _cks_ec1, tok_ec1 = await _login_ec(
            _EcReclickBrowser(),
            username="u",
            password="p",
            url_guard=_NoopGuard(),  # type: ignore[arg-type]
            timeout_sec=0.6,
            poll_interval_sec=0.05,
            max_login_attempts=3,
            submit_stabilize_sec=0.01,
            reclick_after_sec=0.08,
            retry_backoff_sec=0.02,
        )
        assert tok_ec1 == "ec-reclick-ok"
        assert ec_reclick_clicks["n"] == 2

        # 3b. EC：第 1 次尝试超时失败 -> 关旧 context -> 第 2 次开启全新 context 成功
        ec_ctxs: list[Any] = []

        class _EcRetryMouse:
            async def click(self, *_a: Any) -> None:
                return None

        class _EcRetryPage:
            def __init__(self, attempt_no: int) -> None:
                self.attempt_no = attempt_no
                self.url = "https://ec-console.eeka.com/login"
                self.mouse = _EcRetryMouse()

            async def goto(self, *_a: Any, **_k: Any) -> None:
                return None

            async def wait_for_selector(self, *_a: Any, **_k: Any) -> None:
                return None

            async def fill(self, *_a: Any, **_k: Any) -> None:
                return None

            async def evaluate(self, script: str, *_a: Any) -> Any:
                if "querySelectorAll" in script:
                    return [{"x": 100, "y": 200, "w": 4000}]
                if self.attempt_no >= 2:
                    return {"UVYC3FE78": "ec-fresh-ctx-ok"}
                return {}

            async def title(self) -> str:
                return "EC"

        class _EcRetryCtx:
            def __init__(self, attempt_no: int) -> None:
                self.attempt_no = attempt_no
                self.closed = False

            async def route(self, *_a: Any, **_k: Any) -> None:
                return None

            async def new_page(self) -> Any:
                return _EcRetryPage(self.attempt_no)

            async def cookies(self) -> list[dict[str, str]]:
                return [{"name": "sid", "value": "c2", "domain": ".eeka.com"}]

            async def close(self) -> None:
                self.closed = True

        class _EcRetryBrowser:
            async def new_context(self, **_k: Any) -> Any:
                c = _EcRetryCtx(len(ec_ctxs) + 1)
                ec_ctxs.append(c)
                return c

        ctx_ec2, _cks_ec2, tok_ec2 = await _login_ec(
            _EcRetryBrowser(),
            username="u",
            password="p",
            url_guard=_NoopGuard(),  # type: ignore[arg-type]
            timeout_sec=0.22,
            poll_interval_sec=0.05,
            max_login_attempts=3,
            submit_stabilize_sec=0.01,
            reclick_after_sec=1.0,
            retry_backoff_sec=0.02,
        )
        assert tok_ec2 == "ec-fresh-ctx-ok"
        assert len(ec_ctxs) == 2
        assert ec_ctxs[0].closed is True and ctx_ec2 is ec_ctxs[1] and ec_ctxs[1].closed is False

    asyncio.run(_run())


def test_w35_17_finebi_default_concurrency_3_and_failed_only_cumulative_duration(tmp_path: Path) -> None:
    """W35.6 · FineBI 默认并发=3（同 entry_id 仍串行）及 failed_only 重试累加总耗时（不计空闲间隔）。"""
    assert DEFAULT_FINEBI_MAX_CONCURRENCY == 3
    finebi_specs = [s for s in REPORT_CATALOG if s.system == "bi_finebi"]

    async def _check_c3() -> None:
        in_flight = 0
        max_in_flight = 0
        active_entries: set[str] = set()
        overlap = False

        async def _run_one(spec: Any) -> None:
            nonlocal in_flight, max_in_flight, overlap
            if spec.entry_id in active_entries:
                overlap = True
            active_entries.add(spec.entry_id)
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
            try:
                await asyncio.sleep(0.05)
            finally:
                in_flight -= 1
                active_entries.discard(spec.entry_id)

        await run_finebi_grouped_specs(finebi_specs, _run_one)
        assert max_in_flight == 3
        assert overlap is False

    asyncio.run(_check_c3())

    # failed_only 重试累加总耗时（不归零、不把人工空闲等待计入总耗时）
    app1 = _build_app(tmp_path)
    ctx1 = app1.state.backend_ctx
    seeded = _seed_tenant(ctx1, "tenant_a")
    _, adm_pw = seeded["adm"]
    _, usr_pw = seeded["usr"]
    xlsx = _xlsx_bytes(3)
    round_no = {"n": 0}

    async def _two_round_runner(**kwargs: Any) -> dict[str, Any]:
        round_no["n"] += 1
        await asyncio.sleep(0.14)
        batch_dir: Path = kwargs["batch_dir"]
        manifest0 = json.loads((batch_dir / "manifest.json").read_text(encoding="utf-8"))
        items = manifest0["reports"]
        if round_no["n"] == 1:
            spec0 = CATALOG_BY_KEY[items[0]["report_key"]]
            fname0 = build_output_filename(spec0, kwargs["target_month"], kwargs["area_code"])
            (batch_dir / fname0).write_bytes(xlsx)
            items[0].update(
                {
                    "status": "success",
                    "filename": fname0,
                    "size_bytes": len(xlsx),
                    "sha256": "r1",
                    "row_count": 3,
                    "attempts": 1,
                    "duration_ms": 10,
                }
            )
            for it in items[1:]:
                it.update({"status": "failed", "error": "transient login err", "attempts": 1})
        else:
            only_keys = set(kwargs.get("only_report_keys") or [])
            for it in items:
                if it["report_key"] in only_keys:
                    spec = CATALOG_BY_KEY[it["report_key"]]
                    fname = build_output_filename(spec, kwargs["target_month"], kwargs["area_code"])
                    (batch_dir / fname).write_bytes(xlsx)
                    it.update(
                        {
                            "status": "success",
                            "filename": fname,
                            "size_bytes": len(xlsx),
                            "sha256": "r2",
                            "row_count": 3,
                            "attempts": 1,
                            "duration_ms": 10,
                        }
                    )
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

    ctx1.bulk_collector.runner = _two_round_runner

    with TestClient(app1) as client1:
        adm_hdr = _hdr(_login(client1, "tenant_a", "adm", adm_pw))
        usr_hdr = _hdr(_login(client1, "tenant_a", "usr", usr_pw))
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client1, adm_hdr, adm_pw, cid, "u_cum", "PassCum1!")

        r1 = client1.post(
            "/api/v1/bulk-collect/jobs",
            json={
                "target_month": "2025-12",
                "area_code": "QY1201",
                "subdir": "",
                "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
            },
            headers=usr_hdr,
        )
        assert r1.status_code == 201, r1.text
        job_id = r1.json()["job_id"]

        after_r1: dict[str, Any] = {}
        for _ in range(100):
            cur = client1.get(f"/api/v1/bulk-collect/jobs/{job_id}", headers=usr_hdr).json()
            if cur["status"] in ("completed", "partial_failed", "failed", "cancelled"):
                after_r1 = cur
                break
            time.sleep(0.02)
        assert after_r1["status"] == "partial_failed"
        dur_r1 = after_r1["total_duration_ms"]
        assert dur_r1 >= 120

        # 模拟人工操作前空闲等待 0.35s，不应被计入累计总耗时
        time.sleep(0.35)

        retry_resp = client1.post(
            f"/api/v1/bulk-collect/jobs/{job_id}/retry",
            json={"mode": "failed_only"},
            headers=usr_hdr,
        )
        assert retry_resp.status_code == 200, retry_resp.text
        # 重试发起瞬间已保留上一轮累计耗时，绝不归零
        assert retry_resp.json()["total_duration_ms"] >= dur_r1

        after_r2: dict[str, Any] = {}
        for _ in range(100):
            cur = client1.get(f"/api/v1/bulk-collect/jobs/{job_id}", headers=usr_hdr).json()
            if cur["status"] in ("completed", "partial_failed", "failed", "cancelled"):
                after_r2 = cur
                break
            time.sleep(0.02)
        assert after_r2["status"] == "completed"
        dur_total = after_r2["total_duration_ms"]
        # 累计耗时 >= 两轮运行之和，且明显小于「两轮 + 350ms 空闲」
        assert dur_total >= dur_r1 + 120
        assert dur_total < dur_r1 + 330

        man = client1.get(f"/api/v1/bulk-collect/jobs/{job_id}/manifest", headers=usr_hdr).json()
        assert man["total_duration_ms"] == dur_total

    # 重启恢复校验累计总耗时保留
    app2 = _build_app(tmp_path)
    with TestClient(app2) as client2:
        adm_hdr2 = _hdr(_login(client2, "tenant_a", "adm", adm_pw))
        reloaded = client2.get(f"/api/v1/bulk-collect/jobs/{job_id}", headers=adm_hdr2).json()
        assert reloaded["total_duration_ms"] == dur_total


def test_w35_18_finebi_clear_filters_2106_4113_prior_and_chinese_zip_name(tmp_path: Path) -> None:
    """W35.7 · 2106 清空默认筛选（商品品牌/商品二级）、4113 同期参数与中文 ZIP 响应头。"""
    from urllib.parse import unquote

    # 1. 4113 同期 FineReport 参数校验（去年同月同日 + 东北区域）
    period = resolve_collection_period("2026-12", now=datetime(2026, 12, 23, 10, 0, tzinfo=BEIJING_TZ))
    params_4113_prior = _fr_params_for(CATALOG_BY_KEY["bi_4113_prior"], period, "QY1201")
    assert params_4113_prior["P_START_DATE"] == "2025-12-01"
    assert params_4113_prior["P_END_DATE"] == "2025-12-22"
    assert params_4113_prior["P_AREA_CODE"] == "QY1201"
    assert (
        build_output_filename(CATALOG_BY_KEY["bi_4113_prior"], "2026-12", "QY1201")
        == "4113_加企微及绑定商城_会员明细_同期_2026-12_QY1201.xlsx"
    )
    assert (
        build_output_filename(CATALOG_BY_KEY["bi_4115_current"], "2026-12", "QY1201")
        == "4115_区域积分消化_2026-12_QY1201.xlsx"
    )

    # 2. _clear_finebi_filter 与 _collect_finebi_dashboard(bi_2106_current) 顺序校验
    order_log: list[str] = []
    xlsx = _xlsx_bytes(4)

    class _FakeDl:
        async def save_as(self, dst: str) -> None:
            Path(dst).write_bytes(xlsx)

    class _ClearMouse:
        def __init__(self, p: Any) -> None:
            self._p = p

        async def click(self, x: float, y: float) -> None:
            key = (int(x), int(y))
            if key == (100, 100):
                self._p.open_widget = "销售区域"
                self._p.popup_open = True
                order_log.append("open:销售区域")
            elif key == (105, 150):
                self._p.region_picked = True
                order_log.append("pick:东北区域")
            elif key == (200, 100):
                self._p.open_widget = "商品品牌"
                self._p.popup_open = True
                order_log.append("open:商品品牌")
            elif key == (300, 100):
                self._p.open_widget = "商品二级"
                self._p.popup_open = True
                order_log.append("open:商品二级")
            elif key == (999, 999):
                # 确定按钮
                if self._p.open_widget in ("商品品牌", "商品二级") and self._p.pending_clear:
                    self._p.widget_text[self._p.open_widget] = "无限制"
                    self._p.pending_clear = False
                    order_log.append(f"confirm_clear:{self._p.open_widget}")
                self._p.popup_open = False
            elif key == (400, 100):
                order_log.append("click:查询")
            elif key == (500, 50):
                order_log.append("click:导出")
            elif key == (510, 80):
                order_log.append("click:导出Excel")
                for cb in self._p.dl_cbs:
                    cb(_FakeDl())

    class _ClearKeyboard:
        async def press(self, _k: str) -> None:
            return None

        async def type(self, _t: str) -> None:
            return None

    class _Page2106:
        def __init__(self, *, fail_brand: bool = False) -> None:
            self.widget_text = {"销售区域": "无限制", "商品品牌": "K", "商品二级": "成衣"}
            self.open_widget = ""
            self.popup_open = False
            self.pending_clear = False
            self.region_picked = False
            self.fail_brand = fail_brand
            self.dl_cbs: list[Any] = []
            self.mouse = _ClearMouse(self)
            self.keyboard = _ClearKeyboard()

        def on(self, ev: str, cb: Any) -> None:
            if ev == "download":
                self.dl_cbs.append(cb)

        async def goto(self, *_a: Any, **_k: Any) -> None:
            return None

        async def wait_for_timeout(self, _ms: int) -> None:
            return None

        async def evaluate(self, script: str, arg: Any = None) -> Any:
            if "dateRe" in script:
                return [
                    {"t": "2026-12-01", "x": 10, "y": 50, "isInput": False},
                    {"t": "2026-12-22", "x": 50, "y": 50, "isInput": False},
                ]
            if "select-trigger" in script and isinstance(arg, str):
                coords = {"销售区域": (100, 100), "商品品牌": (200, 100), "商品二级": (300, 100)}
                if arg in coords:
                    x, y = coords[arg]
                    return {"x": x, "y": y, "text": self.widget_text[arg]}
                return None
            if "r.width >= 100 && r.height >= 80" in script or "return Boolean(fn())" in script:
                return self.popup_open
            if "'清空'" in script:
                if self.open_widget == "销售区域":
                    return False
                if self.open_widget == "商品品牌" and self.fail_brand:
                    return True
                if self.open_widget in ("商品品牌", "商品二级"):
                    self.pending_clear = True
                    order_log.append(f"clear:{self.open_widget}")
                    return True
                return False
            if "'确定'" in script:
                return {"x": 999, "y": 999} if self.popup_open else None
            if arg == "东北区域":
                return {"x": 105, "y": 150}
            if isinstance(arg, list) and arg:
                txt = arg[0]
                if txt == "查询":
                    return {"x": 400, "y": 100}
                if txt == "导出":
                    return {"x": 500, "y": 50}
                if txt == "导出Excel":
                    return {"x": 510, "y": 80}
            return None

        async def close(self) -> None:
            return None

    class _Ctx2106:
        def __init__(self, page: Any) -> None:
            self.page = page

        async def new_page(self) -> Any:
            return self.page

    async def _run() -> None:
        p_ok = _Page2106()
        raw, _note = await _collect_finebi_dashboard(
            _Ctx2106(p_ok),
            CATALOG_BY_KEY["bi_2106_current"],
            period,
            area_code="QY1201",
            wait_secs=1.0,
            init_wait_ms=0,
            tab_wait_ms=0,
            post_filter_wait_ms=0,
            query_wait_ms=0,
            date_settle_ms=0,
        )
        assert raw == xlsx
        assert p_ok.widget_text["商品品牌"] == "无限制"
        assert p_ok.widget_text["商品二级"] == "无限制"
        assert order_log.index("pick:东北区域") < order_log.index("clear:商品品牌")
        assert order_log.index("confirm_clear:商品品牌") < order_log.index("clear:商品二级")
        assert order_log.index("confirm_clear:商品二级") < order_log.index("click:查询")

        # 已是无限制时直接跳过
        assert await _clear_finebi_filter(p_ok, "商品品牌", wait_sec=0.2, poll_interval_sec=0.05, settle_ms=0) is None

        # 清空未变为无限制时返回明确错误
        p_fail = _Page2106(fail_brand=True)
        err = await _clear_finebi_filter(
            p_fail, "商品品牌", wait_sec=0.15, poll_interval_sec=0.05, max_retries=0, settle_ms=0
        )
        assert err == "清空筛选控件「商品品牌」后未变为无限制"

    asyncio.run(_run())

    # 3. 外层 ZIP 中文名与 RFC 5987 响应头校验
    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    seeded = _seed_tenant(ctx, "tenant_a")
    _, adm_pw = seeded["adm"]
    _, usr_pw = seeded["usr"]
    ctx.bulk_collector.runner = _fake_runner_factory({"calls": 0})
    with TestClient(app) as client:
        adm_hdr = _hdr(_login(client, "tenant_a", "adm", adm_pw))
        usr_hdr = _hdr(_login(client, "tenant_a", "usr", usr_pw))
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client, adm_hdr, adm_pw, cid, "uz", "PassZip1!")
        cr = client.post(
            "/api/v1/bulk-collect/jobs",
            json={
                "target_month": "2025-12",
                "area_code": "QY1201",
                "subdir": "",
                "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
            },
            headers=usr_hdr,
        )
        assert cr.status_code == 201
        job_id = cr.json()["job_id"]
        for _ in range(100):
            st = client.get(f"/api/v1/bulk-collect/jobs/{job_id}", headers=usr_hdr).json()
            if st["status"] in ("completed", "partial_failed", "failed", "cancelled"):
                break
            time.sleep(0.02)
        zip_resp = client.get(f"/api/v1/bulk-collect/jobs/{job_id}/archive.zip", headers=usr_hdr)
        assert zip_resp.status_code == 200
        cd = zip_resp.headers["content-disposition"]
        assert "filename*=UTF-8''" in cd
        encoded_name = cd.split("filename*=UTF-8''", 1)[1].split(";", 1)[0]
        decoded_name = unquote(encoded_name)
        expected_zip = build_archive_filename(ctx.bulk_collector._jobs[job_id])
        assert decoded_name == expected_zip
        assert decoded_name.startswith("零售经营数据采集_2025-12_QY1201_")
        assert decoded_name.endswith(".zip")


def test_w35_19_catalog_24_params_4406_4407_and_2106_prior_window() -> None:
    """W35.8 · 验证 4406/4407 FineReport 参数、文件名及 2106 同期窗口与同 entry_id 组内串行。"""
    period = resolve_collection_period("2026-12", now=datetime(2026, 12, 23, 10, 0, tzinfo=BEIJING_TZ))

    # 4406-礼品核销-门店
    p4406 = _fr_params_for(CATALOG_BY_KEY["bi_4406_current"], period, "QY1201")
    assert p4406 == {
        "P_START_DATE": "2026-12-01",
        "P_END_DATE": "2026-12-22",
        "P_AREA_CODE": "QY1201",
        "P_SHOP_NO": "",
        "P_CHANNEL_CODE": "10",
        "P_TELEPHONE": "",
        "P_SKC": "",
    }
    assert (
        build_output_filename(CATALOG_BY_KEY["bi_4406_current"], "2026-12", "QY1201")
        == "4406_礼品核销_门店_2026-12_QY1201.xlsx"
    )

    # 4407-礼品核销-明细
    p4407 = _fr_params_for(CATALOG_BY_KEY["bi_4407_current"], period, "QY1201")
    assert p4407 == {
        "P_START_DATE": "2026-12-01",
        "P_END_DATE": "2026-12-22",
        "P_AREA_CODE": "QY1201",
        "P_SHOP_NO": "",
        "P_CHANNEL_CODE": "10",
        "P_TELEPHONE": "",
    }
    assert (
        build_output_filename(CATALOG_BY_KEY["bi_4407_current"], "2026-12", "QY1201")
        == "4407_礼品核销_明细_2026-12_QY1201.xlsx"
    )

    # 2106 同期：日期取去年同期同区间，文件名与 2106 当期区分，同 entry_id 组内串行
    s2106_pri = CATALOG_BY_KEY["bi_2106_prior"]
    assert period.window_for(s2106_pri) == (date(2025, 12, 1), date(2025, 12, 22))
    assert (
        build_output_filename(s2106_pri, "2026-12", "QY1201")
        == "2106_商品及会员自由查询_同期_2026-12_QY1201.xlsx"
    )


def test_w35_20_weak_network_env_settings_and_compose_passthrough() -> None:
    """W35.9 / W35.10 · 验证 103 稳定口径默认值、覆盖解析、只读 API Key 配置与全仓模板/Compose 透传。"""
    # 1. 默认收敛为 103 生产实测稳定口径（串行=0、FineBI=3、页面超时=300000ms、登录超时=180s、重试=5次；只读 Key 默认关闭）
    default_settings = AppSettings.from_env({})
    assert default_settings.bulk_collect_serial_systems is False
    assert default_settings.bulk_collect_finebi_concurrency == 3
    assert default_settings.bulk_collect_page_timeout_ms == 300000
    assert default_settings.bulk_collect_login_timeout_sec == 180.0
    assert default_settings.bulk_collect_login_max_attempts == 5
    assert default_settings.bulk_collect_read_api_key.get_secret_value() == ""
    assert default_settings.bulk_collect_read_api_tenant_id == "tenant_a"
    expected_defaults = {
        "serial_systems": False,
        "finebi_max_concurrency": 3,
        "page_timeout_ms": 300000,
        "login_timeout_sec": 180.0,
        "login_max_attempts": 5,
    }
    assert resolve_bulk_collect_runtime_options(default_settings) == expected_defaults
    assert resolve_bulk_collect_runtime_options(None) == expected_defaults

    # 2. 弱网与自定义环境变量覆盖 + SecretStr 防明文泄露
    secret_key_val = "rk_live_secret_w35_10_no_echo_9988"
    custom_settings = AppSettings.from_env(
        {
            "BULK_COLLECT_SERIAL_SYSTEMS": "1",
            "BULK_COLLECT_FINEBI_CONCURRENCY": "1",
            "BULK_COLLECT_PAGE_TIMEOUT_MS": "90000",
            "BULK_COLLECT_LOGIN_TIMEOUT_SEC": "45",
            "BULK_COLLECT_LOGIN_MAX_ATTEMPTS": "3",
            "BULK_COLLECT_READ_API_KEY": f"  {secret_key_val}  ",
            "BULK_COLLECT_READ_API_TENANT_ID": "tenant_b",
        }
    )
    assert custom_settings.bulk_collect_serial_systems is True
    assert custom_settings.bulk_collect_finebi_concurrency == 1
    assert custom_settings.bulk_collect_page_timeout_ms == 90000
    assert custom_settings.bulk_collect_login_timeout_sec == 45.0
    assert custom_settings.bulk_collect_login_max_attempts == 3
    assert custom_settings.bulk_collect_read_api_key.get_secret_value() == secret_key_val
    assert custom_settings.bulk_collect_read_api_tenant_id == "tenant_b"
    assert secret_key_val not in repr(custom_settings)
    assert secret_key_val not in str(custom_settings)
    assert resolve_bulk_collect_runtime_options(custom_settings) == {
        "serial_systems": True,
        "finebi_max_concurrency": 1,
        "page_timeout_ms": 90000,
        "login_timeout_sec": 45.0,
        "login_max_attempts": 3,
    }

    # 3. 全仓 .env 模板与双 Compose 均透传 7 项变量且默认值对齐；所有 .env 模板严禁行尾 # 注释
    repo_root = Path(__file__).resolve().parents[1]
    env_files = (
        repo_root / ".env.example",
        repo_root / "deploy" / ".env.docker.example",
        repo_root / "deploy" / ".env.docker.dev.example",
    )
    compose_files = (
        repo_root / "docker-compose.yml",
        repo_root / "docker-compose.prod.yml",
    )
    expected_env_pairs = (
        ("BULK_COLLECT_SERIAL_SYSTEMS", "0"),
        ("BULK_COLLECT_FINEBI_CONCURRENCY", "3"),
        ("BULK_COLLECT_PAGE_TIMEOUT_MS", "300000"),
        ("BULK_COLLECT_LOGIN_TIMEOUT_SEC", "180"),
        ("BULK_COLLECT_LOGIN_MAX_ATTEMPTS", "5"),
        ("BULK_COLLECT_READ_API_KEY", ""),
        ("BULK_COLLECT_READ_API_TENANT_ID", "tenant_a"),
    )
    for cf in compose_files:
        content = cf.read_text(encoding="utf-8")
        for env_key, default_val in expected_env_pairs:
            assert f"{env_key}: ${{{env_key}:-{default_val}}}" in content, (cf.name, env_key)

    for ef in env_files:
        lines = ef.read_text(encoding="utf-8").splitlines()
        kv_lines = {
            ln.split("=", 1)[0]: ln
            for ln in lines
            if ln and not ln.lstrip().startswith("#") and "=" in ln
        }
        for env_key, default_val in expected_env_pairs:
            assert env_key in kv_lines, (ef.as_posix(), env_key)
            assert kv_lines[env_key] == f"{env_key}={default_val}", (ef.as_posix(), kv_lines[env_key])
            assert "#" not in kv_lines[env_key], (ef.as_posix(), kv_lines[env_key])


def test_w35_21_serial_systems_and_weak_network_timeouts_wiring(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """W35.9 · 验证弱网串行调度（BI→POS→EC 零重叠）、FineBI 单路并发与超时/重试参数透传。"""
    import core.direct_collector as dc

    # 1. 验证 _login_pos / _login_ec / _login_bi 将 page_timeout_ms 透传到 goto 与 wait_for_selector
    recorded_timeouts: list[tuple[str, str, int]] = []

    class _NoopGuard:
        def check(self, _url: str, *, context: str = "api_call") -> None:
            return None

    class _TimeoutProbePage:
        def __init__(self, sys_tag: str, *, ec_token: bool = False) -> None:
            self.sys_tag = sys_tag
            self.url = (
                "https://pos.eeka.info:2022/Home/Index"
                if sys_tag == "pos"
                else ("https://bi.eeka.info:8080/webroot/decision#/directory" if sys_tag == "bi" else "https://ec.eeka.info")
            )
            self._ec_token = ec_token

        async def goto(self, _url: str, *, wait_until: str = "domcontentloaded", timeout: int = 0) -> None:
            recorded_timeouts.append((self.sys_tag, "goto", timeout))

        async def wait_for_selector(self, _sel: str, **kwargs: Any) -> None:
            recorded_timeouts.append((self.sys_tag, "wait_for_selector", int(kwargs.get("timeout", 0))))

        async def query_selector(self, _sel: str) -> Any:
            return object()

        async def fill(self, _sel: str, _val: str) -> None:
            return None

        async def click(self, _sel: str) -> None:
            return None

        def expect_navigation(self, **kwargs: Any) -> Any:
            recorded_timeouts.append((self.sys_tag, "expect_navigation", int(kwargs.get("timeout", 0))))

            class _Cm:
                async def __aenter__(self) -> None:
                    return None

                async def __aexit__(self, *_a: Any) -> bool:
                    return False

            return _Cm()

        def get_by_text(self, _text: str, **_kw: Any) -> Any:
            class _Loc:
                last = None
                first = None

                async def click(self, **_k: Any) -> None:
                    return None

            loc = _Loc()
            loc.last = loc
            loc.first = loc
            return loc

        async def evaluate(self, script: str, *_a: Any) -> Any:
            if self.sys_tag == "ec":
                if "localStorage" in script:
                    return {"UVYC3FE78": "tok-ec-weak-1"} if self._ec_token else {}
                return [{"x": 10, "y": 10, "w": 100}]
            return ""

        class mouse:
            @staticmethod
            async def click(_x: float, _y: float) -> None:
                return None

    class _TimeoutProbeContext:
        def __init__(self, sys_tag: str) -> None:
            self.sys_tag = sys_tag
            self.closed = False

        async def route(self, _pat: str, _handler: Any) -> None:
            return None

        async def new_page(self) -> Any:
            return _TimeoutProbePage(self.sys_tag, ec_token=(self.sys_tag == "ec"))

        async def cookies(self) -> list[dict[str, str]]:
            if self.sys_tag == "bi":
                return [{"name": "fine_auth_token", "value": "bi-tok-weak", "domain": "bi.eeka.info"}]
            if self.sys_tag == "pos":
                return [{"name": "ASP.NET_SessionId", "value": "pos-ck-weak", "domain": "pos.eeka.info"}]
            return [{"name": "ec_ck", "value": "1", "domain": "eeka.info"}]

        async def close(self) -> None:
            self.closed = True

    class _TimeoutProbeBrowser:
        def __init__(self, sys_tag: str) -> None:
            self.sys_tag = sys_tag

        async def new_context(self, **_kw: Any) -> Any:
            return _TimeoutProbeContext(self.sys_tag)

    async def _check_timeouts() -> None:
        ctx_pos, _ = await _login_pos(
            _TimeoutProbeBrowser("pos"),
            username="u",
            password="p",
            url_guard=_NoopGuard(),  # type: ignore[arg-type]
            region_name="东北区域",
            timeout_sec=1.0,
            poll_interval_sec=0.05,
            page_timeout_ms=300000,
        )
        await ctx_pos.close()
        ctx_ec, _, _ = await _login_ec(
            _TimeoutProbeBrowser("ec"),
            username="u",
            password="p",
            url_guard=_NoopGuard(),  # type: ignore[arg-type]
            timeout_sec=1.0,
            poll_interval_sec=0.05,
            submit_stabilize_sec=0.0,
            page_timeout_ms=300000,
        )
        await ctx_ec.close()
        ctx_bi, _, _ = await _login_bi(
            _TimeoutProbeBrowser("bi"),
            username="u",
            password="p",
            url_guard=_NoopGuard(),  # type: ignore[arg-type]
            blocked_out=[],
            timeout_sec=1.0,
            poll_interval_sec=0.05,
            submit_stabilize_sec=0.0,
            page_timeout_ms=300000,
        )
        await ctx_bi.close()

    asyncio.run(_check_timeouts())
    assert ("pos", "goto", 300000) in recorded_timeouts
    assert ("pos", "wait_for_selector", 300000) in recorded_timeouts
    assert ("ec", "goto", 300000) in recorded_timeouts
    assert ("ec", "wait_for_selector", 300000) in recorded_timeouts
    assert ("bi", "goto", 300000) in recorded_timeouts

    # 2. 验证 run_collect_batch 在 BULK_COLLECT_SERIAL_SYSTEMS=1 下严格按 BI→POS→EC 串行执行，且透传其余 4 项弱网参数
    xlsx = _xlsx_bytes(3)
    timeline: list[tuple[str, str]] = []
    in_flight_systems = 0
    max_concurrent_systems = 0
    captured_login_kwargs: dict[str, dict[str, Any]] = {}
    captured_finebi_concurrency: list[int] = []
    captured_finebi_page_timeouts: list[int] = []

    class _FakeBrowser:
        def __init__(self) -> None:
            self.closed = False

        async def close(self) -> None:
            self.closed = True

    class _FakeCtx:
        async def close(self) -> None:
            return None

    class _FakePwCm:
        async def __aenter__(self) -> Any:
            return SimpleNamespace()

        async def __aexit__(self, *_a: Any) -> bool:
            return False

    fake_browser = _FakeBrowser()
    monkeypatch.setattr("playwright.async_api.async_playwright", lambda: _FakePwCm())

    async def _fake_launch(_pw: Any, _settings: Any) -> Any:
        return fake_browser

    async def _fake_resolve_secrets(*_a: Any, **_kw: Any) -> tuple[str, str]:
        return "user_x", "PassSecret1!"

    async def _fake_login_bi(_browser: Any, **kwargs: Any) -> tuple[Any, dict[str, str], str]:
        nonlocal in_flight_systems, max_concurrent_systems
        in_flight_systems += 1
        max_concurrent_systems = max(max_concurrent_systems, in_flight_systems)
        timeline.append(("bi", "start"))
        captured_login_kwargs["bi"] = dict(kwargs)
        await asyncio.sleep(0.04)
        return _FakeCtx(), {"fine_auth_token": "tok"}, "tok"

    async def _fake_login_pos(_browser: Any, **kwargs: Any) -> tuple[Any, dict[str, str]]:
        nonlocal in_flight_systems, max_concurrent_systems
        in_flight_systems += 1
        max_concurrent_systems = max(max_concurrent_systems, in_flight_systems)
        timeline.append(("pos", "start"))
        captured_login_kwargs["pos"] = dict(kwargs)
        await asyncio.sleep(0.04)
        return _FakeCtx(), {"ASP.NET_SessionId": "ck"}

    async def _fake_login_ec(_browser: Any, **kwargs: Any) -> tuple[Any, dict[str, str], str]:
        nonlocal in_flight_systems, max_concurrent_systems
        in_flight_systems += 1
        max_concurrent_systems = max(max_concurrent_systems, in_flight_systems)
        timeline.append(("ec", "start"))
        captured_login_kwargs["ec"] = dict(kwargs)
        await asyncio.sleep(0.04)
        return _FakeCtx(), {"ec": "1"}, "ec-tok"

    async def _fake_fetch_fr(*_a: Any, **_kw: Any) -> bytes:
        await asyncio.sleep(0.02)
        return xlsx

    orig_run_finebi_grouped = dc.run_finebi_grouped_specs

    async def _spy_run_finebi_grouped(specs: Any, run_one: Any, *, max_concurrency: int = 3) -> None:
        nonlocal in_flight_systems
        captured_finebi_concurrency.append(max_concurrency)
        try:
            await orig_run_finebi_grouped(specs, run_one, max_concurrency=max_concurrency)
        finally:
            timeline.append(("bi", "end"))
            in_flight_systems -= 1

    async def _fake_collect_finebi(_ctx: Any, _spec: Any, _period: Any, **kwargs: Any) -> tuple[bytes, str | None]:
        captured_finebi_page_timeouts.append(int(kwargs.get("page_timeout_ms", 0)))
        await asyncio.sleep(0.02)
        return xlsx, None

    async def _fake_fetch_pos(*_a: Any, **_kw: Any) -> bytes:
        nonlocal in_flight_systems
        await asyncio.sleep(0.02)
        timeline.append(("pos", "end"))
        in_flight_systems -= 1
        return xlsx

    async def _fake_fetch_ec(*_a: Any, **_kw: Any) -> tuple[bytes, str | None]:
        nonlocal in_flight_systems
        await asyncio.sleep(0.02)
        timeline.append(("ec", "end"))
        in_flight_systems -= 1
        return xlsx, None

    monkeypatch.setattr(dc, "_launch_browser", _fake_launch)
    monkeypatch.setattr(dc, "_resolve_login_secrets", _fake_resolve_secrets)
    monkeypatch.setattr(dc, "_login_bi", _fake_login_bi)
    monkeypatch.setattr(dc, "_login_pos", _fake_login_pos)
    monkeypatch.setattr(dc, "_login_ec", _fake_login_ec)
    monkeypatch.setattr(dc, "fetch_bi_finereport_http", _fake_fetch_fr)
    monkeypatch.setattr(dc, "run_finebi_grouped_specs", _spy_run_finebi_grouped)
    monkeypatch.setattr(dc, "_collect_finebi_dashboard", _fake_collect_finebi)
    monkeypatch.setattr(dc, "fetch_pos_export_http", _fake_fetch_pos)
    monkeypatch.setattr(dc, "fetch_ec_report_http", _fake_fetch_ec)

    class _FakeVault:
        def get_credential_summary(self, _cid: str) -> Any:
            return SimpleNamespace(allowlist_profile_id="prof_1")

    class _FakeAllowlist:
        def assert_allowed(self, *_a: Any, **_kw: Any) -> None:
            return None

    weak_settings = AppSettings.from_env(
        {
            "BULK_COLLECT_SERIAL_SYSTEMS": "1",
            "BULK_COLLECT_FINEBI_CONCURRENCY": "1",
            "BULK_COLLECT_PAGE_TIMEOUT_MS": "300000",
            "BULK_COLLECT_LOGIN_TIMEOUT_SEC": "180",
            "BULK_COLLECT_LOGIN_MAX_ATTEMPTS": "5",
        }
    )
    batch_dir = tmp_path / "downloads" / "tenant_a" / "bc_serial"
    batch_dir.mkdir(parents=True, exist_ok=True)
    # 选取每个系统各 1 张代表表验证全链路串行与参数透传
    pick_keys = ["bi_4204_current", "bi_4105_current", "pos_recharge_current", "ec_moment_current"]
    manifest = asyncio.run(
        run_collect_batch(
            settings=weak_settings,
            vault=_FakeVault(),  # type: ignore[arg-type]
            allowlist_guard=_FakeAllowlist(),  # type: ignore[arg-type]
            tenant_id="tenant_a",
            actor_role="ADMIN",
            job_id="bc_serial",
            target_month="2025-12",
            area_code="QY1201",
            credentials={"bi": "c_bi", "pos": "c_pos", "ec": "c_ec"},
            batch_dir=batch_dir,
            download_dir="downloads/tenant_a/bc_serial",
            only_report_keys=pick_keys,
            login_stagger_sec=0.0,
        )
    )
    assert manifest["summary"]["success"] == 4
    assert fake_browser.closed is True
    assert max_concurrent_systems == 1
    assert timeline == [
        ("bi", "start"),
        ("bi", "end"),
        ("pos", "start"),
        ("pos", "end"),
        ("ec", "start"),
        ("ec", "end"),
    ]
    assert captured_finebi_concurrency == [1]
    assert captured_finebi_page_timeouts == [300000]
    for sys_name in ("bi", "pos", "ec"):
        assert captured_login_kwargs[sys_name]["timeout_sec"] == 180.0
        assert captured_login_kwargs[sys_name]["max_login_attempts"] == 5
        assert captured_login_kwargs[sys_name]["page_timeout_ms"] == 300000


def test_w35_22_read_api_key_auth_least_privilege_and_security(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """W35.10 · 跨机只读 X-API-Key 鉴权：6 路由放行、错/空 Key 401、写接口与非白名单拒访、租户隔离与零明文回显。"""
    api_key = f"w35_10_read_key_{secrets.token_hex(16)}"
    wrong_key = f"w35_10_wrong_key_{secrets.token_hex(8)}"

    # ---------- 场景 1：未配置（空值）时不放行任何 X-API-Key，Bearer 仍兼容 ----------
    app_disabled = _build_app(tmp_path / "disabled", BULK_COLLECT_READ_API_KEY="")
    ctx_dis = app_disabled.state.backend_ctx
    seeded_dis = _seed_tenant(ctx_dis, "tenant_a")
    _, adm_dis_pw = seeded_dis["adm"]
    ctx_dis.bulk_collector.runner = _fake_runner_factory({"calls": 0})
    with TestClient(app_disabled) as client_dis:
        adm_dis_hdr = _hdr(_login(client_dis, "tenant_a", "adm", adm_dis_pw))
        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client_dis, adm_dis_hdr, adm_dis_pw, cid, "u_dis", "PassDis1!")
        cr_dis = client_dis.post(
            "/api/v1/bulk-collect/jobs",
            json={
                "target_month": "2025-12",
                "area_code": "QY1201",
                "subdir": "",
                "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
            },
            headers=adm_dis_hdr,
        )
        assert cr_dis.status_code == 201
        dis_job_id = cr_dis.json()["job_id"]
        for _ in range(100):
            if client_dis.get(f"/api/v1/bulk-collect/jobs/{dis_job_id}", headers=adm_dis_hdr).json()["status"] in (
                "completed",
                "partial_failed",
                "failed",
            ):
                break
            time.sleep(0.02)

        for hdrs in ({"X-API-Key": ""}, {"X-API-Key": api_key}, {}):
            for path in (
                "/api/v1/bulk-collect/latest",
                "/api/v1/bulk-collect/jobs",
                f"/api/v1/bulk-collect/jobs/{dis_job_id}",
                f"/api/v1/bulk-collect/jobs/{dis_job_id}/manifest",
                f"/api/v1/bulk-collect/jobs/{dis_job_id}/files/bi_4204_current",
                f"/api/v1/bulk-collect/jobs/{dis_job_id}/archive.zip",
            ):
                r = client_dis.get(path, headers=hdrs)
                assert r.status_code == 401, (path, hdrs, r.status_code, r.text)
                assert api_key not in r.text

    # ---------- 场景 2：开启登录图形验证码与协议弹窗 + 启用只读 API Key ----------
    app = _build_app(
        tmp_path / "enabled",
        BULK_COLLECT_READ_API_KEY=api_key,
        BULK_COLLECT_READ_API_TENANT_ID="tenant_a",
        LOGIN_CAPTCHA_REQUIRED="1",
        LOGIN_AGREEMENT_REQUIRED="1",
    )
    ctx = app.state.backend_ctx
    users_a = _seed_tenant(ctx, "tenant_a")
    users_b = _seed_tenant(ctx, "tenant_b")
    adm_a_user, adm_a_pw = users_a["adm"]
    usr_a_user, usr_a_pw = users_a["usr"]
    adm_b_user, adm_b_pw = users_b["adm"]
    ctx.bulk_collector.runner = _fake_runner_factory({"calls": 0})

    # 直接签发 Bearer Token 用于种子作业（验证 X-API-Key 无需登录也不受图形验证码阻断）
    adm_a_tok, _ = ctx.auth_store.issue_access_token(adm_a_user)
    usr_a_tok, _ = ctx.auth_store.issue_access_token(usr_a_user)
    adm_b_tok, _ = ctx.auth_store.issue_access_token(adm_b_user)
    adm_a_hdr = _hdr(adm_a_tok)
    usr_a_hdr = _hdr(usr_a_tok)
    adm_b_hdr = _hdr(adm_b_tok)
    key_hdr = {"X-API-Key": api_key}
    bad_key_hdr = {"X-API-Key": wrong_key}

    with caplog.at_level("DEBUG"), TestClient(app) as client:
        # 确认交互登录确实受图形验证码/协议保护（凸显跨机只读 Key 价值）
        direct_login = client.post(
            "/api/v1/auth/login",
            json={"tenant_id": "tenant_a", "username": "adm", "password": adm_a_pw},
        )
        assert direct_login.status_code == 400

        for cid in ("cred_bi", "cred_pos", "cred_ec"):
            _create_credential(client, adm_a_hdr, adm_a_pw, cid, "u_a", "PassA123!")
        for cid in ("cred_bi_b", "cred_pos_b", "cred_ec_b"):
            _create_credential(client, adm_b_hdr, adm_b_pw, cid, "u_b", "PassB123!")

        payload_a = {
            "target_month": "2025-12",
            "area_code": "QY1201",
            "subdir": "",
            "credentials": {"bi": "cred_bi", "pos": "cred_pos", "ec": "cred_ec"},
        }
        payload_b = {
            "target_month": "2025-12",
            "area_code": "QY1201",
            "subdir": "",
            "credentials": {"bi": "cred_bi_b", "pos": "cred_pos_b", "ec": "cred_ec_b"},
        }
        job_a_usr = client.post("/api/v1/bulk-collect/jobs", json=payload_a, headers=usr_a_hdr).json()["job_id"]
        job_b_adm = client.post("/api/v1/bulk-collect/jobs", json=payload_b, headers=adm_b_hdr).json()["job_id"]
        # 同租户并发互斥：先等 tenant_a 首笔完成，再创建同租户第 2 笔（tenant_b 跨租户并行不受阻）
        for _ in range(100):
            st = client.get(f"/api/v1/bulk-collect/jobs/{job_a_usr}", headers=usr_a_hdr).json()["status"]
            if st in ("completed", "partial_failed", "failed"):
                break
            time.sleep(0.02)
        job_a_adm = client.post("/api/v1/bulk-collect/jobs", json=payload_a, headers=adm_a_hdr).json()["job_id"]

        for jid, hdr in ((job_a_adm, adm_a_hdr), (job_b_adm, adm_b_hdr)):
            for _ in range(100):
                st = client.get(f"/api/v1/bulk-collect/jobs/{jid}", headers=hdr).json()["status"]
                if st in ("completed", "partial_failed", "failed"):
                    break
                time.sleep(0.02)

        # 1. 合法 X-API-Key 放行全部 6 个只读接口（同时可见本租户 USER 与 ADMIN 创建的作业）
        r_latest = client.get("/api/v1/bulk-collect/latest", headers=key_hdr)
        assert r_latest.status_code == 200, r_latest.text
        assert r_latest.json()["tenant_id"] == "tenant_a"
        assert r_latest.json()["job_id"] in {job_a_usr, job_a_adm}

        r_jobs = client.get("/api/v1/bulk-collect/jobs", headers=key_hdr)
        assert r_jobs.status_code == 200, r_jobs.text
        listed_ids = {j["job_id"] for j in r_jobs.json()["jobs"]}
        assert {job_a_usr, job_a_adm}.issubset(listed_ids)
        assert job_b_adm not in listed_ids

        for jid in (job_a_usr, job_a_adm):
            r_detail = client.get(f"/api/v1/bulk-collect/jobs/{jid}", headers=key_hdr)
            assert r_detail.status_code == 200, r_detail.text
            assert r_detail.json()["job_id"] == jid

            r_manifest = client.get(f"/api/v1/bulk-collect/jobs/{jid}/manifest", headers=key_hdr)
            assert r_manifest.status_code == 200, r_manifest.text
            assert r_manifest.json()["job_id"] == jid

            r_file = client.get(f"/api/v1/bulk-collect/jobs/{jid}/files/bi_4204_current", headers=key_hdr)
            assert r_file.status_code == 200, r_file.text
            assert r_file.content[:4] == b"PK\x03\x04"

            r_zip = client.get(f"/api/v1/bulk-collect/jobs/{jid}/archive.zip", headers=key_hdr)
            assert r_zip.status_code == 200, r_zip.text
            assert "manifest.json" in _extract_zip_names(r_zip.content)

        # 2. 跨租户隔离：绑定 tenant_a 的 Key 不可读取 tenant_b 作业（404）
        for path in (
            f"/api/v1/bulk-collect/jobs/{job_b_adm}",
            f"/api/v1/bulk-collect/jobs/{job_b_adm}/manifest",
            f"/api/v1/bulk-collect/jobs/{job_b_adm}/files/bi_4204_current",
            f"/api/v1/bulk-collect/jobs/{job_b_adm}/archive.zip",
        ):
            r_cross = client.get(path, headers=key_hdr)
            assert r_cross.status_code == 404, (path, r_cross.status_code)

        # 3. 错误 Key / 空 Key / 伪造 Bearer+合法 Key 均返回 401，且响应不回显任何 Key 明文
        for bad_hdr in (
            bad_key_hdr,
            {"X-API-Key": ""},
            {"X-API-Key": "   "},
            {"X-API-Key": api_key[:-1]},
            {"X-API-Key": f"{api_key}x"},
            {"Authorization": "Bearer invalid.jwt.token", "X-API-Key": api_key},
        ):
            for path in (
                "/api/v1/bulk-collect/latest",
                "/api/v1/bulk-collect/jobs",
                f"/api/v1/bulk-collect/jobs/{job_a_usr}",
                f"/api/v1/bulk-collect/jobs/{job_a_usr}/manifest",
                f"/api/v1/bulk-collect/jobs/{job_a_usr}/files/bi_4204_current",
                f"/api/v1/bulk-collect/jobs/{job_a_usr}/archive.zip",
            ):
                r_err = client.get(path, headers=bad_hdr)
                assert r_err.status_code == 401, (path, bad_hdr, r_err.status_code)
                assert api_key not in r_err.text
                assert wrong_key not in r_err.text

        # 4. 最小权限边界：合法 X-API-Key 访问写接口及其他非白名单路由全部拒绝（401/403）
        forbidden_calls = (
            ("POST", "/api/v1/bulk-collect/jobs", {"json": payload_a}),
            ("POST", f"/api/v1/bulk-collect/jobs/{job_a_usr}/cancel", {}),
            ("POST", f"/api/v1/bulk-collect/jobs/{job_a_usr}/retry", {"json": {"mode": "failed_only"}}),
            ("DELETE", f"/api/v1/bulk-collect/jobs/{job_a_usr}", {}),
            ("GET", "/api/v1/bulk-collect/catalog", {}),
            ("GET", "/api/v1/auth/me", {}),
            ("GET", "/api/v1/tasks", {}),
            ("GET", "/api/v1/system/status", {}),
            ("GET", "/api/v1/tenant/users", {}),
            ("GET", "/api/v1/audit/traffic-logs", {}),
            ("GET", "/api/v1/vault/summary", {}),
            ("GET", "/api/v1/tenant/model-config", {}),
        )
        for method, path, extra_kw in forbidden_calls:
            r_deny = client.request(method, path, headers=key_hdr, **extra_kw)
            assert r_deny.status_code in (401, 403), (method, path, r_deny.status_code, r_deny.text)
            assert api_key not in r_deny.text

        # 5. 原有 Bearer JWT 权限与归属隔离 100% 兼容
        assert client.get(f"/api/v1/bulk-collect/jobs/{job_a_usr}", headers=usr_a_hdr).status_code == 200
        assert client.get(f"/api/v1/bulk-collect/jobs/{job_a_adm}", headers=usr_a_hdr).status_code == 403
        assert client.get(f"/api/v1/bulk-collect/jobs/{job_a_usr}", headers=adm_a_hdr).status_code == 200

        # 6. 流量日志归属准确且日志/流量表零明文回显
        tlogs = client.get("/api/v1/audit/traffic-logs?limit=200", headers=adm_a_hdr)
        assert tlogs.status_code == 200, tlogs.text
        tlogs_text = tlogs.text
        assert api_key not in tlogs_text
        assert wrong_key not in tlogs_text
        api_key_rows = [
            it for it in tlogs.json()["items"] if it.get("actor_role") == "API_KEY_READ"
        ]
        assert len(api_key_rows) >= 6
        assert all(it["tenant_id"] == "tenant_a" for it in api_key_rows)

        # 7. 验证绑定其他租户（tenant_b）的只读 Key 正确切换隔离域
        ctx.settings = ctx.settings.model_copy(update={"bulk_collect_read_api_tenant_id": "tenant_b"})
        r_b_latest = client.get("/api/v1/bulk-collect/latest", headers=key_hdr)
        assert r_b_latest.status_code == 200, r_b_latest.text
        assert r_b_latest.json()["job_id"] == job_b_adm
        assert client.get(f"/api/v1/bulk-collect/jobs/{job_a_usr}", headers=key_hdr).status_code == 404

    assert api_key not in caplog.text
    assert wrong_key not in caplog.text


def test_w35_23_catalog_4409_v10_and_legacy_24_manifest_compat(tmp_path: Path) -> None:
    """W35.15 · 验证 4409 紧邻 4411、v10 入口/参数/HTTP 导出，以及历史 24/24 清单重载/清理/latest 兼容。"""
    import core.direct_collector as dc
    import httpx

    # 1. 目录规格紧邻 bi_4411_current，总数为 25
    keys = [s.report_key for s in REPORT_CATALOG]
    assert len(REPORT_CATALOG) == 25
    idx_4411 = keys.index("bi_4411_current")
    idx_4409 = keys.index("bi_4409_current")
    assert abs(idx_4409 - idx_4411) == 1

    spec_4409 = CATALOG_BY_KEY["bi_4409_current"]
    assert spec_4409.name == "4409-券使用-开发门店及券类别"
    assert spec_4409.system == "bi_finereport"
    assert spec_4409.period == "current"
    assert spec_4409.area_policy == "region"
    assert spec_4409.file_stem == "4409_券使用_开发门店及券类别"
    assert spec_4409.entry_id == "ba9a5f9c-8eec-48d9-8635-4489410e78a1"
    assert spec_4409.engine == "v10"
    assert (
        dc._build_bi_entry_url(spec_4409.entry_id)
        == "https://fbi.eeka.com:47797/webroot/decision/v10/entry/access/ba9a5f9c-8eec-48d9-8635-4489410e78a1"
    )
    # 若传入完整 URL，同样归一化为 UUID 且不重复拼接前缀
    full_url = "https://fbi.eeka.com:47797/webroot/decision/v10/entry/access/ba9a5f9c-8eec-48d9-8635-4489410e78a1"
    assert dc._normalize_bi_entry_id(full_url) == "ba9a5f9c-8eec-48d9-8635-4489410e78a1"
    assert dc._build_bi_entry_url(full_url) == full_url

    period = resolve_collection_period("2026-12", now=datetime(2026, 12, 23, 10, 0, tzinfo=BEIJING_TZ))
    params_4409 = _fr_params_for(spec_4409, period, "QY1201")
    assert params_4409 == _fr_params_for(CATALOG_BY_KEY["bi_4411_current"], period, "QY1201")
    assert params_4409["P_START_DATE"] == "2026-12-01"
    assert params_4409["P_END_DATE"] == "2026-12-22"
    assert params_4409["P_AREA_CODE"] == "QY1201"
    assert (
        build_output_filename(spec_4409, "2026-12", "QY1201")
        == "4409_券使用_开发门店及券类别_2026-12_QY1201.xlsx"
    )

    # 2. v10 HTTP 导出闭环校验（访问精确入口 URL，走 v10/para/submit 与 v10/export）
    xlsx = _xlsx_bytes(4)
    seen_urls: list[str] = []

    class _NoopGuard:
        def check(self, _url: str, *, context: str = "api_call") -> None:
            return None

    def _handler(req: httpx.Request) -> httpx.Response:
        seen_urls.append(str(req.url))
        if str(req.url) == full_url:
            return httpx.Response(200, text="FR.SessionMgr.register('sid-4409-ok', {})")
        if str(req.url).endswith("/webroot/decision/url/report/v10/para/submit"):
            return httpx.Response(200, json={"ok": True})
        if str(req.url).endswith("/webroot/decision/url/report/v10/export"):
            return httpx.Response(200, content=xlsx)
        return httpx.Response(404)

    async def _fetch_4409() -> bytes:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as cli:
            return await dc.fetch_bi_finereport_http(
                spec_4409,
                period,
                area_code="QY1201",
                cookies={"fine_auth_token": "tok"},
                auth_token="tok",
                url_guard=_NoopGuard(),  # type: ignore[arg-type]
                client=cli,
            )

    assert asyncio.run(_fetch_4409()) == xlsx
    assert seen_urls == [
        full_url,
        "https://fbi.eeka.com:47797/webroot/decision/url/report/v10/para/submit",
        "https://fbi.eeka.com:47797/webroot/decision/url/report/v10/export",
    ]

    # 3. 历史已落盘的 24/24 清单（不含 bi_4409_current）：
    #    reload_from_disk 正常识别为 completed(24/24)，保留清理按完整批次保护锚点，latest?complete_only=true 正常返回
    legacy_specs = [s for s in REPORT_CATALOG if s.report_key != "bi_4409_current"]
    assert len(legacy_specs) == 24

    app = _build_app(tmp_path)
    ctx = app.state.backend_ctx
    seeded = _seed_tenant(ctx, "tenant_a")
    _, adm_pw = seeded["adm"]

    from core.browser_pool import resolve_downloads_root

    dl_root = resolve_downloads_root(ctx.settings)
    legacy_dir = dl_root / "tenant_a" / "bc_20251130_legacy24"
    legacy_dir.mkdir(parents=True, exist_ok=True)
    legacy_items = []
    for sp in legacy_specs:
        fname = build_output_filename(sp, "2025-11", "QY1201")
        (legacy_dir / fname).write_bytes(xlsx)
        it = new_item_state(sp, "2025-11", "QY1201")
        it.update(
            {
                "status": "success",
                "filename": fname,
                "size_bytes": len(xlsx),
                "sha256": "legacy24",
                "row_count": 4,
            }
        )
        legacy_items.append(it)
    write_manifest_atomic(
        legacy_dir,
        build_manifest(
            job_id="bc_20251130_legacy24",
            tenant_id="tenant_a",
            target_month="2025-11",
            area_code="QY1201",
            download_dir="downloads/tenant_a/bc_20251130_legacy24",
            items=legacy_items,
            extra={
                "owner_user_id": seeded["adm"][0].user_id,
                "status": "completed",
                "created_at": "2025-11-30T09:00:00+00:00",
                "finished_at": "2025-11-30T09:05:00+00:00",
            },
        ),
    )

    reloaded_count = ctx.bulk_collector.reload_from_disk()
    assert reloaded_count >= 1
    legacy_job = ctx.bulk_collector._jobs["bc_20251130_legacy24"]
    assert legacy_job.status == "completed"
    assert legacy_job.summary == {"total": 24, "success": 24, "failed": 0, "pending": 0}
    assert ctx.bulk_collector._is_job_complete(legacy_job) is True

    # 历史月仅存这 1 份 24/24 锚点，即使超过 3 天残缺期也绝不列入待清理候选
    plan = ctx.bulk_collector.plan_retention_cleanup(
        tenant_id="tenant_a",
        role="ADMIN",
        now=datetime(2026, 12, 29, 10, 0, tzinfo=BEIJING_TZ),
    )
    assert plan["candidates"] == []
    assert plan["kept_count"] >= 1

    # GET /api/v1/bulk-collect/latest?target_month=2025-11&complete_only=true 正常识别返回该 24/24 历史批次
    with TestClient(app) as client:
        adm_hdr = _hdr(_login(client, "tenant_a", "adm", adm_pw))
        r_latest = client.get(
            "/api/v1/bulk-collect/latest?target_month=2025-11&complete_only=true",
            headers=adm_hdr,
        )
        assert r_latest.status_code == 200, r_latest.text
        assert r_latest.json()["job_id"] == "bc_20251130_legacy24"
        assert r_latest.json()["summary"]["total"] == 24
        assert r_latest.json()["summary"]["success"] == 24
