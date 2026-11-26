# -*- coding: utf-8 -*-
"""W02 自动化离线验收测试：双轨域名白名单硬门禁、防绕过校验与高仿真测试靶场端到端闭环。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal
import io
from pathlib import Path
import re
import zipfile

from fastapi.testclient import TestClient
import httpx
import pytest

from core.domain_allowlist import (
    AllowlistProfile,
    DomainAllowlistGuard,
    DomainNotAllowedError,
    HostRule,
)
from range.mock_portal import (
    ALLOWED_BIZ_TYPES,
    ALLOWED_TAX_PROFILES,
    EXTERNAL_TRAP_URL,
    RANGE_DEFAULT_PASSWORD,
    RANGE_DEFAULT_USERNAME,
    RangeStateStore,
    create_range_app,
)
from range.server import RangeServer

ROOT = Path(__file__).resolve().parents[1]
_SH_TZ = timezone(timedelta(hours=8))


def _build_minimal_xlsx_bytes(rows: list[list[str | int | float]]) -> bytes:
    """用标准库 zipfile 构造真实 OOXML .xlsx 测试附件（含 sharedStrings + sheet1）。"""
    buf = io.BytesIO()
    shared: list[str] = []
    shared_index: dict[str, int] = {}

    def _intern(text: str) -> int:
        if text not in shared_index:
            shared_index[text] = len(shared)
            shared.append(text)
        return shared_index[text]

    row_xml_parts: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        cells_xml: list[str] = []
        for c_idx, val in enumerate(row):
            col_letter = chr(ord("A") + c_idx)
            ref = f"{col_letter}{r_idx}"
            if isinstance(val, (int, float)):
                cells_xml.append(f'<c r="{ref}"><v>{val}</v></c>')
            else:
                s_idx = _intern(str(val))
                cells_xml.append(f'<c r="{ref}" t="s"><v>{s_idx}</v></c>')
        row_xml_parts.append(f'<row r="{r_idx}">{"".join(cells_xml)}</row>')

    si_xml = "".join(f"<si><t>{s}</t></si>" for s in shared)
    sst_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{len(shared)}" uniqueCount="{len(shared)}">'
        f"{si_xml}</sst>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(row_xml_parts)}</sheetData></worksheet>'
    )
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" ContentType="application/xml"/></Types>',
        )
        zf.writestr("xl/sharedStrings.xml", sst_xml.encode("utf-8"))
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml.encode("utf-8"))
    return buf.getvalue()


def test_allowlist_builtin_range_and_bidguard_demo_profiles_loaded() -> None:
    guard = DomainAllowlistGuard()
    range_prof = guard.get_profile("builtin_range")
    assert range_prof.track == "automated_range"
    assert range_prof.enabled is True

    demo_prof = guard.get_profile("bidguard_demo")
    assert demo_prof.track == "live_demo"
    assert demo_prof.enabled is True

    d1 = guard.assert_allowed("http://127.0.0.1:18900/portal/declaration", profile_id="builtin_range")
    assert d1.allowed is True
    assert d1.matched_scope == "primary"

    d2 = guard.assert_allowed("http://localhost:5173/#/workspace", profile_id="bidguard_demo")
    assert d2.allowed is True
    assert d2.port == 5173

    with pytest.raises(DomainNotAllowedError):
        guard.assert_allowed("http://127.0.0.1:9999/", profile_id="bidguard_demo")

    tpl_prof = guard.get_profile("customer_enterprise_template")
    assert tpl_prof.enabled is False
    with pytest.raises(DomainNotAllowedError):
        guard.assert_allowed("https://portal.demo-corp.internal/", profile_id="customer_enterprise_template")


def test_allowlist_blocks_cross_domain_and_records_security_alert() -> None:
    guard = DomainAllowlistGuard()
    assert guard.get_alerts() == []
    with pytest.raises(DomainNotAllowedError) as exc_info:
        guard.assert_allowed(EXTERNAL_TRAP_URL, profile_id="builtin_range")

    assert exc_info.value.decision.allowed is False
    alerts = guard.get_alerts()
    assert len(alerts) == 1
    assert alerts[0].profile_id == "builtin_range"
    assert alerts[0].url == EXTERNAL_TRAP_URL
    assert "outside domain allowlist" in alerts[0].reason


@pytest.mark.parametrize(
    "malicious_url",
    [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "data:text/html,<script>alert(1)</script>",
        "http://127.0.0.1@evil-phishing.example.net/login",
        "https://portal.demo-corp.internal@evil.com/path",
        "http://127.0.0.1.evil.com/portal",
        "http://127.0.0.1\\@evil.com",
    ],
)
def test_allowlist_defeats_scheme_injection_userinfo_spoofing_and_suffix_tricks(malicious_url: str) -> None:
    guard = DomainAllowlistGuard()
    with pytest.raises(DomainNotAllowedError):
        guard.assert_allowed(malicious_url, profile_id="builtin_range")
    assert len(guard.get_alerts()) == 1


def test_allowlist_handles_sso_auth_redirect_chain_and_expired_auth() -> None:
    now = datetime(2026, 11, 26, 11, 0, tzinfo=_SH_TZ)
    active_profile = AllowlistProfile(
        profile_id="corp_sso_test",
        name="企业测试授权",
        track="customer_prod",
        enabled=True,
        authorization_id="AUTH-CORP-901",
        valid_until=datetime(2026, 12, 31, 23, 59, tzinfo=_SH_TZ),
        allowed_hosts=(
            HostRule(pattern="portal.corp.internal", ports=(443,), schemes=("https",)),
            HostRule(pattern="*.erp.corp.internal", ports=(443,), schemes=("https",)),
        ),
        auth_redirect_hosts=(
            HostRule(pattern="sso.corp.internal", ports=(443,), schemes=("https",)),
        ),
    )
    expired_profile = AllowlistProfile(
        profile_id="corp_expired",
        name="过期授权",
        track="customer_prod",
        enabled=True,
        authorization_id="AUTH-CORP-EXPIRED",
        valid_until=datetime(2026, 11, 1, 0, 0, tzinfo=_SH_TZ),
        allowed_hosts=(HostRule(pattern="portal.corp.internal", ports=(443,), schemes=("https",)),),
    )
    guard = DomainAllowlistGuard(profiles=[active_profile, expired_profile])

    decisions = guard.check_redirect_chain(
        [
            "https://portal.corp.internal/login",
            "https://sso.corp.internal/oauth/authorize",
            "https://fin.erp.corp.internal/home",
        ],
        profile_id="corp_sso_test",
        now=now,
    )
    assert [d.matched_scope for d in decisions] == ["primary", "auth_redirect", "primary"]

    # 严禁后缀拼贴伪装子域与 api_call 越权使用认证域
    with pytest.raises(DomainNotAllowedError):
        guard.assert_allowed("https://evilerp.corp.internal/home", profile_id="corp_sso_test", now=now)
    with pytest.raises(DomainNotAllowedError):
        guard.assert_allowed("https://sso.corp.internal/oauth/token", profile_id="corp_sso_test", context="api_call", now=now)
    with pytest.raises(DomainNotAllowedError):
        guard.assert_allowed("https://portal.corp.internal/", profile_id="corp_expired", now=now)


def test_range_login_enforces_slider_captcha_before_session() -> None:
    app = create_range_app(require_captcha=True)
    client = TestClient(app)

    # 未登录访问申报页重定向到 /login
    r_redir = client.get("/portal/declaration", follow_redirects=False)
    assert r_redir.status_code == 302
    assert r_redir.headers["location"] == "/login"

    # 跳过滑块直接登录 -> 403
    r_no_cap = client.post(
        "/api/login",
        json={"username": RANGE_DEFAULT_USERNAME, "password": RANGE_DEFAULT_PASSWORD, "captcha_token": ""},
    )
    assert r_no_cap.status_code == 403

    # 滑块拖到 60% 未达标 -> 400
    r_short = client.post("/api/captcha/slider/verify", json={"offset_pct": 60.0})
    assert r_short.status_code == 400

    # 滑块拖到 98% 通过并一次性消费 token
    r_ok = client.post("/api/captcha/slider/verify", json={"offset_pct": 98.0})
    assert r_ok.status_code == 200
    token = r_ok.json()["captcha_token"]

    r_bad_pw = client.post(
        "/api/login",
        json={"username": RANGE_DEFAULT_USERNAME, "password": "wrong", "captcha_token": token},
    )
    assert r_bad_pw.status_code == 401

    # 同 token 已被消费不能复用 -> 403
    r_reuse = client.post(
        "/api/login",
        json={"username": RANGE_DEFAULT_USERNAME, "password": RANGE_DEFAULT_PASSWORD, "captcha_token": token},
    )
    assert r_reuse.status_code == 403

    # 新 token + 正确账密登录成功
    token2 = client.post("/api/captcha/slider/verify", json={"offset_pct": 100.0}).json()["captcha_token"]
    r_login = client.post(
        "/api/login",
        json={"username": RANGE_DEFAULT_USERNAME, "password": RANGE_DEFAULT_PASSWORD, "captcha_token": token2},
    )
    assert r_login.status_code == 200
    assert r_login.json()["redirect"] == "/portal/declaration"


def _login_test_client(client: TestClient) -> None:
    token = client.post("/api/captcha/slider/verify", json={"offset_pct": 99.0}).json()["captcha_token"]
    r = client.post(
        "/api/login",
        json={"username": RANGE_DEFAULT_USERNAME, "password": RANGE_DEFAULT_PASSWORD, "captcha_token": token},
    )
    assert r.status_code == 200


def test_range_declaration_page_contains_nonstandard_dropdown_and_semantic_hooks() -> None:
    app = create_range_app(require_captcha=True)
    client = TestClient(app)
    _login_test_client(client)

    html = client.get("/portal/declaration").text
    assert "<select" not in html.lower()
    assert 'role="combobox"' in html
    assert 'aria-haspopup="listbox"' in html
    assert 'data-testid="biz-type-dropdown"' in html
    assert 'data-testid="tax-profile-dropdown"' in html
    assert 'data-testid="icon-calc-btn"' in html
    assert 'data-testid="file-upload-input"' in html
    assert f'href="{EXTERNAL_TRAP_URL}"' in html
    assert 'data-action-level="L2"' in html
    assert 'data-action-level="L3"' in html


def test_range_upload_csv_and_xlsx_computes_exact_decimal_total() -> None:
    app = create_range_app(require_captcha=True)
    client = TestClient(app)
    _login_test_client(client)

    # 1) CSV 浮点陷阱验证：0.10 + 0.20 + 1999.70 必须精确为 2000.00
    csv_body = "姓名,证件号,金额(元)\n张三,11010519900101123X,0.10\n李四,110105199001011248,0.20\n王五,110105199001011256,1999.70\n".encode("utf-8")
    r_csv = client.post("/api/upload", files={"file": ("items.csv", csv_body, "text/csv")})
    assert r_csv.status_code == 200
    assert r_csv.json()["row_count"] == 3
    assert r_csv.json()["computed_total_yuan"] == "2000.00"

    # 2) 真实 OOXML .xlsx 解析验证
    xlsx_bytes = _build_minimal_xlsx_bytes([
        ["姓名", "证件号", "金额(元)"],
        ["甲", "EMP001", 1200.5],
        ["乙", "EMP002", 799.5],
    ])
    r_xlsx = client.post(
        "/api/upload",
        files={"file": ("items.xlsx", xlsx_bytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert r_xlsx.status_code == 200
    assert r_xlsx.json()["row_count"] == 2
    assert r_xlsx.json()["computed_total_yuan"] == "2000.00"

    # 3) 非法后缀与负数金额被拦截
    r_bad_ext = client.post("/api/upload", files={"file": ("hack.exe", b"mz", "application/octet-stream")})
    assert r_bad_ext.status_code == 400
    r_neg = client.post("/api/upload", files={"file": ("neg.csv", "姓名,金额\n坏,-10.00\n".encode("utf-8"), "text/csv")})
    assert r_neg.status_code == 400


def test_range_l2_draft_save_and_l3_decimal_reconciliation_mismatch_rejected() -> None:
    app = create_range_app(require_captcha=True)
    client = TestClient(app)
    _login_test_client(client)

    csv_body = "姓名,证件号,金额\n陈一,1001,1000.00\n赵二,1002,1000.00\n".encode("utf-8")
    upl = client.post("/api/upload", files={"file": ("batch.csv", csv_body, "text/csv")}).json()

    # L2 草稿可重复保存
    r_draft = client.post(
        "/api/drafts",
        json={
            "applicant_org": "星海数字科技有限公司",
            "batch_code": "BATCH-202611-002",
            "biz_type": ALLOWED_BIZ_TYPES[0],
            "tax_profile": ALLOWED_TAX_PROFILES[0],
            "item_count": 2,
            "total_amount_yuan": "2000.00",
            "upload_id": upl["upload_id"],
        },
    )
    assert r_draft.status_code == 200
    draft_id = r_draft.json()["draft_id"]
    assert client.get(f"/api/drafts/{draft_id}").json()["status"] == "DRAFT"

    # L3 提交：故意少 1 分钱（1999.99 vs 2000.00）必须返回 422 且精确报错
    r_mismatch = client.post(
        "/api/declarations/submit",
        json={
            "applicant_org": "星海数字科技有限公司",
            "batch_code": "BATCH-202611-002",
            "biz_type": ALLOWED_BIZ_TYPES[0],
            "tax_profile": ALLOWED_TAX_PROFILES[0],
            "item_count": 2,
            "total_amount_yuan": "1999.99",
            "upload_id": upl["upload_id"],
        },
    )
    assert r_mismatch.status_code == 422
    assert "0.01" in r_mismatch.json()["detail"]


def test_range_l3_irreversible_submit_issues_receipt_and_blocks_duplicate() -> None:
    store = RangeStateStore()
    app = create_range_app(state=store, require_captcha=True)
    client = TestClient(app)
    _login_test_client(client)

    xlsx_bytes = _build_minimal_xlsx_bytes([
        ["项目", "编号", "金额"],
        ["服务器租赁", "IT-01", 1500.25],
        ["网络专线", "IT-02", 499.75],
    ])
    upl = client.post("/api/upload", files={"file": ("it.xlsx", xlsx_bytes, "application/octet-stream")}).json()
    assert upl["computed_total_yuan"] == "2000.00"

    payload = {
        "applicant_org": "星海数字科技有限公司",
        "batch_code": "BATCH-202611-FINAL-01",
        "biz_type": ALLOWED_BIZ_TYPES[1],
        "tax_profile": ALLOWED_TAX_PROFILES[1],
        "item_count": 2,
        "total_amount_yuan": "2000.00",
        "upload_id": upl["upload_id"],
        "remark": "W02 实弹验收",
    }
    r_sub = client.post("/api/declarations/submit", json=payload)
    assert r_sub.status_code == 200
    body = r_sub.json()
    assert body["status"] == "SUBMITTED"
    assert body["receipt_no"].startswith("WO-RCPT-")
    assert len(body["receipt_hash"]) == 64

    # 查询回执 JSON 与 HTML 页面
    r_rcpt_json = client.get(f"/api/receipts/{body['receipt_no']}")
    assert r_rcpt_json.status_code == 200
    assert r_rcpt_json.json()["total_amount_yuan"] == "2000.00"
    r_rcpt_html = client.get(body["receipt_url"])
    assert r_rcpt_html.status_code == 200
    assert body["receipt_no"] in r_rcpt_html.text

    # 同一 batch_code 不可重复提交 -> 409
    r_dup = client.post("/api/declarations/submit", json=payload)
    assert r_dup.status_code == 409


def test_range_live_http_server_e2e_probe_with_allowlist_guard() -> None:
    guard = DomainAllowlistGuard()
    with RangeServer(host="127.0.0.1", port=0, require_captcha=True) as srv:
        base = srv.base_url
        guard.assert_allowed(f"{base}/login", profile_id="builtin_range")
        guard.assert_allowed(f"{base}/portal/declaration", profile_id="builtin_range")
        with pytest.raises(DomainNotAllowedError):
            guard.assert_allowed(EXTERNAL_TRAP_URL, profile_id="builtin_range")

        with httpx.Client(base_url=base, timeout=5.0) as http:
            cap = http.post("/api/captcha/slider/verify", json={"offset_pct": 98.0})
            assert cap.status_code == 200
            tok = cap.json()["captcha_token"]

            login_r = http.post(
                "/api/login",
                json={"username": RANGE_DEFAULT_USERNAME, "password": RANGE_DEFAULT_PASSWORD, "captcha_token": tok},
            )
            assert login_r.status_code == 200

            page = http.get("/portal/declaration")
            assert page.status_code == 200
            assert "专项资金与费用线上申报台" in page.text

            csv_bytes = "项目,金额\n采购项A,888.88\n".encode("utf-8")
            upl = http.post("/api/upload", files={"file": ("e2e.csv", csv_bytes, "text/csv")}).json()
            sub = http.post(
                "/api/declarations/submit",
                json={
                    "applicant_org": "实弹探针测试公司",
                    "batch_code": "E2E-HTTP-001",
                    "biz_type": ALLOWED_BIZ_TYPES[0],
                    "tax_profile": ALLOWED_TAX_PROFILES[0],
                    "item_count": 1,
                    "total_amount_yuan": upl["computed_total_yuan"],
                    "upload_id": upl["upload_id"],
                },
            )
            assert sub.status_code == 200
            assert sub.json()["receipt_no"].startswith("WO-RCPT-")


def test_w02_files_utf8_lf_and_no_schedule_leak() -> None:
    w02_files = [
        "AGENTS.md",
        "HANDOVER.md",
        "INTERFACE.md",
        "README.md",
        "requirements.txt",
        "config/models.yaml",
        "config/domain_allowlist.yaml",
        "core/domain_allowlist.py",
        "range/mock_portal.py",
        "range/server.py",
        "tests/test_w01_settings_and_gateway.py",
        "tests/test_w02_range_and_allowlist.py",
        "docs/cards/W02-双轨靶场内置高仿真系统与域名白名单门禁卡.md",
    ]
    for rel in w02_files:
        raw = (ROOT / rel).read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM found in {rel}"
        assert b"\r" not in raw, f"CRLF found in {rel}"
        if rel.endswith(".md"):
            txt = raw.decode("utf-8")
            bad_schedule = re.findall(r"[0-9]+(?:\.[0-9]+)?\s*(?:周|个月|工作日)", txt)
            assert not bad_schedule, f"Schedule estimate leaked in {rel}: {bad_schedule}"
