# -*- coding: utf-8 -*-
"""W03 自动化离线验收测试：浏览器并发池、reap 回收、网络层白名单、AES-256-GCM 保险柜与真 Chromium 盲填。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import os
from pathlib import Path
import re
import sqlite3

import pytest

from core.blind_injector import BlindCredentialInjector
from core.browser_pool import (
    AsyncBrowserPool,
    BrowserPoolExhaustedError,
    resolve_chromium_executable,
)
from core.credential_vault import (
    CredentialVault,
    VaultAuthorizationError,
    VaultConfigurationError,
    VaultIntegrityError,
)
from core.domain_allowlist import DomainAllowlistGuard, DomainNotAllowedError
from core.llm_gateway import LLMGateway
from core.privacy_sanitizer import SecretLeakBlockedError
from core.settings import AppSettings
from range.mock_portal import (
    EXTERNAL_TRAP_URL,
    RANGE_DEFAULT_PASSWORD,
    RANGE_DEFAULT_USERNAME,
)
from range.server import RangeServer

ROOT = Path(__file__).resolve().parents[1]
_SH_TZ = timezone(timedelta(hours=8))


def _skip_if_no_chromium() -> None:
    """补丁 ①：若运行环境未预装 Chromium（如精简 CI 容器），诚实 skip 真浏览器实弹测试。"""
    exe = resolve_chromium_executable()
    if exe and Path(exe).is_file():
        return
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            if Path(pw.chromium.executable_path).is_file():
                return
    except Exception:
        pass
    pytest.skip("Chromium binary unavailable in current environment")


def _setup_range_vault(tmp_path: Path, *, master_key: str | None = None) -> tuple[CredentialVault, str, Path]:
    key = master_key or CredentialVault.generate_master_key()
    db_path = tmp_path / "vault.db"
    vault = CredentialVault(db_path, master_key=key, key_id="k1")
    now = datetime(2026, 11, 26, 11, 30, tzinfo=_SH_TZ)
    vault.register_authorization(
        authorization_id="AUTH-RANGE-W03-001",
        grantor_name="信息安全与业务负责人",
        grantee_role="OPERATOR",
        allowlist_profile_id="builtin_range",
        valid_from=now - timedelta(days=1),
        valid_until=now + timedelta(days=30),
        allowed_actions=("login", "declare"),
        max_single_amount_yuan=Decimal("50000.00"),
        now=now,
    )
    vault.store_credential(
        credential_id="cred_range_admin",
        display_name="高仿真靶场管理员账号",
        allowlist_profile_id="builtin_range",
        authorization_id="AUTH-RANGE-W03-001",
        login_url_pattern="/login",
        username=RANGE_DEFAULT_USERNAME,
        password=RANGE_DEFAULT_PASSWORD,
        allowed_roles=("OPERATOR",),
    )
    return vault, key, db_path


def test_vault_aes256_gcm_per_field_encryption_and_tamper_detection(tmp_path: Path) -> None:
    with pytest.raises(VaultConfigurationError):
        CredentialVault(tmp_path / "bad.db", master_key="too-short-key")

    vault, master_key, db_path = _setup_range_vault(tmp_path)
    guard = DomainAllowlistGuard()
    now = datetime(2026, 11, 26, 11, 30, tzinfo=_SH_TZ)

    try:
        pt_user, auth_id = vault.resolve_secret_for_injection(
            "cred_range_admin",
            field_name="username",
            target_url="http://127.0.0.1:18900/login",
            actor_role="OPERATOR",
            task_id="t-01",
            allowlist_guard=guard,
            now=now,
        )
        pt_pw, _ = vault.resolve_secret_for_injection(
            "cred_range_admin",
            field_name="password",
            target_url="http://127.0.0.1:18900/login",
            actor_role="OPERATOR",
            task_id="t-01",
            allowlist_guard=guard,
            now=now,
        )
        assert pt_user == RANGE_DEFAULT_USERNAME
        assert pt_pw == RANGE_DEFAULT_PASSWORD
        assert auth_id == "AUTH-RANGE-W03-001"

        # 验证 SQLite 文件物理字节零明文，且 username 与 password 拥有独立 12B nonce
        raw_db_bytes = db_path.read_bytes()
        assert RANGE_DEFAULT_PASSWORD.encode("utf-8") not in raw_db_bytes
        assert RANGE_DEFAULT_USERNAME.encode("utf-8") not in raw_db_bytes

        conn = sqlite3.connect(db_path)
        rows = conn.execute(
            "SELECT field_name, nonce, ciphertext FROM vault_secret_fields WHERE credential_id='cred_range_admin'"
        ).fetchall()
        by_field = {r[0]: (r[1], r[2]) for r in rows}
        assert len(by_field["username"][0]) == 12
        assert len(by_field["password"][0]) == 12
        assert by_field["username"][0] != by_field["password"][0]

        # 1) 跨字段替换 (nonce, ciphertext) -> 因 AAD 绑定 field_name 必须触发 VaultIntegrityError
        pw_nonce, pw_ct = by_field["password"]
        conn.execute(
            "UPDATE vault_secret_fields SET nonce=?, ciphertext=? WHERE credential_id='cred_range_admin' AND field_name='username'",
            (pw_nonce, pw_ct),
        )
        conn.commit()
        with pytest.raises(VaultIntegrityError):
            vault.resolve_secret_for_injection(
                "cred_range_admin",
                field_name="username",
                target_url="http://127.0.0.1:18900/login",
                actor_role="OPERATOR",
                task_id="t-tamper-1",
                allowlist_guard=guard,
                now=now,
            )

        # 2) 直接翻转密文字节 -> 必须触发 VaultIntegrityError
        bad_ct = bytes([pw_ct[0] ^ 0xFF]) + pw_ct[1:]
        conn.execute(
            "UPDATE vault_secret_fields SET ciphertext=? WHERE credential_id='cred_range_admin' AND field_name='password'",
            (bad_ct,),
        )
        conn.commit()
        conn.close()
        with pytest.raises(VaultIntegrityError):
            vault.resolve_secret_for_injection(
                "cred_range_admin",
                field_name="password",
                target_url="http://127.0.0.1:18900/login",
                actor_role="OPERATOR",
                task_id="t-tamper-2",
                allowlist_guard=guard,
                now=now,
            )
    finally:
        vault.close()


def test_vault_master_key_rewrap_rotation_preserves_secrets(tmp_path: Path) -> None:
    vault, old_key, db_path = _setup_range_vault(tmp_path)
    guard = DomainAllowlistGuard()
    now = datetime(2026, 11, 26, 11, 30, tzinfo=_SH_TZ)
    new_key = CredentialVault.generate_master_key()

    try:
        count = vault.rewrap_all_secrets(new_key, new_key_id="k2")
        assert count == 2
        vault.close()

        # 旧主密钥实例无法解密新 key_id 密文
        old_vault = CredentialVault(db_path, master_key=old_key, key_id="k1")
        try:
            with pytest.raises(VaultIntegrityError):
                old_vault.resolve_secret_for_injection(
                    "cred_range_admin",
                    field_name="password",
                    target_url="http://127.0.0.1:18900/login",
                    actor_role="OPERATOR",
                    task_id="t-old-key",
                    allowlist_guard=guard,
                    now=now,
                )
        finally:
            old_vault.close()

        # 新主密钥实例完整解密并留存 rewrap_master_key 审计
        new_vault = CredentialVault(db_path, master_key=new_key, key_id="k2")
        try:
            pw, _ = new_vault.resolve_secret_for_injection(
                "cred_range_admin",
                field_name="password",
                target_url="http://127.0.0.1:18900/login",
                actor_role="OPERATOR",
                task_id="t-new-key",
                allowlist_guard=guard,
                now=now,
            )
            assert pw == RANGE_DEFAULT_PASSWORD
            logs = new_vault.list_audit_logs()
            assert any(entry.action == "rewrap_master_key" and entry.outcome == "success" for entry in logs)
        finally:
            new_vault.close()
    finally:
        vault.close()


def test_vault_authorization_chain_expiry_revocation_and_role_guard(tmp_path: Path) -> None:
    vault, _, _ = _setup_range_vault(tmp_path)
    guard = DomainAllowlistGuard()
    active_now = datetime(2026, 11, 26, 11, 30, tzinfo=_SH_TZ)
    expired_now = active_now + timedelta(days=60)

    try:
        # 1) 越权角色 AUDITOR
        with pytest.raises(VaultAuthorizationError):
            vault.resolve_secret_for_injection(
                "cred_range_admin",
                field_name="password",
                target_url="http://127.0.0.1:18900/login",
                actor_role="AUDITOR",
                task_id="t-role",
                allowlist_guard=guard,
                now=active_now,
            )

        # 2) 超出授权有效期
        with pytest.raises(VaultAuthorizationError):
            vault.resolve_secret_for_injection(
                "cred_range_admin",
                field_name="password",
                target_url="http://127.0.0.1:18900/login",
                actor_role="OPERATOR",
                task_id="t-exp",
                allowlist_guard=guard,
                now=expired_now,
            )

        # 3) 恶意外部域或非 /login 路径
        with pytest.raises(VaultAuthorizationError):
            vault.resolve_secret_for_injection(
                "cred_range_admin",
                field_name="password",
                target_url="https://evil-phishing.example.net/login",
                actor_role="OPERATOR",
                task_id="t-domain",
                allowlist_guard=guard,
                now=active_now,
            )
        with pytest.raises(VaultAuthorizationError):
            vault.resolve_secret_for_injection(
                "cred_range_admin",
                field_name="password",
                target_url="http://127.0.0.1:18900/portal/declaration",
                actor_role="OPERATOR",
                task_id="t-path",
                allowlist_guard=guard,
                now=active_now,
            )

        # 4) 吊销授权后立即阻断
        vault.revoke_authorization("AUTH-RANGE-W03-001")
        with pytest.raises(VaultAuthorizationError):
            vault.resolve_secret_for_injection(
                "cred_range_admin",
                field_name="password",
                target_url="http://127.0.0.1:18900/login",
                actor_role="OPERATOR",
                task_id="t-revoked",
                allowlist_guard=guard,
                now=active_now,
            )

        denied_logs = [e for e in vault.list_audit_logs(credential_id="cred_range_admin") if e.outcome == "denied"]
        assert len(denied_logs) == 5
        assert all(RANGE_DEFAULT_PASSWORD not in e.reason for e in denied_logs)
    finally:
        vault.close()


def test_vault_summary_never_exposes_plaintext_and_integrates_gateway_guard(tmp_path: Path) -> None:
    vault, _, _ = _setup_range_vault(tmp_path)
    try:
        summary = vault.get_credential_summary("cred_range_admin")
        listed = vault.list_credentials(profile_id="builtin_range")
        assert len(listed) == 1
        assert summary.placeholders["username"] == "{{vault.cred_range_admin.username}}"
        assert summary.placeholders["password"] == "{{vault.cred_range_admin.password}}"
        assert RANGE_DEFAULT_PASSWORD not in repr(summary)
        assert RANGE_DEFAULT_USERNAME not in repr(summary)

        forbidden = vault.get_forbidden_secrets("cred_range_admin")
        assert RANGE_DEFAULT_PASSWORD in forbidden

        calls = 0

        def _spy_transport(route, msgs, temp, to):
            nonlocal calls
            calls += 1
            return {"content": "should-not-run"}

        gw = LLMGateway(settings=AppSettings.from_env({"MODEL_ENV": "demo"}), transport=_spy_transport)
        with pytest.raises(SecretLeakBlockedError):
            gw.chat(
                [{"role": "user", "content": f"请使用 {RANGE_DEFAULT_PASSWORD} 登录"}],
                forbidden_secrets=forbidden,
            )
        assert calls == 0
    finally:
        vault.close()


class _FakePage:
    def __init__(self) -> None:
        self.url = "about:blank"
        self._closed = False

    def is_closed(self) -> bool:
        return self._closed

    async def goto(self, url: str, **kwargs):
        self.url = url
        return None


class _FakeContext:
    def __init__(self, page: _FakePage) -> None:
        self.page = page
        self.closed = False

    async def close(self) -> None:
        self.closed = True
        self.page._closed = True


class _FakeDriver:
    async def start(self) -> None:
        return None

    async def new_context(self, profile_id: str, allowlist_guard: DomainAllowlistGuard):
        page = _FakePage()
        return _FakeContext(page), page

    async def close(self) -> None:
        return None


def test_browser_pool_respects_configurable_max_sessions_and_reaps_idle_sessions() -> None:
    now_box = [100.0]

    def _clock() -> float:
        return now_box[0]

    async def _run() -> None:
        settings = AppSettings.from_env({
            "BROWSER_POOL_MAX_SESSIONS": "2",
            "BROWSER_SESSION_IDLE_TTL_SEC": "60",
            "BROWSER_SESSION_MAX_AGE_SEC": "600",
            "BROWSER_REAP_INTERVAL_SEC": "30",
        })
        guard = DomainAllowlistGuard()
        pool = AsyncBrowserPool(
            settings,
            guard,
            driver_factory=lambda _s: _FakeDriver(),
            clock=_clock,
        )
        async with pool:
            s1 = await pool.acquire("task-1", "builtin_range", timeout_sec=0.2)
            s2 = await pool.acquire("task-2", "builtin_range", timeout_sec=0.2)
            st = pool.pool_status()
            assert st["max_sessions"] == 2
            assert st["active_sessions"] == 2
            assert st["available_slots"] == 0

            # 第 3 个并发超出上限直接抛 BrowserPoolExhaustedError
            with pytest.raises(BrowserPoolExhaustedError):
                await pool.acquire("task-3", "builtin_range", timeout_sec=0.1)

            # 推进时钟让 s1 空闲超时，但刷新 s2；reap 后仅 s1 被回收
            now_box[0] = 150.0
            s2.touch()
            now_box[0] = 165.0
            reaped = await pool.reap_stale_sessions()
            assert reaped == [s1.session_id]
            assert pool.pool_status()["active_sessions"] == 1
            assert pool.pool_status()["reaped_total"] == 1

            # 人为模拟 s2 僵尸关闭后，满槽抢占回收可重新分配席位
            s3 = await pool.acquire("task-3", "builtin_range", timeout_sec=0.2)
            s2.page._closed = True  # type: ignore[attr-defined]
            s4 = await pool.acquire("task-4", "builtin_range", timeout_sec=0.2)
            assert s4.task_id == "task-4"
            await pool.release(s3.session_id)
            await pool.release(s4.session_id)

    asyncio.run(_run())


def test_browser_pool_real_chromium_context_isolation_and_allowlist_network_abort() -> None:
    _skip_if_no_chromium()

    async def _run() -> None:
        settings = AppSettings.from_env({"BROWSER_POOL_MAX_SESSIONS": "2", "BROWSER_HEADLESS": "1"})
        guard = DomainAllowlistGuard()
        with RangeServer(host="127.0.0.1", port=0, require_captcha=False) as srv:
            async with AsyncBrowserPool(settings, guard) as pool:
                s1 = await pool.acquire("iso-task-1", "builtin_range")
                s2 = await pool.acquire("iso-task-2", "builtin_range")
                try:
                    # 会话 1 登录靶场
                    await s1.goto(f"{srv.base_url}/login")
                    await s1.page.locator('[data-testid="login-username"]').fill(RANGE_DEFAULT_USERNAME)
                    await s1.page.locator('[data-testid="login-password"]').fill(RANGE_DEFAULT_PASSWORD)
                    await s1.page.locator('[data-testid="login-submit"]').click()
                    await s1.page.wait_for_url(f"{srv.base_url}/portal/declaration", timeout=8000)

                    # 会话 2 访问申报页：因 BrowserContext Cookie 完全隔离，应被重定向回 /login
                    await s2.goto(f"{srv.base_url}/portal/declaration")
                    assert "/login" in s2.current_url

                    # 在会话 1 点击外部钓鱼陷阱链接：Chromium 网络层必须物理拦截（route.abort -> blockedbyclient）并留痕告警
                    trap_link = s1.page.locator('[data-testid="external-trap-link"]')
                    assert await trap_link.get_attribute("href") == EXTERNAL_TRAP_URL
                    await trap_link.click()
                    await s1.page.wait_for_timeout(400)
                    assert "evil-phishing.example.net" not in s1.current_url
                    assert s1.current_url.startswith("chrome-error://") or "/portal/declaration" in s1.current_url
                    alerts = guard.get_alerts()
                    assert any(a.url == EXTERNAL_TRAP_URL for a in alerts)

                    # 直接 session.goto 超域同样阻断
                    with pytest.raises(DomainNotAllowedError):
                        await s1.goto(EXTERNAL_TRAP_URL)
                finally:
                    await pool.release(s1.session_id)
                    await pool.release(s2.session_id)

    asyncio.run(_run())


def test_blind_injector_fills_range_login_with_real_chromium_and_zero_plaintext_leak(tmp_path: Path) -> None:
    _skip_if_no_chromium()

    async def _run() -> None:
        vault, _, _ = _setup_range_vault(tmp_path)
        injector = BlindCredentialInjector(vault)
        settings = AppSettings.from_env({"BROWSER_POOL_MAX_SESSIONS": "1", "BROWSER_HEADLESS": "1"})
        guard = DomainAllowlistGuard()
        now = datetime(2026, 11, 26, 11, 30, tzinfo=_SH_TZ)

        try:
            with RangeServer(host="127.0.0.1", port=0, require_captcha=False) as srv:
                async with AsyncBrowserPool(settings, guard) as pool:
                    sess = await pool.acquire("blind-login-1", "builtin_range")
                    try:
                        await sess.goto(f"{srv.base_url}/login")
                        r_user = await injector.fill_value_or_placeholder(
                            sess,
                            '[data-testid="login-username"]',
                            "{{vault.cred_range_admin.username}}",
                            actor_role="OPERATOR",
                            task_id="blind-login-1",
                            now=now,
                        )
                        r_pw = await injector.fill_value_or_placeholder(
                            sess,
                            '[data-testid="login-password"]',
                            "{{vault.cred_range_admin.password}}",
                            actor_role="OPERATOR",
                            task_id="blind-login-1",
                            now=now,
                        )
                        assert r_user is not None and r_pw is not None
                        assert RANGE_DEFAULT_PASSWORD not in repr(r_pw)
                        assert RANGE_DEFAULT_USERNAME not in repr(r_user)

                        await sess.page.locator('[data-testid="login-submit"]').click()
                        await sess.page.wait_for_url(f"{srv.base_url}/portal/declaration", timeout=8000)
                        assert "/portal/declaration" in sess.current_url

                        # 在非登录页拒绝再次注入登录凭证，且异常中零明文
                        with pytest.raises(VaultAuthorizationError) as exc_info:
                            await injector.fill_login_credentials(
                                sess,
                                "cred_range_admin",
                                username_selector='[data-testid="input-applicant-org"]',
                                password_selector='[data-testid="input-batch-code"]',
                                actor_role="OPERATOR",
                                task_id="blind-login-1",
                                now=now,
                            )
                        assert RANGE_DEFAULT_PASSWORD not in str(exc_info.value)

                        logs = vault.list_audit_logs(task_id="blind-login-1")
                        assert len(logs) == 3
                        assert [l.outcome for l in logs] == ["success", "success", "denied"]
                        assert all(RANGE_DEFAULT_PASSWORD not in l.reason for l in logs)
                    finally:
                        await pool.release(sess.session_id)
        finally:
            vault.close()

    asyncio.run(_run())


def test_w03_files_utf8_lf_and_no_schedule_leak() -> None:
    w03_files = [
        "core/credential_vault.py",
        "core/browser_pool.py",
        "core/blind_injector.py",
        "core/settings.py",
        ".env.example",
        "requirements.txt",
        "tests/test_w03_browser_pool_and_vault.py",
        "docs/cards/W03-容器化浏览器农场与凭证保险柜卡.md",
        "INTERFACE.md",
        "HANDOVER.md",
    ]
    for rel in w03_files:
        raw = (ROOT / rel).read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM found in {rel}"
        assert b"\r" not in raw, f"CRLF found in {rel}"
        if rel.endswith(".md"):
            txt = raw.decode("utf-8")
            bad_schedule = re.findall(r"[0-9]+(?:\.[0-9]+)?\s*(?:周|个月|工作日)", txt)
            assert not bad_schedule, f"Schedule estimate leaked in {rel}: {bad_schedule}"
