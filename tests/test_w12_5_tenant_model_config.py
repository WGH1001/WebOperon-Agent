# -*- coding: utf-8 -*-
"""W12.5 · 租户级模型自定义配置、可追加目录、BYOK 自由模型探活、双源防泄与成本两列回归测试。"""
from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import threading
from typing import Any

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import inspect

from backend.app import _default_model_probe, create_backend_app
from backend.auth_store import AuthStore
from backend.state_store import BackendStateStore, TenantAuditGateway
from core.action_executor import ActionExecutor
from core.audit_chain_store import AuditChainStore
from core.audit_models import AuditEventKind
from core.browser_pool import AsyncBrowserPool, BrowserSession
from core.credential_vault import CredentialVault, VaultIntegrityError
from core.domain_allowlist import DomainAllowlistGuard
from core.llm_gateway import (
    CustomBaseUrlValidationError,
    LLMGateway,
    RouteSelection,
    TenantLLMContext,
    VisionByokRequiredError,
    validate_custom_base_url,
)
from core.perception_models import AXNode, AXSnapshot, BoundingBox
from core.privacy_sanitizer import SecretLeakBlockedError
from core.safety_gate import ApprovalAuthority, SafetyGate, SafetyPolicyStore
from core.settings import AppSettings
from core.task_planner import AgentOrchestrator
from core.tier_controller import TierPolicyStore


def _make_settings(tmp_path: Path, **extra_env: str) -> AppSettings:
    env = {
        "MODEL_ENV": "demo",
        "BROWSER_POOL_MAX_SESSIONS": "2",
        "BROWSER_HEADLESS": "1",
        "AUDIT_FRAMES_DIR": str(tmp_path / "audit_frames"),
        "AUDIT_DB_PATH": str(tmp_path / "audit" / "audit.db"),
        "VAULT_DB_PATH": str(tmp_path / "vault" / "vault.db"),
        "BACKEND_DB_PATH": str(tmp_path / "backend" / "backend.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "DISTILLED_SCRIPTS_DIR": str(tmp_path / "distilled_scripts"),
        "SUSPENDED_TASK_MAX_HOLD_SEC": "60",
        "MODEL_PROBE_RATE_LIMIT_PER_MIN": "5",
        "MODEL_PROBE_TIMEOUT_SEC": "2.0",
        **extra_env,
    }
    return AppSettings.from_env(env)


def _seed_users(app: Any, tenant_id: str, prefix: str = "") -> dict[str, tuple[str, str]]:
    """W13.4 两角色模型：保留旧角色名作为「逻辑槽位」键，实际落库为 USER/ADMIN。

    原审计员槽位（AUDITOR）改为 ADMIN——新矩阵下全租户成本看板由 ADMIN 承担。
    """
    ctx = app.state.backend_ctx
    ctx.auth_store.ensure_tenant(tenant_id, name=f"租户-{tenant_id}")
    out: dict[str, tuple[str, str]] = {}
    for role_key, actual_role, uname in (
        ("OPERATOR", "USER", f"{prefix}op"),
        ("APPROVER", "USER", f"{prefix}apr"),
        ("SCRIPT_ADMIN", "ADMIN", f"{prefix}admin"),
        ("AUDITOR", "ADMIN", f"{prefix}aud"),
    ):
        pw = f"Pass_{uname}_2026!"
        ctx.auth_store.create_user(
            tenant_id=tenant_id,
            username=uname,
            password=pw,
            role=actual_role,
        )
        out[role_key] = (uname, pw)
    return out


def _login(client: TestClient, tenant_id: str, username: str, password: str) -> str:
    r = client.post(
        "/api/v1/auth/login",
        json={"tenant_id": tenant_id, "username": username, "password": password},
    )
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class _StubPage:
    def __init__(self, url: str = "http://127.0.0.1:18900/portal") -> None:
        self.url = url

    async def screenshot(self, **_kwargs: Any) -> bytes:
        from PIL import Image
        import io

        im = Image.new("RGB", (320, 200), (240, 245, 250))
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        return buf.getvalue()


class _StubSession:
    def __init__(self, task_id: str, profile_id: str, page_url: str = "http://127.0.0.1:18900/portal") -> None:
        self.session_id = f"sess_{task_id}"
        self.task_id = task_id
        self.profile_id = profile_id
        self.current_url = page_url
        self.page = _StubPage(page_url)
        self._alive = True

    def is_alive(self) -> bool:
        return self._alive

    def touch(self) -> None:
        pass

    async def goto(self, url: str) -> None:
        self.current_url = url
        self.page.url = url


class _StubBrowserPool(AsyncBrowserPool):
    def __init__(self, settings: AppSettings, allowlist_guard: DomainAllowlistGuard) -> None:
        super().__init__(settings, allowlist_guard)
        self._stub_sessions: dict[str, _StubSession] = {}

    async def acquire(self, task_id: str, profile_id: str) -> BrowserSession:  # type: ignore[override]
        self.allowlist_guard.get_profile(profile_id)
        sess = _StubSession(task_id, profile_id)
        self._stub_sessions[sess.session_id] = sess
        return sess  # type: ignore[return-value]

    async def release(self, session_id: str) -> None:
        sess = self._stub_sessions.pop(session_id, None)
        if sess is not None:
            sess._alive = False

    def pool_status(self) -> dict[str, Any]:
        return {"max_sessions": self.settings.browser_pool_max_sessions, "active_sessions": len(self._stub_sessions)}


class _StubAXExtractor:
    def __init__(self, *, semantic_vacuum: bool = False) -> None:
        self.semantic_vacuum = semantic_vacuum

    async def extract(self, page: Any) -> AXSnapshot:
        if self.semantic_vacuum:
            nodes = (
                AXNode(
                    element_id=1,
                    role="generic",
                    name="",
                    tag_name="canvas",
                    bbox=BoundingBox(10, 10, 300, 180),
                    is_semantic_vacuum=True,
                ),
            )
            return AXSnapshot(
                url=page.url,
                title="Stub Portal",
                viewport_width=1280,
                viewport_height=800,
                nodes=nodes,
                compact_text="[1] generic \"\" (SEMANTIC_VACUUM)",
                dom_hash="h_stub_vac_1",
                semantic_vacuum_ids=(1,),
                has_canvas=True,
                has_captcha_challenge=False,
                captcha_element_ids=(),
                frame_count=1,
                cdp_node_count=1,
            )
        nodes = (
            AXNode(
                element_id=1,
                role="textbox",
                name="单位名称",
                tag_name="input",
                bbox=BoundingBox(10, 10, 120, 32),
            ),
            AXNode(
                element_id=2,
                role="button",
                name="查询",
                tag_name="button",
                bbox=BoundingBox(140, 10, 80, 32),
            ),
        )
        return AXSnapshot(
            url=page.url,
            title="Stub Portal",
            viewport_width=1280,
            viewport_height=800,
            nodes=nodes,
            compact_text="[1] textbox 单位名称\n[2] button 查询",
            dom_hash="h_stub_1",
            semantic_vacuum_ids=(),
            has_canvas=False,
            has_captcha_challenge=False,
            captcha_element_ids=(),
            frame_count=1,
            cdp_node_count=2,
        )


def _build_test_app(
    tmp_path: Path,
    *,
    settings: AppSettings | None = None,
    transport: Any = None,
    extra_catalog_path: Path | None = None,
    model_probe_fn: Any = None,
    semantic_vacuum: bool = False,
):
    cfg = settings or _make_settings(tmp_path)
    master_key = CredentialVault.generate_master_key()
    vault = CredentialVault(cfg.vault_db_path, master_key=master_key, settings=cfg)
    authority = ApprovalAuthority("w12-5-hmac-secret-at-least-32-bytes!!")
    safety = SafetyGate(SafetyPolicyStore(cfg.safety_policy_path))
    ax_ext = _StubAXExtractor(semantic_vacuum=semantic_vacuum)
    executor = ActionExecutor(
        approval_authority=authority,
        safety_gate=safety,
        vault=vault,
        axtree_extractor=ax_ext,  # type: ignore[arg-type]
    )
    gw = LLMGateway(
        settings=cfg,
        transport=transport,
        extra_catalog_path=extra_catalog_path,
    )
    orch = AgentOrchestrator(
        llm_gateway=gw,
        action_executor=executor,
        default_tier=cfg.default_tier,
    )
    guard = DomainAllowlistGuard()
    pool = _StubBrowserPool(cfg, guard)
    app = create_backend_app(
        settings=cfg,
        jwt_secret="w12-5-jwt-secret-at-least-32-bytes!!",
        approval_hmac_secret="w12-5-hmac-secret-at-least-32-bytes!!",
        vault_master_key=master_key,
        llm_gateway=gw,
        allowlist_guard=guard,
        browser_pool=pool,
        vault=vault,
        executor=executor,
        orchestrator=orch,
        start_background_reaper=False,
        model_probe_fn=model_probe_fn,
    )
    return app, gw, master_key


def _install_offline_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """在离线测试中对 *.example.com 返回公网/探测 IP，同时保持真实 IP/SSRF 黑名单判定链路。"""
    real_getaddrinfo = socket.getaddrinfo

    def _fake_getaddrinfo(
        host: Any,
        port: Any,
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> Any:
        host_l = str(host or "").strip().lower()
        eff_port = int(port or 443)
        if host_l == "rebind-198.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.1.160", eff_port))]
        if host_l.endswith(".example.com"):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", eff_port))]
        return real_getaddrinfo(host, port, family, type, proto, flags)

    monkeypatch.setattr("core.llm_gateway.socket.getaddrinfo", _fake_getaddrinfo)


def _assert_cost_point_shape(
    point: dict[str, Any],
    *,
    bucket_start: str,
    task_count: int,
    cost_rmb: str,
    platform_cost_rmb: str | None = None,
    tenant_cost_rmb: str | None = None,
    tenant_cost_status: str = "UNKNOWN",
    tenant_cost_unmetered_count: int = 0,
    tenant_cost_unknown_count: int | None = None,
    tenant_cost_source: str | None = None,
    tenant_cost_measured_rmb: str | None = None,
    tenant_cost_measured_count: int = 0,
) -> None:
    eff_platform = cost_rmb if platform_cost_rmb is None else platform_cost_rmb
    assert cost_rmb == eff_platform
    eff_unknown = (
        task_count
        if (tenant_cost_unknown_count is None and tenant_cost_status == "UNKNOWN")
        else (0 if tenant_cost_unknown_count is None else tenant_cost_unknown_count)
    )
    expected = {
        "bucket_start": bucket_start,
        "task_count": task_count,
        "cost_rmb": cost_rmb,
        "platform_cost_rmb": eff_platform,
        "tenant_cost_rmb": tenant_cost_rmb,
        "tenant_cost_status": tenant_cost_status,
        "tenant_cost_unmetered_count": tenant_cost_unmetered_count,
        "tenant_cost_unknown_count": eff_unknown,
        "tenant_cost_source": tenant_cost_source,
        "tenant_cost_measured_rmb": tenant_cost_measured_rmb,
        "tenant_cost_measured_count": tenant_cost_measured_count,
    }
    assert point == expected


def test_01_dual_base_standalone_initialization_order_independent(tmp_path: Path) -> None:
    auth_db = tmp_path / "only_auth.db"
    auth = AuthStore(db_path=auth_db, jwt_secret=AuthStore.generate_jwt_secret())
    try:
        auth_tables = set(inspect(auth.engine).get_table_names())
        assert "tenant_model_configs" in auth_tables
        assert "task_cost_ledgers" not in auth_tables
    finally:
        auth.close()

    state_db = tmp_path / "only_state.db"
    state = BackendStateStore(db_path=state_db)
    try:
        state_tables = set(inspect(state._engine).get_table_names())
        assert "task_cost_ledgers" in state_tables
        assert "tenant_model_configs" not in state_tables
    finally:
        state.close()


def test_02_appendable_catalog_and_unregistered_model_rejection(tmp_path: Path) -> None:
    extra_yaml = tmp_path / "extra_models.yaml"
    extra_yaml.write_text(
        """
environments:
  demo:
    channels:
      text:
        models:
          sf_qwen_extra:
            model_name: "Qwen/Qwen3-32B-Tested"
            base_url: "https://api.siliconflow.cn/v1"
            api_key_env: "SILICONFLOW_API_KEY"
            timeout_sec: 45
            temperature: 0.1
            price_in_per_1k: "0.0012"
            price_out_per_1k: "0.0036"
      vision:
        models:
          sf_qwen_vl_extra:
            model_name: "Qwen/Qwen2.5-VL-Tested"
            base_url: "https://api.siliconflow.cn/v1"
            api_key_env: "SILICONFLOW_API_KEY"
            timeout_sec: 60
            temperature: 0.1
            price_in_per_1k: "0.0015"
            price_out_per_1k: "0.0045"
""".strip(),
        encoding="utf-8",
    )
    app, gw, _ = _build_test_app(tmp_path, extra_catalog_path=extra_yaml)
    catalog_names = {m["model_name"] for m in gw.list_catalog_models("demo")}
    assert "Qwen/Qwen3-32B-Tested" in catalog_names
    assert "Qwen/Qwen2.5-VL-Tested" in catalog_names

    users = _seed_users(app, "t1")
    with TestClient(app) as client:
        adm_tok = _login(client, "t1", *users["SCRIPT_ADMIN"])
        cat_resp = client.get("/api/v1/tenant/model-catalog", headers=_headers(adm_tok))
        assert cat_resp.status_code == 200
        assert any(m["model_name"] == "Qwen/Qwen3-32B-Tested" for m in cat_resp.json()["platform_models"])

        # 追加的实测模型即刻可用
        put_ok = client.put(
            "/api/v1/tenant/model-config",
            headers=_headers(adm_tok),
            json={
                "preferred_channel_env": "demo",
                "text_model": "Qwen/Qwen3-32B-Tested",
                "vision_model": "Qwen/Qwen2.5-VL-Tested",
                "model_source": "CATALOG",
            },
        )
        assert put_ok.status_code == 200, put_ok.text
        assert put_ok.json()["effective"]["text_model"] == "Qwen/Qwen3-32B-Tested"

        # 平台内置通道未登记模型必须拒绝（禁止模糊匹配）
        put_bad = client.put(
            "/api/v1/tenant/model-config",
            headers=_headers(adm_tok),
            json={
                "preferred_channel_env": "demo",
                "text_model": "unregistered-model-xyz",
                "model_source": "CATALOG",
            },
        )
        assert put_bad.status_code == 400


def test_03_byok_free_models_probe_models_fallback_ssrf_ratelimit_and_key_redaction(tmp_path: Path) -> None:
    secret_key = "sk-byok-super-secret-99887766"

    class _MockProviderHandler(BaseHTTPRequestHandler):
        mode = "models_present"

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/v1/models":
                if self.mode == "redirect":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:9/secret")
                    self.end_headers()
                    return
                if self.mode == "fallback_chat":
                    self.send_response(404)
                    self.end_headers()
                    return
                if self.mode == "error_echo_key":
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(f"invalid auth bearer {secret_key}".encode("utf-8"))
                    return
                models = (
                    [{"id": "company-llm-72b"}, {"id": "company-vl-32b"}]
                    if self.mode == "models_present"
                    else [{"id": "other-model-only"}]
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"data": models}).encode("utf-8"))
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/v1/chat/completions":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"id":"cmpl-1","choices":[{"message":{"content":"ok"}}]}')
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockProviderHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    try:
        # 1) SSRF 独立校核：未列入白名单时 loopback / private / cloud metadata / userinfo / DNS 重绑定一律拦截
        strict_cfg = _make_settings(tmp_path)
        for bad_url in (
            f"http://127.0.0.1:{port}/v1",
            "http://198.18.1.160/v1",
            "https://198.18.1.160/v1",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/v1",
            "https://user:pass@api.example.com/v1",
            "https://api.example.com/v1?x=1",
            "http://api.example.com/v1",
        ):
            with pytest.raises(CustomBaseUrlValidationError) as exc_info:
                validate_custom_base_url(bad_url, settings=strict_cfg)
            assert exc_info.value.status_code == 422

        with pytest.raises(CustomBaseUrlValidationError):
            validate_custom_base_url(
                "https://rebind.evil.test/v1",
                settings=strict_cfg,
                dns_resolver=lambda *_a, **_k: [(2, 1, 6, "", ("169.254.169.254", 443))],
            )

        # 2) 白名单放行本地 mock provider（INNER_MODEL_EXTRA_HOSTS=127.0.0.1）
        cfg = _make_settings(
            tmp_path,
            INNER_MODEL_EXTRA_HOSTS="127.0.0.1",
            MODEL_PROBE_RATE_LIMIT_PER_MIN="4",
        )
        app, _, _ = _build_test_app(tmp_path, settings=cfg)
        users = _seed_users(app, "t_byok")

        with TestClient(app) as client:
            adm_tok = _login(client, "t_byok", *users["SCRIPT_ADMIN"])
            op_tok = _login(client, "t_byok", *users["OPERATOR"])

            # W13.4：USER 拥有 model_config:read（GET 200），写配置与 probe 仍仅 ADMIN
            assert client.get("/api/v1/tenant/model-config", headers=_headers(op_tok)).status_code == 200
            assert client.get("/api/v1/tenant/model-catalog", headers=_headers(op_tok)).status_code == 200
            assert client.put("/api/v1/tenant/model-config", headers=_headers(op_tok), json={"text_model": "x"}).status_code == 403
            assert client.delete("/api/v1/tenant/model-config", headers=_headers(op_tok)).status_code == 403
            assert client.post("/api/v1/tenant/model-config/probe", headers=_headers(op_tok), json={}).status_code == 403
            # extra="forbid" & float 价格禁止
            assert (
                client.put(
                    "/api/v1/tenant/model-config",
                    headers=_headers(adm_tok),
                    json={"unknown_field": 1},
                ).status_code
                == 422
            )
            assert (
                client.put(
                    "/api/v1/tenant/model-config",
                    headers=_headers(adm_tok),
                    json={"tenant_price_in_per_1k": 0.002},
                ).status_code
                == 422
            )
            # custom_base_url 无 BYOK Key 拒绝
            assert (
                client.put(
                    "/api/v1/tenant/model-config",
                    headers=_headers(adm_tok),
                    json={"custom_base_url": f"http://127.0.0.1:{port}/v1", "text_model": "company-llm-72b"},
                ).status_code
                == 400
            )

            # 保存自由模型名 BYOK
            put_res = client.put(
                "/api/v1/tenant/model-config",
                headers=_headers(adm_tok),
                json={
                    "text_model": "company-llm-72b",
                    "vision_model": "company-vl-32b",
                    "model_source": "BYOK",
                    "custom_base_url": f"http://127.0.0.1:{port}/v1",
                    "api_key": secret_key,
                    "tenant_price_in_per_1k": "0.0050",
                    "tenant_price_out_per_1k": "0.0150",
                },
            )
            assert put_res.status_code == 200, put_res.text
            body = put_res.json()
            assert body["stored"]["api_key_masked"] == "****7766"
            assert body["stored"]["model_source"] == "BYOK"
            assert body["effective"]["vision_route_source"] == "BYOK"
            assert secret_key not in json.dumps(body, ensure_ascii=False)

            # Probe #1: /models 命中
            _MockProviderHandler.mode = "models_present"
            p1 = client.post("/api/v1/tenant/model-config/probe", headers=_headers(adm_tok), json={})
            assert p1.status_code == 200
            assert p1.json()["ok"] is True
            assert p1.json()["model_present"] is True
            assert "company-llm-72b" in p1.json()["models"]

            # Probe #2: /models 未命中时不伪造通过
            _MockProviderHandler.mode = "models_missing"
            p2 = client.post("/api/v1/tenant/model-config/probe", headers=_headers(adm_tok), json={})
            assert p2.status_code == 200
            assert p2.json()["ok"] is False
            assert p2.json()["model_present"] is False

            # Probe #3: /models 404 回退最小 chat/completions -> model_present=null
            _MockProviderHandler.mode = "fallback_chat"
            p3 = client.post("/api/v1/tenant/model-config/probe", headers=_headers(adm_tok), json={})
            assert p3.status_code == 200
            assert p3.json()["ok"] is True
            assert p3.json()["model_present"] is None

            # Probe #4: 上游报错回显 Key 时必须被脱敏且不回显 + follow_redirects=False 拦截
            _MockProviderHandler.mode = "error_echo_key"
            p4 = client.post("/api/v1/tenant/model-config/probe", headers=_headers(adm_tok), json={})
            assert p4.status_code == 200
            assert p4.json()["ok"] is False
            assert secret_key not in p4.text

            # Probe #5: 第 5 次触发租户限流 429
            p5 = client.post("/api/v1/tenant/model-config/probe", headers=_headers(adm_tok), json={})
            assert p5.status_code == 429

            # 重定向拦截单测
            _MockProviderHandler.mode = "redirect"
            redir_res = _default_model_probe(
                base_url=f"http://127.0.0.1:{port}/v1",
                model_name="company-llm-72b",
                api_key=secret_key,
                timeout_sec=2.0,
                max_models=50,
                forbidden_secrets=[secret_key],
            )
            assert redir_res["ok"] is False
            assert "重定向" in redir_res["message"]
    finally:
        server.shutdown()
        server.server_close()


def test_04_aes_gcm_cross_tenant_aad_and_audit_chain_linkage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_offline_dns(monkeypatch)
    app, _, _ = _build_test_app(
        tmp_path,
        settings=_make_settings(tmp_path, MODEL_PROBE_RATE_LIMIT_PER_MIN="20"),
    )
    ctx = app.state.backend_ctx
    u_a = _seed_users(app, "tenant_a", prefix="a_")
    u_b = _seed_users(app, "tenant_b", prefix="b_")
    key_a1 = "sk-tenant-a-first-key-1234"
    key_a2 = "sk-tenant-a-second-key-5678"

    with TestClient(app) as client:
        adm_a = _login(client, "tenant_a", *u_a["SCRIPT_ADMIN"])
        aud_a = _login(client, "tenant_a", *u_a["AUDITOR"])

        # 0. SSRF 私有段 / 回环 / DNS 重绑定 HTTP 422 拦截覆盖（PUT 与 /probe 同源校核）
        for ssrf_url in (
            "http://198.18.1.160/v1",
            "https://198.18.1.160/v1",
            "http://127.0.0.1/v1",
            "https://127.0.0.1/v1",
            "https://rebind-198.example.com/v1",
        ):
            r_ssrf_put = client.put(
                "/api/v1/tenant/model-config",
                headers=_headers(adm_a),
                json={
                    "model_source": "BYOK",
                    "custom_base_url": ssrf_url,
                    "text_model": "my-text-model",
                    "api_key": key_a1,
                },
            )
            assert r_ssrf_put.status_code == 422, (ssrf_url, r_ssrf_put.text)
            r_ssrf_probe = client.post(
                "/api/v1/tenant/model-config/probe",
                headers=_headers(adm_a),
                json={
                    "model_source": "BYOK",
                    "custom_base_url": ssrf_url,
                    "text_model": "my-text-model",
                    "api_key": key_a1,
                },
            )
            assert r_ssrf_probe.status_code == 422, (ssrf_url, r_ssrf_probe.text)

        # 1. KEY_SET -> SECURITY_ALERT
        r1 = client.put(
            "/api/v1/tenant/model-config",
            headers=_headers(adm_a),
            json={
                "model_source": "BYOK",
                "custom_base_url": "https://api.example.com/v1",
                "text_model": "my-text-model",
                "api_key": key_a1,
            },
        )
        assert r1.status_code == 200

        # 2. 纯改单价 -> ACTION_PLANNED
        r2 = client.put(
            "/api/v1/tenant/model-config",
            headers=_headers(adm_a),
            json={
                "model_source": "BYOK",
                "custom_base_url": "https://api.example.com/v1",
                "text_model": "my-text-model",
                "tenant_price_in_per_1k": "0.0020",
                "tenant_price_out_per_1k": "0.0060",
            },
        )
        assert r2.status_code == 200

        # 3. KEY_ROTATED -> SECURITY_ALERT
        r3 = client.put(
            "/api/v1/tenant/model-config",
            headers=_headers(adm_a),
            json={
                "model_source": "BYOK",
                "custom_base_url": "https://api.example.com/v1",
                "text_model": "my-text-model",
                "api_key": key_a2,
            },
        )
        assert r3.status_code == 200

        # 4. 密文不可明文存盘且跨租户 AAD 防替换
        raw_row = ctx.auth_store.get_tenant_model_config("tenant_a")
        assert raw_row is not None
        assert raw_row.api_key_ciphertext is not None
        assert key_a2 not in raw_row.api_key_ciphertext
        ctx.auth_store.upsert_tenant_model_config(
            tenant_id="tenant_b",
            model_source="BYOK",
            custom_base_url="https://api.example.com/v1",
            api_key="sk-temp-b-9999",
            api_key_action="set",
        )
        # 模拟跨租户密文替换 -> 必须触发 VaultIntegrityError
        from backend.auth_store import TenantModelConfigORM

        with ctx.auth_store._session_factory() as db:
            row_b = db.get(TenantModelConfigORM, "tenant_b")
            assert row_b is not None
            row_b.api_key_ciphertext = raw_row.api_key_ciphertext
            row_b.api_key_nonce = raw_row.api_key_nonce
            db.commit()
        with pytest.raises(VaultIntegrityError):
            ctx.auth_store.decrypt_tenant_model_api_key("tenant_b")

        # 5. 双源防泄漏专项：把租户 BYOK Key 尝试写入审计链必须被 SecretLeakBlockedError 拦截
        with pytest.raises(SecretLeakBlockedError):
            ctx.audit_gateway.append_tenant_event(
                tenant_id="tenant_a",
                task_id="leak-probe",
                event_kind=AuditEventKind.ACTION_PLANNED,
                payload={"echo": f"leak {key_a2}"},
                forbidden_secrets=ctx.task_manager._forbidden_secrets_for(None, tenant_id="tenant_a"),
            )

        # 6. DELETE 重置 -> SECURITY_ALERT，审计时间轴可见 key_tail_masked 且零明文
        r_del = client.delete("/api/v1/tenant/model-config", headers=_headers(adm_a))
        assert r_del.status_code == 200
        assert r_del.json()["stored"]["configured"] is False

        tl = client.get("/api/v1/audit/timeline", headers=_headers(aud_a), params={"limit": 20})
        assert tl.status_code == 200
        assert tl.json()["chain_verification"]["valid"] is True
        entries = ctx.chain_store.list_entries(task_id="model_config:tenant_a")
        kinds = [e.event_kind for e in entries]
        assert AuditEventKind.SECURITY_ALERT in kinds
        assert AuditEventKind.ACTION_PLANNED in kinds
        joined = "\n".join(e.payload_json for e in entries)
        assert "****5678" in joined
        assert key_a1 not in joined and key_a2 not in joined
        assert u_b["OPERATOR"][0] not in joined


def test_05_vision_data_flow_require_byok_vision_and_dual_source_prompt_leak_block(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_offline_dns(monkeypatch)
    seen_routes: list[tuple[str, str, str, str | None]] = []

    def _transport(route: RouteSelection, messages: list[dict[str, Any]], _t: float | None, _to: float) -> dict[str, Any]:
        from core.llm_gateway import _ACTIVE_API_KEY_OVERRIDE

        seen_routes.append((route.channel, route.model_name, route.model_source, _ACTIVE_API_KEY_OVERRIDE.get()))
        last_user = str(messages[-1].get("content") or "")
        if "任务上下文" in last_user and "action" not in last_user:
            return {
                "content": json.dumps({
                    "decision": "COMPLETE",
                    "thought": "done",
                    "action": None,
                    "reason": "completed",
                }),
                "prompt_tokens": 200,
                "vision_tokens": 50 if route.channel == "vision" else 0,
                "completion_tokens": 100,
            }
        if "instruction" in last_user:
            return {
                "content": json.dumps({
                    "status": "READY",
                    "objective_summary": "stub plan",
                    "missing_info_questions": [],
                    "amount_columns": [],
                    "quantity_columns": [],
                    "planned_steps": [{"step_no": 1, "goal": "do", "expected_phase": "BUSINESS", "target_field_keys": []}],
                    "expected_fields": [],
                }),
                "prompt_tokens": 100,
                "vision_tokens": 0,
                "completion_tokens": 50,
            }
        return {
            "content": json.dumps({
                "decision": "COMPLETE",
                "thought": "done",
                "action": None,
                "reason": "completed",
            }),
            "prompt_tokens": 200,
            "vision_tokens": 50 if route.channel == "vision" else 0,
            "completion_tokens": 100,
        }

    cfg = _make_settings(tmp_path, INNER_MODEL_EXTRA_HOSTS="127.0.0.1")
    app, gw, _ = _build_test_app(tmp_path, settings=cfg, transport=_transport, semantic_vacuum=True)
    users = _seed_users(app, "t_vis")
    byok_key = "sk-vision-secret-key-4321"

    with TestClient(app) as client:
        adm_tok = _login(client, "t_vis", *users["SCRIPT_ADMIN"])
        op_tok = _login(client, "t_vis", *users["OPERATOR"])
        aud_tok = _login(client, "t_vis", *users["AUDITOR"])

        # 1) require_byok_vision 默认 False；只配 text_model 时 effective 披露平台视觉通道且不含 Key
        r_cfg = client.put(
            "/api/v1/tenant/model-config",
            headers=_headers(adm_tok),
            json={
                "model_source": "BYOK",
                "custom_base_url": "https://byok.example.com/v1",
                "text_model": "tenant-text-only",
                "api_key": byok_key,
            },
        )
        assert r_cfg.status_code == 200
        eff = r_cfg.json()["effective"]
        assert eff["require_byok_vision"] is False
        assert eff["vision_route_source"] == "CATALOG"
        assert eff["vision_fallback_channel"] == "demo/vision"
        assert eff["vision_fallback_endpoint_host"] == "api.siliconflow.cn"

        # 2) 运行含视觉触发的任务 -> 文本走 BYOK、视觉回落 CATALOG (MIXED)，且审计含 vision_route_source=CATALOG
        t_mixed = client.post(
            "/api/v1/tasks",
            headers=_headers(op_tok),
            data={"instruction": "查询回执", "profile_id": "builtin_range"},
        )
        assert t_mixed.status_code == 201, t_mixed.text
        tid_mixed = t_mixed.json()["task"]["task_id"]
        ctx = app.state.backend_ctx
        ledger_mixed = ctx.state_store.get_task_cost_ledger(tid_mixed)
        assert ledger_mixed is not None
        assert ledger_mixed.model_source == "MIXED"
        assert "CATALOG" in json.loads(ledger_mixed.vision_route_sources_json)

        step_entries = [
            e for e in ctx.chain_store.list_entries(task_id=tid_mixed)
            if e.event_kind == AuditEventKind.ACTION_EXECUTED
        ]
        assert step_entries
        vis_payload = json.loads(step_entries[-1].payload_json)
        assert vis_payload["used_vision"] is True
        assert vis_payload["vision_route_source"] == "CATALOG"
        assert byok_key not in step_entries[-1].payload_json

        # 3) 双源防泄漏专项（无 credential_id）：LLM Prompt 中出现租户 BYOK Key 明文必须被 SecretLeakBlockedError 阻断
        with pytest.raises(SecretLeakBlockedError):
            gw.chat(
                [{"role": "user", "content": f"prompt contains {byok_key}"}],
                tenant_llm_context=TenantLLMContext(
                    tenant_id="t_vis",
                    enabled=True,
                    model_source="BYOK",
                    custom_base_url="https://byok.example.com/v1",
                    text_model="tenant-text-only",
                    api_key=byok_key,
                ),
            )

        # 4) 开启 require_byok_vision 但缺 vision_model -> PUT 直接返回 422 VISION_BYOK_REQUIRED
        r_422 = client.put(
            "/api/v1/tenant/model-config",
            headers=_headers(adm_tok),
            json={
                "model_source": "BYOK",
                "custom_base_url": "https://byok.example.com/v1",
                "text_model": "tenant-text-only",
                "require_byok_vision": True,
            },
        )
        assert r_422.status_code == 422
        assert r_422.json()["error_code"] == "VISION_BYOK_REQUIRED"

        # 5) 补齐 vision_model + require_byok_vision=True -> 成功，且触发 SECURITY_ALERT
        r_full = client.put(
            "/api/v1/tenant/model-config",
            headers=_headers(adm_tok),
            json={
                "model_source": "BYOK",
                "custom_base_url": "https://byok.example.com/v1",
                "text_model": "tenant-text-only",
                "vision_model": "tenant-vlm-pro",
                "require_byok_vision": True,
                "tenant_price_in_per_1k": "0.0100",
                "tenant_price_out_per_1k": "0.0200",
            },
        )
        assert r_full.status_code == 200
        assert r_full.json()["effective"]["vision_route_source"] == "BYOK"
        assert r_full.json()["effective"]["byok_vision_ready"] is True

        # 运行任务：视觉走 BYOK、平台成本 0.0000、租户成本 MEASURED (SELF_REPORTED)
        t_byok = client.post(
            "/api/v1/tasks",
            headers=_headers(op_tok),
            data={"instruction": "完整BYOK视觉任务", "profile_id": "builtin_range"},
        )
        assert t_byok.status_code == 201
        tid_byok = t_byok.json()["task"]["task_id"]
        ledger_byok = ctx.state_store.get_task_cost_ledger(tid_byok)
        assert ledger_byok is not None
        assert ledger_byok.model_source == "BYOK"
        assert ledger_byok.tenant_cost_status == "MEASURED"
        assert ledger_byok.tenant_cost_rmb is not None
        assert Decimal(ledger_byok.tenant_cost_rmb) > Decimal("0.0000")
        assert json.loads(ledger_byok.vision_route_sources_json) == ["BYOK"]

        # 若绕过 API 直接在存储层破坏视觉路由并保留 require_byok_vision=True -> 任务预检也 fail-closed VISION_BYOK_REQUIRED
        ctx.auth_store.upsert_tenant_model_config(
            tenant_id="t_vis",
            enabled=True,
            model_source="BYOK",
            custom_base_url="https://byok.example.com/v1",
            text_model="tenant-text-only",
            vision_model=None,
            require_byok_vision=True,
            api_key_action="keep",
        )
        t_block = client.post(
            "/api/v1/tasks",
            headers=_headers(op_tok),
            data={"instruction": "缺BYOK视觉应被阻断", "profile_id": "builtin_range"},
        )
        assert t_block.status_code == 422
        assert t_block.json()["error_code"] == "VISION_BYOK_REQUIRED"

        # 确认 orchestrator 首步视觉循环同样 fail-closed（直接调 orchestrator.run_task）
        async def _check_first_step() -> Any:
            sess = _StubSession("t_direct", "builtin_range")
            return await ctx.orchestrator.run_task(
                sess,  # type: ignore[arg-type]
                instruction="直接调用编排器触发视觉",
                tenant_llm_context=TenantLLMContext(
                    tenant_id="t_vis",
                    enabled=False,
                    require_byok_vision=True,
                ),
            )

        res_direct = asyncio.run(_check_first_step())
        assert res_direct.status == "FAILED"
        assert "VISION_BYOK_REQUIRED" in res_direct.error_message

        # 校验审计链无篡改且含 VISION_BYOK_REQUIRED_SET
        aud_tl = client.get("/api/v1/audit/timeline", headers=_headers(aud_tok), params={"limit": 50})
        assert aud_tl.status_code == 200
        assert aud_tl.json()["chain_verification"]["valid"] is True
        assert any(
            "VISION_BYOK_REQUIRED_SET" in e.payload_json
            for e in ctx.chain_store.list_entries(task_id="model_config:t_vis")
            if e.event_kind == AuditEventKind.SECURITY_ALERT
        )


def test_06_cost_two_columns_three_states_global_lock_and_concurrent_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_offline_dns(monkeypatch)
    def _transport(route: RouteSelection, messages: list[dict[str, Any]], _t: float | None, _to: float) -> dict[str, Any]:
        last_user = str(messages[-1].get("content") or "")
        if "任务上下文" in last_user:
            return {
                "content": json.dumps({"decision": "COMPLETE", "thought": "ok", "reason": "ok"}),
                "prompt_tokens": 1000,
                "vision_tokens": 0,
                "completion_tokens": 500,
            }
        if "instruction" in last_user:
            return {
                "content": json.dumps({
                    "status": "READY",
                    "objective_summary": "plan",
                    "missing_info_questions": [],
                    "amount_columns": [],
                    "quantity_columns": [],
                    "planned_steps": [{"step_no": 1, "goal": "step", "expected_phase": "BUSINESS", "target_field_keys": []}],
                    "expected_fields": [],
                }),
                "prompt_tokens": 1000,
                "vision_tokens": 0,
                "completion_tokens": 500,
            }
        return {
            "content": json.dumps({"decision": "COMPLETE", "thought": "ok", "reason": "ok"}),
            "prompt_tokens": 1000,
            "vision_tokens": 0,
            "completion_tokens": 500,
        }

    # 1) STRICT_INNER_MODEL_ONLY=1 全局压制 demo / 外网 custom_base_url
    locked_cfg = _make_settings(tmp_path, STRICT_INNER_MODEL_ONLY="1")
    locked_gw = LLMGateway(settings=locked_cfg)
    locked_route = locked_gw.resolve_route(
        "text",
        tenant_llm_context=TenantLLMContext(
            tenant_id="t_lock",
            enabled=True,
            preferred_channel_env="demo",
            model_source="BYOK",
            custom_base_url="https://api.external-byok.com/v1",
            text_model="external-only",
            api_key="sk-ext-12345678",
        ),
    )
    assert locked_route.env_name == "prod"
    assert locked_route.model_source == "CATALOG"
    assert locked_route.route_source == "GLOBAL_LOCK"
    # 且不回退破坏未开启全局锁时的隔离
    with pytest.raises(VisionByokRequiredError):
        locked_gw.resolve_route(
            "vision",
            tenant_llm_context=TenantLLMContext(
                tenant_id="t_lock",
                enabled=True,
                require_byok_vision=True,
                model_source="BYOK",
                custom_base_url="https://api.external-byok.com/v1",
                vision_model="ext-vl",
                api_key="sk-ext-12345678",
            ),
        )

    # 1b) STRICT_INNER_MODEL_ONLY=1 时 PUT 外部 custom_base_url 返回 HTTP 400
    strict_app, _, _ = _build_test_app(tmp_path / "strict_lock", settings=locked_cfg)
    u_strict = _seed_users(strict_app, "t_strict")
    with TestClient(strict_app) as strict_client:
        strict_adm = _login(strict_client, "t_strict", *u_strict["SCRIPT_ADMIN"])
        r_lock_put = strict_client.put(
            "/api/v1/tenant/model-config",
            headers=_headers(strict_adm),
            json={
                "model_source": "BYOK",
                "custom_base_url": "https://public-ext.example.com/v1",
                "text_model": "ext-model",
                "api_key": "sk-ext-12345678",
            },
        )
        assert r_lock_put.status_code == 400, r_lock_put.text

    # 2) 三态成本 + 并发双租户隔离 + 配额封顶
    app, gw, _ = _build_test_app(tmp_path / "main", transport=_transport)
    u_a = _seed_users(app, "ta", prefix="a_")
    u_b = _seed_users(app, "tb", prefix="b_")
    ctx = app.state.backend_ctx

    with TestClient(app) as client:
        adm_a = _login(client, "ta", *u_a["SCRIPT_ADMIN"])
        op_a = _login(client, "ta", *u_a["OPERATOR"])
        aud_a = _login(client, "ta", *u_a["AUDITOR"])
        op_b = _login(client, "tb", *u_b["OPERATOR"])
        aud_b = _login(client, "tb", *u_b["AUDITOR"])

        # 配额超请求硬上限 (10000) 必须 422
        over_ceil = client.put(
            "/api/v1/tenant/model-config",
            headers=_headers(adm_a),
            json={"default_tier": "fast", "default_max_steps": 10001},
        )
        assert over_ceil.status_code == 422

        # 租户 A: 第1天任务无单价 BYOK -> UNMETERED (platform=0.0000, tenant=null)
        r_put1 = client.put(
            "/api/v1/tenant/model-config",
            headers=_headers(adm_a),
            json={
                "model_source": "BYOK",
                "custom_base_url": "https://byok-a.example.com/v1",
                "text_model": "byok-a-model",
                "api_key": "sk-tenant-a-key-1111",
                "default_tier": "fast",
                "default_max_steps": 12,
            },
        )
        assert r_put1.status_code == 200, r_put1.text
        r_unmetered = client.post(
            "/api/v1/tasks",
            headers=_headers(op_a),
            data={"instruction": "BYOK无单价", "profile_id": "builtin_range"},
        )
        assert r_unmetered.status_code == 201
        tid_unmetered = r_unmetered.json()["task"]["task_id"]
        assert r_unmetered.json()["task"]["total_cost_rmb"] == "0.0000"

        # 租户 A: 第2天任务有单价 BYOK -> MEASURED
        r_put2 = client.put(
            "/api/v1/tenant/model-config",
            headers=_headers(adm_a),
            json={
                "model_source": "BYOK",
                "custom_base_url": "https://byok-a.example.com/v1",
                "text_model": "byok-a-model",
                "tenant_price_in_per_1k": "0.0020",
                "tenant_price_out_per_1k": "0.0040",
            },
        )
        assert r_put2.status_code == 200, r_put2.text
        r_measured = client.post(
            "/api/v1/tasks",
            headers=_headers(op_a),
            data={"instruction": "BYOK有单价", "profile_id": "builtin_range"},
        )
        assert r_measured.status_code == 201
        tid_measured = r_measured.json()["task"]["task_id"]
        assert r_measured.json()["task"]["total_cost_rmb"] == "0.0000"

        # 把 unmetered/tenant_b 固定到 day_unmetered (12:00Z)，measured 调到昨天，历史无 ledger 任务插到前天，避免跨 13:00Z 时间窗口偏移
        day_unmetered = datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0)
        day_measured = day_unmetered - timedelta(days=1)
        day_unknown = day_unmetered - timedelta(days=2)
        ctx.state_store.create_task(
            task_id="legacy-no-ledger-1",
            tenant_id="ta",
            initiator_id="a_op",
            initiator_role="OPERATOR",
            profile_id="builtin_range",
            credential_id=None,
            tier="balanced",
            instruction="W12旧任务无ledger",
            now=day_unknown,
        )
        ctx.state_store.update_task(
            "legacy-no-ledger-1",
            status="COMPLETED",
            total_cost_rmb=Decimal("0.0500"),
            now=day_unknown,
        )

        # 租户 B 未配自定义模型 -> 回落平台默认目录计算 platform_cost_rmb > 0
        r_b = client.post(
            "/api/v1/tasks",
            headers=_headers(op_b),
            data={"instruction": "租户B默认回落", "profile_id": "builtin_range"},
        )
        assert r_b.status_code == 201
        tid_b = r_b.json()["task"]["task_id"]
        assert Decimal(r_b.json()["task"]["total_cost_rmb"]) > Decimal("0.0000")

        with ctx.state_store._session_factory() as db:
            from backend.state_store import BackendTaskModel

            for tid_pin, dt_pin in (
                (tid_unmetered, day_unmetered),
                (tid_measured, day_measured),
                (tid_b, day_unmetered),
            ):
                row_pin = db.get(BackendTaskModel, tid_pin)
                assert row_pin is not None
                row_pin.created_at_iso = dt_pin.isoformat()
            db.commit()

        # 查租户 A summary & cost-series（包含 UNMETERED=1, UNKNOWN=1, MEASURED 点有 SELF_REPORTED）
        win_from = (day_unknown - timedelta(hours=1)).isoformat()
        win_to = (day_unmetered + timedelta(hours=1)).isoformat()
        sum_a = client.get(
            "/api/v1/analytics/summary",
            headers=_headers(aud_a),
            params={"from": win_from, "to": win_to, "scope": "all"},
        ).json()
        assert sum_a["platform_cost_rmb"] == "0.0500"
        assert sum_a["tenant_cost_rmb"] is None
        assert sum_a["tenant_cost_status"] == "UNKNOWN"
        assert sum_a["tenant_cost_unmetered_count"] == 1
        assert sum_a["tenant_cost_unknown_count"] == 1
        assert sum_a["tenant_cost_source"] is None
        assert sum_a["tenant_cost_measured_rmb"] == "0.0080"
        assert sum_a["tenant_cost_measured_count"] == 1

        ser_a = client.get(
            "/api/v1/analytics/cost-series",
            headers=_headers(aud_a),
            params={"from": win_from, "to": win_to, "scope": "all"},
        ).json()["points"]
        by_day = {p["bucket_start"][:10]: p for p in ser_a}
        p_unk = by_day[day_unknown.strftime("%Y-%m-%d")]
        p_mea = by_day[day_measured.strftime("%Y-%m-%d")]
        p_unm = by_day[day_unmetered.strftime("%Y-%m-%d")]
        _assert_cost_point_shape(
            p_unk,
            bucket_start=p_unk["bucket_start"],
            task_count=1,
            cost_rmb="0.0500",
            tenant_cost_rmb=None,
            tenant_cost_status="UNKNOWN",
            tenant_cost_unmetered_count=0,
            tenant_cost_unknown_count=1,
            tenant_cost_source=None,
            tenant_cost_measured_rmb=None,
            tenant_cost_measured_count=0,
        )
        _assert_cost_point_shape(
            p_mea,
            bucket_start=p_mea["bucket_start"],
            task_count=1,
            cost_rmb="0.0000",
            tenant_cost_rmb="0.0080",
            tenant_cost_status="MEASURED",
            tenant_cost_unmetered_count=0,
            tenant_cost_unknown_count=0,
            tenant_cost_source="SELF_REPORTED",
            tenant_cost_measured_rmb="0.0080",
            tenant_cost_measured_count=1,
        )
        _assert_cost_point_shape(
            p_unm,
            bucket_start=p_unm["bucket_start"],
            task_count=1,
            cost_rmb="0.0000",
            tenant_cost_rmb=None,
            tenant_cost_status="UNMETERED",
            tenant_cost_unmetered_count=1,
            tenant_cost_unknown_count=0,
            tenant_cost_source=None,
            tenant_cost_measured_rmb=None,
            tenant_cost_measured_count=0,
        )

        # 仅查询 MEASURED 窗口 -> 汇总为 MEASURED + SELF_REPORTED
        sum_a_mea = client.get(
            "/api/v1/analytics/summary",
            headers=_headers(aud_a),
            params={
                "from": (day_measured - timedelta(hours=1)).isoformat(),
                "to": (day_measured + timedelta(hours=1)).isoformat(),
                "scope": "all",
            },
        ).json()
        assert sum_a_mea["platform_cost_rmb"] == "0.0000"
        assert sum_a_mea["tenant_cost_rmb"] == "0.0080"
        assert sum_a_mea["tenant_cost_status"] == "MEASURED"
        assert sum_a_mea["tenant_cost_source"] == "SELF_REPORTED"
        assert sum_a_mea["tenant_cost_measured_rmb"] == "0.0080"
        assert sum_a_mea["tenant_cost_measured_count"] == 1

        # 租户 B summary 仅看到自己的平台成本，完全与租户 A 隔离
        sum_b = client.get(
            "/api/v1/analytics/summary",
            headers=_headers(aud_b),
            params={"from": win_from, "to": win_to, "scope": "all"},
        ).json()
        assert Decimal(sum_b["platform_cost_rmb"]) > Decimal("0.0000")
        assert sum_b["tenant_cost_rmb"] is None
        assert sum_b["tenant_cost_unmetered_count"] == 0
        assert sum_b["tenant_cost_unknown_count"] == 0
        assert ctx.state_store.get_task_cost_ledger(tid_unmetered).tenant_cost_status == "UNMETERED"  # type: ignore[union-attr]
        assert ctx.state_store.get_task_cost_ledger(tid_measured).tenant_cost_status == "MEASURED"  # type: ignore[union-attr]
