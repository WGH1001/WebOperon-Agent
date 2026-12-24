# -*- coding: utf-8 -*-
"""W33 · 版本单一事实源、绑定目录挂载、运维脚本与离线发版对齐验收测试。"""
from __future__ import annotations

import json
from pathlib import Path
import re
import secrets

from fastapi.testclient import TestClient
import pytest
import yaml

from backend.app import create_backend_app
from backend.version import APP_VERSION
from core.settings import AppSettings


REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_settings(tmp_path: Path) -> AppSettings:
    data_dir = tmp_path / "data"
    return AppSettings(
        backend_db_path=str(data_dir / "backend.db"),
        audit_db_path=str(data_dir / "audit.db"),
        vault_db_path=str(data_dir / "vault.db"),
        scripts_db_path=str(data_dir / "scripts.db"),
        audit_frames_dir=str(data_dir / "audit_frames"),
        upload_dir=str(data_dir / "uploads"),
        distilled_scripts_dir=str(data_dir / "distilled_scripts"),
    )


def test_w33_01_version_single_source_and_health_endpoint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """backend/version.py 与 frontend/package.json、compose、install.sh、/health、/openapi.json 版本一致。"""
    assert APP_VERSION == "1.1.0"

    pkg = json.loads((REPO_ROOT / "frontend" / "package.json").read_text(encoding="utf-8"))
    assert pkg["version"] == APP_VERSION

    lock = json.loads((REPO_ROOT / "frontend" / "package-lock.json").read_text(encoding="utf-8"))
    assert lock["version"] == APP_VERSION
    assert lock["packages"][""]["version"] == APP_VERSION

    # Compose 固定镜像 tag，严禁 :latest，严禁 .env 变量覆盖版本 tag
    for compose_name in ("docker-compose.yml", "docker-compose.prod.yml"):
        raw = (REPO_ROOT / compose_name).read_text(encoding="utf-8")
        assert ":latest" not in raw, compose_name
        data = yaml.safe_load(raw)
        for svc in ("browser-farm", "app", "nginx"):
            image = data["services"][svc]["image"]
            assert "${" not in image, f"{compose_name} {svc} image must not use env var: {image}"
            assert image == f"weboperon-{svc}:{APP_VERSION}", f"{compose_name} {svc}: {image}"

    # install.sh 引用 APP_VERSION，不硬编码旧卡号 W31
    install_text = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
    m = re.search(r'^APP_VERSION="([^"]+)"$', install_text, flags=re.MULTILINE)
    assert m is not None
    assert m.group(1) == APP_VERSION
    assert "W31" not in install_text
    assert 'V${APP_VERSION}' in install_text

    # FastAPI OpenAPI 与 GET /health 运行时版本一致（运行期随机密钥，零硬编码）
    monkeypatch.setenv("VAULT_MASTER_KEY", secrets.token_hex(32))
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_hex(32))
    monkeypatch.setenv("APPROVAL_HMAC_SECRET", secrets.token_hex(32))
    app = create_backend_app(settings=_make_settings(tmp_path))
    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["database"] == "ok"
        assert body["db_dialect"] == "sqlite"
        assert body["version"] == APP_VERSION

        openapi = client.get("/openapi.json").json()
        assert openapi["info"]["version"] == APP_VERSION


def test_w33_02_compose_bind_mounts_and_no_named_volumes() -> None:
    """双 Compose 固定 name: weboperon，彻底移除命名卷并改用 ./data/* 与 ./config:ro 绑定挂载。"""
    for compose_name in ("docker-compose.yml", "docker-compose.prod.yml"):
        raw = (REPO_ROOT / compose_name).read_text(encoding="utf-8")
        assert "weboperon_pgdata" not in raw, compose_name
        data = yaml.safe_load(raw)
        assert data.get("name") == "weboperon", compose_name
        assert "volumes" not in data, f"{compose_name} must not declare top-level named volumes"

        services = data["services"]
        pg_vols = services["postgres"]["volumes"]
        assert "./data/pgdata:/var/lib/postgresql/data" in pg_vols, compose_name

        redis_vols = services["redis"]["volumes"]
        assert "./data/redis-data:/data" in redis_vols, compose_name

        app_vols = services["app"]["volumes"]
        assert "./data/app-data:/app/data" in app_vols, compose_name
        assert "./config:/app/config:ro" in app_vols, compose_name
        assert "./data:/app/data" not in app_vols, compose_name


def test_w33_03_install_sh_permissions_and_health_version_check() -> None:
    """install.sh 仅对 data/app-data 执行 chown 10001，绝不对 data/pgdata 执行 chown 10001，并在第 5 步校验 version。"""
    install_raw = (REPO_ROOT / "install.sh").read_bytes()
    assert b"\r" not in install_raw
    install_text = install_raw.decode("utf-8")

    assert (
        "mkdir -p data/pgdata data/redis-data data/app-data/audit_frames data/app-data/uploads data/app-data/distilled_scripts"
        in install_text
    )

    # 逐行检查所有 chown 命令：不得对 data 或 data/pgdata 执行 chown 10001
    chown_lines = [
        ln.strip()
        for ln in install_text.splitlines()
        if ln.strip() and not ln.strip().startswith("#") and "chown" in ln
    ]
    assert len(chown_lines) == 1, f"unexpected chown commands: {chown_lines}"
    assert "10001:10001 data/app-data" in chown_lines[0]
    assert "pgdata" not in chown_lines[0]

    # 第 5 步解析并输出 /health 中的 version
    assert "HEALTH_BODY=" in install_text
    assert "HEALTH_VER=" in install_text
    assert "/health 探针通过：version=" in install_text


def test_w33_04_ctl_sh_and_offline_bundle_scripts_and_manual() -> None:
    """ctl.sh 优先探测 prod compose 并支持 recreate；打包脚本动态解析版本并包含 config/ 与 ctl.sh；手册齐备。"""
    ctl_raw = (REPO_ROOT / "deploy" / "ctl.sh").read_bytes()
    assert b"\r" not in ctl_raw
    ctl_text = ctl_raw.decode("utf-8")

    for cmd in ("status)", "logs)", "restart)", "recreate)", "up)", "down)", "backup)", "health)"):
        assert cmd in ctl_text
    assert 'compose up -d --force-recreate --no-build "${2:-app}"' in ctl_text
    assert 'if [ -f docker-compose.prod.yml ]; then' in ctl_text
    assert 'COMPOSE_FILE="docker-compose.prod.yml"' in ctl_text
    assert 'COMPOSE_FILE="docker-compose.yml"' in ctl_text
    assert 'if [ -f "${SCRIPT_DIR}/docker-compose.prod.yml" ]' in ctl_text

    expected_configs = (
        "config/domain_allowlist.yaml",
        "config/models.yaml",
        "config/safety_policy.yaml",
        "config/tier_budgets.yaml",
    )
    for rel in (
        "deploy/scripts/build_offline_bundle.sh",
        "deploy/scripts/build_offline_bundle.ps1",
    ):
        raw = (REPO_ROOT / rel).read_bytes()
        assert b"\r" not in raw, rel
        text = raw.decode("utf-8")
        # 必须从 backend/version.py 动态解析，不硬编码 :1.0.0
        assert "backend/version.py" in text or "backend\\version.py" in text, rel
        assert "APP_VERSION" in text, rel
        assert ":1.0.0" not in text, f"{rel} must not hardcode :1.0.0"
        for item in (
            "weboperon-app.tar",
            "weboperon-browser-farm.tar",
            "weboperon-infra.tar",
            "docker-compose.prod.yml",
            "deploy/nginx/nginx.conf",
            "deploy/.env.docker.example",
            "install.sh",
            "ctl.sh",
            "SHA256SUMS",
            "weboperon-deploy-",
            ".tar.gz",
            *expected_configs,
        ):
            assert item in text, f"{rel} missing {item}"

    # 运维手册涵盖四大 SOP
    manual_path = REPO_ROOT / "docs" / "新服务器部署手册_内网Debian12.md"
    assert manual_path.is_file()
    manual_raw = manual_path.read_bytes()
    assert b"\r" not in manual_raw
    manual = manual_raw.decode("utf-8")
    for keyword in (
        "全新部署",
        "cp -a",
        "weboperon_pgdata",
        "./data/pgdata",
        "./data/app-data",
        "chown -R 10001:10001",
        "3 分钟快速回退",
        "./ctl.sh recreate",
    ):
        assert keyword in manual, f"manual missing {keyword}"

    # AGENTS.md 包含发版纪律
    agents_text = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
    for keyword in (
        "版本号迭代与发版打包纪律",
        "backend/version.py",
        ":latest",
        ".env",
    ):
        assert keyword in agents_text, f"AGENTS.md missing {keyword}"
