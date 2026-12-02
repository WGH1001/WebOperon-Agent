# -*- coding: utf-8 -*-
"""W20 · 上传上限提升至 200MB 与全链路口径统一边界验收测试。"""
from __future__ import annotations

import asyncio
from pathlib import Path
import zipfile

from fastapi import HTTPException
import pytest
import yaml

from backend.app import _read_bounded_upload_bytes, _save_uploaded_task_files
from backend.batch_manager import BatchValidationError
from core import attachment_parser
from core.attachment_parser import AttachmentParseError, AttachmentParser
from core.settings import AppSettings


class _StreamedUploadFile:
    """运行期分块流式 UploadFile 替身（零大体积磁盘/Git 夹具）。"""

    def __init__(self, filename: str, total_size: int) -> None:
        self.filename = filename
        self._remaining = total_size
        self._chunk = b"A" * 65536

    async def read(self, size: int = -1) -> bytes:
        if self._remaining <= 0:
            return b""
        step = self._remaining if size < 0 else min(size, self._remaining)
        self._remaining -= step
        if step == len(self._chunk):
            return self._chunk
        if step < len(self._chunk):
            return self._chunk[:step]
        return b"A" * step


def test_w20_01_settings_and_parser_defaults_unified_to_200mb_400mb(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MAX_UPLOAD_FILE_MB", raising=False)
    settings = AppSettings.from_env({})
    assert settings.max_upload_file_mb == 200
    assert attachment_parser.MAX_ATTACHMENT_BYTES == 200 * 1024 * 1024
    assert attachment_parser.MAX_ZIP_UNCOMPRESSED_BYTES == 400 * 1024 * 1024
    assert attachment_parser._effective_max_attachment_bytes() == 209_715_200
    assert attachment_parser._effective_max_zip_uncompressed_bytes() == 419_430_400


def test_w20_02_task_and_batch_upload_boundaries_160_200_and_200_plus_1(tmp_path: Path) -> None:
    upload_dir = tmp_path / "task_uploads"
    exact_160mb = 160 * 1024 * 1024
    exact_200mb = 200 * 1024 * 1024
    over_200mb = exact_200mb + 1

    # 1) 160MB & 200MB 精确临界通过
    saved = asyncio.run(
        _save_uploaded_task_files(
            [
                _StreamedUploadFile("tender_160.pdf", exact_160mb),
                _StreamedUploadFile("bid_200.docx", exact_200mb),
            ],
            upload_root=upload_dir,
            max_upload_file_mb=200,
        )
    )
    assert len(saved) == 2
    assert saved[0].stat().st_size == exact_160mb
    assert saved[1].stat().st_size == exact_200mb
    for f in saved:
        f.unlink(missing_ok=True)

    # 2) 200MB + 1B 超限 413 拒绝并清理残片文件
    over_dir = tmp_path / "task_uploads_over"
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(
            _save_uploaded_task_files(
                [_StreamedUploadFile("too_big.pdf", over_200mb)],
                upload_root=over_dir,
                max_upload_file_mb=200,
            )
        )
    assert exc_info.value.status_code == 413
    assert "200MB" in str(exc_info.value.detail)
    assert list(over_dir.iterdir()) == []

    # 3) 批量流式读取在 200MB + 1B 立即抛 413 BATCH_FILE_TOO_LARGE
    with pytest.raises(BatchValidationError) as batch_exc:
        asyncio.run(
            _read_bounded_upload_bytes(
                _StreamedUploadFile("batch_over.xlsx", over_200mb),
                filename="batch_over.xlsx",
                max_upload_file_mb=200,
            )
        )
    assert batch_exc.value.status_code == 413
    assert batch_exc.value.error_code == "BATCH_FILE_TOO_LARGE"
    assert "200MB" in batch_exc.value.detail


def test_w20_03_attachment_parser_160mb_pass_over_200mb_fail_and_400mb_zip_bomb(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MAX_UPLOAD_FILE_MB", raising=False)
    parser = AttachmentParser()

    # 1) 160MB 临界通过（运行期稀疏文件，测试结束清理）
    p_160 = tmp_path / "large_160mb.txt"
    size_160 = 160 * 1024 * 1024
    with p_160.open("wb") as fh:
        fh.seek(size_160 - 1)
        fh.write(b"\n")
    summary = parser.parse_file(p_160)
    assert summary.size_bytes == size_160
    p_160.unlink(missing_ok=True)

    # 2) 200MB + 1B 直接在读体前拒绝（stat 即拦截）
    p_over = tmp_path / "over_200mb.txt"
    with p_over.open("wb") as fh:
        fh.seek(200 * 1024 * 1024)
        fh.write(b"x")
    with pytest.raises(AttachmentParseError, match="超过限制"):
        parser.parse_file(p_over)
    p_over.unlink(missing_ok=True)

    # 3) 402MB 解压炸弹超过 400MB 阈值必须拦截
    bomb_p = tmp_path / "bomb_over_400mb.xlsx"
    chunk_mb = b"Z" * (1024 * 1024)
    with zipfile.ZipFile(bomb_p, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        with zf.open("xl/sharedStrings.xml", "w") as out:
            for _ in range(402):
                out.write(chunk_mb)
    with pytest.raises(AttachmentParseError, match="Zip Bomb"):
        parser.parse_file(bomb_p)


def test_w20_04_deploy_and_env_templates_match_200_410_and_rule() -> None:
    repo_root = Path(__file__).resolve().parent.parent

    # 1) Env templates declare 200 / 410 and NGINX >= MAX + 5
    for env_path in (".env.example", "deploy/.env.docker.dev.example", "deploy/.env.docker.example"):
        kv: dict[str, int] = {}
        for line in (repo_root / env_path).read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            k, v = stripped.split("=", 1)
            if k in ("MAX_UPLOAD_FILE_MB", "NGINX_CLIENT_MAX_BODY_MB"):
                kv[k] = int(v.strip())
        assert kv == {"MAX_UPLOAD_FILE_MB": 200, "NGINX_CLIENT_MAX_BODY_MB": 410}, env_path
        assert kv["NGINX_CLIENT_MAX_BODY_MB"] >= kv["MAX_UPLOAD_FILE_MB"] + 5

    # 2) Compose files default to 200 / 410
    for compose_name in ("docker-compose.yml", "docker-compose.prod.yml"):
        data = yaml.safe_load((repo_root / compose_name).read_text(encoding="utf-8"))
        app_env = data["services"]["app"]["environment"]
        assert app_env["MAX_UPLOAD_FILE_MB"] == "${MAX_UPLOAD_FILE_MB:-200}"
        nginx_env = data["services"]["nginx"]["environment"]
        assert "NGINX_CLIENT_MAX_BODY_MB=${NGINX_CLIENT_MAX_BODY_MB:-410}" in nginx_env

    # 3) install_offline.sh & nginx.conf
    install_text = (repo_root / "deploy" / "scripts" / "install_offline.sh").read_text(encoding="utf-8")
    assert 'MAX_UPLOAD_FILE_MB="${MAX_UPLOAD_FILE_MB:-200}"' in install_text
    assert 'NGINX_CLIENT_MAX_BODY_MB="${NGINX_CLIENT_MAX_BODY_MB:-410}"' in install_text
    assert "MAX_UPLOAD_FILE_MB + 5" in install_text

    nginx_conf = (repo_root / "deploy" / "nginx" / "nginx.conf").read_text(encoding="utf-8")
    assert "client_max_body_size ${NGINX_CLIENT_MAX_BODY_MB}m;" in nginx_conf
