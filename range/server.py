# -*- coding: utf-8 -*-
"""W02 · 内置高仿真靶场可编程本地 HTTP 服务器（支持测试动态随机端口与独立 CLI 启动）。"""
from __future__ import annotations

import argparse
import socket
import threading
import time
from typing import Any

import httpx
import uvicorn

from range.mock_portal import RangeStateStore, create_range_app


class _ThreadedUvicornServer(uvicorn.Server):
    """在后台线程运行 Uvicorn，屏蔽非主线程的 signal handler 注册。"""

    def install_signal_handlers(self) -> None:
        return None


class RangeServer:
    """可编程上下文管理器形式启动与停止内置高仿真靶场服务。"""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        require_captcha: bool = True,
        state: RangeStateStore | None = None,
    ) -> None:
        self.host = host
        self.requested_port = port
        self.require_captcha = require_captcha
        self.state = state or RangeStateStore()
        self.app = create_range_app(state=self.state, require_captcha=require_captcha)
        self._sock: socket.socket | None = None
        self._server: _ThreadedUvicornServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def base_url(self) -> str:
        if not self.port:
            raise RuntimeError("RangeServer has not been started yet")
        return f"http://{self.host}:{self.port}"

    def start(self, startup_timeout_sec: float = 5.0) -> "RangeServer":
        if self._thread is not None and self._thread.is_alive():
            return self

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.requested_port))
        sock.listen(64)
        self._sock = sock
        self.port = int(sock.getsockname()[1])

        cfg = uvicorn.Config(
            self.app,
            host=self.host,
            port=self.port,
            log_level="warning",
            access_log=False,
        )
        server = _ThreadedUvicornServer(cfg)
        self._server = server

        def _run() -> None:
            server.run(sockets=[sock])

        thread = threading.Thread(target=_run, name=f"range-server-{self.port}", daemon=True)
        self._thread = thread
        thread.start()

        deadline = time.monotonic() + startup_timeout_sec
        health_url = f"{self.base_url}/health"
        while time.monotonic() < deadline:
            try:
                resp = httpx.get(health_url, timeout=0.5)
                if resp.status_code == 200:
                    return self
            except httpx.HTTPError:
                pass
            time.sleep(0.05)

        self.stop()
        raise TimeoutError(f"RangeServer failed health check within {startup_timeout_sec}s at {health_url}")

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None
        self._server = None
        self._thread = None

    def __enter__(self) -> "RangeServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run WebOperon built-in mock range portal")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18900)
    parser.add_argument("--no-captcha", action="store_true")
    args = parser.parse_args()

    app = create_range_app(require_captcha=not args.no_captcha)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
