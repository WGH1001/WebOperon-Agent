# -*- coding: utf-8 -*-
"""W03 · 异步容器化浏览器农场（Playwright Pool）与网络层域名白名单物理拦截器。"""
from __future__ import annotations

import asyncio
from contextlib import suppress
import os
from pathlib import Path
import re
import secrets
import time
from typing import Any, Callable, Protocol

from core.domain_allowlist import CheckContext, DomainAllowlistGuard, DomainNotAllowedError
from core.settings import AppSettings

_IGNORED_SCHEMES = ("about:", "data:", "blob:")


class BrowserPoolExhaustedError(TimeoutError):
    """浏览器池达到 max_sessions 并发上限且等待超时后触发。"""


class BrowserSessionClosedError(RuntimeError):
    """尝试在已关闭或已被回收的浏览器会话上执行操作时触发。"""


class AsyncPageProtocol(Protocol):
    @property
    def url(self) -> str: ...
    def is_closed(self) -> bool: ...
    async def goto(self, url: str, **kwargs: Any) -> Any: ...
    def locator(self, selector: str) -> Any: ...


class AsyncContextProtocol(Protocol):
    async def close(self) -> None: ...


class BrowserDriverProtocol(Protocol):
    async def start(self) -> None: ...
    async def new_context(
        self, profile_id: str, allowlist_guard: DomainAllowlistGuard
    ) -> tuple[AsyncContextProtocol, AsyncPageProtocol]: ...
    async def close(self) -> None: ...


def resolve_chromium_executable(explicit_path: str = "") -> str | None:
    """定位本地可用 Chromium 可执行文件，兼容 Windows/Linux 离线或缓存环境。"""
    if explicit_path:
        p = Path(explicit_path)
        if p.is_file():
            return str(p)

    roots: list[Path] = []
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        roots.append(Path(local_app) / "ms-playwright")
    roots.append(Path.home() / ".cache" / "ms-playwright")

    candidates: list[tuple[int, Path]] = []
    for root in roots:
        if not root.is_dir():
            continue
        for entry in root.iterdir():
            if not entry.is_dir() or not entry.name.startswith("chromium"):
                continue
            m = re.search(r"(\d+)$", entry.name)
            rev = int(m.group(1)) if m else 0
            for rel in (
                "chrome-win64/chrome.exe",
                "chrome-win/chrome.exe",
                "chrome-headless-shell-win64/chrome-headless-shell.exe",
                "chrome-linux/chrome",
                "chrome-linux64/chrome",
            ):
                exe = entry / rel
                if exe.is_file():
                    candidates.append((rev, exe))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return str(candidates[0][1])


class _PlaywrightDriver:
    """默认真实 Playwright Chromium 驱动（支持本地进程或远程 WS/CDP 农场切换）。"""

    def __init__(self, settings: AppSettings) -> None:
        self._settings = settings
        self._pw: Any = None
        self._browser: Any = None
        self._mode: str = "local"

    async def start(self) -> None:
        from playwright.async_api import async_playwright

        self._pw = await async_playwright().start()
        ws = self._settings.browser_ws_endpoint.strip()
        if ws:
            self._mode = "remote_ws"
            if ws.startswith("http://") or ws.startswith("https://") or "/devtools/browser/" in ws:
                self._browser = await self._pw.chromium.connect_over_cdp(ws)
            else:
                self._browser = await self._pw.chromium.connect(ws)
            return

        self._mode = "local"
        launch_kwargs: dict[str, Any] = {
            "headless": self._settings.browser_headless,
            "args": ["--no-sandbox", "--disable-dev-shm-usage"],
        }
        default_exe = Path(self._pw.chromium.executable_path)
        if not default_exe.is_file():
            fallback = resolve_chromium_executable(self._settings.browser_executable_path)
            if fallback:
                launch_kwargs["executable_path"] = fallback
        elif self._settings.browser_executable_path:
            custom = resolve_chromium_executable(self._settings.browser_executable_path)
            if custom:
                launch_kwargs["executable_path"] = custom

        self._browser = await self._pw.chromium.launch(**launch_kwargs)

    async def new_context(
        self, profile_id: str, allowlist_guard: DomainAllowlistGuard
    ) -> tuple[AsyncContextProtocol, AsyncPageProtocol]:
        if self._browser is None:
            raise RuntimeError("Playwright browser not started")

        context = await self._browser.new_context(
            viewport={"width": 1280, "height": 800},
            locale="zh-CN",
            timezone_id="Asia/Shanghai",
            accept_downloads=True,
        )

        async def _guard_route(route: Any) -> None:
            req = route.request
            req_url: str = req.url
            if req_url.startswith(_IGNORED_SCHEMES):
                await route.continue_()
                return
            ctx: CheckContext = "navigation" if req.is_navigation_request() else "api_call"
            try:
                allowlist_guard.assert_allowed(req_url, profile_id=profile_id, context=ctx)
            except DomainNotAllowedError:
                await route.abort("blockedbyclient")
                return
            await route.continue_()

        await context.route("**/*", _guard_route)
        page = await context.new_page()
        return context, page

    async def close(self) -> None:
        if self._browser is not None:
            with suppress(Exception):
                await self._browser.close()
            self._browser = None
        if self._pw is not None:
            with suppress(Exception):
                await self._pw.stop()
            self._pw = None


class BrowserSession:
    """绑定任务 ID、白名单 Profile 与生命周期时间戳的受控隔离会话。"""

    def __init__(
        self,
        *,
        session_id: str,
        task_id: str,
        profile_id: str,
        context: AsyncContextProtocol,
        page: AsyncPageProtocol,
        allowlist_guard: DomainAllowlistGuard,
        clock: Callable[[], float],
    ) -> None:
        self.session_id = session_id
        self.task_id = task_id
        self.profile_id = profile_id
        self.context = context
        self.page = page
        self.allowlist_guard = allowlist_guard
        self._clock = clock
        now = clock()
        self.created_at = now
        self.last_used_at = now
        self.closed = False

    @property
    def current_url(self) -> str:
        return str(self.page.url)

    def touch(self) -> None:
        self.last_used_at = self._clock()

    def is_alive(self) -> bool:
        if self.closed:
            return False
        try:
            return not bool(self.page.is_closed())
        except Exception:
            return False

    async def goto(
        self,
        url: str,
        *,
        wait_until: str = "domcontentloaded",
        timeout_ms: int = 15000,
    ) -> Any:
        if not self.is_alive():
            raise BrowserSessionClosedError(f"BrowserSession {self.session_id!r} is closed")
        self.allowlist_guard.assert_allowed(url, profile_id=self.profile_id, context="navigation")
        resp = await self.page.goto(url, wait_until=wait_until, timeout=timeout_ms)
        self.touch()
        return resp


class AsyncBrowserPool:
    """异步隔离 Playwright 实例池：并发席位限流 + 网络层白名单物理拦截 + 空闲/僵尸回收。"""

    def __init__(
        self,
        settings: AppSettings,
        allowlist_guard: DomainAllowlistGuard,
        *,
        driver_factory: Callable[[AppSettings], BrowserDriverProtocol] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.settings = settings
        self.allowlist_guard = allowlist_guard
        self._driver_factory = driver_factory or _PlaywrightDriver
        self._clock = clock or time.monotonic
        self._guard_resolver: Callable[[str, str], DomainAllowlistGuard] | None = None
        self._driver: BrowserDriverProtocol | None = None
        self._sem = asyncio.Semaphore(settings.browser_pool_max_sessions)
        self._sessions: dict[str, BrowserSession] = {}
        self._reaped_total = 0
        self._reaper_task: asyncio.Task[None] | None = None
        self._started = False
        self._closing = False

    async def start(self) -> "AsyncBrowserPool":
        if self._started:
            return self
        self._closing = False
        self._driver = self._driver_factory(self.settings)
        await self._driver.start()
        self._started = True
        self._reaper_task = asyncio.create_task(self._reap_loop(), name="browser-pool-reaper")
        return self

    def set_guard_resolver(
        self,
        resolver: Callable[[str, str], DomainAllowlistGuard] | None,
    ) -> None:
        """W16：按 (task_id, profile_id) 解析会话白名单 guard；不改变 acquire 两参签名。"""
        self._guard_resolver = resolver

    async def _reap_loop(self) -> None:
        while not self._closing:
            await asyncio.sleep(self.settings.browser_reap_interval_sec)
            if self._closing:
                break
            await self.reap_stale_sessions()

    async def acquire(
        self,
        task_id: str,
        profile_id: str,
        *,
        timeout_sec: float = 10.0,
    ) -> BrowserSession:
        if not self._started or self._driver is None:
            await self.start()
        # W16：内置模板走全局 guard，租户模板走 TaskManager 注入的会话快照 guard。
        effective_guard = (
            self._guard_resolver(task_id, profile_id)
            if self._guard_resolver is not None
            else self.allowlist_guard
        )
        # 先验证 profile 合法性，未授权 Profile 不占用池席位（miss 一律 fail-closed）
        effective_guard.get_profile(profile_id)

        if len(self._sessions) >= self.settings.browser_pool_max_sessions:
            await self.reap_stale_sessions()

        try:
            await asyncio.wait_for(self._sem.acquire(), timeout=timeout_sec)
        except asyncio.TimeoutError:
            raise BrowserPoolExhaustedError(
                f"Browser pool exhausted (max_sessions={self.settings.browser_pool_max_sessions})"
            ) from None

        try:
            assert self._driver is not None
            context, page = await self._driver.new_context(profile_id, effective_guard)
            sid = f"bs_{secrets.token_hex(6)}"
            sess = BrowserSession(
                session_id=sid,
                task_id=task_id,
                profile_id=profile_id,
                context=context,
                page=page,
                allowlist_guard=effective_guard,
                clock=self._clock,
            )
            self._sessions[sid] = sess
            return sess
        except Exception:
            self._sem.release()
            raise

    async def release(self, session_id: str) -> None:
        sess = self._sessions.pop(session_id, None)
        if sess is None:
            return
        sess.closed = True
        try:
            with suppress(Exception):
                await sess.context.close()
        finally:
            self._sem.release()

    async def reap_stale_sessions(self, now: float | None = None) -> list[str]:
        cur = self._clock() if now is None else now
        stale_ids: list[str] = []
        for sid, sess in list(self._sessions.items()):
            idle_sec = cur - sess.last_used_at
            age_sec = cur - sess.created_at
            if (
                not sess.is_alive()
                or idle_sec >= self.settings.browser_session_idle_ttl_sec
                or age_sec >= self.settings.browser_session_max_age_sec
            ):
                stale_ids.append(sid)

        for sid in stale_ids:
            await self.release(sid)
            self._reaped_total += 1
        return stale_ids

    async def close(self) -> None:
        self._closing = True
        if self._reaper_task is not None:
            self._reaper_task.cancel()
            with suppress(asyncio.CancelledError):
                await self._reaper_task
            self._reaper_task = None

        for sid in list(self._sessions.keys()):
            await self.release(sid)

        if self._driver is not None:
            await self._driver.close()
            self._driver = None
        self._started = False

    def pool_status(self) -> dict[str, Any]:
        active = len(self._sessions)
        max_s = self.settings.browser_pool_max_sessions
        mode = "remote_ws" if self.settings.browser_ws_endpoint.strip() else "local"
        return {
            "started": self._started,
            "mode": mode,
            "max_sessions": max_s,
            "active_sessions": active,
            "available_slots": max(0, max_s - active),
            "reaped_total": self._reaped_total,
            "idle_ttl_sec": self.settings.browser_session_idle_ttl_sec,
            "max_age_sec": self.settings.browser_session_max_age_sec,
            "reap_interval_sec": self.settings.browser_reap_interval_sec,
            "sessions": [
                {
                    "session_id": s.session_id,
                    "task_id": s.task_id,
                    "profile_id": s.profile_id,
                    "alive": s.is_alive(),
                }
                for s in self._sessions.values()
            ],
        }

    async def __aenter__(self) -> "AsyncBrowserPool":
        return await self.start()

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self.close()
