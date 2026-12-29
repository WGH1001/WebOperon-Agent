# -*- coding: utf-8 -*-
"""W03 · 异步容器化浏览器农场（Playwright Pool）与网络层域名白名单物理拦截器。"""
from __future__ import annotations

import asyncio
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import inspect
import json
import logging
import os
from pathlib import Path
import re
import secrets
import threading
import time
from typing import Any, Callable, Protocol

from core.domain_allowlist import CheckContext, DomainAllowlistGuard, DomainNotAllowedError
from core.privacy_sanitizer import sanitize_text
from core.settings import AppSettings


@dataclass(frozen=True)
class DownloadedFileRecord:
    """W34 · 浏览器下载捕获并受控落盘的单文件元数据。"""

    file_id: str
    filename: str
    rel_path: str
    size_bytes: int
    sha256: str
    source_url: str
    captured_at_iso: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_id": self.file_id,
            "filename": self.filename,
            "rel_path": self.rel_path,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "source_url": self.source_url,
            "captured_at_iso": self.captured_at_iso,
        }

_IGNORED_SCHEMES = ("about:", "data:", "blob:")
_LOGGER = logging.getLogger(__name__)
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._\u4e00-\u9fff-]+$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_INVALID_FILENAME_CHARS_RE = re.compile(r'[<>:"|?*\x00-\x1f]')
_MANIFEST_LOCKS_GUARD = threading.Lock()
_MANIFEST_LOCKS: dict[str, threading.Lock] = {}


def _get_manifest_lock(resolved_dir: str) -> threading.Lock:
    with _MANIFEST_LOCKS_GUARD:
        lock = _MANIFEST_LOCKS.get(resolved_dir)
        if lock is None:
            lock = threading.Lock()
            _MANIFEST_LOCKS[resolved_dir] = lock
        return lock


def resolve_downloads_root(settings: AppSettings) -> Path:
    """W34 · 由 upload_dir 推导受控下载根目录（容器内即 /app/data/downloads）。"""
    upload_path = Path(settings.upload_dir)
    base_dir = upload_path.parent if str(upload_path.parent) not in ("", ".") else Path("data")
    return base_dir / "downloads"


def _validate_path_id(raw: str, *, label: str) -> str:
    clean = str(raw or "").strip()
    if not clean or ".." in clean or not _SAFE_ID_RE.match(clean):
        raise ValueError(f"非法 {label}: {raw!r}")
    return clean


def validate_download_subdir(raw: str) -> str:
    """W34 · 校验用户指定的下载保存子目录（仅允许安全相对路径段，严禁穿越与绝对路径）。"""
    clean = str(raw or "").strip()
    if not clean:
        return ""
    if len(clean) > 128:
        raise ValueError("download_subdir 长度不能超过 128 字符")
    if "\x00" in clean or "\\" in clean or ":" in clean:
        raise ValueError("download_subdir 禁止包含空字符、反斜杠或盘符/冒号")
    if clean.startswith("/") or clean.endswith("/") or "//" in clean:
        raise ValueError("download_subdir 必须为相对路径且禁止空路径段或首尾斜杠")
    parts = clean.split("/")
    if len(parts) > 6:
        raise ValueError("download_subdir 目录层级不能超过 6 层")
    for seg in parts:
        if (
            not seg
            or seg in (".", "..")
            or seg.startswith(".")
            or seg.endswith(".")
            or not _SAFE_SEGMENT_RE.match(seg)
        ):
            raise ValueError(f"download_subdir 包含非法路径段: {seg!r}")
    return "/".join(parts)


def ensure_no_symlink_escape(base_dir: Path, candidate: Path) -> Path:
    """校验 candidate 及中间每一级路径均无符号链接且严格位于 base_dir 内。"""
    base_resolved = base_dir.resolve()
    raw_base = Path(os.path.abspath(str(base_dir)))
    raw_cand = Path(os.path.abspath(str(candidate)))
    if not raw_cand.is_relative_to(raw_base):
        raise ValueError("下载路径超出授权根目录")
    cur = raw_base
    if cur.is_symlink():
        raise ValueError("下载根目录不允许为符号链接")
    rel_parts = raw_cand.relative_to(raw_base).parts
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"下载路径不允许经过符号链接: {part!r}")
    resolved = candidate.resolve()
    if not resolved.is_relative_to(base_resolved):
        raise ValueError("下载路径解析后逃逸授权根目录")
    return resolved


def resolve_task_download_dir(
    downloads_root: Path,
    *,
    tenant_id: str,
    task_id: str,
    download_subdir: str = "",
) -> tuple[Path, str]:
    """返回 (宿主机/容器绝对 Path, 相对 data_dir 的 POSIX 描述字符串 downloads/<tenant>/<leaf>)。"""
    clean_tenant = _validate_path_id(tenant_id, label="tenant_id")
    clean_task = _validate_path_id(task_id, label="task_id")
    clean_sub = validate_download_subdir(download_subdir)
    leaf = clean_sub if clean_sub else clean_task

    raw_root = Path(os.path.abspath(str(downloads_root)))
    tenant_raw = raw_root / clean_tenant
    target_raw = tenant_raw / leaf
    ensure_no_symlink_escape(raw_root, tenant_raw)
    resolved_target = ensure_no_symlink_escape(tenant_raw, target_raw)
    if resolved_target == tenant_raw.resolve():
        raise ValueError("下载目录不能直接指向租户根目录")
    return resolved_target, f"downloads/{clean_tenant}/{leaf}"


def sanitize_download_filename(raw_name: str) -> str:
    """清理浏览器 suggested_filename，剥离路径与非法字符，保留安全扩展名。"""
    text = str(raw_name or "")
    pieces = [p for p in re.split(r"[\\/]", text) if p]
    base = pieces[-1] if pieces else "download.bin"
    base = _INVALID_FILENAME_CHARS_RE.sub("_", base).strip().strip(".")
    if not base or base in (".", ".."):
        return "download.bin"
    if len(base) > 180:
        p = Path(base)
        suffix = p.suffix[:24]
        stem = p.stem[: max(1, 180 - len(suffix))]
        base = f"{stem}{suffix}"
    return base


def _pick_unique_download_path(target_dir: Path, filename: str) -> tuple[Path, str]:
    candidate = target_dir / filename
    if not candidate.exists():
        return candidate, filename
    p = Path(filename)
    stem = p.stem or "download"
    suffix = p.suffix
    idx = 1
    while True:
        alt_name = f"{stem}_{idx}{suffix}"
        alt_path = target_dir / alt_name
        if not alt_path.exists():
            return alt_path, alt_name
        idx += 1


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _update_download_manifest_atomic(
    download_dir: Path,
    *,
    tenant_id: str,
    task_id: str,
    download_dir_rel: str,
    record: DownloadedFileRecord,
) -> None:
    lock = _get_manifest_lock(str(download_dir.resolve()))
    manifest_path = download_dir / "manifest.json"
    with lock:
        existing_files: list[dict[str, Any]] = []
        if manifest_path.is_file() and not manifest_path.is_symlink():
            with suppress(Exception):
                loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and isinstance(loaded.get("files"), list):
                    existing_files = [
                        item for item in loaded["files"] if isinstance(item, dict) and item.get("file_id") != record.file_id
                    ]
        existing_files.append(record.to_dict())
        payload = {
            "tenant_id": tenant_id,
            "task_id": task_id,
            "download_dir": download_dir_rel,
            "updated_at_iso": datetime.now(UTC).isoformat(),
            "files": existing_files,
        }
        tmp_path = download_dir / f".manifest.{secrets.token_hex(6)}.tmp"
        try:
            tmp_path.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            os.replace(tmp_path, manifest_path)
        finally:
            if tmp_path.exists():
                with suppress(OSError):
                    tmp_path.unlink()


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
        self._reconnect_lock = asyncio.Lock()

    def _is_browser_connected(self) -> bool:
        if self._browser is None:
            return False
        is_conn = getattr(self._browser, "is_connected", None)
        if callable(is_conn):
            try:
                return bool(is_conn())
            except Exception:
                return False
        return True

    async def _ensure_connected(self) -> None:
        if self._is_browser_connected():
            return
        async with self._reconnect_lock:
            if self._is_browser_connected():
                return
            if self._browser is not None or self._pw is not None:
                _LOGGER.warning("Playwright browser disconnected; rebuilding driver connection")
                await self.close()
            await self.start()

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
        await self._ensure_connected()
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

        try:
            await context.route("**/*", _guard_route)
            page = await context.new_page()
            return context, page
        except BaseException:
            with suppress(Exception):
                await asyncio.wait_for(context.close(), timeout=5.0)
            raise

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
        self.downloads_root: Path | None = None
        self.download_dir: Path | None = None
        self.download_dir_rel: str = ""
        self.tenant_id: str = ""
        self.download_subdir: str = ""
        self.on_download_captured: Callable[[DownloadedFileRecord], Any] | None = None
        self.downloaded_files: list[DownloadedFileRecord] = []
        self._active_download_tasks: set[asyncio.Task[None]] = set()
        self._attached_page_ids: set[int] = set()
        self._page_download_handlers: list[tuple[Any, Any]] = []
        self._context_page_handler: Any = None
        self._download_lock = asyncio.Lock()

    @property
    def has_active_downloads(self) -> bool:
        return any(not t.done() for t in self._active_download_tasks)

    def configure_downloads(
        self,
        *,
        downloads_root: Path,
        tenant_id: str,
        download_subdir: str = "",
        on_download_captured: Callable[[DownloadedFileRecord], Any] | None = None,
    ) -> Path:
        """W34 · 绑定受控下载落盘目录，并向主页面/所有弹窗页面挂接 download 监听器。"""
        target_dir, rel_dir = resolve_task_download_dir(
            downloads_root,
            tenant_id=tenant_id,
            task_id=self.task_id,
            download_subdir=download_subdir,
        )
        self.downloads_root = Path(os.path.abspath(str(downloads_root)))
        self.tenant_id = str(tenant_id).strip()
        self.download_subdir = validate_download_subdir(download_subdir)
        self.download_dir = target_dir
        self.download_dir_rel = rel_dir
        self.on_download_captured = on_download_captured
        self.attach_download_listeners()
        return target_dir

    def _attach_page_download_listener(self, page: Any) -> None:
        if page is None:
            return
        on_fn = getattr(page, "on", None)
        if not callable(on_fn):
            return
        pid = id(page)
        if pid in self._attached_page_ids:
            return

        def _on_download(download: Any) -> None:
            if self.closed or self.download_dir is None:
                return
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                return
            task = loop.create_task(self._handle_download(download))
            self._active_download_tasks.add(task)
            task.add_done_callback(self._active_download_tasks.discard)

        try:
            on_fn("download", _on_download)
            self._attached_page_ids.add(pid)
            self._page_download_handlers.append((page, _on_download))
        except Exception as exc:
            _LOGGER.warning("Failed to attach download listener on session %s: %s", self.session_id, exc)

    def attach_download_listeners(self) -> None:
        """幂等挂接主页面、现有弹窗页面及后续 context.on('page') 新弹窗的下载监听。"""
        self._attach_page_download_listener(self.page)
        ctx_pages = getattr(self.context, "pages", None)
        if isinstance(ctx_pages, (list, tuple)):
            for existing_page in ctx_pages:
                self._attach_page_download_listener(existing_page)
        ctx_on = getattr(self.context, "on", None)
        if callable(ctx_on) and self._context_page_handler is None:
            def _on_new_page(popup_page: Any) -> None:
                self._attach_page_download_listener(popup_page)

            try:
                ctx_on("page", _on_new_page)
                self._context_page_handler = _on_new_page
            except Exception as exc:
                _LOGGER.warning("Failed to attach context page listener on session %s: %s", self.session_id, exc)

    def detach_download_listeners(self) -> None:
        """会话关闭时清理事件监听器与残留异步下载任务。"""
        ctx_rm = getattr(self.context, "remove_listener", None)
        if callable(ctx_rm) and self._context_page_handler is not None:
            with suppress(Exception):
                ctx_rm("page", self._context_page_handler)
        self._context_page_handler = None
        for page, handler in list(self._page_download_handlers):
            page_rm = getattr(page, "remove_listener", None)
            if callable(page_rm):
                with suppress(Exception):
                    page_rm("download", handler)
        self._page_download_handlers.clear()
        self._attached_page_ids.clear()
        for task in list(self._active_download_tasks):
            if not task.done():
                task.cancel()
        self._active_download_tasks.clear()

    async def _handle_download(self, download: Any) -> None:
        if self.download_dir is None or self.downloads_root is None:
            return
        raw_url = str(getattr(download, "url", "") or "").strip()
        if raw_url.startswith(("http://", "https://")):
            try:
                self.allowlist_guard.assert_allowed(
                    raw_url,
                    profile_id=self.profile_id,
                    context="api_call",
                )
            except DomainNotAllowedError as exc:
                _LOGGER.warning("Blocked download from disallowed domain on session %s: %s", self.session_id, exc)
                cancel_fn = getattr(download, "cancel", None)
                if callable(cancel_fn):
                    with suppress(Exception):
                        await cancel_fn()
                return

        suggested = str(getattr(download, "suggested_filename", "") or "download.bin")
        safe_name = sanitize_download_filename(suggested)
        safe_url, _ = sanitize_text(raw_url[:500], forbidden_secrets=()) if raw_url else ("", [])

        rec: DownloadedFileRecord | None = None
        async with self._download_lock:
            tenant_root = self.downloads_root / self.tenant_id
            ensure_no_symlink_escape(self.downloads_root, tenant_root)
            target_dir = ensure_no_symlink_escape(tenant_root, self.download_dir)
            target_dir.mkdir(parents=True, exist_ok=True)
            ensure_no_symlink_escape(tenant_root, target_dir)

            target_path, final_name = _pick_unique_download_path(target_dir, safe_name)
            ensure_no_symlink_escape(target_dir, target_path)
            try:
                await download.save_as(str(target_path))
                size_bytes = target_path.stat().st_size
                sha256_hex = _sha256_file(target_path)
            except Exception as exc:
                _LOGGER.warning("Failed to save download %s on session %s: %s", safe_name, self.session_id, exc)
                if target_path.exists():
                    with suppress(OSError):
                        target_path.unlink()
                return

            leaf = self.download_subdir if self.download_subdir else self.task_id
            rec = DownloadedFileRecord(
                file_id=f"dl_{secrets.token_hex(6)}",
                filename=final_name,
                rel_path=f"{self.tenant_id}/{leaf}/{final_name}",
                size_bytes=size_bytes,
                sha256=sha256_hex,
                source_url=safe_url,
                captured_at_iso=datetime.now(UTC).isoformat(),
            )
            self.downloaded_files.append(rec)
            _update_download_manifest_atomic(
                target_dir,
                tenant_id=self.tenant_id,
                task_id=self.task_id,
                download_dir_rel=self.download_dir_rel,
                record=rec,
            )

        if rec is not None and self.on_download_captured is not None:
            try:
                res = self.on_download_captured(rec)
                if inspect.isawaitable(res):
                    await res
            except Exception as exc:
                _LOGGER.warning("on_download_captured callback failed on session %s: %s", self.session_id, exc)

    async def wait_for_downloads(
        self,
        *,
        timeout_sec: float = 10.0,
        grace_sec: float = 0.0,
    ) -> list[DownloadedFileRecord]:
        """短暂等待下载事件触发并等待进行中的下载任务落盘收口。"""
        if grace_sec > 0.0 and not self.has_active_downloads:
            grace_deadline = time.monotonic() + grace_sec
            while not self.has_active_downloads:
                remaining = grace_deadline - time.monotonic()
                if remaining <= 0:
                    break
                await asyncio.sleep(min(0.05, remaining))

        deadline = time.monotonic() + max(0.1, float(timeout_sec))
        while self._active_download_tasks:
            pending = [t for t in list(self._active_download_tasks) if not t.done()]
            if not pending:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            await asyncio.wait(pending, timeout=remaining)
            await asyncio.sleep(0)
        return list(self.downloaded_files)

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
        except BaseException:
            self._sem.release()
            raise

    async def release(self, session_id: str) -> None:
        sess = self._sessions.pop(session_id, None)
        if sess is None:
            return
        sess.closed = True
        with suppress(Exception):
            sess.detach_download_listeners()
        try:
            try:
                await asyncio.wait_for(sess.context.close(), timeout=5.0)
            except asyncio.TimeoutError:
                _LOGGER.warning("Closing browser session %s timed out after 5s", session_id)
            except Exception:
                pass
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
