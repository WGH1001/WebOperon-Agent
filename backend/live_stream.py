# -*- coding: utf-8 -*-
"""W08 · WebSocket 实时三视图画布脱敏直播与“只透传、不计算”人工接管控制通道。"""
from __future__ import annotations

import asyncio
import base64
from contextlib import suppress
from dataclasses import dataclass, field
import json
import logging
import re
import threading
from typing import Any, Callable, Sequence
import uuid

from fastapi import WebSocket, WebSocketDisconnect

from backend.models import AuthenticatedUser, LiveViewMode, WSIncomingMessage
from backend.state_store import AuditPersistenceError, BackendStateStore, TenantAuditGateway
from core.audit_frame_store import AuditFrameStore
from core.audit_models import AuditEventKind
from core.axtree_extractor import AXTreeExtractor
from core.browser_pool import BrowserSession
from core.privacy_sanitizer import sanitize_text
from core.som_vision import SoMVisionRenderer

_LOGGER = logging.getLogger(__name__)
_PHONE_MASK_RE = re.compile(r"(?<!\d)(1[3-9]\d)(\d{4})(\d{4})(?!\d)")


@dataclass
class _LiveClientSession:
    connection_id: str
    websocket: WebSocket
    user: AuthenticatedUser
    client_ip: str
    view_mode: LiveViewMode = "clean"
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    frame_queue: asyncio.Queue[dict[str, Any]] = field(default_factory=lambda: asyncio.Queue(maxsize=1))
    dirty_event: asyncio.Event = field(default_factory=asyncio.Event)
    loop: asyncio.AbstractEventLoop | None = None


class LiveStreamHub:
    """管理 WebSocket 直播连接：出站前强脱敏（含 clean/som/axtree）与接管纯透传物理门禁。"""

    def __init__(
        self,
        *,
        frame_store: AuditFrameStore,
        state_store: BackendStateStore,
        audit_gateway: TenantAuditGateway,
        som_renderer: SoMVisionRenderer | None = None,
        axtree_extractor: AXTreeExtractor | None = None,
        stream_interval_ms: int = 500,
        get_task_lock_fn: Callable[[str], asyncio.Lock] | None = None,
        get_forbidden_secrets_fn: Callable[[str], Sequence[str]] | None = None,
    ) -> None:
        self.frame_store = frame_store
        self.state_store = state_store
        self.audit_gateway = audit_gateway
        self.som_renderer = som_renderer or SoMVisionRenderer()
        self.axtree_extractor = axtree_extractor or AXTreeExtractor()
        self.stream_interval_sec = max(0.2, min(5.0, stream_interval_ms / 1000.0))
        self.sensitive_detect_timeout_sec: float = 1.5
        self._get_task_lock_fn = get_task_lock_fn
        self._get_forbidden_secrets_fn = get_forbidden_secrets_fn
        self._fallback_task_locks: dict[str, asyncio.Lock] = {}
        self._lock = threading.Lock()
        self._clients_by_task: dict[str, dict[str, _LiveClientSession]] = {}

    def _get_task_lock(self, task_id: str) -> asyncio.Lock:
        if self._get_task_lock_fn is not None:
            return self._get_task_lock_fn(task_id)
        with self._lock:
            lk = self._fallback_task_locks.get(task_id)
            if lk is None:
                lk = asyncio.Lock()
                self._fallback_task_locks[task_id] = lk
            return lk

    def register_client(
        self,
        *,
        task_id: str,
        websocket: WebSocket,
        user: AuthenticatedUser,
        client_ip: str,
        view_mode: LiveViewMode = "clean",
    ) -> _LiveClientSession:
        conn_id = f"ws_{uuid.uuid4().hex[:12]}"
        running_loop: asyncio.AbstractEventLoop | None = None
        with suppress(RuntimeError):
            running_loop = asyncio.get_running_loop()
        client = _LiveClientSession(
            connection_id=conn_id,
            websocket=websocket,
            user=user,
            client_ip=client_ip,
            view_mode=view_mode,
            loop=running_loop,
        )
        with self._lock:
            self._clients_by_task.setdefault(task_id, {})[conn_id] = client
        return client

    def notify_frame_dirty(self, task_id: str) -> None:
        """事件驱动即时唤醒正在监听该任务的推帧协程。"""
        clean_tid = str(task_id or "").strip()
        if not clean_tid:
            return
        with self._lock:
            clients = list(self._clients_by_task.get(clean_tid, {}).values())
        for cli in clients:
            if cli.loop is not None and not cli.loop.is_closed():
                with suppress(Exception):
                    cli.loop.call_soon_threadsafe(cli.dirty_event.set)
            else:
                cli.dirty_event.set()

    def unregister_client(self, task_id: str, connection_id: str) -> None:
        with self._lock:
            group = self._clients_by_task.get(task_id)
            if group is not None:
                group.pop(connection_id, None)
                if not group:
                    self._clients_by_task.pop(task_id, None)

    async def broadcast_session_released(self, task_id: str, *, reason: str) -> None:
        """挂起超时释放槽位时主动通知并断开全部活跃 WS 连接。"""
        with self._lock:
            clients = list(self._clients_by_task.get(task_id, {}).values())

        for cli in clients:
            with suppress(Exception):
                async with cli.send_lock:
                    await cli.websocket.send_json({"type": "session_released", "task_id": task_id, "reason": reason})
                    await cli.websocket.close(code=4001)
            self.unregister_client(task_id, cli.connection_id)

    async def build_view_payload(
        self,
        *,
        session: BrowserSession,
        task_id: str,
        view_mode: LiveViewMode,
    ) -> dict[str, Any] | None:
        """实时截取页面视口，先经 AuditFrameStore 遮罩敏感区后再按 clean/som/axtree 渲染出站。"""
        if not session.is_alive():
            return {"type": "frame_unavailable", "task_id": task_id, "view_mode": view_mode}

        snap = None
        if view_mode in ("som", "axtree"):
            snap = await self.axtree_extractor.extract(session.page)
            page_url = snap.url
            dom_hash = snap.dom_hash
        else:
            page_url = str(getattr(session, "current_url", "") or getattr(session.page, "url", "") or "")
            dom_hash = ""

        try:
            raw_png = await session.page.screenshot(
                type="png",
                full_page=False,
                timeout=3000,
                animations="disabled",
            )
        except TypeError:
            raw_png = await session.page.screenshot(type="png", full_page=False)

        try:
            boxes = await asyncio.wait_for(
                self.frame_store.detect_sensitive_boxes(session.page),
                timeout=self.sensitive_detect_timeout_sec,
            )
        except Exception as exc:
            _LOGGER.warning("LiveStreamHub sensitive box detection failed on task %s: %s", task_id, exc)
            return None

        redacted_jpeg, w, h, applied = self.frame_store.mask_and_compress(
            raw_png,
            boxes,
            image_format="jpeg",
            quality=75,
        )

        if view_mode == "axtree":
            assert snap is not None
            raw_ax = snap.compact_text or ""
            forbidden = self._get_forbidden_secrets_fn(task_id) if self._get_forbidden_secrets_fn else ()
            for sec in sorted((s for s in forbidden if s), key=len, reverse=True):
                raw_ax = raw_ax.replace(sec, "***[VAULT_MASKED]***")
            sanitized_ax, _ = sanitize_text(raw_ax, forbidden_secrets=())
            sanitized_ax = _PHONE_MASK_RE.sub(r"\1****\3", sanitized_ax)
            return {
                "type": "live_frame",
                "task_id": task_id,
                "view_mode": "axtree",
                "url": page_url,
                "dom_hash": dom_hash,
                "width": w,
                "height": h,
                "masked_regions_count": len(applied),
                "axtree_compact": sanitized_ax,
                "image_mime": "image/jpeg",
                "image_base64": base64.b64encode(redacted_jpeg).decode("ascii"),
            }

        if view_mode == "som":
            assert snap is not None
            frame = self.som_renderer.render_full(redacted_jpeg, snap)
            out_bytes = frame.som_png_bytes
            mime = "image/png"
        else:
            out_bytes = redacted_jpeg
            mime = "image/jpeg"

        return {
            "type": "live_frame",
            "task_id": task_id,
            "view_mode": view_mode,
            "url": page_url,
            "dom_hash": dom_hash,
            "width": w,
            "height": h,
            "masked_regions_count": len(applied),
            "image_mime": mime,
            "image_base64": base64.b64encode(out_bytes).decode("ascii"),
        }

    def _reject_control(
        self,
        *,
        tenant_id: str,
        task_id: str,
        user: AuthenticatedUser,
        connection_id: str,
        client_ip: str,
        reason: str,
        detail: str,
        target_url: str = "",
    ) -> dict[str, Any]:
        try:
            self.audit_gateway.append_tenant_event(
                tenant_id=tenant_id,
                task_id=task_id,
                actor_role=user.role,
                actor_id=user.user_id,
                event_kind=AuditEventKind.SECURITY_ALERT,
                target_url=target_url,
                payload={
                    "reason": "WS_CONTROL_REJECTED",
                    "sub_reason": reason,
                    "detail": detail,
                    "connection_id": connection_id,
                    "client_ip": client_ip,
                },
            )
        except Exception as exc:
            _LOGGER.error("WS control rejection audit write failed on task %s: %s", task_id, exc)
            raise AuditPersistenceError(f"WS 控制拒收安全告警入链失败: {exc}") from exc
        return {"type": "control_rejected", "reason": reason, "detail": detail}

    async def process_incoming_text(
        self,
        *,
        raw_text: str,
        client: _LiveClientSession,
        task_id: str,
        session: BrowserSession | None,
    ) -> dict[str, Any]:
        """解析并执行 WS 控制命令：非 WAITING_HUMAN_TAKEOVER 或越权/非法自动参数全量硬拒绝入链。"""
        task = self.state_store.get_task_for_tenant(task_id, tenant_id=client.user.tenant_id)
        target_url = session.current_url if session and session.is_alive() else ""

        try:
            raw_obj = json.loads(raw_text)
        except Exception:
            return self._reject_control(
                tenant_id=task.tenant_id,
                task_id=task_id,
                user=client.user,
                connection_id=client.connection_id,
                client_ip=client.client_ip,
                reason="INVALID_JSON",
                detail="WebSocket 控制消息必须为合法 JSON",
                target_url=target_url,
            )

        try:
            msg = WSIncomingMessage.model_validate(raw_obj)
        except Exception as exc:
            return self._reject_control(
                tenant_id=task.tenant_id,
                task_id=task_id,
                user=client.user,
                connection_id=client.connection_id,
                client_ip=client.client_ip,
                reason="FORBIDDEN_CONTROL_PAYLOAD",
                detail=str(exc),
                target_url=target_url,
            )

        if msg.type == "ping":
            return {"type": "pong"}

        if msg.type == "set_view_mode":
            assert msg.view_mode is not None
            client.view_mode = msg.view_mode
            if session is not None and session.is_alive():
                try:
                    payload = await self.build_view_payload(
                        session=session,
                        task_id=task_id,
                        view_mode=client.view_mode,
                    )
                except Exception as exc:
                    _LOGGER.warning("LiveStreamHub set_view_mode frame build degraded on task %s: %s", task_id, exc)
                    payload = None
                if payload is not None:
                    return payload
            return {"type": "view_mode_updated", "view_mode": client.view_mode}

        # 其余均为 human_input：在任务级异步锁内重查状态并强制先写链再注入浏览器
        async with self._get_task_lock(task_id):
            task = self.state_store.get_task_for_tenant(task_id, tenant_id=client.user.tenant_id)
            target_url = session.current_url if session and session.is_alive() else ""

            if client.user.role != "ADMIN" and task.initiator_id != client.user.user_id:
                return self._reject_control(
                    tenant_id=task.tenant_id,
                    task_id=task_id,
                    user=client.user,
                    connection_id=client.connection_id,
                    client_ip=client.client_ip,
                    reason="TAKEOVER_OWNER_MISMATCH",
                    detail=f"角色 {client.user.role} 无权向他人任务发送人工接管控制指令",
                    target_url=target_url,
                )

            if task.status != "WAITING_HUMAN_TAKEOVER":
                return self._reject_control(
                    tenant_id=task.tenant_id,
                    task_id=task_id,
                    user=client.user,
                    connection_id=client.connection_id,
                    client_ip=client.client_ip,
                    reason="TASK_NOT_IN_TAKEOVER_STATE",
                    detail=f"当前任务状态为 {task.status}，非人工接管态严禁注入鼠键输入",
                    target_url=target_url,
                )

            if session is None or not session.is_alive():
                return self._reject_control(
                    tenant_id=task.tenant_id,
                    task_id=task_id,
                    user=client.user,
                    connection_id=client.connection_id,
                    client_ip=client.client_ip,
                    reason="SESSION_UNAVAILABLE",
                    detail="浏览器会话已释放或不可用",
                    target_url=target_url,
                )

            kind = msg.input_kind
            assert kind is not None
            audit_payload: dict[str, Any] = {
                "takeover_stage": "INPUT",
                "actor_id": client.user.user_id,
                "actor_role": client.user.role,
                "connection_id": client.connection_id,
                "client_ip": client.client_ip,
                "input_kind": kind,
            }
            if kind in ("mouse_move", "mouse_down", "mouse_up", "click"):
                audit_payload["x"] = msg.x
                audit_payload["y"] = msg.y
            elif kind == "drag":
                audit_payload["point_count"] = len(msg.points)
            elif kind in ("key_down", "key_up", "type_text"):
                audit_payload["text"] = "[REDACTED_INPUT]"

            forbidden = self._get_forbidden_secrets_fn(task_id) if self._get_forbidden_secrets_fn else ()
            try:
                self.audit_gateway.append_tenant_event(
                    tenant_id=task.tenant_id,
                    task_id=task_id,
                    actor_role=client.user.role,
                    actor_id=client.user.user_id,
                    event_kind=AuditEventKind.HUMAN_TAKEOVER,
                    target_url=session.current_url,
                    payload=audit_payload,
                    forbidden_secrets=forbidden,
                )
            except Exception as exc:
                _LOGGER.error("WS human_input audit write failed on task %s: %s", task_id, exc)
                raise AuditPersistenceError(f"人工接管输入审计落链失败: {exc}") from exc

            vp = getattr(session.page, "viewport_size", None) or {"width": 1280, "height": 800}
            max_w = max(1, int(vp.get("width", 1280)))
            max_h = max(1, int(vp.get("height", 800)))

            def _clamp_x(val: int) -> float:
                return float(max(0, min(max_w - 1, int(val))))

            def _clamp_y(val: int) -> float:
                return float(max(0, min(max_h - 1, int(val))))

            page = session.page
            if kind == "mouse_move":
                assert msg.x is not None and msg.y is not None
                await page.mouse.move(_clamp_x(msg.x), _clamp_y(msg.y))
            elif kind == "mouse_down":
                assert msg.x is not None and msg.y is not None
                await page.mouse.move(_clamp_x(msg.x), _clamp_y(msg.y))
                await page.mouse.down(button=msg.button)
            elif kind == "mouse_up":
                assert msg.x is not None and msg.y is not None
                await page.mouse.move(_clamp_x(msg.x), _clamp_y(msg.y))
                await page.mouse.up(button=msg.button)
            elif kind == "click":
                assert msg.x is not None and msg.y is not None
                await page.mouse.click(_clamp_x(msg.x), _clamp_y(msg.y), button=msg.button)
            elif kind == "drag":
                # 纯透传人类真实轨迹采样点，服务端严禁计算目标偏移或生成轨迹
                first = msg.points[0]
                await page.mouse.move(_clamp_x(first.x), _clamp_y(first.y))
                await page.mouse.down(button=msg.button)
                for pt in msg.points[1:]:
                    if pt.dt_ms > 0:
                        await asyncio.sleep(min(0.1, pt.dt_ms / 1000.0))
                    await page.mouse.move(_clamp_x(pt.x), _clamp_y(pt.y))
                await page.mouse.up(button=msg.button)
            elif kind == "wheel":
                await page.mouse.wheel(float(msg.dx), float(msg.dy))
            elif kind == "key_down":
                await page.keyboard.down(msg.key)
            elif kind == "key_up":
                await page.keyboard.up(msg.key)
            elif kind == "type_text":
                await page.keyboard.type(msg.text)

            session.touch()
            self.notify_frame_dirty(task_id)
            return {"type": "control_ack", "input_kind": kind}

    async def serve_websocket(
        self,
        *,
        websocket: WebSocket,
        task_id: str,
        user: AuthenticatedUser,
        get_session_fn: Callable[[str], BrowserSession | None],
        initial_view_mode: LiveViewMode = "clean",
    ) -> None:
        """运行单条 WebSocket 直播推帧（带背压丢旧帧与事件唤醒）与接管控制双工会话循环。"""
        await websocket.accept()
        client_host = websocket.client.host if websocket.client else "unknown"
        client = self.register_client(
            task_id=task_id,
            websocket=websocket,
            user=user,
            client_ip=client_host,
            view_mode=initial_view_mode,
        )
        client.loop = asyncio.get_running_loop()
        stop_event = asyncio.Event()

        async def _capture_frames() -> None:
            while not stop_event.is_set():
                client.dirty_event.clear()
                sess = get_session_fn(task_id)
                if sess is not None and sess.is_alive():
                    try:
                        frame_msg = await self.build_view_payload(
                            session=sess,
                            task_id=task_id,
                            view_mode=client.view_mode,
                        )
                        if frame_msg is not None:
                            if client.frame_queue.full():
                                with suppress(asyncio.QueueEmpty):
                                    client.frame_queue.get_nowait()
                            with suppress(asyncio.QueueFull):
                                client.frame_queue.put_nowait(frame_msg)
                    except Exception as exc:
                        _LOGGER.warning("LiveStreamHub frame capture skipped on task %s: %s", task_id, exc)
                stop_wait = asyncio.create_task(stop_event.wait())
                dirty_wait = asyncio.create_task(client.dirty_event.wait())
                try:
                    done, pending = await asyncio.wait(
                        {stop_wait, dirty_wait},
                        timeout=self.stream_interval_sec,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for task_item in pending:
                        task_item.cancel()
                        with suppress(asyncio.CancelledError):
                            await task_item
                    if stop_wait in done:
                        break
                except asyncio.CancelledError:
                    for task_item in (stop_wait, dirty_wait):
                        if not task_item.done():
                            task_item.cancel()
                            with suppress(asyncio.CancelledError):
                                await task_item
                    raise

        async def _flush_frames() -> None:
            while not stop_event.is_set():
                try:
                    frame_msg = await asyncio.wait_for(client.frame_queue.get(), timeout=0.5)
                except asyncio.TimeoutError:
                    continue
                try:
                    async with client.send_lock:
                        await asyncio.wait_for(websocket.send_json(frame_msg), timeout=2.0)
                except asyncio.TimeoutError:
                    _LOGGER.warning("LiveStreamHub slow client frame dropped on task %s", task_id)
                except Exception as exc:
                    _LOGGER.warning("LiveStreamHub frame send stopped on task %s: %s", task_id, exc)
                    break

        capture_task = asyncio.create_task(_capture_frames(), name=f"ws-cap-{task_id}-{client.connection_id}")
        flush_task = asyncio.create_task(_flush_frames(), name=f"ws-flush-{task_id}-{client.connection_id}")
        try:
            while True:
                raw_text = await websocket.receive_text()
                sess = get_session_fn(task_id)
                reply = await self.process_incoming_text(
                    raw_text=raw_text,
                    client=client,
                    task_id=task_id,
                    session=sess,
                )
                async with client.send_lock:
                    await websocket.send_json(reply)
        except WebSocketDisconnect:
            pass
        except AuditPersistenceError as exc:
            _LOGGER.error("WebSocket closed due to audit persistence failure on task %s: %s", task_id, exc)
            with suppress(Exception):
                async with client.send_lock:
                    await websocket.send_json(
                        {"type": "control_rejected", "reason": "AUDIT_PERSISTENCE_FAILED", "detail": str(exc)}
                    )
                    await websocket.close(code=4500)
        except Exception as exc:
            _LOGGER.warning("WebSocket loop terminated on task %s: %s", task_id, exc)
        finally:
            stop_event.set()
            capture_task.cancel()
            flush_task.cancel()
            with suppress(asyncio.CancelledError):
                await capture_task
            with suppress(asyncio.CancelledError):
                await flush_task
            self.unregister_client(task_id, client.connection_id)
