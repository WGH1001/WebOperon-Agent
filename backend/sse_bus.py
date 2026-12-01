# -*- coding: utf-8 -*-
"""W08 · 租户隔离 SSE 实时步流总线（有界环形缓冲、Last-Event-ID 断线补发与脱敏过滤）。"""
from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
import json
import re
import threading
from typing import Any, AsyncIterator, Mapping, Sequence

from core.privacy_sanitizer import sanitize_text

_PHONE_MASK_RE = re.compile(r"(?<!\d)(1[3-9]\d)(\d{4})(\d{4})(?!\d)")


def _sanitize_sse_value(value: Any, *, forbidden_secrets: Sequence[str]) -> Any:
    if isinstance(value, Mapping):
        return {
            str(k): _sanitize_sse_value(v, forbidden_secrets=forbidden_secrets)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_sse_value(v, forbidden_secrets=forbidden_secrets) for v in value]
    if isinstance(value, str):
        masked = value
        for sec in sorted((s for s in forbidden_secrets if s), key=len, reverse=True):
            masked = masked.replace(sec, "***[VAULT_MASKED]***")
        cleaned, _ = sanitize_text(masked, forbidden_secrets=())
        return _PHONE_MASK_RE.sub(r"\1****\3", cleaned)
    return value


@dataclass(frozen=True)
class SSEEvent:
    id: int
    task_id: str
    tenant_id: str
    event_type: str
    timestamp_iso: str
    data: dict[str, Any]

    def format_sse_frame(self) -> str:
        frame_data = {"timestamp_iso": self.timestamp_iso, **self.data}
        payload_str = json.dumps(frame_data, ensure_ascii=False, separators=(",", ":"))
        return f"id: {self.id}\nevent: {self.event_type}\ndata: {payload_str}\n\n"


class _TaskStreamRoom:
    def __init__(self, tenant_id: str, *, maxlen: int = 500) -> None:
        self.tenant_id = tenant_id
        self.next_id: int = 1
        self.history: deque[SSEEvent] = deque(maxlen=maxlen)
        self.subscribers: set[asyncio.Queue[SSEEvent]] = set()


class TaskEventBus:
    """多租户隔离的异步 SSE 实时步流事件总线。"""

    def __init__(self, *, history_maxlen: int = 500) -> None:
        self._lock = threading.Lock()
        self._history_maxlen = history_maxlen
        self._rooms: dict[str, _TaskStreamRoom] = {}

    def publish(
        self,
        task_id: str,
        *,
        tenant_id: str,
        event_type: str,
        data: Mapping[str, Any] | None = None,
        forbidden_secrets: Sequence[str] = (),
        now: datetime | None = None,
    ) -> SSEEvent:
        clean_tid = tenant_id.strip()
        if not clean_tid:
            raise ValueError("SSE 事件发布必须绑定非空 tenant_id")

        ts = (now or datetime.now(UTC)).isoformat()
        sanitized_data = _sanitize_sse_value(dict(data or {}), forbidden_secrets=forbidden_secrets)
        sanitized_data["tenant_id"] = clean_tid
        sanitized_data["task_id"] = task_id

        with self._lock:
            room = self._rooms.get(task_id)
            if room is None:
                room = _TaskStreamRoom(tenant_id=clean_tid, maxlen=self._history_maxlen)
                self._rooms[task_id] = room
            elif room.tenant_id != clean_tid:
                raise PermissionError(f"SSE 房间 {task_id!r} 租户不匹配")

            evt = SSEEvent(
                id=room.next_id,
                task_id=task_id,
                tenant_id=clean_tid,
                event_type=event_type,
                timestamp_iso=ts,
                data=sanitized_data,
            )
            room.next_id += 1
            room.history.append(evt)
            subs = list(room.subscribers)

        for q in subs:
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(evt)
            except asyncio.QueueFull:
                pass
        return evt

    def history_since(
        self,
        task_id: str,
        *,
        tenant_id: str,
        last_event_id: int | None = None,
    ) -> list[SSEEvent]:
        with self._lock:
            room = self._rooms.get(task_id)
            if room is None:
                return []
            if room.tenant_id != tenant_id:
                raise PermissionError("跨租户禁止读取 SSE 历史事件")
            if last_event_id is None:
                return list(room.history)
            return [evt for evt in room.history if evt.id > last_event_id]

    async def subscribe_stream(
        self,
        task_id: str,
        *,
        tenant_id: str,
        last_event_id: int | None = None,
        heartbeat_sec: float = 10.0,
        max_events: int | None = None,
    ) -> AsyncIterator[str]:
        """订阅单任务 SSE 流；支持 Last-Event-ID 增量补发并定期发送心跳保活。"""
        with self._lock:
            room = self._rooms.get(task_id)
            if room is None:
                room = _TaskStreamRoom(tenant_id=tenant_id, maxlen=self._history_maxlen)
                self._rooms[task_id] = room
            elif room.tenant_id != tenant_id:
                raise PermissionError("跨租户禁止订阅任务 SSE 流")

            queue: asyncio.Queue[SSEEvent] = asyncio.Queue(maxsize=256)
            room.subscribers.add(queue)
            if last_event_id is None:
                replay = list(room.history)
            else:
                replay = [evt for evt in room.history if evt.id > last_event_id]

        last_sent_id = last_event_id or 0
        emitted_count = 0
        try:
            for evt in replay:
                if evt.id <= last_sent_id:
                    continue
                last_sent_id = evt.id
                emitted_count += 1
                yield evt.format_sse_frame()
                if max_events is not None and emitted_count >= max_events:
                    return

            while True:
                try:
                    evt = await asyncio.wait_for(queue.get(), timeout=heartbeat_sec)
                except asyncio.TimeoutError:
                    hb_payload = json.dumps(
                        {"task_id": task_id, "ts": datetime.now(UTC).isoformat()},
                        ensure_ascii=False,
                    )
                    yield f"event: heartbeat\ndata: {hb_payload}\n\n"
                    continue

                if evt.id <= last_sent_id:
                    continue
                last_sent_id = evt.id
                emitted_count += 1
                yield evt.format_sse_frame()
                if max_events is not None and emitted_count >= max_events:
                    return
        finally:
            with self._lock:
                cur_room = self._rooms.get(task_id)
                if cur_room is not None:
                    cur_room.subscribers.discard(queue)
