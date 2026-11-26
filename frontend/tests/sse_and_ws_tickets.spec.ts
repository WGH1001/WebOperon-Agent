import { describe, expect, it, vi } from 'vitest';
import { TaskSSEClient } from '../src/api/sse';
import { TaskLiveWSClient } from '../src/api/ws';
import type { SSEEventItem, StreamTicketResponse } from '../src/types/api';

class FakeEventSource {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSED = 2;

  url: string;
  readyState = FakeEventSource.CONNECTING;
  onopen: ((ev: Event) => unknown) | null = null;
  onerror: ((ev: Event) => unknown) | null = null;
  private listeners = new Map<string, Array<(ev: Event) => void>>();
  closed = false;

  constructor(url: string) {
    this.url = url;
  }

  addEventListener(type: string, cb: (ev: Event) => void): void {
    const arr = this.listeners.get(type) ?? [];
    arr.push(cb);
    this.listeners.set(type, arr);
  }

  emitOpen(): void {
    this.readyState = FakeEventSource.OPEN;
    this.onopen?.(new Event('open'));
  }

  emitNamed(type: string, lastEventId: string, dataObj: Record<string, unknown>): void {
    const evt = new MessageEvent(type, {
      data: JSON.stringify(dataObj),
      lastEventId,
    });
    for (const cb of this.listeners.get(type) ?? []) {
      cb(evt);
    }
  }

  triggerError(readyStateAfter: number): void {
    this.readyState = readyStateAfter;
    this.onerror?.(new Event('error'));
  }

  close(): void {
    this.closed = true;
    this.readyState = FakeEventSource.CLOSED;
  }
}

class FakeWebSocket {
  static OPEN = 1;
  url: string;
  readyState = FakeWebSocket.OPEN;
  sent: string[] = [];
  onopen: ((ev: Event) => unknown) | null = null;
  onmessage: ((ev: MessageEvent) => unknown) | null = null;
  onerror: ((ev: Event) => unknown) | null = null;
  onclose: ((ev: CloseEvent) => unknown) | null = null;

  constructor(url: string) {
    this.url = url;
  }

  send(data: string): void {
    this.sent.push(data);
  }

  close(): void {
    this.readyState = 3;
  }
}

describe('Stream ticket scoping and EventSource CLOSED recovery', () => {
  it('uses short-lived ticket in URL, keeps CONNECTING native retry, reissues on CLOSED, and deduplicates event_id', async () => {
    if (typeof globalThis.EventSource === 'undefined') {
      (globalThis as unknown as Record<string, unknown>).EventSource = FakeEventSource;
    }

    const createdSources: FakeEventSource[] = [];
    const received: SSEEventItem[] = [];
    let ticketCounter = 0;
    const syncSpy = vi.fn(async () => undefined);

    const sse = new TaskSSEClient({
      taskId: 'task_99',
      issueTicket: async (taskId): Promise<StreamTicketResponse> => {
        ticketCounter += 1;
        return {
          ticket: `sse_tkt_${ticketCounter}`,
          task_id: taskId,
          channel: 'sse',
          ttl_sec: 60,
          expires_at_iso: '2026-11-26T01:00:00Z',
        };
      },
      onEvent: (item) => received.push(item),
      onStateChange: () => undefined,
      onReconnectSync: syncSpy,
      eventSourceFactory: (url) => {
        const es = new FakeEventSource(url);
        createdSources.push(es);
        return es as unknown as EventSource;
      },
    });

    await sse.connect();
    expect(createdSources).toHaveLength(1);
    expect(createdSources[0].url).toBe('/api/v1/tasks/task_99/events?ticket=sse_tkt_1');
    expect(createdSources[0].url).not.toContain('Bearer');

    createdSources[0].emitOpen();
    createdSources[0].emitNamed('step_trace', '1', {
      event_id: 1,
      task_id: 'task_99',
      timestamp_iso: '2026-11-26T00:00:01Z',
      payload: { action: 'click', cost_rmb: '0.0012' },
    });
    expect(received).toHaveLength(1);

    // 1. CONNECTING (0): transient drop keeps native EventSource auto-retry without reissuing ticket
    createdSources[0].triggerError(FakeEventSource.CONNECTING);
    expect(ticketCounter).toBe(1);
    expect(createdSources).toHaveLength(1);

    // 2. CLOSED (2): ticket expired or terminal failure -> close(), reissue ticket, reopen, and sync snapshot
    createdSources[0].triggerError(FakeEventSource.CLOSED);
    await vi.waitFor(() => {
      expect(createdSources).toHaveLength(2);
    });
    expect(createdSources[0].closed).toBe(true);
    expect(createdSources[1].url).toBe('/api/v1/tasks/task_99/events?ticket=sse_tkt_2');
    expect(syncSpy).toHaveBeenCalledTimes(1);

    // Replayed duplicate event_id=1 must be ignored; event_id=2 must be accepted
    createdSources[1].emitNamed('step_trace', '1', {
      event_id: 1,
      task_id: 'task_99',
      timestamp_iso: '2026-11-26T00:00:01Z',
      payload: { action: 'click' },
    });
    createdSources[1].emitNamed('task_status', '2', {
      event_id: 2,
      task_id: 'task_99',
      timestamp_iso: '2026-11-26T00:00:02Z',
      payload: { status: 'PENDING_HUMAN_APPROVAL' },
    });
    expect(received.map((e) => e.event_id)).toEqual([1, 2]);
  });

  it('connects WS with ws channel ticket and sends set_view_mode', async () => {
    if (typeof globalThis.WebSocket === 'undefined') {
      (globalThis as unknown as Record<string, unknown>).WebSocket = FakeWebSocket;
    }

    let capturedWs: FakeWebSocket | null = null;
    const ws = new TaskLiveWSClient({
      taskId: 'task_ws_1',
      issueTicket: async () => ({
        ticket: 'ws_tkt_abc',
        task_id: 'task_ws_1',
        channel: 'ws',
        ttl_sec: 60,
        expires_at_iso: '2026-11-26T01:00:00Z',
      }),
      onMessage: () => undefined,
      onStateChange: () => undefined,
      webSocketFactory: (url) => {
        capturedWs = new FakeWebSocket(url);
        return capturedWs as unknown as WebSocket;
      },
    });

    await ws.connect();
    expect(ws.activeUrl).toContain('/api/v1/ws/tasks/task_ws_1/live?ticket=ws_tkt_abc');
    expect(ws.activeUrl).not.toContain('Bearer');
    expect(ws.setViewMode('som')).toBe(true);
    expect(JSON.parse(capturedWs!.sent[0])).toEqual({
      type: 'set_view_mode',
      view_mode: 'som',
    });
  });
});
