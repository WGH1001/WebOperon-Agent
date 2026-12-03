import type {
  DragSamplePoint,
  LiveViewMode,
  StreamTicketResponse,
  WSIncomingEvent,
} from '../types/api';

export type WebSocketFactory = (url: string) => WebSocket;

export interface TaskLiveWSOptions {
  taskId: string;
  issueTicket: (taskId: string) => Promise<StreamTicketResponse>;
  onMessage: (event: WSIncomingEvent) => void;
  onStateChange: (state: 'connecting' | 'open' | 'closed') => void;
  onError?: (message: string) => void;
  webSocketFactory?: WebSocketFactory;
}

export const NON_RETRYABLE_WS_CLOSE_CODES = new Set([4001, 4401, 4403, 4404, 4500, 4503]);
export const WS_RECONNECT_DELAYS_MS = [500, 1000, 2000, 4000] as const;
export const WS_MAX_RECONNECT_ATTEMPTS = 10;
export const WS_HEARTBEAT_INTERVAL_MS = 20000;

export class TaskLiveWSClient {
  private opts: TaskLiveWSOptions;
  private ws: WebSocket | null = null;
  private stopped = false;
  private currentUrl = '';
  private connGeneration = 0;
  private reconnectCount = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;

  constructor(opts: TaskLiveWSOptions) {
    this.opts = opts;
  }

  get activeUrl(): string {
    return this.currentUrl;
  }

  private clearHeartbeat(): void {
    if (this.heartbeatTimer !== null) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private startHeartbeat(gen: number): void {
    this.clearHeartbeat();
    this.heartbeatTimer = setInterval(() => {
      if (this.stopped || gen !== this.connGeneration) {
        this.clearHeartbeat();
        return;
      }
      this.sendRaw({ type: 'ping' });
    }, WS_HEARTBEAT_INTERVAL_MS);
  }

  private scheduleReconnect(): void {
    if (this.stopped || this.reconnectTimer !== null || this.reconnectCount >= WS_MAX_RECONNECT_ATTEMPTS) {
      return;
    }
    const idx = Math.min(this.reconnectCount, WS_RECONNECT_DELAYS_MS.length - 1);
    const delayMs = WS_RECONNECT_DELAYS_MS[idx];
    this.reconnectCount += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.stopped) {
        return;
      }
      void this.connect().catch(() => {
        if (!this.stopped) {
          this.opts.onError?.('WebSocket 直播通道重连失败，准备重试');
          this.scheduleReconnect();
        }
      });
    }, delayMs);
  }

  async connect(): Promise<void> {
    if (this.stopped) {
      return;
    }
    this.clearReconnectTimer();
    this.clearHeartbeat();
    const gen = ++this.connGeneration;
    if (this.ws) {
      const oldSock = this.ws;
      this.ws = null;
      try {
        oldSock.close();
      } catch {
        // ignore stale socket close error
      }
    }
    this.opts.onStateChange('connecting');
    let ticketResp: StreamTicketResponse;
    try {
      ticketResp = await this.opts.issueTicket(this.opts.taskId);
    } catch (err) {
      if (!this.stopped && gen === this.connGeneration) {
        this.opts.onStateChange('closed');
      }
      throw err;
    }
    if (this.stopped || gen !== this.connGeneration) {
      return;
    }

    const proto = typeof window !== 'undefined' && window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = typeof window !== 'undefined' && window.location.host ? window.location.host : '127.0.0.1:5173';
    const url = `${proto}//${host}/api/v1/ws/tasks/${encodeURIComponent(this.opts.taskId)}/live?ticket=${encodeURIComponent(ticketResp.ticket)}`;
    this.currentUrl = url;

    const factory = this.opts.webSocketFactory ?? ((u: string) => new WebSocket(u));
    const sock = factory(url);
    if (this.stopped || gen !== this.connGeneration) {
      try {
        sock.close();
      } catch {
        // ignore aborted connect close
      }
      return;
    }
    this.ws = sock;

    sock.onopen = () => {
      if (this.stopped || gen !== this.connGeneration) {
        return;
      }
      this.reconnectCount = 0;
      this.startHeartbeat(gen);
      this.opts.onStateChange('open');
    };

    sock.onmessage = (evt: MessageEvent<string>) => {
      if (this.stopped || gen !== this.connGeneration) {
        return;
      }
      try {
        const parsed = JSON.parse(evt.data) as WSIncomingEvent;
        this.opts.onMessage(parsed);
      } catch {
        this.opts.onError?.('WebSocket 帧解析失败');
      }
    };

    sock.onerror = () => {
      if (this.stopped || gen !== this.connGeneration) {
        return;
      }
      this.opts.onError?.('WebSocket 直播通道连接异常');
    };

    sock.onclose = (evt?: CloseEvent) => {
      if (gen !== this.connGeneration) {
        return;
      }
      this.clearHeartbeat();
      this.ws = null;
      this.opts.onStateChange('closed');
      const code = typeof evt?.code === 'number' ? evt.code : 1006;
      if (!this.stopped && !NON_RETRYABLE_WS_CLOSE_CODES.has(code)) {
        this.scheduleReconnect();
      }
    };
  }

  private sendRaw(payload: Record<string, unknown>): boolean {
    const openState = typeof WebSocket !== 'undefined' ? WebSocket.OPEN : 1;
    if (!this.ws || this.ws.readyState !== openState) {
      return false;
    }
    this.ws.send(JSON.stringify(payload));
    return true;
  }

  setViewMode(viewMode: LiveViewMode): boolean {
    return this.sendRaw({ type: 'set_view_mode', view_mode: viewMode });
  }

  sendClick(x: number, y: number, button: 'left' | 'right' | 'middle' = 'left'): boolean {
    return this.sendRaw({
      type: 'human_input',
      input_kind: 'click',
      x,
      y,
      button,
    });
  }

  /**
   * 只透传人类指针采集到的原始采样点数组，严禁附带任何计算偏移或自动轨迹字段。
   */
  sendDragPoints(points: DragSamplePoint[]): boolean {
    if (points.length < 2) {
      return false;
    }
    return this.sendRaw({
      type: 'human_input',
      input_kind: 'drag',
      points: points.map((p) => ({ x: p.x, y: p.y, dt_ms: p.dt_ms })),
    });
  }

  sendWheel(dx: number, dy: number): boolean {
    return this.sendRaw({
      type: 'human_input',
      input_kind: 'wheel',
      dx,
      dy,
    });
  }

  sendKey(kind: 'key_down' | 'key_up', key: string): boolean {
    if (!key) return false;
    return this.sendRaw({
      type: 'human_input',
      input_kind: kind,
      key,
    });
  }

  sendTypeText(text: string): boolean {
    if (!text) return false;
    return this.sendRaw({
      type: 'human_input',
      input_kind: 'type_text',
      text,
    });
  }

  disconnect(): void {
    this.stopped = true;
    this.connGeneration += 1;
    this.clearReconnectTimer();
    this.clearHeartbeat();
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // ignore close error on disconnect
      }
      this.ws = null;
    }
    this.opts.onStateChange('closed');
  }
}
