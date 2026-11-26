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

export class TaskLiveWSClient {
  private opts: TaskLiveWSOptions;
  private ws: WebSocket | null = null;
  private stopped = false;
  private currentUrl = '';

  constructor(opts: TaskLiveWSOptions) {
    this.opts = opts;
  }

  get activeUrl(): string {
    return this.currentUrl;
  }

  async connect(): Promise<void> {
    if (this.stopped) {
      return;
    }
    this.opts.onStateChange('connecting');
    const ticketResp = await this.opts.issueTicket(this.opts.taskId);
    if (this.stopped) {
      return;
    }

    const proto = typeof window !== 'undefined' && window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = typeof window !== 'undefined' && window.location.host ? window.location.host : '127.0.0.1:5173';
    const url = `${proto}//${host}/api/v1/ws/tasks/${encodeURIComponent(this.opts.taskId)}/live?ticket=${encodeURIComponent(ticketResp.ticket)}`;
    this.currentUrl = url;

    const factory = this.opts.webSocketFactory ?? ((u: string) => new WebSocket(u));
    const sock = factory(url);
    this.ws = sock;

    sock.onopen = () => {
      if (!this.stopped) {
        this.opts.onStateChange('open');
      }
    };

    sock.onmessage = (evt: MessageEvent<string>) => {
      try {
        const parsed = JSON.parse(evt.data) as WSIncomingEvent;
        this.opts.onMessage(parsed);
      } catch {
        this.opts.onError?.('WebSocket 帧解析失败');
      }
    };

    sock.onerror = () => {
      this.opts.onError?.('WebSocket 直播通道连接异常');
    };

    sock.onclose = () => {
      this.opts.onStateChange('closed');
    };
  }

  private sendRaw(payload: Record<string, unknown>): boolean {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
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
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
    this.opts.onStateChange('closed');
  }
}
