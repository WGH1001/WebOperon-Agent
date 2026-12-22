import type { SSEEventItem, SSEEventName, StreamTicketResponse } from '../types/api';

const SSE_EVENT_NAMES: readonly SSEEventName[] = [
  'task_status',
  'llm_thinking',
  'plan_ready',
  'clarification_required',
  'step_trace',
  'heal_feedback',
  'takeover_required',
  'takeover_resumed',
  'l3_approval_required',
  'l3_approval_progressed',
  'l3_approval_resolved',
  'security_alert',
  'circuit_broken',
  'task_completed',
  'task_failed',
  'subtask_updated',
  'file_downloaded',
  'heartbeat',
];

export type EventSourceFactory = (url: string) => EventSource;

export interface TaskSSEClientOptions {
  taskId: string;
  issueTicket: (taskId: string) => Promise<StreamTicketResponse>;
  onEvent: (item: SSEEventItem) => void;
  onStateChange: (state: 'connecting' | 'open' | 'reissuing' | 'closed') => void;
  onReconnectSync: () => Promise<void>;
  onError?: (message: string) => void;
  eventSourceFactory?: EventSourceFactory;
  maxReissueAttempts?: number;
}

/**
 * 严格遵循 W08 流票据与浏览器 EventSource 契约：
 * 1. 连接前通过 POST /api/v1/auth/stream-ticket 取短时票据（Bearer Token 绝不进 URL）；
 * 2. onerror 时仅当 readyState === EventSource.CLOSED（不依赖不可读取的 HTTP 状态码），
 *    才关闭旧流、重新申请 SSE 票据并重建 EventSource；
 * 3. 内存维护单调递增 lastEventId 对重放事件严格去重，并在重签建链后同步拉取一次任务快照。
 */
export class TaskSSEClient {
  private opts: TaskSSEClientOptions;
  private es: EventSource | null = null;
  private stopped = false;
  private lastSeenEventId = 0;
  private reissueCount = 0;
  private reissuing = false;
  private currentUrl = '';

  constructor(opts: TaskSSEClientOptions) {
    this.opts = opts;
  }

  get activeUrl(): string {
    return this.currentUrl;
  }

  get highestEventId(): number {
    return this.lastSeenEventId;
  }

  async connect(isReissue = false): Promise<void> {
    if (this.stopped) {
      return;
    }
    this.opts.onStateChange(isReissue ? 'reissuing' : 'connecting');
    const ticketResp = await this.opts.issueTicket(this.opts.taskId);
    if (this.stopped) {
      return;
    }

    const url = `/api/v1/tasks/${encodeURIComponent(this.opts.taskId)}/events?ticket=${encodeURIComponent(ticketResp.ticket)}`;
    this.currentUrl = url;
    const factory = this.opts.eventSourceFactory ?? ((u: string) => new EventSource(u));
    const source = factory(url);
    this.es = source;

    source.onopen = () => {
      this.reissueCount = 0;
      this.reissuing = false;
      this.opts.onStateChange('open');
    };

    for (const evtName of SSE_EVENT_NAMES) {
      source.addEventListener(evtName, (rawEvt: Event) => {
        const msg = rawEvt as MessageEvent<string>;
        this.handleIncomingEvent(evtName, msg);
      });
    }

    source.onerror = () => {
      if (this.stopped) {
        return;
      }
      // readyState === CONNECTING 时交由原生 EventSource 在 60s 票据 TTL 内携 Last-Event-ID 自动重连
      if (source.readyState === EventSource.CONNECTING) {
        this.opts.onStateChange('connecting');
        return;
      }
      if (source.readyState === EventSource.CLOSED) {
        void this.handleClosedConnection();
      }
    };
  }

  private async handleClosedConnection(): Promise<void> {
    if (this.stopped || this.reissuing) {
      return;
    }
    const maxAttempts = this.opts.maxReissueAttempts ?? 3;
    if (this.reissueCount >= maxAttempts) {
      this.opts.onStateChange('closed');
      this.opts.onError?.('SSE 事件流重签票据次数超限，请检查登录状态或手动刷新');
      return;
    }

    this.reissuing = true;
    this.reissueCount += 1;
    if (this.es) {
      this.es.close();
      this.es = null;
    }

    try {
      await this.connect(true);
      await this.opts.onReconnectSync();
    } catch (err) {
      this.opts.onStateChange('closed');
      this.opts.onError?.(err instanceof Error ? err.message : 'SSE 重签票据失败');
    } finally {
      this.reissuing = false;
    }
  }

  private handleIncomingEvent(evtName: SSEEventName, msg: MessageEvent<string>): void {
    const rawId = Number.parseInt(msg.lastEventId || '', 10);
    if (Number.isFinite(rawId) && rawId > 0) {
      if (rawId <= this.lastSeenEventId) {
        return;
      }
      this.lastSeenEventId = rawId;
    }

    let parsed: Record<string, unknown> = {};
    try {
      parsed = JSON.parse(msg.data) as Record<string, unknown>;
    } catch {
      parsed = { raw_data: msg.data };
    }

    const item: SSEEventItem = {
      event_id:
        typeof parsed.event_id === 'number'
          ? parsed.event_id
          : Number.isFinite(rawId) && rawId > 0
            ? rawId
            : this.lastSeenEventId,
      event: evtName,
      task_id: typeof parsed.task_id === 'string' ? parsed.task_id : this.opts.taskId,
      timestamp_iso:
        typeof parsed.timestamp_iso === 'string' ? parsed.timestamp_iso : new Date().toISOString(),
      payload:
        typeof parsed.payload === 'object' && parsed.payload !== null
          ? (parsed.payload as Record<string, unknown>)
          : parsed,
    };

    if (item.event_id > this.lastSeenEventId) {
      this.lastSeenEventId = item.event_id;
    }
    this.opts.onEvent(item);
  }

  disconnect(): void {
    this.stopped = true;
    if (this.es) {
      this.es.close();
      this.es = null;
    }
    this.opts.onStateChange('closed');
  }
}
