import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ExecutionTimeline from '../src/components/ExecutionTimeline.vue';
import LiveCanvasPanel from '../src/components/LiveCanvasPanel.vue';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type { RoleKind } from '../src/types/api';
import { formatSSEEventKind } from '../src/utils/formatters';

const BANNED_TERM_RE =
  /驾驶舱|剧本|红队|封板|内置靶场|靶场|确定性|自愈|轨迹蒸馏|蒸馏|凭证|白名单|审计链|人工放行|\bL3\b/;

class FakeEventSource {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSED = 2;
  static instances: FakeEventSource[] = [];

  url: string;
  readyState = FakeEventSource.OPEN;
  closed = false;
  onopen: ((evt: Event) => void) | null = null;
  onerror: ((evt: Event) => void) | null = null;
  listeners: Record<string, Array<(evt: Event) => void>> = {};

  constructor(url: string) {
    this.url = url;
    FakeEventSource.instances.push(this);
  }

  addEventListener(name: string, fn: (evt: Event) => void): void {
    if (!this.listeners[name]) {
      this.listeners[name] = [];
    }
    this.listeners[name].push(fn);
  }

  emit(name: string, dataObj: Record<string, unknown>, id = '1'): void {
    const evt = {
      lastEventId: id,
      data: JSON.stringify(dataObj),
    } as MessageEvent<string>;
    for (const fn of this.listeners[name] ?? []) {
      fn(evt);
    }
  }

  close(): void {
    this.closed = true;
    this.readyState = FakeEventSource.CLOSED;
  }
}

class FakeWebSocket {
  static OPEN = 1;
  static CLOSED = 3;
  static instances: FakeWebSocket[] = [];

  url: string;
  readyState = FakeWebSocket.OPEN;
  closed = false;
  onopen: (() => void) | null = null;
  onmessage: ((evt: MessageEvent<string>) => void) | null = null;
  onclose: ((evt: CloseEvent) => void) | null = null;
  onerror: ((evt: Event) => void) | null = null;

  constructor(url: string) {
    this.url = url;
    FakeWebSocket.instances.push(this);
    queueMicrotask(() => this.onopen?.());
  }

  send(_data: string): void {}

  close(): void {
    this.closed = true;
    this.readyState = FakeWebSocket.CLOSED;
  }
}

function seedAuth(role: RoleKind = 'USER', userId = 'u_w28_1') {
  const auth = useAuthStore();
  auth.token = 'jwt_w28';
  auth.user = {
    user_id: userId,
    username: role === 'ADMIN' ? 'admin1' : 'op1',
    tenant_id: 'tenant_a',
    role,
    display_name: role === 'ADMIN' ? '管理员' : '操作员',
    active: true,
  };
  return auth;
}

describe('W28 · 直播思考态实时计时、操作位置高亮与进度列表防刷屏', () => {
  const origEventSource = globalThis.EventSource;
  const origWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-04T09:00:00Z'));
    window.sessionStorage.clear();
    window.localStorage.clear();
    setActivePinia(createPinia());
    vi.restoreAllMocks();
    FakeEventSource.instances = [];
    FakeWebSocket.instances = [];
    (globalThis as Record<string, unknown>).EventSource = FakeEventSource;
    (globalThis as Record<string, unknown>).WebSocket = FakeWebSocket;
  });

  afterEach(() => {
    vi.useRealTimers();
    (globalThis as Record<string, unknown>).EventSource = origEventSource;
    (globalThis as Record<string, unknown>).WebSocket = origWebSocket;
  });

  it('SSE 注册 llm_thinking 监听且不污染进度列表，LiveCanvasPanel 展示实时计时徽标并可自动清理定时器', async () => {
    expect(formatSSEEventKind('llm_thinking')).toBe('模型分析中');

    const auth = seedAuth('USER', 'u_w28_1');
    const cockpit = useCockpitStore();

    vi.spyOn(auth.client, 'getTask').mockResolvedValue({
      task_id: 'tk_w28_run',
      tenant_id: 'tenant_a',
      initiator_id: 'u_w28_1',
      initiator_role: 'USER',
      profile_id: 'builtin_range',
      credential_id: null,
      tier: 'balanced',
      instruction: '填写测试表单',
      status: 'RUNNING',
      circuit_break_reason: '',
      steps_used: 1,
      vision_calls_used: 0,
      total_tokens: 100,
      total_cost_rmb: '0.0010',
      receipt_summary: {},
      error_message: '',
      security_reason: '',
      pending_approval_id: null,
      clarification_questions: [],
      created_at_iso: '2026-12-04T08:59:00Z',
      updated_at_iso: '2026-12-04T09:00:00Z',
    });
    vi.spyOn(auth.client, 'issueStreamTicket').mockImplementation(async (taskId, channel) => ({
      ticket: `${channel}_tkt_${taskId}`,
      task_id: taskId,
      channel,
      ttl_sec: 60,
      expires_at_iso: '2026-12-04T09:01:00Z',
    }));
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([]);

    await cockpit.selectTask('tk_w28_run');
    const es = FakeEventSource.instances[0];
    expect(es).toBeDefined();
    expect(Array.isArray(es.listeners.llm_thinking)).toBe(true);
    expect(es.listeners.llm_thinking.length).toBe(1);

    const canvasWrap = mount(LiveCanvasPanel);
    const timelineWrap = mount(ExecutionTimeline);

    // 1) 规划期思考态：展示「模型正在规划步骤（已等待 Xs）」，不推入 sseEvents
    es.emit(
      'llm_thinking',
      {
        event_id: 10,
        task_id: 'tk_w28_run',
        timestamp_iso: '2026-12-04T09:00:00Z',
        payload: { stage: 'planning', channel: 'text', step_no: 0 },
      },
      '10',
    );
    await flushPromises();

    expect(cockpit.aiThinking).not.toBeNull();
    expect(cockpit.aiThinking?.stage).toBe('planning');
    expect(cockpit.sseEvents.length).toBe(0);
    expect(canvasWrap.find('[data-testid="live-thinking-badge"]').text()).toBe('模型正在规划步骤（已等待 0s）');
    expect(canvasWrap.text()).not.toMatch(BANNED_TERM_RE);

    vi.advanceTimersByTime(3000);
    await flushPromises();
    expect(canvasWrap.find('[data-testid="live-thinking-badge"]').text()).toBe('模型正在规划步骤（已等待 3s）');

    // 2) 执行期决策思考态：切换为「模型正在分析页面（已等待 Xs）」
    es.emit(
      'llm_thinking',
      {
        event_id: 11,
        task_id: 'tk_w28_run',
        timestamp_iso: '2026-12-04T09:00:03Z',
        payload: { stage: 'deciding', channel: 'vision', step_no: 2 },
      },
      '11',
    );
    await flushPromises();
    expect(canvasWrap.find('[data-testid="live-thinking-badge"]').text()).toBe('模型正在分析页面（已等待 0s）');
    expect(cockpit.sseEvents.length).toBe(0);

    // ExecutionTimeline 兜底过滤手动混入的 llm_thinking
    cockpit.sseEvents.push({
      event_id: 99,
      event: 'llm_thinking',
      task_id: 'tk_w28_run',
      timestamp_iso: '2026-12-04T09:00:04Z',
      payload: { stage: 'deciding' },
    });
    await flushPromises();
    expect(timelineWrap.find('[data-testid="sse-event-llm_thinking"]').exists()).toBe(false);
    expect(timelineWrap.text()).not.toMatch(BANNED_TERM_RE);

    canvasWrap.unmount();
    timelineWrap.unmount();
  });

  it('step_trace 合法 target_bbox 触发比例高亮并约 1.8s 自动清除，终态/切任务/挂起事件干净复位', async () => {
    const auth = seedAuth('USER', 'u_w28_2');
    const cockpit = useCockpitStore();

    vi.spyOn(auth.client, 'getTask').mockImplementation(async (id: string) => ({
      task_id: id,
      tenant_id: 'tenant_a',
      initiator_id: 'u_w28_2',
      initiator_role: 'USER',
      profile_id: 'builtin_range',
      credential_id: null,
      tier: 'balanced',
      instruction: '高亮定位测试',
      status: id === 'tk_w28_other' ? 'COMPLETED' : 'RUNNING',
      circuit_break_reason: '',
      steps_used: 1,
      vision_calls_used: 0,
      total_tokens: 50,
      total_cost_rmb: '0.0005',
      receipt_summary: {},
      error_message: '',
      security_reason: '',
      pending_approval_id: null,
      clarification_questions: [],
      created_at_iso: '2026-12-04T08:59:00Z',
      updated_at_iso: '2026-12-04T09:00:00Z',
    }));
    vi.spyOn(auth.client, 'issueStreamTicket').mockImplementation(async (taskId, channel) => ({
      ticket: `${channel}_tkt_${taskId}`,
      task_id: taskId,
      channel,
      ttl_sec: 60,
      expires_at_iso: '2026-12-04T09:01:00Z',
    }));
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([]);
    vi.spyOn(auth.client, 'getTaskAuditBundle').mockResolvedValue({
      task_id: 'tk_w28_other',
      chain_verification: { valid: true },
      entries: [],
    });

    await cockpit.selectTask('tk_w28_hl');
    const es = FakeEventSource.instances[0];
    const canvasWrap = mount(LiveCanvasPanel);

    // 先触发思考态，再收到带 target_bbox 的 step_trace -> 清思考态并显示高亮框
    es.emit(
      'llm_thinking',
      {
        event_id: 1,
        task_id: 'tk_w28_hl',
        timestamp_iso: '2026-12-04T09:00:00Z',
        payload: { stage: 'deciding', channel: 'text', step_no: 1 },
      },
      '1',
    );
    await flushPromises();
    expect(canvasWrap.find('[data-testid="live-thinking-badge"]').exists()).toBe(true);

    es.emit(
      'step_trace',
      {
        event_id: 2,
        task_id: 'tk_w28_hl',
        timestamp_iso: '2026-12-04T09:00:01Z',
        payload: {
          step_index: 1,
          action: 'click',
          target_id: 5,
          execution_status: 'SUCCESS',
          target_bbox: { x: 128, y: 160, width: 256, height: 80 },
          viewport_width: 1280,
          viewport_height: 800,
        },
      },
      '2',
    );
    await flushPromises();

    expect(cockpit.aiThinking).toBeNull();
    expect(canvasWrap.find('[data-testid="live-thinking-badge"]').exists()).toBe(false);
    const hlEl = canvasWrap.find('[data-testid="live-action-highlight"]');
    expect(hlEl.exists()).toBe(true);
    const hlStyle = hlEl.attributes('style') ?? '';
    expect(hlStyle).toMatch(/left:\s*10(?:\.00)?%/);
    expect(hlStyle).toMatch(/top:\s*20(?:\.00)?%/);
    expect(hlStyle).toMatch(/width:\s*20(?:\.00)?%/);
    expect(hlStyle).toMatch(/height:\s*10(?:\.00)?%/);

    // 切到 axtree 模式时隐藏画布高亮框，切回 clean 仍可见
    cockpit.changeViewMode('axtree');
    await flushPromises();
    expect(canvasWrap.find('[data-testid="live-action-highlight"]').exists()).toBe(false);
    cockpit.changeViewMode('clean');
    await flushPromises();
    expect(canvasWrap.find('[data-testid="live-action-highlight"]').exists()).toBe(true);

    // 重复触发 step_trace 会清理旧 timer 并续期 1800ms
    vi.advanceTimersByTime(1200);
    es.emit(
      'step_trace',
      {
        event_id: 3,
        task_id: 'tk_w28_hl',
        timestamp_iso: '2026-12-04T09:00:02Z',
        payload: {
          step_index: 2,
          action: 'fill',
          target_id: 6,
          execution_status: 'SUCCESS',
          target_bbox: { x: 256, y: 80, width: 128, height: 40 },
          viewport_width: 1280,
          viewport_height: 800,
        },
      },
      '3',
    );
    await flushPromises();
    vi.advanceTimersByTime(1000);
    await flushPromises();
    expect(cockpit.lastActionHighlight).not.toBeNull();
    vi.advanceTimersByTime(900);
    await flushPromises();
    expect(cockpit.lastActionHighlight).toBeNull();
    expect(canvasWrap.find('[data-testid="live-action-highlight"]').exists()).toBe(false);

    // 挂起类事件（plan_ready / takeover_required / l3_approval_required / clarification_required）清空思考态与高亮
    let seq = 20;
    for (const evtName of [
      'plan_ready',
      'clarification_required',
      'takeover_required',
      'l3_approval_required',
    ] as const) {
      const id1 = ++seq;
      const id2 = ++seq;
      const id3 = ++seq;
      const id4 = ++seq;
      es.emit('llm_thinking', { event_id: id1, payload: { stage: 'deciding', step_no: 2 } }, String(id1));
      es.emit(
        'step_trace',
        {
          event_id: id2,
          payload: {
            action: 'fill',
            target_bbox: { x: 10, y: 20, width: 100, height: 30 },
            viewport_width: 1280,
            viewport_height: 800,
          },
        },
        String(id2),
      );
      es.emit('llm_thinking', { event_id: id3, payload: { stage: 'deciding', step_no: 3 } }, String(id3));
      expect(cockpit.aiThinking).not.toBeNull();
      expect(cockpit.lastActionHighlight).not.toBeNull();

      es.emit(evtName, { event_id: id4, payload: { reason: 'test' } }, String(id4));
      await flushPromises();
      expect(cockpit.aiThinking).toBeNull();
      expect(cockpit.lastActionHighlight).toBeNull();
    }

    // 终态 SSE 事件清空思考态与高亮
    const idT1 = ++seq;
    const idT2 = ++seq;
    const idT3 = ++seq;
    es.emit(
      'step_trace',
      {
        event_id: idT1,
        payload: {
          action: 'click',
          target_bbox: { x: 20, y: 20, width: 60, height: 30 },
          viewport_width: 1280,
          viewport_height: 800,
        },
      },
      String(idT1),
    );
    es.emit('llm_thinking', { event_id: idT2, payload: { stage: 'deciding', step_no: 4 } }, String(idT2));
    expect(cockpit.aiThinking).not.toBeNull();
    expect(cockpit.lastActionHighlight).not.toBeNull();
    es.emit('task_completed', { event_id: idT3, payload: { receipt_summary: { summary: '完成' } } }, String(idT3));
    await flushPromises();
    expect(cockpit.aiThinking).toBeNull();
    expect(cockpit.lastActionHighlight).toBeNull();

    // 切换任务与 resetWorkspace 干净清空状态与 timer
    await cockpit.selectTask('tk_w28_hl');
    const es2 = FakeEventSource.instances[FakeEventSource.instances.length - 1];
    es2.emit('llm_thinking', { event_id: 101, payload: { stage: 'planning', step_no: 0 } }, '101');
    es2.emit(
      'step_trace',
      {
        event_id: 102,
        payload: {
          action: 'click',
          target_bbox: { x: 20, y: 20, width: 60, height: 30 },
          viewport_width: 1280,
          viewport_height: 800,
        },
      },
      '102',
    );
    expect(cockpit.lastActionHighlight).not.toBeNull();
    await cockpit.selectTask('tk_w28_other');
    expect(cockpit.aiThinking).toBeNull();
    expect(cockpit.lastActionHighlight).toBeNull();

    cockpit.resetWorkspace();
    expect(cockpit.aiThinking).toBeNull();
    expect(cockpit.lastActionHighlight).toBeNull();

    canvasWrap.unmount();
  });
});
