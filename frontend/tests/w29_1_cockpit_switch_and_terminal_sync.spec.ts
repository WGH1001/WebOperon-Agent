import { createPinia, setActivePinia } from 'pinia';
import { flushPromises } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type { TaskSummary } from '../src/types/api';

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

function makeTask(id: string, status: TaskSummary['status'], stepsUsed = 2): TaskSummary {
  return {
    task_id: id,
    tenant_id: 'tenant_a',
    initiator_id: 'u_w29_1',
    initiator_role: 'USER',
    profile_id: 'builtin_range',
    credential_id: null,
    tier: 'balanced',
    instruction: '测试问卷填报',
    status,
    steps_used: stepsUsed,
    vision_calls_used: 0,
    total_tokens: 180,
    total_cost_rmb: '0.0010',
    pending_approval_id: null,
    circuit_break_reason: null,
    security_reason: null,
    error_message: null,
    created_at_iso: '2026-12-07T01:00:00Z',
    updated_at_iso: '2026-12-07T01:01:00Z',
  };
}

function seedAuth() {
  const auth = useAuthStore();
  auth.token = 'jwt_w29_1';
  auth.user = {
    user_id: 'u_w29_1',
    username: 'op1',
    tenant_id: 'tenant_a',
    role: 'USER',
    display_name: '操作员',
    active: true,
  };
  return auth;
}

describe('W29.1 · 工作台切页自动续连 SSE/WS 与终态状态兜底同步', () => {
  const origEventSource = globalThis.EventSource;
  const origWebSocket = globalThis.WebSocket;

  beforeEach(() => {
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

  it('切出工作台触发 cleanupStreams 后切回工作台，仍保留运行中任务的视图应自动续连 SSE/WS 或载入已结束历史', async () => {
    const auth = seedAuth();
    const cockpit = useCockpitStore();

    let currentStatus: TaskSummary['status'] = 'RUNNING';
    vi.spyOn(auth.client, 'listAllowlistProfiles').mockResolvedValue([]);
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([]);
    vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue({
      tenant_id: 'tenant_a',
      strict_admin_approval: false,
      allow_user_byok: true,
      free_browse_allow_private_ip: true,
    } as never);
    vi.spyOn(auth.client, 'listScripts').mockResolvedValue([]);
    vi.spyOn(auth.client, 'listCredentialOptions').mockResolvedValue([]);
    vi.spyOn(auth.client, 'listTasks').mockImplementation(async () => [makeTask('tk_switch', currentStatus)]);
    vi.spyOn(auth.client, 'getTask').mockImplementation(async (id: string) => makeTask(id, currentStatus));
    vi.spyOn(auth.client, 'issueStreamTicket').mockImplementation(async (id, ch) => ({
      ticket: `${ch}_${id}`,
      channel: ch,
      expires_in_sec: 60,
      expires_at_iso: '2026-12-07T02:00:00Z',
    }));
    const bundleSpy = vi.spyOn(auth.client, 'getTaskAuditBundle').mockResolvedValue({
      task_id: 'tk_switch',
      chain_verification: { valid: true },
      entries: [
        {
          seq: 1,
          event_id: 'ev1',
          task_id: 'tk_switch',
          step_index: 2,
          actor_role: 'AGENT',
          actor_id: 'planner',
          event_kind: 'TASK_COMPLETED',
          target_url: 'https://www.wenjuan.com/s/done',
          payload_json: JSON.stringify({ receipt_summary: { summary: '已完成' } }),
          prev_hash: '',
          entry_hash: 'h1',
          created_at: '2026-12-07T01:02:00Z',
        },
      ],
    });

    // 1) 初次进入工作台：选中 tk_switch 建立 SSE + WS
    await cockpit.loadInitialWorkspace();
    await flushPromises();
    expect(cockpit.activeTaskId).toBe('tk_switch');
    expect(FakeEventSource.instances.length).toBe(1);
    expect(FakeWebSocket.instances.length).toBe(1);

    // 2) 切去别的页面：CockpitView onBeforeUnmount 调用 cleanupStreams()
    cockpit.cleanupStreams();
    expect(cockpit.sseState).toBe('idle');
    expect(cockpit.wsState).toBe('idle');
    expect(FakeEventSource.instances[0].closed).toBe(true);
    expect(FakeWebSocket.instances[0].closed).toBe(true);
    expect(cockpit.activeTaskId).toBe('tk_switch');

    // 3) 切回工作台（任务仍在 RUNNING）：loadInitialWorkspace() 必须自动重建 SSE + WS
    await cockpit.loadInitialWorkspace();
    await flushPromises();
    expect(FakeEventSource.instances.length).toBe(2);
    expect(FakeWebSocket.instances.length).toBe(2);
    expect(cockpit.wsState).toBe('open');

    // 4) 再次切走期间，任务已在后端完成 -> 切回后自动载入 COMPLETED 与审计历史，不建冗余长连接
    cockpit.cleanupStreams();
    currentStatus = 'COMPLETED';
    await cockpit.loadInitialWorkspace();
    await flushPromises();
    expect(cockpit.activeTask?.status).toBe('COMPLETED');
    expect(bundleSpy).toHaveBeenCalledWith('tk_switch');
    expect(FakeEventSource.instances.length).toBe(2);
    expect(FakeWebSocket.instances.length).toBe(2);
    expect(cockpit.sseEvents.some((e) => e.event === 'task_completed')).toBe(true);
  });

  it('在途 selectTask 尚未返回前切走触发 cleanupStreams，不会遗留幽灵 SSE/WS 连接', async () => {
    const auth = seedAuth();
    const cockpit = useCockpitStore();

    let resolveGetTask!: (t: TaskSummary) => void;
    vi.spyOn(auth.client, 'getTask').mockImplementation(
      () =>
        new Promise<TaskSummary>((resolve) => {
          resolveGetTask = resolve;
        }),
    );
    const ticketSpy = vi.spyOn(auth.client, 'issueStreamTicket');

    const pendingSelect = cockpit.selectTask('tk_slow');
    cockpit.cleanupStreams();
    resolveGetTask(makeTask('tk_slow', 'RUNNING'));
    await pendingSelect;
    await flushPromises();

    expect(ticketSpy).not.toHaveBeenCalled();
    expect(FakeEventSource.instances.length).toBe(0);
    expect(FakeWebSocket.instances.length).toBe(0);
  });

  it('终态 SSE 兜底重试仅在首轮 getTask 未同步终态时触发，拿到终态后立刻停止', async () => {
    vi.useFakeTimers();
    const auth = seedAuth();
    const cockpit = useCockpitStore();

    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([]);
    vi.spyOn(auth.client, 'issueStreamTicket').mockImplementation(async (id, ch) => ({
      ticket: `${ch}_${id}`,
      channel: ch,
      expires_in_sec: 60,
      expires_at_iso: '2026-12-07T02:00:00Z',
    }));

    let pollCount = 0;
    const getTaskSpy = vi.spyOn(auth.client, 'getTask').mockImplementation(async (id: string) => {
      pollCount += 1;
      // 第 1 次 selectTask -> RUNNING；第 2 次刚收到 SSE 瞬间 -> 模拟偶发滞后 RUNNING；第 3 次（250ms 兜底）-> COMPLETED
      const st: TaskSummary['status'] = pollCount >= 3 ? 'COMPLETED' : 'RUNNING';
      return makeTask(id, st);
    });

    await cockpit.selectTask('tk_race');
    await Promise.resolve();
    await Promise.resolve();

    expect(FakeEventSource.instances.length).toBe(1);
    FakeEventSource.instances[0].emit('task_completed', { receipt_summary: { summary: '完成' } }, 'e_end');

    // 先跑完首轮 refreshActiveTask 微任务（仍在 RUNNING），进入 250ms 兜底定时
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
    expect(cockpit.activeTask?.status).toBe('RUNNING');

    await vi.advanceTimersByTimeAsync(260);
    await Promise.resolve();
    await Promise.resolve();
    expect(cockpit.activeTask?.status).toBe('COMPLETED');
    const callsAfterCompleted = getTaskSpy.mock.calls.length;

    // 确认不会再多发后续轮询
    await vi.advanceTimersByTimeAsync(2000);
    expect(getTaskSpy.mock.calls.length).toBe(callsAfterCompleted);
  });

  it('切回工作台时若原 activeTaskId 已不在列表且 activeTask 仍残留，有任务则切回首条，无任务则清空过期选中', async () => {
    const auth = seedAuth();
    const cockpit = useCockpitStore();

    let serverList: TaskSummary[] = [makeTask('tk_new_1', 'COMPLETED')];
    vi.spyOn(auth.client, 'listAllowlistProfiles').mockResolvedValue([]);
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([]);
    vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue({
      tenant_id: 'tenant_a',
      strict_admin_approval: false,
      allow_user_byok: true,
      free_browse_allow_private_ip: true,
    } as never);
    vi.spyOn(auth.client, 'listScripts').mockResolvedValue([]);
    vi.spyOn(auth.client, 'listCredentialOptions').mockResolvedValue([]);
    vi.spyOn(auth.client, 'listTasks').mockImplementation(async () => serverList);
    vi.spyOn(auth.client, 'getTask').mockImplementation(async (id: string) => makeTask(id, 'COMPLETED'));
    vi.spyOn(auth.client, 'getTaskAuditBundle').mockResolvedValue({
      task_id: 'tk_new_1',
      chain_verification: { valid: true },
      entries: [],
    });

    // 1) 原 activeTaskId='tk_removed' 且 activeTask 仍保留旧对象 -> 列表返回 tk_new_1 时切回 tk_new_1
    cockpit.activeTaskId = 'tk_removed';
    cockpit.activeTask = makeTask('tk_removed', 'RUNNING');
    await cockpit.loadInitialWorkspace();
    await flushPromises();
    expect(cockpit.activeTaskId).toBe('tk_new_1');
    expect(cockpit.activeTask?.task_id).toBe('tk_new_1');

    // 2) 切回时列表已彻底为空 -> 清空过期的 activeTaskId 与 activeTask
    serverList = [];
    await cockpit.loadInitialWorkspace();
    await flushPromises();
    expect(cockpit.activeTaskId).toBeNull();
    expect(cockpit.activeTask).toBeNull();
  });
});
