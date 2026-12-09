import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../src/api/client';
import ExecutionTimeline from '../src/components/ExecutionTimeline.vue';
import LiveCanvasPanel from '../src/components/LiveCanvasPanel.vue';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type { ParentOrchestrationDetail, TaskSummary } from '../src/types/api';

function makeTask(overrides: Partial<TaskSummary> = {}): TaskSummary {
  return {
    task_id: 'task_w30_base',
    tenant_id: 'tenant_a',
    initiator_id: 'u_op',
    initiator_role: 'USER',
    profile_id: 'builtin_range',
    credential_id: null,
    tier: 'balanced',
    instruction: '测试并行任务',
    status: 'RUNNING',
    circuit_break_reason: 'NONE',
    steps_used: 0,
    vision_calls_used: 0,
    total_tokens: 0,
    total_cost_rmb: '0.0000',
    receipt_summary: {},
    error_message: '',
    security_reason: '',
    pending_approval_id: null,
    clarification_questions: [],
    created_at_iso: '2026-12-08T08:00:00Z',
    updated_at_iso: '2026-12-08T08:00:00Z',
    orchestration_mode: 'SINGLE',
    parent_task_id: null,
    subtask_key: null,
    depends_on: [],
    ...overrides,
  };
}

class FakeEventSource {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSED = 2;
  static instances: FakeEventSource[] = [];

  url: string;
  readyState = FakeEventSource.OPEN;
  onopen: ((ev: Event) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  listeners: Record<string, Array<(ev: Event) => void>> = {};

  constructor(url: string) {
    this.url = url;
    FakeEventSource.instances.push(this);
    queueMicrotask(() => {
      this.onopen?.(new Event('open'));
    });
  }

  addEventListener(type: string, cb: (ev: Event) => void): void {
    if (!this.listeners[type]) {
      this.listeners[type] = [];
    }
    this.listeners[type].push(cb);
  }

  emit(type: string, data: Record<string, unknown>, id = '1'): void {
    const evt = new MessageEvent(type, {
      data: JSON.stringify(data),
      lastEventId: id,
    });
    for (const cb of this.listeners[type] ?? []) {
      cb(evt);
    }
  }

  close(): void {
    this.readyState = FakeEventSource.CLOSED;
  }
}

class FakeWebSocket {
  static OPEN = 1;
  static instances: FakeWebSocket[] = [];
  url: string;
  readyState = FakeWebSocket.OPEN;
  onopen: (() => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: (() => void) | null = null;
  onclose: (() => void) | null = null;

  constructor(url: string) {
    this.url = url;
    FakeWebSocket.instances.push(this);
    queueMicrotask(() => {
      this.onopen?.();
    });
  }

  send(): void {
    // no-op
  }

  close(): void {
    this.readyState = 3;
    this.onclose?.();
  }
}

describe('W30 · 并行子代理提交选项、多页签画布切换与零 WS 连接门禁', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
    FakeEventSource.instances = [];
    FakeWebSocket.instances = [];
    vi.stubGlobal('EventSource', FakeEventSource as unknown as typeof EventSource);
    vi.stubGlobal('WebSocket', FakeWebSocket as unknown as typeof WebSocket);

    const auth = useAuthStore();
    auth.token = 'jwt_op_w30';
    auth.user = {
      user_id: 'u_op',
      username: 'op1',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '操作员',
      active: true,
    };
  });

  it('TaskSubmitPanel 勾选「自动拆解并行执行」时向后端 FormData 提交 execution_strategy=parallel_auto', async () => {
    const capturedForms: FormData[] = [];
    const sampleQueued = makeTask({ task_id: 'task_par_1', status: 'QUEUED' });
    const fetchSpy = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      capturedForms.push(init?.body as FormData);
      return new Response(JSON.stringify({ task: sampleQueued }), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      });
    });
    vi.stubGlobal('fetch', fetchSpy);

    const client = new ApiClient(() => 'jwt_op_w30', () => undefined);
    await client.createTask({
      instruction: '并行办理两项申报',
      profile_id: 'builtin_range',
      start_url: 'http://127.0.0.1:18900/portal',
      credential_id: '',
      tier: 'balanced',
      files: [],
      execution_strategy: 'parallel_auto',
    });
    expect(capturedForms[0].get('execution_strategy')).toBe('parallel_auto');

    // UI 勾选验证
    const cockpit = useCockpitStore();
    cockpit.allowlistProfiles = [
      {
        profile_id: 'builtin_range',
        name: '演示系统',
        track: 'automated_range',
        enabled: true,
        authorization_id: 'auth_1',
        valid_until: '2099-01-01T00:00:00Z',
        path_prefixes: ['/'],
      },
    ];
    const createSpy = vi.spyOn(cockpit, 'createTaskAndFocus').mockResolvedValue(sampleQueued);
    const wrapper = mount(TaskSubmitPanel);

    await wrapper.find('[data-testid="instruction-input"]').setValue('同时办理 A 与 B');
    const cb = wrapper.find('[data-testid="parallel-auto-checkbox"]');
    expect(cb.exists()).toBe(true);
    await cb.setValue(true);
    await wrapper.find('form').trigger('submit');
    await flushPromises();

    expect(createSpy).toHaveBeenCalledTimes(1);
    expect(createSpy.mock.calls[0][0].execution_strategy).toBe('parallel_auto');
  });

  it('打开 PARENT_DAG 渲染多页签与总览聚合卡、隐藏手动接管、绝不发起 WS 连接，并响应 subtask_updated 与子页签跳转', async () => {
    const auth = useAuthStore();
    const cockpit = useCockpitStore();

    const parentTask = makeTask({
      task_id: 'task_parent_1',
      status: 'RUNNING',
      orchestration_mode: 'PARENT_DAG',
      receipt_summary: {
        orchestration_mode: 'PARENT_DAG',
        completed_subtasks: [{ subtask_key: 'sub_b', title: '单据B', status: 'COMPLETED' }],
        failed_subtasks: [{ subtask_key: 'sub_c', title: '单据C', status: 'CANCELLED', error_message: '前置未完成' }],
      },
    });
    const childA = makeTask({
      task_id: 'task_child_a',
      status: 'PENDING_HUMAN_APPROVAL',
      orchestration_mode: 'CHILD_SUBTASK',
      parent_task_id: 'task_parent_1',
      subtask_key: 'sub_a',
      depends_on: [],
      pending_approval_id: 'apr_child_a',
      instruction: '填报单据 A',
    });
    const childB = makeTask({
      task_id: 'task_child_b',
      status: 'COMPLETED',
      orchestration_mode: 'CHILD_SUBTASK',
      parent_task_id: 'task_parent_1',
      subtask_key: 'sub_b',
      depends_on: ['sub_a'],
      instruction: '汇总单据 B',
    });

    const dagDetailResp: ParentOrchestrationDetail = {
      parent: parentTask,
      subtasks: [childA, childB],
      running_count: 0,
      waiting_approval_count: 1,
      waiting_takeover_count: 0,
      completed_count: 1,
      failed_count: 0,
    };

    const ticketCalls: Array<{ taskId: string; channel: string }> = [];
    vi.spyOn(auth.client, 'getTask').mockImplementation(async (id: string) => {
      if (id === 'task_parent_1') return parentTask;
      if (id === 'task_child_a') return childA;
      return childB;
    });
    const getSubtasksSpy = vi.spyOn(auth.client, 'getTaskSubtasks').mockResolvedValue(dagDetailResp);
    vi.spyOn(auth.client, 'issueStreamTicket').mockImplementation(async (taskId: string, channel: 'sse' | 'ws') => {
      ticketCalls.push({ taskId, channel });
      return {
        ticket: `tk_${channel}_${taskId}`,
        task_id: taskId,
        channel,
        ttl_sec: 60,
        expires_at_iso: '2099-01-01T00:00:00Z',
      };
    });
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([
      {
        approval_id: 'apr_child_a',
        task_id: 'task_child_a',
        tenant_id: 'tenant_a',
        profile_id: 'builtin_range',
        initiator_id: 'u_op',
        status: 'PENDING',
        dual_review_required: false,
        approval_stage: 'AWAITING_FIRST',
        first_approver_id: null,
        second_approver_id: null,
        target_label: '确认提交 A',
        page_url: 'http://127.0.0.1:18900/declare',
        reissued_from: null,
        created_at_iso: '2026-12-08T08:00:00Z',
        expires_at_iso: '2026-12-08T08:15:00Z',
      },
    ]);
    vi.spyOn(auth.client, 'getApprovalDetail').mockResolvedValue({
      approval_id: 'apr_child_a',
      task_id: 'task_child_a',
      tenant_id: 'tenant_a',
      profile_id: 'builtin_range',
      initiator_id: 'u_op',
      status: 'PENDING',
      dual_review_required: false,
      approval_stage: 'AWAITING_FIRST',
      first_approver_id: null,
      second_approver_id: null,
      target_label: '确认提交 A',
      page_url: 'http://127.0.0.1:18900/declare',
      reissued_from: null,
      created_at_iso: '2026-12-08T08:00:00Z',
      expires_at_iso: '2026-12-08T08:15:00Z',
      reconciliation: { all_matched: true, comparisons: [] },
      roi_image_base64: '',
      pending_action: {},
      challenge: {},
    });

    await cockpit.selectTask('task_parent_1');
    await flushPromises();

    // 1) PARENT_DAG 只连 SSE，绝不发起 WS 连接
    expect(ticketCalls.filter((c) => c.channel === 'sse')).toHaveLength(1);
    expect(ticketCalls.filter((c) => c.channel === 'ws')).toHaveLength(0);
    expect(FakeWebSocket.instances).toHaveLength(0);

    // 2) LiveCanvasPanel 渲染 subtask-tab-bar 与 dag-overview-card、隐藏手动接管、结构化 receipt_summary 不出 [object Object]
    const canvas = mount(LiveCanvasPanel);
    expect(canvas.find('[data-testid="subtask-tab-bar"]').exists()).toBe(true);
    expect(canvas.find('[data-testid="dag-overview-card"]').exists()).toBe(true);
    expect(canvas.find('[data-testid="request-takeover-btn"]').exists()).toBe(false);
    expect(canvas.find('[data-testid="subtask-jump-btn-task_child_a"]').text()).toContain('去处理人工确认');
    const receiptText = canvas.find('[data-testid="task-receipt-panel"]').text();
    expect(receiptText).not.toContain('[object Object]');
    expect(receiptText).toContain('单据B');

    // 3) 收到 subtask_updated SSE 实时刷新子列表并在时间线友好展示
    const es = FakeEventSource.instances[0];
    es.emit(
      'subtask_updated',
      {
        event_id: 12,
        task_id: 'task_parent_1',
        timestamp_iso: '2026-12-08T08:01:00Z',
        payload: {
          parent_task_id: 'task_parent_1',
          subtask_task_id: 'task_child_a',
          subtask_key: 'sub_a',
          status: 'PENDING_HUMAN_APPROVAL',
          completed_count: 1,
          total_subtasks: 2,
        },
      },
      '12',
    );
    await flushPromises();
    expect(getSubtasksSpy.mock.calls.length).toBeGreaterThanOrEqual(2);

    const timeline = mount(ExecutionTimeline);
    expect(timeline.find('[data-testid="sse-event-subtask_updated"]').text()).toContain('子任务进度更新');
    expect(timeline.find('[data-testid="sse-event-subtask_updated"]').text()).toContain('sub_a');

    // 4) 点击子任务跳转按钮切换至 childA：切入单页直播 WS 并选中对应确认单
    await canvas.find('[data-testid="subtask-jump-btn-task_child_a"]').trigger('click');
    await flushPromises();
    expect(cockpit.activeTaskId).toBe('task_child_a');
    expect(cockpit.activeDagParentId).toBe('task_parent_1');
    expect(cockpit.activeApprovalId).toBe('apr_child_a');
    expect(ticketCalls.some((c) => c.taskId === 'task_child_a' && c.channel === 'ws')).toBe(true);

    // 5) loadInitialWorkspace 切回工作台时，不把正在查看的 CHILD_SUBTASK 误切回顶层首条任务
    vi.spyOn(auth.client, 'listAllowlistProfiles').mockResolvedValue([]);
    vi.spyOn(auth.client, 'listTasks').mockResolvedValue([parentTask]);
    vi.spyOn(auth.client, 'listScripts').mockResolvedValue([]);
    vi.spyOn(auth.client, 'listCredentialOptions').mockResolvedValue([]);
    await cockpit.loadInitialWorkspace();
    await flushPromises();
    expect(cockpit.activeTaskId).toBe('task_child_a');
    expect(cockpit.activeDagParentId).toBe('task_parent_1');
  });
});
