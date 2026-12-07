import fs from 'node:fs';
import path from 'node:path';
import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ExecutionTimeline from '../src/components/ExecutionTimeline.vue';
import LiveCanvasPanel from '../src/components/LiveCanvasPanel.vue';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import { useAuthStore } from '../src/stores/auth';
import { mapAuditEntriesToSSEEvents, useCockpitStore } from '../src/stores/cockpit';
import { FREE_BROWSE_PROFILE_ID } from '../src/utils/qrDecode';
import type {
  AllowlistProfile,
  ApprovalDetail,
  ApprovalSummary,
  RoleKind,
  TaskAuditBundleEntry,
  TaskSummary,
} from '../src/types/api';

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

function seedAuth(role: RoleKind = 'USER', userId = 'u_w29_3', username = 'op1') {
  const auth = useAuthStore();
  auth.token = `jwt_${userId}`;
  auth.user = {
    user_id: userId,
    username,
    tenant_id: 'tenant_a',
    role,
    display_name: role === 'ADMIN' ? '系统管理员' : '操作员',
    active: true,
  };
  return auth;
}

function makeTask(overrides: Partial<TaskSummary> = {}): TaskSummary {
  return {
    task_id: 'tk_w29_3_1',
    tenant_id: 'tenant_a',
    initiator_id: 'u_w29_3',
    initiator_role: 'USER',
    profile_id: 'site_a',
    credential_id: null,
    tier: 'balanced',
    instruction: '测试工作流操作',
    status: 'RUNNING',
    circuit_break_reason: '',
    steps_used: 2,
    vision_calls_used: 0,
    total_tokens: 150,
    total_cost_rmb: '0.0012',
    receipt_summary: {},
    error_message: '',
    security_reason: '',
    pending_approval_id: null,
    clarification_questions: [],
    created_at_iso: '2026-12-07T02:00:00Z',
    updated_at_iso: '2026-12-07T02:00:05Z',
    ...overrides,
  };
}

function makeApprovalSummary(approvalId: string, taskId: string): ApprovalSummary {
  return {
    approval_id: approvalId,
    task_id: taskId,
    tenant_id: 'tenant_a',
    profile_id: 'site_a',
    initiator_id: 'u_w29_3',
    status: 'PENDING',
    dual_review_required: false,
    approval_stage: 'AWAITING_FIRST',
    target_label: '提交报销单',
    page_url: 'https://site-a.local/submit',
    all_matched: true,
    total_diff_yuan: '0.00',
    issued_at_iso: '2026-12-07T02:00:05Z',
    expires_at_iso: '2099-12-07T02:10:05Z',
  };
}

function makeApprovalDetail(approvalId: string, taskId: string): ApprovalDetail {
  return {
    approval: makeApprovalSummary(approvalId, taskId),
    reconciliation: {
      checked_at_iso: '2026-12-07T02:00:05Z',
      all_matched: true,
      mismatched_fields: [],
      total_diff_yuan: '0.00',
      readback_digest: 'digest_ok',
      comparisons: [
        {
          field_key: 'amount_yuan',
          label: '报销金额',
          kind: 'decimal',
          expected_value: '100.00',
          actual_value: '100.00',
          matched: true,
          diff_yuan: '0.00',
          error: '',
        },
      ],
    },
    pending_action: {
      action: 'click',
      target_id: 52,
      reason: '点击提交报销单',
    },
    target_semantic: { role: 'button', name: '提交报销单' },
    roi_image_base64: 'iVBORw0KGgo=',
  };
}

describe('W29.3 · 挂起实时联动、切页草稿保留、快捷取消、画布稳态与费用/回放对齐', () => {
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

  it('1) l3_approval_required 与 task_status 并发到达时去重并立即同步待确认审批，支持 [250, 600]ms 有界兜底与切页清理', async () => {
    vi.useFakeTimers();
    const auth = seedAuth();
    const cockpit = useCockpitStore();

    let taskStatus: TaskSummary['status'] = 'RUNNING';
    let pendingAprId: string | null = null;
    let pendingList: ApprovalSummary[] = [];

    vi.spyOn(auth.client, 'issueStreamTicket').mockImplementation(async (id, ch) => ({
      ticket: `${ch}_${id}`,
      channel: ch,
      expires_in_sec: 60,
      expires_at_iso: '2026-12-07T02:00:00Z',
    }));
    const getTaskSpy = vi.spyOn(auth.client, 'getTask').mockImplementation(async (id) =>
      makeTask({ task_id: id, status: taskStatus, pending_approval_id: pendingAprId }),
    );
    const listPendingSpy = vi
      .spyOn(auth.client, 'listPendingApprovals')
      .mockImplementation(async () => pendingList);
    const getDetailSpy = vi
      .spyOn(auth.client, 'getApprovalDetail')
      .mockImplementation(async (aid) => makeApprovalDetail(aid, 'tk_suspend_sync'));

    await cockpit.selectTask('tk_suspend_sync');
    await Promise.resolve();
    await Promise.resolve();

    const es = FakeEventSource.instances[0];
    expect(es).toBeDefined();

    // 同批到达：先 l3_approval_required 再 task_status(PENDING_HUMAN_APPROVAL)，必须去重为 1 次刷新
    taskStatus = 'PENDING_HUMAN_APPROVAL';
    pendingAprId = 'apr_live_1';
    pendingList = [makeApprovalSummary('apr_live_1', 'tk_suspend_sync')];
    const baseGetCount = getTaskSpy.mock.calls.length;
    const basePendingCount = listPendingSpy.mock.calls.length;

    es.emit('l3_approval_required', { approval_id: 'apr_live_1', target_label: '提交报销单' }, 'e10');
    es.emit('task_status', { status: 'PENDING_HUMAN_APPROVAL', approval_id: 'apr_live_1' }, 'e11');
    await flushPromises();

    expect(getTaskSpy.mock.calls.length - baseGetCount).toBe(1);
    expect(listPendingSpy.mock.calls.length - basePendingCount).toBe(1);
    expect(getDetailSpy).toHaveBeenCalledWith('apr_live_1');
    expect(cockpit.activeTask?.status).toBe('PENDING_HUMAN_APPROVAL');
    expect(cockpit.activeApprovalId).toBe('apr_live_1');
    expect(cockpit.activeApprovalDetail?.approval.approval_id).toBe('apr_live_1');

    // 验证 WAITING_HUMAN_TAKEOVER / NEEDS_CLARIFICATION 状态滞后时的 [250, 600]ms 有界兜底
    taskStatus = 'RUNNING';
    pendingList = [];
    cockpit.activeApprovalId = null;
    cockpit.activeApprovalDetail = null;
    let pollAfterClr = 0;
    getTaskSpy.mockImplementation(async (id) => {
      pollAfterClr += 1;
      // 第 1 次在途（刚收到 SSE）滞后 RUNNING；第 2 次（250ms）仍滞后；第 3 次（+600ms）已落盘 NEEDS_CLARIFICATION
      const st: TaskSummary['status'] = pollAfterClr >= 3 ? 'NEEDS_CLARIFICATION' : 'RUNNING';
      return makeTask({
        task_id: id,
        status: st,
        clarification_questions: st === 'NEEDS_CLARIFICATION' ? ['请补充部门名称'] : [],
      });
    });

    es.emit('task_status', { status: 'NEEDS_CLARIFICATION' }, 'e12');
    await Promise.resolve();
    await Promise.resolve();
    expect(cockpit.activeTask?.status).toBe('RUNNING');

    await vi.advanceTimersByTimeAsync(260);
    await Promise.resolve();
    await Promise.resolve();
    expect(cockpit.activeTask?.status).toBe('RUNNING');

    await vi.advanceTimersByTimeAsync(610);
    await Promise.resolve();
    await Promise.resolve();
    expect(cockpit.activeTask?.status).toBe('NEEDS_CLARIFICATION');
    expect(cockpit.activeTask?.clarification_questions).toEqual(['请补充部门名称']);

    const callsAtSettled = pollAfterClr;
    await vi.advanceTimersByTimeAsync(3000);
    expect(pollAfterClr).toBe(callsAtSettled);

    // 验证 cleanupStreams() 会清理挂起兜底定时器，不产生过期回调
    pollAfterClr = 0;
    getTaskSpy.mockImplementation(async (id) => makeTask({ task_id: id, status: 'RUNNING' }));
    es.emit('takeover_required', { takeover_id: 'tk_99' }, 'e13');
    await Promise.resolve();
    cockpit.cleanupStreams();
    const callsAtCleanup = pollAfterClr;
    await vi.advanceTimersByTimeAsync(2000);
    expect(pollAfterClr).toBe(callsAtCleanup);
  });

  it('2) 下发草稿与 File[] 在切页重挂载期间纯内存保留且不被覆写，严禁写 WebStorage，resetWorkspace 彻底清空', async () => {
    const auth = seedAuth();
    const cockpit = useCockpitStore();

    const profiles: AllowlistProfile[] = [
      {
        profile_id: 'site_a',
        name: '站点A',
        track: 'live_demo',
        enabled: true,
        authorization_id: 'AUTH_A',
        valid_until: '2027-01-01',
        path_prefixes: ['/'],
        allowed_hosts: [{ kind: 'domain', pattern: 'site-a.local' }],
      },
    ];
    cockpit.allowlistProfiles = profiles;
    cockpit.credentialOptions = [
      {
        credential_id: 'cred_a',
        display_name: '默认账号A',
        allowlist_profile_id: 'site_a',
        status: 'active',
      },
    ];
    cockpit.tenantPolicy = {
      tenant_id: 'tenant_a',
      name: 'W29.3 租户',
      dual_review_enabled: false,
      dual_review_amount_threshold_yuan: null,
      strict_admin_approval: false,
      strict_allowlist_mode: false,
      allow_user_byok: true,
      free_browse_allow_private_ip: false,
    };
    vi.spyOn(auth.client, 'listTenantDictionaries').mockResolvedValue([]);

    const w1 = mount(TaskSubmitPanel);
    await flushPromises();

    // 用户手工切换到免配规则自由网址、录入指令与目标网址、选高精度、展开高级选项并挂载附件
    await w1.get('[data-testid="profile-select"]').setValue(FREE_BROWSE_PROFILE_ID);
    await w1.get('[data-testid="instruction-input"]').setValue('自动填报十月份差旅表单');
    await w1.get('[data-testid="start-url-input"]').setValue('https://www.wenjuan.com/s/test123');
    await w1.get('[data-testid="tier-radio-precision"]').setValue();

    const detailsEl = w1.get('[data-testid="advanced-options-details"]').element as HTMLDetailsElement;
    detailsEl.open = true;
    await w1.get('[data-testid="advanced-options-details"]').trigger('toggle');

    const fileInput = w1.get('[data-testid="attachment-input"]').element as HTMLInputElement;
    const sampleFile = new File(['dummy pdf'], 'travel-oct.pdf', { type: 'application/pdf' });
    Object.defineProperty(fileInput, 'files', {
      configurable: true,
      value: [sampleFile],
    });
    await w1.get('[data-testid="attachment-input"]').trigger('change');
    await flushPromises();

    // 严禁把草稿或文件写入 localStorage / sessionStorage
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);

    // 模拟切页销毁 TaskSubmitPanel，并在切回时重新刷入 profiles/credentials
    w1.unmount();
    cockpit.allowlistProfiles = [...profiles];
    cockpit.credentialOptions = [
      {
        credential_id: 'cred_a',
        display_name: '默认账号A',
        allowlist_profile_id: 'site_a',
        status: 'active',
      },
    ];

    const w2 = mount(TaskSubmitPanel);
    await flushPromises();

    expect((w2.get('[data-testid="profile-select"]').element as HTMLSelectElement).value).toBe(
      FREE_BROWSE_PROFILE_ID,
    );
    expect((w2.get('[data-testid="instruction-input"]').element as HTMLTextAreaElement).value).toBe(
      '自动填报十月份差旅表单',
    );
    expect((w2.get('[data-testid="start-url-input"]').element as HTMLInputElement).value).toBe(
      'https://www.wenjuan.com/s/test123',
    );
    expect((w2.get('[data-testid="tier-radio-precision"]').element as HTMLInputElement).checked).toBe(true);
    expect((w2.get('[data-testid="advanced-options-details"]').element as HTMLDetailsElement).open).toBe(true);
    expect(w2.text()).toContain('travel-oct.pdf');
    expect(cockpit.taskSubmitFiles.length).toBe(1);

    // 登出或切换账号 resetWorkspace 必须彻底清空草稿与待传 File[]
    w2.unmount();
    cockpit.resetWorkspace();
    await flushPromises();
    expect(cockpit.taskSubmitDraft.instruction).toBe('');
    expect(cockpit.taskSubmitDraft.selectedProfileId).toBe('builtin_range');
    expect(cockpit.taskSubmitDraft.advancedOpen).toBe(false);
    expect(cockpit.taskSubmitFiles).toEqual([]);
  });

  it('3) LiveCanvasPanel 顶部快捷取消与 TaskSubmitPanel 吸底取消复用同一 store 权限且取消期间防连点', async () => {
    const auth = seedAuth('USER', 'user_owner', 'op1');
    const cockpit = useCockpitStore();
    vi.spyOn(auth.client, 'listTenantDictionaries').mockResolvedValue([]);

    cockpit.activeTask = makeTask({
      task_id: 'tk_cancel_share',
      initiator_id: 'user_other',
      status: 'RUNNING',
    });

    const leftWrap = mount(TaskSubmitPanel);
    const liveWrap = mount(LiveCanvasPanel);
    await flushPromises();

    // 非本人任务（USER）：两侧均不可取消
    expect(cockpit.isActiveTaskCancellable).toBe(true);
    expect(cockpit.canOperateActiveTask).toBe(false);
    expect(leftWrap.findAll('[data-testid="cancel-task-btn"]')).toHaveLength(0);
    expect(liveWrap.find('[data-testid="live-cancel-task-btn"]').exists()).toBe(false);
    expect(leftWrap.find('[data-testid="submit-sticky-bar"]').exists()).toBe(true);

    // 切为本人 PENDING_HUMAN_APPROVAL 任务：发起页吸底栏仅存在 1 个 cancel-task-btn，切换至队列页后 .task-ops 仍仅存在 1 个 cancel-task-btn
    cockpit.activeTask = makeTask({
      task_id: 'tk_cancel_share',
      initiator_id: 'user_owner',
      status: 'PENDING_HUMAN_APPROVAL',
    });
    await flushPromises();

    expect(cockpit.canOperateActiveTask).toBe(true);
    expect(cockpit.isActiveTaskCancellable).toBe(true);
    expect(leftWrap.findAll('[data-testid="cancel-task-btn"]')).toHaveLength(1);
    await leftWrap.get('[data-testid="left-tab-tasks"]').trigger('click');
    await flushPromises();
    expect(leftWrap.findAll('[data-testid="cancel-task-btn"]')).toHaveLength(1);
    const liveBtn = liveWrap.get('[data-testid="live-cancel-task-btn"]');
    expect(liveBtn.text()).toBe('取消任务');

    let resolveCancel!: (t: TaskSummary) => void;
    const cancelSpy = vi.spyOn(cockpit, 'cancelActiveTask').mockImplementation(
      (id: string) =>
        new Promise<void>((resolve) => {
          resolveCancel = (t: TaskSummary) => {
            cockpit.activeTask = t;
            resolve();
          };
          void id;
        }),
    );

    await liveBtn.trigger('click');
    await liveBtn.trigger('click');
    expect(cancelSpy).toHaveBeenCalledTimes(1);
    expect((liveBtn.element as HTMLButtonElement).disabled).toBe(true);
    expect(liveBtn.text()).toBe('取消中...');

    resolveCancel(makeTask({ task_id: 'tk_cancel_share', initiator_id: 'user_owner', status: 'CANCELLED' }));
    await flushPromises();

    expect(cockpit.isActiveTaskCancellable).toBe(false);
    expect(liveWrap.find('[data-testid="live-cancel-task-btn"]').exists()).toBe(false);
    expect(leftWrap.find('[data-testid="cancel-task-btn"]').exists()).toBe(false);

    leftWrap.unmount();
    liveWrap.unmount();
  });

  it('4) 三栏自适应样式约束、任务卡 BYOK/MIXED/CATALOG 费用对齐、历史 COMPLETE 显示「完成」、单步 BYOK 降噪且零禁用词', async () => {
    const tokensCss = fs.readFileSync(
      path.resolve(__dirname, '../src/styles/tokens.css'),
      'utf-8',
    );
    expect(tokensCss).toContain('max-width: 1680px;');
    expect(tokensCss).toContain('minmax(300px, 330px) minmax(0, 1fr) minmax(320px, 350px)');

    const liveCanvasSrc = fs.readFileSync(
      path.resolve(__dirname, '../src/components/LiveCanvasPanel.vue'),
      'utf-8',
    );
    expect(liveCanvasSrc).toContain('border: 0;');
    expect(liveCanvasSrc).toContain('padding: 0;');
    expect(liveCanvasSrc).toContain('clamp(320px, 54vh, 560px)');

    const auth = seedAuth();
    const cockpit = useCockpitStore();
    cockpit.taskSubmitDraft.activeLeftTab = 'tasks';
    vi.spyOn(auth.client, 'listTenantDictionaries').mockResolvedValue([]);

    cockpit.tasks = [
      makeTask({
        task_id: 't_byok_ok',
        status: 'COMPLETED',
        model_source: 'BYOK',
        total_cost_rmb: '0.0000',
        tenant_cost_rmb: '0.0234',
        tenant_cost_status: 'MEASURED',
      }),
      makeTask({
        task_id: 't_byok_none',
        status: 'COMPLETED',
        model_source: 'BYOK',
        total_cost_rmb: '0.0000',
        tenant_cost_rmb: null,
        tenant_cost_status: 'UNMETERED',
      }),
      makeTask({
        task_id: 't_mixed',
        status: 'COMPLETED',
        model_source: 'MIXED',
        total_cost_rmb: '0.0020',
        tenant_cost_rmb: '0.0100',
        tenant_cost_status: 'MEASURED',
      }),
      makeTask({
        task_id: 't_catalog',
        status: 'COMPLETED',
        model_source: 'CATALOG',
        total_cost_rmb: '0.0018',
      }),
    ];

    const submitWrap = mount(TaskSubmitPanel);
    await flushPromises();
    const costTexts = submitWrap.findAll('[data-testid="task-item-cost"]').map((el) => el.text());
    expect(costTexts).toEqual([
      '自备估算 ¥0.0234',
      '自备未计量',
      '平台 ¥0.0020 + 自备估算 ¥0.0100',
      '¥0.0018',
    ]);
    expect(submitWrap.text()).not.toMatch(BANNED_TERM_RE);

    // 历史 AUDIT 转换与 ExecutionTimeline 渲染校验：COMPLETE -> 完成，BYOK 未计量单步不喧宾夺主
    const entries: TaskAuditBundleEntry[] = [
      {
        seq: 1,
        event_id: 'e1',
        task_id: 't_hist',
        step_index: 1,
        actor_role: 'AGENT',
        actor_id: 'planner',
        event_kind: 'ACTION_EXECUTED',
        target_url: 'https://site-a.local/form',
        payload_json: JSON.stringify({
          decision: 'ACT',
          action: 'click',
          target_id: 9,
          execution_status: 'SUCCEEDED',
          model_source: 'BYOK',
          cost_rmb: '0.0000',
          tenant_cost_rmb: null,
          tenant_cost_status: 'UNMETERED',
          note: '点击下一步',
        }),
        prev_hash: '',
        entry_hash: 'h1',
        created_at: '2026-12-07T02:00:01Z',
      },
      {
        seq: 2,
        event_id: 'e2',
        task_id: 't_hist',
        step_index: 2,
        actor_role: 'AGENT',
        actor_id: 'planner',
        event_kind: 'ACTION_EXECUTED',
        target_url: 'https://site-a.local/done',
        payload_json: JSON.stringify({
          decision: 'COMPLETE',
          action: null,
          target_id: null,
          execution_status: 'COMPLETED',
          model_source: 'BYOK',
          cost_rmb: '0.0000',
          tenant_cost_rmb: '0.0123',
          tenant_cost_status: 'MEASURED',
          note: '确认提交成功回执',
        }),
        prev_hash: 'h1',
        entry_hash: 'h2',
        created_at: '2026-12-07T02:00:05Z',
      },
      {
        seq: 3,
        event_id: 'e3',
        task_id: 't_hist',
        step_index: 3,
        actor_role: 'AGENT',
        actor_id: 'planner',
        event_kind: 'ACTION_EXECUTED',
        target_url: 'https://site-a.local/legacy-done',
        payload_json: JSON.stringify({
          action: null,
          execution_status: 'COMPLETED',
          model_source: 'CATALOG',
          cost_rmb: '0.0004',
        }),
        prev_hash: 'h2',
        entry_hash: 'h3',
        created_at: '2026-12-07T02:00:06Z',
      },
      {
        seq: 4,
        event_id: 'e4',
        task_id: 't_hist',
        step_index: 3,
        actor_role: 'AGENT',
        actor_id: 'planner',
        event_kind: 'TASK_COMPLETED',
        target_url: 'https://site-a.local/done',
        payload_json: JSON.stringify({
          receipt_summary: { summary: '全部完成' },
          model_source: 'BYOK',
          total_cost_rmb: '0.0000',
          tenant_cost_rmb: null,
          tenant_cost_status: 'UNMETERED',
        }),
        prev_hash: 'h3',
        entry_hash: 'h4',
        created_at: '2026-12-07T02:00:07Z',
      },
    ];

    cockpit.activeTask = makeTask({ task_id: 't_hist', status: 'COMPLETED' });
    cockpit.sseEvents = mapAuditEntriesToSSEEvents(entries, 't_hist');

    const tlWrap = mount(ExecutionTimeline);
    await flushPromises();
    const tlText = tlWrap.text();
    expect(tlText).toContain('完成 [COMPLETED] · 确认提交成功回执 | 步费 自备估算 ¥0.0123');
    expect(tlText).toContain('完成 [COMPLETED] | 步费 ¥0.0004');
    expect(tlText).not.toContain('step [COMPLETED]');
    expect(tlText).not.toContain('| 步费 自备未计量');
    expect(tlText).toContain('| 总费用 自备未计量');
    expect(tlText).not.toMatch(BANNED_TERM_RE);

    submitWrap.unmount();
    tlWrap.unmount();
  });
});
