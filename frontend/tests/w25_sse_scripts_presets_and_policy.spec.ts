import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import * as batchModelsApi from '../src/api/batch_and_models';
import ExecutionTimeline from '../src/components/ExecutionTimeline.vue';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type { DistilledScriptSummary, DistilledScriptVersionDetail, RoleKind, TenantPolicy } from '../src/types/api';
import AdminUsersView from '../src/views/AdminUsersView.vue';
import DistillView from '../src/views/DistillView.vue';
import ModelConfigView from '../src/views/ModelConfigView.vue';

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

function seedAuth(role: RoleKind = 'ADMIN', userId = 'u_w25_1') {
  const auth = useAuthStore();
  auth.token = 'jwt_w25';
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

describe('W25 · SSE去心跳/终态历史回显、模板重命名与归档、模型预设单价及自由访问私网开关', () => {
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
    (globalThis as Record<string, unknown>).EventSource = origEventSource;
    (globalThis as Record<string, unknown>).WebSocket = origWebSocket;
  });

  it('cockpit + ExecutionTimeline：忽略 heartbeat、终态任务走审计历史回显不建长连、运行转终态断开连接并保留进度', async () => {
    const auth = seedAuth('USER', 'u_op1');
    const cockpit = useCockpitStore();

    const getTaskSpy = vi.spyOn(auth.client, 'getTask').mockImplementation(async (id: string) => ({
      task_id: id,
      tenant_id: 'tenant_a',
      initiator_id: 'u_op1',
      initiator_role: 'USER',
      profile_id: 'builtin_range',
      credential_id: null,
      tier: 'balanced',
      instruction: '测试任务',
      status: id === 'tk_done' ? 'COMPLETED' : 'RUNNING',
      steps_used: 2,
      vision_calls_used: 0,
      total_tokens: 120,
      total_cost_rmb: '0.0020',
      pending_approval_id: null,
      circuit_break_reason: null,
      security_reason: null,
      error_message: null,
      created_at_iso: '2026-12-03T01:00:00Z',
      updated_at_iso: '2026-12-03T01:05:00Z',
    }));

    const ticketSpy = vi
      .spyOn(auth.client, 'issueStreamTicket')
      .mockImplementation(async (taskId: string, channel: 'sse' | 'ws') => ({
        ticket: `${channel}_tk_${taskId}`,
        channel,
        expires_in_sec: 60,
        expires_at_iso: '2026-12-03T01:10:00Z',
      }));

    const bundleSpy = vi.spyOn(auth.client, 'getTaskAuditBundle').mockResolvedValue({
      task_id: 'tk_done',
      chain_verification: { valid: true },
      entries: [
        {
          seq: 1,
          event_id: 'ev1',
          task_id: 'tk_done',
          step_index: 0,
          actor_role: 'USER',
          actor_id: 'u_op1',
          event_kind: 'TASK_STARTED',
          target_url: 'https://mock.range.local/login',
          payload_json: JSON.stringify({ profile_id: 'builtin_range' }),
          prev_hash: '',
          entry_hash: 'h1',
          created_at: '2026-12-03T01:00:01Z',
        },
        {
          seq: 2,
          event_id: 'ev2',
          task_id: 'tk_done',
          step_index: 1,
          actor_role: 'AGENT',
          actor_id: 'planner',
          event_kind: 'ACTION_EXECUTED',
          target_url: 'https://mock.range.local/form',
          payload_json: JSON.stringify({ action: 'fill', target_id: 3, execution_status: 'SUCCEEDED', note: '填写金额' }),
          prev_hash: 'h1',
          entry_hash: 'h2',
          created_at: '2026-12-03T01:00:05Z',
        },
        {
          seq: 3,
          event_id: 'ev3',
          task_id: 'tk_done',
          step_index: 2,
          actor_role: 'USER',
          actor_id: 'u_op1',
          event_kind: 'FRAME_CAPTURED',
          target_url: 'https://mock.range.local/form',
          payload_json: JSON.stringify({}),
          frame_id: 'frm_w25_1',
          prev_hash: 'h2',
          entry_hash: 'h3',
          created_at: '2026-12-03T01:00:07Z',
        },
        {
          seq: 4,
          event_id: 'ev4',
          task_id: 'tk_done',
          step_index: 2,
          actor_role: 'AGENT',
          actor_id: 'planner',
          event_kind: 'L3_APPROVAL_REQUESTED',
          target_url: 'https://mock.range.local/submit',
          payload_json: JSON.stringify({
            approval_id: 'apr_w25_1',
            target_label: '确认付款',
            dual_review_required: false,
          }),
          prev_hash: 'h3',
          entry_hash: 'h4',
          created_at: '2026-12-03T01:00:08Z',
        },
        {
          seq: 5,
          event_id: 'ev5',
          task_id: 'tk_done',
          step_index: 2,
          actor_role: 'ADMIN',
          actor_id: 'u_adm1',
          event_kind: 'L3_APPROVAL_DECISION',
          target_url: 'https://mock.range.local/submit',
          payload_json: JSON.stringify({
            approval_id: 'apr_w25_1',
            approval_stage: 'SINGLE',
            decision: 'APPROVE',
            approver_id: 'u_adm1',
          }),
          prev_hash: 'h4',
          entry_hash: 'h5',
          created_at: '2026-12-03T01:00:09Z',
        },
        {
          seq: 6,
          event_id: 'ev6',
          task_id: 'tk_done',
          step_index: 2,
          actor_role: 'USER',
          actor_id: 'u_op1',
          event_kind: 'TASK_FAILED',
          target_url: 'https://mock.range.local/submit',
          payload_json: JSON.stringify({
            reason: 'CIRCUIT_BROKEN',
            circuit_break_reason: 'MAX_STEPS',
            detail: '达到最大操作步数',
          }),
          prev_hash: 'h5',
          entry_hash: 'h6',
          created_at: '2026-12-03T01:00:09Z',
        },
        {
          seq: 7,
          event_id: 'ev7',
          task_id: 'tk_done',
          step_index: 2,
          actor_role: 'AGENT',
          actor_id: 'planner',
          event_kind: 'TASK_COMPLETED',
          target_url: 'https://mock.range.local/done',
          payload_json: JSON.stringify({ receipt_summary: { receipt_no: 'RC-2026' }, total_cost_rmb: '0.0020' }),
          prev_hash: 'h6',
          entry_hash: 'h7',
          created_at: '2026-12-03T01:00:10Z',
        },
      ],
    });
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([]);

    // 1) 选中终态任务：不发 stream-ticket，不建立 SSE/WS，改走审计历史回显
    await cockpit.selectTask('tk_done');
    await flushPromises();
    expect(ticketSpy).not.toHaveBeenCalled();
    expect(bundleSpy).toHaveBeenCalledWith('tk_done');
    expect(FakeEventSource.instances.length).toBe(0);
    expect(cockpit.sseEvents.length).toBe(7);
    expect(cockpit.sseEvents[3].event).toBe('l3_approval_required');
    expect(cockpit.sseEvents[4].event).toBe('l3_approval_resolved');
    expect(cockpit.sseEvents[5].event).toBe('circuit_broken');
    expect(cockpit.sseEvents[5].payload.reason).toBe('MAX_STEPS');

    const timelineDone = mount(ExecutionTimeline);
    await flushPromises();
    const doneText = timelineDone.text();
    expect(doneText).toContain('历史执行记录（已结束）');
    expect(doneText).toContain('任务已启动');
    expect(doneText).toContain('执行画面已留存');
    expect(doneText).toContain('apr_w25_1');
    expect(doneText).toContain('确认付款');
    expect(doneText).toContain('https://mock.range.local/submit');
    expect(doneText).toContain('u_adm1');
    expect(doneText).toContain('保护性中止：');
    expect(doneText).toContain('达到最大操作步数');
    expect(doneText).toContain('RC-2026');
    expect(doneText).not.toContain('未知状态');
    expect(doneText).not.toContain('{');
    expect(doneText).not.toMatch(BANNED_TERM_RE);
    timelineDone.unmount();

    // 2) 选中运行中任务：建 SSE/WS，heartbeat 被忽略，收到 task_completed 后断开连接并保留历史进度
    await cockpit.selectTask('tk_live');
    await flushPromises();
    expect(FakeEventSource.instances.length).toBe(1);
    expect(FakeWebSocket.instances.length).toBe(1);
    const liveEs = FakeEventSource.instances[0];
    const liveWs = FakeWebSocket.instances[0];

    liveEs.emit('heartbeat', { ts: '2026-12-03T01:05:01Z' }, 'hb_1');
    liveEs.emit(
      'step_trace',
      { action: 'click', target_id: 5, execution_status: 'SUCCEEDED', note: '点击查询' },
      'st_1',
    );
    expect(cockpit.sseEvents.length).toBe(1);
    expect(cockpit.sseEvents.some((e) => e.event === 'heartbeat')).toBe(false);

    const timelineLive = mount(ExecutionTimeline);
    await flushPromises();
    expect(timelineLive.text()).not.toContain('连接保活');
    expect(timelineLive.text()).toContain('点击查询');

    getTaskSpy.mockResolvedValueOnce({
      task_id: 'tk_live',
      tenant_id: 'tenant_a',
      initiator_id: 'u_op1',
      initiator_role: 'USER',
      profile_id: 'builtin_range',
      credential_id: null,
      tier: 'balanced',
      instruction: '测试任务',
      status: 'COMPLETED',
      steps_used: 3,
      vision_calls_used: 0,
      total_tokens: 200,
      total_cost_rmb: '0.0030',
      pending_approval_id: null,
      circuit_break_reason: null,
      security_reason: null,
      error_message: null,
      created_at_iso: '2026-12-03T01:00:00Z',
      updated_at_iso: '2026-12-03T01:06:00Z',
    });

    liveEs.emit('task_completed', { receipt_summary: { receipt_no: 'RC-LIVE' }, total_cost_rmb: '0.0030' }, 'end_1');
    await flushPromises();
    expect(liveEs.closed).toBe(true);
    expect(liveWs.closed).toBe(true);
    expect(cockpit.sseEvents.length).toBe(2);
    expect(timelineLive.text()).toContain('RC-LIVE');
    expect(timelineLive.text()).not.toMatch(BANNED_TERM_RE);
    timelineLive.unmount();

    // 3) 竞态防串扰：快速切换 tk_slow -> tk_fast 后，tk_slow 迟到响应不覆盖 tk_fast
    let resolveSlow!: (v: Awaited<ReturnType<typeof auth.client.getTask>>) => void;
    getTaskSpy.mockImplementation((id: string) => {
      if (id === 'tk_slow') {
        return new Promise((res) => {
          resolveSlow = res;
        });
      }
      return Promise.resolve({
        task_id: 'tk_fast',
        tenant_id: 'tenant_a',
        initiator_id: 'u_op1',
        initiator_role: 'USER',
        profile_id: 'builtin_range',
        credential_id: null,
        tier: 'balanced',
        instruction: 'fast',
        status: 'COMPLETED',
        steps_used: 1,
        vision_calls_used: 0,
        total_tokens: 10,
        total_cost_rmb: '0.0001',
        pending_approval_id: null,
        circuit_break_reason: null,
        security_reason: null,
        error_message: null,
        created_at_iso: '2026-12-03T01:00:00Z',
        updated_at_iso: '2026-12-03T01:01:00Z',
      });
    });
    const slowP = cockpit.selectTask('tk_slow');
    const fastP = cockpit.selectTask('tk_fast');
    await fastP;
    resolveSlow({
      task_id: 'tk_slow',
      tenant_id: 'tenant_a',
      initiator_id: 'u_op1',
      initiator_role: 'USER',
      profile_id: 'builtin_range',
      credential_id: null,
      tier: 'balanced',
      instruction: 'slow',
      status: 'RUNNING',
      steps_used: 0,
      vision_calls_used: 0,
      total_tokens: 0,
      total_cost_rmb: '0.0000',
      pending_approval_id: null,
      circuit_break_reason: null,
      security_reason: null,
      error_message: null,
      created_at_iso: '2026-12-03T01:00:00Z',
      updated_at_iso: '2026-12-03T01:01:00Z',
    });
    await slowP;
    expect(cockpit.activeTaskId).toBe('tk_fast');
    expect(cockpit.activeTask?.task_id).toBe('tk_fast');
  });

  it('DistillView：按 updated_at_iso 排序、重命名、折叠步骤明细与确认归档删除且零禁用词', async () => {
    seedAuth('ADMIN', 'u_adm1');
    const scriptsState: DistilledScriptSummary[] = [
      {
        script_id: 'tpl_alpha',
        tenant_id: 'tenant_a',
        name: '旧供应商对账模板',
        profile_id: 'builtin_range',
        published_version: 1,
        latest_version: 1,
        pending_proposal_version: null,
        required_params: [],
        updated_at_iso: '2026-12-03T02:00:00Z',
      },
      {
        script_id: 'tpl_beta',
        tenant_id: 'tenant_a',
        name: '早先模板',
        profile_id: 'builtin_range',
        published_version: null,
        latest_version: 1,
        pending_proposal_version: null,
        required_params: [],
        updated_at_iso: '2026-12-01T02:00:00Z',
      },
    ];
    const verDetail: DistilledScriptVersionDetail = {
      script_id: 'tpl_alpha',
      tenant_id: 'tenant_a',
      version: 1,
      status: 'PUBLISHED',
      name: '旧供应商对账模板',
      profile_id: 'builtin_range',
      source_task_id: 'tk_s1',
      last_seen_task_id: 'tk_s1',
      parent_version: null,
      occurrence_count: 1,
      amount_columns: [],
      quantity_columns: [],
      allow_business_vault_fields: false,
      content_sha256: 'abc123def456abc123',
      required_params: [],
      steps: [
        {
          step_index: 1,
          action: 'fill',
          locator: { role: 'textbox', accessible_name: '供应商名称', expected_phase: 'BUSINESS' },
          matched_field_key: 'vendor',
          action_value_template: '{{vendor}}',
        },
        {
          step_index: 2,
          action: 'click',
          locator: { role: 'button', accessible_name: '确认提交', expected_phase: 'BUSINESS' },
        },
      ],
      diff_summary: null,
      created_at_iso: '2026-12-03T02:00:00Z',
      updated_at_iso: '2026-12-03T02:00:00Z',
    };

    vi.spyOn(analyticsApi, 'fetchScripts').mockImplementation(async () => [...scriptsState]);
    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValue({
      from: '2026-11-26T00:00:00Z',
      to: '2026-12-03T23:59:59Z',
      timezone: 'UTC',
      total_tasks: 2,
      status_counts: { COMPLETED: 2 },
      tier_counts: { balanced: 2 },
      total_cost_rmb: '0.0100',
      steps_total: 4,
      ax_tree_steps: 4,
      vision_calls: 0,
      replay_task_count: 1,
      script_count: scriptsState.length,
      proposal_count: 0,
    });
    vi.spyOn(analyticsApi, 'fetchScriptVersions').mockResolvedValue([verDetail]);
    const renameSpy = vi.spyOn(analyticsApi, 'renameScript').mockImplementation(async (sid, name) => {
      const hit = scriptsState.find((s) => s.script_id === sid)!;
      hit.name = name;
      hit.updated_at_iso = '2026-12-03T03:00:00Z';
      verDetail.name = name;
      return { ...hit };
    });
    const archiveSpy = vi.spyOn(analyticsApi, 'archiveScript').mockImplementation(async (sid) => {
      const idx = scriptsState.findIndex((s) => s.script_id === sid);
      if (idx >= 0) scriptsState.splice(idx, 1);
      return { status: 'archived', script_id: sid };
    });

    await router.push('/distill');
    await router.isReady();
    const wrap = mount(DistillView, { global: { plugins: [router] } });
    await flushPromises();

    expect(wrap.text()).toContain('查看录制步骤（2 步）');
    expect(wrap.find('[data-testid="version-steps-v1"]').text()).toContain('供应商名称');
    expect(wrap.find('[data-testid="version-steps-v1"]').text()).toContain('业务操作');

    // 重命名
    await wrap.find('[data-testid="rename-script-btn"]').trigger('click');
    await wrap.find('[data-testid="rename-script-input"]').setValue('月度供应商核销模板');
    await wrap.find('[data-testid="rename-script-save-btn"]').trigger('click');
    await flushPromises();
    expect(renameSpy).toHaveBeenCalledWith('tpl_alpha', '月度供应商核销模板');
    expect(wrap.text()).toContain('月度供应商核销模板');

    // 删除归档（带二次确认）
    await wrap.find('[data-testid="archive-script-btn"]').trigger('click');
    expect(wrap.find('[data-testid="archive-script-confirm-box"]').text()).toContain('历史操作记录仍保留');
    await wrap.find('[data-testid="archive-script-confirm-btn"]').trigger('click');
    await flushPromises();
    expect(archiveSpy).toHaveBeenCalledWith('tpl_alpha');
    expect(wrap.text()).toContain('已删除模板「月度供应商核销模板」');
    expect(wrap.find('table').text()).not.toContain('tpl_alpha');
    expect(wrap.find('table').text()).not.toContain('月度供应商核销模板');
    expect(wrap.text()).not.toMatch(BANNED_TERM_RE);
    wrap.unmount();
  });

  it('ModelConfigView：5 套预设文本与视觉同填且不自动填单价；按模型优先对齐参考单价', async () => {
    seedAuth('ADMIN', 'u_adm_mc');
    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue({
      default_env: 'demo',
      platform_models: [],
    });
    vi.spyOn(batchModelsApi, 'fetchTenantModelConfig').mockResolvedValue({
      tenant_id: 'tenant_a',
      stored: {
        configured: false,
        enabled: true,
        model_source: 'CATALOG',
        preferred_channel_env: null,
        text_model: null,
        vision_model: null,
        custom_base_url: null,
        has_api_key: false,
        api_key_masked: null,
        require_byok_vision: false,
        default_tier: null,
        default_max_steps: null,
        default_max_vision_calls: null,
        default_max_total_tokens: null,
        default_max_cost_rmb: null,
        tenant_price_in_per_1k: null,
        tenant_price_out_per_1k: null,
        updated_at_iso: null,
      },
      effective: {
        channel_env: 'demo',
        model_source: 'CATALOG',
        endpoint_host: 'api.siliconflow.cn',
        text_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
        vision_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
        vision_route_source: 'PLATFORM_FALLBACK',
        vision_fallback_channel: 'demo/vision',
        vision_fallback_endpoint_host: 'api.siliconflow.cn',
        require_byok_vision: false,
        default_tier: 'balanced',
        default_max_steps: 25,
        default_max_vision_calls: 6,
        default_max_total_tokens: 300000,
        default_max_cost_rmb: '2.0000',
        price_in_per_1k: '0.0020',
        price_out_per_1k: '0.0080',
        cost_source: 'PLATFORM_CATALOG',
        field_sources: {},
      },
    });
    vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfigs').mockResolvedValue({
      tenant_id: 'tenant_a',
      allow_user_byok: true,
      items: [],
      total: 0,
      limit: 20,
      offset: 0,
    });

    await router.push('/model-config');
    await router.isReady();
    const wrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    const cases = [
      { key: 'deepseek', model: 'deepseek-flash', inP: '2.0000', outP: '8.0000' },
      { key: 'siliconflow', model: 'deepseek-ai/DeepSeek-V4.1-Flash', inP: '2.0000', outP: '8.0000' },
      { key: 'zhipu', model: 'GLM-5.3-Flash', inP: '0.8000', outP: '2.8000' },
      { key: 'qwen', model: 'qwen4-max', inP: '10.0000', outP: '30.0000' },
      { key: 'kimi', model: 'kimi-k3.1-pro', inP: '13.0000', outP: '68.0000' },
    ];

    for (const c of cases) {
      await wrap.find('[data-testid="clear-price-btn"]').trigger('click');
      await wrap.find(`[data-testid="preset-tpl-${c.key}"]`).trigger('click');
      expect((wrap.find('[data-testid="text-model-input"]').element as HTMLInputElement).value).toBe(c.model);
      expect((wrap.find('[data-testid="vision-model-input"]').element as HTMLInputElement).value).toBe(c.model);
      // W21 纪律：点预设绝不自动填单价
      expect((wrap.find('[data-testid="tenant-price-in-input"]').element as HTMLInputElement).value).toBe('');
      await wrap.find('[data-testid="fill-ref-price-btn"]').trigger('click');
      expect((wrap.find('[data-testid="tenant-price-in-input"]').element as HTMLInputElement).value).toBe(c.inP);
      expect((wrap.find('[data-testid="tenant-price-out-input"]').element as HTMLInputElement).value).toBe(c.outP);
    }

    // 精确正则先后顺序：kimi-k3.1-pro-highspeed、glm-5.3-flashx、qwen3.8-flash（元 / 百万 Tokens）
    await wrap.find('[data-testid="text-model-input"]').setValue('kimi-k3.1-pro-highspeed');
    await wrap.find('[data-testid="fill-ref-price-btn"]').trigger('click');
    expect((wrap.find('[data-testid="tenant-price-in-input"]').element as HTMLInputElement).value).toBe('26.0000');
    expect((wrap.find('[data-testid="tenant-price-out-input"]').element as HTMLInputElement).value).toBe('136.0000');

    await wrap.find('[data-testid="text-model-input"]').setValue('glm-5.3-flashx');
    await wrap.find('[data-testid="fill-ref-price-btn"]').trigger('click');
    expect((wrap.find('[data-testid="tenant-price-in-input"]').element as HTMLInputElement).value).toBe('2.0000');
    expect((wrap.find('[data-testid="tenant-price-out-input"]').element as HTMLInputElement).value).toBe('7.0000');

    await wrap.find('[data-testid="text-model-input"]').setValue('qwen3.8-flash');
    await wrap.find('[data-testid="fill-ref-price-btn"]').trigger('click');
    expect((wrap.find('[data-testid="tenant-price-in-input"]').element as HTMLInputElement).value).toBe('0.8000');
    expect((wrap.find('[data-testid="tenant-price-out-input"]').element as HTMLInputElement).value).toBe('2.7000');

    wrap.unmount();
  });

  it('AdminUsersView：自由访问允许内网/局域网地址子开关（严格模式禁用、自由模式切换、零禁用词）', async () => {
    const auth = seedAuth('ADMIN', 'u_adm_p');
    let polState: TenantPolicy = {
      tenant_id: 'tenant_a',
      name: '租户A',
      dual_review_enabled: false,
      dual_review_amount_threshold_yuan: null,
      strict_admin_approval: false,
      strict_allowlist_mode: true,
      allow_user_byok: true,
      free_browse_allow_private_ip: null,
      effective_free_browse_allow_private_ip: true,
      updated_at_iso: '2026-12-03T01:00:00Z',
    };
    vi.spyOn(auth.client, 'listTenantUsers').mockResolvedValue([]);
    vi.spyOn(auth.client, 'getTenantPolicy').mockImplementation(async () => ({ ...polState }));
    vi.spyOn(auth.client, 'getTenantBranding').mockResolvedValue({
      tenant_id: 'tenant_a',
      brand_title: '',
      brand_subtitle: '',
      brand_logo_data_url: null,
      brand_theme: 'light',
      updated_at_iso: '',
    });
    vi.spyOn(auth.client, 'listTenantDictionaries').mockResolvedValue([]);
    const updatePolSpy = vi.spyOn(auth.client, 'updateTenantPolicy').mockImplementation(async (patch) => {
      if (patch.strict_allowlist_mode !== undefined) {
        polState.strict_allowlist_mode = patch.strict_allowlist_mode;
      }
      if ('free_browse_allow_private_ip' in patch) {
        polState.free_browse_allow_private_ip = patch.free_browse_allow_private_ip ?? null;
        polState.effective_free_browse_allow_private_ip =
          patch.free_browse_allow_private_ip ?? true;
      }
      return { ...polState };
    });

    await router.push('/admin/users');
    await router.isReady();
    const wrap = mount(AdminUsersView, { global: { plugins: [router] } });
    await flushPromises();

    // 严格模式下子开关置灰并提示
    const onBtn = wrap.find('[data-testid="toggle-free-browse-private-ip-on"]').element as HTMLButtonElement;
    const offBtn = wrap.find('[data-testid="toggle-free-browse-private-ip-off"]').element as HTMLButtonElement;
    expect(onBtn.disabled).toBe(true);
    expect(offBtn.disabled).toBe(true);
    expect(wrap.find('[data-testid="free-browse-private-ip-policy-row"]').text()).toContain('当前为严格规则模式');

    // 关闭严格模式后解锁子开关，切为仅公网 -> 允许内网
    await wrap.find('[data-testid="toggle-strict-allowlist-off"]').trigger('click');
    await flushPromises();
    expect(offBtn.disabled).toBe(false);

    await wrap.find('[data-testid="toggle-free-browse-private-ip-off"]').trigger('click');
    await flushPromises();
    expect(updatePolSpy).toHaveBeenCalledWith({ free_browse_allow_private_ip: false });

    await wrap.find('[data-testid="toggle-free-browse-private-ip-on"]').trigger('click');
    await flushPromises();
    expect(updatePolSpy).toHaveBeenCalledWith({ free_browse_allow_private_ip: true });
    expect(wrap.text()).not.toMatch(BANNED_TERM_RE);
    wrap.unmount();
  });
});
