import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as batchModelsApi from '../src/api/batch_and_models';
import { ApiClient } from '../src/api/client';
import { TaskSSEClient } from '../src/api/sse';
import { TaskLiveWSClient } from '../src/api/ws';
import LiveCanvasPanel from '../src/components/LiveCanvasPanel.vue';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type {
  AdminUserModelConfigListResponse,
  RoleKind,
  TaskRecord,
  TenantModelCatalogResponse,
  TenantModelConfigResponse,
  UserModelConfigResponse,
  UserProfile,
} from '../src/types/api';
import ModelConfigView from '../src/views/ModelConfigView.vue';

function seedAuth(role: RoleKind = 'USER', userId = 'u_w27', username = 'op1'): UserProfile {
  const auth = useAuthStore();
  auth.token = ['jwt', 'w27', userId].join('_');
  const user: UserProfile = {
    user_id: userId,
    username,
    tenant_id: 'tenant_a',
    role,
    display_name: role === 'ADMIN' ? '系统管理员' : '操作员',
    active: true,
  };
  auth.user = user;
  return user;
}

function makeTask(overrides: Partial<TaskRecord> = {}): TaskRecord {
  return {
    task_id: 'task_w27_1',
    tenant_id: 'tenant_a',
    initiator_id: 'u_w27',
    initiator_role: 'USER',
    profile_id: 'builtin_range',
    credential_id: '',
    tier: 'balanced',
    instruction: '测试异步交互',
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
    created_at_iso: '2026-12-04T08:00:00Z',
    updated_at_iso: '2026-12-04T08:00:10Z',
    ...overrides,
  };
}

function makeCatalog(): TenantModelCatalogResponse {
  return {
    default_env: 'demo',
    offpeak_window_utc: '18:00-00:00',
    offpeak_active: false,
    strict_inner_model_only: false,
    platform_models: [],
    tenant_custom_models: [],
    default_tier: 'balanced',
    tier_defaults: [],
  };
}

function makeTenantConfig(overrides: {
  stored?: Partial<TenantModelConfigResponse['stored']>;
  effective?: Partial<TenantModelConfigResponse['effective']>;
} = {}): TenantModelConfigResponse {
  return {
    stored: {
      tenant_id: 'tenant_a',
      configured: true,
      enabled: true,
      preferred_channel_env: null,
      text_model: 'model-a',
      vision_model: 'model-a',
      model_source: 'BYOK',
      require_byok_vision: false,
      custom_base_url: 'https://api.provider-a.example/v1',
      has_custom_api_key: true,
      api_key_masked: '****1111',
      default_tier: 'balanced',
      default_max_steps: 0,
      default_max_vision_calls: 0,
      default_max_total_tokens: 0,
      default_max_cost_rmb: '0.0000',
      tenant_price_in_per_1k: null,
      tenant_price_out_per_1k: null,
      updated_at_iso: '2026-12-04T08:00:00Z',
      updated_by: 'u_w27',
      ...overrides.stored,
    },
    effective: {
      channel_env: 'demo',
      text_model: 'model-a',
      vision_model: 'model-a',
      model_source: 'BYOK',
      custom_base_url: 'https://api.provider-a.example/v1',
      require_byok_vision: false,
      vision_route_source: 'BYOK',
      vision_fallback_channel: 'demo/vision',
      vision_fallback_endpoint_host: 'api.siliconflow.cn',
      byok_vision_ready: true,
      default_tier: 'balanced',
      default_max_steps: 0,
      default_max_vision_calls: 0,
      default_max_total_tokens: 0,
      default_max_cost_rmb: '0.0000',
      strict_inner_model_only: false,
      field_sources: {
        custom_base_url: 'TENANT_CUSTOM',
        text_model: 'TENANT_CUSTOM',
        vision_model: 'TENANT_CUSTOM',
      },
      ...overrides.effective,
    },
    source: 'TENANT_CUSTOM',
  };
}

describe('W27 · 澄清/交回异步化、接管防连点与切换服务商密钥隔离', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('ApiClient.clarifyTask 与 completeTakeover 默认附带 wait_for_completion=false 且支持覆盖为 true', async () => {
    const urls: string[] = [];
    const fetchSpy = vi.fn(async (input: RequestInfo | URL) => {
      urls.push(typeof input === 'string' ? input : input instanceof Request ? input.url : String(input));
      return new Response(JSON.stringify({ task: makeTask({ status: 'RUNNING' }) }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });
    vi.stubGlobal('fetch', fetchSpy);

    const client = new ApiClient(() => 'jwt_w27', () => {});
    await client.clarifyTask('t_1', '补充信息');
    await client.clarifyTask('t_2', '带附件', [new File(['a'], 'a.txt', { type: 'text/plain' })], true);
    await client.completeTakeover('t_3');
    await client.completeTakeover('t_4', '同步交回', true);

    expect(urls[0]).toContain('/api/v1/tasks/t_1/clarify?wait_for_completion=false');
    expect(urls[1]).toContain('/api/v1/tasks/t_2/clarify?wait_for_completion=true');
    expect(urls[2]).toContain('/api/v1/tasks/t_3/takeover/complete?wait_for_completion=false');
    expect(urls[3]).toContain('/api/v1/tasks/t_4/takeover/complete?wait_for_completion=true');
    vi.unstubAllGlobals();
  });

  it('TaskSubmitPanel 澄清提交期间禁用按钮并展示加载文案，LiveCanvasPanel 防连点并处理 SSE takeover_required 报错', async () => {
    seedAuth('USER', 'u_w27', 'op1');
    const auth = useAuthStore();
    const cockpit = useCockpitStore();

    // 1) 澄清按钮加载禁用态
    cockpit.activeTaskId = 'task_clr_ui';
    cockpit.activeTask = makeTask({
      task_id: 'task_clr_ui',
      status: 'NEEDS_CLARIFICATION',
      clarification_questions: ['请填写批次号'],
    });
    let resolveClarify!: () => void;
    vi.spyOn(cockpit, 'submitClarification').mockImplementation(
      () =>
        new Promise<void>((res) => {
          resolveClarify = res;
        }),
    );

    const submitWrap = mount(TaskSubmitPanel);
    await submitWrap.find('[data-testid="clarify-input-请填写批次号"]').setValue('B-2026');
    const clrBtn = submitWrap.find('[data-testid="clarify-submit-btn"]');
    await clrBtn.trigger('click');
    expect((clrBtn.element as HTMLButtonElement).disabled).toBe(true);
    expect(clrBtn.text()).toContain('正在提交并继续...');
    resolveClarify();
    await flushPromises();
    expect((clrBtn.element as HTMLButtonElement).disabled).toBe(false);
    expect(clrBtn.text()).toContain('提交补充信息并继续');
    submitWrap.unmount();

    // 2) 手动接管已请求态保持禁用直到进入接管态/非活跃态 + 交回加载态
    cockpit.activeTaskId = 'task_tk_ui';
    cockpit.activeTask = makeTask({ task_id: 'task_tk_ui', status: 'RUNNING' });
    vi.spyOn(auth.client, 'requestTakeover').mockResolvedValue(
      makeTask({ task_id: 'task_tk_ui', status: 'RUNNING' }),
    );
    vi.spyOn(auth.client, 'listTasks').mockResolvedValue([
      makeTask({ task_id: 'task_tk_ui', status: 'RUNNING' }),
    ]);

    const liveWrap = mount(LiveCanvasPanel);
    await flushPromises();
    const reqBtn = liveWrap.find('[data-testid="request-takeover-btn"]');
    await reqBtn.trigger('click');
    await flushPromises();
    expect(cockpit.manualTakeoverPendingTaskId).toBe('task_tk_ui');
    expect((liveWrap.find('[data-testid="request-takeover-btn"]').element as HTMLButtonElement).disabled).toBe(true);
    expect(liveWrap.find('[data-testid="request-takeover-btn"]').text()).toContain(
      '已请求人工接管，等待当前步完成...',
    );

    // 切入 WAITING_HUMAN_TAKEOVER 后清理 pending 态，且点击交回出现 takeoverCompleting 禁用态
    cockpit.activeTask = makeTask({ task_id: 'task_tk_ui', status: 'WAITING_HUMAN_TAKEOVER' });
    vi.spyOn(auth.client, 'listTasks').mockResolvedValue([
      makeTask({ task_id: 'task_tk_ui', status: 'WAITING_HUMAN_TAKEOVER' }),
    ]);
    let resolveComplete!: (t: TaskRecord) => void;
    vi.spyOn(auth.client, 'completeTakeover').mockImplementation(
      () =>
        new Promise<TaskRecord>((res) => {
          resolveComplete = res;
        }),
    );
    await flushPromises();
    const compBtn = liveWrap.find('[data-testid="complete-takeover-btn"]');
    await compBtn.trigger('click');
    expect((compBtn.element as HTMLButtonElement).disabled).toBe(true);
    expect(compBtn.text()).toContain('正在交回执行...');
    resolveComplete(makeTask({ task_id: 'task_tk_ui', status: 'WAITING_HUMAN_TAKEOVER' }));
    await flushPromises();
    expect((liveWrap.find('[data-testid="complete-takeover-btn"]').element as HTMLButtonElement).disabled).toBe(false);
    expect(cockpit.streamNotice).toContain('正在后台核验');

    // 3) SSE takeover_required 携带 error_message 时更新控制告警与提示并触发任务刷新
    const origEventSource = globalThis.EventSource;
    const listeners = new Map<string, Array<(ev: Event) => void>>();
    class MockEventSource {
      static CONNECTING = 0;
      static OPEN = 1;
      static CLOSED = 2;
      readyState = 1;
      onopen: ((ev: Event) => unknown) | null = null;
      onerror: ((ev: Event) => unknown) | null = null;
      constructor(_url: string) {
        queueMicrotask(() => this.onopen?.(new Event('open')));
      }
      addEventListener(type: string, cb: (ev: Event) => void) {
        const list = listeners.get(type) ?? [];
        list.push(cb);
        listeners.set(type, list);
      }
      close() {
        this.readyState = 2;
      }
    }
    (globalThis as unknown as Record<string, unknown>).EventSource = MockEventSource;
    vi.spyOn(TaskLiveWSClient.prototype, 'connect').mockResolvedValue(undefined);
    vi.spyOn(auth.client, 'issueStreamTicket').mockResolvedValue({
      ticket: 'sse_tk_w27',
      task_id: 'task_tk_sse',
      channel: 'sse',
      ttl_sec: 60,
      expires_at_iso: '2026-12-04T09:00:00Z',
    });
    const getTaskSpy = vi
      .spyOn(auth.client, 'getTask')
      .mockResolvedValue(makeTask({ task_id: 'task_tk_sse', status: 'WAITING_HUMAN_TAKEOVER' }));
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([]);

    await cockpit.selectTask('task_tk_sse');
    await flushPromises();
    cockpit.manualTakeoverPendingTaskId = 'task_tk_sse';
    const evt = new MessageEvent('takeover_required', {
      lastEventId: '99',
      data: JSON.stringify({
        error_message: '验证码仍未通过，请重新拖曳滑块',
        reason: 'TAKEOVER_CHALLENGE_STILL_ACTIVE',
      }),
    });
    for (const cb of listeners.get('takeover_required') ?? []) {
      cb(evt);
    }
    await flushPromises();
    expect(cockpit.manualTakeoverPendingTaskId).toBeNull();
    expect(cockpit.controlAlert).toContain('验证码仍未通过');
    expect(cockpit.streamNotice).toContain('验证码仍未通过');
    expect(getTaskSpy.mock.calls.length).toBeGreaterThanOrEqual(2);
    void TaskSSEClient;
    (globalThis as unknown as Record<string, unknown>).EventSource = origEventSource;

    cockpit.resetWorkspace();
    expect(cockpit.manualTakeoverPendingTaskId).toBeNull();
    expect(cockpit.takeoverCompleting).toBe(false);
    liveWrap.unmount();
  });

  it('ModelConfigView 主表单与管理员单用户弹窗在切换接口地址后禁用保存并拦截探活，同地址词法变体可复用旧密钥', async () => {
    seedAuth('ADMIN', 'u_w27', 'admin1');
    await router.push('/model-config');
    await router.isReady();

    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue(makeCatalog());
    vi.spyOn(batchModelsApi, 'fetchTenantModelConfig').mockResolvedValue(makeTenantConfig());
    const userDetail: UserModelConfigResponse = {
      tenant_id: 'tenant_a',
      user_id: 'u_op_1',
      allow_user_byok: true,
      user_byok_blocked: false,
      inheriting_tenant_default: false,
      stored: {
        tenant_id: 'tenant_a',
        user_id: 'u_op_1',
        configured: true,
        enabled: true,
        preferred_channel_env: null,
        text_model: 'user-m1',
        vision_model: 'user-m1',
        model_source: 'BYOK',
        require_byok_vision: false,
        custom_base_url: 'https://api.provider-a.example/v1',
        has_custom_api_key: true,
        api_key_masked: '****2222',
        default_tier: null,
        default_max_steps: 0,
        default_max_vision_calls: 0,
        default_max_total_tokens: 0,
        default_max_cost_rmb: '0.0000',
        tenant_price_in_per_1k: null,
        tenant_price_out_per_1k: null,
        updated_by: 'u_w27',
        updated_at_iso: '2026-12-04T08:00:00Z',
      },
      tenant_default: makeTenantConfig().effective,
      effective: makeTenantConfig().effective,
    };
    const userList: AdminUserModelConfigListResponse = {
      tenant_id: 'tenant_a',
      allow_user_byok: true,
      total: 1,
      limit: 20,
      offset: 0,
      items: [
        {
          user_id: 'u_op_1',
          username: 'op1',
          display_name: '操作员',
          role: 'USER',
          active: true,
          allow_user_byok: true,
          user_byok_blocked: false,
          inheriting_tenant_default: false,
          stored: userDetail.stored,
          effective: userDetail.effective,
        },
      ],
    };
    vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfigs').mockResolvedValue(userList);
    vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfig').mockResolvedValue(userDetail);
    const probeSpy = vi.spyOn(batchModelsApi, 'probeTenantModelConfig').mockResolvedValue({
      ok: true,
      model_present: true,
      models: ['model-a'],
      latency_ms: 15,
      effective_channel: 'BYOK/text',
      effective_model: 'model-a',
      target_endpoint: 'api.provider-a.example',
      message: 'ok',
    });

    const wrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    // 1) 同地址大小写 + 尾斜杠差异：仍可复用旧密钥且保存可用
    await wrap.find('[data-testid="custom-base-url-input"]').setValue('https://API.Provider-A.example/v1/');
    expect((wrap.find('[data-testid="save-model-config-btn"]').element as HTMLButtonElement).disabled).toBe(false);
    await wrap.find('[data-testid="probe-text-btn"]').trigger('click');
    await flushPromises();
    expect(probeSpy).toHaveBeenCalledTimes(1);

    // 2) 切到不同服务商模板：清空密钥框、隐藏留空保持不变、提示填新密钥、禁用保存、前置拦截探活
    await wrap.find('[data-testid="byok-api-key-input"]').setValue(['temp', 'typed', 'val'].join('-'));
    await wrap.find('[data-testid="preset-tpl-deepseek"]').trigger('click');
    expect((wrap.find('[data-testid="byok-api-key-input"]').element as HTMLInputElement).value).toBe('');
    expect(wrap.find('[data-testid="byok-api-key-input"]').attributes('placeholder')).toContain(
      '已切换服务商，请填写新接口密钥（不会沿用旧密钥）',
    );
    expect(wrap.find('[data-testid="byok-url-changed-key-hint"]').exists()).toBe(true);
    expect((wrap.find('[data-testid="save-model-config-btn"]').element as HTMLButtonElement).disabled).toBe(true);
    expect(wrap.text()).not.toContain('留空保持不变');

    await wrap.find('[data-testid="probe-text-btn"]').trigger('click');
    await flushPromises();
    expect(probeSpy).toHaveBeenCalledTimes(1);
    expect(wrap.find('[data-testid="model-config-error"]').text()).toContain('不会沿用旧密钥');

    // 填入新密钥后恢复可保存与可探活
    await wrap.find('[data-testid="byok-api-key-input"]').setValue(['new', 'ds', 'val'].join('-'));
    expect((wrap.find('[data-testid="save-model-config-btn"]').element as HTMLButtonElement).disabled).toBe(false);

    // 3) 管理员单用户弹窗同步验证
    await wrap.find('[data-testid="tab-user-configs"]').trigger('click');
    await flushPromises();
    await wrap.find('[data-testid="admin-edit-user-cfg-u_op_1"]').trigger('click');
    await flushPromises();

    // 同地址词法等价 -> 允许保存
    await wrap.find('[data-testid="admin-user-base-url-input"]').setValue('https://API.Provider-A.example/v1/');
    expect((wrap.find('[data-testid="admin-user-save-btn"]').element as HTMLButtonElement).disabled).toBe(false);

    // 换地址且未填新 key -> 禁用保存并展示提示
    await wrap.find('[data-testid="admin-user-base-url-input"]').setValue('https://api.deepseek.com');
    expect(wrap.find('[data-testid="admin-user-url-changed-key-hint"]').exists()).toBe(true);
    expect((wrap.find('[data-testid="admin-user-save-btn"]').element as HTMLButtonElement).disabled).toBe(true);

    await wrap.find('[data-testid="admin-user-api-key-input"]').setValue(['new', 'user', 'val'].join('-'));
    expect((wrap.find('[data-testid="admin-user-save-btn"]').element as HTMLButtonElement).disabled).toBe(false);
    wrap.unmount();
  });
});
