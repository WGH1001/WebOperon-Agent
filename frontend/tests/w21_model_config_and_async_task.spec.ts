import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import * as batchModelsApi from '../src/api/batch_and_models';
import { ApiClient, ApiError } from '../src/api/client';
import LiveCanvasPanel from '../src/components/LiveCanvasPanel.vue';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type {
  RoleKind,
  TaskRecord,
  TenantModelCatalogResponse,
  TenantModelConfigResponse,
  UserProfile,
} from '../src/types/api';
import CostView from '../src/views/CostView.vue';
import ModelConfigView from '../src/views/ModelConfigView.vue';

function seedAuth(role: RoleKind = 'ADMIN', userId = 'u_w21', username = 'admin1'): UserProfile {
  const auth = useAuthStore();
  auth.token = `jwt_${userId}`;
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
    task_id: 'task_w21_1',
    tenant_id: 'tenant_a',
    initiator_id: 'u_w21',
    initiator_role: 'USER',
    profile_id: 'site_demo',
    credential_id: '',
    tier: 'balanced',
    instruction: '测试异步创建与 Token 展示',
    status: 'COMPLETED',
    circuit_break_reason: '',
    steps_used: 3,
    vision_calls_used: 1,
    total_tokens: 12345,
    total_cost_rmb: '0.0123',
    receipt_summary: {},
    error_message: '',
    security_reason: '',
    pending_approval_id: null,
    clarification_questions: [],
    created_at_iso: '2026-12-02T08:00:00Z',
    updated_at_iso: '2026-12-02T08:01:00Z',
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
      text_model: 'deepseek-chat',
      vision_model: 'glm-4v-flash',
      model_source: 'BYOK',
      require_byok_vision: false,
      custom_base_url: 'https://api.example.com/v1',
      has_custom_api_key: true,
      api_key_masked: 'sk-****9999',
      default_tier: 'balanced',
      default_max_steps: 25,
      default_max_vision_calls: 6,
      default_max_total_tokens: 300000,
      default_max_cost_rmb: '2.0000',
      tenant_price_in_per_1k: null,
      tenant_price_out_per_1k: null,
      updated_at_iso: '2026-12-02T08:00:00Z',
      updated_by: 'u_w21',
      ...(overrides.stored ?? {}),
    },
    effective: {
      channel_env: 'demo',
      text_model: 'deepseek-chat',
      vision_model: 'glm-4v-flash',
      model_source: 'BYOK',
      custom_base_url: 'https://api.example.com/v1',
      require_byok_vision: false,
      vision_route_source: 'BYOK',
      vision_fallback_channel: 'demo/vision',
      vision_fallback_endpoint_host: 'api.siliconflow.cn',
      byok_vision_ready: true,
      default_tier: 'balanced',
      default_max_steps: 25,
      default_max_vision_calls: 6,
      default_max_total_tokens: 300000,
      default_max_cost_rmb: '2.0000',
      strict_inner_model_only: false,
      field_sources: {
        custom_base_url: 'TENANT_CUSTOM',
        text_model: 'TENANT_CUSTOM',
        vision_model: 'TENANT_CUSTOM',
        default_tier: 'TENANT_CUSTOM',
      },
      ...(overrides.effective ?? {}),
    },
    source: 'TENANT_CUSTOM',
  };
}

describe('W21 · 异步下发、Token 统计与模型配置体验修复', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('ApiClient.createTask 默认提交 wait_for_initial_pause=false，显式 true 时传 true', async () => {
    const capturedForms: FormData[] = [];
    const sampleTask = makeTask({ status: 'QUEUED' });
    const fetchSpy = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      capturedForms.push(init?.body as FormData);
      return new Response(JSON.stringify({ task: sampleTask }), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      });
    });
    vi.stubGlobal('fetch', fetchSpy);

    const client = new ApiClient(() => 'jwt_w21', () => {});
    await client.createTask({
      instruction: '默认异步下单',
      profile_id: 'site_demo',
      start_url: 'https://app.example.com/home',
      credential_id: '',
      tier: 'balanced',
      files: [],
    });
    expect(capturedForms[0].get('wait_for_initial_pause')).toBe('false');

    await client.createTask({
      instruction: '显式同步',
      profile_id: 'site_demo',
      start_url: 'https://app.example.com/home',
      credential_id: '',
      tier: 'balanced',
      files: [],
      wait_for_initial_pause: true,
    });
    expect(capturedForms[1].get('wait_for_initial_pause')).toBe('true');
    vi.unstubAllGlobals();
  });

  it('TaskSubmitPanel 对 QUEUED 任务展示取消按钮、筛选归入执行中，并在列表与 LiveCanvasPanel 展示 Token', async () => {
    seedAuth('USER', 'u_w21', 'op1');
    const cockpit = useCockpitStore();
    const queuedTask = makeTask({ task_id: 'task_q', status: 'QUEUED', total_tokens: 0 });
    const doneTask = makeTask({ task_id: 'task_d', status: 'COMPLETED', total_tokens: 12345 });
    cockpit.tasks = [queuedTask, doneTask];
    cockpit.activeTaskId = 'task_q';
    cockpit.activeTask = queuedTask;

    const submitWrap = mount(TaskSubmitPanel);
    expect(submitWrap.find('[data-testid="cancel-task-btn"]').exists()).toBe(true);
    await submitWrap.find('[data-testid="task-filter-active"]').trigger('click');
    expect(submitWrap.text()).toContain('task_q');
    expect(submitWrap.text()).not.toContain('task_d');
    await submitWrap.find('[data-testid="task-filter-all"]').trigger('click');
    const tokenCells = submitWrap.findAll('[data-testid="task-item-tokens"]');
    expect(tokenCells.some((w) => w.text().includes('12,345'))).toBe(true);
    submitWrap.unmount();

    cockpit.activeTask = doneTask;
    cockpit.activeTaskId = 'task_d';
    const liveWrap = mount(LiveCanvasPanel);
    expect(liveWrap.find('[data-testid="live-task-tokens"]').text()).toContain('12,345');
    liveWrap.unmount();
  });

  it('CostView 展示窗口 Token 总消耗、「不限」上限及基线说明', async () => {
    seedAuth('ADMIN', 'u_w21', 'admin1');
    await router.push('/cost');
    await router.isReady();

    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValue({
      from: '2026-11-25T00:00:00Z',
      to: '2026-12-02T00:00:00Z',
      timezone: 'UTC',
      total_tasks: 2,
      status_counts: { COMPLETED: 2 },
      tier_counts: { balanced: 2 },
      total_cost_rmb: '0.1200',
      platform_cost_rmb: '0.1200',
      tenant_cost_rmb: null,
      tenant_cost_status: 'UNMETERED',
      tenant_cost_source: 'NONE',
      steps_total: 10,
      ax_tree_steps: 8,
      vision_calls: 2,
      total_tokens: 54321,
      replay_task_count: 0,
      script_count: 0,
      proposal_count: 0,
    });
    vi.spyOn(analyticsApi, 'fetchCostSeries').mockResolvedValue({
      from: '2026-11-25T00:00:00Z',
      to: '2026-12-02T00:00:00Z',
      timezone: 'UTC',
      granularity: 'day',
      points: [],
    });
    vi.spyOn(analyticsApi, 'fetchTierPolicy').mockResolvedValue({
      default_tier: 'balanced',
      tiers: [
        {
          tier: 'balanced',
          description: '标准均衡模式',
          max_steps: 25,
          max_vision_calls: 6,
          max_consecutive_heals: 3,
          max_total_tokens: 0,
          max_cost_rmb: '0.0000',
          step_timeout_sec: 30,
          stagnation_threshold: 3,
          allow_proactive_vision: false,
          vision_mode: 'roi_only',
        },
      ],
    });

    const wrap = mount(CostView, { global: { plugins: [router] } });
    await flushPromises();
    expect(wrap.find('[data-testid="cost-summary-total-tokens"]').text()).toContain('54,321');
    expect(wrap.find('[data-testid="tier-policy-baseline-note"]').text()).toContain(
      '以下为平台默认档位基线；自定义上限以模型配置页生效值为准',
    );
    const tableText = wrap.find('[data-testid="tier-policy-table"]').text();
    expect(tableText).toContain('不限');
    wrap.unmount();
  });

  it('ModelConfigView 支持空白探活列表徽标、失败清空旧结果、原生折叠详情、不限开关、手动参考单价与全中文生效信息', async () => {
    seedAuth('ADMIN', 'u_w21', 'admin1');
    await router.push('/model-config');
    await router.isReady();

    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue(makeCatalog());
    vi.spyOn(batchModelsApi, 'fetchTenantModelConfig').mockResolvedValue(makeTenantConfig());
    vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfigs').mockResolvedValue({
      tenant_id: 'tenant_a',
      allow_user_byok: true,
      items: [],
      total: 0,
      limit: 20,
      offset: 0,
    });
    const probeSpy = vi
      .spyOn(batchModelsApi, 'probeTenantModelConfig')
      .mockResolvedValueOnce({
        ok: true,
        model_present: null,
        models: ['deepseek-chat', 'deepseek-reasoner'],
        latency_ms: 21,
        effective_channel: 'BYOK/text',
        effective_model: '',
        target_endpoint: 'api.example.com',
        message: '已连接接口并拉取 2 个可用模型',
      })
      .mockRejectedValueOnce(new ApiError(504, '探测超时'));
    const updateSpy = vi
      .spyOn(batchModelsApi, 'updateTenantModelConfig')
      .mockResolvedValue(
        makeTenantConfig({
          stored: { default_max_total_tokens: 0, default_max_cost_rmb: '0.0000' },
          effective: { default_max_total_tokens: 0, default_max_cost_rmb: '0.0000' },
        }),
      );

    const wrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    // Right effective table splits BYOK endpoint and hides raw English source codes + unnecessary fallback row
    const effTable = wrap.find('[data-testid="effective-config-table"]').text();
    expect(effTable).toContain('自定义接口（api.example.com）');
    expect(effTable).not.toContain('demo');
    expect(effTable).not.toContain('硅基流动');
    expect(effTable).not.toContain('TENANT_CUSTOM');
    expect(effTable).toContain('租户全局');
    expect(wrap.find('[data-testid="effective-vision-fallback-row"]').exists()).toBe(false);

    // Native <details> collapsed by default while price & token inputs remain mounted in DOM
    const detailsEl = wrap.find('[data-testid="advanced-budget-details"]').element as HTMLDetailsElement;
    expect(detailsEl.open).toBe(false);
    expect(wrap.find('[data-testid="tenant-price-in-input"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="default-max-total-tokens-input"]').exists()).toBe(true);

    // Blank probe shows "已拉取可用列表", then error probe clears probeResult
    await wrap.find('[data-testid="text-model-input"]').setValue('');
    await wrap.find('[data-testid="probe-text-btn"]').trigger('click');
    await flushPromises();
    expect(probeSpy).toHaveBeenCalledTimes(1);
    expect(wrap.find('[data-testid="probe-model-present"]').text()).toBe('已拉取可用列表');

    // Preset & model chip clicks MUST NOT auto-fill prices
    await wrap.find('[data-testid="probe-model-chip-deepseek-chat"]').trigger('click');
    await wrap.find('[data-testid="preset-tpl-deepseek"]').trigger('click');
    expect((wrap.find('[data-testid="tenant-price-in-input"]').element as HTMLInputElement).value).toBe('');
    expect((wrap.find('[data-testid="tenant-price-out-input"]').element as HTMLInputElement).value).toBe('');

    // W27: switching to a different provider base URL requires a new key before probing/saving
    const rotatedKey = ['provider', 'deepseek', 'new', '2026'].join('-');
    await wrap.find('[data-testid="byok-api-key-input"]').setValue(rotatedKey);

    // Explicit reference price fill & clear buttons work on demand
    await wrap.find('[data-testid="fill-ref-price-btn"]').trigger('click');
    expect((wrap.find('[data-testid="tenant-price-in-input"]').element as HTMLInputElement).value).not.toBe('');
    expect(wrap.text()).toContain('参考单价，可按实际服务商账单手动修改；中转接口可能与官方不同');
    await wrap.find('[data-testid="clear-price-btn"]').trigger('click');
    expect((wrap.find('[data-testid="tenant-price-in-input"]').element as HTMLInputElement).value).toBe('');

    // Second probe fails -> clears old probeResult card
    await wrap.find('[data-testid="probe-text-btn"]').trigger('click');
    await flushPromises();
    expect(wrap.find('[data-testid="probe-result-card"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="model-config-error"]').text()).toContain('探测超时');

    // Unlimited checkboxes disable inputs and send 0 / 0.0000
    await wrap.find('[data-testid="unlimited-max-tokens-checkbox"]').setValue(true);
    await wrap.find('[data-testid="unlimited-max-cost-checkbox"]').setValue(true);
    expect(
      (wrap.find('[data-testid="default-max-total-tokens-input"]').element as HTMLInputElement).disabled,
    ).toBe(true);
    expect((wrap.find('[data-testid="default-max-cost-input"]').element as HTMLInputElement).disabled).toBe(
      true,
    );

    await wrap.find('[data-testid="save-model-config-btn"]').trigger('click');
    await flushPromises();
    expect(updateSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        default_max_total_tokens: 0,
        default_max_cost_rmb: '0.0000',
      }),
    );
    wrap.unmount();
  });
});
