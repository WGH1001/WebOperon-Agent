import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import * as batchModelsApi from '../src/api/batch_and_models';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import type {
  AdminUserModelConfigListResponse,
  BatchJobDetail,
  TenantModelCatalogResponse,
  TenantModelConfigResponse,
  UserProfile,
} from '../src/types/api';
import { formatStepBudgetLimit, formatVisionBudgetLimit } from '../src/utils/formatters';
import BatchView from '../src/views/BatchView.vue';
import CostView from '../src/views/CostView.vue';
import ModelConfigView from '../src/views/ModelConfigView.vue';

function seedAdmin(): UserProfile {
  const auth = useAuthStore();
  auth.token = 'jwt_w26_admin';
  const user: UserProfile = {
    user_id: 'u_w26_admin',
    username: 'admin1',
    tenant_id: 'tenant_a',
    role: 'ADMIN',
    display_name: '系统管理员',
    active: true,
  };
  auth.user = user;
  return user;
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
      model_source: 'CATALOG',
      preferred_channel_env: null,
      text_model: null,
      vision_model: null,
      custom_base_url: null,
      has_custom_api_key: false,
      api_key_masked: null,
      require_byok_vision: false,
      default_tier: null,
      default_max_steps: 0,
      default_max_vision_calls: 0,
      default_max_total_tokens: 0,
      default_max_cost_rmb: '0.0000',
      tenant_price_in_per_1k: null,
      tenant_price_out_per_1k: null,
      updated_at_iso: '2026-12-03T00:00:00Z',
      updated_by: 'u_w26_admin',
      ...overrides.stored,
    },
    effective: {
      channel_env: 'demo',
      model_source: 'CATALOG',
      custom_base_url: null,
      text_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
      vision_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
      vision_route_source: 'PLATFORM_CATALOG',
      vision_fallback_channel: 'demo/vision',
      vision_fallback_endpoint_host: 'api.siliconflow.cn',
      require_byok_vision: false,
      byok_vision_ready: false,
      strict_inner_model_only: false,
      default_tier: 'balanced',
      default_max_steps: 0,
      default_max_vision_calls: 0,
      default_max_total_tokens: 0,
      default_max_cost_rmb: '0.0000',
      field_sources: { default_tier: 'TENANT_CUSTOM' },
      ...overrides.effective,
    },
    source: 'TENANT_CUSTOM',
  };
}

function makeBatchDetail(maxCostRmb = '0.0000'): BatchJobDetail {
  return {
    batch_id: 'batch_w26_1',
    tenant_id: 'tenant_a',
    created_by: 'u_w26_admin',
    created_by_role: 'ADMIN',
    title: '不设上限批量任务',
    execution_mode: 'instruction',
    schedule_mode: 'immediate',
    status: 'PENDING_BUDGET',
    profile_id: 'site_demo',
    credential_id: null,
    script_id: null,
    script_version: null,
    tier: 'balanced',
    source_filename: 'orders.csv',
    source_file_format: 'csv',
    source_encoding: 'utf-8',
    total_rows: 2,
    pending_rows: 1,
    running_rows: 0,
    suspended_rows: 0,
    completed_rows: 1,
    failed_rows: 0,
    cancelled_rows: 0,
    expired_rows: 0,
    cancel_requested: false,
    max_cost_rmb: maxCostRmb,
    platform_cost_rmb: '0.4000',
    tenant_cost_rmb: null,
    tenant_cost_status: 'UNMETERED',
    tenant_cost_source: null,
    started_at_iso: '2026-12-03T01:00:00Z',
    finished_at_iso: null,
    created_at_iso: '2026-12-03T01:00:00Z',
    updated_at_iso: '2026-12-03T01:01:00Z',
    start_url: '',
    instruction_column: 'req',
    instruction_template: '',
    column_mapping: {},
    amount_columns: [],
    quantity_columns: [],
    items: [],
    items_total: 0,
    items_limit: 100,
    items_offset: 0,
  };
}

describe('W26 · 全项预算不设限 UI 与格式化验证', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('formatStepBudgetLimit 与 formatVisionBudgetLimit 对 <=0 返回「不限」，正数带单位', () => {
    expect(formatStepBudgetLimit(0)).toBe('不限');
    expect(formatStepBudgetLimit(-1)).toBe('不限');
    expect(formatStepBudgetLimit(null)).toBe('—');
    expect(formatStepBudgetLimit(500)).toBe('500 步');

    expect(formatVisionBudgetLimit(0)).toBe('不限');
    expect(formatVisionBudgetLimit(-5)).toBe('不限');
    expect(formatVisionBudgetLimit(undefined)).toBe('—');
    expect(formatVisionBudgetLimit(20)).toBe('20 次');
  });

  it('ModelConfigView 支持四项 0 回显勾选、一键取消全部上限、主表单与用户弹窗提交 0', async () => {
    seedAdmin();
    await router.push('/model-config');
    await router.isReady();

    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue(makeCatalog());
    vi.spyOn(batchModelsApi, 'fetchTenantModelConfig').mockResolvedValue(makeTenantConfig());
    const userListPayload: AdminUserModelConfigListResponse = {
      tenant_id: 'tenant_a',
      allow_user_byok: true,
      items: [
        {
          user_id: 'u_op_1',
          username: 'op1',
          display_name: '操作员 1',
          role: 'USER',
          active: true,
          stored: {
            tenant_id: 'tenant_a',
            configured: true,
            enabled: true,
            model_source: 'CATALOG',
            preferred_channel_env: null,
            text_model: null,
            vision_model: null,
            custom_base_url: null,
            has_custom_api_key: false,
            api_key_masked: null,
            require_byok_vision: false,
            default_tier: null,
            default_max_steps: 120,
            default_max_vision_calls: 15,
            default_max_total_tokens: 200000,
            default_max_cost_rmb: '1.0000',
            tenant_price_in_per_1k: null,
            tenant_price_out_per_1k: null,
            updated_at_iso: '2026-12-03T00:00:00Z',
            updated_by: 'u_w26_admin',
          },
          effective: makeTenantConfig().effective,
        },
      ],
      total: 1,
      limit: 20,
      offset: 0,
    };
    vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfigs').mockResolvedValue(userListPayload);
    vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfig').mockResolvedValue({
      tenant_id: 'tenant_a',
      user: userListPayload.items[0],
      stored: userListPayload.items[0].stored,
      effective: userListPayload.items[0].effective,
    });
    const updateTenantSpy = vi
      .spyOn(batchModelsApi, 'updateTenantModelConfig')
      .mockResolvedValue(makeTenantConfig());
    const updateUserSpy = vi
      .spyOn(batchModelsApi, 'updateAdminUserModelConfig')
      .mockResolvedValue({
        tenant_id: 'tenant_a',
        user: userListPayload.items[0],
        stored: makeTenantConfig().stored,
        effective: makeTenantConfig().effective,
      });

    const wrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    // Backfill of 0 checks all 4 checkboxes, clears inputs, and displays "不限" in effective table
    expect((wrap.find('[data-testid="unlimited-max-steps-checkbox"]').element as HTMLInputElement).checked).toBe(true);
    expect(
      (wrap.find('[data-testid="unlimited-max-vision-calls-checkbox"]').element as HTMLInputElement).checked,
    ).toBe(true);
    expect((wrap.find('[data-testid="unlimited-max-tokens-checkbox"]').element as HTMLInputElement).checked).toBe(true);
    expect((wrap.find('[data-testid="unlimited-max-cost-checkbox"]').element as HTMLInputElement).checked).toBe(true);
    expect((wrap.find('[data-testid="default-max-steps-input"]').element as HTMLInputElement).value).toBe('');
    expect((wrap.find('[data-testid="default-max-steps-input"]').element as HTMLInputElement).disabled).toBe(true);

    const effCell = wrap.find('[data-testid="effective-budget-cell"]').text();
    expect(effCell).toContain('步数 不限');
    expect(effCell).toContain('看图 不限');

    // Uncheck steps & vision, enter values > legacy caps, verify save payload sends positive integers
    await wrap.find('[data-testid="unlimited-max-steps-checkbox"]').setValue(false);
    await wrap.find('[data-testid="unlimited-max-vision-calls-checkbox"]').setValue(false);
    await wrap.find('[data-testid="default-max-steps-input"]').setValue('500');
    await wrap.find('[data-testid="default-max-vision-calls-input"]').setValue('100');
    await wrap.find('[data-testid="save-model-config-btn"]').trigger('click');
    await flushPromises();
    expect(updateTenantSpy).toHaveBeenLastCalledWith(
      expect.objectContaining({
        default_max_steps: 500,
        default_max_vision_calls: 100,
      }),
    );

    // Clicking one-click unlimited clears inputs, checks all 4 checkboxes, and submits 0 / 0.0000
    await wrap.find('[data-testid="unlimited-max-steps-checkbox"]').setValue(false);
    await wrap.find('[data-testid="default-max-steps-input"]').setValue('300');
    await wrap.find('[data-testid="unlimited-all-limits-btn"]').trigger('click');
    expect((wrap.find('[data-testid="unlimited-max-steps-checkbox"]').element as HTMLInputElement).checked).toBe(true);
    expect((wrap.find('[data-testid="default-max-steps-input"]').element as HTMLInputElement).value).toBe('');
    await wrap.find('[data-testid="save-model-config-btn"]').trigger('click');
    await flushPromises();
    expect(updateTenantSpy).toHaveBeenLastCalledWith(
      expect.objectContaining({
        default_max_steps: 0,
        default_max_vision_calls: 0,
        default_max_total_tokens: 0,
        default_max_cost_rmb: '0.0000',
      }),
    );

    // Switch to per-user tab & open modal -> one-click unlimited + save user sends four zeros
    await wrap.find('[data-testid="tab-user-configs"]').trigger('click');
    await flushPromises();
    await wrap.find('[data-testid="admin-edit-user-cfg-u_op_1"]').trigger('click');
    await flushPromises();
    await wrap.find('[data-testid="admin-user-unlimited-all-btn"]').trigger('click');
    expect((wrap.find('[data-testid="admin-user-unlimited-steps"]').element as HTMLInputElement).checked).toBe(true);
    expect((wrap.find('[data-testid="admin-user-unlimited-vision"]').element as HTMLInputElement).checked).toBe(true);
    await wrap.find('[data-testid="admin-user-save-btn"]').trigger('click');
    await flushPromises();
    expect(updateUserSpy).toHaveBeenCalledWith(
      'u_op_1',
      expect.objectContaining({
        default_max_steps: 0,
        default_max_vision_calls: 0,
        default_max_total_tokens: 0,
        default_max_cost_rmb: '0.0000',
      }),
    );
    wrap.unmount();
  });

  it('CostView 将档位步数/看图 0 展示为「不限」，正数带步/次单位', async () => {
    seedAdmin();
    await router.push('/cost');
    await router.isReady();

    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValue({
      from: '2026-12-01T00:00:00Z',
      to: '2026-12-03T00:00:00Z',
      timezone: 'UTC',
      total_tasks: 0,
      status_counts: {},
      tier_counts: {},
      total_cost_rmb: '0.0000',
      platform_cost_rmb: '0.0000',
      tenant_cost_rmb: null,
      tenant_cost_status: 'UNMETERED',
      tenant_cost_source: 'NONE',
      steps_total: 0,
      ax_tree_steps: 0,
      vision_calls: 0,
      total_tokens: 0,
      replay_task_count: 0,
      script_count: 0,
      proposal_count: 0,
    });
    vi.spyOn(analyticsApi, 'fetchCostSeries').mockResolvedValue({
      from: '2026-12-01T00:00:00Z',
      to: '2026-12-03T00:00:00Z',
      timezone: 'UTC',
      granularity: 'day',
      points: [],
    });
    vi.spyOn(analyticsApi, 'fetchTierPolicy').mockResolvedValue({
      default_tier: 'balanced',
      tiers: [
        {
          tier: 'balanced',
          description: '不限模式',
          max_steps: 0,
          max_vision_calls: 0,
          max_consecutive_heals: 3,
          max_total_tokens: 0,
          max_cost_rmb: '0.0000',
          step_timeout_sec: 15,
          stagnation_threshold: 2,
          allow_proactive_vision: false,
          vision_mode: 'roi_first',
        },
        {
          tier: 'fast',
          description: '有限模式',
          max_steps: 25,
          max_vision_calls: 2,
          max_consecutive_heals: 2,
          max_total_tokens: 150000,
          max_cost_rmb: '0.2000',
          step_timeout_sec: 15,
          stagnation_threshold: 2,
          allow_proactive_vision: false,
          vision_mode: 'roi_only',
        },
      ],
    });

    const wrap = mount(CostView, { global: { plugins: [router] } });
    await flushPromises();
    const tableText = wrap.find('[data-testid="tier-policy-table"]').text();
    expect(tableText).toContain('不限');
    expect(tableText).toContain('25 步');
    expect(tableText).toContain('2 次');
    wrap.unmount();
  });

  it('BatchView 支持「不设批次费用上限」勾选提交 0.0000、详情展示「上限：不限」与续跑不设上限', async () => {
    seedAdmin();
    await router.push('/batch');
    await router.isReady();

    vi.spyOn(batchModelsApi, 'fetchBatchProfiles').mockResolvedValue([
      {
        profile_id: 'site_demo',
        name: '演示网站',
        track: 'range',
        allowed_domains: ['127.0.0.1'],
        enabled: true,
        authorization_id: 'auth_w26',
        valid_until: '2099-01-01T00:00:00Z',
        path_prefixes: ['/'],
      } as unknown as Awaited<ReturnType<typeof batchModelsApi.fetchBatchProfiles>>[number],
    ]);
    vi.spyOn(batchModelsApi, 'fetchBatchCredentials').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatchScripts').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatches').mockResolvedValue({
      total: 1,
      items: [makeBatchDetail('0.0000')],
    });
    vi.spyOn(batchModelsApi, 'fetchBatchDetail').mockResolvedValue(makeBatchDetail('0.0000'));
    vi.spyOn(batchModelsApi, 'fetchPendingApprovalsForBatch').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'previewBatchUpload').mockResolvedValue({
      valid: true,
      execution_mode: 'instruction',
      source_filename: 'orders.csv',
      file_format: 'csv',
      detected_encoding: 'utf-8',
      row_count: 1,
      headers: ['req'],
      sample_rows: [{ req: 'test' }],
      required_params: [],
      suggested_mapping: {},
      unused_headers: [],
      duplicate_headers: [],
      missing_params: [],
      invalid_row_numbers: [],
      errors: [],
    });
    const createSpy = vi
      .spyOn(batchModelsApi, 'createBatchJob')
      .mockResolvedValue(makeBatchDetail('0.0000'));
    const resumeSpy = vi
      .spyOn(batchModelsApi, 'resumeBatchJob')
      .mockResolvedValue(makeBatchDetail('0.0000'));

    const wrap = mount(BatchView, { global: { plugins: [router] } });
    await flushPromises();

    // Switch to instruction mode & check "不设批次费用上限" disables input
    await wrap.find('[data-testid="batch-exec-mode-select"]').setValue('instruction');
    await wrap.find('[data-testid="batch-unlimited-cost-checkbox"]').setValue(true);
    expect((wrap.find('[data-testid="batch-max-cost-input"]').element as HTMLInputElement).disabled).toBe(true);

    // Prepare file + preview + submit -> appends max_cost_rmb = '0.0000'
    const file = new File(['req\nR1\n'], 'orders.csv', { type: 'text/csv' });
    const fileInput = wrap.find('[data-testid="batch-file-input"]');
    Object.defineProperty(fileInput.element, 'files', { value: [file], configurable: true });
    await fileInput.trigger('change');
    await wrap.find('[data-testid="batch-preview-btn"]').trigger('click');
    await flushPromises();
    await wrap.find('[data-testid="batch-create-btn"]').trigger('click');
    await flushPromises();

    expect(createSpy).toHaveBeenCalledTimes(1);
    const fd = createSpy.mock.calls[0][0] as FormData;
    expect(fd.get('max_cost_rmb')).toBe('0.0000');

    // Detail displays 上限：不限 rather than ¥0.0000
    expect(wrap.find('[data-testid="batch-detail-cost"]').text()).toContain('上限：不限');
    expect(wrap.find('[data-testid="batch-detail-cost"]').text()).not.toContain('¥0.0000');

    // Resume unlimited checkbox submits max_cost_rmb = '0.0000'
    await wrap.find('[data-testid="resume-unlimited-cost-checkbox"]').setValue(true);
    expect((wrap.find('[data-testid="resume-max-cost-input"]').element as HTMLInputElement).disabled).toBe(true);
    await wrap.find('[data-testid="batch-resume-btn"]').trigger('click');
    await flushPromises();
    expect(resumeSpy).toHaveBeenCalledWith(
      'batch_w26_1',
      expect.objectContaining({ max_cost_rmb: '0.0000' }),
    );
    wrap.unmount();
  });
});
