import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import * as batchModelsApi from '../src/api/batch_and_models';
import { ApiError } from '../src/api/client';
import TopNavShell from '../src/components/TopNavShell.vue';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import type { RoleKind } from '../src/types/api';
import BatchView from '../src/views/BatchView.vue';
import ComplianceView from '../src/views/ComplianceView.vue';
import ModelConfigView from '../src/views/ModelConfigView.vue';

function seedRole(role: RoleKind, userId = `u_${role.toLowerCase()}`) {
  const auth = useAuthStore();
  auth.token = `jwt_${role.toLowerCase()}`;
  auth.user = {
    user_id: userId,
    username: role.toLowerCase(),
    tenant_id: 'tenant_a',
    role,
    display_name: role,
    active: true,
  };
  return auth;
}

describe('W13 ModelConfigView, BatchView, 2-role tab RBAC & Compliance export', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('enforces the 2-role TopNavShell & router matrix: 6 business tabs for all, admin-users only for ADMIN', async () => {
    const businessTabs = ['cockpit', 'distill', 'cost', 'compliance', 'batch', 'model-config'];

    // USER：六个业务页签全部可见，无管理页签；cost/compliance/batch/model-config 均可直达
    seedRole('USER');
    await router.push('/batch');
    const userNav = mount(TopNavShell, { global: { plugins: [router] } });
    for (const tab of businessTabs) {
      expect(userNav.find(`[data-testid="tab-${tab}"]`).exists(), `USER should see tab-${tab}`).toBe(true);
    }
    expect(userNav.find('[data-testid="tab-admin-users"]').exists()).toBe(false);
    await router.push('/model-config');
    expect(router.currentRoute.value.name).toBe('model-config');
    await router.push('/cost');
    expect(router.currentRoute.value.name).toBe('cost');
    await router.push('/admin/users');
    expect(router.currentRoute.value.name).toBe('cockpit');

    // ADMIN：六个业务页签 + 「管理 · 用户与策略」，且可直达 /admin/users
    setActivePinia(createPinia());
    seedRole('ADMIN');
    await router.push('/model-config');
    const adminNav = mount(TopNavShell, { global: { plugins: [router] } });
    for (const tab of businessTabs) {
      expect(adminNav.find(`[data-testid="tab-${tab}"]`).exists(), `ADMIN should see tab-${tab}`).toBe(true);
    }
    expect(adminNav.find('[data-testid="tab-admin-users"]').exists()).toBe(true);
    expect(adminNav.find('[data-testid="tab-admin-users"]').text()).toContain('用户与策略');
    expect(router.currentRoute.value.name).toBe('model-config');
    await router.push('/admin/users');
    expect(router.currentRoute.value.name).toBe('admin-users');
  });

  it('renders ModelConfigView three-state vision notices, key mask, catalog templates & probe 5-field receipt for ADMIN', async () => {
    seedRole('ADMIN');
    await router.push('/model-config');

    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue({
      strict_inner_model_only: false,
      platform_models: [
        {
          channel_env: 'demo',
          channel_kind: 'text',
          model_key: 'deepseek_flash',
          model_name: 'deepseek-ai/DeepSeek-V4.1-Flash',
          default_base_url: 'https://api.siliconflow.cn/v1',
          is_default: true,
          supports_vision: true,
          timeout_sec: 60,
          temperature: 0.1,
          price_in_per_1k: '0.0020',
          price_out_per_1k: '0.0080',
        },
      ],
      tenant_custom_models: [],
      default_tier: 'balanced',
      tier_defaults: [],
    });
    vi.spyOn(batchModelsApi, 'fetchTenantModelConfig').mockResolvedValue({
      stored: {
        tenant_id: 'tenant_a',
        configured: true,
        enabled: true,
        preferred_channel_env: null,
        text_model: 'custom-text-model',
        vision_model: null,
        model_source: 'BYOK',
        require_byok_vision: false,
        custom_base_url: 'https://api.byok.example/v1',
        has_custom_api_key: true,
        api_key_masked: '****5678',
        default_tier: null,
        default_max_steps: null,
        default_max_vision_calls: null,
        default_max_cost_rmb: null,
        tenant_price_in_per_1k: '0.0010',
        tenant_price_out_per_1k: '0.0020',
        updated_by: 'u_script_admin',
        updated_at_iso: '2026-11-29T00:00:00+00:00',
      },
      effective: {
        channel_env: 'demo',
        text_model: 'custom-text-model',
        vision_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
        model_source: 'BYOK',
        custom_base_url: 'https://api.byok.example/v1',
        require_byok_vision: false,
        vision_route_source: 'CATALOG',
        vision_fallback_channel: 'demo/vision',
        vision_fallback_endpoint_host: 'api.siliconflow.cn',
        byok_vision_ready: false,
        default_tier: 'balanced',
        default_max_steps: 25,
        default_max_vision_calls: 6,
        default_max_cost_rmb: '1.5000',
        strict_inner_model_only: false,
        field_sources: {},
      },
    });
    vi.spyOn(batchModelsApi, 'probeTenantModelConfig').mockResolvedValue({
      ok: false,
      model_present: false,
      models: ['other-model-a', 'other-model-b'],
      latency_ms: 42,
      effective_channel: 'BYOK/text',
      effective_model: 'custom-text-model',
      target_endpoint: 'api.byok.example',
      message: "模型 'custom-text-model' 不在 provider /models 列表中",
    });

    const wrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    // Key only ****5678, cost disclaimer present
    expect(wrap.find('[data-testid="stored-key-masked"]').text()).toContain('****5678');
    expect(wrap.text()).toContain('不作为对账或结算依据');

    // State 1: BYOK text_model-only with require_byok_vision=false shows fallback channel & host, never says 配置完整
    const fallbackNotice = wrap.find('[data-testid="vision-fallback-notice"]').text();
    expect(fallbackNotice).toContain('demo/vision');
    expect(fallbackNotice).toContain('api.siliconflow.cn');
    expect(wrap.find('[data-testid="byok-text-only-notice"]').exists()).toBe(true);
    expect(wrap.text()).not.toContain('配置完整');

    // Vision disclaimer always shown when effective vision_model exists
    expect(wrap.find('[data-testid="vision-probe-disclaimer"]').text()).toContain('测速只验证连通性与模型存在，不证明支持视觉');

    // Probe shows all 5 fields & red missing alert
    await wrap.find('[data-testid="probe-text-btn"]').trigger('click');
    await flushPromises();
    expect(wrap.find('[data-testid="probe-ok-badge"]').text()).toContain('连通失败');
    expect(wrap.find('[data-testid="probe-ok-badge"]').attributes('title')).toBe('ok=false');
    expect(wrap.find('[data-testid="probe-latency"]').text()).toContain('42ms');
    expect(wrap.find('[data-testid="probe-model-present"]').text()).toContain('未在列表命中');
    expect(wrap.find('[data-testid="probe-model-present"]').attributes('title')).toBe('model_present=false');
    expect(wrap.find('[data-testid="probe-models-list"]').text()).toContain('other-model-a');
    expect(wrap.find('[data-testid="probe-model-missing-alert"]').text()).toContain('未出现在接口返回的可用模型列表');

    // State 2: toggle require_byok_vision=true while vision_model empty -> disables Save & shows VISION_BYOK_REQUIRED
    await wrap.find('[data-testid="require-byok-vision-toggle"]').setValue(true);
    expect(wrap.find('[data-testid="require-byok-vision-notice"]').text()).toContain('VISION_BYOK_REQUIRED');
    expect(wrap.find('[data-testid="vision-byok-incomplete-error"]').text()).toContain('VISION_BYOK_REQUIRED');
    expect((wrap.find('[data-testid="save-model-config-btn"]').element as HTMLButtonElement).disabled).toBe(true);

    // State 3: fill same multimodal model into vision_model -> becomes complete & Save enabled
    await wrap.find('[data-testid="vision-model-input"]').setValue('custom-text-model');
    expect(wrap.find('[data-testid="vision-byok-incomplete-error"]').exists()).toBe(false);
    expect((wrap.find('[data-testid="save-model-config-btn"]').element as HTMLButtonElement).disabled).toBe(false);
    // ADMIN 无只读提示
    expect(wrap.find('[data-testid="model-config-readonly-hint"]').exists()).toBe(false);
  });

  it('renders personal editable ModelConfigView for USER with inherit state and no admin tabs', async () => {
    seedRole('USER');
    await router.push('/model-config');

    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue({
      strict_inner_model_only: false,
      platform_models: [],
      tenant_custom_models: [],
      default_tier: 'balanced',
      tier_defaults: [],
    });
    const baseEffective = {
      channel_env: 'demo',
      text_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
      vision_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
      model_source: 'CATALOG' as const,
      custom_base_url: null,
      require_byok_vision: false,
      vision_route_source: 'CATALOG' as const,
      vision_fallback_channel: 'demo/vision',
      vision_fallback_endpoint_host: 'api.siliconflow.cn',
      byok_vision_ready: false,
      default_tier: 'balanced' as const,
      default_max_steps: 25,
      default_max_vision_calls: 6,
      default_max_cost_rmb: '1.5000',
      strict_inner_model_only: false,
      field_sources: { text_model: 'TENANT_CUSTOM' },
    };
    const userResp = {
      tenant_id: 'tenant_a',
      user_id: 'u_user',
      allow_user_byok: true,
      user_byok_blocked: false,
      inheriting_tenant_default: true,
      stored: {
        tenant_id: 'tenant_a',
        user_id: 'u_user',
        configured: false,
        enabled: true,
        preferred_channel_env: null,
        text_model: null,
        vision_model: null,
        model_source: null,
        require_byok_vision: false,
        custom_base_url: null,
        has_custom_api_key: false,
        api_key_masked: null,
        default_tier: null,
        default_max_steps: null,
        default_max_vision_calls: null,
        default_max_cost_rmb: null,
        tenant_price_in_per_1k: null,
        tenant_price_out_per_1k: null,
        updated_by: '',
        updated_at_iso: null,
      },
      tenant_default: baseEffective,
      effective: baseEffective,
    };
    vi.spyOn(batchModelsApi, 'fetchUserModelConfig').mockResolvedValue(userResp);
    const tenantUpdateSpy = vi.spyOn(batchModelsApi, 'updateTenantModelConfig');
    const userUpdateSpy = vi.spyOn(batchModelsApi, 'updateUserModelConfig').mockResolvedValue({
      ...userResp,
      inheriting_tenant_default: false,
      stored: { ...userResp.stored, configured: true, text_model: 'zai-org/GLM-5.3-Flash', model_source: 'CATALOG' },
      effective: { ...baseEffective, text_model: 'zai-org/GLM-5.3-Flash', field_sources: { text_model: 'USER_CUSTOM' } },
    });

    const wrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    // W13.5：USER 显示「我的模型与 BYOK 配置」+ 继承状态，无管理员子页签、无单价输入框，但可编辑保存个人配置
    expect(wrap.find('[data-testid="model-config-admin-tabs"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="inheriting-tenant-default-badge"]').text()).toContain('继承全局默认');
    expect(wrap.find('[data-testid="tenant-price-in-input"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="effective-config-table"]').exists()).toBe(true);
    for (const btnId of [
      'probe-text-btn',
      'probe-vision-btn',
      'save-model-config-btn',
      'reset-model-config-btn',
    ]) {
      const btn = wrap.find(`[data-testid="${btnId}"]`);
      expect(btn.exists(), `${btnId} should render`).toBe(true);
      expect((btn.element as HTMLButtonElement).disabled, `${btnId} should be enabled for personal config`).toBe(false);
    }

    await wrap.find('[data-testid="text-model-input"]').setValue('zai-org/GLM-5.3-Flash');
    await wrap.find('[data-testid="save-model-config-btn"]').trigger('click');
    await flushPromises();
    expect(userUpdateSpy).toHaveBeenCalledTimes(1);
    expect(tenantUpdateSpy).not.toHaveBeenCalled();
    expect(wrap.find('[data-testid="personal-config-active-badge"]').exists()).toBe(true);
  });

  it('supports two-stage BatchView preview, parked snapshot replay, bounded polling & ComplianceView selective exports', async () => {
    vi.useFakeTimers();
    seedRole('USER', 'op_creator');
    await router.push('/batch');

    vi.spyOn(batchModelsApi, 'fetchBatchProfiles').mockResolvedValue([
      {
        profile_id: 'builtin_range',
        name: '内置靶场',
        track: 'range',
        enabled: true,
        authorization_id: 'auth_1',
        valid_until: '2099-01-01T00:00:00Z',
        path_prefixes: ['/'],
      },
    ]);
    vi.spyOn(batchModelsApi, 'fetchBatchCredentials').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatchScripts').mockResolvedValue([
      {
        script_id: 'sc_1',
        tenant_id: 'tenant_a',
        name: '申报剧本',
        profile_id: 'builtin_range',
        published_version: 1,
        latest_version: 1,
        pending_proposal_version: null,
        required_params: [
          { field_key: 'company_name', label: '公司', sample_value: 'A', required: true, action: 'fill' },
        ],
        updated_at_iso: '2026-11-29T00:00:00Z',
      },
    ]);

    const runningDetail = {
      batch_id: 'batch_w13_ui',
      tenant_id: 'tenant_a',
      created_by: 'op_creator',
      created_by_role: 'USER',
      title: '测试批次',
      execution_mode: 'script' as const,
      schedule_mode: 'immediate' as const,
      status: 'RUNNING' as const,
      profile_id: 'builtin_range',
      credential_id: null,
      script_id: 'sc_1',
      script_version: 1,
      tier: 'balanced' as const,
      source_filename: 'demo.csv',
      source_file_format: 'csv' as const,
      source_encoding: 'gb18030',
      total_rows: 1,
      pending_rows: 0,
      running_rows: 0,
      suspended_rows: 1,
      completed_rows: 0,
      failed_rows: 0,
      cancelled_rows: 0,
      expired_rows: 0,
      cancel_requested: false,
      max_cost_rmb: '10.0000',
      platform_cost_rmb: '0.0000',
      tenant_cost_rmb: null,
      tenant_cost_status: 'UNKNOWN' as const,
      tenant_cost_source: null,
      started_at_iso: '2026-11-29T01:00:00Z',
      finished_at_iso: null,
      created_at_iso: '2026-11-29T01:00:00Z',
      updated_at_iso: '2026-11-29T01:00:00Z',
      start_url: '',
      column_mapping: { company_name: '公司名称' },
      instruction_template: '',
      instruction_column: '',
      amount_columns: [],
      quantity_columns: [],
      items_total: 1,
      items: [
        {
          item_id: 'bitem_1',
          batch_id: 'batch_w13_ui',
          row_index: 1,
          status: 'SUSPENDED' as const,
          suspended_kind: 'L3_PARKED' as const,
          task_id: 'task_parked_1',
          parked_approval_id: 'apr_old_1',
          attempts: 1,
          max_retries: 2,
          error_retryable: false,
          error_code: 'L3_PARKED',
          error_message: '已停靠',
          receipt_summary: {},
          platform_cost_rmb: '0.0000',
          tenant_cost_rmb: null,
          tenant_cost_status: 'UNKNOWN' as const,
          is_offpeak_routed: false,
          created_at_iso: '2026-11-29T01:00:00Z',
          updated_at_iso: '2026-11-29T01:00:00Z',
        },
      ],
    };

    const completedDetail = {
      ...runningDetail,
      status: 'COMPLETED' as const,
      suspended_rows: 0,
      completed_rows: 1,
      items: [{ ...runningDetail.items[0], status: 'COMPLETED' as const, suspended_kind: '' as const }],
    };

    // USER / ADMIN 均可签批批次鲜活 L3，initPage 会拉取待批列表（本用例仅验证重放与轮询）
    vi.spyOn(batchModelsApi, 'fetchPendingApprovalsForBatch').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatches').mockResolvedValue({ total: 1, items: [runningDetail] });
    const detailSpy = vi
      .spyOn(batchModelsApi, 'fetchBatchDetail')
      .mockResolvedValueOnce(runningDetail)
      .mockResolvedValue(completedDetail);

    vi.spyOn(batchModelsApi, 'previewBatchUpload')
      .mockResolvedValueOnce({
        valid: false,
        execution_mode: 'script',
        source_filename: 'demo.csv',
        file_format: 'csv',
        detected_encoding: 'gb18030',
        row_count: 1,
        headers: ['公司名称', '备注'],
        sample_rows: [{ 公司名称: '甲公司', 备注: '测试' }],
        required_params: ['company_name'],
        suggested_mapping: {},
        unused_headers: ['公司名称', '备注'],
        duplicate_headers: [],
        missing_params: ['company_name'],
        invalid_row_numbers: [],
        errors: ['缺少必填参数映射：company_name'],
      })
      .mockRejectedValueOnce(
        new ApiError(422, 'BATCH_PREVIEW_INVALID', 'BATCH_PREVIEW_INVALID', {
          error_code: 'BATCH_PREVIEW_INVALID',
          detail: {
            valid: false,
            execution_mode: 'script',
            source_filename: 'demo.csv',
            file_format: 'csv',
            detected_encoding: 'gb18030',
            row_count: 1,
            headers: ['公司名称', '备注'],
            sample_rows: [],
            required_params: ['company_name'],
            suggested_mapping: {},
            unused_headers: ['公司名称', '备注'],
            duplicate_headers: [],
            missing_params: ['company_name'],
            invalid_row_numbers: [],
            errors: ['明确映射缺失 company_name'],
          },
        }),
      )
      .mockResolvedValueOnce({
        valid: true,
        execution_mode: 'script',
        source_filename: 'demo.csv',
        file_format: 'csv',
        detected_encoding: 'gb18030',
        row_count: 1,
        headers: ['公司名称', '备注'],
        sample_rows: [{ 公司名称: '甲公司', 备注: '测试' }],
        required_params: ['company_name'],
        suggested_mapping: {},
        unused_headers: ['备注'],
        duplicate_headers: [],
        missing_params: [],
        invalid_row_numbers: [],
        errors: [],
      });

    vi.spyOn(batchModelsApi, 'fetchParkedSnapshot').mockResolvedValue({
      batch_id: 'batch_w13_ui',
      row_index: 1,
      item_id: 'bitem_1',
      task_id: 'task_parked_1',
      parked_approval_id: 'apr_old_1',
      original_approval_status: 'EXPIRED_OR_STALE',
      status_note: '原 L3 审批单已停靠作废（EXPIRED_OR_STALE），旧签章不可复用',
      target_label: '确认提交',
      page_url: 'http://127.0.0.1:18900/declare',
      all_matched: true,
      total_diff_yuan: '0.00',
      comparisons: [],
      roi_image_base64: '',
      created_at_iso: '2026-11-29T01:00:00Z',
      expires_at_iso: '2026-11-29T01:10:00Z',
    });
    const replaySpy = vi.spyOn(batchModelsApi, 'replayBatchItem').mockResolvedValue(runningDetail.items[0]);

    const wrap = mount(BatchView, { global: { plugins: [router] } });
    await flushPromises();

    expect(wrap.find('[data-testid="takeover-seat-notice"]').text()).toContain(
      '等待人工接管的行会暂时占用 1 个浏览器席位',
    );
    expect(wrap.find('[data-testid="takeover-seat-notice"]').attributes('title')).toContain('TAKEOVER_HOLD');
    expect(wrap.find('[data-testid="batch-detail-meta"]').text()).toContain('gb18030');

    // View parked snapshot modal (read-only, zero approve button)
    await wrap.find('[data-testid="view-parked-btn-1"]').trigger('click');
    await flushPromises();
    expect(wrap.find('[data-testid="parked-snapshot-modal"]').text()).toContain('EXPIRED_OR_STALE');
    await wrap.find('[data-testid="close-parked-modal-btn"]').trigger('click');

    // Replay parked row
    await wrap.find('[data-testid="replay-item-btn-1"]').trigger('click');
    await flushPromises();
    expect(replaySpy).toHaveBeenCalledWith('batch_w13_ui', 1);

    // Bounded 2000ms polling stops cleanly once status reaches terminal COMPLETED
    const callsAtTerminal = detailSpy.mock.calls.length;
    await vi.advanceTimersByTimeAsync(2100);
    await flushPromises();
    const callsAfterOneMoreTick = detailSpy.mock.calls.length;
    await vi.advanceTimersByTimeAsync(6000);
    await flushPromises();
    expect(detailSpy.mock.calls.length).toBe(callsAfterOneMoreTick);
    expect(callsAfterOneMoreTick).toBeGreaterThanOrEqual(callsAtTerminal);

    // ComplianceView hides export buttons for synthetic model_config: and script-gov: task_ids
    setActivePinia(createPinia());
    seedRole('USER');
    await router.push('/compliance');
    vi.spyOn(analyticsApi, 'fetchVaultSummary').mockResolvedValue({ tenant_id: 'tenant_a', total_count: 0, credentials: [] });
    vi.spyOn(analyticsApi, 'fetchAllowlistProfiles').mockResolvedValue([]);
    vi.spyOn(analyticsApi, 'fetchAuditTimeline').mockResolvedValue({
      from: null,
      to: null,
      timezone: 'UTC',
      next_before_seq: null,
      chain_verification: { valid: true },
      entries: [
        {
          seq: 1,
          event_id: 'e1',
          task_id: 'task_real_001',
          step_index: 1,
          event_kind: 'TASK_COMPLETED',
          actor_role: 'USER',
          actor_id: 'op1',
          target_url: '',
          created_at: '2026-11-29T00:00:00+00:00',
          created_at_ts: '2026-11-29T00:00:00+00:00',
          entry_hash: 'aaa'.repeat(10),
          prev_hash: '0'.repeat(64),
          frame_id: null,
        },
        {
          seq: 2,
          event_id: 'e2',
          task_id: 'model_config:tenant_a',
          step_index: 0,
          event_kind: 'SECURITY_ALERT',
          actor_role: 'ADMIN',
          actor_id: 'adm1',
          target_url: '',
          created_at: '2026-11-29T00:00:00+00:00',
          created_at_ts: '2026-11-29T00:00:00+00:00',
          entry_hash: 'bbb'.repeat(10),
          prev_hash: 'aaa'.repeat(10),
          frame_id: null,
        },
        {
          seq: 3,
          event_id: 'e3',
          task_id: 'script-gov:sc_1',
          step_index: 1,
          event_kind: 'ACTION_EXECUTED',
          actor_role: 'ADMIN',
          actor_id: 'adm1',
          target_url: '',
          created_at: '2026-11-29T00:00:00+00:00',
          created_at_ts: '2026-11-29T00:00:00+00:00',
          entry_hash: 'ccc'.repeat(10),
          prev_hash: 'bbb'.repeat(10),
          frame_id: null,
        },
      ],
    });
    const dlSpy = vi
      .spyOn(batchModelsApi, 'downloadTaskAuditReport')
      .mockResolvedValue({ blob: new Blob(['<html></html>']), filename: 'audit.html' });
    vi.spyOn(batchModelsApi, 'triggerBlobDownload').mockImplementation(() => {});

    const compWrap = mount(ComplianceView, { global: { plugins: [router] } });
    await flushPromises();

    expect(compWrap.find('[data-testid="export-task-html-1"]').exists()).toBe(true);
    expect(compWrap.find('[data-testid="export-task-html-2"]').exists()).toBe(false);
    expect(compWrap.find('[data-testid="export-disabled-2"]').exists()).toBe(true);
    expect(compWrap.find('[data-testid="export-task-html-3"]').exists()).toBe(false);
    expect(compWrap.find('[data-testid="export-disabled-3"]').exists()).toBe(true);

    await compWrap.find('[data-testid="export-task-html-1"]').trigger('click');
    await flushPromises();
    expect(dlSpy).toHaveBeenCalledWith('task_real_001', 'html');
  });

  it('hides replay button on PENDING_FRESH_L3_APPROVAL and disables replay/resume on cancelled batch', async () => {
    seedRole('USER', 'op_creator');
    await router.push('/batch');

    vi.spyOn(batchModelsApi, 'fetchBatchProfiles').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatchCredentials').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatchScripts').mockResolvedValue([]);

    const baseItem = {
      item_id: 'bitem_fresh',
      batch_id: 'batch_guard_ui',
      row_index: 1,
      status: 'SUSPENDED' as const,
      suspended_kind: 'L3_PARKED' as const,
      task_id: 'task_live_1',
      parked_approval_id: 'apr_old_1',
      attempts: 2,
      max_retries: 2,
      error_retryable: false,
      error_code: 'PENDING_FRESH_L3_APPROVAL',
      error_message: '等待他人签批',
      receipt_summary: {},
      platform_cost_rmb: '0.0000',
      tenant_cost_rmb: null,
      tenant_cost_status: 'UNKNOWN' as const,
      is_offpeak_routed: false,
      created_at_iso: '2026-11-29T01:00:00Z',
      updated_at_iso: '2026-11-29T01:00:00Z',
    };

    const liveBatch = {
      batch_id: 'batch_guard_ui',
      tenant_id: 'tenant_a',
      created_by: 'op_creator',
      created_by_role: 'USER',
      title: '重放保护测试批',
      execution_mode: 'instruction' as const,
      schedule_mode: 'immediate' as const,
      status: 'SUSPENDED' as const,
      profile_id: 'builtin_range',
      credential_id: null,
      script_id: null,
      script_version: null,
      tier: 'balanced' as const,
      source_filename: 'guard.csv',
      source_file_format: 'csv' as const,
      source_encoding: 'utf-8-sig',
      total_rows: 1,
      pending_rows: 0,
      running_rows: 0,
      suspended_rows: 1,
      completed_rows: 0,
      failed_rows: 0,
      cancelled_rows: 0,
      expired_rows: 0,
      cancel_requested: false,
      max_cost_rmb: '10.0000',
      platform_cost_rmb: '0.0000',
      tenant_cost_rmb: null,
      tenant_cost_status: 'UNKNOWN' as const,
      tenant_cost_source: null,
      started_at_iso: '2026-11-29T01:00:00Z',
      finished_at_iso: null,
      created_at_iso: '2026-11-29T01:00:00Z',
      updated_at_iso: '2026-11-29T01:00:00Z',
      start_url: '',
      column_mapping: {},
      instruction_template: '',
      instruction_column: 'req',
      amount_columns: [],
      quantity_columns: [],
      items_total: 1,
      items: [baseItem],
    };

    const cancelledBatch = {
      ...liveBatch,
      status: 'CANCELLED' as const,
      cancel_requested: true,
      items: [{ ...baseItem, error_code: 'L3_PARKED' }],
    };

    vi.spyOn(batchModelsApi, 'fetchPendingApprovalsForBatch').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatches').mockResolvedValue({ total: 1, items: [liveBatch] });
    const detailSpy = vi
      .spyOn(batchModelsApi, 'fetchBatchDetail')
      .mockResolvedValueOnce(liveBatch)
      .mockResolvedValueOnce(cancelledBatch);

    const wrap = mount(BatchView, { global: { plugins: [router] } });
    await flushPromises();

    // PENDING_FRESH_L3_APPROVAL 隐藏重放按钮，允许正常续跑按钮可点
    expect(wrap.find('[data-testid="replay-item-btn-1"]').exists()).toBe(false);
    expect((wrap.find('[data-testid="batch-resume-btn"]').element as HTMLButtonElement).disabled).toBe(false);

    // 切换到已取消批次后，即便是 L3_PARKED 行也不显示重放，且断点续跑禁用
    await wrap.find('[data-testid="batch-row-batch_guard_ui"]').trigger('click');
    await flushPromises();
    expect(detailSpy).toHaveBeenCalledTimes(2);
    expect(wrap.find('[data-testid="replay-item-btn-1"]').exists()).toBe(false);
    expect((wrap.find('[data-testid="batch-resume-btn"]').element as HTMLButtonElement).disabled).toBe(true);
  });

  it('refreshes pendingApprovals and revokes live approval hint after cancelling batch', async () => {
    seedRole('USER', 'apr_reviewer');
    await router.push('/batch');

    vi.spyOn(batchModelsApi, 'fetchBatchProfiles').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatchCredentials').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatchScripts').mockResolvedValue([]);

    const liveItem = {
      item_id: 'bitem_live_cancel',
      batch_id: 'batch_cancel_live',
      row_index: 1,
      status: 'SUSPENDED' as const,
      suspended_kind: 'L3_PARKED' as const,
      task_id: 'task_live_cancel_1',
      parked_approval_id: 'apr_old_cancel_1',
      attempts: 2,
      max_retries: 2,
      error_retryable: false,
      error_code: 'PENDING_FRESH_L3_APPROVAL',
      error_message: '等待他人签批',
      receipt_summary: {},
      platform_cost_rmb: '0.0000',
      tenant_cost_rmb: null,
      tenant_cost_status: 'UNKNOWN' as const,
      is_offpeak_routed: false,
      created_at_iso: '2026-11-29T01:00:00Z',
      updated_at_iso: '2026-11-29T01:00:00Z',
    };

    const beforeBatch = {
      batch_id: 'batch_cancel_live',
      tenant_id: 'tenant_a',
      created_by: 'op_creator',
      created_by_role: 'USER',
      title: '级联作废测试批',
      execution_mode: 'instruction' as const,
      schedule_mode: 'immediate' as const,
      status: 'SUSPENDED' as const,
      profile_id: 'builtin_range',
      credential_id: null,
      script_id: null,
      script_version: null,
      tier: 'balanced' as const,
      source_filename: 'cancel_live.csv',
      source_file_format: 'csv' as const,
      source_encoding: 'utf-8-sig',
      total_rows: 1,
      pending_rows: 0,
      running_rows: 0,
      suspended_rows: 1,
      completed_rows: 0,
      failed_rows: 0,
      cancelled_rows: 0,
      expired_rows: 0,
      cancel_requested: false,
      max_cost_rmb: '10.0000',
      platform_cost_rmb: '0.0000',
      tenant_cost_rmb: null,
      tenant_cost_status: 'UNKNOWN' as const,
      tenant_cost_source: null,
      started_at_iso: '2026-11-29T01:00:00Z',
      finished_at_iso: null,
      created_at_iso: '2026-11-29T01:00:00Z',
      updated_at_iso: '2026-11-29T01:00:00Z',
      start_url: '',
      column_mapping: {},
      instruction_template: '',
      instruction_column: 'req',
      amount_columns: [],
      quantity_columns: [],
      items_total: 1,
      items: [liveItem],
    };

    const afterCancelBatch = {
      ...beforeBatch,
      status: 'CANCELLED' as const,
      cancel_requested: true,
      suspended_rows: 0,
      cancelled_rows: 1,
      items: [{ ...liveItem, status: 'CANCELLED' as const, suspended_kind: '' as const, error_code: 'CANCELLED' }],
    };

    let batchCancelled = false;
    vi.spyOn(batchModelsApi, 'fetchBatches').mockImplementation(async () => ({
      total: 1,
      items: [batchCancelled ? afterCancelBatch : beforeBatch],
    }));
    vi.spyOn(batchModelsApi, 'fetchBatchDetail').mockImplementation(async () =>
      batchCancelled ? afterCancelBatch : beforeBatch,
    );
    const pendingSpy = vi
      .spyOn(batchModelsApi, 'fetchPendingApprovalsForBatch')
      .mockImplementation(async () =>
        batchCancelled
          ? []
          : [
              {
                approval_id: 'apr_live_99',
                task_id: 'task_live_cancel_1',
                tenant_id: 'tenant_a',
                profile_id: 'builtin_range',
                initiator_id: 'op_creator',
                status: 'PENDING',
                dual_review_required: false,
                approval_stage: 'AWAITING_FIRST',
                target_label: '确认提交',
                page_url: 'http://127.0.0.1:18900/declare',
                created_at_iso: '2026-11-29T01:00:00Z',
                expires_at_iso: '2099-01-01T00:00:00Z',
              },
            ],
      );

    const wrapApr = mount(BatchView, { global: { plugins: [router] } });
    await flushPromises();
    expect(wrapApr.find('[data-testid="approve-live-item-btn-1"]').exists()).toBe(true);

    // 模拟 ADMIN 执行取消并刷新审批列表
    seedRole('ADMIN', 'admin_w13_1');
    const cancelSpy = vi.spyOn(batchModelsApi, 'cancelBatchJob').mockImplementation(async () => {
      batchCancelled = true;
      return afterCancelBatch;
    });
    const wrapAdmin = mount(BatchView, { global: { plugins: [router] } });
    await flushPromises();
    await wrapAdmin.find('[data-testid="batch-cancel-btn"]').trigger('click');
    await flushPromises();

    expect(cancelSpy).toHaveBeenCalledWith('batch_cancel_live');
    expect(wrapAdmin.text()).toContain('已同步作废并释放浏览器席位');

    // 再切回 USER 刷新详情，pendingApprovals 已被清空，签批按钮不再可见
    seedRole('USER', 'apr_reviewer');
    await flushPromises();
    const wrapAprAfter = mount(BatchView, { global: { plugins: [router] } });
    await flushPromises();
    expect(pendingSpy).toHaveBeenCalled();
    expect(wrapAprAfter.find('[data-testid="approve-live-item-btn-1"]').exists()).toBe(false);
  });
});
