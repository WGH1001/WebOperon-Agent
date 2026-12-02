import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import * as batchModelsApi from '../src/api/batch_and_models';
import AuditTimelinePanel from '../src/components/AuditTimelinePanel.vue';
import L3ApprovalPanel from '../src/components/L3ApprovalPanel.vue';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import TopNavShell from '../src/components/TopNavShell.vue';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type {
  AnalyticsSummary,
  ApprovalDetail,
  RoleKind,
  TenantModelCatalogResponse,
  TenantModelConfigResponse,
  TenantPolicy,
  UserModelConfigResponse,
  UserProfile,
} from '../src/types/api';
import AdminUsersView from '../src/views/AdminUsersView.vue';
import CostView from '../src/views/CostView.vue';
import DistillView from '../src/views/DistillView.vue';
import ModelConfigView from '../src/views/ModelConfigView.vue';

function seedAuth(role: RoleKind, userId = `u_${role.toLowerCase()}`) {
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

function makeApprovalDetail(
  id: string,
  initiatorId: string,
  overrides: Partial<ApprovalDetail> = {},
): ApprovalDetail {
  return {
    approval_id: id,
    task_id: 'task_w134_1',
    tenant_id: 'tenant_a',
    profile_id: 'builtin_range',
    initiator_id: initiatorId,
    status: 'PENDING',
    dual_review_required: false,
    approval_stage: 'AWAITING_FIRST',
    first_approver_id: null,
    second_approver_id: null,
    target_label: '确认正式提交申报（L3 不可逆）',
    page_url: 'http://127.0.0.1:18900/declare',
    reissued_from: null,
    created_at_iso: '2026-11-26T00:00:00Z',
    expires_at_iso: '2026-11-26T00:05:00Z',
    reconciliation: {
      all_matched: true,
      total_diff_yuan: '0.00',
      readback_digest: 'sha_exact',
      comparisons: [],
    },
    roi_image_base64: 'iVBORw0K',
    pending_action: { action: 'click', target_id: 22 },
    challenge: { challenge_id: `ch_${id}` },
    ...overrides,
  };
}

function makePolicy(strict: boolean, allowUserByok = true): TenantPolicy {
  return {
    tenant_id: 'tenant_a',
    name: 'tenant_a',
    dual_review_enabled: false,
    dual_review_amount_threshold_yuan: null,
    strict_admin_approval: strict,
    allow_user_byok: allowUserByok,
    updated_at_iso: '2026-11-30T00:00:00Z',
  };
}

const emptySummary: AnalyticsSummary = {
  from: '2026-11-20T00:00:00+00:00',
  to: '2026-11-27T00:00:00+00:00',
  timezone: 'UTC',
  total_tasks: 0,
  status_counts: {},
  tier_counts: {},
  total_cost_rmb: '0.0000',
  steps_total: 0,
  ax_tree_steps: 0,
  vision_calls: 0,
  replay_task_count: 0,
  script_count: 0,
  proposal_count: 0,
};

const catalogResponse: TenantModelCatalogResponse = {
  strict_inner_model_only: false,
  platform_models: [],
  tenant_custom_models: [],
  default_tier: 'balanced',
  tier_defaults: [],
};

const configResponse: TenantModelConfigResponse = {
  stored: {
    tenant_id: 'tenant_a',
    configured: true,
    enabled: true,
    preferred_channel_env: null,
    text_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
    vision_model: null,
    model_source: 'CATALOG',
    require_byok_vision: false,
    custom_base_url: null,
    has_custom_api_key: false,
    api_key_masked: null,
    default_tier: 'balanced',
    default_max_steps: 25,
    default_max_vision_calls: 6,
    default_max_cost_rmb: '1.5000',
    tenant_price_in_per_1k: null,
    tenant_price_out_per_1k: null,
    updated_by: 'admin1',
    updated_at_iso: '2026-11-30T00:00:00Z',
  },
  effective: {
    channel_env: 'demo',
    text_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
    vision_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
    model_source: 'CATALOG',
    custom_base_url: null,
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
};

function makeUserConfigResponse(blocked = false): UserModelConfigResponse {
  return {
    tenant_id: 'tenant_a',
    user_id: 'u_user',
    allow_user_byok: !blocked,
    user_byok_blocked: blocked,
    inheriting_tenant_default: true,
    stored: {
      ...configResponse.stored,
      user_id: 'u_user',
      configured: false,
      text_model: null,
      model_source: null,
      default_tier: null,
      default_max_steps: null,
      default_max_vision_calls: null,
      default_max_cost_rmb: null,
      updated_by: '',
      updated_at_iso: null,
    },
    tenant_default: configResponse.effective,
    effective: configResponse.effective,
  };
}

function mockModelConfigApis(userBlocked = false): void {
  vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue(catalogResponse);
  vi.spyOn(batchModelsApi, 'fetchTenantModelConfig').mockResolvedValue(configResponse);
  vi.spyOn(batchModelsApi, 'fetchUserModelConfig').mockResolvedValue(makeUserConfigResponse(userBlocked));
}

function mockAuditTimeline(timelineApi: typeof analyticsApi): void {
  vi.spyOn(timelineApi, 'fetchAuditTimeline').mockResolvedValue({
    from: null,
    to: null,
    timezone: 'UTC',
    next_before_seq: null,
    chain_verification: { valid: true },
    entries: [],
  });
}

describe('W13.4 two-role workspace: tabs, scope switches, model config read-only & self-approval branches', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('(a) renders all six business tabs for USER and ADMIN, with tab-admin-users only for ADMIN', async () => {
    const businessTabs = ['cockpit', 'distill', 'cost', 'compliance', 'batch', 'model-config'];
    for (const role of ['USER', 'ADMIN'] as const) {
      setActivePinia(createPinia());
      seedAuth(role);
      await router.push('/cockpit');
      await router.isReady();
      const wrap = mount(TopNavShell, { global: { plugins: [router] } });
      for (const tab of businessTabs) {
        expect(wrap.find(`[data-testid="tab-${tab}"]`).exists(), `${role} sees tab-${tab}`).toBe(true);
      }
      expect(wrap.find('[data-testid="tab-admin-users"]').exists()).toBe(role === 'ADMIN');
    }
  });

  it('(b) renders task-scope-switch in TaskSubmitPanel for ADMIN only', () => {
    seedAuth('USER', 'u_user');
    const userWrap = mount(TaskSubmitPanel);
    expect(userWrap.find('[data-testid="task-scope-switch"]').exists()).toBe(false);
    expect(userWrap.find('[data-testid="task-scope-own"]').exists()).toBe(false);
    expect(userWrap.find('[data-testid="task-scope-all"]').exists()).toBe(false);

    setActivePinia(createPinia());
    seedAuth('ADMIN', 'u_admin');
    const adminWrap = mount(TaskSubmitPanel);
    expect(adminWrap.find('[data-testid="task-scope-switch"]').exists()).toBe(true);
    expect(adminWrap.find('[data-testid="task-scope-own"]').exists()).toBe(true);
    expect(adminWrap.find('[data-testid="task-scope-all"]').exists()).toBe(true);
  });

  it('(c) lets USER manage personal config (without global admin tabs) and lets ADMIN manage global default & per-user configs', async () => {
    seedAuth('USER');
    await router.push('/model-config');
    mockModelConfigApis(false);
    const userWrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    // W13.5：USER 可编辑个人模型配置，无管理员子页签，无单价字段
    expect(userWrap.find('[data-testid="model-config-admin-tabs"]').exists()).toBe(false);
    expect(userWrap.find('[data-testid="inheriting-tenant-default-badge"]').exists()).toBe(true);
    expect(userWrap.find('[data-testid="tenant-price-in-input"]').exists()).toBe(false);
    for (const btnId of [
      'probe-text-btn',
      'probe-vision-btn',
      'save-model-config-btn',
      'reset-model-config-btn',
    ]) {
      expect((userWrap.find(`[data-testid="${btnId}"]`).element as HTMLButtonElement).disabled).toBe(false);
    }

    setActivePinia(createPinia());
    seedAuth('ADMIN');
    await router.push('/model-config');
    mockModelConfigApis(false);
    const adminWrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    expect(adminWrap.find('[data-testid="model-config-admin-tabs"]').exists()).toBe(true);
    expect(adminWrap.find('[data-testid="tab-global-default"]').exists()).toBe(true);
    expect(adminWrap.find('[data-testid="tab-user-configs"]').exists()).toBe(true);
    for (const btnId of [
      'probe-text-btn',
      'probe-vision-btn',
      'save-model-config-btn',
      'reset-model-config-btn',
    ]) {
      expect((adminWrap.find(`[data-testid="${btnId}"]`).element as HTMLButtonElement).disabled).toBe(false);
    }
  });

  it('(d1) same initiator + strict_admin_approval shows same-initiator-guard with disabled buttons', () => {
    seedAuth('USER', 'self_user');
    const cockpit = useCockpitStore();
    cockpit.tenantPolicy = makePolicy(true);
    cockpit.activeApprovalId = 'apr_strict';
    cockpit.activeApprovalDetail = makeApprovalDetail('apr_strict', 'self_user');

    const wrap = mount(L3ApprovalPanel);
    expect(wrap.find('[data-testid="same-initiator-guard"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="same-initiator-guard"]').text()).toContain('严格审批模式');
    expect(wrap.find('[data-testid="self-approval-warning"]').exists()).toBe(false);
    expect((wrap.find('[data-testid="approve-btn"]').element as HTMLButtonElement).disabled).toBe(true);
    expect((wrap.find('[data-testid="reject-btn"]').element as HTMLButtonElement).disabled).toBe(true);
  });

  it('(d2) same initiator + dual_review_required shows same-initiator-guard', () => {
    seedAuth('USER', 'self_user');
    const cockpit = useCockpitStore();
    cockpit.tenantPolicy = null;
    cockpit.activeApprovalId = 'apr_dual';
    cockpit.activeApprovalDetail = makeApprovalDetail('apr_dual', 'self_user', {
      dual_review_required: true,
    });

    const wrap = mount(L3ApprovalPanel);
    expect(wrap.find('[data-testid="same-initiator-guard"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="same-initiator-guard"]').text()).toContain('双人复核');
    expect(wrap.find('[data-testid="self-approval-warning"]').exists()).toBe(false);
    expect((wrap.find('[data-testid="approve-btn"]').element as HTMLButtonElement).disabled).toBe(true);
  });

  it('(d3) same initiator with lenient policy shows self-approval-warning with clickable approve button', async () => {
    seedAuth('USER', 'self_user');
    const cockpit = useCockpitStore();
    cockpit.tenantPolicy = makePolicy(false);
    cockpit.activeApprovalId = 'apr_self';
    cockpit.activeApprovalDetail = makeApprovalDetail('apr_self', 'self_user');

    const decideSpy = vi
      .spyOn(useAuthStore().client, 'decideApproval')
      .mockResolvedValue({
        approval: { ...makeApprovalDetail('apr_self', 'self_user'), status: 'APPROVED' },
        task: {
          task_id: 'task_w134_1',
          tenant_id: 'tenant_a',
          initiator_id: 'self_user',
          initiator_role: 'USER',
          profile_id: 'builtin_range',
          credential_id: null,
          tier: 'balanced',
          instruction: '提交申报',
          status: 'COMPLETED',
          circuit_break_reason: '',
          steps_used: 1,
          vision_calls_used: 0,
          total_cost_rmb: '0.0000',
          receipt_summary: {},
          error_message: '',
          security_reason: '',
          pending_approval_id: null,
          clarification_questions: [],
          created_at_iso: '2026-11-26T00:00:00Z',
          updated_at_iso: '2026-11-26T00:00:00Z',
        },
      } as never);
    vi.spyOn(useAuthStore().client, 'listPendingApprovals').mockResolvedValue([]);
    vi.spyOn(useAuthStore().client, 'getApprovalDetail').mockResolvedValue(
      makeApprovalDetail('apr_self', 'self_user', { status: 'APPROVED' }),
    );
    vi.spyOn(useAuthStore().client, 'listTasks').mockResolvedValue([]);

    const wrap = mount(L3ApprovalPanel);
    expect(wrap.find('[data-testid="self-approval-warning"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="self-approval-warning"]').text()).toContain('本人自批');
    expect(wrap.find('[data-testid="self-approval-warning"]').attributes('title')).toContain('SELF_APPROVAL');
    expect(wrap.find('[data-testid="same-initiator-guard"]').exists()).toBe(false);
    expect((wrap.find('[data-testid="approve-btn"]').element as HTMLButtonElement).disabled).toBe(false);

    await wrap.find('[data-testid="approve-btn"]').trigger('click');
    expect(decideSpy).toHaveBeenCalledWith('apr_self', 'APPROVE', '');
  });

  it('(e) renders scope switches for ADMIN only across DistillView / CostView / AuditTimelinePanel', async () => {
    // DistillView
    seedAuth('USER');
    await router.push('/distill');
    vi.spyOn(analyticsApi, 'fetchScripts').mockResolvedValue([]);
    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValue(emptySummary);
    const distillUser = mount(DistillView, { global: { plugins: [router] } });
    await flushPromises();
    expect(distillUser.find('[data-testid="distill-scope-switch"]').exists()).toBe(false);

    setActivePinia(createPinia());
    seedAuth('ADMIN');
    await router.push('/distill');
    vi.spyOn(analyticsApi, 'fetchScripts').mockResolvedValue([]);
    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValue(emptySummary);
    const distillAdmin = mount(DistillView, { global: { plugins: [router] } });
    await flushPromises();
    expect(distillAdmin.find('[data-testid="distill-scope-switch"]').exists()).toBe(true);
    expect(distillAdmin.find('[data-testid="distill-scope-own"]').exists()).toBe(true);
    expect(distillAdmin.find('[data-testid="distill-scope-all"]').exists()).toBe(true);

    // CostView
    setActivePinia(createPinia());
    seedAuth('USER');
    await router.push('/cost');
    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValue(emptySummary);
    vi.spyOn(analyticsApi, 'fetchCostSeries').mockResolvedValue({
      from: null,
      to: null,
      granularity: 'day',
      timezone: 'UTC',
      points: [],
    });
    vi.spyOn(analyticsApi, 'fetchTierPolicy').mockResolvedValue({ default_tier: 'balanced', tiers: [] });
    const costUser = mount(CostView, { global: { plugins: [router] } });
    await flushPromises();
    expect(costUser.find('[data-testid="cost-scope-switch"]').exists()).toBe(false);

    setActivePinia(createPinia());
    seedAuth('ADMIN');
    await router.push('/cost');
    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValue(emptySummary);
    vi.spyOn(analyticsApi, 'fetchCostSeries').mockResolvedValue({
      from: null,
      to: null,
      granularity: 'day',
      timezone: 'UTC',
      points: [],
    });
    vi.spyOn(analyticsApi, 'fetchTierPolicy').mockResolvedValue({ default_tier: 'balanced', tiers: [] });
    const costAdmin = mount(CostView, { global: { plugins: [router] } });
    await flushPromises();
    expect(costAdmin.find('[data-testid="cost-scope-switch"]').exists()).toBe(true);
    expect(costAdmin.find('[data-testid="cost-scope-all"]').exists()).toBe(true);

    // AuditTimelinePanel
    setActivePinia(createPinia());
    seedAuth('USER');
    mockAuditTimeline(analyticsApi);
    const timelineUser = mount(AuditTimelinePanel);
    await flushPromises();
    expect(timelineUser.find('[data-testid="audit-scope-switch"]').exists()).toBe(false);

    setActivePinia(createPinia());
    seedAuth('ADMIN');
    mockAuditTimeline(analyticsApi);
    const timelineAdmin = mount(AuditTimelinePanel);
    await flushPromises();
    expect(timelineAdmin.find('[data-testid="audit-scope-switch"]').exists()).toBe(true);
    expect(timelineAdmin.find('[data-testid="audit-scope-all"]').exists()).toBe(true);
  });

  it('(f) AdminUsersView lists tenant users, toggles strict policy and creates a user', async () => {
    const auth = seedAuth('ADMIN', 'usr_admin');
    await router.push('/admin/users');

    const users: UserProfile[] = [
      {
        user_id: 'usr_admin',
        username: 'admin1',
        tenant_id: 'tenant_a',
        role: 'ADMIN',
        display_name: '管理员 · 全局管控',
        active: true,
      },
      {
        user_id: 'usr_op',
        username: 'op1',
        tenant_id: 'tenant_a',
        role: 'USER',
        display_name: '普通用户 · 任务执行',
        active: true,
      },
    ];
    const listSpy = vi.spyOn(auth.client, 'listTenantUsers').mockResolvedValue(users);
    const policySpy = vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue(makePolicy(false));
    const policyUpdateSpy = vi
      .spyOn(auth.client, 'updateTenantPolicy')
      .mockResolvedValue(makePolicy(true));
    const createSpy = vi.spyOn(auth.client, 'createTenantUser').mockResolvedValue({
      user_id: 'usr_new',
      username: 'newbie',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '',
      active: true,
    });

    const wrap = mount(AdminUsersView, { global: { plugins: [router] } });
    await flushPromises();

    expect(listSpy).toHaveBeenCalled();
    expect(policySpy).toHaveBeenCalled();
    const usersPanel = wrap.find('[data-testid="admin-users-panel"]');
    expect(usersPanel.text()).toContain('admin1');
    expect(usersPanel.text()).toContain('op1');
    expect(usersPanel.text()).toContain('用户列表（2）');
    expect((wrap.find('[data-testid="admin-role-op1"]').element as HTMLSelectElement).value).toBe('USER');

    // 开启严格审批模式
    await wrap.find('[data-testid="toggle-strict-on"]').trigger('click');
    await flushPromises();
    expect(policyUpdateSpy).toHaveBeenCalledWith({ strict_admin_approval: true });

    // 打开新建用户面板并提交（表单要求用户名 >= 2 位、密码 >= 8 位）
    await wrap.find('[data-testid="admin-toggle-create"]').trigger('click');
    await wrap.find('[data-testid="admin-new-username"]').setValue('newbie');
    await wrap.find('[data-testid="admin-new-password"]').setValue('GoodPass123');
    expect(
      (wrap.find('[data-testid="admin-create-submit"]').element as HTMLButtonElement).disabled,
    ).toBe(false);
    // 表单通过 @submit.prevent 提交（jsdom 中 submit 按钮点击不会自动触发表单提交）
    await wrap.find('[data-testid="admin-create-panel"] form').trigger('submit');
    await flushPromises();
    expect(createSpy).toHaveBeenCalledWith({
      username: 'newbie',
      password: 'GoodPass123',
      role: 'USER',
      display_name: '',
    });
  });
});
