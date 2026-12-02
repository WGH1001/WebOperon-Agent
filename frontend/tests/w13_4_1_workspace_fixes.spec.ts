import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as batchModelsApi from '../src/api/batch_and_models';
import L3ApprovalPanel from '../src/components/L3ApprovalPanel.vue';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type {
  ApprovalDetail,
  ApprovalSummary,
  BatchItem,
  BatchJobDetail,
  RoleKind,
  TaskSummary,
  TenantModelCatalogResponse,
  TenantModelConfigResponse,
  TenantPolicy,
  UserModelConfigResponse,
  UserProfile,
} from '../src/types/api';
import AdminUsersView from '../src/views/AdminUsersView.vue';
import BatchView from '../src/views/BatchView.vue';
import LoginView from '../src/views/LoginView.vue';
import ModelConfigView from '../src/views/ModelConfigView.vue';

function seedAuth(role: RoleKind, userId = `u_${role.toLowerCase()}`) {
  const auth = useAuthStore();
  auth.token = `jwt_${crypto.randomUUID()}`;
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

function makeTaskSummary(overrides: Partial<TaskSummary> = {}): TaskSummary {
  return {
    task_id: 'task_w1341',
    tenant_id: 'tenant_a',
    initiator_id: 'usr_initiator',
    initiator_role: 'USER',
    profile_id: 'builtin_range',
    credential_id: null,
    tier: 'balanced',
    instruction: '提交申报',
    status: 'PENDING_HUMAN_APPROVAL',
    circuit_break_reason: '',
    steps_used: 1,
    vision_calls_used: 0,
    total_cost_rmb: '0.0000',
    receipt_summary: {},
    error_message: '',
    security_reason: '',
    pending_approval_id: 'apr_w1341',
    clarification_questions: [],
    created_at_iso: '2026-11-30T00:00:00Z',
    updated_at_iso: '2026-11-30T00:00:00Z',
    ...overrides,
  };
}

function makeApprovalSummary(overrides: Partial<ApprovalSummary> = {}): ApprovalSummary {
  return {
    approval_id: 'apr_w1341',
    task_id: 'task_w1341',
    tenant_id: 'tenant_a',
    profile_id: 'builtin_range',
    initiator_id: 'usr_initiator',
    status: 'PENDING',
    dual_review_required: false,
    approval_stage: 'AWAITING_FIRST',
    first_approver_id: null,
    second_approver_id: null,
    target_label: '确认正式提交申报（L3 不可逆）',
    page_url: 'http://127.0.0.1:18900/declare',
    reissued_from: null,
    created_at_iso: '2026-11-30T00:00:00Z',
    expires_at_iso: '2026-11-30T00:05:00Z',
    ...overrides,
  };
}

function makeApprovalDetail(overrides: Partial<ApprovalDetail> = {}): ApprovalDetail {
  return {
    ...makeApprovalSummary(),
    reconciliation: {
      all_matched: true,
      total_diff_yuan: '0.00',
      readback_digest: 'sha_w1341',
      comparisons: [
        {
          field_key: 'total_amount_yuan',
          label: '申报总金额（元）',
          kind: 'decimal',
          expected_value: '1250.60',
          actual_value: '1250.60',
          matched: true,
          diff_yuan: '0.00',
        },
      ],
    },
    roi_image_base64: 'iVBORw0K',
    pending_action: { action: 'click', target_id: 22 },
    challenge: { challenge_id: 'ch_w1341' },
    ...overrides,
  };
}

function makeBatchItem(overrides: Partial<BatchItem> = {}): BatchItem {
  return {
    item_id: 'item_w1341_1',
    batch_id: 'batch_w1341',
    row_index: 1,
    status: 'SUSPENDED',
    suspended_kind: 'L3_PARKED',
    task_id: 'task_w1341',
    parked_approval_id: 'apr_w1341',
    attempts: 1,
    max_retries: 2,
    error_retryable: false,
    error_code: 'PENDING_FRESH_L3_APPROVAL',
    error_message: '等待人工签批',
    receipt_summary: {},
    platform_cost_rmb: '0.0000',
    tenant_cost_rmb: null,
    tenant_cost_status: 'UNKNOWN',
    is_offpeak_routed: false,
    created_at_iso: '2026-11-30T00:00:00Z',
    updated_at_iso: '2026-11-30T00:00:00Z',
    ...overrides,
  };
}

function makeBatchDetail(items: BatchItem[] = [makeBatchItem()]): BatchJobDetail {
  return {
    batch_id: 'batch_w1341',
    tenant_id: 'tenant_a',
    created_by: 'usr_initiator',
    created_by_role: 'USER',
    title: '批量申报',
    execution_mode: 'script',
    schedule_mode: 'immediate',
    status: 'RUNNING',
    profile_id: 'builtin_range',
    credential_id: null,
    script_id: 'sc_w1341',
    script_version: 1,
    tier: 'balanced',
    source_filename: 'rows.csv',
    source_file_format: 'csv',
    source_encoding: 'utf-8',
    total_rows: items.length,
    pending_rows: 0,
    running_rows: 0,
    suspended_rows: items.length,
    completed_rows: 0,
    failed_rows: 0,
    cancelled_rows: 0,
    expired_rows: 0,
    cancel_requested: false,
    max_cost_rmb: '10.0000',
    platform_cost_rmb: '0.0000',
    tenant_cost_rmb: null,
    tenant_cost_status: 'UNKNOWN',
    tenant_cost_source: null,
    started_at_iso: '2026-11-30T00:00:00Z',
    finished_at_iso: null,
    created_at_iso: '2026-11-30T00:00:00Z',
    updated_at_iso: '2026-11-30T00:00:00Z',
    start_url: 'http://127.0.0.1:18900/declare',
    column_mapping: {},
    instruction_template: '',
    instruction_column: '',
    amount_columns: [],
    quantity_columns: [],
    items,
    items_total: items.length,
  };
}

const catalogResponse: TenantModelCatalogResponse = {
  strict_inner_model_only: false,
  platform_models: [
    {
      channel_env: 'demo',
      channel_kind: 'text',
      model_key: 'deepseek-v4-flash',
      model_name: 'deepseek-ai/DeepSeek-V4.1-Flash',
      default_base_url: 'https://api.siliconflow.cn/v1',
      is_default: true,
      supports_vision: false,
      timeout_sec: 60,
      temperature: 0,
      price_in_per_1k: '0.0010',
      price_out_per_1k: '0.0020',
    },
  ],
  tenant_custom_models: [],
  default_tier: 'balanced',
  tier_defaults: [],
};

const configResponse: TenantModelConfigResponse = {
  stored: {
    tenant_id: 'tenant_a',
    configured: true,
    enabled: true,
    preferred_channel_env: 'demo',
    text_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
    vision_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
    model_source: 'BYOK',
    require_byok_vision: false,
    custom_base_url: 'https://api.example.com/v1',
    has_custom_api_key: true,
    api_key_masked: 'sk-****abcd',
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
    default_max_cost_rmb: '1.5000',
    strict_inner_model_only: false,
    field_sources: {},
  },
};

function mountBatchWorkspace(aprDetail: ApprovalDetail): ReturnType<typeof mount> {
  const detail = makeBatchDetail();
  const aprSummary = makeApprovalSummary({
    approval_id: aprDetail.approval_id,
    status: aprDetail.status,
    dual_review_required: aprDetail.dual_review_required,
    approval_stage: aprDetail.approval_stage,
    first_approver_id: aprDetail.first_approver_id,
  });
  vi.spyOn(batchModelsApi, 'fetchBatches').mockResolvedValue({ total: 1, items: [detail] });
  vi.spyOn(batchModelsApi, 'fetchBatchProfiles').mockResolvedValue([]);
  vi.spyOn(batchModelsApi, 'fetchBatchCredentials').mockResolvedValue([]);
  vi.spyOn(batchModelsApi, 'fetchBatchScripts').mockResolvedValue([]);
  vi.spyOn(batchModelsApi, 'fetchPendingApprovalsForBatch').mockResolvedValue([aprSummary]);
  vi.spyOn(batchModelsApi, 'fetchBatchDetail').mockResolvedValue(detail);
  vi.spyOn(batchModelsApi, 'fetchApprovalDetailForBatch').mockResolvedValue(aprDetail);
  const auth = useAuthStore();
  vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue(makePolicy(false));
  return mount(BatchView, { global: { plugins: [router] } });
}

describe('W13.4.1 workspace regression fixes and hardening', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('(a) AdminUsersView embeds TopNavShell and drops its standalone logout button', async () => {
    const auth = seedAuth('ADMIN', 'usr_admin');
    await router.push('/admin/users');
    vi.spyOn(auth.client, 'listTenantUsers').mockResolvedValue([
      {
        user_id: 'usr_admin',
        username: 'admin1',
        tenant_id: 'tenant_a',
        role: 'ADMIN',
        display_name: '管理员',
        active: true,
      },
    ] satisfies UserProfile[]);
    vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue(makePolicy(false));
    const cockpit = useCockpitStore();
    const resetSpy = vi.spyOn(cockpit, 'resetWorkspace');

    const wrap = mount(AdminUsersView, { global: { plugins: [router] } });
    await flushPromises();

    expect(wrap.find('[data-testid="tab-cockpit"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="logout-btn"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="admin-logout-btn"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="admin-users-panel"]').exists()).toBe(true);

    await wrap.find('[data-testid="logout-btn"]').trigger('click');
    await flushPromises();
    expect(resetSpy).toHaveBeenCalledTimes(1);
  });

  it('(b) L3ApprovalPanel unlocks second-stage approval for a different user and locks the first signer', () => {
    const detail = makeApprovalDetail({
      status: 'AWAITING_SECOND_APPROVER',
      approval_stage: 'AWAITING_SECOND_APPROVER',
      dual_review_required: true,
      first_approver_id: 'usr_first',
    });

    seedAuth('USER', 'usr_first');
    let cockpit = useCockpitStore();
    cockpit.activeApprovalId = detail.approval_id;
    cockpit.activeApprovalDetail = detail;
    let wrap = mount(L3ApprovalPanel);
    expect(wrap.find('[data-testid="second-approver-guard"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="second-approver-guard"]').text()).toContain('你已完成一审签章');
    expect((wrap.find('[data-testid="approve-btn"]').element as HTMLButtonElement).disabled).toBe(true);
    expect((wrap.find('[data-testid="reject-btn"]').element as HTMLButtonElement).disabled).toBe(true);

    setActivePinia(createPinia());
    seedAuth('USER', 'usr_second');
    cockpit = useCockpitStore();
    cockpit.activeApprovalId = detail.approval_id;
    cockpit.activeApprovalDetail = detail;
    wrap = mount(L3ApprovalPanel);
    expect(wrap.find('[data-testid="second-approver-guard"]').exists()).toBe(false);
    expect((wrap.find('[data-testid="approve-btn"]').element as HTMLButtonElement).disabled).toBe(false);
    expect((wrap.find('[data-testid="reject-btn"]').element as HTMLButtonElement).disabled).toBe(false);
  });

  it('(c) submitApprovalDecision shows the waiting-for-second-approver notice after first-stage approval', async () => {
    const auth = seedAuth('USER', 'usr_second');
    const cockpit = useCockpitStore();
    const summary = makeApprovalSummary({
      status: 'AWAITING_SECOND_APPROVER',
      approval_stage: 'AWAITING_SECOND_APPROVER',
      dual_review_required: true,
      first_approver_id: 'usr_second',
    });
    cockpit.activeApprovalId = summary.approval_id;
    vi.spyOn(auth.client, 'decideApproval').mockResolvedValue({
      approval: summary,
      task: makeTaskSummary(),
    } as never);
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([summary]);
    vi.spyOn(auth.client, 'getApprovalDetail').mockResolvedValue(
      makeApprovalDetail({ status: 'AWAITING_SECOND_APPROVER', approval_stage: 'AWAITING_SECOND_APPROVER' }),
    );
    vi.spyOn(auth.client, 'listTasks').mockResolvedValue([]);

    await cockpit.submitApprovalDecision(summary.approval_id, 'APPROVE', '一审同意');
    expect(cockpit.approvalNotice).toContain('等待第二位不同审批官');
    expect(cockpit.approvalNotice).not.toContain('已触发终局执行');
  });

  it('(d) resetWorkspace clears cross-account tasks, approvals, scope and streams', () => {
    seedAuth('ADMIN', 'usr_admin');
    const cockpit = useCockpitStore();
    const task = makeTaskSummary();
    const approval = makeApprovalSummary();
    cockpit.tasks = [task];
    cockpit.activeTaskId = task.task_id;
    cockpit.activeTask = task;
    cockpit.pendingApprovals = [approval];
    cockpit.activeApprovalId = approval.approval_id;
    cockpit.activeApprovalDetail = makeApprovalDetail();
    cockpit.approvalNotice = '旧提示';
    cockpit.approvalError = '旧错误';
    cockpit.approvalLockedStale = true;
    cockpit.taskScope = 'all';
    cockpit.tenantPolicy = makePolicy(true);
    cockpit.rerunDraft = {
      sourceTaskId: task.task_id,
      instruction: '旧任务',
      profile_id: 'builtin_range',
      credential_id: '',
      tier: 'balanced',
      requiresAttachmentReconfirm: true,
    };
    cockpit.scripts = [];
    cockpit.credentialOptions = [];
    cockpit.allowlistProfiles = [];
    cockpit.sseState = 'open';
    cockpit.wsState = 'open';

    cockpit.resetWorkspace();

    expect(cockpit.tasks).toEqual([]);
    expect(cockpit.activeTaskId).toBeNull();
    expect(cockpit.activeTask).toBeNull();
    expect(cockpit.pendingApprovals).toEqual([]);
    expect(cockpit.activeApprovalId).toBeNull();
    expect(cockpit.activeApprovalDetail).toBeNull();
    expect(cockpit.approvalNotice).toBe('');
    expect(cockpit.approvalError).toBe('');
    expect(cockpit.approvalLockedStale).toBe(false);
    expect(cockpit.taskScope).toBe('own');
    expect(cockpit.tenantPolicy).toBeNull();
    expect(cockpit.rerunDraft).toBeNull();
    expect(cockpit.scripts).toEqual([]);
    expect(cockpit.credentialOptions).toEqual([]);
    expect(cockpit.allowlistProfiles).toEqual([]);
    expect(cockpit.sseState).toBe('idle');
    expect(cockpit.wsState).toBe('idle');
  });

  it('(e) BatchView live L3 modal renders ROI, Decimal reconciliation and SELF_APPROVAL warning', async () => {
    seedAuth('USER', 'usr_initiator');
    const detail = makeApprovalDetail({ initiator_id: 'usr_initiator' });
    const wrap = mountBatchWorkspace(detail);
    await flushPromises();
    await wrap.find('[data-testid="approve-live-item-btn-1"]').trigger('click');
    await flushPromises();

    expect(wrap.find('[data-testid="live-approval-modal"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="live-approval-roi-image"]').attributes('src')).toContain(
      'data:image/png;base64,iVBORw0K',
    );
    expect(wrap.find('[data-testid="live-approval-reconciliation-table"]').text()).toContain('1250.60');
    expect(wrap.find('[data-testid="live-approval-self-warning"]').text()).toContain('本人自批');
    expect(wrap.find('[data-testid="live-approval-self-warning"]').attributes('title')).toContain('SELF_APPROVAL');
    expect(
      (wrap.find('[data-testid="live-approval-approve-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(false);
    wrap.unmount();
  });

  it('(f) BatchView live L3 modal disables self-approval under strict policy and same-approver second review', async () => {
    seedAuth('USER', 'usr_initiator');
    const strictWrap = mountBatchWorkspace(makeApprovalDetail({ initiator_id: 'usr_initiator' }));
    const auth = useAuthStore();
    vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue(makePolicy(true));
    await flushPromises();
    await strictWrap.find('[data-testid="approve-live-item-btn-1"]').trigger('click');
    await flushPromises();
    expect(strictWrap.find('[data-testid="live-approval-self-guard"]').text()).toContain('严格审批模式');
    expect(
      (strictWrap.find('[data-testid="live-approval-approve-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true);
    strictWrap.unmount();

    setActivePinia(createPinia());
    seedAuth('USER', 'usr_first');
    const secondWrap = mountBatchWorkspace(
      makeApprovalDetail({
        status: 'AWAITING_SECOND_APPROVER',
        approval_stage: 'AWAITING_SECOND_APPROVER',
        dual_review_required: true,
        first_approver_id: 'usr_first',
      }),
    );
    await flushPromises();
    await secondWrap.find('[data-testid="approve-live-item-btn-1"]').trigger('click');
    await flushPromises();
    expect(secondWrap.find('[data-testid="live-approval-second-approver-guard"]').text()).toContain(
      '你已完成一审签章',
    );
    expect(
      (secondWrap.find('[data-testid="live-approval-approve-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true);
    expect(
      (secondWrap.find('[data-testid="live-approval-reject-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true);
    secondWrap.unmount();
  });

  it('(g) ModelConfigView disables catalog templates and form edits for USER when allow_user_byok=false while keeping ADMIN editable', async () => {
    seedAuth('USER');
    await router.push('/model-config');
    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue(catalogResponse);
    const blockedUserConfig: UserModelConfigResponse = {
      tenant_id: 'tenant_a',
      user_id: 'u_user',
      allow_user_byok: false,
      user_byok_blocked: true,
      inheriting_tenant_default: true,
      stored: {
        ...configResponse.stored,
        user_id: 'u_user',
      },
      tenant_default: configResponse.effective,
      effective: configResponse.effective,
    };
    vi.spyOn(batchModelsApi, 'fetchUserModelConfig').mockResolvedValue(blockedUserConfig);
    const userWrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    expect(userWrap.find('[data-testid="user-byok-disabled-notice"]').exists()).toBe(true);
    // 个人视图不渲染管理员维护的单价输入框
    expect(userWrap.find('[data-testid="tenant-price-in-input"]').exists()).toBe(false);
    expect(userWrap.find('[data-testid="tenant-price-out-input"]').exists()).toBe(false);

    const mustBeDisabled = [
      'preset-tpl-siliconflow',
      'model-enabled-checkbox',
      'model-source-select',
      'preferred-channel-env-select',
      'custom-base-url-input',
      'byok-api-key-input',
      'clear-api-key-checkbox',
      'text-model-input',
      'vision-model-input',
      'require-byok-vision-toggle',
      'default-tier-select',
      'default-max-cost-input',
      'probe-text-btn',
      'probe-vision-btn',
      'save-model-config-btn',
    ];
    for (const id of mustBeDisabled) {
      const el = userWrap.find(`[data-testid="${id}"]`);
      expect(el.exists(), `${id} exists`).toBe(true);
      expect((el.element as HTMLInputElement).disabled, `${id} disabled`).toBe(true);
    }
    // allow_user_byok=false 时仍允许清除既有个人 Key
    expect(
      (userWrap.find('[data-testid="reset-model-config-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(false);

    setActivePinia(createPinia());
    seedAuth('ADMIN');
    await router.push('/model-config');
    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue(catalogResponse);
    vi.spyOn(batchModelsApi, 'fetchTenantModelConfig').mockResolvedValue(configResponse);
    const adminWrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();
    for (const id of ['preset-tpl-siliconflow', 'model-enabled-checkbox', 'text-model-input']) {
      expect(
        (adminWrap.find(`[data-testid="${id}"]`).element as HTMLInputElement).disabled,
        `${id} enabled for ADMIN`,
      ).toBe(false);
    }
  });

  it('(h) LoginView shows role badges and resets workspace after a successful quick login', async () => {
    const accessToken = `jwt_${crypto.randomUUID()}`;
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            demo_login_enabled: true,
            tenant_id: 'tenant_a',
            accounts: [
              { username: 'op1', role: 'USER', label: '普通用户 · 任务执行' },
              { username: 'admin1', role: 'ADMIN', label: '管理员 · 全局管控' },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            access_token: accessToken,
            token_type: 'bearer',
            expires_at_iso: '2026-11-30T00:05:00Z',
            user: {
              user_id: 'usr_demo_op1',
              username: 'op1',
              tenant_id: 'tenant_a',
              role: 'USER',
              display_name: '普通用户 · 任务执行',
              active: true,
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );

    const wrap = mount(LoginView, { global: { plugins: [router] } });
    await flushPromises();
    expect(wrap.find('[data-testid="demo-role-op1"]').text()).toBe('普通用户');
    expect(wrap.find('[data-testid="demo-role-op1"]').attributes('title')).toBe('USER');
    expect(wrap.find('[data-testid="demo-role-admin1"]').text()).toBe('系统管理员');
    expect(wrap.find('[data-testid="demo-role-admin1"]').attributes('title')).toBe('ADMIN');

    const cockpit = useCockpitStore();
    const resetSpy = vi.spyOn(cockpit, 'resetWorkspace');
    await wrap.find('[data-testid="demo-login-op1"]').trigger('click');
    await flushPromises();
    expect(resetSpy).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/auth/demo-login');
  });
});
