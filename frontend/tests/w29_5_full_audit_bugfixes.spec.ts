import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import * as batchModelsApi from '../src/api/batch_and_models';
import { isExportableAuditTaskId, replayBatchItem } from '../src/api/batch_and_models';
import { ApiError } from '../src/api/client';
import AllowlistManagementPanel from '../src/components/AllowlistManagementPanel.vue';
import L3ApprovalPanel from '../src/components/L3ApprovalPanel.vue';
import NotificationDrawer from '../src/components/NotificationDrawer.vue';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import TopNavShell from '../src/components/TopNavShell.vue';
import TrafficLogPanel from '../src/components/TrafficLogPanel.vue';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import { useBrandingStore } from '../src/stores/branding';
import { useCockpitStore } from '../src/stores/cockpit';
import { useNotificationStore } from '../src/stores/notifications';
import type {
  ApprovalDetail,
  BatchJobDetail,
  RoleKind,
  TaskSummary,
  TenantModelConfigResponse,
  TenantPolicy,
  UserModelConfigResponse,
  UserProfile,
} from '../src/types/api';
import AdminUsersView from '../src/views/AdminUsersView.vue';
import BatchView from '../src/views/BatchView.vue';
import CostView from '../src/views/CostView.vue';
import DistillView from '../src/views/DistillView.vue';
import ModelConfigView from '../src/views/ModelConfigView.vue';

const BANNED_TERM_RE =
  /驾驶舱|剧本|红队|封板|内置靶场|靶场|确定性|自愈|轨迹蒸馏|蒸馏|凭证|白名单|审计链|人工放行|\bL3\b/;

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedAuth(role: RoleKind, userId = `u_${role.toLowerCase()}`, username?: string): ReturnType<typeof useAuthStore> {
  const auth = useAuthStore();
  auth.token = `jwt_${role.toLowerCase()}`;
  auth.user = {
    user_id: userId,
    username: username ?? (role === 'ADMIN' ? 'admin1' : 'op1'),
    tenant_id: 'tenant_a',
    role,
    display_name: role === 'ADMIN' ? '管理员' : '操作员',
    active: true,
  };
  return auth;
}

function makeTask(partial: Partial<TaskSummary> & { task_id: string }): TaskSummary {
  return {
    tenant_id: 'tenant_a',
    initiator_id: 'u_user',
    initiator_role: 'USER',
    profile_id: 'builtin_range',
    credential_id: null,
    tier: 'balanced',
    instruction: '测试任务',
    status: 'PENDING',
    circuit_break_reason: 'NONE',
    steps_used: 1,
    vision_calls_used: 0,
    total_tokens: 0,
    total_cost_rmb: '0.0000',
    receipt_summary: {},
    error_message: '',
    security_reason: '',
    pending_approval_id: null,
    clarification_questions: [],
    created_at_iso: '2026-12-07T00:00:00Z',
    updated_at_iso: '2026-12-07T00:00:00Z',
    ...partial,
  };
}

function makePolicy(): TenantPolicy {
  return {
    tenant_id: 'tenant_a',
    name: '租户A',
    dual_review_enabled: false,
    dual_review_amount_threshold_yuan: null,
    strict_admin_approval: false,
    allow_user_byok: true,
    strict_allowlist_mode: true,
    free_browse_allow_private_ip: null,
    effective_free_browse_allow_private_ip: true,
    updated_at_iso: '2026-12-07T00:00:00Z',
  };
}

function makeApproval(id: string, taskId: string): ApprovalDetail {
  return {
    approval_id: id,
    task_id: taskId,
    tenant_id: 'tenant_a',
    initiator_id: 'u_other',
    stage: 'BUSINESS',
    target_url: 'https://portal.example.com/submit',
    dom_hash: 'h_dom',
    reconciliation_digest: 'h_rec',
    expected_fields: [{ label: '金额', expected_text: '100.00', kind: 'decimal', actual_text: '100.00' }],
    observed_fields: { 金额: '100.00' },
    matched: true,
    mismatch_reasons: [],
    roi_image_base64: '',
    status: 'PENDING',
    ttl_seconds: 120,
    created_at_iso: '2026-12-07T00:00:00Z',
    expires_at_iso: '2026-12-07T00:02:00Z',
    decided_by: null,
    decided_at_iso: null,
    decision_comment: '',
  };
}

describe('W29.5 · 全站功能缺陷收口回归测试', () => {
  beforeEach(async () => {
    window.sessionStorage.clear();
    window.localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    setActivePinia(createPinia());
    vi.restoreAllMocks();
    await router.push('/login');
    await router.isReady();
  });

  it('1) TrafficLogPanel 支持数字状态码不崩溃，401 clearSession 自动跳 /login，未知路由有兜底重定向', async () => {
    seedAuth('ADMIN', 'adm_1');
    const fetchTrafficSpy = vi.spyOn(analyticsApi, 'fetchTrafficLogs').mockResolvedValue({
      total: 0,
      limit: 50,
      offset: 0,
      items: [],
      summary: { total_requests: 0, error_4xx_count: 0, error_5xx_count: 0, avg_duration_ms: 0 },
    });

    const trafficWrap = mount(TrafficLogPanel);
    await flushPromises();

    // 传入非法状态码 99 应走受控报错且不发请求
    await trafficWrap.find('[data-testid="traffic-filter-status"]').setValue(99 as unknown as string);
    await trafficWrap.find('[data-testid="traffic-query-btn"]').trigger('click');
    await flushPromises();
    expect(trafficWrap.find('[data-testid="traffic-error-box"]').text()).toContain('100～599');
    expect(fetchTrafficSpy).toHaveBeenCalledTimes(1);

    // 传入数字 200（及字符串 '404'）均正常透传 status_code 不抛 .trim 异常
    await trafficWrap.find('[data-testid="traffic-filter-status"]').setValue(200 as unknown as string);
    await trafficWrap.find('[data-testid="traffic-query-btn"]').trigger('click');
    await flushPromises();
    expect(fetchTrafficSpy).toHaveBeenLastCalledWith(expect.objectContaining({ status_code: 200 }));
    expect(trafficWrap.find('[data-testid="traffic-error-box"]').exists()).toBe(false);
    trafficWrap.unmount();

    // 401 clearSession 通过模块级回调跳转 /login，且 unknown path 命中兜底路由
    const auth = useAuthStore();
    await router.push('/batch');
    expect(router.currentRoute.value.name).toBe('batch');
    auth.clearSession();
    await flushPromises();
    expect(router.currentRoute.value.name).toBe('login');

    seedAuth('USER', 'op_1');
    await router.push('/no-such-route-w295');
    await flushPromises();
    expect(router.currentRoute.value.matched.length).toBeGreaterThan(0);
    expect(router.currentRoute.value.name).toBe('cockpit');
  });

  it('2) TopNavShell 主题复位与 NotificationDrawer 双路径聚焦及普通用户防误跳', async () => {
    const auth = seedAuth('USER', 'op_n1');
    const branding = useBrandingStore();
    const cockpit = useCockpitStore();
    const notif = useNotificationStore();

    branding.branding = {
      tenant_id: 'tenant_a',
      brand_title: '测试租户',
      brand_subtitle: '',
      brand_logo_data_url: null,
      brand_theme: 'light',
      updated_at_iso: '',
    };
    branding.setLocalTheme('dark');
    vi.spyOn(notif, 'fetchNotifications').mockResolvedValue();
    vi.spyOn(notif, 'markRead').mockResolvedValue();

    await router.push('/cockpit');
    const navWrap = mount(TopNavShell, { global: { plugins: [router] } });
    await flushPromises();

    const selectEl = navWrap.get('[data-testid="theme-switcher"]').element as HTMLSelectElement;
    expect(selectEl.value).toBe('dark');
    const setThemeSpy = vi.spyOn(branding, 'setLocalTheme');
    await navWrap.get('[data-testid="theme-switcher"]').setValue('');
    expect(setThemeSpy).toHaveBeenCalledWith(null);
    expect(branding.localThemePreference).toBeNull();
    navWrap.unmount();

    // 场景 A：已在 /cockpit 点击任务通知 -> 直接调用 focusFromNotification
    const focusSpy = vi.spyOn(cockpit, 'focusFromNotification').mockResolvedValue();
    notif.drawerOpen = true;
    notif.items = [
      {
        notification_id: 'n_task',
        tenant_id: 'tenant_a',
        user_id: 'op_n1',
        category: 'TASK',
        severity: 'INFO',
        title: '任务完成',
        message: '已完成执行',
        related_type: 'task',
        related_id: 'tk_focus_live',
        is_read: false,
        read_at_iso: null,
        created_at_iso: '2026-12-07T01:00:00Z',
      },
      {
        notification_id: 'n_policy',
        tenant_id: 'tenant_a',
        user_id: 'op_n1',
        category: 'POLICY',
        severity: 'WARN',
        title: '策略更新',
        message: '系统策略已调整',
        related_type: 'policy',
        related_id: 'pol_1',
        is_read: false,
        read_at_iso: null,
        created_at_iso: '2026-12-07T01:05:00Z',
      },
      {
        notification_id: 'n_apr',
        tenant_id: 'tenant_a',
        user_id: 'op_n1',
        category: 'APPROVAL',
        severity: 'WARN',
        title: '待人工核验',
        message: '有一笔提交待确认',
        related_type: 'approval',
        related_id: 'apr_cross',
        is_read: false,
        read_at_iso: null,
        created_at_iso: '2026-12-07T01:10:00Z',
      },
    ];
    notif.total = 3;
    notif.unreadCount = 3;

    const drawerWrap = mount(NotificationDrawer, { global: { plugins: [router] } });
    await flushPromises();
    await drawerWrap.get('[data-testid="notification-item-n_task"]').trigger('click');
    await flushPromises();
    expect(focusSpy).toHaveBeenCalledWith('task', 'tk_focus_live');
    expect(drawerWrap.text()).not.toMatch(BANNED_TERM_RE);

    // 普通用户点 policy 通知不跳转 /admin/users，留在/跳回 /cockpit
    await router.push('/batch');
    notif.drawerOpen = true;
    await flushPromises();
    await drawerWrap.get('[data-testid="notification-item-n_policy"]').trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.path).toBe('/cockpit');

    // 场景 B：从 /batch 点击 approval 通知 -> 写入 pendingNotificationFocus 并由 loadInitialWorkspace 末尾消费
    focusSpy.mockRestore();
    await router.push('/batch');
    notif.drawerOpen = true;
    await flushPromises();
    await drawerWrap.get('[data-testid="notification-item-n_apr"]').trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.path).toBe('/cockpit');
    expect(cockpit.pendingNotificationFocus).toEqual({ relatedType: 'approval', relatedId: 'apr_cross' });

    const targetTask = makeTask({ task_id: 'tk_for_apr', status: 'PENDING_HUMAN_APPROVAL', pending_approval_id: 'apr_cross' });
    vi.spyOn(auth.client, 'listAllowlistProfiles').mockResolvedValue([]);
    vi.spyOn(auth.client, 'listTasks').mockResolvedValue([targetTask]);
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([
      {
        approval_id: 'apr_cross',
        task_id: 'tk_for_apr',
        tenant_id: 'tenant_a',
        initiator_id: 'op_n1',
        stage: 'BUSINESS',
        target_url: 'https://portal.example.com',
        matched: true,
        status: 'PENDING',
        created_at_iso: '2026-12-07T01:10:00Z',
        expires_at_iso: '2026-12-07T01:20:00Z',
      },
    ]);
    vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue(makePolicy());
    vi.stubGlobal(
      'EventSource',
      class {
        addEventListener() {}
        close() {}
      },
    );
    vi.stubGlobal(
      'WebSocket',
      class {
        static OPEN = 1;
        readyState = 1;
        close() {}
        send() {}
      },
    );
    vi.spyOn(auth.client, 'listCredentialOptions').mockResolvedValue([]);
    vi.spyOn(auth.client, 'listScripts').mockResolvedValue([]);
    vi.spyOn(auth.client, 'getTask').mockResolvedValue(targetTask);
    vi.spyOn(auth.client, 'issueStreamTicket').mockResolvedValue({
      ticket: 'tk_stream_1',
      expires_in_seconds: 60,
      expires_at_iso: '2026-12-07T02:00:00Z',
    });
    vi.spyOn(auth.client, 'getTaskAuditBundle').mockResolvedValue({
      task_id: 'tk_for_apr',
      tenant_id: 'tenant_a',
      entries: [],
      chain_valid: true,
    });
    vi.spyOn(auth.client, 'getApprovalDetail').mockResolvedValue(makeApproval('apr_cross', 'tk_for_apr'));

    await cockpit.loadInitialWorkspace();
    expect(cockpit.pendingNotificationFocus).toBeNull();
    expect(cockpit.activeApprovalId).toBe('apr_cross');
    expect(cockpit.activeTaskId).toBe('tk_for_apr');
    vi.unstubAllGlobals();
    drawerWrap.unmount();
  });

  it('3) TaskSubmitPanel 单 cancel-task-btn 互斥渲染，L3ApprovalPanel 切单/提交后清空意见框', async () => {
    seedAuth('USER', 'op_3');
    const cockpit = useCockpitStore();
    cockpit.activeTask = makeTask({ task_id: 'tk_c1', initiator_id: 'op_3', status: 'RUNNING' });
    cockpit.activeTaskId = 'tk_c1';
    cockpit.tasks = [cockpit.activeTask];

    const submitWrap = mount(TaskSubmitPanel);
    await flushPromises();
    expect(submitWrap.findAll('[data-testid="cancel-task-btn"]')).toHaveLength(1);
    await submitWrap.get('[data-testid="left-tab-tasks"]').trigger('click');
    await flushPromises();
    expect(submitWrap.findAll('[data-testid="cancel-task-btn"]')).toHaveLength(1);
    submitWrap.unmount();

    // L3ApprovalPanel 意见框在切单与提交后自动清空
    cockpit.activeApprovalId = 'apr_1';
    cockpit.activeApprovalDetail = makeApproval('apr_1', 'tk_c1');
    const decideSpy = vi.spyOn(cockpit, 'submitApprovalDecision').mockResolvedValue();

    const aprWrap = mount(L3ApprovalPanel);
    await flushPromises();
    await aprWrap.get('[data-testid="approval-comment-input"]').setValue('旧意见_草稿');
    cockpit.activeApprovalId = 'apr_2';
    cockpit.activeApprovalDetail = makeApproval('apr_2', 'tk_c1');
    await flushPromises();
    expect((aprWrap.get('[data-testid="approval-comment-input"]').element as HTMLInputElement).value).toBe('');

    await aprWrap.get('[data-testid="approval-comment-input"]').setValue('核对无误');
    await aprWrap.get('[data-testid="approve-btn"]').trigger('click');
    await flushPromises();
    expect(decideSpy).toHaveBeenCalledWith('apr_2', 'APPROVE', '核对无误');
    expect((aprWrap.get('[data-testid="approval-comment-input"]').element as HTMLInputElement).value).toBe('');
    aprWrap.unmount();
  });

  it('4) isExportableAuditTaskId 屏蔽合成告警前缀与 AllowlistManagementPanel 双列表端口校验', async () => {
    expect(isExportableAuditTaskId('tk_real_1')).toBe(true);
    expect(isExportableAuditTaskId('owner-violation:tk_1')).toBe(false);
    expect(isExportableAuditTaskId('sec_allowlist_abc')).toBe(false);
    expect(isExportableAuditTaskId('admin-allowlist:t:p')).toBe(false);
    expect(isExportableAuditTaskId('batch:b_1')).toBe(false);

    seedAuth('ADMIN', 'adm_allow');
    vi.spyOn(analyticsApi, 'fetchAllowlistProfiles').mockResolvedValue([]);
    const createSpy = vi.spyOn(analyticsApi, 'createTenantAllowlistProfile').mockResolvedValue({
      profile_id: 'site_demo',
      name: '测试站点',
      track: 'live_demo',
      source: 'TENANT',
      readonly: false,
      enabled: true,
      authorization_id: 'auth_demo',
      allowed_hosts: [{ pattern: 'portal.example.com', ports: [], schemes: ['http'] }],
      redirect_allowlist: [],
      path_prefixes: ['/'],
      valid_from: '2026-12-07T00:00:00Z',
      valid_until: '2027-03-07T00:00:00Z',
      grantee_role: 'ADMIN',
    });

    const allowWrap = mount(AllowlistManagementPanel);
    await flushPromises();
    await allowWrap.get('[data-testid="allowlist-toggle-form-btn"]').trigger('click');
    await allowWrap.get('[data-testid="allowlist-profile-id-input"]').setValue('site_demo');
    await allowWrap.get('[data-testid="allowlist-name-input"]').setValue('测试站点');
    await allowWrap.get('[data-testid="allowlist-authorization-id-input"]').setValue('auth_demo');
    await allowWrap.get('[data-testid="allowlist-current-password-input"]').setValue('AdminPass123!');
    await allowWrap.get('[data-testid="allowlist-host-pattern-0"]').setValue('portal.example.com');

    // 空端口合法：应放行并传出 ports: []
    await allowWrap.get('[data-testid="allowlist-host-ports-0"]').setValue('');
    await allowWrap.get('[data-testid="allowlist-save-btn"]').trigger('click');
    await flushPromises();
    expect(createSpy).toHaveBeenCalledTimes(1);
    expect(createSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        allowed_hosts: [expect.objectContaining({ pattern: 'portal.example.com', ports: [] })],
      }),
    );

    // 重新打开并测试主机非法端口 + 跳转域名非法端口均受控报错不发请求
    await allowWrap.get('[data-testid="allowlist-toggle-form-btn"]').trigger('click');
    await allowWrap.get('[data-testid="allowlist-profile-id-input"]').setValue('site_demo2');
    await allowWrap.get('[data-testid="allowlist-name-input"]').setValue('测试站点2');
    await allowWrap.get('[data-testid="allowlist-authorization-id-input"]').setValue('auth_demo2');
    await allowWrap.get('[data-testid="allowlist-current-password-input"]').setValue('AdminPass123!');
    await allowWrap.get('[data-testid="allowlist-host-pattern-0"]').setValue('portal.example.com');
    await allowWrap.get('[data-testid="allowlist-host-ports-0"]').setValue('abc');
    await allowWrap.get('[data-testid="allowlist-save-btn"]').trigger('click');
    await flushPromises();
    expect(allowWrap.get('[data-testid="allowlist-error-box"]').text()).toContain('端口无效');
    expect(createSpy).toHaveBeenCalledTimes(1);

    await allowWrap.get('[data-testid="allowlist-host-ports-0"]').setValue('443');
    await allowWrap.get('[data-testid="allowlist-redirect-pattern-0"]').setValue('sso.example.com');
    await allowWrap.get('[data-testid="allowlist-redirect-ports-0"]').setValue('70000');
    await allowWrap.get('[data-testid="allowlist-save-btn"]').trigger('click');
    await flushPromises();
    expect(allowWrap.get('[data-testid="allowlist-error-box"]').text()).toContain('端口超出范围');
    expect(createSpy).toHaveBeenCalledTimes(1);
    allowWrap.unmount();
  });

  it('5) DistillView AUTH 阶段中文化/视角联动/自由访问标注，CostView 自动切自备估算及手动切换', async () => {
    const auth = seedAuth('ADMIN', 'adm_5');
    vi.spyOn(analyticsApi, 'fetchScripts').mockResolvedValue([
      {
        script_id: 'tpl_auth_step',
        tenant_id: 'tenant_a',
        name: '审批模板',
        profile_id: 'builtin_range',
        latest_version: 1,
        published_version: 1,
        pending_proposal_version: null,
        updated_at: '2026-12-07T00:00:00Z',
        updated_at_iso: '2026-12-07T00:00:00Z',
      },
    ]);
    vi.spyOn(analyticsApi, 'fetchScriptVersions').mockResolvedValue([
      {
        script_id: 'tpl_auth_step',
        tenant_id: 'tenant_a',
        version: 1,
        status: 'PUBLISHED',
        name: '审批模板',
        profile_id: 'builtin_range',
        source_task_id: 'tk_src_1',
        last_seen_task_id: 'tk_src_1',
        parent_version: null,
        occurrence_count: 1,
        amount_columns: [],
        quantity_columns: [],
        allow_business_vault_fields: false,
        content_sha256: '0123456789abcdef0123456789abcdef',
        required_params: [],
        diff_summary: null,
        created_at_iso: '2026-12-07T00:00:00Z',
        updated_at_iso: '2026-12-07T00:00:00Z',
        steps: [{ step_index: 1, stage: 'AUTH', action_type: 'TYPE', target_label: '用户名', locator: {} }],
      },
    ]);
    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValue({
      from: '2026-12-06T00:00:00Z',
      to: '2026-12-07T23:59:59Z',
      timezone: 'UTC',
      total_tasks: 1,
      status_counts: { COMPLETED: 1 },
      tier_counts: { balanced: 1 },
      total_cost_rmb: '0.0000',
      platform_cost_rmb: '0.0000',
      tenant_cost_rmb: '1.2500',
      tenant_cost_status: 'MEASURED',
      tenant_cost_unmetered_count: 0,
      tenant_cost_unknown_count: 0,
      tenant_cost_source: 'SELF_REPORTED',
      steps_total: 4,
      ax_tree_steps: 4,
      vision_calls: 0,
      total_tokens: 100,
      replay_task_count: 1,
      script_count: 1,
      proposal_count: 0,
    });
    const listTasksSpy = vi.spyOn(auth.client, 'listTasks').mockImplementation(async (_st, scope) => {
      if (scope === 'all') {
        return [makeTask({ task_id: 'tk_all_1', profile_id: 'builtin_range', instruction: '全租户已完成任务', status: 'COMPLETED' })];
      }
      return [makeTask({ task_id: 'tk_free_1', profile_id: '__free_browse__', instruction: '临时自由巡检', status: 'COMPLETED' })];
    });

    await router.push('/distill');
    const distillWrap = mount(DistillView, { global: { plugins: [router] } });
    await flushPromises();

    expect(distillWrap.get('[data-testid="version-steps-v1"]').text()).toContain('登录阶段');
    await distillWrap.get('[data-testid="distill-from-task-toggle"]').trigger('click');
    await flushPromises();
    expect(distillWrap.get('[data-testid="distill-task-select"]').text()).toContain('（自由访问）');

    await distillWrap.get('[data-testid="distill-scope-all"]').trigger('click');
    await flushPromises();
    expect(listTasksSpy).toHaveBeenCalledWith('COMPLETED', 'all');
    expect(distillWrap.get('[data-testid="distill-task-select"]').text()).toContain('tk_all_1');
    expect(distillWrap.text()).not.toMatch(BANNED_TERM_RE);
    distillWrap.unmount();

    // CostView 自动切换至自备估算 & 手动切换任务数/平台实付
    vi.spyOn(analyticsApi, 'fetchCostSeries').mockResolvedValue({
      from: '2026-12-06T00:00:00Z',
      to: '2026-12-07T23:59:59Z',
      granularity: 'day',
      timezone: 'UTC',
      points: [
        {
          bucket_start: '2026-12-07T00:00:00Z',
          task_count: 4,
          cost_rmb: '0.0000',
          platform_cost_rmb: '0.0000',
          tenant_cost_rmb: '1.2500',
          tenant_cost_status: 'MEASURED',
        },
      ],
    });
    vi.spyOn(analyticsApi, 'fetchTierPolicy').mockResolvedValue({ tiers: [] });

    await router.push('/cost');
    const costWrap = mount(CostView, { global: { plugins: [router] } });
    await flushPromises();

    expect(costWrap.get('[data-testid="cost-series-metric-switch"]').exists()).toBe(true);
    expect(costWrap.get('[data-testid="cost-metric-tenant"]').classes()).toContain('btn-primary');
    expect(costWrap.get('[data-testid="cost-series-chart"]').text()).toContain('1.2500');

    await costWrap.get('[data-testid="cost-metric-count"]').trigger('click');
    expect(costWrap.get('[data-testid="cost-series-chart"]').text()).toContain('4 次');

    await costWrap.get('[data-testid="cost-metric-platform"]').trigger('click');
    expect(costWrap.get('[data-testid="cost-series-chart"]').text()).toContain('¥0.0000');
    expect(costWrap.text()).not.toMatch(BANNED_TERM_RE);
    costWrap.unmount();
  });

  it('6) BatchView 渲染 start_url 输入、两参 replayBatchItem 异步重放与 409 重签弹窗自动切换', async () => {
    const auth = seedAuth('ADMIN', 'adm_batch');
    const cockpit = useCockpitStore();
    cockpit.tenantPolicy = makePolicy();

    // 先验证 API helper replayBatchItem 保持两参签名并发出 ?wait_for_completion=false
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse({
        item_id: 'bi_1',
        row_index: 3,
        task_id: 'tk_r3',
        status: 'RUNNING',
        suspended_kind: null,
        error_code: '',
        error_message: '',
        error_retryable: false,
        attempts: 2,
        is_offpeak_routed: false,
        platform_cost_rmb: '0.0000',
        tenant_cost_rmb: null,
        tenant_cost_status: 'UNKNOWN',
        parked_approval_id: null,
        updated_at_iso: '2026-12-07T02:00:00Z',
      }),
    );
    await replayBatchItem('b_url_test', 3);
    expect(String(fetchSpy.mock.calls[0][0])).toContain('/api/v1/batches/b_url_test/items/3/replay?wait_for_completion=false');
    fetchSpy.mockRestore();

    const batchDetail: BatchJobDetail = {
      batch_id: 'b_w295',
      tenant_id: 'tenant_a',
      created_by: 'adm_batch',
      title: '批量重放测试',
      source_filename: 'rows.csv',
      file_sha256: 'sha',
      execution_mode: 'instruction',
      schedule_mode: 'immediate',
      profile_id: 'builtin_range',
      credential_id: null,
      script_id: null,
      expected_script_version: null,
      tier: 'balanced',
      status: 'SUSPENDED',
      total_rows: 1,
      completed_rows: 0,
      failed_rows: 0,
      suspended_rows: 1,
      max_cost_rmb: '10.0000',
      total_cost_rmb: '0.0000',
      platform_cost_rmb: '0.0000',
      tenant_cost_rmb: null,
      tenant_cost_status: 'UNKNOWN',
      tenant_cost_source: null,
      created_at_iso: '2026-12-07T01:00:00Z',
      updated_at_iso: '2026-12-07T01:00:00Z',
      items: [
        {
          item_id: 'item_1',
          row_index: 1,
          task_id: 'tk_row_1',
          status: 'SUSPENDED',
          suspended_kind: 'L3_PARKED',
          error_code: 'L3_APPROVAL_REQUIRED',
          error_message: '',
          error_retryable: false,
          attempts: 1,
          is_offpeak_routed: false,
          platform_cost_rmb: '0.0000',
          tenant_cost_rmb: null,
          tenant_cost_status: 'UNKNOWN',
          parked_approval_id: 'apr_parked_1',
          updated_at_iso: '2026-12-07T01:00:00Z',
        },
      ],
    };

    vi.spyOn(batchModelsApi, 'fetchBatchProfiles').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatchCredentials').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatchScripts').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatches').mockResolvedValue({ total: 1, items: [batchDetail] });
    vi.spyOn(batchModelsApi, 'fetchBatchDetail').mockResolvedValue(batchDetail);
    vi.spyOn(batchModelsApi, 'fetchPendingApprovalsForBatch').mockResolvedValue([
      {
        approval_id: 'apr_old',
        task_id: 'tk_row_1',
        tenant_id: 'tenant_a',
        initiator_id: 'u_other',
        stage: 'BUSINESS',
        target_url: 'https://portal.example.com/submit',
        matched: true,
        status: 'PENDING',
        created_at_iso: '2026-12-07T01:00:00Z',
        expires_at_iso: '2026-12-07T01:05:00Z',
      },
    ]);
    vi.spyOn(auth.client, 'listTenantDictionaries').mockResolvedValue([]);
    vi.spyOn(cockpit, 'loadTenantPolicy').mockResolvedValue(makePolicy());

    const replaySpy = vi.spyOn(batchModelsApi, 'replayBatchItem').mockResolvedValue({
      ...batchDetail.items[0],
      status: 'RUNNING',
      suspended_kind: null,
    });
    const fetchAprSpy = vi
      .spyOn(batchModelsApi, 'fetchApprovalDetailForBatch')
      .mockResolvedValueOnce(makeApproval('apr_old', 'tk_row_1'))
      .mockResolvedValueOnce(makeApproval('apr_reissued', 'tk_row_1'));
    vi.spyOn(batchModelsApi, 'decideApprovalForBatch').mockRejectedValueOnce(
      new ApiError(409, '页面提交前变化已重签', 'L3_DOM_DRIFT_REISSUED', {
        error_code: 'L3_DOM_DRIFT_REISSUED',
        new_approval_id: 'apr_reissued',
      }),
    );

    await router.push('/batch');
    const batchWrap = mount(BatchView, { global: { plugins: [router] } });
    await flushPromises();

    // 验证 batch-start-url-input 渲染且 v-model 可输入
    const urlInput = batchWrap.get('[data-testid="batch-start-url-input"]');
    await urlInput.setValue('https://portal.example.com/entry');
    expect((urlInput.element as HTMLInputElement).value).toBe('https://portal.example.com/entry');

    // 点击重放：调用两参 replayBatchItem 并展示「已触发后台重放」
    await batchWrap.get('[data-testid="replay-item-btn-1"]').trigger('click');
    await flushPromises();
    expect(replaySpy).toHaveBeenCalledWith('b_w295', 1);
    expect(batchWrap.get('[data-testid="batch-success-box"]').text()).toContain('已触发后台重放');

    // 打开鲜活核验弹窗并触发 409 L3_DOM_DRIFT_REISSUED -> 自动拉取并切新单
    await batchWrap.get('[data-testid="approve-live-item-btn-1"]').trigger('click');
    await flushPromises();
    expect(batchWrap.get('[data-testid="live-approval-modal"]').text()).toContain('apr_old');
    await batchWrap.get('[data-testid="live-approval-comment"]').setValue('旧批注');
    await batchWrap.get('[data-testid="live-approval-approve-btn"]').trigger('click');
    await flushPromises();

    expect(fetchAprSpy).toHaveBeenLastCalledWith('apr_reissued');
    expect(batchWrap.get('[data-testid="live-approval-modal"]').text()).toContain('apr_reissued');
    expect((batchWrap.get('[data-testid="live-approval-comment"]').element as HTMLInputElement).value).toBe('');
    expect(batchWrap.text()).not.toMatch(BANNED_TERM_RE);
    batchWrap.unmount();
  });

  it('7) ModelConfigView 管理员个人覆盖提示与列表每次刷新；AdminUsersView 切回刷字典与筛选态精确管理员计数', async () => {
    const auth = seedAuth('ADMIN', 'adm_7', 'admin1');
    const storedBase = {
      tenant_id: 'tenant_a',
      configured: true,
      enabled: true,
      model_source: 'CATALOG' as const,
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
      updated_by: 'adm_7',
      updated_at_iso: '2026-12-07T00:00:00Z',
    };
    const effectiveBase = {
      channel_env: 'demo',
      model_source: 'CATALOG' as const,
      custom_base_url: null,
      text_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
      vision_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
      vision_route_source: 'CATALOG' as const,
      vision_fallback_channel: 'demo',
      vision_fallback_endpoint_host: 'api.siliconflow.cn',
      byok_vision_ready: false,
      require_byok_vision: false,
      default_tier: 'balanced' as const,
      default_max_steps: 0,
      default_max_vision_calls: 0,
      default_max_total_tokens: 0,
      default_max_cost_rmb: '0.0000',
      strict_inner_model_only: false,
      field_sources: {
        custom_base_url: 'DEFAULT_FALLBACK',
        text_model: 'DEFAULT_FALLBACK',
        vision_model: 'DEFAULT_FALLBACK',
      },
    };
    const tenantCfg: TenantModelConfigResponse = {
      stored: storedBase,
      effective: effectiveBase,
    };
    const ownOverrideCfg: UserModelConfigResponse = {
      tenant_id: 'tenant_a',
      user_id: 'adm_7',
      allow_user_byok: true,
      user_byok_blocked: false,
      inheriting_tenant_default: false,
      stored: { ...storedBase, user_id: 'adm_7', model_source: 'BYOK' },
      tenant_default: effectiveBase,
      effective: { ...effectiveBase, model_source: 'BYOK' },
    };

    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue({
      strict_inner_model_only: false,
      platform_models: [],
      tenant_custom_models: [],
      default_tier: 'balanced',
      tier_defaults: [],
    });
    vi.spyOn(batchModelsApi, 'fetchTenantModelConfig').mockResolvedValue(tenantCfg);
    vi.spyOn(batchModelsApi, 'fetchUserModelConfig').mockResolvedValue(ownOverrideCfg);
    const listUserCfgsSpy = vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfigs').mockResolvedValue({
      total: 1,
      limit: 20,
      offset: 0,
      allow_user_byok: true,
      items: [],
    });

    await router.push('/model-config');
    const mcWrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    // 全局默认下展示管理员个人覆盖提醒，点击按钮跳转并刷新按用户管理
    expect(mcWrap.get('[data-testid="admin-personal-override-notice"]').exists()).toBe(true);
    await mcWrap.get('[data-testid="jump-admin-user-configs-btn"]').trigger('click');
    await flushPromises();
    expect(listUserCfgsSpy).toHaveBeenCalledTimes(1);

    // 切回全局后再切入「按用户管理」每次都刷新
    await mcWrap.get('[data-testid="tab-global-default"]').trigger('click');
    await flushPromises();
    await mcWrap.get('[data-testid="tab-user-configs"]').trigger('click');
    await flushPromises();
    expect(listUserCfgsSpy).toHaveBeenCalledTimes(2);
    expect(mcWrap.text()).not.toMatch(BANNED_TERM_RE);
    mcWrap.unmount();

    // AdminUsersView：切回 users 子页刷新字典 & 筛选状态停用/降级管理员后全局计数准确
    const adm1: UserProfile = {
      user_id: 'adm_7',
      username: 'admin1',
      tenant_id: 'tenant_a',
      role: 'ADMIN',
      display_name: '管理员一',
      active: true,
    };
    const adm2: UserProfile = {
      user_id: 'adm_8',
      username: 'admin2',
      tenant_id: 'tenant_a',
      role: 'ADMIN',
      display_name: '管理员二',
      active: true,
    };
    const op1: UserProfile = {
      user_id: 'op_1',
      username: 'op1',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '操作员',
      active: true,
    };

    let adm2State: UserProfile = { ...adm2 };
    vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue(makePolicy());
    const dictSpy = vi.spyOn(auth.client, 'listTenantDictionaries').mockResolvedValue([]);
    vi.spyOn(auth.client, 'listTenantUsers').mockImplementation(async (params) => {
      const all = [adm1, adm2State, op1];
      if (!params) return all;
      return all.filter((u) => {
        if (params.q && !u.username.includes(params.q)) return false;
        if (params.role && u.role !== params.role) return false;
        return true;
      });
    });
    vi.spyOn(auth.client, 'updateTenantUser').mockImplementation(async (uid, body) => {
      if (uid === 'adm_8') {
        adm2State = { ...adm2State, ...body };
      }
      return adm2State;
    });

    await router.push('/admin/users');
    const adminWrap = mount(AdminUsersView, { global: { plugins: [router] } });
    await flushPromises();
    const dictCount0 = dictSpy.mock.calls.length;

    await adminWrap.get('[data-testid="admin-subtab-dictionaries"]').trigger('click');
    await flushPromises();
    await adminWrap.get('[data-testid="admin-subtab-users"]').trigger('click');
    await flushPromises();
    expect(dictSpy.mock.calls.length).toBeGreaterThan(dictCount0);

    // 搜索筛选仅留 admin2（此时全局其实有 2 位管理员，不应误标「最后一个管理员」）
    await adminWrap.get('[data-testid="admin-users-search"]').setValue('admin2');
    await adminWrap.get('.user-filter-bar').trigger('submit');
    await flushPromises();
    expect(adminWrap.get('[data-testid="admin-status-admin2"]').text()).not.toContain('最后一个管理员');

    // 在筛选态停用 admin2 后清空搜索看 admin1：全局管理员已从 2 降为 1，admin1 准确显示「最后一个管理员」
    await adminWrap.get('[data-testid="admin-toggle-active-admin2"]').trigger('click');
    await flushPromises();
    await adminWrap.get('[data-testid="admin-users-search"]').setValue('');
    await adminWrap.get('.user-filter-bar').trigger('submit');
    await flushPromises();
    expect(adminWrap.get('[data-testid="admin-status-admin1"]').text()).toContain('最后一个管理员');
    adminWrap.unmount();
  });
});
