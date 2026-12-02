import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import * as batchModelsApi from '../src/api/batch_and_models';
import AuditTimelinePanel from '../src/components/AuditTimelinePanel.vue';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import TopNavShell from '../src/components/TopNavShell.vue';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import { useBrandingStore } from '../src/stores/branding';
import { useCockpitStore } from '../src/stores/cockpit';
import { useNotificationStore } from '../src/stores/notifications';
import type { RoleKind } from '../src/types/api';
import AdminUsersView from '../src/views/AdminUsersView.vue';
import BatchView from '../src/views/BatchView.vue';
import DistillView from '../src/views/DistillView.vue';
import LoginView from '../src/views/LoginView.vue';

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedAuth(role: RoleKind, userId = `u_${role.toLowerCase()}`) {
  const auth = useAuthStore();
  auth.token = `jwt_${role.toLowerCase()}`;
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

describe('W23 · 品牌样式主题、通知中心、数据字典与全站检索排序', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    window.localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    document.title = '';
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('tokens.css 定义完整 dark/slate 主题令牌且 LoginView 仅消费 login-options 不额外请求 tenant/branding', async () => {
    const tokensCss = readFileSync(resolve(process.cwd(), 'src/styles/tokens.css'), 'utf8');
    expect(tokensCss).toContain(':root[data-theme=\'dark\']');
    expect(tokensCss).toContain(':root[data-theme=\'slate\']');

    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse({
        demo_login_enabled: false,
        tenant_id: 'tenant_a',
        accounts: [],
        branding: {
          brand_title: '定制协同台',
          brand_subtitle: '多租户安全副标题',
          brand_logo_data_url: 'data:image/png;base64,iVBORw0KGgo=',
          brand_theme: 'dark',
        },
      }),
    );

    await router.push('/login');
    await router.isReady();
    const wrap = mount(LoginView, { global: { plugins: [router] } });
    await flushPromises();

    // 严禁在未登录态发起 /api/v1/tenant/branding 请求
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/auth/login-options');
    expect(wrap.find('[data-testid="login-brand-title"]').text()).toBe('定制协同台');
    expect(wrap.find('[data-testid="login-brand-subtitle"]').text()).toBe('多租户安全副标题');
    expect(wrap.find('[data-testid="login-brand-logo"]').exists()).toBe(true);
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(document.title).toBe('定制协同台');
    wrap.unmount();
  });

  it('TopNavShell 主题切换、通知中心抽屉已读与登出立即清态防串号', async () => {
    const auth = seedAuth('USER', 'u_op1');
    const branding = useBrandingStore();
    const notifs = useNotificationStore();

    vi.spyOn(auth.client, 'getTenantBranding').mockResolvedValue({
      tenant_id: 'tenant_a',
      brand_title: '租户A品牌',
      brand_subtitle: '',
      brand_logo_data_url: null,
      brand_theme: 'light',
      updated_at_iso: '',
    });
    vi.spyOn(auth.client, 'listNotifications').mockResolvedValue({
      unread_count: 2,
      total: 2,
      items: [
        {
          notification_id: 'ntf_1',
          tenant_id: 'tenant_a',
          user_id: 'u_op1',
          category: 'task',
          title: '任务已完成',
          content: '任务 task_1 已执行完成。',
          related_type: 'task',
          related_id: 'task_1',
          is_read: false,
          read_at_iso: null,
          created_at_iso: '2026-12-01T10:00:00Z',
        },
        {
          notification_id: 'ntf_2',
          tenant_id: 'tenant_a',
          user_id: 'u_op1',
          category: 'approval',
          title: '提交前人工确认待处理',
          content: '请核对提交操作。',
          related_type: 'approval',
          related_id: 'apr_1',
          is_read: false,
          read_at_iso: null,
          created_at_iso: '2026-12-01T09:50:00Z',
        },
      ],
    });
    const markOneSpy = vi.spyOn(auth.client, 'markNotificationRead').mockResolvedValue({
      notification_id: 'ntf_1',
      tenant_id: 'tenant_a',
      user_id: 'u_op1',
      category: 'task',
      title: '任务已完成',
      content: '任务 task_1 已执行完成。',
      related_type: 'task',
      related_id: 'task_1',
      is_read: true,
      read_at_iso: '2026-12-01T10:05:00Z',
      created_at_iso: '2026-12-01T10:00:00Z',
    });
    const markAllSpy = vi.spyOn(auth.client, 'markAllNotificationsRead').mockResolvedValue({
      status: 'ok',
      updated: 1,
    });

    await router.push('/cockpit');
    await router.isReady();
    const wrap = mount(TopNavShell, { global: { plugins: [router] } });
    await flushPromises();

    // 切换个人本地主题写入 localStorage
    await wrap.find('[data-testid="theme-switcher"]').setValue('slate');
    expect(branding.effectiveTheme).toBe('slate');
    expect(window.localStorage.getItem('weboperon.theme_pref')).toBe('slate');
    expect(document.documentElement.dataset.theme).toBe('slate');

    // 未读角标与打开抽屉
    expect(wrap.find('[data-testid="notification-unread-badge"]').text()).toBe('2');
    await wrap.find('[data-testid="notification-bell-btn"]').trigger('click');
    await flushPromises();
    expect(wrap.find('[data-testid="notification-drawer"]').exists()).toBe(true);

    // 标为单条已读
    await wrap.find('[data-testid="notification-read-btn-ntf_1"]').trigger('click');
    await flushPromises();
    expect(markOneSpy).toHaveBeenCalledWith('ntf_1');
    expect(notifs.unreadCount).toBe(1);

    // 全部已读
    await wrap.find('[data-testid="notification-mark-all-btn"]').trigger('click');
    await flushPromises();
    expect(markAllSpy).toHaveBeenCalled();

    // 登出立即清空通知与租户品牌，防止多账号串号
    auth.clearSession();
    expect(notifs.unreadCount).toBe(0);
    expect(notifs.items).toHaveLength(0);
    expect(branding.tenantBranding).toBeNull();
    wrap.unmount();
  });

  it('AdminUsersView 默认激活用户子页签，支持用户查找排序、品牌配置与数据字典子页签', async () => {
    const auth = seedAuth('ADMIN', 'adm_w23');
    const listUsersSpy = vi.spyOn(auth.client, 'listTenantUsers').mockResolvedValue([auth.user!]);
    vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue({
      tenant_id: 'tenant_a',
      name: '租户A',
      dual_review_enabled: false,
      dual_review_amount_threshold_yuan: null,
      strict_admin_approval: false,
      allow_user_byok: true,
      updated_at_iso: '2026-12-01T00:00:00Z',
    });
    vi.spyOn(auth.client, 'listTenantDictionaries').mockResolvedValue([
      {
        dict_id: 'dict_1',
        tenant_id: 'tenant_a',
        dict_type: 'department',
        code: 'fin',
        label: '财务部',
        sort_order: 1,
        enabled: true,
        created_by: 'adm_w23',
        created_at_iso: '2026-12-01T00:00:00Z',
        updated_at_iso: '2026-12-01T00:00:00Z',
      },
    ]);
    vi.spyOn(auth.client, 'getTenantBranding').mockResolvedValue({
      tenant_id: 'tenant_a',
      brand_title: '',
      brand_subtitle: '',
      brand_logo_data_url: null,
      brand_theme: 'light',
      updated_at_iso: '',
    });
    const saveBrandSpy = vi.spyOn(auth.client, 'updateTenantBranding').mockResolvedValue({
      tenant_id: 'tenant_a',
      brand_title: '新品牌标题',
      brand_subtitle: '',
      brand_logo_data_url: null,
      brand_theme: 'dark',
      updated_at_iso: '2026-12-01T01:00:00Z',
    });
    const createDictSpy = vi.spyOn(auth.client, 'createTenantDictionary').mockResolvedValue({
      dict_id: 'dict_2',
      tenant_id: 'tenant_a',
      dict_type: 'task_category',
      code: 'reimburse',
      label: '报销流程',
      sort_order: 10,
      enabled: true,
      created_by: 'adm_w23',
      created_at_iso: '2026-12-01T01:00:00Z',
      updated_at_iso: '2026-12-01T01:00:00Z',
    });

    await router.push('/admin/users');
    await router.isReady();
    const wrap = mount(AdminUsersView, { global: { plugins: [router] } });
    await flushPromises();

    // 默认首屏激活「用户与安全策略」
    expect(wrap.find('[data-testid="admin-users-panel"]').exists()).toBe(true);
    expect(listUsersSpy).toHaveBeenCalledWith();

    await wrap.find('[data-testid="admin-users-search"]').setValue('op1');
    await wrap.find('[data-testid="admin-users-sort-by"]').setValue('username');
    await flushPromises();
    expect(listUsersSpy).toHaveBeenLastCalledWith(
      expect.objectContaining({ q: 'op1', sort_by: 'username' }),
    );

    // 切换到品牌样式子页签
    await wrap.find('[data-testid="admin-subtab-branding"]').trigger('click');
    await flushPromises();
    await wrap.find('[data-testid="branding-title-input"]').setValue('新品牌标题');
    await wrap.find('[data-testid="branding-theme-select"]').setValue('dark');
    await wrap.find('[data-testid="branding-settings-panel"] form').trigger('submit');
    await flushPromises();
    expect(saveBrandSpy).toHaveBeenCalledWith(
      expect.objectContaining({ brand_title: '新品牌标题', brand_theme: 'dark' }),
    );

    // 切换到数据字典子页签
    await wrap.find('[data-testid="admin-subtab-dictionaries"]').trigger('click');
    await flushPromises();
    await wrap.find('[data-testid="dict-create-code"]').setValue('reimburse');
    await wrap.find('[data-testid="dict-create-label"]').setValue('报销流程');
    await wrap.find('[data-testid="dictionary-management-panel"] form').trigger('submit');
    await flushPromises();
    expect(createDictSpy).toHaveBeenCalledWith(
      expect.objectContaining({ dict_type: 'task_category', code: 'reimburse', label: '报销流程' }),
    );
    wrap.unmount();
  });

  it('DistillView 前端本地筛选排序、TaskSubmitPanel/BatchView/AuditTimelinePanel 全站搜索排序', async () => {
    const auth = seedAuth('USER', 'op_w23');
    const cockpit = useCockpitStore();
    cockpit.tasks = [
      {
        task_id: 't_w23_1',
        tenant_id: 'tenant_a',
        initiator_id: 'op_w23',
        initiator_role: 'USER',
        profile_id: 'builtin_range',
        credential_id: null,
        tier: 'balanced',
        instruction: '报销任务',
        category_code: 'reimburse',
        status: 'COMPLETED',
        circuit_break_reason: 'NONE',
        steps_used: 3,
        vision_calls_used: 0,
        total_tokens: 100,
        total_cost_rmb: '9.0000',
        receipt_summary: {},
        error_message: '',
        security_reason: '',
        created_at_iso: '2026-12-01T00:00:00Z',
        updated_at_iso: '2026-12-01T00:01:00Z',
      },
    ];

    vi.spyOn(auth.client, 'listTenantDictionaries').mockResolvedValue([
      {
        dict_id: 'd_cat',
        tenant_id: 'tenant_a',
        dict_type: 'task_category',
        code: 'reimburse',
        label: '费用报销',
        sort_order: 1,
        enabled: true,
        created_by: 'adm',
        created_at_iso: '2026-12-01T00:00:00Z',
        updated_at_iso: '2026-12-01T00:00:00Z',
      },
    ]);
    const listTasksSpy = vi.spyOn(auth.client, 'listTasks').mockResolvedValue(cockpit.tasks);

    const taskWrap = mount(TaskSubmitPanel);
    await flushPromises();
    await taskWrap.find('[data-testid="left-tab-tasks"]').trigger('click');
    await taskWrap.find('[data-testid="task-sort-by"]').setValue('total_cost_rmb');
    await flushPromises();
    expect(listTasksSpy).toHaveBeenCalledWith(
      undefined,
      'own',
      expect.objectContaining({ sort_by: 'total_cost_rmb' }),
    );
    taskWrap.unmount();

    // DistillView 纯前端本地搜索/筛选/排序，不重发 fetchScripts
    const fetchScriptsSpy = vi.spyOn(analyticsApi, 'fetchScripts').mockResolvedValue([
      {
        script_id: 'tpl_alpha',
        tenant_id: 'tenant_a',
        name: '费用审批模板',
        profile_id: 'site_a',
        latest_version: 2,
        published_version: 2,
        pending_proposal_version: null,
        updated_at: '2026-12-01T09:00:00Z',
      },
      {
        script_id: 'tpl_beta',
        tenant_id: 'tenant_a',
        name: '合同归档',
        profile_id: 'site_b',
        latest_version: 5,
        published_version: 5,
        pending_proposal_version: null,
        updated_at: '2026-12-01T08:00:00Z',
      },
    ]);
    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValue({
      from: null,
      to: null,
      timezone: 'UTC',
      total_tasks: 0,
      completed_tasks: 0,
      failed_tasks: 0,
      replay_task_count: 0,
      replay_hit_rate: 0,
      total_tokens: 0,
      total_cost_rmb: '0.0000',
      total_vision_calls: 0,
      tenant_cost_summary: {
        measured_total_rmb: null,
        measured_count: 0,
        unmetered_count: 0,
        unknown_count: 0,
      },
      status_counts: {},
    });
    vi.spyOn(analyticsApi, 'fetchScriptVersions').mockResolvedValue([]);

    await router.push('/distill');
    const distillWrap = mount(DistillView, { global: { plugins: [router] } });
    await flushPromises();
    const initialScriptFetches = fetchScriptsSpy.mock.calls.length;

    await distillWrap.find('[data-testid="distill-search-input"]').setValue('tpl_beta');
    await flushPromises();
    expect(distillWrap.find('[data-testid="distill-scripts-table"]').text()).toContain('tpl_beta');
    expect(distillWrap.find('[data-testid="distill-scripts-table"]').text()).not.toContain('tpl_alpha');
    expect(fetchScriptsSpy.mock.calls.length).toBe(initialScriptFetches);
    distillWrap.unmount();

    // BatchView 查询参数透传
    vi.spyOn(batchModelsApi, 'fetchBatchProfiles').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatchCredentials').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatchScripts').mockResolvedValue([]);
    const fetchBatchesSpy = vi.spyOn(batchModelsApi, 'fetchBatches').mockResolvedValue({ total: 0, items: [] });

    await router.push('/batch');
    const batchWrap = mount(BatchView, { global: { plugins: [router] } });
    await flushPromises();
    await batchWrap.find('[data-testid="batch-search-input"]').setValue('报销');
    await batchWrap.find('[data-testid="batch-sort-by"]').setValue('total_rows');
    await flushPromises();
    expect(fetchBatchesSpy).toHaveBeenLastCalledWith(
      50,
      0,
      'own',
      expect.objectContaining({ q: '报销', sort_by: 'total_rows' }),
    );
    batchWrap.unmount();

    // AuditTimelinePanel q 查询与本地时间正/倒序
    const fetchAuditSpy = vi.spyOn(analyticsApi, 'fetchAuditTimeline').mockResolvedValue({
      from: null,
      to: null,
      timezone: 'UTC',
      next_before_seq: null,
      chain_verification: { valid: true },
      entries: [
        {
          seq: 10,
          event_id: 'e10',
          task_id: 't_10',
          step_index: 1,
          actor_role: 'USER',
          actor_id: 'op1',
          event_kind: 'TASK_STARTED',
          target_url: 'https://a.local',
          frame_id: '',
          prev_hash: 'h0',
          entry_hash: 'h10',
          created_at: '2026-12-01T10:00:00Z',
          created_at_ts: '2026-12-01T10:00:00Z',
          payload: {},
        },
        {
          seq: 9,
          event_id: 'e9',
          task_id: 't_9',
          step_index: 0,
          actor_role: 'USER',
          actor_id: 'op1',
          event_kind: 'TASK_COMPLETED',
          target_url: 'https://a.local',
          frame_id: '',
          prev_hash: 'h0',
          entry_hash: 'h9',
          created_at: '2026-12-01T09:00:00Z',
          created_at_ts: '2026-12-01T09:00:00Z',
          payload: {},
        },
      ],
    });
    const auditWrap = mount(AuditTimelinePanel);
    await flushPromises();
    await auditWrap.find('[data-testid="audit-q-filter"]').setValue('t_10');
    await auditWrap.find('form').trigger('submit');
    await flushPromises();
    expect(fetchAuditSpy).toHaveBeenLastCalledWith(expect.objectContaining({ q: 't_10' }));

    await auditWrap.find('[data-testid="audit-order-select"]').setValue('asc');
    const seqCells = auditWrap.findAll('[data-testid="audit-timeline-table"] tbody tr td:first-child').map((td) => td.text());
    expect(seqCells).toEqual(['#9', '#10']);
    auditWrap.unmount();
  });
});
