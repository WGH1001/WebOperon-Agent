import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import * as batchModelsApi from '../src/api/batch_and_models';
import AllowlistManagementPanel from '../src/components/AllowlistManagementPanel.vue';
import ExecutionTimeline from '../src/components/ExecutionTimeline.vue';
import L3ApprovalPanel from '../src/components/L3ApprovalPanel.vue';
import LiveCanvasPanel from '../src/components/LiveCanvasPanel.vue';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type {
  ApprovalDetail,
  ApprovalSummary,
  RoleKind,
  TaskSummary,
  TenantPolicy,
  UserProfile,
} from '../src/types/api';
import AdminUsersView from '../src/views/AdminUsersView.vue';
import BatchView from '../src/views/BatchView.vue';
import ComplianceView from '../src/views/ComplianceView.vue';
import CostView from '../src/views/CostView.vue';

const BANNED_TERM_RE =
  /驾驶舱|剧本|红队|封板|内置靶场|靶场|确定性|自愈|轨迹蒸馏|蒸馏|凭证|白名单|审计链|人工放行|\bL3\b/;

function seedAuth(role: RoleKind, userId = `u_${role.toLowerCase()}`, username?: string) {
  const auth = useAuthStore();
  auth.token = `jwt_${role.toLowerCase()}`;
  auth.user = {
    user_id: userId,
    username: username ?? (role === 'ADMIN' ? 'admin1' : 'op1'),
    tenant_id: 'tenant_a',
    role,
    display_name: role === 'ADMIN' ? 'admin1' : '操作员',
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
    status: 'COMPLETED',
    circuit_break_reason: 'NONE',
    steps_used: 2,
    vision_calls_used: 0,
    total_tokens: 100,
    total_cost_rmb: '0.0010',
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

function makeApprovalSummary(id: string, taskId: string): ApprovalSummary {
  return {
    approval_id: id,
    task_id: taskId,
    tenant_id: 'tenant_a',
    profile_id: 'builtin_range',
    initiator_id: 'u_other',
    status: 'PENDING',
    dual_review_required: false,
    approval_stage: 'AWAITING_FIRST',
    first_approver_id: null,
    second_approver_id: null,
    target_label: '提交表单',
    page_url: 'https://portal.example.com/form',
    reissued_from: null,
    created_at_iso: '2026-12-07T00:00:00Z',
    expires_at_iso: '2026-12-07T00:10:00Z',
  };
}

function makeApprovalDetail(
  id: string,
  taskId: string,
  comparisons: Array<{
    field_key: string;
    label: string;
    kind?: string;
    expected_value: string;
    actual_value: string;
    matched: boolean;
    diff_yuan?: string | null;
  }> = [],
): ApprovalDetail {
  return {
    ...makeApprovalSummary(id, taskId),
    reconciliation: {
      checked_at_iso: '2026-12-07T00:00:00Z',
      all_matched: true,
      mismatched_fields: [],
      total_diff_yuan: '0.00',
      comparisons,
    },
    roi_image_base64: '',
    pending_action: { action: 'click', target_label: '提交表单' },
    challenge: {},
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

describe('W29.6 · 全站前端排版精修、深色主题优化、去重与文案中文化回归测试', () => {
  beforeEach(async () => {
    window.sessionStorage.clear();
    window.localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    setActivePinia(createPinia());
    vi.restoreAllMocks();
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
    await router.push('/login');
    await router.isReady();
  });

  it('1) 通知聚焦彻底清空旧审批残留（同页路径 + 跨页路径 + 正向联动路径）', async () => {
    const auth = seedAuth('ADMIN', 'adm_focus');
    const cockpit = useCockpitStore();

    const tkNoApr = makeTask({ task_id: 'tk_no_apr', status: 'COMPLETED' });
    const tkHasApr = makeTask({
      task_id: 'tk_has_apr',
      status: 'PENDING_HUMAN_APPROVAL',
      pending_approval_id: 'apr_hit',
    });
    const tkOther = makeTask({
      task_id: 'tk_other',
      status: 'PENDING_HUMAN_APPROVAL',
      pending_approval_id: 'apr_other',
    });
    const aprOther = makeApprovalSummary('apr_other', 'tk_other');
    const aprHit = makeApprovalSummary('apr_hit', 'tk_has_apr');

    vi.spyOn(auth.client, 'listAllowlistProfiles').mockResolvedValue([]);
    vi.spyOn(auth.client, 'listTasks').mockResolvedValue([tkOther, tkNoApr, tkHasApr]);
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([aprOther, aprHit]);
    vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue(makePolicy());
    vi.spyOn(auth.client, 'listCredentialOptions').mockResolvedValue([]);
    vi.spyOn(auth.client, 'listScripts').mockResolvedValue([]);
    vi.spyOn(auth.client, 'getTask').mockImplementation(async (id) => {
      if (id === 'tk_no_apr') return tkNoApr;
      if (id === 'tk_has_apr') return tkHasApr;
      return tkOther;
    });
    vi.spyOn(auth.client, 'issueStreamTicket').mockResolvedValue({
      ticket: 't_1',
      expires_in_seconds: 60,
      expires_at_iso: '2026-12-07T02:00:00Z',
    });
    vi.spyOn(auth.client, 'getTaskAuditBundle').mockResolvedValue({
      task_id: 'tk_no_apr',
      tenant_id: 'tenant_a',
      entries: [],
      chain_valid: true,
    });
    vi.spyOn(auth.client, 'getApprovalDetail').mockImplementation(async (id) => {
      if (id === 'apr_hit') return makeApprovalDetail('apr_hit', 'tk_has_apr');
      return makeApprovalDetail('apr_other', 'tk_other');
    });

    // 1a) 同页路径：已选中 apr_other 时点击无审批任务 tk_no_apr -> 必须清空旧审批，绝不回落 list[0]
    await cockpit.selectTask('tk_other');
    await cockpit.selectApproval('apr_other');
    expect(cockpit.activeApprovalId).toBe('apr_other');
    expect(cockpit.activeApprovalDetail?.approval_id).toBe('apr_other');

    await cockpit.focusFromNotification('task', 'tk_no_apr');
    expect(cockpit.activeTaskId).toBe('tk_no_apr');
    expect(cockpit.activeApprovalId).toBeNull();
    expect(cockpit.activeApprovalDetail).toBeNull();

    // 同页点击已失效/不存在的 approval -> 清空残留审批，不误选 apr_other
    await cockpit.selectApproval('apr_other');
    await cockpit.focusFromNotification('approval', 'apr_expired_gone');
    expect(cockpit.activeApprovalId).toBeNull();
    expect(cockpit.activeApprovalDetail).toBeNull();

    // 1b) 正向联动路径：点击有审批的任务 tk_has_apr -> 联动选中 apr_hit
    await cockpit.focusFromNotification('task', 'tk_has_apr');
    expect(cockpit.activeTaskId).toBe('tk_has_apr');
    expect(cockpit.activeApprovalId).toBe('apr_hit');
    expect(cockpit.activeApprovalDetail?.approval_id).toBe('apr_hit');

    // 1c) 跨页路径：清态后带 pendingNotificationFocus 进工作台 -> 不抢先选中 apr_other，消费后保持无审批
    cockpit.resetWorkspace();
    cockpit.pendingNotificationFocus = { relatedType: 'task', relatedId: 'tk_no_apr' };
    await cockpit.loadInitialWorkspace();
    expect(cockpit.pendingNotificationFocus).toBeNull();
    expect(cockpit.activeTaskId).toBe('tk_no_apr');
    expect(cockpit.activeApprovalId).toBeNull();
    expect(cockpit.activeApprovalDetail).toBeNull();
  });

  it('2) CostView 真实三档说明全量中文化且保留原文 title，3x2 断点规则与 tokens.css 深色令牌生效', async () => {
    seedAuth('ADMIN', 'adm_cost');
    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValue({
      from: '2026-12-06T00:00:00Z',
      to: '2026-12-07T23:59:59Z',
      timezone: 'UTC',
      total_tasks: 3,
      status_counts: { COMPLETED: 3 },
      tier_counts: { balanced: 3 },
      total_cost_rmb: '0.1000',
      platform_cost_rmb: '0.1000',
      tenant_cost_rmb: null,
      tenant_cost_status: 'UNKNOWN',
      tenant_cost_unmetered_count: 0,
      tenant_cost_unknown_count: 3,
      tenant_cost_source: null,
      steps_total: 10,
      ax_tree_steps: 9,
      vision_calls: 1,
      total_tokens: 500,
      replay_task_count: 1,
      script_count: 1,
      proposal_count: 0,
    });
    vi.spyOn(analyticsApi, 'fetchCostSeries').mockResolvedValue({
      from: '2026-12-06T00:00:00Z',
      to: '2026-12-07T23:59:59Z',
      granularity: 'day',
      timezone: 'UTC',
      points: [],
    });

    const realYamlDescs = [
      '极速经济档：常规步全走 AXTree 0 视觉 Token，仅异常停滞/Canvas 允许单次 ROI 视觉求助',
      '均衡双模护航档（默认）：AXTree 主驱动 + 命中 4 类条件按需触发 ROI SoM',
      '高精度全视觉攻坚档：开放高频全屏+ROI 联合 SoM 视觉校准与严格预算熔断',
    ];
    vi.spyOn(analyticsApi, 'fetchTierPolicy').mockResolvedValue({
      default_tier: 'balanced',
      tiers: [
        {
          tier: 'fast',
          description: realYamlDescs[0],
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
        {
          tier: 'balanced',
          description: realYamlDescs[1],
          max_steps: 40,
          max_vision_calls: 6,
          max_consecutive_heals: 3,
          max_total_tokens: 300000,
          max_cost_rmb: '0.5000',
          step_timeout_sec: 15,
          stagnation_threshold: 2,
          allow_proactive_vision: false,
          vision_mode: 'roi_first',
        },
        {
          tier: 'precision',
          description: realYamlDescs[2],
          max_steps: 50,
          max_vision_calls: 15,
          max_consecutive_heals: 4,
          max_total_tokens: 600000,
          max_cost_rmb: '1.0000',
          step_timeout_sec: 20,
          stagnation_threshold: 1,
          allow_proactive_vision: true,
          vision_mode: 'full_and_roi',
        },
      ],
    });

    await router.push('/cost');
    const costWrap = mount(CostView, { global: { plugins: [router] } });
    await flushPromises();

    const policyTable = costWrap.get('[data-testid="tier-policy-table"]');
    const rows = policyTable.findAll('tbody tr');
    expect(rows).toHaveLength(3);
    const allDescText = rows.map((tr) => tr.findAll('td')[1].text()).join('\n');
    expect(allDescText).not.toMatch(/\b(AXTree|ROI|SoM|Canvas|Tokens?)\b/i);
    expect(allDescText).not.toContain('用量s');
    expect(allDescText).toContain('文本结构');
    expect(allDescText).toContain('画布');
    expect(allDescText).toContain('局部标注');
    expect(allDescText).toContain('局部');
    expect(allDescText).toContain('元素标注');
    expect(allDescText).toContain('用量');
    expect(policyTable.text()).toContain('150,000 Tokens');
    rows.forEach((tr, idx) => {
      expect(tr.findAll('td')[1].attributes('title')).toBe(realYamlDescs[idx]);
    });
    expect(costWrap.text()).not.toMatch(BANNED_TERM_RE);
    costWrap.unmount();

    const costSrc = readFileSync(resolve(process.cwd(), 'src/views/CostView.vue'), 'utf-8');
    expect(costSrc).toContain('repeat(3, minmax(0, 1fr))');
    expect(costSrc).toContain('@media (max-width: 1024px)');
    expect(costSrc).toContain('@media (max-width: 640px)');
    expect(costSrc).not.toContain('1180px');

    const tokensCss = readFileSync(resolve(process.cwd(), 'src/styles/tokens.css'), 'utf-8');
    expect(tokensCss).toContain('color-scheme: dark;');
    expect(tokensCss).toContain('color-scheme: light;');
    expect(tokensCss).toContain('--bg-app: #0f141c;');
  });

  it('3) BatchView 无选中批次单列满宽，且空模板列表清理残留 form.script_id', async () => {
    const auth = seedAuth('ADMIN', 'adm_batch');
    vi.spyOn(batchModelsApi, 'fetchBatchProfiles').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatchCredentials').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchPendingApprovalsForBatch').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatches').mockResolvedValue({ total: 0, items: [] });
    vi.spyOn(auth.client, 'listTenantDictionaries').mockResolvedValue([]);

    const scriptsSpy = vi
      .spyOn(batchModelsApi, 'fetchBatchScripts')
      .mockResolvedValueOnce([
        {
          script_id: 'tpl_old',
          tenant_id: 'tenant_a',
          name: '旧发布模板',
          profile_id: 'builtin_range',
          latest_version: 1,
          published_version: 1,
          pending_proposal_version: null,
          updated_at: '2026-12-07T00:00:00Z',
        },
      ])
      .mockResolvedValueOnce([]);

    await router.push('/batch');
    const batchWrap = mount(BatchView, { global: { plugins: [router] } });
    await flushPromises();

    // 无选中批次时具备单列满宽样式
    expect(batchWrap.get('.batch-split').classes()).toContain('batch-split-single');
    const selectEl = batchWrap.get('[data-testid="batch-script-select"]').element as HTMLSelectElement;
    expect(selectEl.value).toBe('tpl_old');

    // 切范围触发刷新返回空模板列表 -> 渲染禁用引导项并清空残留 script_id
    await batchWrap.get('[data-testid="batch-scope-all"]').trigger('click');
    await flushPromises();
    expect(scriptsSpy).toHaveBeenCalledTimes(2);
    expect(selectEl.value).toBe('');
    const disabledOpt = batchWrap.get('[data-testid="batch-script-select"] option[disabled]');
    expect(disabledOpt.text()).toContain('暂无已发布模板');
    batchWrap.unmount();
  });

  it('4) ComplianceView 管理员去重、4 子页动态只读徽标、Vault 两列与 Allowlist 确认密码顺序', async () => {
    const auth = seedAuth('ADMIN', 'adm_comp');
    vi.spyOn(analyticsApi, 'fetchAllowlistProfiles').mockResolvedValue([]);
    vi.spyOn(analyticsApi, 'fetchAuditTimeline').mockResolvedValue({
      from: null,
      to: null,
      timezone: 'UTC',
      next_before_seq: null,
      chain_verification: { valid: true },
      entries: [],
    });
    vi.spyOn(analyticsApi, 'fetchVaultSummary').mockResolvedValue({
      tenant_id: 'tenant_a',
      total_count: 1,
      credentials: [
        {
          credential_id: 'cred_demo_1',
          display_name: '标书账号',
          allowlist_profile_id: 'bidguard_demo',
          authorization_id: 'auth_bid_01',
          login_url_pattern: '/auth/sso-login',
          allowed_roles: ['USER', 'ADMIN'],
          authorization_status: 'ACTIVE',
        },
      ],
    });
    vi.spyOn(analyticsApi, 'fetchTrafficLogs').mockResolvedValue({
      total: 0,
      limit: 50,
      offset: 0,
      items: [],
      summary: { total_requests: 0, error_4xx_count: 0, error_5xx_count: 0, avg_duration_ms: 0 },
    });
    vi.spyOn(auth.client, 'listTasks').mockResolvedValue([]);

    await router.push('/compliance');
    const compWrap = mount(ComplianceView, { global: { plugins: [router] } });
    await flushPromises();

    // 管理员视角不重复挂载 VaultSummaryPanel
    expect(compWrap.find('[data-testid="vault-summary-panel"]').exists()).toBe(false);

    // 4 子页 badge 动态文案且全部包含「只读」
    expect(compWrap.get('[data-testid="compliance-mode-badge"]').text()).toBe('内置规则只读 · 租户规则可维护');
    await compWrap.get('[data-testid="compliance-tab-audit"]').trigger('click');
    expect(compWrap.get('[data-testid="compliance-mode-badge"]').text()).toBe('防篡改操作记录只读');
    await compWrap.get('[data-testid="compliance-tab-vault"]').trigger('click');
    expect(compWrap.get('[data-testid="compliance-mode-badge"]').text()).toBe('登录账号只读托管 · 管理员可维护');
    await compWrap.get('[data-testid="compliance-tab-traffic"]').trigger('click');
    await flushPromises();
    expect(compWrap.get('[data-testid="compliance-mode-badge"]').text()).toBe('接口流量日志只读');

    // VaultManagementPanel 表格补齐 电子授权编号 与 登录入口路径
    const vaultTableText = compWrap.get('[data-testid="vault-manage-table"]').text();
    expect(vaultTableText).toContain('auth_bid_01');
    expect(vaultTableText).toContain('/auth/sso-login');

    // Allowlist 确认密码在跳转域名之后、保存按钮之前
    const allowPanel = compWrap.findComponent(AllowlistManagementPanel);
    const html = allowPanel.html();
    const redirectIdx = html.indexOf('allowlist-redirect-pattern-0');
    const pwdIdx = html.indexOf('allowlist-current-password-input');
    const saveIdx = html.indexOf('allowlist-save-btn');
    expect(redirectIdx).toBeGreaterThan(-1);
    expect(pwdIdx).toBeGreaterThan(redirectIdx);
    expect(saveIdx).toBeGreaterThan(pwdIdx);
    expect(compWrap.text()).not.toMatch(BANNED_TERM_RE);
    compWrap.unmount();

    // 普通用户保留 VaultSummaryPanel 且维持「安全记录只读模式」
    seedAuth('USER', 'op_comp');
    const userWrap = mount(ComplianceView, { global: { plugins: [router] } });
    await flushPromises();
    expect(userWrap.find('[data-testid="vault-summary-panel"]').exists()).toBe(true);
    expect(userWrap.get('[data-testid="compliance-mode-badge"]').text()).toBe('安全记录只读模式');
    userWrap.unmount();

    const trafficSrc = readFileSync(resolve(process.cwd(), 'src/components/TrafficLogPanel.vue'), 'utf-8');
    expect(trafficSrc).toContain('minmax(180px, 1.4fr) 115px 96px');
    expect(trafficSrc).toContain('@media (max-width: 1120px)');
    expect(trafficSrc).toContain('@media (max-width: 680px)');
    expect(trafficSrc).toContain('white-space: nowrap;');

    const auditSrc = readFileSync(resolve(process.cwd(), 'src/components/AuditTimelinePanel.vue'), 'utf-8');
    expect(auditSrc).toContain('flex-wrap: wrap;');
  });

  it('5) 工作台细节与 AdminUsersView 去重/徽标打磨及全站零 w18 禁用词', async () => {
    const auth = seedAuth('ADMIN', 'adm_ui');
    const cockpit = useCockpitStore();

    // 5a) L3ApprovalPanel 空对比字段渲染友好提示且不渲染空表头
    cockpit.activeApprovalDetail = makeApprovalDetail('apr_empty', 'tk_u1', []);
    cockpit.activeApprovalId = 'apr_empty';
    const aprEmptyWrap = mount(L3ApprovalPanel);
    await flushPromises();
    expect(aprEmptyWrap.find('[data-testid="reconciliation-table"]').exists()).toBe(false);
    expect(aprEmptyWrap.get('[data-testid="reconciliation-empty-hint"]').text()).toContain('请重点核验上方操作位置局部截图');
    expect(aprEmptyWrap.text()).not.toMatch(BANNED_TERM_RE);
    aprEmptyWrap.unmount();

    cockpit.activeApprovalDetail = makeApprovalDetail('apr_full', 'tk_u1', [
      { field_key: 'amt', label: '金额', kind: 'decimal', expected_value: '10.00', actual_value: '10.00', matched: true, diff_yuan: '0.00' },
    ]);
    const aprFullWrap = mount(L3ApprovalPanel);
    await flushPromises();
    expect(aprFullWrap.find('[data-testid="reconciliation-table"]').exists()).toBe(true);
    expect(aprFullWrap.find('[data-testid="reconciliation-empty-hint"]').exists()).toBe(false);
    aprFullWrap.unmount();

    // 5b) LiveCanvasPanel 摘要键名中文化
    cockpit.activeTaskId = 'tk_rcpt';
    cockpit.activeTask = makeTask({
      task_id: 'tk_rcpt',
      initiator_id: 'adm_ui',
      status: 'COMPLETED',
      receipt_summary: {
        summary: '填报完成',
        receipt_no: 'RC-88',
        status: 'SUCCESS',
        message: '已归档',
      },
    });
    const liveWrap = mount(LiveCanvasPanel);
    await flushPromises();
    const rcptText = liveWrap.get('[data-testid="task-receipt-panel"]').text();
    expect(rcptText).toContain('执行结果: 填报完成');
    expect(rcptText).toContain('回执编号: RC-88');
    expect(rcptText).toContain('状态: SUCCESS');
    expect(rcptText).toContain('说明: 已归档');
    expect(rcptText).not.toContain('summary:');
    liveWrap.unmount();

    // 5c) ExecutionTimeline approver= 备注润色 + 隐藏无源 0.0000 步费 + 保留非零与 BYOK
    cockpit.sseEvents = [
      {
        id: '1',
        event: 'step_trace',
        payload: {
          step_index: 1,
          action: 'CLICK',
          target_id: 3,
          execution_status: 'SUCCESS',
          note: 'approver=usr_1 receipt=',
          cost_rmb: '0.0000',
        },
        timestamp_iso: '2026-12-07T01:00:00Z',
      },
      {
        id: '2',
        event: 'step_trace',
        payload: {
          step_index: 2,
          action: 'CLICK',
          target_id: 4,
          execution_status: 'SUCCESS',
          note: 'approver=usr_2 receipt=REC-99',
          cost_rmb: '0.0012',
        },
        timestamp_iso: '2026-12-07T01:00:05Z',
      },
      {
        id: '3',
        event: 'step_trace',
        payload: {
          step_index: 3,
          action: 'TYPE',
          target_id: 5,
          execution_status: 'SUCCESS',
          model_source: 'BYOK',
          tenant_cost_rmb: '0.0050',
          note: '填写单号',
        },
        timestamp_iso: '2026-12-07T01:00:08Z',
      },
    ];
    const tlWrap = mount(ExecutionTimeline);
    await flushPromises();
    const tlText = tlWrap.text();
    expect(tlText).toContain('人工确认放行（确认人 usr_1）');
    expect(tlText).not.toContain('approver=usr_1');
    expect(tlText).not.toContain('步费 ¥0.0000');
    expect(tlText).toContain('人工确认放行（确认人 usr_2 · 回执 REC-99） | 步费 ¥0.0012');
    expect(tlText).toContain('| 步费 自备估算 ¥0.0050');
    expect(tlText).not.toMatch(BANNED_TERM_RE);
    tlWrap.unmount();

    // 5d) TaskSubmitPanel 搜索按钮「查找」与对比度类
    const submitWrap = mount(TaskSubmitPanel);
    await flushPromises();
    expect(submitWrap.get('[data-testid="task-search-btn"]').text()).toBe('查找');
    submitWrap.unmount();

    // 5e) AdminUsersView 去重相同副行并渲染状态徽标
    const usersFixture: UserProfile[] = [
      {
        user_id: 'adm_ui',
        username: 'admin1',
        tenant_id: 'tenant_a',
        role: 'ADMIN',
        display_name: 'admin1',
        active: true,
      },
      {
        user_id: 'op_ui',
        username: 'op1',
        tenant_id: 'tenant_a',
        role: 'USER',
        display_name: '普通操作员',
        active: false,
      },
    ];
    vi.spyOn(auth.client, 'listTenantUsers').mockResolvedValue(usersFixture);
    vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue(makePolicy());
    vi.spyOn(auth.client, 'listTenantDictionaries').mockResolvedValue([]);

    await router.push('/admin/users');
    const adminWrap = mount(AdminUsersView, { global: { plugins: [router] } });
    await flushPromises();

    const rows = adminWrap.findAll('tbody tr');
    expect(rows[0].findAll('td')[0].findAll('.field-hint')).toHaveLength(1); // 仅「（当前账号）」，不重复渲染显示名 admin1
    expect(rows[1].text()).toContain('普通操作员');
    expect(adminWrap.get('[data-testid="admin-status-admin1"] .badge').classes()).toContain('badge-ok');
    expect(adminWrap.get('[data-testid="admin-status-admin1"]').text()).toContain('启用');
    expect(adminWrap.get('[data-testid="admin-status-admin1"]').text()).toContain('最后一个管理员');
    expect(adminWrap.get('[data-testid="admin-status-op1"] .badge').classes()).toContain('badge-warn');
    expect(adminWrap.get('[data-testid="admin-status-op1"]').text()).toContain('已停用');
    expect(adminWrap.text()).not.toMatch(BANNED_TERM_RE);
    adminWrap.unmount();
  });
});
