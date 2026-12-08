import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import { formatTenantCostCell, formatTenantCostDisplay } from '../src/api/analytics';
import * as batchModelsApi from '../src/api/batch_and_models';
import { decideApprovalForBatch } from '../src/api/batch_and_models';
import { ApiError } from '../src/api/client';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type { ApprovalDetail, TaskSummary } from '../src/types/api';
import BatchView from '../src/views/BatchView.vue';
import CostView from '../src/views/CostView.vue';

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedAuth(role: 'USER' | 'ADMIN' = 'USER', userId = 'usr_op1') {
  const auth = useAuthStore();
  auth.token = 'jwt_w29_7';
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

function makeTask(status: TaskSummary['status'], taskId = 'task_w29_7_1'): TaskSummary {
  return {
    task_id: taskId,
    tenant_id: 'tenant_a',
    initiator_id: 'usr_op1',
    initiator_role: 'USER',
    profile_id: 'builtin_range',
    credential_id: null,
    tier: 'balanced',
    instruction: '提交报销单',
    status,
    circuit_break_reason: '',
    steps_used: 4,
    vision_calls_used: 0,
    total_cost_rmb: '0.0000',
    receipt_summary: {},
    error_message: '',
    security_reason: '',
    pending_approval_id: status === 'PENDING_HUMAN_APPROVAL' ? 'apr_1' : null,
    suspended_since_iso: null,
    created_at_iso: '2026-12-08T00:00:00Z',
    updated_at_iso: '2026-12-08T00:00:00Z',
  };
}

function makeApprovalDetail(id: string, taskId = 'task_w29_7_1'): ApprovalDetail {
  return {
    approval_id: id,
    task_id: taskId,
    tenant_id: 'tenant_a',
    profile_id: 'builtin_range',
    initiator_id: 'usr_op1',
    status: 'PENDING',
    dual_review_required: false,
    approval_stage: 'SINGLE',
    first_approver_id: null,
    second_approver_id: null,
    target_label: '确认提交',
    page_url: 'http://127.0.0.1:18900/declare',
    reissued_from: null,
    created_at_iso: '2026-12-08T00:00:00Z',
    expires_at_iso: '2026-12-08T00:05:00Z',
    reconciliation: {
      all_matched: true,
      total_diff_yuan: '0.00',
      readback_digest: 'sha_ok',
      comparisons: [],
    },
    roi_image_base64: 'UklGRg==',
    pending_action: { action: 'click', target_id: 9 },
    challenge: { challenge_id: `ch_${id}` },
  };
}

describe('W29.7 L3 async approval & measured cost subtotal', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('decideApproval & decideApprovalForBatch keep 3-arg default ?wait_for_completion=false and allow explicit true', async () => {
    const auth = seedAuth('USER');
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () =>
        jsonResponse({ approval: makeApprovalDetail('apr_1'), task: makeTask('RUNNING') }),
      );

    await auth.client.decideApproval('apr_1', 'APPROVE', '通过');
    await decideApprovalForBatch('apr_2', 'REJECT', '驳回');
    await auth.client.decideApproval('apr_3', 'APPROVE', '同步', true);

    expect(fetchSpy.mock.calls[0]?.[0]).toBe('/api/v1/approvals/apr_1/decision?wait_for_completion=false');
    expect(fetchSpy.mock.calls[1]?.[0]).toBe('/api/v1/approvals/apr_2/decision?wait_for_completion=false');
    expect(fetchSpy.mock.calls[2]?.[0]).toBe('/api/v1/approvals/apr_3/decision?wait_for_completion=true');
  });

  it('submitApprovalDecision keeps 3-arg spy, clears active panel on RUNNING, ensures live WS, and handles 409 TASK_CANCELLED', async () => {
    const auth = seedAuth('USER');
    const cockpit = useCockpitStore();
    const pendingTask = makeTask('PENDING_HUMAN_APPROVAL', 'task_async_1');
    const runningTask = makeTask('RUNNING', 'task_async_1');
    const unrelatedApr = makeApprovalDetail('apr_other', 'task_unrelated');
    const currentApr = makeApprovalDetail('apr_1', 'task_async_1');

    cockpit.tasks = [pendingTask];
    cockpit.activeTaskId = 'task_async_1';
    cockpit.activeTask = pendingTask;
    cockpit.pendingApprovals = [currentApr, unrelatedApr];
    cockpit.activeApprovalId = 'apr_1';
    cockpit.activeApprovalDetail = currentApr;

    const decideSpy = vi.spyOn(auth.client, 'decideApproval').mockResolvedValue({
      approval: { ...currentApr, status: 'APPROVED' },
      task: runningTask,
    } as never);
    const ticketSpy = vi
      .spyOn(auth.client, 'issueStreamTicket')
      .mockResolvedValue({ ticket: 'ws_t_1', expires_in_sec: 60 } as never);
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([unrelatedApr]);
    vi.spyOn(auth.client, 'listTasks').mockResolvedValue([runningTask]);

    await cockpit.submitApprovalDecision('apr_1', 'APPROVE', '同意');
    await flushPromises();

    // 3 参兼容 w13_4_workspace_roles.spec.ts
    expect(decideSpy).toHaveBeenCalledWith('apr_1', 'APPROVE', '同意');
    expect(cockpit.activeTask?.status).toBe('RUNNING');
    expect(cockpit.activeApprovalId).toBeNull();
    expect(cockpit.activeApprovalDetail).toBeNull();
    expect(ticketSpy).toHaveBeenCalledWith('task_async_1', 'ws');

    // 409 TASK_CANCELLED 刷新待确认与任务状态并展示友好提示
    const cancelledTask = makeTask('CANCELLED', 'task_async_1');
    cockpit.activeApprovalId = 'apr_cancel';
    cockpit.activeApprovalDetail = makeApprovalDetail('apr_cancel', 'task_async_1');
    vi.spyOn(auth.client, 'decideApproval').mockRejectedValueOnce(
      new ApiError(409, '任务已取消，终止提交前人工确认', 'TASK_CANCELLED'),
    );
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([]);
    vi.spyOn(auth.client, 'getTask').mockResolvedValue(cancelledTask);
    vi.spyOn(auth.client, 'listTasks').mockResolvedValue([cancelledTask]);

    await cockpit.submitApprovalDecision('apr_cancel', 'APPROVE', '');
    await flushPromises();

    expect(cockpit.approvalError).toContain('任务已取消');
    expect(cockpit.activeApprovalId).toBeNull();
    expect(cockpit.activeTask?.status).toBe('CANCELLED');
  });

  it('CostView renders measured BYOK subtotal accurately across KPI, table (partial), and auto-selected chart bars', async () => {
    seedAuth('USER');
    await router.push('/cost');

    vi.spyOn(analyticsApi, 'fetchTierPolicy').mockResolvedValue({
      default_tier: 'balanced',
      tiers: [],
    });
    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValue({
      from: '2026-12-01T00:00:00+00:00',
      to: '2026-12-08T00:00:00+00:00',
      timezone: 'UTC',
      total_tasks: 4,
      status_counts: { COMPLETED: 3, CANCELLED: 1 },
      tier_counts: { balanced: 4 },
      total_cost_rmb: '0.0000',
      platform_cost_rmb: '0.0000',
      tenant_cost_rmb: null,
      tenant_cost_status: 'UNKNOWN',
      tenant_cost_unmetered_count: 1,
      tenant_cost_unknown_count: 1,
      tenant_cost_source: null,
      tenant_cost_measured_rmb: '0.0381',
      tenant_cost_measured_count: 2,
      steps_total: 10,
      ax_tree_steps: 10,
      vision_calls: 0,
      replay_task_count: 0,
      script_count: 0,
      proposal_count: 0,
    });
    vi.spyOn(analyticsApi, 'fetchCostSeries').mockResolvedValue({
      from: '2026-12-01T00:00:00+00:00',
      to: '2026-12-08T00:00:00+00:00',
      granularity: 'day',
      timezone: 'UTC',
      points: [
        {
          bucket_start: '2026-12-07T00:00:00+00:00',
          task_count: 4,
          cost_rmb: '0.0000',
          platform_cost_rmb: '0.0000',
          tenant_cost_rmb: null,
          tenant_cost_status: 'UNKNOWN',
          tenant_cost_unmetered_count: 1,
          tenant_cost_unknown_count: 1,
          tenant_cost_source: null,
          tenant_cost_measured_rmb: '0.0381',
          tenant_cost_measured_count: 2,
        },
      ],
    });

    const wrap = mount(CostView, { global: { plugins: [router] } });
    await flushPromises();

    // 1. 总览 KPI 主值精确为 ¥0.0381（不带后缀）+ 已计量 2 徽标
    expect(wrap.get('[data-testid="cost-tenant-rmb"]').text()).toBe('¥0.0381');
    expect(wrap.get('[data-testid="cost-tenant-measured-badge"]').text()).toContain('已计量 2');

    // 2. 明细表精确为 ¥0.0381（部分）
    expect(wrap.get('[data-testid="cost-series-tenant-cell"]').text()).toBe('¥0.0381（部分）');

    // 3. 柱状图自动切到「自备估算」且柱高非零、柱顶标签精确为 ¥0.0381（不带后缀）
    const fillStyle = wrap.get('[data-testid="cost-series-chart"] .bar-fill').attributes('style') || '';
    expect(fillStyle).toContain('height: 100%');
    expect(wrap.get('[data-testid="cost-series-chart"] .bar-amount').text()).toBe('¥0.0381');

    // formatTenantCostDisplay 与 formatTenantCostCell 边界校验
    expect(formatTenantCostDisplay('0.1000', 'MEASURED', '0.1000', 1)).toBe('¥0.1000');
    expect(formatTenantCostDisplay(null, 'UNMETERED', '0.0381', 2)).toBe('¥0.0381（部分）');
    expect(formatTenantCostDisplay(null, 'UNMETERED', null, 0)).toBe('未计量');
    expect(formatTenantCostCell(null, 'UNKNOWN')).toBe('—');
  });

  it('BatchView renders unified Chinese label for optional start URL and handles 409 TASK_CANCELLED on live approval', async () => {
    const auth = seedAuth('USER');
    const detail = makeApprovalDetail('apr_live_1', 'task_live_1');
    const batchSummary = {
      batch_id: 'bat_1',
      tenant_id: 'tenant_a',
      created_by: 'usr_op1',
      profile_id: 'builtin_range',
      credential_id: null,
      script_id: null,
      expected_script_version: null,
      tier: 'balanced' as const,
      instruction_template: '提交 {name}',
      source_filename: 'rows.csv',
      source_encoding: 'utf-8',
      total_rows: 1,
      status: 'RUNNING' as const,
      cancel_requested: false,
      completed_rows: 0,
      failed_rows: 0,
      suspended_rows: 1,
      waiting_offpeak_rows: 0,
      max_cost_rmb: '10.0000',
      total_cost_rmb: '0.0000',
      offpeak_only: false,
      offpeak_fallback_policy: 'WAIT' as const,
      max_retries: 0,
      created_at_iso: '2026-12-08T00:00:00Z',
      updated_at_iso: '2026-12-08T00:00:00Z',
    };
    const batchDetail = {
      ...batchSummary,
      column_mapping: {},
      items: [
        {
          item_id: 'bi_1',
          batch_id: 'bat_1',
          row_index: 1,
          row_data: { name: '张三' },
          rendered_instruction: '提交 张三',
          status: 'SUSPENDED' as const,
          attempts: 1,
          task_id: 'task_live_1',
          suspended_kind: 'L3_PARKED',
          error_code: 'PENDING_FRESH_L3_APPROVAL',
          error_message: '',
          error_retryable: false,
          cost_rmb: '0.0000',
          updated_at_iso: '2026-12-08T00:00:00Z',
        },
      ],
    };

    const fetchBatchesSpy = vi.spyOn(batchModelsApi, 'fetchBatches').mockResolvedValue({
      total: 1,
      items: [batchSummary],
    } as never);
    const fetchDetailSpy = vi.spyOn(batchModelsApi, 'fetchBatchDetail').mockResolvedValue(batchDetail as never);
    vi.spyOn(batchModelsApi, 'fetchBatchProfiles').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatchCredentials').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatchScripts').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchPendingApprovalsForBatch').mockResolvedValue([detail]);
    vi.spyOn(batchModelsApi, 'fetchApprovalDetailForBatch').mockResolvedValue(detail);
    vi.spyOn(batchModelsApi, 'decideApprovalForBatch').mockRejectedValueOnce(
      new ApiError(409, '任务已取消，终止提交前人工确认', 'TASK_CANCELLED'),
    );
    vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue({
      tenant_id: 'tenant_a',
      strict_admin_approval: false,
      dual_review_enabled: false,
      allow_user_byok: false,
    });

    await router.push('/batch');
    const batchWrap = mount(BatchView, { global: { plugins: [router] } });
    await flushPromises();

    expect(batchWrap.text()).toContain('目标起始网址（可选）');
    expect(batchWrap.text()).not.toContain('目标起始 URL');

    // 打开实时确认弹窗 -> 输入意见 -> 提交收到 409 TASK_CANCELLED -> 自动关闭弹窗并刷新批次
    await batchWrap.get('[data-testid="approve-live-item-btn-1"]').trigger('click');
    await flushPromises();
    expect(batchWrap.find('[data-testid="live-approval-modal"]').exists()).toBe(true);

    await batchWrap.get('[data-testid="live-approval-comment"]').setValue('准备放行');
    const detailCallsBefore = fetchDetailSpy.mock.calls.length;
    const listCallsBefore = fetchBatchesSpy.mock.calls.length;
    await batchWrap.get('[data-testid="live-approval-approve-btn"]').trigger('click');
    await flushPromises();

    expect(batchWrap.find('[data-testid="live-approval-modal"]').exists()).toBe(false);
    expect(fetchDetailSpy.mock.calls.length).toBeGreaterThan(detailCallsBefore);
    expect(fetchBatchesSpy.mock.calls.length).toBeGreaterThan(listCallsBefore);
    expect(batchWrap.text()).toContain('任务已取消');
  });
});
