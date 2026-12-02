import { createPinia, setActivePinia } from 'pinia';
import { mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../src/api/client';
import L3ApprovalPanel from '../src/components/L3ApprovalPanel.vue';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type { ApprovalDetail, TaskSummary } from '../src/types/api';

function makeDetail(id: string, initiatorId = 'op_1'): ApprovalDetail {
  return {
    approval_id: id,
    task_id: 'task_l3_1',
    tenant_id: 'tenant_a',
    profile_id: 'builtin_range',
    initiator_id: initiatorId,
    status: 'PENDING',
    dual_review_required: true,
    approval_stage: 'AWAITING_FIRST',
    first_approver_id: null,
    second_approver_id: null,
    target_label: '确认正式提交申报（L3 不可逆）',
    page_url: 'http://127.0.0.1:18900/declare',
    reissued_from: id === 'apr_new_02' ? 'apr_old_01' : null,
    created_at_iso: '2026-11-26T00:00:00Z',
    expires_at_iso: '2026-11-26T00:05:00Z',
    reconciliation: {
      all_matched: true,
      total_diff_yuan: '0.00',
      readback_digest: 'sha_exact',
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
    roi_image_base64: id === 'apr_new_02' ? 'UklGRg==' : 'iVBORw0K',
    pending_action: { action: 'click', target_id: 22 },
    challenge: { challenge_id: `ch_${id}` },
  };
}

const dummyTask: TaskSummary = {
  task_id: 'task_l3_1',
  tenant_id: 'tenant_a',
  initiator_id: 'op_1',
  initiator_role: 'USER',
  profile_id: 'builtin_range',
  credential_id: 'cred_1',
  tier: 'balanced',
  instruction: '提交申报',
  status: 'PENDING_HUMAN_APPROVAL',
  circuit_break_reason: '',
  steps_used: 8,
  vision_calls_used: 1,
  total_cost_rmb: '0.0150',
  receipt_summary: {},
  error_message: '',
  security_reason: '',
  pending_approval_id: 'apr_old_01',
  clarification_questions: [],
  created_at_iso: '2026-11-26T00:00:00Z',
  updated_at_iso: '2026-11-26T00:00:00Z',
};

describe('Screen 3 · L3 reconciliation, 2-role self-sign branches, and 409 re-photograph recovery', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
  });

  it('blocks self-approval when approver user_id equals initiator_id (dual_review_required branch)', () => {
    const auth = useAuthStore();
    auth.token = 'jwt';
    auth.user = {
      user_id: 'same_user_id',
      username: 'apr1',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '普通用户 · 他人复核',
      active: true,
    };

    const cockpit = useCockpitStore();
    cockpit.activeApprovalId = 'apr_old_01';
    cockpit.activeApprovalDetail = makeDetail('apr_old_01', 'same_user_id');

    const wrapper = mount(L3ApprovalPanel);
    // makeDetail 默认 dual_review_required=true：同一发起人 → 走双人复核分支的 same-initiator-guard
    expect(wrapper.find('[data-testid="same-initiator-guard"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="same-initiator-guard"]').text()).toContain('双人复核');
    expect(wrapper.find('[data-testid="self-approval-warning"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="approval-role-guard"]').exists()).toBe(false);
    // USER 对两种角色都可签批，按钮仍渲染，但被自批门禁禁用
    expect(wrapper.find('[data-testid="approve-btn"]').exists()).toBe(true);
    expect(
      (wrapper.find('[data-testid="approve-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true);
    expect(
      (wrapper.find('[data-testid="reject-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true);
    expect(auth.canDecideApproval).toBe(true);
  });

  it('blocks self-approval via tenant strict_admin_approval even when dual review is off', () => {
    const auth = useAuthStore();
    auth.token = 'jwt';
    auth.user = {
      user_id: 'strict_same_user',
      username: 'apr1',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '普通用户 · 他人复核',
      active: true,
    };

    const cockpit = useCockpitStore();
    cockpit.tenantPolicy = {
      tenant_id: 'tenant_a',
      name: 'tenant_a',
      dual_review_enabled: false,
      dual_review_amount_threshold_yuan: null,
      strict_admin_approval: true,
      allow_user_byok: true,
      updated_at_iso: '2026-11-26T00:00:00Z',
    };
    cockpit.activeApprovalId = 'apr_strict';
    cockpit.activeApprovalDetail = { ...makeDetail('apr_strict', 'strict_same_user'), dual_review_required: false };

    const wrapper = mount(L3ApprovalPanel);
    expect(wrapper.find('[data-testid="same-initiator-guard"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="same-initiator-guard"]').text()).toContain('严格审批模式');
    expect(wrapper.find('[data-testid="self-approval-warning"]').exists()).toBe(false);
    expect(
      (wrapper.find('[data-testid="approve-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  it('shows self-approval warning with clickable buttons when same initiator but no strict/dual policy', () => {
    const auth = useAuthStore();
    auth.token = 'jwt';
    auth.user = {
      user_id: 'lenient_same_user',
      username: 'apr1',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '普通用户 · 他人复核',
      active: true,
    };

    const cockpit = useCockpitStore();
    cockpit.tenantPolicy = {
      tenant_id: 'tenant_a',
      name: 'tenant_a',
      dual_review_enabled: false,
      dual_review_amount_threshold_yuan: null,
      strict_admin_approval: false,
      allow_user_byok: true,
      updated_at_iso: '2026-11-26T00:00:00Z',
    };
    cockpit.activeApprovalId = 'apr_lenient';
    cockpit.activeApprovalDetail = { ...makeDetail('apr_lenient', 'lenient_same_user'), dual_review_required: false };

    const wrapper = mount(L3ApprovalPanel);
    expect(wrapper.find('[data-testid="self-approval-warning"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="self-approval-warning"]').text()).toContain('本人自批');
    expect(wrapper.find('[data-testid="self-approval-warning"]').attributes('title')).toContain('SELF_APPROVAL');
    expect(wrapper.find('[data-testid="same-initiator-guard"]').exists()).toBe(false);
    expect(
      (wrapper.find('[data-testid="approve-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(false);
    expect(
      (wrapper.find('[data-testid="reject-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(false);
  });

  it('renders no self-approval guard for a different initiator and keeps buttons clickable for USER', () => {
    const auth = useAuthStore();
    auth.token = 'jwt';
    auth.user = {
      user_id: 'other_approver',
      username: 'apr1',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '普通用户 · 他人复核',
      active: true,
    };

    const cockpit = useCockpitStore();
    cockpit.activeApprovalId = 'apr_other';
    cockpit.activeApprovalDetail = makeDetail('apr_other', 'op_1');

    const wrapper = mount(L3ApprovalPanel);
    expect(wrapper.find('[data-testid="same-initiator-guard"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="self-approval-warning"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="approval-role-guard"]').exists()).toBe(false);
    expect(
      (wrapper.find('[data-testid="approve-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(false);
  });

  it('preserves exact Decimal string precision and reloads new_approval_id cleanly on 409 L3_DOM_DRIFT_REISSUED', async () => {
    const auth = useAuthStore();
    auth.token = 'jwt_apr';
    auth.user = {
      user_id: 'apr_user_1',
      username: 'apr1',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '普通用户 · 他人复核',
      active: true,
    };

    const cockpit = useCockpitStore();
    const oldDetail = makeDetail('apr_old_01', 'op_1');
    const newDetail = makeDetail('apr_new_02', 'op_1');

    cockpit.pendingApprovals = [oldDetail];
    cockpit.activeApprovalId = 'apr_old_01';
    cockpit.activeApprovalDetail = oldDetail;

    const decideSpy = vi.spyOn(auth.client, 'decideApproval').mockRejectedValueOnce(
      new ApiError(409, 'DOM 漂移已重签', 'L3_DOM_DRIFT_REISSUED', {
        new_approval_id: 'apr_new_02',
      }),
    );
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([newDetail]);
    vi.spyOn(auth.client, 'getApprovalDetail').mockResolvedValue(newDetail);
    vi.spyOn(auth.client, 'listTasks').mockResolvedValue([{ ...dummyTask, pending_approval_id: 'apr_new_02' }]);

    const wrapper = mount(L3ApprovalPanel);
    expect(wrapper.find('[data-testid="reconciliation-table"]').text()).toContain('1250.60');
    expect(wrapper.find('[data-testid="l3-roi-image"]').attributes('src')).toContain('data:image/png;base64,iVBORw0K');

    await wrapper.find('[data-testid="approval-comment-input"]').setValue('金额核对无误');
    await wrapper.find('[data-testid="approve-btn"]').trigger('click');

    await vi.waitFor(() => {
      expect(cockpit.activeApprovalId).toBe('apr_new_02');
      expect(cockpit.approvalSubmitting).toBe(false);
    });
    await wrapper.vm.$nextTick();
    expect(decideSpy).toHaveBeenCalledTimes(1);
    expect(wrapper.find('[data-testid="approval-notice-banner"]').text()).toContain('重新拍照');
    expect(wrapper.find('[data-testid="l3-roi-image"]').attributes('src')).toContain('data:image/webp;base64,UklGRg==');
    expect(
      (wrapper.find('[data-testid="approve-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(false);
  });

  it('locks stale approval controls on 409 L3_REISSUE_FAILED_REQUIRES_REPLAN', async () => {
    const auth = useAuthStore();
    auth.token = 'jwt_apr';
    auth.user = {
      user_id: 'apr_user_1',
      username: 'apr1',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '普通用户 · 他人复核',
      active: true,
    };

    const cockpit = useCockpitStore();
    const detail = makeDetail('apr_stale', 'op_1');
    cockpit.pendingApprovals = [detail];
    cockpit.activeApprovalId = 'apr_stale';
    cockpit.activeApprovalDetail = detail;

    vi.spyOn(auth.client, 'decideApproval').mockRejectedValueOnce(
      new ApiError(409, '页面重定位失败，需退回重规划', 'L3_REISSUE_FAILED_REQUIRES_REPLAN'),
    );
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([]);

    const wrapper = mount(L3ApprovalPanel);
    await wrapper.find('[data-testid="approve-btn"]').trigger('click');

    await vi.waitFor(() => {
      expect(cockpit.approvalLockedStale).toBe(true);
    });
    expect(wrapper.find('[data-testid="approval-error-banner"]').text()).toContain('退回重规划');
  });
});
