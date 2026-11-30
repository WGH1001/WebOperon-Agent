import { createPinia, setActivePinia } from 'pinia';
import { mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it } from 'vitest';
import L3ApprovalPanel from '../src/components/L3ApprovalPanel.vue';
import LiveCanvasPanel from '../src/components/LiveCanvasPanel.vue';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type { RoleKind } from '../src/types/api';

function seedAuth(role: RoleKind, userId = 'usr_1') {
  const auth = useAuthStore();
  auth.token = 'jwt_test_token';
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

describe('RBAC UI gating and in-memory telemetry storage', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    setActivePinia(createPinia());
  });

  it('enforces the 2-role capability matrix (USER / ADMIN) across Screen 1 and Screen 3', () => {
    // USER：可下发任务、可见放行/驳回按钮；但租户/Vault/模型配置管理能力为 false
    const authUser = seedAuth('USER', 'usr_1');
    const cockpit = useCockpitStore();
    cockpit.activeApprovalId = 'apr_1';
    cockpit.activeApprovalDetail = {
      approval_id: 'apr_1',
      task_id: 'task_1',
      tenant_id: 'tenant_a',
      profile_id: 'builtin_range',
      initiator_id: 'other_user',
      status: 'PENDING',
      dual_review_required: false,
      approval_stage: 'AWAITING_FIRST',
      target_label: '确认正式提交申报',
      page_url: 'http://127.0.0.1:18900/declare',
      reissued_from: null,
      created_at_iso: '2026-11-26T00:00:00Z',
      expires_at_iso: '2026-11-26T00:05:00Z',
      reconciliation: { all_matched: true, total_diff_yuan: '0.00', comparisons: [] },
      roi_image_base64: '',
      pending_action: {},
      challenge: {},
    };

    const userSubmitWrap = mount(TaskSubmitPanel);
    expect(userSubmitWrap.find('[data-testid="submit-task-btn"]').exists()).toBe(true);
    expect(userSubmitWrap.find('[data-testid="create-task-role-guard"]').exists()).toBe(false);
    expect(userSubmitWrap.find('[data-testid="task-scope-switch"]').exists()).toBe(false);
    const userApprovalWrap = mount(L3ApprovalPanel);
    expect(userApprovalWrap.find('[data-testid="approve-btn"]').exists()).toBe(true);
    expect(userApprovalWrap.find('[data-testid="reject-btn"]').exists()).toBe(true);
    expect(userApprovalWrap.find('[data-testid="approval-role-guard"]').exists()).toBe(false);
    expect(userApprovalWrap.find('[data-testid="same-initiator-guard"]').exists()).toBe(false);
    expect(userApprovalWrap.find('[data-testid="self-approval-warning"]').exists()).toBe(false);

    // USER 能力矩阵：六项业务能力为 true，三项管理能力为 false
    expect(authUser.canCreateTask).toBe(true);
    expect(authUser.canTakeover).toBe(true);
    expect(authUser.canCancelTask).toBe(true);
    expect(authUser.canDecideApproval).toBe(true);
    expect(authUser.canManageScripts).toBe(true);
    expect(authUser.canManageTenant).toBe(false);
    expect(authUser.canManageVault).toBe(false);
    expect(authUser.canManageModelConfig).toBe(false);
    expect(authUser.isReadOnlyRole).toBe(false);
    expect(authUser.isAdmin).toBe(false);

    // ADMIN：同样可下发任务与签批，且租户/Vault/模型配置管理能力为 true
    setActivePinia(createPinia());
    const authAdmin = seedAuth('ADMIN', 'admin_user');
    const cockpitAdmin = useCockpitStore();
    cockpitAdmin.activeApprovalId = 'apr_1';
    cockpitAdmin.activeApprovalDetail = cockpit.activeApprovalDetail;
    const adminSubmitWrap = mount(TaskSubmitPanel);
    expect(adminSubmitWrap.find('[data-testid="submit-task-btn"]').exists()).toBe(true);
    expect(adminSubmitWrap.find('[data-testid="create-task-role-guard"]').exists()).toBe(false);
    const adminApprovalWrap = mount(L3ApprovalPanel);
    expect(adminApprovalWrap.find('[data-testid="approve-btn"]').exists()).toBe(true);
    expect(adminApprovalWrap.find('[data-testid="reject-btn"]').exists()).toBe(true);
    expect(adminApprovalWrap.find('[data-testid="approval-role-guard"]').exists()).toBe(false);

    expect(authAdmin.isAdmin).toBe(true);
    expect(authAdmin.canCreateTask).toBe(true);
    expect(authAdmin.canTakeover).toBe(true);
    expect(authAdmin.canCancelTask).toBe(true);
    expect(authAdmin.canDecideApproval).toBe(true);
    expect(authAdmin.canManageScripts).toBe(true);
    expect(authAdmin.canManageTenant).toBe(true);
    expect(authAdmin.canManageVault).toBe(true);
    expect(authAdmin.canManageModelConfig).toBe(true);
    expect(authAdmin.isReadOnlyRole).toBe(false);
  });

  it('never writes axtree_compact or live frame pixels to localStorage/sessionStorage', () => {
    seedAuth('USER', 'usr_1');
    const cockpit = useCockpitStore();
    cockpit.viewMode = 'axtree';
    cockpit.latestFrame = {
      type: 'live_frame',
      task_id: 'task_sec',
      view_mode: 'axtree',
      url: 'http://127.0.0.1:18900/declare',
      dom_hash: 'h_123',
      width: 1280,
      height: 800,
      masked_regions_count: 2,
      image_mime: 'image/jpeg',
      image_base64: 'BASE64_SENSITIVE_FRAME_BYTES',
      axtree_compact: '[1] textbox "联系电话" value="138****5678"',
    };
    cockpit.latestAxTreeCompact = cockpit.latestFrame.axtree_compact!;

    const canvasWrap = mount(LiveCanvasPanel);
    expect(canvasWrap.find('[data-testid="axtree-viewer"]').text()).toContain('138****5678');

    expect(window.localStorage.length).toBe(0);
    const ssDump = JSON.stringify(
      Object.fromEntries(
        Array.from({ length: window.sessionStorage.length }, (_, idx) => {
          const k = window.sessionStorage.key(idx)!;
          return [k, window.sessionStorage.getItem(k)];
        }),
      ),
    );
    expect(ssDump).not.toContain('BASE64_SENSITIVE_FRAME_BYTES');
    expect(ssDump).not.toContain('138****5678');
  });
});
