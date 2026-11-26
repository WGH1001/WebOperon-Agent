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

  it('enforces exact 4-role capabilities across Screen 1 and Screen 3', () => {
    const authOp = seedAuth('OPERATOR', 'op_1');
    const cockpit = useCockpitStore();
    cockpit.activeApprovalId = 'apr_1';
    cockpit.activeApprovalDetail = {
      approval_id: 'apr_1',
      task_id: 'task_1',
      tenant_id: 'tenant_a',
      profile_id: 'builtin_range',
      initiator_id: 'op_1',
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

    const opSubmitWrap = mount(TaskSubmitPanel);
    expect(opSubmitWrap.find('[data-testid="submit-task-btn"]').exists()).toBe(true);
    const opApprovalWrap = mount(L3ApprovalPanel);
    expect(opApprovalWrap.find('[data-testid="approve-btn"]').exists()).toBe(false);
    expect(opApprovalWrap.find('[data-testid="approval-role-guard"]').exists()).toBe(true);
    expect(authOp.canDecideApproval).toBe(false);

    setActivePinia(createPinia());
    seedAuth('APPROVER', 'apr_user');
    const cockpitApr = useCockpitStore();
    cockpitApr.activeApprovalId = 'apr_1';
    cockpitApr.activeApprovalDetail = cockpit.activeApprovalDetail;
    const aprSubmitWrap = mount(TaskSubmitPanel);
    expect(aprSubmitWrap.find('[data-testid="submit-task-btn"]').exists()).toBe(false);
    expect(aprSubmitWrap.find('[data-testid="create-task-role-guard"]').exists()).toBe(true);
    const aprApprovalWrap = mount(L3ApprovalPanel);
    expect(aprApprovalWrap.find('[data-testid="approve-btn"]').exists()).toBe(true);

    for (const roRole of ['SCRIPT_ADMIN', 'AUDITOR'] as const) {
      setActivePinia(createPinia());
      seedAuth(roRole, 'ro_user');
      const c = useCockpitStore();
      c.activeApprovalId = 'apr_1';
      c.activeApprovalDetail = cockpit.activeApprovalDetail;
      expect(mount(TaskSubmitPanel).find('[data-testid="submit-task-btn"]').exists()).toBe(false);
      expect(mount(L3ApprovalPanel).find('[data-testid="approve-btn"]').exists()).toBe(false);
    }
  });

  it('never writes axtree_compact or live frame pixels to localStorage/sessionStorage', () => {
    seedAuth('AUDITOR', 'aud_1');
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
