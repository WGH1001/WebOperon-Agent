import { createPinia, setActivePinia } from 'pinia';
import { mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';

describe('Screen 1 · Task submit, TierMode validation, clarification & NEEDS_RERUN confirmation', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    const auth = useAuthStore();
    auth.token = 'jwt_op';
    auth.user = {
      user_id: 'op_1',
      username: 'op1',
      tenant_id: 'tenant_a',
      role: 'OPERATOR',
      display_name: '操作员',
      active: true,
    };
  });

  it('defaults tier to balanced, renders fast/balanced/precision, and syncs credential allowlist profile', async () => {
    const cockpit = useCockpitStore();
    cockpit.allowlistProfiles = [
      {
        profile_id: 'builtin_range',
        name: '内置靶场',
        track: 'automated_range',
        enabled: true,
        authorization_id: 'AUTH-1',
        valid_until: '2099-01-01T00:00:00Z',
        path_prefixes: ['/'],
      },
      {
        profile_id: 'bidguard_demo',
        name: '标书后台',
        track: 'live_demo',
        enabled: true,
        authorization_id: 'AUTH-2',
        valid_until: '2099-01-01T00:00:00Z',
        path_prefixes: ['/'],
      },
    ];
    cockpit.credentialOptions = [
      {
        credential_id: 'cred_bid',
        display_name: '标书后台账号',
        allowlist_profile_id: 'bidguard_demo',
        status: 'active',
      },
    ];

    const createSpy = vi
      .spyOn(cockpit, 'createTaskAndFocus')
      .mockResolvedValue({
        task_id: 'task_new',
        tenant_id: 'tenant_a',
        initiator_id: 'op_1',
        initiator_role: 'OPERATOR',
        profile_id: 'bidguard_demo',
        credential_id: 'cred_bid',
        tier: 'balanced',
        instruction: '执行测试',
        status: 'RUNNING',
        circuit_break_reason: '',
        steps_used: 0,
        vision_calls_used: 0,
        total_cost_rmb: '0.0000',
        receipt_summary: {},
        error_message: '',
        security_reason: '',
        pending_approval_id: null,
        clarification_questions: [],
        created_at_iso: '2026-11-26T00:00:00Z',
        updated_at_iso: '2026-11-26T00:00:00Z',
      });

    const wrapper = mount(TaskSubmitPanel);
    expect(wrapper.find('[data-testid="tier-radio-fast"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="tier-radio-balanced"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="tier-radio-precision"]').exists()).toBe(true);
    expect(
      (wrapper.find('[data-testid="tier-radio-balanced"]').element as HTMLInputElement).checked,
    ).toBe(true);

    // Selecting credential automatically aligns allowlist profile_id
    expect(
      (wrapper.find('[data-testid="profile-select"]').element as HTMLSelectElement).value,
    ).toBe('bidguard_demo');

    await wrapper.find('[data-testid="instruction-input"]').setValue('登录并申报费用');
    await wrapper.find('form').trigger('submit');

    expect(createSpy).toHaveBeenCalledTimes(1);
    expect(createSpy.mock.calls[0][0].tier).toBe('balanced');
    expect(createSpy.mock.calls[0][0].credential_id).toBe('cred_bid');
  });

  it('requires explicit attachment reconfirmation after prepareRerunFromTask and supports inline clarify', async () => {
    const cockpit = useCockpitStore();
    cockpit.activeTaskId = 'task_rerun';
    cockpit.activeTask = {
      task_id: 'task_rerun',
      tenant_id: 'tenant_a',
      initiator_id: 'op_1',
      initiator_role: 'OPERATOR',
      profile_id: 'builtin_range',
      credential_id: 'cred_1',
      tier: 'precision',
      instruction: '带附件重新报送',
      status: 'NEEDS_RERUN',
      circuit_break_reason: '',
      steps_used: 3,
      vision_calls_used: 1,
      total_cost_rmb: '0.0120',
      receipt_summary: {},
      error_message: '',
      security_reason: '',
      pending_approval_id: null,
      clarification_questions: [],
      created_at_iso: '2026-11-26T00:00:00Z',
      updated_at_iso: '2026-11-26T00:00:00Z',
    };

    const wrapper = mount(TaskSubmitPanel);
    await wrapper.find('[data-testid="prepare-rerun-btn"]').trigger('click');

    expect(wrapper.find('[data-testid="rerun-attachment-alert"]').exists()).toBe(true);
    expect(
      (wrapper.find('[data-testid="submit-task-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true);

    await wrapper.find('[data-testid="rerun-confirm-checkbox"]').setValue(true);
    expect(
      (wrapper.find('[data-testid="submit-task-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(false);

    // Inline clarification submission
    const clarifySpy = vi.spyOn(cockpit, 'submitClarification').mockResolvedValue(undefined);
    cockpit.activeTask = {
      ...cockpit.activeTask,
      status: 'NEEDS_CLARIFICATION',
      clarification_questions: ['请输入申报月份'],
    };
    await wrapper.vm.$nextTick();

    await wrapper.find('[data-testid="clarify-input-请输入申报月份"]').setValue('2026-11');
    await wrapper.find('[data-testid="clarify-submit-btn"]').trigger('click');
    expect(clarifySpy).toHaveBeenCalledWith('task_rerun', { 请输入申报月份: '2026-11' });
  });
});
