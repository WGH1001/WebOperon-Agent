import { createPinia, setActivePinia } from 'pinia';
import { mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';

describe('Screen 1 · Task submit, TierMode validation, clarification, NEEDS_RERUN confirmation & 2-role owner guard', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    const auth = useAuthStore();
    auth.token = 'jwt_op';
    // W13.4：种子角色为 USER；activeTask.initiator_id 与 op_1 一致时才可操作（他人任务只读）
    auth.user = {
      user_id: 'op_1',
      username: 'op1',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '操作员',
      active: true,
    };
  });

  it('lets USER create tasks (no create-task-role-guard) and hides the ADMIN-only scope switch', () => {
    const wrapper = mount(TaskSubmitPanel);
    expect(useAuthStore().canCreateTask).toBe(true);
    expect(wrapper.find('[data-testid="create-task-role-guard"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="submit-task-btn"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="task-scope-switch"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="task-owner-guard"]').exists()).toBe(false);
  });

  it('shows task-owner-guard and hides operate/cancel controls when the active task belongs to another user', async () => {
    const cockpit = useCockpitStore();
    cockpit.activeTaskId = 'task_other';
    cockpit.activeTask = {
      task_id: 'task_other',
      tenant_id: 'tenant_a',
      initiator_id: 'someone_else',
      initiator_role: 'USER',
      profile_id: 'builtin_range',
      credential_id: 'cred_1',
      tier: 'balanced',
      instruction: '他人发起的任务',
      status: 'NEEDS_CLARIFICATION',
      circuit_break_reason: '',
      steps_used: 1,
      vision_calls_used: 0,
      total_cost_rmb: '0.0000',
      receipt_summary: {},
      error_message: '',
      security_reason: '',
      pending_approval_id: null,
      clarification_questions: ['请输入申报月份'],
      created_at_iso: '2026-11-26T00:00:00Z',
      updated_at_iso: '2026-11-26T00:00:00Z',
    };

    const wrapper = mount(TaskSubmitPanel);
    expect(wrapper.find('[data-testid="task-owner-guard"]').text()).toContain('当前任务由其他用户发起，仅可查看');
    // 他人任务：澄清面板与取消按钮均不渲染，仍可创建自己的新任务
    expect(wrapper.find('[data-testid="clarification-panel"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="cancel-task-btn"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="create-task-role-guard"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="submit-task-btn"]').exists()).toBe(true);
  });

  it('lets ADMIN operate another user\'s task and exposes the task scope switch', async () => {
    setActivePinia(createPinia());
    const auth = useAuthStore();
    auth.token = 'jwt_admin';
    auth.user = {
      user_id: 'admin_1',
      username: 'admin1',
      tenant_id: 'tenant_a',
      role: 'ADMIN',
      display_name: '管理员',
      active: true,
    };
    const cockpit = useCockpitStore();
    cockpit.activeTaskId = 'task_other_admin';
    cockpit.activeTask = {
      task_id: 'task_other_admin',
      tenant_id: 'tenant_a',
      initiator_id: 'someone_else',
      initiator_role: 'USER',
      profile_id: 'builtin_range',
      credential_id: 'cred_1',
      tier: 'balanced',
      instruction: '他人发起的任务',
      status: 'PENDING',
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
    };

    const setScopeSpy = vi.spyOn(cockpit, 'setTaskScope').mockResolvedValue(undefined);
    const wrapper = mount(TaskSubmitPanel);
    expect(wrapper.find('[data-testid="task-owner-guard"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="cancel-task-btn"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="task-scope-switch"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="task-scope-own"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="task-scope-all"]').exists()).toBe(true);

    await wrapper.find('[data-testid="task-scope-all"]').trigger('click');
    expect(setScopeSpy).toHaveBeenCalledWith('all');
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
        initiator_role: 'USER',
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
      initiator_role: 'USER',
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

  it('lists only published distilled scripts matching selected profile_id and updates on profile change', async () => {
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
    cockpit.scripts = [
      {
        script_id: 'expense_flow',
        tenant_id: 'tenant_a',
        name: '专项费用申报回放',
        profile_id: 'builtin_range',
        published_version: 2,
        latest_version: 2,
        pending_proposal_version: null,
        required_params: [
          {
            field_key: 'applicant_name',
            label: '申请人',
            sample_value: '张三',
            required: true,
            action: 'fill',
          },
        ],
        updated_at_iso: '2026-11-26T00:00:00Z',
      },
      {
        script_id: 'draft_same_profile',
        tenant_id: 'tenant_a',
        name: '同域未发布草稿',
        profile_id: 'builtin_range',
        published_version: null,
        latest_version: 1,
        pending_proposal_version: null,
        required_params: [],
        updated_at_iso: '2026-11-26T00:00:00Z',
      },
      {
        script_id: 'bidguard_published',
        tenant_id: 'tenant_a',
        name: '异域已发布剧本',
        profile_id: 'bidguard_demo',
        published_version: 1,
        latest_version: 1,
        pending_proposal_version: null,
        required_params: [],
        updated_at_iso: '2026-11-26T00:00:00Z',
      },
    ];

    const wrapper = mount(TaskSubmitPanel);
    const optionsRange = wrapper.findAll('[data-testid="script-select"] option').map((o) => o.element.value);
    expect(optionsRange).toEqual(['', 'expense_flow']);

    await wrapper.find('[data-testid="script-select"]').setValue('expense_flow');
    expect((wrapper.find('[data-testid="script-select"]').element as HTMLSelectElement).value).toBe('expense_flow');

    await wrapper.find('[data-testid="profile-select"]').setValue('bidguard_demo');
    const optionsBid = wrapper.findAll('[data-testid="script-select"] option').map((o) => o.element.value);
    expect(optionsBid).toEqual(['', 'bidguard_published']);
    expect((wrapper.find('[data-testid="script-select"]').element as HTMLSelectElement).value).toBe('');
  });

  it('submits script_id with script_params when selected and rejects malformed script_params JSON', async () => {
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
    ];
    cockpit.scripts = [
      {
        script_id: 'expense_flow',
        tenant_id: 'tenant_a',
        name: '专项费用申报回放',
        profile_id: 'builtin_range',
        published_version: 2,
        latest_version: 2,
        pending_proposal_version: null,
        required_params: [
          {
            field_key: 'applicant_name',
            label: '申请人',
            sample_value: '张三',
            required: true,
            action: 'fill',
          },
        ],
        updated_at_iso: '2026-11-26T00:00:00Z',
      },
    ];

    const createSpy = vi.spyOn(cockpit, 'createTaskAndFocus').mockResolvedValue({
      task_id: 'task_replay',
      tenant_id: 'tenant_a',
      initiator_id: 'op_1',
      initiator_role: 'USER',
      profile_id: 'builtin_range',
      credential_id: null,
      tier: 'balanced',
      instruction: '回放申报',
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
    await wrapper.find('[data-testid="script-select"]').setValue('expense_flow');
    expect(wrapper.find('[data-testid="script-params-input"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="script-required-params-hint"]').text()).toContain('applicant_name');

    await wrapper.find('[data-testid="script-params-input"]').setValue('{broken-json');
    await wrapper.find('[data-testid="instruction-input"]').setValue('按剧本提交 11 月费用');
    await wrapper.find('form').trigger('submit');
    expect(createSpy).not.toHaveBeenCalled();
    expect(wrapper.find('[data-testid="submit-form-error"]').text()).toContain('JSON');

    await wrapper.find('[data-testid="script-params-input"]').setValue('{"applicant_name":"李四"}');
    await wrapper.find('form').trigger('submit');

    expect(createSpy).toHaveBeenCalledTimes(1);
    expect(createSpy.mock.calls[0][0].script_id).toBe('expense_flow');
    expect(createSpy.mock.calls[0][0].script_params).toEqual({ applicant_name: '李四' });
  });

  it('omits script_id when no script selected and sends FormData cleanly across ApiClient', async () => {
    const auth = useAuthStore();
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
    ];
    cockpit.scripts = [
      {
        script_id: 's_demo',
        tenant_id: 'tenant_a',
        name: '演示剧本',
        profile_id: 'builtin_range',
        published_version: 1,
        latest_version: 1,
        pending_proposal_version: null,
        required_params: [],
        updated_at_iso: '2026-11-26T00:00:00Z',
      },
    ];

    const createSpy = vi.spyOn(cockpit, 'createTaskAndFocus').mockResolvedValue({
      task_id: 'task_llm',
      tenant_id: 'tenant_a',
      initiator_id: 'op_1',
      initiator_role: 'USER',
      profile_id: 'builtin_range',
      credential_id: null,
      tier: 'balanced',
      instruction: '自由规划',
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
    await wrapper.find('[data-testid="instruction-input"]').setValue('自由规划执行');
    await wrapper.find('form').trigger('submit');
    expect(createSpy).toHaveBeenCalledTimes(1);
    expect('script_id' in createSpy.mock.calls[0][0]).toBe(false);
    createSpy.mockRestore();

    const fetchMock = vi.fn().mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === '/api/v1/scripts') {
        return new Response(JSON.stringify(cockpit.scripts), { status: 200 });
      }
      if (url === '/api/v1/tasks' && init?.method === 'POST') {
        const fd = init.body as FormData;
        expect(fd.get('script_id')).toBe('s_demo');
        expect(fd.get('script_params')).toBe(JSON.stringify({ period: '2026-12' }));
        return new Response(
          JSON.stringify({
            task: {
              task_id: 'task_fd',
              tenant_id: 'tenant_a',
              initiator_id: 'op_1',
              initiator_role: 'USER',
              profile_id: 'builtin_range',
              credential_id: null,
              tier: 'balanced',
              instruction: 'run',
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
            },
          }),
          { status: 201 },
        );
      }
      return new Response(JSON.stringify([]), { status: 200 });
    });
    vi.stubGlobal('fetch', fetchMock);
    try {
      await cockpit.loadInitialWorkspace();
      expect(cockpit.scripts).toHaveLength(1);
      const created = await auth.client.createTask({
        instruction: 'run',
        profile_id: 'builtin_range',
        start_url: '',
        credential_id: '',
        tier: 'balanced',
        files: [],
        script_id: 's_demo',
        script_params: { period: '2026-12' },
      });
      expect(created.task_id).toBe('task_fd');
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
