import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import * as batchModelsApi from '../src/api/batch_and_models';
import AllowlistManagementPanel from '../src/components/AllowlistManagementPanel.vue';
import AuditTimelinePanel from '../src/components/AuditTimelinePanel.vue';
import BrandingSettingsPanel from '../src/components/BrandingSettingsPanel.vue';
import ChangePasswordModal from '../src/components/ChangePasswordModal.vue';
import DictionaryManagementPanel from '../src/components/DictionaryManagementPanel.vue';
import ExecutionTimeline from '../src/components/ExecutionTimeline.vue';
import L3ApprovalPanel from '../src/components/L3ApprovalPanel.vue';
import LiveCanvasPanel from '../src/components/LiveCanvasPanel.vue';
import NotificationDrawer from '../src/components/NotificationDrawer.vue';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import TopNavShell from '../src/components/TopNavShell.vue';
import TrafficLogPanel from '../src/components/TrafficLogPanel.vue';
import VaultSummaryPanel from '../src/components/VaultSummaryPanel.vue';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import { useNotificationStore } from '../src/stores/notifications';
import type {
  AllowlistProfile,
  ApprovalDetail,
  RoleKind,
  TaskRecord,
  TenantModelCatalogResponse,
  TenantModelConfigResponse,
  UserProfile,
} from '../src/types/api';
import {
  formatLocalDate,
  formatLocalDateTime,
  parseTargetUrlToAllowlistRule,
  suggestStartUrlFromProfile,
} from '../src/utils/formatters';
import ModelConfigView from '../src/views/ModelConfigView.vue';

const BANNED_TERM_RE =
  /驾驶舱|剧本|红队|封板|内置靶场|靶场|确定性|自愈|轨迹蒸馏|蒸馏|凭证|白名单|审计链|人工放行|\bL3\b/;

function expectedLocalDateTime(utcIso: string): string {
  const dt = new Date(utcIso);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${dt.getFullYear()}-${p(dt.getMonth() + 1)}-${p(dt.getDate())} ${p(dt.getHours())}:${p(dt.getMinutes())}:${p(dt.getSeconds())}`;
}

function expectedLocalDate(utcIso: string): string {
  const dt = new Date(utcIso);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${dt.getFullYear()}-${p(dt.getMonth() + 1)}-${p(dt.getDate())}`;
}

function seedAuth(role: RoleKind = 'USER', userId = 'op_w18', username = 'op1'): UserProfile {
  const auth = useAuthStore();
  auth.token = `jwt_${userId}`;
  const user: UserProfile = {
    user_id: userId,
    username,
    tenant_id: 'tenant_a',
    role,
    display_name: role === 'ADMIN' ? '系统管理员' : '操作员',
    active: true,
  };
  auth.user = user;
  return user;
}

function makeTask(overrides: Partial<TaskRecord> = {}): TaskRecord {
  return {
    task_id: 'task_w18_1',
    tenant_id: 'tenant_a',
    initiator_id: 'op_w18',
    initiator_role: 'USER',
    profile_id: 'site_demo',
    credential_id: '',
    tier: 'balanced',
    instruction: '登录工作台核验页面状态',
    status: 'COMPLETED',
    circuit_break_reason: '',
    steps_used: 3,
    vision_calls_used: 0,
    total_cost_rmb: '0.0012',
    receipt_summary: {},
    error_message: '',
    security_reason: '',
    pending_approval_id: null,
    clarification_questions: [],
    created_at_iso: '2026-12-01T08:30:05Z',
    updated_at_iso: '2026-12-01T08:31:00Z',
    ...overrides,
  };
}

const cleanProfile: AllowlistProfile = {
  profile_id: 'site_demo',
  name: '示例业务系统',
  track: 'live_demo',
  enabled: true,
  authorization_id: 'AUTH-SITE-DEMO',
  valid_until: '2099-01-01T00:00:00Z',
  path_prefixes: ['/portal'],
  source: 'tenant',
  editable: true,
  tenant_id: 'tenant_a',
  allowed_hosts: [{ pattern: '192.168.0.110', ports: [8000], allow_any_port: false, schemes: ['http'] }],
  auth_redirect_hosts: [],
};

function setInputFilesAndDispatch(inputEl: HTMLInputElement, files: File[]): void {
  Object.defineProperty(inputEl, 'files', {
    configurable: true,
    value: files,
  });
  inputEl.dispatchEvent(new Event('change'));
}

describe('W18 · 本地时间统一、交互优化与全站普通话收敛回归', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    window.localStorage.clear();
    vi.restoreAllMocks();
  });

  it('formatLocalDateTime 与 formatLocalDate 正确解析 Z / +00:00 / 无偏移 ISO 与空值', () => {
    expect(formatLocalDateTime('')).toBe('—');
    expect(formatLocalDateTime(null)).toBe('—');
    expect(formatLocalDateTime(undefined)).toBe('—');
    expect(formatLocalDate('')).toBe('—');
    expect(formatLocalDate(null)).toBe('—');
    expect(formatLocalDate('2026-12-01')).toBe('2026-12-01');

    const expDt = expectedLocalDateTime('2026-12-01T08:30:05Z');
    expect(formatLocalDateTime('2026-12-01T08:30:05Z')).toBe(expDt);
    expect(formatLocalDateTime('2026-12-01T08:30:05+00:00')).toBe(expDt);
    // 无偏移量的 ISO 字符串视为 UTC
    expect(formatLocalDateTime('2026-12-01T08:30:05')).toBe(expDt);
    expect(formatLocalDate('2026-12-01T08:30:05Z')).toBe(expectedLocalDate('2026-12-01T08:30:05Z'));
  });

  it('TaskSubmitPanel 支持分批追加上传、去重、逐个删除、起始网址自动带出、澄清补传文件与本地隐藏恢复', async () => {
    seedAuth('USER', 'op_w18', 'op1');
    const cockpit = useCockpitStore();
    cockpit.allowlistProfiles = [
      cleanProfile,
      {
        ...cleanProfile,
        profile_id: 'site_alt',
        name: '备选业务平台',
        path_prefixes: ['/'],
        allowed_hosts: [{ pattern: 'portal.example.com', ports: [443], allow_any_port: false, schemes: ['https'] }],
      },
    ];
    cockpit.tasks = [
      makeTask({ task_id: 'task_done_1', status: 'COMPLETED' }),
      makeTask({ task_id: 'task_fail_1', status: 'FAILED' }),
      makeTask({ task_id: 'task_run_1', status: 'RUNNING' }),
    ];

    const wrapper = mount(TaskSubmitPanel);
    await flushPromises();

    // 起始网址自动带出
    const startInput = wrapper.find('[data-testid="start-url-input"]').element as HTMLInputElement;
    expect(startInput.value).toBe('http://192.168.0.110:8000/portal');
    await wrapper.find('[data-testid="profile-select"]').setValue('site_alt');
    expect(startInput.value).toBe('https://portal.example.com/');

    // 用户手动编辑后，切换模板不再强制覆盖用户输入
    await wrapper.find('[data-testid="start-url-input"]').setValue('https://custom.example.com/entry');
    await wrapper.find('[data-testid="profile-select"]').setValue('site_demo');
    expect(startInput.value).toBe('https://custom.example.com/entry');

    // 多文件分批追加 + 同名同大小去重 + 逐个移除 + DOM input.value 复位
    const fileInput = wrapper.find('[data-testid="attachment-input"]').element as HTMLInputElement;
    const f1 = new File([new Uint8Array(12)], '招标文件.pdf', { type: 'application/pdf', lastModified: 1700000000000 });
    const f2 = new File([new Uint8Array(24)], '投标正本.docx', {
      type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      lastModified: 1700000001000,
    });
    const f1Dup = new File([new Uint8Array(12)], '招标文件.pdf', { type: 'application/pdf', lastModified: 1700000000000 });

    setInputFilesAndDispatch(fileInput, [f1]);
    await flushPromises();
    expect(fileInput.value).toBe('');
    expect(wrapper.find('[data-testid="selected-file-chip-0"]').text()).toContain('招标文件.pdf');

    setInputFilesAndDispatch(fileInput, [f2, f1Dup]);
    await flushPromises();
    expect(wrapper.find('[data-testid="selected-file-chip-0"]').text()).toContain('招标文件.pdf');
    expect(wrapper.find('[data-testid="selected-file-chip-1"]').text()).toContain('投标正本.docx');
    expect(wrapper.find('[data-testid="selected-file-chip-2"]').exists()).toBe(false);

    await wrapper.find('[data-testid="remove-file-btn-0"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="selected-file-chip-0"]').text()).toContain('投标正本.docx');
    expect(wrapper.find('[data-testid="selected-file-chip-1"]').exists()).toBe(false);

    // 澄清挂起：纯文本走 2 参，附带文件走 3 参
    const clarifySpy = vi.spyOn(cockpit, 'submitClarification').mockResolvedValue(undefined);
    cockpit.activeTaskId = 'task_clr_1';
    cockpit.activeTask = makeTask({
      task_id: 'task_clr_1',
      status: 'NEEDS_CLARIFICATION',
      clarification_questions: ['请补充项目编号'],
    });
    await flushPromises();

    await wrapper.find('[data-testid="clarify-input-请补充项目编号"]').setValue('PRJ-2026');
    await wrapper.find('[data-testid="clarify-submit-btn"]').trigger('click');
    await flushPromises();
    expect(clarifySpy).toHaveBeenLastCalledWith('task_clr_1', { 请补充项目编号: 'PRJ-2026' });

    const clarifyFileEl = wrapper.find('[data-testid="clarify-attachment-input"]').element as HTMLInputElement;
    const f3 = new File([new Uint8Array(16)], '澄清补充.pdf', { type: 'application/pdf' });
    setInputFilesAndDispatch(clarifyFileEl, [f3]);
    await flushPromises();
    expect(wrapper.find('[data-testid="clarify-file-chip-0"]').text()).toContain('澄清补充.pdf');
    await wrapper.find('[data-testid="clarify-input-请补充项目编号"]').setValue('PRJ-2026-R2');
    await wrapper.find('[data-testid="clarify-submit-btn"]').trigger('click');
    await flushPromises();
    expect(clarifySpy).toHaveBeenLastCalledWith('task_clr_1', { 请补充项目编号: 'PRJ-2026-R2' }, [f3]);

    // 切换到任务列表 tab：按 (tenant_id, user_id) 本地隐藏与恢复已结束任务（不改后端）
    await wrapper.find('[data-testid="left-tab-tasks"]').trigger('click');
    expect(wrapper.find('[data-testid="task-item-task_done_1"]').exists()).toBe(true);
    await wrapper.find('[data-testid="hide-task-btn-task_done_1"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="task-item-task_done_1"]').exists()).toBe(false);
    expect(window.localStorage.getItem('weboperon.hidden_tasks.tenant_a.op_w18')).toContain('task_done_1');

    // 其他账号不共享隐藏清单
    expect(window.localStorage.getItem('weboperon.hidden_tasks.tenant_a.other_user')).toBeNull();

    await wrapper.find('[data-testid="toggle-hidden-tasks-btn"]').trigger('click');
    await wrapper.find('[data-testid="unhide-task-btn-task_done_1"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="task-item-task_done_1"]').exists()).toBe(true);

    // 一键隐藏全部已结束任务（运行中不受影响）
    await wrapper.find('[data-testid="hide-terminal-tasks-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="task-item-task_done_1"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="task-item-task_fail_1"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="task-item-task_run_1"]').exists()).toBe(true);
    wrapper.unmount();
  });

  it('TaskSubmitPanel 切换网站自动清空错配账号并更新摘要，且在任务列表页签独立展示澄清错误与空提交拦截', async () => {
    seedAuth('USER', 'op_w18', 'op1');
    const cockpit = useCockpitStore();
    cockpit.allowlistProfiles = [
      cleanProfile,
      {
        ...cleanProfile,
        profile_id: 'site_alt',
        name: '备选业务平台',
        path_prefixes: ['/'],
        allowed_hosts: [{ pattern: 'portal.example.com', ports: [443], allow_any_port: false, schemes: ['https'] }],
      },
    ];
    cockpit.credentialOptions = [
      {
        credential_id: 'cred_site_demo',
        display_name: '示例系统账号',
        allowlist_profile_id: 'site_demo',
        status: 'ACTIVE',
      },
    ];
    cockpit.tasks = [
      makeTask({
        task_id: 'task_clr_tab',
        status: 'NEEDS_CLARIFICATION',
        clarification_questions: ['请输入项目编号'],
      }),
    ];
    cockpit.activeTaskId = 'task_clr_tab';
    cockpit.activeTask = cockpit.tasks[0];

    const wrapper = mount(TaskSubmitPanel);
    await flushPromises();

    expect((wrapper.find('[data-testid="credential-select"]').element as HTMLSelectElement).value).toBe(
      'cred_site_demo',
    );
    expect(wrapper.find('[data-testid="advanced-options-summary"]').text()).toContain(
      '已选登录账号：示例系统账号',
    );

    // 切换到另一允许访问的网站：自动清空不匹配的托管登录账号并在摘要反映未绑定
    await wrapper.find('[data-testid="profile-select"]').setValue('site_alt');
    await flushPromises();
    expect((wrapper.find('[data-testid="credential-select"]').element as HTMLSelectElement).value).toBe('');
    expect(wrapper.find('[data-testid="advanced-options-summary"]').text()).toContain('未绑定登录账号');

    // 切换到任务列表页签，澄清面板空提交前置拦截 & 报错独立显示于 clarify-form-error（不会被新建页签隐藏）
    await wrapper.find('[data-testid="left-tab-tasks"]').trigger('click');
    const clarifySpy = vi.spyOn(cockpit, 'submitClarification').mockRejectedValue(new Error('会话校验失败'));

    await wrapper.find('[data-testid="clarify-submit-btn"]').trigger('click');
    expect(clarifySpy).not.toHaveBeenCalled();
    expect(wrapper.find('[data-testid="clarify-form-error"]').text()).toContain(
      '请至少填写补充说明或上传至少一个附件',
    );
    expect(wrapper.find('[data-testid="submit-form-error"]').exists()).toBe(false);

    await wrapper.find('[data-testid="clarify-input-请输入项目编号"]').setValue('   ');
    await wrapper.find('[data-testid="clarify-submit-btn"]').trigger('click');
    expect(clarifySpy).not.toHaveBeenCalled();

    await wrapper.find('[data-testid="clarify-input-请输入项目编号"]').setValue('PRJ-ERR');
    await wrapper.find('[data-testid="clarify-submit-btn"]').trigger('click');
    await flushPromises();
    expect(clarifySpy).toHaveBeenCalledTimes(1);
    expect(wrapper.find('[data-testid="clarification-panel"] [data-testid="clarify-form-error"]').text()).toBe(
      '会话校验失败',
    );
    expect(wrapper.find('[data-testid="submit-form-error"]').exists()).toBe(false);
    wrapper.unmount();
  });

  it('parseTargetUrlToAllowlistRule 与 AllowlistManagementPanel 支持一键解析网址并拒绝非法协议', async () => {
    const parsed = parseTargetUrlToAllowlistRule('http://192.168.0.110:8000/login');
    expect(parsed.scheme).toBe('http');
    expect(parsed.pattern).toBe('192.168.0.110');
    expect(parsed.portsText).toBe('8000');
    expect(parsed.pathPrefix).toBe('/');
    expect(() => parseTargetUrlToAllowlistRule('javascript:alert(1)')).toThrow();
    expect(() => parseTargetUrlToAllowlistRule('ftp://192.168.0.110/a')).toThrow(/http:\/\/ 或 https:\/\//);

    expect(suggestStartUrlFromProfile(cleanProfile)).toBe('http://192.168.0.110:8000/portal');

    seedAuth('ADMIN', 'admin_w18', 'admin1');
    vi.spyOn(analyticsApi, 'fetchAllowlistProfiles').mockResolvedValue([cleanProfile]);
    const wrap = mount(AllowlistManagementPanel);
    await flushPromises();

    // 默认折叠状态点击展开后填写网址一键解析
    await wrap.find('[data-testid="allowlist-toggle-form-btn"]').trigger('click');
    await wrap.find('[data-testid="allowlist-quick-url-input"]').setValue('http://192.168.0.110:8000/login');
    await wrap.find('[data-testid="allowlist-quick-parse-btn"]').trigger('click');
    expect((wrap.find('[data-testid="allowlist-host-pattern-0"]').element as HTMLInputElement).value).toBe(
      '192.168.0.110',
    );
    expect((wrap.find('[data-testid="allowlist-host-ports-0"]').element as HTMLInputElement).value).toBe('8000');
    expect((wrap.find('[data-testid="allowlist-paths-input"]').element as HTMLInputElement).value).toBe('/');
    wrap.unmount();
  });

  it('ModelConfigView 支持搜索接口返回的可用模型并点击回填文本/视觉模型输入框', async () => {
    seedAuth('ADMIN', 'admin_w18', 'admin1');
    await router.push('/model-config');

    const catalog: TenantModelCatalogResponse = {
      strict_inner_model_only: false,
      platform_models: [
        {
          channel_env: 'demo',
          channel_kind: 'text',
          model_key: 'deepseek_flash',
          model_name: 'deepseek-ai/DeepSeek-V4.1-Flash',
          default_base_url: 'https://api.siliconflow.cn/v1',
          is_default: true,
          supports_vision: true,
          timeout_sec: 60,
          temperature: 0.1,
          price_in_per_1k: '0.0020',
          price_out_per_1k: '0.0080',
        },
      ],
      tenant_custom_models: [],
      default_tier: 'balanced',
      tier_defaults: [],
    };
    const cfg: TenantModelConfigResponse = {
      stored: {
        tenant_id: 'tenant_a',
        configured: true,
        enabled: true,
        preferred_channel_env: 'demo',
        text_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
        vision_model: null,
        model_source: 'BYOK',
        require_byok_vision: false,
        custom_base_url: 'https://example.invalid/v1',
        has_custom_api_key: true,
        api_key_masked: 'sk-****1234',
        default_tier: 'balanced',
        default_max_steps: 25,
        default_max_vision_calls: 6,
        default_max_cost_rmb: '1.5000',
        price_in_per_1k: null,
        price_out_per_1k: null,
        updated_at_iso: '2026-12-01T00:00:00Z',
        updated_by: 'admin_w18',
      },
      effective: {
        channel_env: 'demo',
        text_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
        vision_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
        model_source: 'BYOK',
        custom_base_url: 'https://example.invalid/v1',
        require_byok_vision: false,
        vision_route_source: 'CATALOG',
        vision_fallback_channel: 'demo/vision',
        vision_fallback_endpoint_host: 'api.siliconflow.cn',
        byok_vision_ready: false,
        default_tier: 'balanced',
        default_max_steps: 25,
        default_max_vision_calls: 6,
        default_max_cost_rmb: '1.5000',
        strict_inner_model_only: false,
        field_sources: { text_model: 'TENANT_CUSTOM' },
      },
      source: 'TENANT_CUSTOM',
    };

    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue(catalog);
    vi.spyOn(batchModelsApi, 'fetchTenantModelConfig').mockResolvedValue(cfg);
    vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfigs').mockResolvedValue({
      items: [],
      total: 0,
      limit: 20,
      offset: 0,
      tenant_policy: {
        tenant_id: 'tenant_a',
        dual_review_enabled: false,
        dual_review_amount_threshold_yuan: null,
        strict_admin_approval: false,
        allow_user_byok: true,
        updated_at_iso: '2026-12-01T00:00:00Z',
      },
    });
    vi.spyOn(batchModelsApi, 'probeTenantModelConfig').mockResolvedValue({
      ok: true,
      model_present: true,
      models: ['qwen-plus', 'glm-vision-pro', 'deepseek-chat'],
      latency_ms: 18,
      effective_channel: 'BYOK/text',
      effective_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
      target_endpoint: 'example.invalid',
      message: 'ok',
    });

    const wrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    await wrap.find('[data-testid="probe-text-btn"]').trigger('click');
    await flushPromises();

    await wrap.find('[data-testid="probe-models-search"]').setValue('vision');
    expect(wrap.find('[data-testid="probe-model-chip-glm-vision-pro"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="probe-model-chip-qwen-plus"]').exists()).toBe(false);

    await wrap.find('[data-testid="probe-fill-target-vision"]').trigger('click');
    await wrap.find('[data-testid="probe-model-chip-glm-vision-pro"]').trigger('click');
    expect((wrap.find('[data-testid="vision-model-input"]').element as HTMLInputElement).value).toBe(
      'glm-vision-pro',
    );
    wrap.unmount();
  });

  it('LiveCanvasPanel 在已结束任务时展示结束占位，且 selectTask 清空残留审批提示', async () => {
    seedAuth('USER', 'op_w18', 'op1');
    const auth = useAuthStore();
    const cockpit = useCockpitStore();
    cockpit.activeTaskId = 'task_done';
    cockpit.activeTask = makeTask({ task_id: 'task_done', status: 'COMPLETED' });
    cockpit.approvalNotice = '上一任务的审批提示';
    cockpit.approvalError = '上一任务的审批报错';

    const wrap = mount(LiveCanvasPanel);
    expect(wrap.text()).toContain('任务已结束');
    expect(wrap.text()).not.toContain('正在等待后端推送首帧脱敏画面');
    wrap.unmount();

    class FakeEventSource {
      onopen: (() => void) | null = null;
      onerror: (() => void) | null = null;
      addEventListener(): void {}
      close(): void {}
    }
    vi.stubGlobal('EventSource', FakeEventSource);
    vi.spyOn(auth.client, 'getTask').mockResolvedValue(makeTask({ task_id: 'task_next', status: 'COMPLETED' }));
    vi.spyOn(auth.client, 'issueStreamTicket').mockResolvedValue({
      ticket: 'tkt_w18_1',
      expires_in_sec: 60,
      stream: 'sse',
    });
    vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([]);
    await cockpit.selectTask('task_next');
    expect(cockpit.approvalNotice).toBe('');
    expect(cockpit.approvalError).toBe('');
    vi.unstubAllGlobals();
  });

  it('关键组件主文案不包含任何工程代号禁用词', async () => {
    seedAuth('ADMIN', 'admin_w18', 'admin1');
    await router.push('/cockpit');
    await router.isReady();
    const auth = useAuthStore();
    const cockpit = useCockpitStore();

    cockpit.allowlistProfiles = [cleanProfile];
    cockpit.tasks = [makeTask({ task_id: 'task_clean_1', status: 'COMPLETED' })];
    cockpit.activeTaskId = 'task_clean_1';
    cockpit.activeTask = cockpit.tasks[0];
    cockpit.sseEvents = [
      {
        seq: 1,
        event: 'task_completed',
        timestamp_iso: '2026-12-01T08:00:00Z',
        payload: { summary: '全部填报完成', total_cost_rmb: '0.0012' },
      },
    ];
    const cleanApproval: ApprovalDetail = {
      approval_id: 'apr_clean_1',
      task_id: 'task_clean_1',
      tenant_id: 'tenant_a',
      profile_id: 'site_demo',
      initiator_id: 'other_user',
      status: 'PENDING',
      dual_review_required: false,
      approval_stage: 'AWAITING_FIRST',
      first_approver_id: null,
      second_approver_id: null,
      target_label: '确认正式提交',
      page_url: 'http://192.168.0.110:8000/portal',
      reissued_from: null,
      created_at_iso: '2026-12-01T08:00:00Z',
      expires_at_iso: '2026-12-01T08:05:00Z',
      reconciliation: {
        all_matched: true,
        total_diff_yuan: '0.00',
        readback_digest: 'sha_clean',
        comparisons: [],
      },
      roi_image_base64: 'iVBORw0K',
      pending_action: { action: 'click', target_id: 1 },
      challenge: { challenge_id: 'ch_clean' },
    };
    cockpit.activeApprovalId = 'apr_clean_1';
    cockpit.activeApprovalDetail = cleanApproval;
    vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue({
      tenant_id: 'tenant_a',
      dual_review_enabled: false,
      dual_review_amount_threshold_yuan: null,
      strict_admin_approval: false,
      allow_user_byok: true,
      updated_at_iso: '2026-12-01T08:00:00Z',
    });
    vi.spyOn(analyticsApi, 'fetchAllowlistProfiles').mockResolvedValue([cleanProfile]);
    vi.spyOn(analyticsApi, 'fetchVaultSummary').mockResolvedValue({
      tenant_id: 'tenant_a',
      credential_count: 1,
      credentials: [
        {
          credential_id: 'cred_clean_1',
          display_name: '企业门户账号',
          profile_id: 'site_demo',
          authorization_id: 'AUTH-SITE-DEMO',
          login_url_pattern: '/login',
          allowed_roles: ['ADMIN', 'USER'],
          authorization_status: 'ACTIVE',
          valid_from: '2026-01-01T00:00:00Z',
          valid_until: '2099-01-01T00:00:00Z',
        },
      ],
      allowlist_profiles: [cleanProfile],
      read_only: true,
    });
    vi.spyOn(analyticsApi, 'fetchAuditTimeline').mockResolvedValue({
      items: [],
      total_in_chain: 0,
      returned: 0,
      has_more: false,
      chain_valid: true,
      broken_reason: '',
    });
    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue({
      default_env: 'demo',
      offpeak_window_utc: '18:00-00:00',
      offpeak_active: false,
      strict_inner_model_only: false,
      platform_models: [],
      tenant_custom_models: [],
      default_tier: 'balanced',
      tier_defaults: [],
    });
    vi.spyOn(batchModelsApi, 'fetchTenantModelConfig').mockResolvedValue({
      stored: {
        tenant_id: 'tenant_a',
        configured: true,
        enabled: true,
        preferred_channel_env: 'demo',
        text_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
        vision_model: null,
        model_source: 'BYOK',
        require_byok_vision: false,
        custom_base_url: 'https://example.invalid/v1',
        has_custom_api_key: true,
        api_key_masked: 'sk-****1234',
        default_tier: 'balanced',
        default_max_steps: 25,
        default_max_vision_calls: 6,
        default_max_total_tokens: 300000,
        default_max_cost_rmb: '1.5000',
        tenant_price_in_per_1k: null,
        tenant_price_out_per_1k: null,
        updated_at_iso: '2026-12-01T08:00:00Z',
        updated_by: 'admin_w18',
      },
      effective: {
        channel_env: 'demo',
        text_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
        vision_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
        model_source: 'BYOK',
        custom_base_url: 'https://example.invalid/v1',
        require_byok_vision: false,
        vision_route_source: 'CATALOG',
        vision_fallback_channel: 'demo/vision',
        vision_fallback_endpoint_host: 'example.invalid',
        byok_vision_ready: false,
        default_tier: 'balanced',
        default_max_steps: 25,
        default_max_vision_calls: 6,
        default_max_total_tokens: 300000,
        default_max_cost_rmb: '1.5000',
        strict_inner_model_only: false,
        field_sources: { text_model: 'TENANT_CUSTOM' },
      },
      source: 'TENANT_CUSTOM',
    });
    vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfigs').mockResolvedValue({
      tenant_id: 'tenant_a',
      allow_user_byok: true,
      items: [],
      total: 0,
      limit: 20,
      offset: 0,
    });
    vi.spyOn(analyticsApi, 'fetchTrafficLogs').mockResolvedValue({
      total: 1,
      items: [
        {
          log_id: 'tlog_w18_1',
          tenant_id: 'tenant_a',
          user_id: 'op_w18',
          actor_role: 'USER',
          method: 'GET',
          path: '/api/v1/tasks',
          query_redacted: '',
          status_code: 200,
          latency_ms: 12,
          client_ip: '127.0.0.1',
          request_bytes: 0,
          response_bytes: 256,
          created_at_iso: '2026-12-01T08:00:00Z',
        },
      ],
      summary: {
        total_requests: 1,
        error_requests: 0,
        avg_latency_ms: 12.0,
        total_response_bytes: 256,
      },
    });

    vi.spyOn(auth.client, 'getTenantBranding').mockResolvedValue({
      tenant_id: 'tenant_a',
      brand_title: '',
      brand_subtitle: '',
      brand_logo_data_url: null,
      brand_theme: 'light',
      updated_at_iso: '',
    });
    vi.spyOn(auth.client, 'listNotifications').mockResolvedValue({
      unread_count: 1,
      total: 1,
      items: [
        {
          notification_id: 'ntf_w18_1',
          tenant_id: 'tenant_a',
          user_id: 'op_w18',
          category: 'system',
          title: '操作模板更新提案待审核',
          content: '系统已生成新版本建议，请审核后发布。',
          related_type: 'script',
          related_id: 'tpl_1',
          is_read: false,
          read_at_iso: null,
          created_at_iso: '2026-12-01T08:00:00Z',
        },
      ],
    });
    vi.spyOn(auth.client, 'listTenantDictionaries').mockResolvedValue([]);
    const notifStore = useNotificationStore();
    notifStore.drawerOpen = true;
    await notifStore.fetchNotifications();

    const wraps = [
      mount(TopNavShell, { global: { plugins: [router] } }),
      mount(NotificationDrawer, { global: { plugins: [router] } }),
      mount(BrandingSettingsPanel),
      mount(DictionaryManagementPanel),
      mount(ChangePasswordModal),
      mount(TaskSubmitPanel),
      mount(ExecutionTimeline),
      mount(L3ApprovalPanel),
      mount(AllowlistManagementPanel),
      mount(AuditTimelinePanel),
      mount(TrafficLogPanel),
      mount(VaultSummaryPanel),
      mount(ModelConfigView, { global: { plugins: [router] } }),
    ];
    await flushPromises();

    for (const w of wraps) {
      const text = w.text();
      expect(text, `组件主文案不应包含工程术语禁用词: ${text}`).not.toMatch(BANNED_TERM_RE);
      w.unmount();
    }
  });
});
