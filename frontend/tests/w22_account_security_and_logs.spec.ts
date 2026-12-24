import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import ChangePasswordModal from '../src/components/ChangePasswordModal.vue';
import TopNavShell from '../src/components/TopNavShell.vue';
import TrafficLogPanel from '../src/components/TrafficLogPanel.vue';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import AdminUsersView from '../src/views/AdminUsersView.vue';
import ComplianceView from '../src/views/ComplianceView.vue';
import LoginView from '../src/views/LoginView.vue';

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('W22 · 登录安全防护、自助改密、策略配置与接口流量日志', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('LoginView 在开启验证码与协议时按序拉取图形验证码、弹窗协议并透传提交字段', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.url;
      if (url === '/api/v1/auth/login-options') {
        return jsonResponse({
          demo_login_enabled: false,
          tenant_id: 'tenant_a',
          accounts: [],
          captcha_required: true,
          agreement_required: true,
          agreement_version: 'v1.0',
        });
      }
      if (url === '/api/v1/auth/captcha') {
        return jsonResponse({
          captcha_id: 'cap_w22_1',
          image_base64: 'iVBORw0KGgo=',
          expires_in_sec: 180,
        });
      }
      if (url === '/api/v1/auth/login') {
        return jsonResponse({
          access_token: 'jwt_w22_ok',
          token_type: 'bearer',
          expires_at_iso: '2099-01-01T00:00:00Z',
          user: {
            user_id: 'u_op1',
            username: 'op1',
            tenant_id: 'tenant_a',
            role: 'USER',
            display_name: '操作员1',
            active: true,
          },
        });
      }
      return jsonResponse({ detail: `unexpected ${url}` }, 404);
    });

    await router.push('/login');
    await router.isReady();
    const wrap = mount(LoginView, { global: { plugins: [router] } });
    await flushPromises();

    // onMounted 必须保持无参调用 /api/v1/auth/login-options
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/auth/login-options', expect.any(Object));
    expect(wrap.find('[data-testid="login-captcha-block"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="login-agreement-row"]').exists()).toBe(true);

    // 未勾选协议时阻止提交
    await wrap.find('[data-testid="login-password-input"]').setValue('Pass_12345!');
    await wrap.find('[data-testid="captcha-code-input"]').setValue('AB12');
    await wrap.find('form').trigger('submit.prevent');
    await flushPromises();
    expect(wrap.find('[data-testid="login-error-box"]').text()).toContain('用户服务协议');

    // 打开协议弹窗点击同意后勾选生效并可正常提交
    await wrap.find('[data-testid="open-service-agreement-btn"]').trigger('click');
    expect(wrap.find('[data-testid="agreement-modal"]').exists()).toBe(true);
    await wrap.find('[data-testid="accept-agreement-modal-btn"]').trigger('click');
    expect(wrap.find('[data-testid="agreement-modal"]').exists()).toBe(false);

    await wrap.find('form').trigger('submit.prevent');
    await flushPromises();

    const loginCall = fetchMock.mock.calls.find(([u]) => u === '/api/v1/auth/login');
    expect(loginCall).toBeDefined();
    const sentBody = JSON.parse(String((loginCall?.[1] as RequestInit)?.body ?? '{}'));
    expect(sentBody).toMatchObject({
      tenant_id: 'tenant_a',
      username: 'admin1',
      captcha_id: 'cap_w22_1',
      captcha_code: 'AB12',
      agreement_accepted: true,
    });
  });

  it('TopNavShell 与 ChangePasswordModal 支持原密码错误 401 不掉登录态并完成自助改密', async () => {
    const auth = useAuthStore();
    auth.token = 'jwt_keep_session';
    auth.user = {
      user_id: 'usr_w22',
      username: 'op1',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '操作员1',
      active: true,
    };

    vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue({
      tenant_id: 'tenant_a',
      name: '租户A',
      dual_review_enabled: false,
      dual_review_amount_threshold_yuan: null,
      strict_admin_approval: false,
      allow_user_byok: true,
      password_min_length: 10,
      password_require_upper: true,
      password_require_lower: true,
      password_require_digit: true,
      password_require_special: true,
      updated_at_iso: '2026-12-01T00:00:00Z',
    });

    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.url;
      if (url === '/api/v1/auth/change-password') {
        return jsonResponse({ error_code: 'INVALID_CURRENT_PASSWORD', detail: '当前密码不正确' }, 401);
      }
      return jsonResponse({});
    });

    await router.push('/cockpit');
    await router.isReady();
    const navWrap = mount(TopNavShell, { global: { plugins: [router] } });
    await navWrap.find('[data-testid="open-change-password-btn"]').trigger('click');
    await flushPromises();

    expect(navWrap.find('[data-testid="change-password-policy-hint"]').text()).toContain('长度至少 10 位');
    await navWrap.find('[data-testid="change-pw-current"]').setValue('WrongOld_123!');
    await navWrap.find('[data-testid="change-pw-new"]').setValue('NewStrong_123!');
    await navWrap.find('[data-testid="change-pw-confirm"]').setValue('NewStrong_123!');
    await navWrap.find('form').trigger('submit.prevent');
    await flushPromises();

    // 401 原密码错误绝不清除当前会话
    expect(auth.token).toBe('jwt_keep_session');
    expect(navWrap.find('[data-testid="change-pw-error"]').text()).toContain('当前密码不正确');

    fetchMock.mockRestore();
    const okWrap = mount(ChangePasswordModal);
    await flushPromises();
    const okSpy = vi.spyOn(auth, 'changePassword').mockResolvedValue({
      status: 'ok',
      user_id: 'usr_w22',
      username: 'op1',
    });
    await okWrap.find('[data-testid="change-pw-current"]').setValue('OldStrong_123!');
    await okWrap.find('[data-testid="change-pw-new"]').setValue('NewStrong_999!');
    await okWrap.find('[data-testid="change-pw-confirm"]').setValue('NewStrong_999!');
    await okWrap.find('form').trigger('submit.prevent');
    await flushPromises();

    expect(okSpy).toHaveBeenCalledWith({
      current_password: 'OldStrong_123!',
      new_password: 'NewStrong_999!',
    });
    expect(okWrap.find('[data-testid="change-pw-success"]').exists()).toBe(true);
  });

  it('AdminUsersView 支持配置登录验证码、协议与密码复杂度策略', async () => {
    const auth = useAuthStore();
    auth.token = 'jwt_adm_w22';
    auth.user = {
      user_id: 'adm_w22',
      username: 'admin1',
      tenant_id: 'tenant_a',
      role: 'ADMIN',
      display_name: '管理员',
      active: true,
    };

    vi.spyOn(auth.client, 'listTenantUsers').mockResolvedValue([auth.user]);
    vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue({
      tenant_id: 'tenant_a',
      name: '租户A',
      dual_review_enabled: false,
      dual_review_amount_threshold_yuan: null,
      strict_admin_approval: false,
      allow_user_byok: true,
      login_captcha_required: false,
      login_agreement_required: false,
      password_min_length: 8,
      password_require_upper: false,
      password_require_lower: false,
      password_require_digit: false,
      password_require_special: false,
      updated_at_iso: '2026-12-01T00:00:00Z',
    });
    const updSpy = vi.spyOn(auth.client, 'updateTenantPolicy').mockResolvedValue({
      tenant_id: 'tenant_a',
      name: '租户A',
      dual_review_enabled: false,
      dual_review_amount_threshold_yuan: null,
      strict_admin_approval: false,
      allow_user_byok: true,
      login_captcha_required: true,
      login_agreement_required: true,
      password_min_length: 12,
      password_require_upper: true,
      password_require_lower: true,
      password_require_digit: true,
      password_require_special: true,
      updated_at_iso: '2026-12-02T00:00:00Z',
    });

    await router.push('/admin/users');
    await router.isReady();
    const wrap = mount(AdminUsersView, { global: { plugins: [router] } });
    await flushPromises();

    await wrap.find('[data-testid="policy-login-captcha"]').setValue(true);
    await wrap.find('[data-testid="policy-login-agreement"]').setValue(true);
    await wrap.find('[data-testid="policy-password-min-length"]').setValue('12');
    await wrap.find('[data-testid="policy-pw-upper"]').setValue(true);
    await wrap.find('[data-testid="policy-pw-lower"]').setValue(true);
    await wrap.find('[data-testid="policy-pw-digit"]').setValue(true);
    await wrap.find('[data-testid="policy-pw-special"]').setValue(true);
    await wrap.find('[data-testid="save-security-policy-btn"]').trigger('click');
    await flushPromises();

    expect(updSpy).toHaveBeenCalledWith({
      login_captcha_required: true,
      login_agreement_required: true,
      password_min_length: 12,
      password_require_upper: true,
      password_require_lower: true,
      password_require_digit: true,
      password_require_special: true,
    });
    expect(wrap.find('[data-testid="admin-success-box"]').text()).toContain('登录安全与密码复杂度策略已更新');
  });

  it('ComplianceView 仅对 ADMIN 展示接口流量日志子页签，AuditTimelinePanel 包含 5 个新权限事件选项', async () => {
    const auth = useAuthStore();
    vi.spyOn(analyticsApi, 'fetchAllowlistProfiles').mockResolvedValue([]);
    vi.spyOn(analyticsApi, 'fetchVaultSummary').mockResolvedValue({
      tenant_id: 'tenant_a',
      total_count: 0,
      credentials: [],
    });
    vi.spyOn(analyticsApi, 'fetchAuditTimeline').mockResolvedValue({
      from: null,
      to: null,
      timezone: 'UTC',
      next_before_seq: null,
      chain_verification: { valid: true },
      entries: [],
    });
    const trafficSpy = vi.spyOn(analyticsApi, 'fetchTrafficLogs').mockResolvedValue({
      total: 1,
      items: [
        {
          log_id: 'tlog_1',
          tenant_id: 'tenant_a',
          user_id: 'adm_1',
          actor_role: 'ADMIN',
          method: 'POST',
          path: '/api/v1/tenant/policy',
          query_redacted: 'token=***',
          status_code: 200,
          latency_ms: 18,
          client_ip: '203.0.113.8',
          request_bytes: 128,
          response_bytes: 512,
          created_at_iso: '2026-12-02T06:00:00Z',
        },
      ],
      summary: {
        total_requests: 1,
        error_requests: 0,
        avg_latency_ms: 18.0,
        total_response_bytes: 512,
      },
    });

    await router.push('/compliance');
    await router.isReady();

    // USER 不可见接口流量日志子页签
    auth.token = 'jwt_user';
    auth.user = {
      user_id: 'u_1',
      username: 'op1',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '操作员',
      active: true,
    };
    const userWrap = mount(ComplianceView, { global: { plugins: [router] } });
    await flushPromises();
    expect(userWrap.find('[data-testid="compliance-tab-traffic"]').exists()).toBe(false);
    expect(userWrap.find('[data-testid="compliance-mode-badge"]').text()).toContain('只读');
    userWrap.unmount();

    // ADMIN 可见并可切换至接口流量日志，且审计下拉含 5 个权限事件
    auth.token = 'jwt_admin';
    auth.user = {
      user_id: 'adm_1',
      username: 'admin1',
      tenant_id: 'tenant_a',
      role: 'ADMIN',
      display_name: '管理员',
      active: true,
    };
    const admWrap = mount(ComplianceView, { global: { plugins: [router] } });
    await flushPromises();
    const kindOptions = admWrap.findAll('[data-testid="audit-kind-filter"] option').map((o) => o.element.value);
    for (const ev of [
      'USER_CREATED',
      'USER_UPDATED',
      'USER_PASSWORD_RESET',
      'USER_PASSWORD_CHANGED',
      'TENANT_POLICY_UPDATED',
    ]) {
      expect(kindOptions).toContain(ev);
    }

    await admWrap.find('[data-testid="compliance-tab-traffic"]').trigger('click');
    await flushPromises();
    expect(trafficSpy).toHaveBeenCalled();
    expect(admWrap.findComponent(TrafficLogPanel).exists()).toBe(true);
    expect(admWrap.find('[data-testid="traffic-summary-total"]').text()).toBe('1');
    expect(admWrap.find('[data-testid="traffic-log-table"]').text()).toContain('/api/v1/tenant/policy');
    expect(admWrap.find('[data-testid="traffic-log-table"]').text()).toContain('token=***');
  });
});
