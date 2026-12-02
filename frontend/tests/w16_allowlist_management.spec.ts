import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type { AllowlistProfile, RoleKind } from '../src/types/api';
import AllowlistManagementPanel from '../src/components/AllowlistManagementPanel.vue';
import ComplianceView from '../src/views/ComplianceView.vue';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import VaultSummaryPanel from '../src/components/VaultSummaryPanel.vue';

function ephemeralPassword(): string {
  return [Math.random().toString(36).slice(2), Date.now().toString(36)].join('-');
}

function seedAuth(role: RoleKind) {
  const auth = useAuthStore();
  auth.token = `jwt_${role.toLowerCase()}_w16`;
  auth.user = {
    user_id: `u_${role.toLowerCase()}`,
    username: role.toLowerCase(),
    tenant_id: 'tenant_a',
    role,
    display_name: role,
    active: true,
  };
}

const builtinProfile: AllowlistProfile = {
  profile_id: 'builtin_range',
  name: '内置靶场',
  track: 'automated_range',
  enabled: true,
  authorization_id: 'AUTH-RANGE',
  valid_until: '2099-01-01T00:00:00+00:00',
  path_prefixes: ['/'],
  source: 'builtin',
  editable: false,
  tenant_id: null,
  allowed_hosts: [{ pattern: '127.0.0.1', ports: [], allow_any_port: true, schemes: ['http'] }],
  auth_redirect_hosts: [{ pattern: '127.0.0.1', ports: [], allow_any_port: true, schemes: ['http'] }],
};

const tenantProfile: AllowlistProfile = {
  profile_id: 'demo_lan',
  name: '局域网演示',
  track: 'live_demo',
  enabled: true,
  authorization_id: 'AUTH-DEMO_LAN',
  valid_until: '2099-01-01T00:00:00+00:00',
  path_prefixes: ['/'],
  source: 'tenant',
  editable: true,
  tenant_id: 'tenant_a',
  allowed_hosts: [{ pattern: '192.168.0.110', ports: [8000], allow_any_port: false, schemes: ['http'] }],
  auth_redirect_hosts: [{ pattern: '192.168.0.110', ports: [8000], allow_any_port: false, schemes: ['http'] }],
};

function mockComplianceReads(profiles: AllowlistProfile[]) {
  vi.spyOn(analyticsApi, 'fetchVaultSummary').mockResolvedValue({
    tenant_id: 'tenant_a',
    total_count: 0,
    credentials: [],
  });
  vi.spyOn(analyticsApi, 'fetchAllowlistProfiles').mockResolvedValue(profiles);
  vi.spyOn(analyticsApi, 'fetchAuditTimeline').mockResolvedValue({
    from: null,
    to: null,
    timezone: 'UTC',
    next_before_seq: null,
    chain_verification: { valid: true },
    entries: [],
  });
}

describe('W16 allowlist tenant management · ADMIN panel, enabled filtering, preset-free contract', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('ADMIN sees management panel and the badge still contains 只读; Vault panel hides its duplicate allowlist table', async () => {
    seedAuth('ADMIN');
    mockComplianceReads([builtinProfile, tenantProfile]);
    await router.push('/compliance');
    const wrap = mount(ComplianceView, { global: { plugins: [router] } });
    await flushPromises();

    expect(wrap.find('[data-testid="allowlist-management-panel"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="compliance-mode-badge"]').text()).toContain('只读');
    expect(wrap.find('[data-testid="allowlist-builtin-table"]').text()).toContain('builtin_range');
    expect(wrap.find('[data-testid="allowlist-tenant-table"]').text()).toContain('demo_lan');
    expect(wrap.find('[data-testid="vault-summary-panel"] [data-testid="allowlist-profiles-table"]').exists()).toBe(false);
    expect(wrap.find('option[value="ALLOWLIST_PROFILE_ENABLED"]').exists()).toBe(true);
    expect(wrap.text()).toContain('启用允许访问的网站');
    wrap.unmount();

    // ADMIN 模式下 Vault 摘要只请求摘要，不再重复请求白名单
    const profilesFetch = vi.mocked(analyticsApi.fetchAllowlistProfiles);
    profilesFetch.mockClear();
    const vaultWrap = mount(VaultSummaryPanel, { props: { showAllowlist: false } });
    await flushPromises();
    expect(profilesFetch).not.toHaveBeenCalled();
    vaultWrap.unmount();
  });

  it('USER sees no management panel and keeps the read-only Vault allowlist table', async () => {
    seedAuth('USER');
    mockComplianceReads([builtinProfile]);
    await router.push('/compliance');
    const wrap = mount(ComplianceView, { global: { plugins: [router] } });
    await flushPromises();

    expect(wrap.find('[data-testid="allowlist-management-panel"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="vault-summary-panel"] [data-testid="allowlist-profiles-table"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="compliance-mode-badge"]').text()).toContain('只读');
    wrap.unmount();
  });

  it('creates a tenant template with full host rules and re-auth password, and checks a URL', async () => {
    seedAuth('ADMIN');
    const fetchSpy = vi.spyOn(analyticsApi, 'fetchAllowlistProfiles').mockResolvedValue([builtinProfile, tenantProfile]);
    const createSpy = vi.spyOn(analyticsApi, 'createTenantAllowlistProfile').mockResolvedValue(tenantProfile);
    const checkSpy = vi.spyOn(analyticsApi, 'checkAllowlistUrl').mockResolvedValue({
      allowed: true,
      profile_id: 'demo_lan',
      matched_scope: 'primary',
      reason: 'matched',
    });
    const wrap = mount(AllowlistManagementPanel);
    await flushPromises();
    const reauthPassword = ephemeralPassword();

    await wrap.find('[data-testid="allowlist-profile-id-input"]').setValue('demo_lan2');
    await wrap.find('[data-testid="allowlist-name-input"]').setValue('局域网演示 2');
    await wrap.find('[data-testid="allowlist-current-password-input"]').setValue(reauthPassword);
    await wrap.find('[data-testid="allowlist-host-pattern-0"]').setValue('192.168.0.110');
    await wrap.find('[data-testid="allowlist-host-ports-0"]').setValue('8000');
    await wrap.find('[data-testid="allowlist-save-btn"]').trigger('click');
    await flushPromises();

    expect(createSpy).toHaveBeenCalledTimes(1);
    const payload = createSpy.mock.calls[0][0];
    expect(payload.profile_id).toBe('demo_lan2');
    expect(payload.current_password).toBe(reauthPassword);
    expect(payload.allowed_hosts[0].pattern).toBe('192.168.0.110');
    expect(payload.allowed_hosts[0].ports).toEqual([8000]);
    expect(payload.auth_redirect_hosts).toEqual([]);
    expect(payload.path_prefixes).toEqual(['/']);

    await wrap.find('[data-testid="allowlist-test-url-input"]').setValue('http://192.168.0.110:8000/login');
    await wrap.find('[data-testid="allowlist-test-btn"]').trigger('click');
    await flushPromises();
    expect(checkSpy).toHaveBeenCalledWith('builtin_range', 'http://192.168.0.110:8000/login');
    expect(wrap.find('[data-testid="allowlist-test-result"]').text()).toContain('允许访问');
    expect(wrap.find('[data-testid="allowlist-test-result"]').attributes('title')).toContain('allowed=true');
    expect(fetchSpy).toHaveBeenCalled();
    wrap.unmount();
  });

  it('TaskSubmitPanel filters disabled tenant templates out of the task dropdown', async () => {
    seedAuth('USER');
    const cockpit = useCockpitStore();
    cockpit.allowlistProfiles = [builtinProfile, { ...tenantProfile, enabled: false }];
    const wrap = mount(TaskSubmitPanel);
    await flushPromises();

    const options = wrap.findAll('[data-testid="profile-select"] option');
    const values = options.map((o) => o.attributes('value'));
    expect(values).toContain('builtin_range');
    expect(values).not.toContain('demo_lan');
    wrap.unmount();
  });

  it('disables a tenant template with re-auth password and keeps it visible in management table', async () => {
    seedAuth('ADMIN');
    vi.spyOn(analyticsApi, 'fetchAllowlistProfiles').mockResolvedValue([builtinProfile, tenantProfile]);
    const disableSpy = vi.spyOn(analyticsApi, 'disableTenantAllowlistProfile').mockResolvedValue({
      ...tenantProfile,
      enabled: false,
    });
    const wrap = mount(AllowlistManagementPanel);
    await flushPromises();
    const reauthPassword = ephemeralPassword();

    await wrap.find('[data-testid="allowlist-disable-demo_lan"]').trigger('click');
    expect(wrap.find('[data-testid="allowlist-disable-confirm-box"]').text()).toContain('仅影响新会话');
    await wrap.find('[data-testid="allowlist-disable-password"]').setValue(reauthPassword);
    await wrap.find('[data-testid="allowlist-disable-confirm-btn"]').trigger('click');
    await flushPromises();

    expect(disableSpy).toHaveBeenCalledWith('demo_lan', reauthPassword);
    expect(wrap.find('[data-testid="allowlist-success-box"]').text()).toContain('仅影响新会话');
    wrap.unmount();
  });

  it('enables a disabled tenant template with the shared re-auth modal', async () => {
    seedAuth('ADMIN');
    vi.spyOn(analyticsApi, 'fetchAllowlistProfiles').mockResolvedValue([
      builtinProfile,
      { ...tenantProfile, enabled: false },
    ]);
    const enableSpy = vi.spyOn(analyticsApi, 'enableTenantAllowlistProfile').mockResolvedValue({
      ...tenantProfile,
      enabled: true,
    });
    const wrap = mount(AllowlistManagementPanel);
    await flushPromises();
    const reauthPassword = ephemeralPassword();

    await wrap.find('[data-testid="allowlist-enable-demo_lan"]').trigger('click');
    const confirmBox = wrap.find('[data-testid="allowlist-enable-confirm-box"]');
    expect(confirmBox.exists()).toBe(true);
    expect(confirmBox.text()).toContain('启用');
    expect(confirmBox.text()).toContain('仅影响新会话');
    await wrap.find('[data-testid="allowlist-enable-password"]').setValue(reauthPassword);
    await wrap.find('[data-testid="allowlist-enable-confirm-btn"]').trigger('click');
    await flushPromises();

    expect(enableSpy).toHaveBeenCalledWith('demo_lan', reauthPassword);
    expect(wrap.find('[data-testid="allowlist-success-box"]').text()).toContain('已启用');
    wrap.unmount();
  });
});
