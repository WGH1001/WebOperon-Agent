import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import type { AllowlistProfile, RoleKind } from '../src/types/api';
import AllowlistManagementPanel from '../src/components/AllowlistManagementPanel.vue';
import ComplianceView from '../src/views/ComplianceView.vue';
import { parseTargetUrlToAllowlistRule, suggestStartUrlFromProfile } from '../src/utils/formatters';

function ephemeralPw(prefix = 'W19'): string {
  return `${prefix}-${Math.random().toString(36).slice(2)}-${Date.now().toString(36)}`;
}

function seedAuth(role: RoleKind): AuthStoreReturn {
  const auth = useAuthStore();
  auth.token = `jwt_${role.toLowerCase()}_w19`;
  auth.user = {
    user_id: `u_${role.toLowerCase()}`,
    username: role.toLowerCase(),
    tenant_id: 'tenant_a',
    role,
    display_name: role,
    active: true,
  };
  return auth;
}
type AuthStoreReturn = ReturnType<typeof useAuthStore>;

const profileWithDefaultUrl: AllowlistProfile = {
  profile_id: 'bidguard_lan',
  name: '标书业务系统',
  track: 'live_demo',
  enabled: true,
  authorization_id: 'AUTH-BID-001',
  valid_until: '2099-01-01T00:00:00+00:00',
  path_prefixes: ['/'],
  default_start_url: 'http://192.168.0.110:8000/login',
  source: 'tenant',
  editable: true,
  tenant_id: 'tenant_a',
  allowed_hosts: [{ pattern: '192.168.0.110', ports: [8000], allow_any_port: false, schemes: ['http'] }],
  auth_redirect_hosts: [],
};

const profileFallbackOnly: AllowlistProfile = {
  ...profileWithDefaultUrl,
  profile_id: 'fallback_only',
  default_start_url: '',
};

describe('W19 · default_start_url and ADMIN write-only vault UI', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('suggestStartUrlFromProfile prefers configured default_start_url over allowed_hosts[0]', () => {
    expect(suggestStartUrlFromProfile(profileWithDefaultUrl)).toBe('http://192.168.0.110:8000/login');
    expect(suggestStartUrlFromProfile(profileFallbackOnly)).toBe('http://192.168.0.110:8000/');
    const parsed = parseTargetUrlToAllowlistRule('http://192.168.0.110:8000/portal/home');
    expect(parsed.normalizedUrl).toBe('http://192.168.0.110:8000/portal/home');
  });

  it('AllowlistManagementPanel quick URL parser fills default_start_url and sends it on save', async () => {
    seedAuth('ADMIN');
    vi.spyOn(analyticsApi, 'fetchAllowlistProfiles').mockResolvedValue([profileWithDefaultUrl]);
    const createSpy = vi
      .spyOn(analyticsApi, 'createTenantAllowlistProfile')
      .mockResolvedValue(profileWithDefaultUrl);

    const wrap = mount(AllowlistManagementPanel);
    await flushPromises();

    const adminPw = ephemeralPw('Adm');
    await wrap.find('[data-testid="allowlist-quick-url-input"]').setValue('http://192.168.0.110:8000/login');
    await wrap.find('[data-testid="allowlist-quick-parse-btn"]').trigger('click');
    await flushPromises();

    const input = wrap.find('[data-testid="allowlist-default-start-url-input"]').element as HTMLInputElement;
    expect(input.value).toBe('http://192.168.0.110:8000/login');

    await wrap.find('[data-testid="allowlist-current-password-input"]').setValue(adminPw);
    await wrap.find('[data-testid="allowlist-save-btn"]').trigger('click');
    await flushPromises();

    expect(createSpy).toHaveBeenCalledTimes(1);
    expect(createSpy.mock.calls[0][0].default_start_url).toBe('http://192.168.0.110:8000/login');
    wrap.unmount();
  });

  it('ADMIN sees write-only vault management panel, clears secrets, keeps session on 401; USER sees read-only summary', async () => {
    const auth = seedAuth('ADMIN');
    vi.spyOn(analyticsApi, 'fetchAllowlistProfiles').mockResolvedValue([profileWithDefaultUrl]);
    vi.spyOn(analyticsApi, 'fetchVaultSummary').mockResolvedValue({
      tenant_id: 'tenant_a',
      total_count: 1,
      credentials: [
        {
          credential_id: 'cred_existing',
          display_name: '已有账号',
          allowlist_profile_id: 'bidguard_lan',
          authorization_id: 'AUTH-BID-001',
          login_url_pattern: '/login',
          allowed_roles: ['USER', 'ADMIN'],
          authorization_status: 'ACTIVE',
        },
      ],
    });
    const createCredSpy = vi.spyOn(analyticsApi, 'createTenantVaultCredential').mockResolvedValue({
      credential_id: 'cred_new_one',
      tenant_id: 'tenant_a',
      display_name: '新建账号',
      allowlist_profile_id: 'bidguard_lan',
      authorization_id: 'AUTH-BID-001',
      login_url_pattern: '/login',
      allowed_roles: ['USER', 'ADMIN'],
      field_names: ['username', 'password'],
      placeholders: { username: '{{vault.cred_new_one.username}}', password: '{{vault.cred_new_one.password}}' },
      created_at: '2026-12-02T00:00:00+00:00',
      updated_at: '2026-12-02T00:00:00+00:00',
    });
    const rotateSpy = vi.spyOn(analyticsApi, 'rotateTenantVaultCredential').mockResolvedValue({
      credential_id: 'cred_existing',
      tenant_id: 'tenant_a',
      display_name: '已有账号',
      allowlist_profile_id: 'bidguard_lan',
      authorization_id: 'AUTH-BID-001',
      login_url_pattern: '/login',
      allowed_roles: ['USER', 'ADMIN'],
      field_names: ['username', 'password'],
      placeholders: { username: '{{vault.cred_existing.username}}', password: '{{vault.cred_existing.password}}' },
      created_at: '2026-12-02T00:00:00+00:00',
      updated_at: '2026-12-02T00:00:00+00:00',
    });
    const revokeSpy = vi
      .spyOn(analyticsApi, 'revokeTenantVaultCredential')
      .mockResolvedValue({ credential_id: 'cred_existing', revoked: true });

    await router.push('/compliance');
    const wrap = mount(ComplianceView, { global: { plugins: [router] } });
    await flushPromises();

    await wrap.find('[data-testid="compliance-tab-vault"]').trigger('click');
    await flushPromises();

    expect(wrap.find('[data-testid="vault-management-panel"]').exists()).toBe(true);
    expect(wrap.find('option[value="VAULT_CREDENTIAL_CREATED"]').exists()).toBe(true);

    // Create credential -> clears password inputs and shows zero plaintext
    const targetUser = ephemeralPw('User');
    const targetPass = ephemeralPw('Pass');
    const adminPass = ephemeralPw('Adm');
    await wrap.find('[data-testid="vault-toggle-create-btn"]').trigger('click');
    await wrap.find('[data-testid="vault-create-id-input"]').setValue('cred_new_one');
    await wrap.find('[data-testid="vault-create-name-input"]').setValue('新建账号');
    await wrap.find('[data-testid="vault-create-username-input"]').setValue(targetUser);
    await wrap.find('[data-testid="vault-create-password-input"]').setValue(targetPass);
    await wrap.find('[data-testid="vault-create-current-password-input"]').setValue(adminPass);
    await wrap.find('[data-testid="vault-create-submit-btn"]').trigger('click');
    await flushPromises();

    expect(createCredSpy).toHaveBeenCalledTimes(1);
    expect(wrap.text()).not.toContain(targetPass);
    expect(wrap.text()).not.toContain(targetUser);
    expect((wrap.find('[data-testid="vault-create-password-input"]').element as HTMLInputElement).value).toBe('');
    expect(auth.token).toBe('jwt_admin_w19');

    // Rotate credential
    const rotatedPass = ephemeralPw('Rot');
    await wrap.find('[data-testid="vault-rotate-btn-cred_existing"]').trigger('click');
    await wrap.find('[data-testid="vault-rotate-password-input"]').setValue(rotatedPass);
    await wrap.find('[data-testid="vault-rotate-current-password-input"]').setValue(adminPass);
    await wrap.find('[data-testid="vault-rotate-confirm-btn"]').trigger('click');
    await flushPromises();
    expect(rotateSpy).toHaveBeenCalledTimes(1);
    expect(wrap.text()).not.toContain(rotatedPass);

    // Revoke credential
    await wrap.find('[data-testid="vault-revoke-btn-cred_existing"]').trigger('click');
    await wrap.find('[data-testid="vault-revoke-password-input"]').setValue(adminPass);
    await wrap.find('[data-testid="vault-revoke-confirm-btn"]').trigger('click');
    await flushPromises();
    expect(revokeSpy).toHaveBeenCalledWith('cred_existing', adminPass);
    wrap.unmount();

    // USER does not see management panel
    seedAuth('USER');
    const userWrap = mount(ComplianceView, { global: { plugins: [router] } });
    await flushPromises();
    expect(userWrap.find('[data-testid="vault-management-panel"]').exists()).toBe(false);
    expect(userWrap.find('[data-testid="vault-summary-panel"]').exists()).toBe(true);
    userWrap.unmount();
  });

  it('401 re-auth failure on /api/v1/tenant/vault/* preserves active admin session', async () => {
    const auth = seedAuth('ADMIN');
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ detail: '当前登录口令再验证失败' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    await expect(
      analyticsApi.revokeTenantVaultCredential('cred_x', ephemeralPw('Wrong')),
    ).rejects.toThrow('当前登录口令再验证失败');

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(auth.token).toBe('jwt_admin_w19');
  });
});
