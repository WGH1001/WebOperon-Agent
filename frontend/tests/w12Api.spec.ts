import { createPinia, setActivePinia } from 'pinia';
import { mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import TopNavShell from '../src/components/TopNavShell.vue';
import {
  decimalCostToTenThousandths,
  fetchAnalyticsSummary,
  fetchAuditTimeline,
  fetchVaultSummary,
  formatIntegerPercent,
  formatRmb,
} from '../src/api/analytics';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import type { RoleKind } from '../src/types/api';

function seedAuth(role: RoleKind) {
  const auth = useAuthStore();
  auth.token = 'jwt_w12_test';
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

describe('W12 API helpers, Decimal safety, 7-tab nav visibility (6 business + admin) & router RBAC', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('formats Decimal strings and computes BigInt ten-thousandths without float drift', () => {
    expect(formatRmb('0.1000')).toBe('¥0.1000');
    expect(formatRmb('')).toBe('¥0.0000');
    expect(decimalCostToTenThousandths('0.0001')).toBe(1n);
    expect(decimalCostToTenThousandths('0.1000')).toBe(1000n);
    expect(decimalCostToTenThousandths('12345.6789')).toBe(123456789n);
    expect(formatIntegerPercent(8, 10)).toBe('80.0%');
    expect(formatIntegerPercent(0, 0)).toBe('0.0%');
  });

  it('sends Bearer authorization on analytics/audit/vault GET requests and clears session on 401', async () => {
    const auth = seedAuth('USER');
    const fetchMock = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify({ total_tasks: 1, total_cost_rmb: '0.0001' }), { status: 200 }),
    );
    vi.stubGlobal('fetch', fetchMock);

    const res = await fetchAnalyticsSummary({
      from: '2026-11-20T00:00:00+00:00',
      to: '2026-11-21T00:00:00+00:00',
    });
    expect(res.total_cost_rmb).toBe('0.0001');
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('/api/v1/analytics/summary');
    expect((init.headers as Headers).get('Authorization')).toBe('Bearer jwt_w12_test');

    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ detail: 'expired' }), { status: 401 }));
    await expect(fetchVaultSummary()).rejects.toThrow('expired');
    expect(auth.isAuthenticated).toBe(false);

    seedAuth('USER');
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ entries: [], chain_verification: { valid: true } }), { status: 200 }),
    );
    const tl = await fetchAuditTimeline({ limit: 25, before_seq: 99, scope: 'own' });
    expect(tl.chain_verification.valid).toBe(true);
    expect((fetchMock.mock.calls[2] as [string])[0]).toContain('limit=25');
    expect((fetchMock.mock.calls[2] as [string])[0]).toContain('before_seq=99');
    // W13.4：审计时间线支持 scope 查询参数
    expect((fetchMock.mock.calls[2] as [string])[0]).toContain('scope=own');
  });

  it('shows 6 business tabs to both USER and ADMIN, tab-admin-users only to ADMIN, and redirects USER from /admin/users', async () => {
    const businessTabs = [
      'tab-cockpit',
      'tab-distill',
      'tab-cost',
      'tab-compliance',
      'tab-batch',
      'tab-model-config',
    ];

    for (const role of ['USER', 'ADMIN'] as const) {
      setActivePinia(createPinia());
      seedAuth(role);
      await router.push('/cockpit');
      await router.isReady();
      const wrap = mount(TopNavShell, { global: { plugins: [router] } });
      for (const tab of businessTabs) {
        expect(wrap.find(`[data-testid="${tab}"]`).exists(), `${role} should see ${tab}`).toBe(true);
      }
      expect(wrap.find('[data-testid="user-role-badge"]').text()).toContain(
        role === 'ADMIN' ? '系统管理员' : '普通用户',
      );
      expect(wrap.find('[data-testid="user-role-badge"]').attributes('title')).toContain(role);

      // cost / compliance / batch / model-config 已移除 meta.allowedRoles：任何登录用户可进
      for (const path of ['/cost', '/compliance', '/batch', '/model-config']) {
        await router.push(path);
        expect(router.currentRoute.value.name, `${role} should reach ${path}`).toBe(
          path.slice(1),
        );
      }
    }

    // ADMIN 额外可见「管理 · 用户与策略」页签，并可进入 /admin/users
    setActivePinia(createPinia());
    seedAuth('ADMIN');
    await router.push('/cockpit');
    const adminWrap = mount(TopNavShell, { global: { plugins: [router] } });
    expect(adminWrap.find('[data-testid="tab-admin-users"]').exists()).toBe(true);
    expect(adminWrap.find('[data-testid="tab-admin-users"]').text()).toContain('用户与策略');
    await router.push('/admin/users');
    expect(router.currentRoute.value.name).toBe('admin-users');

    // USER 看不到该页签，且直接访问 /admin/users 会被路由守卫重定向到 cockpit
    setActivePinia(createPinia());
    seedAuth('USER');
    await router.push('/cockpit');
    const userWrap = mount(TopNavShell, { global: { plugins: [router] } });
    expect(userWrap.find('[data-testid="tab-admin-users"]').exists()).toBe(false);
    await router.push('/admin/users');
    expect(router.currentRoute.value.name).toBe('cockpit');
  });
});
