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

describe('W12 API helpers, Decimal safety, 4-tab nav visibility & router RBAC', () => {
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
    const auth = seedAuth('AUDITOR');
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

    seedAuth('AUDITOR');
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ entries: [], chain_verification: { valid: true } }), { status: 200 }),
    );
    const tl = await fetchAuditTimeline({ limit: 25, before_seq: 99 });
    expect(tl.chain_verification.valid).toBe(true);
    expect((fetchMock.mock.calls[2] as [string])[0]).toContain('limit=25');
    expect((fetchMock.mock.calls[2] as [string])[0]).toContain('before_seq=99');
  });

  it('shows Cost and Compliance tabs ONLY to AUDITOR and enforces router guard', async () => {
    for (const nonAud of ['OPERATOR', 'APPROVER', 'SCRIPT_ADMIN'] as const) {
      setActivePinia(createPinia());
      seedAuth(nonAud);
      await router.push('/cockpit');
      await router.isReady();
      const wrap = mount(TopNavShell, { global: { plugins: [router] } });
      expect(wrap.find('[data-testid="tab-cockpit"]').exists()).toBe(true);
      expect(wrap.find('[data-testid="tab-distill"]').exists()).toBe(true);
      expect(wrap.find('[data-testid="tab-cost"]').exists()).toBe(false);
      expect(wrap.find('[data-testid="tab-compliance"]').exists()).toBe(false);

      await router.push('/cost');
      expect(router.currentRoute.value.name).toBe('cockpit');
      await router.push('/compliance');
      expect(router.currentRoute.value.name).toBe('cockpit');
    }

    setActivePinia(createPinia());
    seedAuth('AUDITOR');
    await router.push('/cost');
    const audWrap = mount(TopNavShell, { global: { plugins: [router] } });
    expect(audWrap.find('[data-testid="tab-cost"]').exists()).toBe(true);
    expect(audWrap.find('[data-testid="tab-compliance"]').exists()).toBe(true);
    expect(router.currentRoute.value.name).toBe('cost');
  });
});
