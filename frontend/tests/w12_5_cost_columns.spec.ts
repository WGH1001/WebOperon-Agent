import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import CostView from '../src/views/CostView.vue';

// W13.4：两角色均可查看成本看板，此处用 USER 种子验证双列成本拆分语义
function seedUser() {
  const auth = useAuthStore();
  auth.token = 'jwt_user';
  auth.user = {
    user_id: 'usr_1',
    username: 'user1',
    tenant_id: 'tenant_a',
    role: 'USER',
    display_name: '普通用户 · 成本核验',
    active: true,
  };
}

function mockPolicy() {
  vi.spyOn(analyticsApi, 'fetchTierPolicy').mockResolvedValue({
    default_tier: 'balanced',
    tiers: [
      {
        tier: 'balanced',
        description: '均衡双模',
        max_steps: 35,
        max_vision_calls: 6,
        max_consecutive_heals: 2,
        max_total_tokens: 45000,
        max_cost_rmb: '0.2500',
        step_timeout_sec: 20,
        stagnation_threshold: 2,
        allow_proactive_vision: true,
        vision_mode: 'roi_first',
      },
    ],
  });
}

describe('W12.5 CostView two-column cost split & three-state semantics', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('renders platform vs tenant two columns, unmetered/unknown rows matching badges, and disclaimer', async () => {
    seedUser();
    await router.push('/cost');
    mockPolicy();

    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValue({
      from: '2026-11-20T00:00:00+00:00',
      to: '2026-11-27T00:00:00+00:00',
      timezone: 'UTC',
      total_tasks: 3,
      status_counts: { COMPLETED: 3 },
      tier_counts: { balanced: 3 },
      total_cost_rmb: '0.1200',
      platform_cost_rmb: '0.1200',
      tenant_cost_rmb: null,
      tenant_cost_status: 'UNKNOWN',
      tenant_cost_unmetered_count: 1,
      tenant_cost_unknown_count: 1,
      tenant_cost_source: null,
      steps_total: 12,
      ax_tree_steps: 10,
      vision_calls: 2,
      replay_task_count: 0,
      script_count: 1,
      proposal_count: 0,
    });
    vi.spyOn(analyticsApi, 'fetchCostSeries').mockResolvedValue({
      from: '2026-11-20T00:00:00+00:00',
      to: '2026-11-27T00:00:00+00:00',
      granularity: 'day',
      timezone: 'UTC',
      points: [
        {
          bucket_start: '2026-11-24T00:00:00+00:00',
          task_count: 1,
          cost_rmb: '0.0000',
          platform_cost_rmb: '0.0000',
          tenant_cost_rmb: '0.4567',
          tenant_cost_status: 'MEASURED',
          tenant_cost_unmetered_count: 0,
          tenant_cost_unknown_count: 0,
          tenant_cost_source: 'SELF_REPORTED',
        },
        {
          bucket_start: '2026-11-25T00:00:00+00:00',
          task_count: 1,
          cost_rmb: '0.0000',
          platform_cost_rmb: '0.0000',
          tenant_cost_rmb: null,
          tenant_cost_status: 'UNMETERED',
          tenant_cost_unmetered_count: 1,
          tenant_cost_unknown_count: 0,
          tenant_cost_source: null,
        },
        {
          bucket_start: '2026-11-26T00:00:00+00:00',
          task_count: 1,
          cost_rmb: '0.1200',
          platform_cost_rmb: '0.1200',
          tenant_cost_rmb: null,
          tenant_cost_status: 'UNKNOWN',
          tenant_cost_unmetered_count: 0,
          tenant_cost_unknown_count: 1,
          tenant_cost_source: null,
        },
      ],
    });

    const wrap = mount(CostView, { global: { plugins: [router] } });
    await flushPromises();

    expect(wrap.find('[data-testid="cost-total-rmb"]').text()).toBe('¥0.1200');
    expect(wrap.find('[data-testid="cost-tenant-rmb"]').text()).toBe('—');
    expect(wrap.find('[data-testid="cost-tenant-disclaimer"]').text()).toContain(
      '估算（租户自填单价，仅供内部参考，不作为对账或结算依据）',
    );
    expect(wrap.find('[data-testid="cost-tenant-unmetered-badge"]').text()).toContain('未计量 1');
    expect(wrap.find('[data-testid="cost-tenant-unknown-badge"]').text()).toContain('未知 1');

    const platformCells = wrap.findAll('[data-testid="cost-series-platform-cell"]').map((n) => n.text());
    const tenantCells = wrap.findAll('[data-testid="cost-series-tenant-cell"]').map((n) => n.text());
    expect(platformCells).toEqual(['¥0.0000', '¥0.0000', '¥0.1200']);
    expect(tenantCells).toEqual(['¥0.4567', '未计量', '—']);
    expect(tenantCells.filter((x) => x === '未计量')).toHaveLength(1);
    expect(tenantCells.filter((x) => x === '—')).toHaveLength(1);
    expect(wrap.find('[data-testid="cost-series-table"]').text()).toContain(
      '租户自填单价，仅供内部参考，不作为对账或结算依据',
    );
  });

  it('renders MEASURED summary with SELF_REPORTED badge without mixing platform cost', async () => {
    seedUser();
    await router.push('/cost');
    mockPolicy();

    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValue({
      from: '2026-11-20T00:00:00+00:00',
      to: '2026-11-27T00:00:00+00:00',
      timezone: 'UTC',
      total_tasks: 2,
      status_counts: { COMPLETED: 2 },
      tier_counts: { balanced: 2 },
      total_cost_rmb: '0.0000',
      platform_cost_rmb: '0.0000',
      tenant_cost_rmb: '1.2345',
      tenant_cost_status: 'MEASURED',
      tenant_cost_unmetered_count: 0,
      tenant_cost_unknown_count: 0,
      tenant_cost_source: 'SELF_REPORTED',
      steps_total: 4,
      ax_tree_steps: 4,
      vision_calls: 0,
      replay_task_count: 0,
      script_count: 0,
      proposal_count: 0,
    });
    vi.spyOn(analyticsApi, 'fetchCostSeries').mockResolvedValue({
      from: '2026-11-20T00:00:00+00:00',
      to: '2026-11-27T00:00:00+00:00',
      granularity: 'day',
      timezone: 'UTC',
      points: [],
    });

    const wrap = mount(CostView, { global: { plugins: [router] } });
    await flushPromises();

    expect(wrap.find('[data-testid="cost-total-rmb"]').text()).toBe('¥0.0000');
    expect(wrap.find('[data-testid="cost-tenant-rmb"]').text()).toBe('¥1.2345');
    expect(wrap.find('[data-testid="cost-tenant-source"]').text()).toContain('自填单价估算');
    expect(wrap.find('[data-testid="cost-tenant-source"]').attributes('title')).toBe('SELF_REPORTED');
    // USER 不渲染 ADMIN 专用 scope 切换器
    expect(wrap.find('[data-testid="cost-scope-switch"]').exists()).toBe(false);
  });
});
