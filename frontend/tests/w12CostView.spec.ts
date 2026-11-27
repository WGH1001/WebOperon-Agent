import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import CostView from '../src/views/CostView.vue';

function seedAuditor() {
  const auth = useAuthStore();
  auth.token = 'jwt_auditor';
  auth.user = {
    user_id: 'aud_1',
    username: 'aud1',
    tenant_id: 'tenant_a',
    role: 'AUDITOR',
    display_name: '审计员',
    active: true,
  };
}

describe('W12 CostView · Decimal string costs, dual-mode ratios & backend tier policy table', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('renders Decimal costs as exact strings, integer AXTree ratio, and backend tier policy', async () => {
    seedAuditor();
    await router.push('/cost');

    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValue({
      from: '2026-11-20T00:00:00+00:00',
      to: '2026-11-27T00:00:00+00:00',
      timezone: 'UTC',
      total_tasks: 1000,
      status_counts: { COMPLETED: 1000 },
      tier_counts: { balanced: 1000 },
      total_cost_rmb: '0.1000',
      steps_total: 100,
      ax_tree_steps: 80,
      vision_calls: 20,
      replay_task_count: 12,
      script_count: 3,
      proposal_count: 1,
    });
    vi.spyOn(analyticsApi, 'fetchCostSeries').mockResolvedValue({
      from: '2026-11-20T00:00:00+00:00',
      to: '2026-11-27T00:00:00+00:00',
      granularity: 'day',
      timezone: 'UTC',
      points: [
        { bucket_start: '2026-11-20T00:00:00+00:00', task_count: 600, cost_rmb: '0.0600' },
        { bucket_start: '2026-11-21T00:00:00+00:00', task_count: 400, cost_rmb: '0.0400' },
      ],
    });
    vi.spyOn(analyticsApi, 'fetchTierPolicy').mockResolvedValue({
      default_tier: 'balanced',
      tiers: [
        {
          tier: 'fast',
          description: '极速经济',
          max_steps: 25,
          max_vision_calls: 2,
          max_consecutive_heals: 1,
          max_total_tokens: 18000,
          max_cost_rmb: '0.0800',
          step_timeout_sec: 15,
          stagnation_threshold: 2,
          allow_proactive_vision: false,
          vision_mode: 'roi_only',
        },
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
        {
          tier: 'precision',
          description: '高精度攻坚',
          max_steps: 45,
          max_vision_calls: 15,
          max_consecutive_heals: 3,
          max_total_tokens: 100000,
          max_cost_rmb: '0.8000',
          step_timeout_sec: 30,
          stagnation_threshold: 3,
          allow_proactive_vision: true,
          vision_mode: 'full_and_roi',
        },
      ],
    });

    const wrap = mount(CostView, { global: { plugins: [router] } });
    await flushPromises();

    expect(wrap.find('[data-testid="cost-total-rmb"]').text()).toBe('¥0.1000');
    expect(wrap.find('[data-testid="cost-ax-share"]').text()).toBe('80.0%');
    expect(wrap.find('[data-testid="cost-replay-count"]').text()).toBe('12');
    expect(wrap.find('[data-testid="cost-inventory"]').text()).toBe('3 / 1');
    expect(wrap.find('[data-testid="cost-series-table"]').text()).toContain('¥0.0600');
    expect(wrap.find('[data-testid="cost-series-table"]').text()).toContain('¥0.0400');
    expect(wrap.find('[data-testid="tier-policy-table"]').text()).toContain('¥0.2500');
    expect(wrap.find('[data-testid="tier-policy-table"]').text()).toContain('roi_only');
  });

  it('handles empty points and API failure cleanly', async () => {
    seedAuditor();
    await router.push('/cost');
    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockRejectedValueOnce(new Error('聚合接口不可用'));
    vi.spyOn(analyticsApi, 'fetchCostSeries').mockResolvedValue({
      from: '2026-11-20T00:00:00+00:00',
      to: '2026-11-27T00:00:00+00:00',
      granularity: 'day',
      timezone: 'UTC',
      points: [],
    });
    vi.spyOn(analyticsApi, 'fetchTierPolicy').mockResolvedValue({ default_tier: 'balanced', tiers: [] });

    const wrap = mount(CostView, { global: { plugins: [router] } });
    await flushPromises();
    expect(wrap.find('[data-testid="cost-error-box"]').text()).toContain('聚合接口不可用');

    vi.spyOn(analyticsApi, 'fetchAnalyticsSummary').mockResolvedValueOnce({
      from: '2026-11-20T00:00:00+00:00',
      to: '2026-11-27T00:00:00+00:00',
      timezone: 'UTC',
      total_tasks: 0,
      status_counts: {},
      tier_counts: {},
      total_cost_rmb: '0.0000',
      steps_total: 0,
      ax_tree_steps: 0,
      vision_calls: 0,
      replay_task_count: 0,
      script_count: 0,
      proposal_count: 0,
    });
    await wrap.find('[data-testid="cost-refresh-btn"]').trigger('click');
    await flushPromises();
    expect(wrap.find('[data-testid="cost-series-empty"]').exists()).toBe(true);
  });
});
