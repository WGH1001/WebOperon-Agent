import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import DistillView from '../src/views/DistillView.vue';
import type { DistilledScriptSummary, DistilledScriptVersionDetail, RoleKind } from '../src/types/api';

function seedAuth(role: RoleKind) {
  const auth = useAuthStore();
  auth.token = 'jwt_distill';
  auth.user = {
    user_id: `u_${role.toLowerCase()}`,
    username: role.toLowerCase(),
    tenant_id: 'tenant_a',
    role,
    display_name: role,
    active: true,
  };
}

const sampleScripts: DistilledScriptSummary[] = [
  {
    script_id: 'sc_expense',
    tenant_id: 'tenant_a',
    name: '费用报销回放剧本',
    profile_id: 'range_local',
    published_version: 1,
    latest_version: 2,
    pending_proposal_version: 2,
    pending_occurrence_count: 3,
    required_params: [],
    updated_at_iso: '2026-11-27T00:00:00+00:00',
  },
];

const sampleVersions: DistilledScriptVersionDetail[] = [
  {
    script_id: 'sc_expense',
    tenant_id: 'tenant_a',
    version: 1,
    status: 'SUPERSEDED',
    name: '费用报销回放剧本',
    profile_id: 'range_local',
    source_task_id: 'task_1',
    last_seen_task_id: 'task_1',
    parent_version: null,
    occurrence_count: 1,
    amount_columns: ['金额'],
    quantity_columns: [],
    allow_business_vault_fields: false,
    content_sha256: 'a'.repeat(64),
    required_params: [],
    steps: [{ step_index: 1 }],
    diff_summary: null,
    created_at_iso: '2026-11-26T00:00:00+00:00',
    updated_at_iso: '2026-11-26T00:00:00+00:00',
  },
  {
    script_id: 'sc_expense',
    tenant_id: 'tenant_a',
    version: 2,
    status: 'PROPOSAL_PENDING',
    name: '费用报销回放剧本',
    profile_id: 'range_local',
    source_task_id: 'task_2',
    last_seen_task_id: 'task_4',
    parent_version: 1,
    occurrence_count: 3,
    amount_columns: ['金额'],
    quantity_columns: [],
    allow_business_vault_fields: false,
    content_sha256: 'b'.repeat(64),
    required_params: [],
    steps: [{ step_index: 1 }, { step_index: 2 }],
    diff_summary: null,
    created_at_iso: '2026-11-27T00:00:00+00:00',
    updated_at_iso: '2026-11-27T00:00:00+00:00',
  },
];

describe('W12 DistillView · script inventory, proposal governance RBAC & empty/error states', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('shows approve/reject/rollback controls ONLY to SCRIPT_ADMIN and invokes approve endpoint', async () => {
    seedAuth('SCRIPT_ADMIN');
    await router.push('/distill');
    vi.spyOn(analyticsApi, 'fetchScripts').mockResolvedValue(sampleScripts);
    vi.spyOn(analyticsApi, 'fetchScriptVersions').mockResolvedValue(sampleVersions);
    const approveSpy = vi
      .spyOn(analyticsApi, 'approveScriptVersion')
      .mockResolvedValue({ ...sampleVersions[1], status: 'PUBLISHED' });

    const wrap = mount(DistillView, { global: { plugins: [router] } });
    await flushPromises();

    expect(wrap.text()).not.toContain('18 套');
    expect(wrap.text()).not.toContain('-97.4%');
    expect(wrap.find('[data-testid="distill-kpi-total"]').text()).toBe('1');
    expect(wrap.find('[data-testid="distill-kpi-proposals"]').text()).toBe('1');
    expect(wrap.find('[data-testid="approve-v2-btn"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="reject-v2-btn"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="rollback-v1-btn"]').exists()).toBe(true);

    await wrap.find('[data-testid="distill-comment-input"]').setValue('核验通过');
    await wrap.find('[data-testid="approve-v2-btn"]').trigger('click');
    await flushPromises();
    expect(approveSpy).toHaveBeenCalledWith('sc_expense', 2, '核验通过');
  });

  it('hides governance buttons for non-SCRIPT_ADMIN roles and loads empty/error states cleanly', async () => {
    seedAuth('OPERATOR');
    await router.push('/distill');
    vi.spyOn(analyticsApi, 'fetchScripts').mockResolvedValue(sampleScripts);
    vi.spyOn(analyticsApi, 'fetchScriptVersions').mockResolvedValue(sampleVersions);

    const wrap = mount(DistillView, { global: { plugins: [router] } });
    await flushPromises();
    expect(wrap.find('[data-testid="distill-readonly-hint"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="approve-v2-btn"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="reject-v2-btn"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="rollback-v1-btn"]').exists()).toBe(false);

    vi.spyOn(analyticsApi, 'fetchScripts').mockResolvedValueOnce([]);
    await wrap.find('[data-testid="distill-refresh-btn"]').trigger('click');
    await flushPromises();
    expect(wrap.find('[data-testid="distill-empty-box"]').exists()).toBe(true);

    vi.spyOn(analyticsApi, 'fetchScripts').mockRejectedValueOnce(new Error('网络错误'));
    await wrap.find('[data-testid="distill-refresh-btn"]').trigger('click');
    await flushPromises();
    expect(wrap.find('[data-testid="distill-error-box"]').text()).toContain('网络错误');
  });
});
