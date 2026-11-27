import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import ComplianceView from '../src/views/ComplianceView.vue';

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

describe('W12 ComplianceView · read-only Vault summary, timeline fallback, chain validity & masked frames', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('renders masked Vault summary without write actions, timeline with created_at_ts fallback, and chain validity', async () => {
    seedAuditor();
    await router.push('/compliance');

    vi.spyOn(analyticsApi, 'fetchVaultSummary').mockResolvedValue({
      tenant_id: 'tenant_a',
      total_count: 2,
      credentials: [
        {
          credential_id: 'cred_1',
          display_name: '靶场账号',
          allowlist_profile_id: 'builtin_range',
          authorization_id: 'auth_1',
          login_url_pattern: 'http://127.0.0.1:18900/login',
          allowed_roles: ['OPERATOR'],
          authorization_status: 'ACTIVE',
        },
        {
          credential_id: 'cred_2',
          display_name: '过期账号',
          allowlist_profile_id: 'builtin_range',
          authorization_id: 'auth_2',
          login_url_pattern: 'http://127.0.0.1:18900/login',
          allowed_roles: ['OPERATOR'],
          authorization_status: 'EXPIRED',
        },
      ],
    });
    vi.spyOn(analyticsApi, 'fetchAllowlistProfiles').mockResolvedValue([
      {
        profile_id: 'builtin_range',
        name: '内置靶场',
        track: 'automated_range',
        enabled: true,
        authorization_id: 'auth_1',
        valid_until: '2099-01-01T00:00:00Z',
        path_prefixes: ['/'],
      },
    ]);
    vi.spyOn(analyticsApi, 'fetchAuditTimeline').mockResolvedValue({
      from: null,
      to: null,
      timezone: 'UTC',
      next_before_seq: 10,
      chain_verification: { valid: true },
      entries: [
        {
          seq: 11,
          event_id: 'evt_11',
          task_id: 'task_a',
          step_index: 2,
          event_kind: 'FRAME_CAPTURED',
          actor_role: 'SYSTEM',
          actor_id: 'executor',
          target_url: 'http://127.0.0.1:18900/declare',
          created_at: '2026-11-27T08:00:00+00:00',
          created_at_ts: '2026-11-27T08:00:00+00:00',
          entry_hash: 'h11'.repeat(10),
          prev_hash: 'h10'.repeat(10),
          frame_id: 'frm_11',
        },
        {
          seq: 1,
          event_id: 'evt_1',
          task_id: 'task_hist',
          step_index: 0,
          event_kind: 'TASK_STARTED',
          actor_role: 'SYSTEM',
          actor_id: 'legacy',
          target_url: '',
          created_at: '2026-11-20T01:00:00+08:00',
          created_at_ts: null,
          entry_hash: 'h01'.repeat(10),
          prev_hash: '0'.repeat(64),
          frame_id: null,
        },
      ],
    });
    const frameSpy = vi.spyOn(analyticsApi, 'fetchAuditFrameBlobUrl').mockResolvedValue('blob:masked-frame-11');

    const wrap = mount(ComplianceView, { global: { plugins: [router] } });
    await flushPromises();

    // Zero Vault write controls
    expect(wrap.find('[data-testid="compliance-mode-badge"]').text()).toContain('只读');
    expect(wrap.text()).not.toContain('新增凭证');
    expect(wrap.text()).not.toContain('轮换');
    expect(wrap.text()).not.toContain('吊销');

    expect(wrap.find('[data-testid="vault-status-cred_1"]').text()).toBe('ACTIVE');
    expect(wrap.find('[data-testid="vault-status-cred_2"]').text()).toBe('EXPIRED');
    expect(wrap.find('[data-testid="chain-valid-badge"]').text()).toContain('valid=true');
    expect(wrap.find('[data-testid="entry-time-11"]').text()).toBe('2026-11-27T08:00:00+00:00');
    expect(wrap.find('[data-testid="entry-time-1"]').text()).toBe('2026-11-20T01:00:00+08:00');
    expect(wrap.find('[data-testid="entry-fallback-1"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="audit-next-page-btn"]').exists()).toBe(true);

    await wrap.find('[data-testid="view-frame-btn-11"]').trigger('click');
    await flushPromises();
    expect(frameSpy).toHaveBeenCalledWith('task_a', 'frm_11');
    expect(wrap.find('[data-testid="frame-preview-img"]').attributes('src')).toBe('blob:masked-frame-11');
  });
});
