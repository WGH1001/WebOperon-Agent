import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as batchModelsApi from '../src/api/batch_and_models';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import type {
  AdminUserModelConfigListResponse,
  RoleKind,
  TenantModelCatalogResponse,
  TenantModelConfigResponse,
  TenantPolicy,
  UserModelConfigResponse,
  UserProfile,
} from '../src/types/api';
import AdminUsersView from '../src/views/AdminUsersView.vue';
import ModelConfigView from '../src/views/ModelConfigView.vue';

function seedAuth(role: RoleKind, userId = `u_${role.toLowerCase()}`) {
  const auth = useAuthStore();
  auth.token = `jwt_${crypto.randomUUID()}`;
  auth.user = {
    user_id: userId,
    username: role.toLowerCase(),
    tenant_id: 'tenant_a',
    role,
    display_name: role,
    active: true,
  };
  return auth;
}

const sampleCatalog: TenantModelCatalogResponse = {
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

const baseEffective = {
  channel_env: 'demo',
  text_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
  vision_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
  model_source: 'CATALOG' as const,
  custom_base_url: null,
  require_byok_vision: false,
  vision_route_source: 'CATALOG' as const,
  vision_fallback_channel: 'demo/vision',
  vision_fallback_endpoint_host: 'api.siliconflow.cn',
  byok_vision_ready: false,
  default_tier: 'balanced' as const,
  default_max_steps: 25,
  default_max_vision_calls: 6,
  default_max_cost_rmb: '1.5000',
  strict_inner_model_only: false,
  field_sources: {
    channel_env: 'TENANT_CUSTOM',
    text_model: 'TENANT_CUSTOM',
    vision_model: 'DEFAULT_FALLBACK',
    default_tier: 'TENANT_CUSTOM',
  },
};

const tenantCfgResp: TenantModelConfigResponse = {
  stored: {
    tenant_id: 'tenant_a',
    configured: true,
    enabled: true,
    preferred_channel_env: 'demo',
    text_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
    vision_model: null,
    model_source: 'CATALOG',
    require_byok_vision: false,
    custom_base_url: null,
    has_custom_api_key: false,
    api_key_masked: null,
    default_tier: 'balanced',
    default_max_steps: 25,
    default_max_vision_calls: 6,
    default_max_cost_rmb: '1.5000',
    tenant_price_in_per_1k: null,
    tenant_price_out_per_1k: null,
    updated_by: 'u_admin',
    updated_at_iso: '2026-11-30T00:00:00Z',
  },
  effective: baseEffective,
};

function makeUserCfg(overrides: Partial<UserModelConfigResponse> = {}): UserModelConfigResponse {
  return {
    tenant_id: 'tenant_a',
    user_id: 'u_user',
    allow_user_byok: true,
    user_byok_blocked: false,
    inheriting_tenant_default: true,
    stored: {
      ...tenantCfgResp.stored,
      user_id: 'u_user',
      configured: false,
      preferred_channel_env: null,
      text_model: null,
      model_source: null,
      default_tier: null,
      default_max_steps: null,
      default_max_vision_calls: null,
      default_max_cost_rmb: null,
      updated_by: '',
      updated_at_iso: null,
    },
    tenant_default: baseEffective,
    effective: baseEffective,
    ...overrides,
  };
}

describe('W13.5 personal model config, admin per-user management & allow_user_byok policy', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('USER sees personal config form + inherit status, saves BYOK without price fields, never echoes plaintext key, and probes 5 fields', async () => {
    seedAuth('USER', 'u_alice');
    await router.push('/model-config');

    const fakeUserKey = `sk-${crypto.randomUUID().replace(/-/g, '')}`;
    const expectedTail = `****${fakeUserKey.slice(-4)}`;

    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue(sampleCatalog);
    vi.spyOn(batchModelsApi, 'fetchUserModelConfig').mockResolvedValue(
      makeUserCfg({ user_id: 'u_alice' }),
    );
    const updateSpy = vi.spyOn(batchModelsApi, 'updateUserModelConfig').mockResolvedValue(
      makeUserCfg({
        user_id: 'u_alice',
        inheriting_tenant_default: false,
        stored: {
          ...tenantCfgResp.stored,
          user_id: 'u_alice',
          configured: true,
          model_source: 'BYOK',
          custom_base_url: 'https://alice.example.com/v1',
          text_model: 'alice-llm',
          has_custom_api_key: true,
          api_key_masked: expectedTail,
        },
        effective: {
          ...baseEffective,
          model_source: 'BYOK',
          custom_base_url: 'https://alice.example.com/v1',
          text_model: 'alice-llm',
          field_sources: { text_model: 'USER_CUSTOM', custom_base_url: 'USER_CUSTOM' },
        },
      }),
    );
    const probeSpy = vi.spyOn(batchModelsApi, 'probeUserModelConfig').mockResolvedValue({
      ok: true,
      model_present: true,
      models: ['alice-llm'],
      latency_ms: 23,
      effective_channel: 'BYOK/text',
      effective_model: 'alice-llm',
      target_endpoint: 'alice.example.com',
      message: 'ok',
    });

    const wrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    // USER 初始继承全局默认，无管理员页签、无单价输入框
    expect(wrap.find('[data-testid="model-config-admin-tabs"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="inheriting-tenant-default-badge"]').text()).toContain('继承全局默认');
    expect(wrap.find('[data-testid="tenant-default-summary"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="tenant-price-in-input"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="tenant-price-out-input"]').exists()).toBe(false);

    // W15 快捷填充模板：一键回填 BYOK 端点与文本/视觉模型
    await wrap.find('[data-testid="preset-tpl-siliconflow"]').trigger('click');
    expect((wrap.find('[data-testid="model-source-select"]').element as HTMLSelectElement).value).toBe('BYOK');
    expect((wrap.find('[data-testid="custom-base-url-input"]').element as HTMLInputElement).value).toBe(
      'https://api.siliconflow.cn/v1',
    );
    expect((wrap.find('[data-testid="text-model-input"]').element as HTMLInputElement).value).toBe(
      'deepseek-ai/DeepSeek-V4.1-Flash',
    );
    expect((wrap.find('[data-testid="vision-model-input"]').element as HTMLInputElement).value).toBe(
      'deepseek-ai/DeepSeek-V4.1-Flash',
    );

    // 填写个人 BYOK 并保存
    await wrap.find('[data-testid="model-source-select"]').setValue('BYOK');
    await wrap.find('[data-testid="custom-base-url-input"]').setValue('https://alice.example.com/v1');
    await wrap.find('[data-testid="byok-api-key-input"]').setValue(fakeUserKey);
    await wrap.find('[data-testid="text-model-input"]').setValue('alice-llm');
    await wrap.find('[data-testid="save-model-config-btn"]').trigger('click');
    await flushPromises();

    expect(updateSpy).toHaveBeenCalledTimes(1);
    const sentPayload = updateSpy.mock.calls[0][0] as unknown as Record<string, unknown>;
    expect('tenant_price_in_per_1m' in sentPayload).toBe(false);
    expect('tenant_price_out_per_1m' in sentPayload).toBe(false);
    expect('tenant_price_in_per_1k' in sentPayload).toBe(false);
    expect('tenant_price_out_per_1k' in sentPayload).toBe(false);

    // 保存后输入框清空不回显明文，只显示掩码
    expect((wrap.find('[data-testid="byok-api-key-input"]').element as HTMLInputElement).value).toBe('');
    expect(wrap.find('[data-testid="stored-key-masked"]').text()).toContain(expectedTail);
    expect(wrap.text()).not.toContain(fakeUserKey);
    expect(wrap.find('[data-testid="personal-config-active-badge"]').exists()).toBe(true);

    // 探活展示 5 字段
    await wrap.find('[data-testid="probe-text-btn"]').trigger('click');
    await flushPromises();
    expect(probeSpy).toHaveBeenCalledTimes(1);
    expect(wrap.find('[data-testid="probe-ok-badge"]').text()).toContain('连通正常');
    expect(wrap.find('[data-testid="probe-ok-badge"]').attributes('title')).toBe('ok=true');
    expect(wrap.find('[data-testid="probe-latency"]').text()).toContain('23ms');
    expect(wrap.find('[data-testid="probe-model-present"]').text()).toContain('列表已命中');
    expect(wrap.find('[data-testid="probe-model-present"]').attributes('title')).toBe('model_present=true');
    expect(wrap.find('[data-testid="probe-models-list"]').text()).toContain('alice-llm');
    expect(wrap.find('[data-testid="probe-message"]').text()).toContain('ok');
  });

  it('USER with allow_user_byok=false sees disabled banner and can still delete stored personal key', async () => {
    seedAuth('USER', 'u_bob');
    await router.push('/model-config');

    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue(sampleCatalog);
    vi.spyOn(batchModelsApi, 'fetchUserModelConfig').mockResolvedValue(
      makeUserCfg({
        user_id: 'u_bob',
        allow_user_byok: false,
        user_byok_blocked: true,
        inheriting_tenant_default: true,
        stored: {
          ...tenantCfgResp.stored,
          user_id: 'u_bob',
          configured: true,
          model_source: 'BYOK',
          has_custom_api_key: true,
          api_key_masked: '****9999',
        },
      }),
    );
    const deleteSpy = vi.spyOn(batchModelsApi, 'deleteUserModelConfig').mockResolvedValue(
      makeUserCfg({
        user_id: 'u_bob',
        allow_user_byok: false,
        user_byok_blocked: true,
        inheriting_tenant_default: true,
      }),
    );

    const wrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    expect(wrap.find('[data-testid="user-byok-disabled-notice"]').exists()).toBe(true);
    expect((wrap.find('[data-testid="save-model-config-btn"]').element as HTMLButtonElement).disabled).toBe(true);
    expect((wrap.find('[data-testid="probe-text-btn"]').element as HTMLButtonElement).disabled).toBe(true);
    expect((wrap.find('[data-testid="reset-model-config-btn"]').element as HTMLButtonElement).disabled).toBe(false);

    await wrap.find('[data-testid="reset-model-config-btn"]').trigger('click');
    await flushPromises();
    expect(deleteSpy).toHaveBeenCalledTimes(1);
  });

  it('ADMIN switches between global default and per-user tabs and updates a user config including price fields', async () => {
    seedAuth('ADMIN', 'u_admin');
    await router.push('/model-config');

    const userListResp: AdminUserModelConfigListResponse = {
      tenant_id: 'tenant_a',
      allow_user_byok: true,
      total: 1,
      limit: 20,
      offset: 0,
      items: [
        {
          user_id: 'u_alice',
          username: 'alice',
          display_name: '爱丽丝',
          role: 'USER',
          active: true,
          allow_user_byok: true,
          user_byok_blocked: false,
          inheriting_tenant_default: false,
          stored: {
            ...tenantCfgResp.stored,
            user_id: 'u_alice',
            configured: true,
            model_source: 'BYOK',
            custom_base_url: 'https://alice.example.com/v1',
            text_model: 'alice-llm',
            has_custom_api_key: true,
            api_key_masked: '****4321',
            tenant_price_in_per_1m: '2.0000',
            tenant_price_out_per_1m: '6.0000',
            tenant_price_in_per_1k: '0.0020',
            tenant_price_out_per_1k: '0.0060',
          },
          effective: {
            ...baseEffective,
            model_source: 'BYOK',
            text_model: 'alice-llm',
          },
        },
      ],
    };

    const userDetailResp = makeUserCfg({
      user_id: 'u_alice',
      inheriting_tenant_default: false,
      stored: userListResp.items[0].stored,
      effective: userListResp.items[0].effective,
    });

    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue(sampleCatalog);
    vi.spyOn(batchModelsApi, 'fetchTenantModelConfig').mockResolvedValue(tenantCfgResp);
    const listSpy = vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfigs').mockResolvedValue(userListResp);
    vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfig').mockResolvedValue(userDetailResp);
    const adminSaveSpy = vi.spyOn(batchModelsApi, 'updateAdminUserModelConfig').mockResolvedValue(userDetailResp);

    const wrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    expect(wrap.find('[data-testid="tab-global-default"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="tab-user-configs"]').exists()).toBe(true);

    await wrap.find('[data-testid="tab-user-configs"]').trigger('click');
    await flushPromises();
    expect(listSpy).toHaveBeenCalledTimes(1);
    expect(wrap.find('[data-testid="admin-user-configs-table"]').text()).toContain('alice');
    expect(wrap.find('[data-testid="admin-user-configs-table"]').text()).toContain('****4321');
    expect(wrap.find('[data-testid="admin-user-configs-table"]').text()).toContain('2.0000 / 6.0000');

    await wrap.find('[data-testid="admin-edit-user-cfg-u_alice"]').trigger('click');
    await flushPromises();
    expect(wrap.find('[data-testid="admin-user-editor"]').exists()).toBe(true);
    expect(
      (wrap.find('[data-testid="admin-user-price-in-input"]').element as HTMLInputElement).value,
    ).toBe('2.0000');
    expect(
      (wrap.find('[data-testid="admin-user-price-out-input"]').element as HTMLInputElement).value,
    ).toBe('6.0000');
    await wrap.find('[data-testid="admin-user-price-in-input"]').setValue('2.8000');
    await wrap.find('[data-testid="admin-user-price-out-input"]').setValue('9.6000');
    await wrap.find('[data-testid="admin-user-save-btn"]').trigger('click');
    await flushPromises();

    expect(adminSaveSpy).toHaveBeenCalledTimes(1);
    expect(adminSaveSpy.mock.calls[0][0]).toBe('u_alice');
    expect(adminSaveSpy.mock.calls[0][1].tenant_price_in_per_1m).toBe('2.8000');
    expect(adminSaveSpy.mock.calls[0][1].tenant_price_out_per_1m).toBe('9.6000');
    expect('tenant_price_in_per_1k' in (adminSaveSpy.mock.calls[0][1] as Record<string, unknown>)).toBe(false);
    expect('tenant_price_out_per_1k' in (adminSaveSpy.mock.calls[0][1] as Record<string, unknown>)).toBe(false);
  });

  it('AdminUsersView renders allow_user_byok switch alongside strict_admin_approval and calls updateTenantPolicy', async () => {
    const auth = seedAuth('ADMIN', 'u_admin');
    await router.push('/admin/users');

    const users: UserProfile[] = [
      {
        user_id: 'u_admin',
        username: 'admin1',
        tenant_id: 'tenant_a',
        role: 'ADMIN',
        display_name: '管理员',
        active: true,
      },
    ];
    const polOn: TenantPolicy = {
      tenant_id: 'tenant_a',
      name: 'tenant_a',
      dual_review_enabled: false,
      dual_review_amount_threshold_yuan: null,
      strict_admin_approval: false,
      allow_user_byok: true,
      updated_at_iso: '2026-11-30T00:00:00Z',
    };

    vi.spyOn(auth.client, 'listTenantUsers').mockResolvedValue(users);
    vi.spyOn(auth.client, 'getTenantPolicy').mockResolvedValue(polOn);
    const updatePolSpy = vi
      .spyOn(auth.client, 'updateTenantPolicy')
      .mockResolvedValue({ ...polOn, allow_user_byok: false });

    const wrap = mount(AdminUsersView, { global: { plugins: [router] } });
    await flushPromises();

    expect(wrap.find('[data-testid="allow-user-byok-policy-row"]').exists()).toBe(true);
    await wrap.find('[data-testid="toggle-user-byok-off"]').trigger('click');
    await flushPromises();

    expect(updatePolSpy).toHaveBeenCalledWith({ allow_user_byok: false });
    expect(wrap.find('[data-testid="admin-success-box"]').text()).toContain('已关闭普通用户自定义模型配置');
  });
});
