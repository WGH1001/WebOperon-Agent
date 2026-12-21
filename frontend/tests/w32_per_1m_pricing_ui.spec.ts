import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as batchModelsApi from '../src/api/batch_and_models';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import type {
  AdminUserModelConfigListResponse,
  CatalogModelItem,
  RoleKind,
  TenantModelCatalogResponse,
  TenantModelConfigResponse,
  UserModelConfigResponse,
} from '../src/types/api';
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

function makeCatalogModel(overrides: Partial<CatalogModelItem>): CatalogModelItem {
  return {
    channel_env: 'demo',
    channel_kind: 'text',
    model_key: 'acme_lowcost',
    model_name: 'acme-lowcost-llm',
    default_base_url: 'https://api.siliconflow.cn/v1',
    is_default: false,
    supports_vision: false,
    timeout_sec: 60,
    temperature: 0.1,
    price_in_per_1k: '0.0012',
    price_out_per_1k: '0.0036',
    ...overrides,
  };
}

function makeCatalog(platformModels: CatalogModelItem[]): TenantModelCatalogResponse {
  return {
    strict_inner_model_only: false,
    pricing_unit: 'per_1m_tokens',
    platform_models: platformModels,
    tenant_custom_models: [],
    default_tier: 'balanced',
    tier_defaults: [],
  };
}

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

function makeTenantCfg(
  storedOverrides: Partial<TenantModelConfigResponse['stored']> = {},
): TenantModelConfigResponse {
  return {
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
      updated_at_iso: '2026-12-18T00:00:00Z',
      ...storedOverrides,
    },
    effective: baseEffective,
  };
}

function makeUserCfg(overrides: Partial<UserModelConfigResponse> = {}): UserModelConfigResponse {
  return {
    tenant_id: 'tenant_a',
    user_id: 'u_user',
    allow_user_byok: true,
    user_byok_blocked: false,
    inheriting_tenant_default: true,
    stored: {
      ...makeTenantCfg().stored,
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

describe('W32 百万 Token 计价口径 UI（元 / 百万 Tokens 与历史 per_1k 兼容）', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('界面统一为元 / 百万 Tokens；旧 *per_1k 自动 ×1000 回显；目录参考价优先 per_1m 且兼容旧 per_1k', async () => {
    seedAuth('ADMIN', 'u_admin');
    await router.push('/model-config');

    const catalog = makeCatalog([
      makeCatalogModel({
        model_key: 'acme_lowcost',
        model_name: 'acme-lowcost-llm',
        price_in_per_1k: '0.0012',
        price_out_per_1k: '0.0036',
      }),
      makeCatalogModel({
        model_key: 'acme_ultra_low',
        model_name: 'acme-ultra-low-llm',
        price_in_per_1m: '0.0280',
        price_out_per_1m: '0.1000',
        price_in_per_1k: '0.0000',
        price_out_per_1k: '0.0001',
      }),
    ]);
    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue(catalog);
    vi.spyOn(batchModelsApi, 'fetchTenantModelConfig').mockResolvedValue(
      makeTenantCfg({
        tenant_price_in_per_1k: '0.0020',
        tenant_price_out_per_1k: '0.0080',
      }),
    );
    vi.spyOn(batchModelsApi, 'fetchUserModelConfig').mockResolvedValue(makeUserCfg());
    vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfigs').mockResolvedValue({
      tenant_id: 'tenant_a',
      allow_user_byok: true,
      total: 0,
      limit: 20,
      offset: 0,
      items: [],
    });

    const wrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    const text = wrap.text();
    expect(text).toContain('元 / 百万 Tokens');
    expect(text).not.toContain('元 / 1K');

    // 历史仅存 per_1k 的记录自动 ×1000 回显
    expect(
      (wrap.find('[data-testid="tenant-price-in-input"]').element as HTMLInputElement).value,
    ).toBe('2.0000');
    expect(
      (wrap.find('[data-testid="tenant-price-out-input"]').element as HTMLInputElement).value,
    ).toBe('8.0000');

    // 目录项仅返旧 per_1k 时，参考单价按 ×1000 换算填入
    await wrap.find('[data-testid="text-model-input"]').setValue('acme-lowcost-llm');
    await wrap.find('[data-testid="fill-ref-price-btn"]').trigger('click');
    expect(
      (wrap.find('[data-testid="tenant-price-in-input"]').element as HTMLInputElement).value,
    ).toBe('1.2000');
    expect(
      (wrap.find('[data-testid="tenant-price-out-input"]').element as HTMLInputElement).value,
    ).toBe('3.6000');
    expect(wrap.text()).toContain('元/百万');

    // 目录项带 per_1m 时原样使用（低价 0.0280 元/百万不被截断）
    await wrap.find('[data-testid="text-model-input"]').setValue('acme-ultra-low-llm');
    await wrap.find('[data-testid="fill-ref-price-btn"]').trigger('click');
    expect(
      (wrap.find('[data-testid="tenant-price-in-input"]').element as HTMLInputElement).value,
    ).toBe('0.0280');
    expect(
      (wrap.find('[data-testid="tenant-price-out-input"]').element as HTMLInputElement).value,
    ).toBe('0.1000');

    // 既有参考单价表按元 / 百万 Tokens 口径命中
    await wrap.find('[data-testid="text-model-input"]').setValue('deepseek-flash');
    await wrap.find('[data-testid="fill-ref-price-btn"]').trigger('click');
    expect(
      (wrap.find('[data-testid="tenant-price-in-input"]').element as HTMLInputElement).value,
    ).toBe('2.0000');
    expect(
      (wrap.find('[data-testid="tenant-price-out-input"]').element as HTMLInputElement).value,
    ).toBe('8.0000');
    expect(wrap.text()).toContain('1.0000/4.0000 元/百万');

    wrap.unmount();
  });

  it('管理员保存提交 tenant_price_*_per_1m（不发送旧 *_per_1k）；显式 per_1m 记录原样回显', async () => {
    seedAuth('ADMIN', 'u_admin');
    await router.push('/model-config');

    const catalog = makeCatalog([]);
    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue(catalog);
    vi.spyOn(batchModelsApi, 'fetchTenantModelConfig').mockResolvedValue(
      makeTenantCfg({
        model_source: 'BYOK',
        custom_base_url: 'https://llm.example.com/v1',
        text_model: 'low-cost-llm',
        tenant_price_in_per_1m: '0.0280',
        tenant_price_out_per_1m: '0.1000',
        tenant_price_in_per_1k: '0.0000',
        tenant_price_out_per_1k: '0.0001',
      }),
    );
    vi.spyOn(batchModelsApi, 'fetchUserModelConfig').mockResolvedValue(makeUserCfg());
    vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfigs').mockResolvedValue({
      tenant_id: 'tenant_a',
      allow_user_byok: true,
      total: 0,
      limit: 20,
      offset: 0,
      items: [],
    });
    const saveSpy = vi
      .spyOn(batchModelsApi, 'updateTenantModelConfig')
      .mockResolvedValue(
        makeTenantCfg({
          model_source: 'BYOK',
          custom_base_url: 'https://llm.example.com/v1',
          text_model: 'low-cost-llm',
          tenant_price_in_per_1m: '3.5000',
          tenant_price_out_per_1m: '10.5000',
          tenant_price_in_per_1k: '0.0035',
          tenant_price_out_per_1k: '0.0105',
        }),
      );

    const wrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    expect(
      (wrap.find('[data-testid="tenant-price-in-input"]').element as HTMLInputElement).value,
    ).toBe('0.0280');
    expect(
      (wrap.find('[data-testid="tenant-price-out-input"]').element as HTMLInputElement).value,
    ).toBe('0.1000');

    await wrap.find('[data-testid="tenant-price-in-input"]').setValue('3.5000');
    await wrap.find('[data-testid="tenant-price-out-input"]').setValue('10.5000');
    await wrap.find('[data-testid="save-model-config-btn"]').trigger('click');
    await flushPromises();

    expect(saveSpy).toHaveBeenCalledTimes(1);
    const payload = saveSpy.mock.calls[0][0] as unknown as Record<string, unknown>;
    expect(payload.tenant_price_in_per_1m).toBe('3.5000');
    expect(payload.tenant_price_out_per_1m).toBe('10.5000');
    expect('tenant_price_in_per_1k' in payload).toBe(false);
    expect('tenant_price_out_per_1k' in payload).toBe(false);

    wrap.unmount();
  });

  it('管理员用户列表与编辑器按元 / 百万 Tokens 显示并保存 per_1m；普通用户提交体不含任何 tenant_price_* 字段', async () => {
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
            ...makeTenantCfg().stored,
            user_id: 'u_alice',
            configured: true,
            model_source: 'BYOK',
            custom_base_url: 'https://alice.example.com/v1',
            text_model: 'alice-llm',
            has_custom_api_key: true,
            api_key_masked: '****4321',
            tenant_price_in_per_1k: '0.0040',
            tenant_price_out_per_1k: '0.0120',
          },
          effective: { ...baseEffective, model_source: 'BYOK', text_model: 'alice-llm' },
        },
      ],
    };
    const detailResp = makeUserCfg({
      user_id: 'u_alice',
      inheriting_tenant_default: false,
      stored: userListResp.items[0].stored,
      effective: userListResp.items[0].effective,
    });
    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue(makeCatalog([]));
    vi.spyOn(batchModelsApi, 'fetchTenantModelConfig').mockResolvedValue(makeTenantCfg());
    vi.spyOn(batchModelsApi, 'fetchUserModelConfig').mockResolvedValue(makeUserCfg());
    vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfigs').mockResolvedValue(userListResp);
    vi.spyOn(batchModelsApi, 'fetchAdminUserModelConfig').mockResolvedValue(detailResp);
    const adminSaveSpy = vi
      .spyOn(batchModelsApi, 'updateAdminUserModelConfig')
      .mockResolvedValue(detailResp);

    const wrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();

    await wrap.find('[data-testid="tab-user-configs"]').trigger('click');
    await flushPromises();
    const tableText = wrap.find('[data-testid="admin-user-configs-table"]').text();
    expect(tableText).toContain('元/百万 Tokens');
    expect(tableText).toContain('4.0000 / 12.0000');

    await wrap.find('[data-testid="admin-edit-user-cfg-u_alice"]').trigger('click');
    await flushPromises();
    expect(wrap.find('[data-testid="admin-user-editor"]').text()).toContain('元 / 百万 Tokens');
    expect(
      (wrap.find('[data-testid="admin-user-price-in-input"]').element as HTMLInputElement).value,
    ).toBe('4.0000');
    expect(
      (wrap.find('[data-testid="admin-user-price-out-input"]').element as HTMLInputElement).value,
    ).toBe('12.0000');
    await wrap.find('[data-testid="admin-user-price-in-input"]').setValue('3.5000');
    await wrap.find('[data-testid="admin-user-price-out-input"]').setValue('10.5000');
    await wrap.find('[data-testid="admin-user-save-btn"]').trigger('click');
    await flushPromises();
    expect(adminSaveSpy).toHaveBeenCalledTimes(1);
    const adminPayload = adminSaveSpy.mock.calls[0][1] as unknown as Record<string, unknown>;
    expect(adminPayload.tenant_price_in_per_1m).toBe('3.5000');
    expect(adminPayload.tenant_price_out_per_1m).toBe('10.5000');
    expect('tenant_price_in_per_1k' in adminPayload).toBe(false);
    expect('tenant_price_out_per_1k' in adminPayload).toBe(false);
    wrap.unmount();

    // 普通用户：不展示单价输入框，保存提交体不含任何 tenant_price_* 字段
    setActivePinia(createPinia());
    vi.restoreAllMocks();
    seedAuth('USER', 'u_bob');
    await router.push('/model-config');
    vi.spyOn(batchModelsApi, 'fetchModelCatalog').mockResolvedValue(makeCatalog([]));
    vi.spyOn(batchModelsApi, 'fetchUserModelConfig').mockResolvedValue(makeUserCfg({ user_id: 'u_bob' }));
    const userSaveSpy = vi
      .spyOn(batchModelsApi, 'updateUserModelConfig')
      .mockResolvedValue(makeUserCfg({ user_id: 'u_bob' }));

    const userWrap = mount(ModelConfigView, { global: { plugins: [router] } });
    await flushPromises();
    expect(userWrap.find('[data-testid="tenant-price-in-input"]').exists()).toBe(false);
    expect(userWrap.find('[data-testid="tenant-price-out-input"]').exists()).toBe(false);
    await userWrap.find('[data-testid="text-model-input"]').setValue('deepseek-ai/DeepSeek-V4.1-Flash');
    await userWrap.find('[data-testid="save-model-config-btn"]').trigger('click');
    await flushPromises();
    expect(userSaveSpy).toHaveBeenCalledTimes(1);
    const userPayload = userSaveSpy.mock.calls[0][0] as unknown as Record<string, unknown>;
    for (const key of Object.keys(userPayload)) {
      expect(key.startsWith('tenant_price_')).toBe(false);
    }
    userWrap.unmount();
  });
});
