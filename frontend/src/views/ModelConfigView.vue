<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { useRouter } from 'vue-router';
import {
  deleteAdminUserModelConfig,
  deleteTenantModelConfig,
  deleteUserModelConfig,
  fetchAdminUserModelConfig,
  fetchAdminUserModelConfigs,
  fetchModelCatalog,
  fetchTenantModelConfig,
  fetchUserModelConfig,
  probeTenantModelConfig,
  probeUserModelConfig,
  updateAdminUserModelConfig,
  updateTenantModelConfig,
  updateUserModelConfig,
} from '../api/batch_and_models';
import { ApiError } from '../api/client';
import TopNavShell from '../components/TopNavShell.vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import type {
  AdminUserModelConfigItem,
  AdminUserModelConfigListResponse,
  TenantModelCatalogResponse,
  TenantModelConfigEffective,
  TenantModelConfigResponse,
  TenantModelConfigStored,
  TenantModelProbeResponse,
  TierMode,
  UserModelConfigResponse,
} from '../types/api';

const auth = useAuthStore();
const cockpit = useCockpitStore();
const router = useRouter();

const isAdmin = computed(() => auth.isAdmin);
const activeAdminTab = ref<'global' | 'users'>('global');

const loading = ref(false);
const saving = ref(false);
const probing = ref(false);
const errorMsg = ref('');
const successMsg = ref('');

const catalog = ref<TenantModelCatalogResponse | null>(null);
const tenantConfigData = ref<TenantModelConfigResponse | null>(null);
const userConfigData = ref<UserModelConfigResponse | null>(null);
const probeResult = ref<TenantModelProbeResponse | null>(null);

// 管理员「按用户管理」状态
const adminUsersLoading = ref(false);
const adminUsersSaving = ref(false);
const adminUsersList = ref<AdminUserModelConfigListResponse | null>(null);
const adminUsersLimit = ref(20);
const adminUsersOffset = ref(0);
const selectedAdminUser = ref<AdminUserModelConfigItem | null>(null);
const selectedAdminUserDetail = ref<UserModelConfigResponse | null>(null);

interface ModelConfigDraft {
  enabled: boolean;
  model_source: 'CATALOG' | 'BYOK';
  preferred_channel_env: '' | 'prod' | 'demo';
  text_model: string;
  vision_model: string;
  custom_base_url: string;
  api_key: string;
  clear_api_key: boolean;
  require_byok_vision: boolean;
  default_tier: '' | TierMode;
  default_max_steps: string;
  default_max_vision_calls: string;
  default_max_cost_rmb: string;
  tenant_price_in_per_1k: string;
  tenant_price_out_per_1k: string;
}

function createEmptyDraft(): ModelConfigDraft {
  return {
    enabled: true,
    model_source: 'CATALOG',
    preferred_channel_env: '',
    text_model: '',
    vision_model: '',
    custom_base_url: '',
    api_key: '',
    clear_api_key: false,
    require_byok_vision: false,
    default_tier: '',
    default_max_steps: '',
    default_max_vision_calls: '',
    default_max_cost_rmb: '',
    tenant_price_in_per_1k: '',
    tenant_price_out_per_1k: '',
  };
}

const form = reactive<ModelConfigDraft>(createEmptyDraft());
const adminUserForm = reactive<ModelConfigDraft>(createEmptyDraft());

const activeStored = computed<TenantModelConfigStored | null>(() => {
  return isAdmin.value
    ? (tenantConfigData.value?.stored ?? null)
    : (userConfigData.value?.stored ?? null);
});

const activeEffective = computed<TenantModelConfigEffective | null>(() => {
  return isAdmin.value
    ? (tenantConfigData.value?.effective ?? null)
    : (userConfigData.value?.effective ?? null);
});

const hasSavedKey = computed(() => Boolean(activeStored.value?.has_custom_api_key));
const apiKeyMasked = computed(() => activeStored.value?.api_key_masked ?? null);

const userByokBlocked = computed(() => {
  return !isAdmin.value && Boolean(userConfigData.value?.user_byok_blocked);
});

const canEditMainForm = computed(() => {
  if (isAdmin.value) {
    return true;
  }
  return !userByokBlocked.value;
});

const canResetMainForm = computed(() => {
  // USER 在 allow_user_byok=false 时仍允许 DELETE 清除既有个人 Key
  return !saving.value;
});

const draftHasByokEndpoint = computed(() => {
  if (form.model_source !== 'BYOK') {
    return false;
  }
  const hasUrl = Boolean(form.custom_base_url.trim());
  const hasKey = Boolean(form.api_key.trim()) || (hasSavedKey.value && !form.clear_api_key);
  return hasUrl && hasKey;
});

const draftByokVisionComplete = computed(() => {
  return draftHasByokEndpoint.value && Boolean(form.vision_model.trim());
});

const draftByokTextOnlyIncomplete = computed(() => {
  return form.model_source === 'BYOK' && Boolean(form.text_model.trim()) && !form.vision_model.trim();
});

const showVisionFallbackNotice = computed(() => {
  return !form.require_byok_vision && !draftByokVisionComplete.value;
});

const showRequireByokIncompleteError = computed(() => {
  return form.require_byok_vision && !draftByokVisionComplete.value;
});

const effectiveVisionModelDisplay = computed(() => {
  return form.vision_model.trim() || activeEffective.value?.vision_model || '';
});

const visionFallbackChannel = computed(() => {
  return activeEffective.value?.vision_fallback_channel || 'demo/vision';
});

const visionFallbackEndpointHost = computed(() => {
  return activeEffective.value?.vision_fallback_endpoint_host || 'api.siliconflow.cn';
});

const canSave = computed(() => {
  if (!canEditMainForm.value) {
    return false;
  }
  if (saving.value) {
    return false;
  }
  if (showRequireByokIncompleteError.value) {
    return false;
  }
  return true;
});

const adminSelectedHasSavedKey = computed(() =>
  Boolean(selectedAdminUserDetail.value?.stored.has_custom_api_key),
);
const adminSelectedKeyMasked = computed(
  () => selectedAdminUserDetail.value?.stored.api_key_masked ?? null,
);
const adminSelectedRequireByokIncomplete = computed(() => {
  if (!adminUserForm.require_byok_vision) {
    return false;
  }
  if (adminUserForm.model_source !== 'BYOK') {
    return true;
  }
  const hasUrl = Boolean(adminUserForm.custom_base_url.trim());
  const hasKey =
    Boolean(adminUserForm.api_key.trim()) ||
    (adminSelectedHasSavedKey.value && !adminUserForm.clear_api_key);
  return !(hasUrl && hasKey && Boolean(adminUserForm.vision_model.trim()));
});

function syncDraftFromStored(target: ModelConfigDraft, s: TenantModelConfigStored): void {
  target.enabled = s.enabled;
  target.model_source = s.model_source === 'BYOK' ? 'BYOK' : 'CATALOG';
  target.preferred_channel_env = s.preferred_channel_env ?? '';
  target.text_model = s.text_model ?? '';
  target.vision_model = s.vision_model ?? '';
  target.custom_base_url = s.custom_base_url ?? '';
  target.api_key = '';
  target.clear_api_key = false;
  target.require_byok_vision = Boolean(s.require_byok_vision);
  target.default_tier = s.default_tier ?? '';
  target.default_max_steps = s.default_max_steps != null ? String(s.default_max_steps) : '';
  target.default_max_vision_calls =
    s.default_max_vision_calls != null ? String(s.default_max_vision_calls) : '';
  target.default_max_cost_rmb = s.default_max_cost_rmb ?? '';
  target.tenant_price_in_per_1k = s.tenant_price_in_per_1k ?? '';
  target.tenant_price_out_per_1k = s.tenant_price_out_per_1k ?? '';
}

async function loadData(): Promise<void> {
  loading.value = true;
  errorMsg.value = '';
  try {
    if (isAdmin.value) {
      const [catRes, cfgRes] = await Promise.all([
        fetchModelCatalog(),
        fetchTenantModelConfig(),
      ]);
      catalog.value = catRes;
      tenantConfigData.value = cfgRes;
      syncDraftFromStored(form, cfgRes.stored);
    } else {
      const [catRes, userRes] = await Promise.all([
        fetchModelCatalog(),
        fetchUserModelConfig(),
      ]);
      catalog.value = catRes;
      userConfigData.value = userRes;
      syncDraftFromStored(form, userRes.stored);
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载模型配置失败';
  } finally {
    loading.value = false;
  }
}

async function loadAdminUsersPage(offset = adminUsersOffset.value): Promise<void> {
  if (!isAdmin.value) {
    return;
  }
  adminUsersLoading.value = true;
  errorMsg.value = '';
  try {
    adminUsersOffset.value = Math.max(0, offset);
    adminUsersList.value = await fetchAdminUserModelConfigs(
      adminUsersLimit.value,
      adminUsersOffset.value,
    );
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载用户模型配置列表失败';
  } finally {
    adminUsersLoading.value = false;
  }
}

async function switchAdminTab(tab: 'global' | 'users'): Promise<void> {
  if (!isAdmin.value) {
    return;
  }
  activeAdminTab.value = tab;
  errorMsg.value = '';
  successMsg.value = '';
  if (tab === 'users' && !adminUsersList.value) {
    await loadAdminUsersPage(0);
  }
}

async function openAdminUserEditor(item: AdminUserModelConfigItem): Promise<void> {
  if (!isAdmin.value) {
    return;
  }
  selectedAdminUser.value = item;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const detail = await fetchAdminUserModelConfig(item.user_id);
    selectedAdminUserDetail.value = detail;
    syncDraftFromStored(adminUserForm, detail.stored);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '读取用户配置失败';
  }
}

async function handleSaveAdminUser(): Promise<void> {
  if (!isAdmin.value || !selectedAdminUser.value || adminUsersSaving.value) {
    return;
  }
  if (adminSelectedRequireByokIncomplete.value) {
    return;
  }
  adminUsersSaving.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    let apiKeyPayload: string | null | undefined = undefined;
    if (adminUserForm.clear_api_key) {
      apiKeyPayload = '';
    } else if (adminUserForm.api_key.trim()) {
      apiKeyPayload = adminUserForm.api_key.trim();
    }
    const detail = await updateAdminUserModelConfig(selectedAdminUser.value.user_id, {
      enabled: adminUserForm.enabled,
      preferred_channel_env: adminUserForm.preferred_channel_env || null,
      text_model: adminUserForm.text_model.trim() || null,
      vision_model: adminUserForm.vision_model.trim() || null,
      model_source: adminUserForm.model_source,
      require_byok_vision: adminUserForm.require_byok_vision,
      custom_base_url:
        adminUserForm.model_source === 'BYOK'
          ? (adminUserForm.custom_base_url.trim() || null)
          : null,
      api_key: apiKeyPayload,
      default_tier: adminUserForm.default_tier || null,
      default_max_steps: adminUserForm.default_max_steps.trim()
        ? Number(adminUserForm.default_max_steps.trim())
        : null,
      default_max_vision_calls: adminUserForm.default_max_vision_calls.trim()
        ? Number(adminUserForm.default_max_vision_calls.trim())
        : null,
      default_max_cost_rmb: adminUserForm.default_max_cost_rmb.trim() || null,
      tenant_price_in_per_1k: adminUserForm.tenant_price_in_per_1k.trim() || null,
      tenant_price_out_per_1k: adminUserForm.tenant_price_out_per_1k.trim() || null,
    });
    selectedAdminUserDetail.value = detail;
    syncDraftFromStored(adminUserForm, detail.stored);
    successMsg.value = `用户 ${selectedAdminUser.value.username} 的个人模型配置已保存并写入审计链`;
    await loadAdminUsersPage(adminUsersOffset.value);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '保存用户模型配置失败';
  } finally {
    adminUsersSaving.value = false;
  }
}

async function handleDeleteAdminUser(item: AdminUserModelConfigItem): Promise<void> {
  if (!isAdmin.value || adminUsersSaving.value) {
    return;
  }
  adminUsersSaving.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const detail = await deleteAdminUserModelConfig(item.user_id);
    if (selectedAdminUser.value?.user_id === item.user_id) {
      selectedAdminUserDetail.value = detail;
      syncDraftFromStored(adminUserForm, detail.stored);
    }
    successMsg.value = `已清除用户 ${item.username} 的个人模型配置并恢复继承全局默认`;
    await loadAdminUsersPage(adminUsersOffset.value);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '清除用户模型配置失败';
  } finally {
    adminUsersSaving.value = false;
  }
}

interface EndpointPreset {
  key: string;
  label: string;
  model_source: 'CATALOG' | 'BYOK';
  preferred_channel_env: '' | 'prod' | 'demo';
  custom_base_url: string;
  text_model: string;
  vision_model: string;
}

const ENDPOINT_PRESETS: EndpointPreset[] = [
  {
    key: 'catalog',
    label: '平台内置目录（系统默认 · 免 Key）',
    model_source: 'CATALOG',
    preferred_channel_env: '',
    custom_base_url: '',
    text_model: '',
    vision_model: '',
  },
  {
    key: 'custom-intranet',
    label: '企业内网（vLLM · Ollama · MaaS）',
    model_source: 'BYOK',
    preferred_channel_env: '',
    custom_base_url: 'http://10.0.2.81:3000/v1',
    text_model: 'DeepSeek-V4.1-Flash-1017',
    vision_model: 'DeepSeek-V4.1-Flash-1017',
  },
  {
    key: 'siliconflow',
    label: 'SiliconFlow（硅基流动）',
    model_source: 'BYOK',
    preferred_channel_env: '',
    custom_base_url: 'https://api.siliconflow.cn/v1',
    text_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
    vision_model: 'deepseek-ai/DeepSeek-V4.1-Flash',
  },
  {
    key: 'zhipu',
    label: '智谱开放平台（BigModel）',
    model_source: 'BYOK',
    preferred_channel_env: '',
    custom_base_url: 'https://open.bigmodel.cn/api/paas/v4',
    text_model: 'glm-5.3-flash',
    vision_model: 'glm-5.3-flash',
  },
  {
    key: 'deepseek',
    label: 'DeepSeek 官方开放平台',
    model_source: 'BYOK',
    preferred_channel_env: '',
    custom_base_url: 'https://api.deepseek.com',
    text_model: 'deepseek-chat',
    vision_model: '',
  },
  {
    key: 'kimi',
    label: 'Kimi（月之暗面 Moonshot）',
    model_source: 'BYOK',
    preferred_channel_env: '',
    custom_base_url: 'https://api.moonshot.cn/v1',
    text_model: 'kimi-k3.1-pro-highspeed',
    vision_model: '',
  },
  {
    key: 'qwen',
    label: '通义千问（阿里云百炼）',
    model_source: 'BYOK',
    preferred_channel_env: '',
    custom_base_url: 'https://maas.qianwenaiapi.com/compatible-mode/v1',
    text_model: 'qwen3.8-flash',
    vision_model: '',
  },
];

const selectedPresetKey = ref<string>('');

const currentProviderName = computed<string>(() => {
  const matched = ENDPOINT_PRESETS.find((p) => {
    if (p.model_source !== form.model_source) {
      return false;
    }
    if (p.model_source === 'CATALOG') {
      return !form.custom_base_url.trim();
    }
    return p.custom_base_url === form.custom_base_url.trim();
  });
  return matched ? matched.label : '自定义 / 手动填写';
});

function applyEndpointPreset(p: EndpointPreset): void {
  if (!canEditMainForm.value) {
    return;
  }
  selectedPresetKey.value = p.key;
  form.model_source = p.model_source;
  form.preferred_channel_env = p.preferred_channel_env;
  form.custom_base_url = p.custom_base_url;
  form.text_model = p.text_model;
  form.vision_model = p.vision_model;
  successMsg.value =
    p.model_source === 'CATALOG'
      ? '已切换为平台内置目录（系统默认路由）'
      : `已填充模板：${p.label}（仍需填写 API Key）`;
  errorMsg.value = '';
}

async function handleProbe(channelKind: 'text' | 'vision'): Promise<void> {
  if (!canEditMainForm.value) {
    return;
  }
  probing.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const payload = {
      preferred_channel_env: form.preferred_channel_env || null,
      text_model: form.text_model.trim() || null,
      vision_model: form.vision_model.trim() || null,
      channel_kind: channelKind,
      model_source: form.model_source,
      custom_base_url:
        form.model_source === 'BYOK' ? (form.custom_base_url.trim() || null) : null,
      api_key: form.api_key.trim() || null,
    };
    const res = isAdmin.value
      ? await probeTenantModelConfig(payload)
      : await probeUserModelConfig(payload);
    probeResult.value = res;
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '模型探活失败';
  } finally {
    probing.value = false;
  }
}

async function handleSave(): Promise<void> {
  if (!canSave.value) {
    return;
  }
  saving.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    let apiKeyPayload: string | null | undefined = undefined;
    if (form.clear_api_key) {
      apiKeyPayload = '';
    } else if (form.api_key.trim()) {
      apiKeyPayload = form.api_key.trim();
    }

    if (isAdmin.value) {
      const res = await updateTenantModelConfig({
        enabled: form.enabled,
        preferred_channel_env: form.preferred_channel_env || null,
        text_model: form.text_model.trim() || null,
        vision_model: form.vision_model.trim() || null,
        model_source: form.model_source,
        require_byok_vision: form.require_byok_vision,
        custom_base_url:
          form.model_source === 'BYOK' ? (form.custom_base_url.trim() || null) : null,
        api_key: apiKeyPayload,
        default_tier: form.default_tier || null,
        default_max_steps: form.default_max_steps.trim()
          ? Number(form.default_max_steps.trim())
          : null,
        default_max_vision_calls: form.default_max_vision_calls.trim()
          ? Number(form.default_max_vision_calls.trim())
          : null,
        default_max_cost_rmb: form.default_max_cost_rmb.trim() || null,
        tenant_price_in_per_1k: form.tenant_price_in_per_1k.trim() || null,
        tenant_price_out_per_1k: form.tenant_price_out_per_1k.trim() || null,
      });
      tenantConfigData.value = res;
      syncDraftFromStored(form, res.stored);
      successMsg.value = '租户全局默认模型配置已保存并同步写入审计链';
    } else {
      const res = await updateUserModelConfig({
        enabled: form.enabled,
        preferred_channel_env: form.preferred_channel_env || null,
        text_model: form.text_model.trim() || null,
        vision_model: form.vision_model.trim() || null,
        model_source: form.model_source,
        require_byok_vision: form.require_byok_vision,
        custom_base_url:
          form.model_source === 'BYOK' ? (form.custom_base_url.trim() || null) : null,
        api_key: apiKeyPayload,
        default_tier: form.default_tier || null,
        default_max_steps: form.default_max_steps.trim()
          ? Number(form.default_max_steps.trim())
          : null,
        default_max_vision_calls: form.default_max_vision_calls.trim()
          ? Number(form.default_max_vision_calls.trim())
          : null,
        default_max_cost_rmb: form.default_max_cost_rmb.trim() || null,
      });
      userConfigData.value = res;
      syncDraftFromStored(form, res.stored);
      successMsg.value = '个人模型配置已保存并同步写入审计链';
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '保存模型配置失败';
  } finally {
    saving.value = false;
  }
}

async function handleReset(): Promise<void> {
  if (!canResetMainForm.value) {
    return;
  }
  saving.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    if (isAdmin.value) {
      const res = await deleteTenantModelConfig();
      tenantConfigData.value = res;
      syncDraftFromStored(form, res.stored);
      probeResult.value = null;
      successMsg.value = '已解绑全局默认自定义模型配置并回落系统默认路由';
    } else {
      const res = await deleteUserModelConfig();
      userConfigData.value = res;
      syncDraftFromStored(form, res.stored);
      probeResult.value = null;
      successMsg.value = '已清除个人模型配置与密钥，恢复继承管理员全局默认';
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '重置模型配置失败';
  } finally {
    saving.value = false;
  }
}

async function handleLogout(): Promise<void> {
  cockpit.resetWorkspace();
  auth.logout();
  await router.push('/login');
}

onMounted(() => {
  void loadData();
});
</script>

<template>
  <div class="view-shell" data-testid="model-config-view">
    <TopNavShell @logout="handleLogout" />
    <main class="view-container">
      <div class="view-header-row">
        <div>
          <h1 class="view-title">
            {{ isAdmin ? '租户模型与 BYOK 网关配置台' : '我的模型与 BYOK 配置' }}
          </h1>
          <p class="view-subtitle">
            <template v-if="isAdmin">
              支持维护管理员全局默认模型配置与按用户查看/管理个人配置；包含平台目录模板、BYOK 端点、视觉数据流向披露与 /probe 连通性验证
            </template>
            <template v-else>
              配置仅在当前账号生效；未配置时自动继承管理员全局默认。API Key 加密落库且绝不明文回显
            </template>
          </p>
        </div>

        <div class="header-badges">
          <span
            v-if="catalog?.strict_inner_model_only"
            class="badge badge-danger"
            data-testid="strict-inner-lock-badge"
          >
            STRICT_INNER_MODEL_ONLY 已锁定 prod 内网通道
          </span>
          <span
            v-if="!isAdmin && userConfigData && userConfigData.inheriting_tenant_default && !userByokBlocked"
            class="badge badge-sky"
            data-testid="inheriting-tenant-default-badge"
          >
            当前状态：继承全局默认
          </span>
          <span
            v-if="!isAdmin && userConfigData && !userConfigData.inheriting_tenant_default && !userByokBlocked"
            class="badge badge-ok"
            data-testid="personal-config-active-badge"
          >
            当前状态：个人配置已生效（USER_CUSTOM）
          </span>
          <span
            v-if="apiKeyMasked && (!isAdmin || activeAdminTab === 'global')"
            class="badge badge-ok mono"
            data-testid="stored-key-masked"
          >
            已存密钥: {{ apiKeyMasked }}
          </span>
        </div>
      </div>

      <div v-if="isAdmin" class="subtab-bar" data-testid="model-config-admin-tabs">
        <button
          type="button"
          class="btn"
          :class="{ 'btn-primary': activeAdminTab === 'global' }"
          data-testid="tab-global-default"
          @click="switchAdminTab('global')"
        >
          全局默认
        </button>
        <button
          type="button"
          class="btn"
          :class="{ 'btn-primary': activeAdminTab === 'users' }"
          data-testid="tab-user-configs"
          @click="switchAdminTab('users')"
        >
          按用户管理
        </button>
      </div>

      <div
        v-if="userByokBlocked"
        class="notice-box notice-warn"
        data-testid="user-byok-disabled-notice"
      >
        <strong>个人自定义模型配置已停用（USER_BYOK_DISABLED）：</strong>
        管理员已关闭普通用户自带模型/Key 开关（allow_user_byok=false），当前整行个人配置不参与路由，统一继承租户全局默认；你仍可查看生效配置或点击下方按钮清除既有个人密钥。
      </div>

      <div v-if="errorMsg" class="state-error" data-testid="model-config-error">
        <span>{{ errorMsg }}</span>
      </div>
      <div v-if="successMsg" class="state-ok" data-testid="model-config-success">
        <span>{{ successMsg }}</span>
      </div>

      <section v-if="loading && !activeEffective" class="panel-card" data-testid="model-config-loading">
        正在加载模型目录与生效配置...
      </section>

      <!-- ADMIN · 按用户管理子页签 -->
      <section
        v-else-if="isAdmin && activeAdminTab === 'users'"
        class="admin-users-section"
        data-testid="admin-user-configs-panel"
      >
        <div class="panel-card">
          <div class="subhead-row">
            <div>
              <h2 class="panel-title">
                租户内用户个人模型配置（共 {{ adminUsersList?.total ?? 0 }} 人）
              </h2>
              <p class="panel-desc">
                仅展示脱敏密钥掩码与生效来源；单价字段仅 ADMIN 可维护，普通用户个人保存接口不可写入。
              </p>
            </div>
            <div class="header-badges">
              <span
                class="badge"
                :class="adminUsersList?.allow_user_byok !== false ? 'badge-ok' : 'badge-danger'"
                data-testid="admin-allow-user-byok-badge"
              >
                allow_user_byok={{ adminUsersList?.allow_user_byok !== false ? 'true' : 'false' }}
              </span>
              <button
                type="button"
                class="btn btn-sm"
                :disabled="adminUsersLoading"
                data-testid="admin-refresh-user-configs-btn"
                @click="loadAdminUsersPage(adminUsersOffset)"
              >
                刷新列表
              </button>
            </div>
          </div>

          <div v-if="adminUsersLoading && !adminUsersList" class="state-box">
            正在加载用户个人模型配置...
          </div>

          <table v-else class="data-table" data-testid="admin-user-configs-table">
            <thead>
              <tr>
                <th>用户</th>
                <th>角色</th>
                <th>配置状态</th>
                <th>生效模型 / 来源</th>
                <th>已存密钥掩码</th>
                <th>自报单价（入/出）</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="item in adminUsersList?.items ?? []"
                :key="item.user_id"
                :data-testid="`admin-user-row-${item.user_id}`"
              >
                <td>
                  <div class="mono">{{ item.username }}</div>
                  <div class="muted-text">{{ item.display_name }} ({{ item.user_id }})</div>
                </td>
                <td class="mono">{{ item.role }}</td>
                <td>
                  <span v-if="item.user_byok_blocked" class="badge badge-danger">策略已禁用·继承默认</span>
                  <span v-else-if="!item.inheriting_tenant_default" class="badge badge-ok">个人配置生效</span>
                  <span v-else class="badge badge-sky">继承全局默认</span>
                </td>
                <td class="mono">
                  <div>{{ item.effective.model_source }} / {{ item.effective.text_model }}</div>
                  <div class="muted-text">
                    vision={{ item.effective.vision_model }} ({{ item.effective.vision_route_source }})
                  </div>
                </td>
                <td class="mono">{{ item.stored.api_key_masked || '未配置' }}</td>
                <td class="mono">
                  {{ item.stored.tenant_price_in_per_1k || '-' }} / {{ item.stored.tenant_price_out_per_1k || '-' }}
                </td>
                <td class="row-actions">
                  <button
                    type="button"
                    class="btn btn-sm"
                    :data-testid="`admin-edit-user-cfg-${item.user_id}`"
                    @click="openAdminUserEditor(item)"
                  >
                    管理配置
                  </button>
                  <button
                    type="button"
                    class="btn btn-sm btn-danger"
                    :disabled="adminUsersSaving || !item.stored.configured"
                    :data-testid="`admin-delete-user-cfg-${item.user_id}`"
                    @click="handleDeleteAdminUser(item)"
                  >
                    清除
                  </button>
                </td>
              </tr>
            </tbody>
          </table>

          <div
            v-if="adminUsersList && adminUsersList.total > adminUsersLimit"
            class="pagination-row"
            data-testid="admin-user-configs-pagination"
          >
            <button
              type="button"
              class="btn btn-sm"
              :disabled="adminUsersOffset <= 0 || adminUsersLoading"
              @click="loadAdminUsersPage(Math.max(0, adminUsersOffset - adminUsersLimit))"
            >
              上一页
            </button>
            <span class="muted-text mono">
              {{ adminUsersOffset + 1 }}-{{ Math.min(adminUsersOffset + adminUsersLimit, adminUsersList.total) }} / {{ adminUsersList.total }}
            </span>
            <button
              type="button"
              class="btn btn-sm"
              :disabled="adminUsersOffset + adminUsersLimit >= adminUsersList.total || adminUsersLoading"
              @click="loadAdminUsersPage(adminUsersOffset + adminUsersLimit)"
            >
              下一页
            </button>
          </div>
        </div>

        <div
          v-if="selectedAdminUser && selectedAdminUserDetail"
          class="panel-card"
          data-testid="admin-user-editor"
        >
          <div class="subhead-row">
            <h2 class="panel-title">
              编辑用户配置：{{ selectedAdminUser.username }}（{{ selectedAdminUser.user_id }}）
            </h2>
            <span v-if="adminSelectedKeyMasked" class="badge badge-ok mono" data-testid="admin-user-key-masked">
              已存密钥: {{ adminSelectedKeyMasked }}
            </span>
          </div>

          <div class="form-grid">
            <label class="checkbox-row">
              <input
                v-model="adminUserForm.enabled"
                type="checkbox"
                data-testid="admin-user-enabled-checkbox"
              />
              <span>启用该用户个人配置覆盖</span>
            </label>

            <div class="field-row">
              <label class="field-label" for="admin-u-source">模型来源（model_source）</label>
              <select
                id="admin-u-source"
                v-model="adminUserForm.model_source"
                class="select-control"
                data-testid="admin-user-source-select"
              >
                <option value="CATALOG">CATALOG · 平台内置目录</option>
                <option value="BYOK">BYOK · 自定义 OpenAI 兼容端点</option>
              </select>
            </div>

            <div class="field-row">
              <label class="field-label" for="admin-u-env">平台内置通道环境</label>
              <select
                id="admin-u-env"
                v-model="adminUserForm.preferred_channel_env"
                class="select-control"
                :disabled="Boolean(catalog?.strict_inner_model_only)"
                data-testid="admin-user-env-select"
              >
                <option value="">跟随租户/系统默认</option>
                <option value="prod">prod · 企业内网网关</option>
                <option value="demo">demo · 硅基流动</option>
              </select>
            </div>

            <div v-if="adminUserForm.model_source === 'BYOK'" class="field-row">
              <label class="field-label" for="admin-u-url">Base URL（HTTPS / 白名单内网）</label>
              <input
                id="admin-u-url"
                v-model="adminUserForm.custom_base_url"
                type="text"
                class="input-control mono"
                placeholder="https://api.example.com/v1"
                data-testid="admin-user-base-url-input"
              />
            </div>

            <div v-if="adminUserForm.model_source === 'BYOK'" class="field-row">
              <label class="field-label" for="admin-u-key">
                个人 API Key（{{ adminSelectedKeyMasked ? `已保存 ${adminSelectedKeyMasked}，留空保持原密钥` : 'AES-256-GCM 独立 AAD 加密' }}）
              </label>
              <input
                id="admin-u-key"
                v-model="adminUserForm.api_key"
                type="password"
                autocomplete="new-password"
                class="input-control mono"
                data-testid="admin-user-api-key-input"
              />
              <label v-if="adminSelectedHasSavedKey" class="checkbox-row">
                <input
                  v-model="adminUserForm.clear_api_key"
                  type="checkbox"
                  data-testid="admin-user-clear-key-checkbox"
                />
                <span>清空该用户已保存的个人 BYOK Key</span>
              </label>
            </div>

            <div class="field-row">
              <label class="field-label" for="admin-u-text">文本/规划模型（text_model）</label>
              <input
                id="admin-u-text"
                v-model="adminUserForm.text_model"
                type="text"
                class="input-control mono"
                data-testid="admin-user-text-model-input"
              />
            </div>

            <div class="field-row">
              <label class="field-label" for="admin-u-vision">视觉/多模态模型（vision_model）</label>
              <input
                id="admin-u-vision"
                v-model="adminUserForm.vision_model"
                type="text"
                class="input-control mono"
                data-testid="admin-user-vision-model-input"
              />
            </div>

            <label class="checkbox-row">
              <input
                v-model="adminUserForm.require_byok_vision"
                type="checkbox"
                data-testid="admin-user-require-byok-vision"
              />
              <span>强制视觉仅走 BYOK（require_byok_vision）</span>
            </label>

            <div class="field-row">
              <label class="field-label" for="admin-u-pin">输入单价（元 / 1K Tokens，仅 ADMIN 可维护）</label>
              <input
                id="admin-u-pin"
                v-model="adminUserForm.tenant_price_in_per_1k"
                type="text"
                class="input-control mono"
                placeholder="如 0.0020"
                data-testid="admin-user-price-in-input"
              />
            </div>

            <div class="field-row">
              <label class="field-label" for="admin-u-pout">输出单价（元 / 1K Tokens，仅 ADMIN 可维护）</label>
              <input
                id="admin-u-pout"
                v-model="adminUserForm.tenant_price_out_per_1k"
                type="text"
                class="input-control mono"
                placeholder="如 0.0080"
                data-testid="admin-user-price-out-input"
              />
            </div>

            <div class="field-row">
              <label class="field-label" for="admin-u-tier">默认降级档位</label>
              <select
                id="admin-u-tier"
                v-model="adminUserForm.default_tier"
                class="select-control"
                data-testid="admin-user-tier-select"
              >
                <option value="">跟随租户/平台默认</option>
                <option value="fast">fast</option>
                <option value="balanced">balanced</option>
                <option value="precision">precision</option>
              </select>
            </div>

            <div class="field-row">
              <label class="field-label" for="admin-u-cost">单任务预算封顶（元）</label>
              <input
                id="admin-u-cost"
                v-model="adminUserForm.default_max_cost_rmb"
                type="text"
                class="input-control mono"
                placeholder="如 2.0000"
                data-testid="admin-user-max-cost-input"
              />
            </div>
          </div>

          <div class="action-bar">
            <button
              type="button"
              class="btn btn-primary"
              :disabled="adminUsersSaving || adminSelectedRequireByokIncomplete"
              data-testid="admin-user-save-btn"
              @click="handleSaveAdminUser"
            >
              {{ adminUsersSaving ? '保存中...' : '保存该用户配置' }}
            </button>
            <button
              type="button"
              class="btn btn-danger"
              :disabled="adminUsersSaving"
              data-testid="admin-user-reset-btn"
              @click="handleDeleteAdminUser(selectedAdminUser)"
            >
              清除并恢复继承全局默认
            </button>
            <button
              type="button"
              class="btn"
              @click="selectedAdminUser = null; selectedAdminUserDetail = null"
            >
              收起
            </button>
          </div>
        </div>
      </section>

      <!-- 主表单区：ADMIN 处于「全局默认」页签，或 USER 处于「我的模型配置」 -->
      <div v-else class="config-grid">
        <section class="panel-card">
          <h2 class="panel-title">1. 快捷填充模板</h2>
          <p class="panel-desc">
            点击一键回填端点与模型；任何 OpenAI 兼容厂商均可手动填写。配置未生效或调用失败时自动回退平台默认路由，密钥仍需手动填写且绝不明文回显。
          </p>
          <div class="catalog-list" data-testid="model-preset-bar">
            <button
              v-for="p in ENDPOINT_PRESETS"
              :key="p.key"
              type="button"
              class="btn btn-sm catalog-btn"
              :class="{ 'btn-primary': selectedPresetKey === p.key }"
              :disabled="!canEditMainForm"
              :data-testid="`preset-tpl-${p.key}`"
              @click="applyEndpointPreset(p)"
            >
              <span>{{ p.label }}</span>
            </button>
            <span class="provider-tag muted-text">当前服务商：{{ currentProviderName }}</span>
          </div>

          <h2 class="panel-title" style="margin-top: 16px;">2. 路由模式与端点凭据</h2>
          <div class="form-grid">
            <label class="checkbox-row">
              <input
                v-model="form.enabled"
                type="checkbox"
                :disabled="!canEditMainForm"
                data-testid="model-enabled-checkbox"
              />
              <span>{{ isAdmin ? '启用租户级全局默认覆盖配置' : '启用个人模型覆盖配置（关闭则继承全局默认）' }}</span>
            </label>

            <div class="field-row">
              <label class="field-label" for="model-source-select">模型来源（model_source）</label>
              <select
                id="model-source-select"
                v-model="form.model_source"
                class="select-control"
                :disabled="!canEditMainForm"
                data-testid="model-source-select"
              >
                <option value="CATALOG">CATALOG · 平台内置目录</option>
                <option value="BYOK">BYOK · 自定义 OpenAI 兼容端点</option>
              </select>
            </div>

            <div class="field-row">
              <label class="field-label" for="channel-env-select">平台内置通道环境</label>
              <select
                id="channel-env-select"
                v-model="form.preferred_channel_env"
                class="select-control"
                :disabled="Boolean(catalog?.strict_inner_model_only) || !canEditMainForm"
                data-testid="preferred-channel-env-select"
              >
                <option value="">{{ isAdmin ? '跟随系统默认' : '跟随租户/系统默认' }}</option>
                <option value="prod">prod · 企业内网网关</option>
                <option value="demo">demo · 硅基流动</option>
              </select>
            </div>

            <div v-if="form.model_source === 'BYOK'" class="field-row">
              <label class="field-label" for="custom-base-url">Base URL（HTTPS / 白名单内网）</label>
              <input
                id="custom-base-url"
                v-model="form.custom_base_url"
                type="text"
                class="input-control mono"
                :disabled="!canEditMainForm"
                placeholder="https://api.example.com/v1"
                data-testid="custom-base-url-input"
              />
            </div>

            <div v-if="form.model_source === 'BYOK'" class="field-row">
              <label class="field-label" for="byok-api-key">
                API Key（{{ apiKeyMasked ? `当前已保存 ${apiKeyMasked}，绝不明文回显` : 'AES-256-GCM 静态加密存储' }}）
              </label>
              <input
                id="byok-api-key"
                v-model="form.api_key"
                type="password"
                autocomplete="new-password"
                class="input-control mono"
                :disabled="!canEditMainForm"
                :placeholder="apiKeyMasked ? `已保存 ${apiKeyMasked}，留空保持原密钥` : (isAdmin ? '请输入租户自备 API Key' : '请输入个人自备 API Key')"
                data-testid="byok-api-key-input"
              />
              <label v-if="hasSavedKey" class="checkbox-row">
                <input
                  v-model="form.clear_api_key"
                  type="checkbox"
                  :disabled="!canEditMainForm"
                  data-testid="clear-api-key-checkbox"
                />
                <span>清空已保存的 BYOK API Key</span>
              </label>
            </div>

            <div class="field-row">
              <label class="field-label" for="text-model-input">文本/规划模型（text_model）</label>
              <input
                id="text-model-input"
                v-model="form.text_model"
                type="text"
                class="input-control mono"
                :disabled="!canEditMainForm"
                placeholder="如 deepseek-ai/DeepSeek-V4.1-Flash 或自定义模型名"
                data-testid="text-model-input"
              />
            </div>

            <div class="field-row">
              <label class="field-label" for="vision-model-input">视觉/多模态模型（需支持图像输入）</label>
              <input
                id="vision-model-input"
                v-model="form.vision_model"
                type="text"
                class="input-control mono"
                :disabled="!canEditMainForm"
                placeholder="留空则按 require_byok_vision 决定是否回落平台；可与 text_model 填同一多模态模型"
                data-testid="vision-model-input"
              />
            </div>
          </div>

          <div
            v-if="showVisionFallbackNotice"
            class="notice-box notice-warn"
            data-testid="vision-fallback-notice"
          >
            <strong>视觉数据流向说明：</strong>
            视觉步骤将使用平台内置视觉通道 <code class="mono">{{ visionFallbackChannel }}</code>，页面截图会发送至
            <code class="mono">{{ visionFallbackEndpointHost }}</code>
          </div>

          <div
            v-if="draftByokTextOnlyIncomplete"
            class="notice-box notice-warn"
            data-testid="byok-text-only-notice"
          >
            当前仅配置了 BYOK 文本模型（未完成 BYOK 视觉模型配置），绝不等同于多模态全能配置，请注意视觉截图流向或开启下方严格阻断开关。
          </div>

          <div class="toggle-card">
            <label class="checkbox-row">
              <input
                v-model="form.require_byok_vision"
                type="checkbox"
                :disabled="!canEditMainForm"
                data-testid="require-byok-vision-toggle"
              />
              <strong>强制视觉仅走 BYOK（require_byok_vision）</strong>
            </label>
            <p class="panel-desc" data-testid="require-byok-vision-notice">
              开启后视觉步骤只能走 BYOK 视觉路由；缺少 vision_model / custom_base_url / BYOK Key 将直接失败
              <code class="mono">VISION_BYOK_REQUIRED</code>，不回落平台。
            </p>
            <div
              v-if="showRequireByokIncompleteError"
              class="state-error"
              data-testid="vision-byok-incomplete-error"
            >
              VISION_BYOK_REQUIRED：已开启强制 BYOK 视觉，但缺少完整 BYOK 视觉路由（需同时具备 custom_base_url、API Key 与 vision_model），不允许保存或回落平台。
            </div>
          </div>

          <div
            v-if="effectiveVisionModelDisplay"
            class="notice-box notice-info"
            data-testid="vision-probe-disclaimer"
          >
            测速只验证连通性与模型存在，不证明支持视觉；请用真实截图验证。
          </div>

          <h2 class="panel-title" style="margin-top: 16px;">
            {{ isAdmin ? '3. 租户自填单价与降级预算封顶（可选）' : '3. 降级档位与单任务预算封顶（可选）' }}
          </h2>
          <p v-if="isAdmin" class="panel-desc">
            以下单价用于估算租户侧内部参考成本（tenant_cost_source=SELF_REPORTED），不作为对账或结算依据；留空时 BYOK 任务计为“未计量”。
          </p>
          <p v-else class="panel-desc">
            个人配置可自定义默认档位与不超过平台上限的单任务预算封顶；BYOK 估算单价统一由管理员维护。
          </p>
          <div class="two-col-grid">
            <div v-if="isAdmin" class="field-row">
              <label class="field-label" for="price-in">输入单价（元 / 1K Tokens，Decimal 4 位）</label>
              <input
                id="price-in"
                v-model="form.tenant_price_in_per_1k"
                type="text"
                class="input-control mono"
                placeholder="如 0.0020"
                data-testid="tenant-price-in-input"
              />
            </div>
            <div v-if="isAdmin" class="field-row">
              <label class="field-label" for="price-out">输出单价（元 / 1K Tokens，Decimal 4 位）</label>
              <input
                id="price-out"
                v-model="form.tenant_price_out_per_1k"
                type="text"
                class="input-control mono"
                placeholder="如 0.0080"
                data-testid="tenant-price-out-input"
              />
            </div>
            <div class="field-row">
              <label class="field-label" for="default-tier-select">默认降级档位</label>
              <select
                id="default-tier-select"
                v-model="form.default_tier"
                class="select-control"
                :disabled="!canEditMainForm"
                data-testid="default-tier-select"
              >
                <option value="">{{ isAdmin ? '跟随平台默认' : '跟随租户/平台默认' }}</option>
                <option value="fast">fast</option>
                <option value="balanced">balanced</option>
                <option value="precision">precision</option>
              </select>
            </div>
            <div class="field-row">
              <label class="field-label" for="default-max-cost">单任务预算封顶（元，不得超全局上限）</label>
              <input
                id="default-max-cost"
                v-model="form.default_max_cost_rmb"
                type="text"
                class="input-control mono"
                :disabled="!canEditMainForm"
                placeholder="如 2.0000"
                data-testid="default-max-cost-input"
              />
            </div>
          </div>

          <div class="action-bar">
            <button
              type="button"
              class="btn"
              :disabled="probing || !canEditMainForm"
              data-testid="probe-text-btn"
              @click="handleProbe('text')"
            >
              {{ probing ? '探测中...' : '测试连通性（text）' }}
            </button>
            <button
              type="button"
              class="btn"
              :disabled="probing || !canEditMainForm"
              data-testid="probe-vision-btn"
              @click="handleProbe('vision')"
            >
              {{ probing ? '探测中...' : '测试连通性（vision）' }}
            </button>
            <button
              type="button"
              class="btn btn-primary"
              :disabled="!canSave"
              data-testid="save-model-config-btn"
              @click="handleSave"
            >
              {{ saving ? '保存中...' : (isAdmin ? '保存配置' : '保存我的配置') }}
            </button>
            <button
              type="button"
              class="btn btn-danger"
              :disabled="!canResetMainForm"
              data-testid="reset-model-config-btn"
              @click="handleReset"
            >
              {{ isAdmin ? '解绑并恢复默认' : '清除个人配置并继承默认' }}
            </button>
          </div>
        </section>

        <aside class="panel-card">
          <h2 class="panel-title">4. 连通性探测回执（/probe）与生效路由</h2>
          <div v-if="probeResult" class="probe-card" data-testid="probe-result-card">
            <div class="probe-meta">
              <span :class="probeResult.ok ? 'badge badge-ok' : 'badge badge-danger'" data-testid="probe-ok-badge">
                ok={{ probeResult.ok }}
              </span>
              <span class="badge badge-sky mono" data-testid="probe-latency">
                latency={{ probeResult.latency_ms }}ms
              </span>
              <span class="badge badge-violet mono" data-testid="probe-model-present">
                model_present={{ probeResult.model_present === null ? 'null' : String(probeResult.model_present) }}
              </span>
            </div>
            <div class="mono muted-text">
              channel={{ probeResult.effective_channel }} | model={{ probeResult.effective_model }} | endpoint={{ probeResult.target_endpoint }}
            </div>
            <p class="probe-msg" data-testid="probe-message">{{ probeResult.message }}</p>
            <div
              v-if="probeResult.model_present === false"
              class="state-error"
              data-testid="probe-model-missing-alert"
            >
              目标模型不在 provider 模型列表，严禁伪造为已验证。
            </div>
            <div v-if="probeResult.models.length > 0" class="probe-models-box" data-testid="probe-models-list">
              <div class="field-label">Provider 返回模型列表（{{ probeResult.models.length }} 个）：</div>
              <div class="mono models-chips">
                <span v-for="m in probeResult.models" :key="m" class="chip">{{ m }}</span>
              </div>
            </div>
          </div>
          <div v-else class="state-box" data-testid="probe-empty-hint">
            尚未执行连通性探测；点击左侧“测试连通性”可核验目标端点与 /models 列表（绝不回显密钥，且测速不代表支持视觉）。
          </div>

          <h2 class="panel-title" style="margin-top: 16px;">
            {{ isAdmin ? '当前租户生效快照' : '当前账号生效快照' }}
          </h2>
          <table v-if="activeEffective" class="data-table" data-testid="effective-config-table">
            <tbody>
              <tr>
                <th>生效来源 / 通道</th>
                <td class="mono">
                  {{ activeEffective.model_source }} / {{ activeEffective.channel_env }}
                  <span v-if="activeEffective.field_sources.channel_env" class="chip">
                    {{ activeEffective.field_sources.channel_env }}
                  </span>
                </td>
              </tr>
              <tr>
                <th>text_model</th>
                <td class="mono">
                  {{ activeEffective.text_model }}
                  <span v-if="activeEffective.field_sources.text_model" class="chip">
                    {{ activeEffective.field_sources.text_model }}
                  </span>
                </td>
              </tr>
              <tr>
                <th>vision_model / 路由</th>
                <td class="mono">
                  {{ activeEffective.vision_model }} ({{ activeEffective.vision_route_source }})
                  <span v-if="activeEffective.field_sources.vision_model" class="chip">
                    {{ activeEffective.field_sources.vision_model }}
                  </span>
                </td>
              </tr>
              <tr>
                <th>require_byok_vision</th>
                <td class="mono">{{ activeEffective.require_byok_vision }}</td>
              </tr>
              <tr>
                <th>回落视觉通道 Host</th>
                <td class="mono">{{ activeEffective.vision_fallback_channel }} → {{ activeEffective.vision_fallback_endpoint_host }}</td>
              </tr>
              <tr>
                <th>默认档位 / 预算封顶</th>
                <td class="mono">
                  {{ activeEffective.default_tier }} / ¥{{ activeEffective.default_max_cost_rmb }}
                  <span v-if="activeEffective.field_sources.default_tier" class="chip">
                    {{ activeEffective.field_sources.default_tier }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>

          <div
            v-if="!isAdmin && userConfigData"
            class="tenant-default-box"
            data-testid="tenant-default-summary"
          >
            <h3 class="panel-subtitle">管理员全局默认（未配置个人覆盖时自动继承）</h3>
            <div class="mono muted-text">
              来源={{ userConfigData.tenant_default.model_source }} / {{ userConfigData.tenant_default.channel_env }}
            </div>
            <div class="mono muted-text">
              text={{ userConfigData.tenant_default.text_model }} | vision={{ userConfigData.tenant_default.vision_model }} ({{ userConfigData.tenant_default.vision_route_source }})
            </div>
            <div class="mono muted-text">
              tier={{ userConfigData.tenant_default.default_tier }} | cap=¥{{ userConfigData.tenant_default.default_max_cost_rmb }}
            </div>
          </div>
        </aside>
      </div>
    </main>
  </div>
</template>

<style scoped>
.config-grid {
  display: grid;
  grid-template-columns: 1.45fr 1fr;
  gap: 16px;
}

@media (max-width: 1120px) {
  .config-grid {
    grid-template-columns: 1fr;
  }
}

.header-badges {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}

.subtab-bar {
  display: flex;
  gap: 8px;
  margin-bottom: 12px;
}

.subhead-row {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 10px;
}

.admin-users-section {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.pagination-row {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-top: 12px;
}

.row-actions {
  display: flex;
  gap: 6px;
}

.panel-title {
  margin: 0 0 6px;
  font-size: 15px;
  font-weight: 700;
  color: var(--text-primary);
}

.panel-subtitle {
  margin: 0 0 6px;
  font-size: 13px;
  font-weight: 600;
  color: var(--text-primary);
}

.panel-desc {
  margin: 0 0 10px;
  font-size: 12px;
  color: var(--text-muted);
}

.catalog-list {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.catalog-btn {
  display: inline-flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  text-align: left;
}

.form-grid,
.two-col-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 12px;
}

.field-row {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.checkbox-row {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  color: var(--text-primary);
  grid-column: 1 / -1;
}

.notice-box {
  margin-top: 12px;
  margin-bottom: 12px;
  padding: 10px 12px;
  border-radius: 8px;
  font-size: 12px;
  border: 1px solid var(--border-subtle);
}

.notice-warn {
  background: #fffbeb;
  border-color: #fde68a;
  color: #92400e;
}

.notice-info {
  background: #eff6ff;
  border-color: #bfdbfe;
  color: #1e40af;
}

.toggle-card {
  margin-top: 12px;
  padding: 10px 12px;
  border: 1px solid var(--border-subtle);
  border-radius: 8px;
  background: var(--bg-panel);
}

.tenant-default-box {
  margin-top: 14px;
  padding: 10px 12px;
  border-radius: 8px;
  border: 1px solid var(--border-subtle);
  background: var(--bg-panel);
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.action-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 16px;
}

.probe-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  border-radius: 8px;
  border: 1px solid var(--border-subtle);
  background: var(--bg-panel);
}

.probe-meta {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}

.probe-msg {
  margin: 0;
  font-size: 12px;
  color: var(--text-primary);
}

.models-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 4px;
}

.chip {
  padding: 2px 7px;
  border-radius: 5px;
  background: var(--bg-card);
  border: 1px solid var(--border-subtle);
  font-size: 11px;
  margin-left: 4px;
}

.state-ok {
  padding: 10px 12px;
  border-radius: 8px;
  background: #f0fdf4;
  border: 1px solid #bbf7d0;
  color: #166534;
  font-size: 13px;
}
</style>
