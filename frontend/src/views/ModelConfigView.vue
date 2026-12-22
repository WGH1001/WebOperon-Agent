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
import {
  extractHostFromUrl,
  formatChannelEnv,
  formatCostBudgetLimit,
  formatFieldSource,
  formatLocalDateTime,
  formatModelSource,
  formatRoleLabel,
  formatStepBudgetLimit,
  formatTierMode,
  formatTokenBudgetLimit,
  formatVisionBudgetLimit,
  formatVisionRouteSource,
} from '../utils/formatters';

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
const adminOwnConfigData = ref<UserModelConfigResponse | null>(null);
const probeResult = ref<TenantModelProbeResponse | null>(null);
const probeModelSearch = ref('');
const probeFillTarget = ref<'text' | 'vision'>('text');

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
  unlimited_max_steps: boolean;
  default_max_vision_calls: string;
  unlimited_max_vision_calls: boolean;
  default_max_total_tokens: string;
  unlimited_max_tokens: boolean;
  default_max_cost_rmb: string;
  unlimited_max_cost: boolean;
  tenant_price_in_per_1m: string;
  tenant_price_out_per_1m: string;
}

interface ReferencePriceEntry {
  inPer1m: string;
  outPer1m: string;
  label: string;
}

const REFERENCE_PRICE_TABLE: Array<{ match: RegExp; price: ReferencePriceEntry }> = [
  {
    match: /kimi-?k3\.1-?pro-?highspeed/i,
    price: { inPer1m: '26.0000', outPer1m: '136.0000', label: 'Kimi K3.1 Pro Highspeed 参考价' },
  },
  {
    match: /kimi-?k3\.1-?pro|kimi|moonshot/i,
    price: { inPer1m: '13.0000', outPer1m: '68.0000', label: 'Kimi K3.1 Pro 参考价' },
  },
  {
    match: /glm-?5\.3-?flashx/i,
    price: { inPer1m: '2.0000', outPer1m: '7.0000', label: '智谱 GLM-5.3-FlashX 参考价' },
  },
  {
    match: /glm-?5\.3-?flash|glm.*4.*flash|glm-4v/i,
    price: { inPer1m: '0.8000', outPer1m: '2.8000', label: '智谱 GLM-5.3-Flash 参考价' },
  },
  {
    match: /qwen3\.8-?flash/i,
    price: { inPer1m: '0.8000', outPer1m: '2.7000', label: '通义千问 Qwen3.8 Flash 参考价' },
  },
  {
    match: /qwen4-?max|qwen.*vl.*max|qwen/i,
    price: { inPer1m: '10.0000', outPer1m: '30.0000', label: '通义千问 Qwen4 Max 参考价' },
  },
  {
    match: /deepseek.*r1|deepseek.*reasoner/i,
    price: { inPer1m: '4.0000', outPer1m: '16.0000', label: 'DeepSeek 推理档参考价' },
  },
  {
    match: /deepseek.*v4\.1.*flash|deepseek-?flash|deepseek.*v3|deepseek.*chat/i,
    price: { inPer1m: '2.0000', outPer1m: '8.0000', label: 'DeepSeek Flash 高峰档参考价' },
  },
];

function toPer1mPrice(per1m: string | null | undefined, per1k: string | null | undefined): string {
  const direct = String(per1m ?? '').trim();
  if (direct) {
    return direct;
  }
  const legacy = String(per1k ?? '').trim();
  if (!legacy) {
    return '';
  }
  const numeric = Number(legacy);
  if (!Number.isFinite(numeric)) {
    return legacy;
  }
  return (numeric * 1000).toFixed(4);
}

function formatStoredPrice(per1m: string | null | undefined, per1k: string | null | undefined): string {
  return toPer1mPrice(per1m, per1k) || '-';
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
    unlimited_max_steps: false,
    default_max_vision_calls: '',
    unlimited_max_vision_calls: false,
    default_max_total_tokens: '',
    unlimited_max_tokens: false,
    default_max_cost_rmb: '',
    unlimited_max_cost: false,
    tenant_price_in_per_1m: '',
    tenant_price_out_per_1m: '',
  };
}

const form = reactive<ModelConfigDraft>(createEmptyDraft());
const adminUserForm = reactive<ModelConfigDraft>(createEmptyDraft());
const lastPickedProbeModel = ref<string>('');

const filteredProbeModels = computed(() => {
  const models = probeResult.value?.models ?? [];
  const q = probeModelSearch.value.trim().toLowerCase();
  if (!q) return models;
  return models.filter((m) => m.toLowerCase().includes(q));
});

function resolveReferencePrice(draft: ModelConfigDraft): ReferencePriceEntry {
  const candidates = [draft.text_model, draft.vision_model, lastPickedProbeModel.value]
    .map((s) => s.trim())
    .filter(Boolean);
  for (const name of candidates) {
    for (const row of REFERENCE_PRICE_TABLE) {
      if (row.match.test(name)) {
        return row.price;
      }
    }
    const catHit = catalog.value?.platform_models.find((m) => m.model_name === name);
    if (catHit) {
      const catIn = toPer1mPrice(catHit.price_in_per_1m, catHit.price_in_per_1k);
      const catOut = toPer1mPrice(catHit.price_out_per_1m, catHit.price_out_per_1k);
      if (catIn && catOut) {
        return {
          inPer1m: catIn,
          outPer1m: catOut,
          label: `${name} 目录参考价`,
        };
      }
    }
  }
  const url = draft.custom_base_url.trim().toLowerCase();
  if (url.includes('bigmodel')) {
    return { inPer1m: '0.8000', outPer1m: '2.8000', label: '智谱开放平台参考价' };
  }
  if (url.includes('moonshot')) {
    return { inPer1m: '13.0000', outPer1m: '68.0000', label: 'Kimi K3.1 Pro 参考价' };
  }
  if (url.includes('qianwen') || url.includes('dashscope')) {
    return { inPer1m: '10.0000', outPer1m: '30.0000', label: '通义千问 Qwen4 Max 参考价' };
  }
  return { inPer1m: '2.0000', outPer1m: '8.0000', label: 'DeepSeek Flash 高峰档参考价' };
}

function fillReferencePrices(draft: ModelConfigDraft): void {
  const refPrice = resolveReferencePrice(draft);
  draft.tenant_price_in_per_1m = refPrice.inPer1m;
  draft.tenant_price_out_per_1m = refPrice.outPer1m;
  errorMsg.value = '';
  successMsg.value = `已填入「${refPrice.label}」（${refPrice.inPer1m} / ${refPrice.outPer1m} 元/百万 Tokens；DeepSeek 空闲档 02:00-08:00 约 1.0000/4.0000 元/百万），可按实际服务商账单手动修改；中转接口可能与官方不同`;
}

function clearPrices(draft: ModelConfigDraft): void {
  draft.tenant_price_in_per_1m = '';
  draft.tenant_price_out_per_1m = '';
  errorMsg.value = '';
  successMsg.value = '已清空参考单价（保存后自建接口费用将计为「未计量」）';
}

function applyProbedModel(modelId: string): void {
  if (!canEditMainForm.value) return;
  lastPickedProbeModel.value = modelId;
  if (probeFillTarget.value === 'vision') {
    form.vision_model = modelId;
    successMsg.value = `已将「${modelId}」填入视觉模型输入框`;
  } else {
    form.text_model = modelId;
    successMsg.value = `已将「${modelId}」填入文本模型输入框`;
  }
}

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

function normalizeEndpointUrlLexical(rawUrl: string | null | undefined): string {
  const clean = String(rawUrl ?? '').trim();
  if (!clean) {
    return '';
  }
  try {
    const parsed = new URL(clean);
    const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
    const host = parsed.hostname.toLowerCase();
    if (!scheme || !host) {
      return clean.replace(/\/+$/, '');
    }
    const portPart = parsed.port ? `:${parsed.port}` : '';
    const pathPart = (parsed.pathname || '').replace(/\/+$/, '');
    return `${scheme}://${host}${portPart}${pathPart}`;
  } catch {
    return clean.replace(/\/+$/, '');
  }
}

const hasSavedKey = computed(() => Boolean(activeStored.value?.has_custom_api_key));
const apiKeyMasked = computed(() => activeStored.value?.api_key_masked ?? null);

const isCustomBaseUrlChanged = computed(() => {
  if (form.model_source !== 'BYOK') {
    return false;
  }
  const nextNorm = normalizeEndpointUrlLexical(form.custom_base_url);
  if (!nextNorm) {
    return false;
  }
  const savedNorm = normalizeEndpointUrlLexical(activeStored.value?.custom_base_url);
  return nextNorm !== savedNorm;
});

const isMainByokMissingNewKey = computed(() => {
  return isCustomBaseUrlChanged.value && !form.api_key.trim();
});

const userByokBlocked = computed(() => {
  return !isAdmin.value && Boolean(userConfigData.value?.user_byok_blocked);
});

const adminHasPersonalOverride = computed(() => {
  return (
    isAdmin.value &&
    Boolean(adminOwnConfigData.value && !adminOwnConfigData.value.inheriting_tenant_default)
  );
});

const canEditMainForm = computed(() => {
  if (isAdmin.value) {
    return true;
  }
  return !userByokBlocked.value;
});

const canResetMainForm = computed(() => !saving.value);

const draftHasByokEndpoint = computed(() => {
  if (form.model_source !== 'BYOK') {
    return false;
  }
  const hasUrl = Boolean(form.custom_base_url.trim());
  const hasKey =
    Boolean(form.api_key.trim()) ||
    (hasSavedKey.value && !form.clear_api_key && !isCustomBaseUrlChanged.value);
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
  if (isMainByokMissingNewKey.value) {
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
const isAdminUserBaseUrlChanged = computed(() => {
  if (adminUserForm.model_source !== 'BYOK') {
    return false;
  }
  const nextNorm = normalizeEndpointUrlLexical(adminUserForm.custom_base_url);
  if (!nextNorm) {
    return false;
  }
  const savedNorm = normalizeEndpointUrlLexical(
    selectedAdminUserDetail.value?.stored.custom_base_url,
  );
  return nextNorm !== savedNorm;
});
const isAdminUserMissingNewKey = computed(() => {
  return isAdminUserBaseUrlChanged.value && !adminUserForm.api_key.trim();
});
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
    (adminSelectedHasSavedKey.value &&
      !adminUserForm.clear_api_key &&
      !isAdminUserBaseUrlChanged.value);
  return !(hasUrl && hasKey && Boolean(adminUserForm.vision_model.trim()));
});

const userTenantBudgetCeilingHint = computed<string>(() => {
  if (isAdmin.value || !userConfigData.value) {
    return '';
  }
  const td = userConfigData.value.tenant_default;
  const parts: string[] = [];
  if (
    td.field_sources?.default_max_total_tokens === 'TENANT_CUSTOM' &&
    td.default_max_total_tokens != null &&
    td.default_max_total_tokens > 0
  ) {
    parts.push(`单任务 Token 上限 ≤ ${formatTokenBudgetLimit(td.default_max_total_tokens)}`);
  }
  if (
    td.field_sources?.default_max_cost_rmb === 'TENANT_CUSTOM' &&
    td.default_max_cost_rmb &&
    Number(td.default_max_cost_rmb) > 0
  ) {
    parts.push(`单任务费用上限 ≤ ${formatCostBudgetLimit(td.default_max_cost_rmb)}`);
  }
  if (parts.length === 0) {
    return '租户全局未限制单任务上限，可自由调整或勾选「不设上限」。';
  }
  return `租户全局已设预算上限：${parts.join('、')}（个人配置不得设为不限或超出该上限）。`;
});

function formatEffectiveEndpointText(eff: TenantModelConfigEffective): string {
  if (eff.model_source === 'BYOK') {
    const host = extractHostFromUrl(eff.custom_base_url);
    return host ? `自定义接口（${host}）` : '自定义接口';
  }
  return `平台内置（${formatChannelEnv(eff.channel_env)}）`;
}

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
  if (s.default_max_steps === 0) {
    target.unlimited_max_steps = true;
    target.default_max_steps = '';
  } else {
    target.unlimited_max_steps = false;
    target.default_max_steps = s.default_max_steps != null ? String(s.default_max_steps) : '';
  }
  if (s.default_max_vision_calls === 0) {
    target.unlimited_max_vision_calls = true;
    target.default_max_vision_calls = '';
  } else {
    target.unlimited_max_vision_calls = false;
    target.default_max_vision_calls =
      s.default_max_vision_calls != null ? String(s.default_max_vision_calls) : '';
  }
  if (s.default_max_total_tokens === 0) {
    target.unlimited_max_tokens = true;
    target.default_max_total_tokens = '';
  } else {
    target.unlimited_max_tokens = false;
    target.default_max_total_tokens =
      s.default_max_total_tokens != null ? String(s.default_max_total_tokens) : '';
  }
  if (s.default_max_cost_rmb === '0.0000' || s.default_max_cost_rmb === '0') {
    target.unlimited_max_cost = true;
    target.default_max_cost_rmb = '';
  } else {
    target.unlimited_max_cost = false;
    target.default_max_cost_rmb = s.default_max_cost_rmb ?? '';
  }
  target.tenant_price_in_per_1m = toPer1mPrice(s.tenant_price_in_per_1m, s.tenant_price_in_per_1k);
  target.tenant_price_out_per_1m = toPer1mPrice(s.tenant_price_out_per_1m, s.tenant_price_out_per_1k);
}

function applyAllUnlimitedLimits(target: ModelConfigDraft): void {
  target.unlimited_max_steps = true;
  target.default_max_steps = '';
  target.unlimited_max_vision_calls = true;
  target.default_max_vision_calls = '';
  target.unlimited_max_tokens = true;
  target.default_max_total_tokens = '';
  target.unlimited_max_cost = true;
  target.default_max_cost_rmb = '';
}

function buildBudgetPayloadFields(draft: ModelConfigDraft) {
  const stepsStr = String(draft.default_max_steps ?? '').trim();
  const visionStr = String(draft.default_max_vision_calls ?? '').trim();
  const tokensStr = String(draft.default_max_total_tokens ?? '').trim();
  const costStr = String(draft.default_max_cost_rmb ?? '').trim();
  return {
    default_max_steps: draft.unlimited_max_steps ? 0 : stepsStr ? Number(stepsStr) : null,
    default_max_vision_calls: draft.unlimited_max_vision_calls
      ? 0
      : visionStr
        ? Number(visionStr)
        : null,
    default_max_total_tokens: draft.unlimited_max_tokens ? 0 : tokensStr ? Number(tokensStr) : null,
    default_max_cost_rmb: draft.unlimited_max_cost ? '0.0000' : costStr || null,
  };
}

async function loadData(): Promise<void> {
  loading.value = true;
  errorMsg.value = '';
  try {
    if (isAdmin.value) {
      const [catRes, cfgRes, ownRes] = await Promise.all([
        fetchModelCatalog(),
        fetchTenantModelConfig(),
        fetchUserModelConfig().catch(() => null),
      ]);
      catalog.value = catRes;
      tenantConfigData.value = cfgRes;
      adminOwnConfigData.value = ownRes ?? null;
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
  if (tab === 'users') {
    await loadAdminUsersPage(0);
    return;
  }
  const ownRes = await fetchUserModelConfig().catch(() => null);
  adminOwnConfigData.value = ownRes ?? null;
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
  if (adminSelectedRequireByokIncomplete.value || isAdminUserMissingNewKey.value) {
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
      ...buildBudgetPayloadFields(adminUserForm),
      tenant_price_in_per_1m: adminUserForm.tenant_price_in_per_1m.trim() || null,
      tenant_price_out_per_1m: adminUserForm.tenant_price_out_per_1m.trim() || null,
    });
    selectedAdminUserDetail.value = detail;
    syncDraftFromStored(adminUserForm, detail.stored);
    successMsg.value = `用户 ${selectedAdminUser.value.username} 的个人模型配置已保存并记入防篡改操作记录`;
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
    label: '平台内置目录（系统默认 · 免密钥）',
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
    text_model: 'DeepSeek-V4.1-Flash-1214',
    vision_model: 'DeepSeek-V4.1-Flash-1214',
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
    text_model: 'GLM-5.3-Flash',
    vision_model: 'GLM-5.3-Flash',
  },
  {
    key: 'deepseek',
    label: 'DeepSeek 官方开放平台',
    model_source: 'BYOK',
    preferred_channel_env: '',
    custom_base_url: 'https://api.deepseek.com',
    text_model: 'deepseek-flash',
    vision_model: 'deepseek-flash',
  },
  {
    key: 'kimi',
    label: 'Kimi K3.1 Pro（月之暗面 Moonshot）',
    model_source: 'BYOK',
    preferred_channel_env: '',
    custom_base_url: 'https://api.moonshot.cn/v1',
    text_model: 'kimi-k3.1-pro',
    vision_model: 'kimi-k3.1-pro',
  },
  {
    key: 'qwen',
    label: '通义千问（阿里云百炼）',
    model_source: 'BYOK',
    preferred_channel_env: '',
    custom_base_url: 'https://maas.qianwenaiapi.com/compatible-mode/v1',
    text_model: 'qwen4-max',
    vision_model: 'qwen4-max',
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
  const prevUrlNorm = normalizeEndpointUrlLexical(form.custom_base_url);
  const nextUrlNorm = normalizeEndpointUrlLexical(p.custom_base_url);
  selectedPresetKey.value = p.key;
  form.model_source = p.model_source;
  form.preferred_channel_env = p.preferred_channel_env;
  form.custom_base_url = p.custom_base_url;
  form.text_model = p.text_model;
  form.vision_model = p.vision_model;
  if (p.model_source !== 'BYOK' || prevUrlNorm !== nextUrlNorm) {
    form.api_key = '';
    form.clear_api_key = false;
  }
  successMsg.value =
    p.model_source === 'CATALOG'
      ? '已切换为平台内置目录（系统默认路线）'
      : `已填充模板：${p.label}（请填写接入密钥）`;
  errorMsg.value = '';
}

async function handleProbe(channelKind: 'text' | 'vision'): Promise<void> {
  if (!canEditMainForm.value) {
    return;
  }
  if (isMainByokMissingNewKey.value) {
    probeResult.value = null;
    successMsg.value = '';
    errorMsg.value =
      '自定义接口地址已变更，请重新填写新服务商对应的接口密钥后再测试连通性（不会沿用旧密钥）';
    return;
  }
  probing.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  probeModelSearch.value = '';
  probeResult.value = null;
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
    probeFillTarget.value = channelKind;
  } catch (err) {
    probeResult.value = null;
    errorMsg.value = err instanceof ApiError ? err.message : '模型连通性测试失败';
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
    const budgetFields = buildBudgetPayloadFields(form);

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
        ...budgetFields,
        tenant_price_in_per_1m: form.tenant_price_in_per_1m.trim() || null,
        tenant_price_out_per_1m: form.tenant_price_out_per_1m.trim() || null,
      });
      tenantConfigData.value = res;
      syncDraftFromStored(form, res.stored);
      successMsg.value = '租户全局默认模型配置已保存并记入防篡改操作记录';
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
        ...budgetFields,
      });
      userConfigData.value = res;
      syncDraftFromStored(form, res.stored);
      successMsg.value = '个人模型配置已保存并记入防篡改操作记录';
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
      successMsg.value = '已解绑全局默认自定义模型配置并恢复系统默认设置';
    } else {
      const res = await deleteUserModelConfig();
      userConfigData.value = res;
      syncDraftFromStored(form, res.stored);
      probeResult.value = null;
      successMsg.value = '已清除个人模型配置与密钥，恢复继承系统管理员全局默认';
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
            {{ isAdmin ? '模型与网关配置台' : '我的模型配置' }}
          </h1>
          <p class="view-subtitle">
            <template v-if="isAdmin">
              维护全局默认模型与按用户管理个人配置；支持快捷填充模板、自定义模型接口（BYOK）、视觉数据去向提示与连通性测速
            </template>
            <template v-else>
              配置仅在当前账号生效；未设置时自动继承全局默认。接口密钥加密存储且永不明文回显
            </template>
          </p>
        </div>

        <div class="header-badges">
          <span
            v-if="catalog?.strict_inner_model_only"
            class="badge badge-danger"
            data-testid="strict-inner-lock-badge"
            title="STRICT_INNER_MODEL_ONLY 已锁定 prod 内网通道"
          >
            已锁定内网专用模型通道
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
            title="来源：USER_CUSTOM"
          >
            当前状态：个人配置已生效
          </span>
          <span
            v-if="apiKeyMasked && (!isAdmin || activeAdminTab === 'global')"
            class="badge badge-ok mono"
            data-testid="stored-key-masked"
          >
            已存密钥：{{ apiKeyMasked }}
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
        v-if="isAdmin && activeAdminTab === 'global' && adminHasPersonalOverride"
        class="notice-box notice-warn"
        data-testid="admin-personal-override-notice"
      >
        <span>
          <strong>当前管理员账号存在个人模型覆盖：</strong>
          你本人发起任务时将优先使用个人配置而非下方全局默认；如需改回继承全局默认，请前往管理个人覆盖。
        </span>
        <button
          type="button"
          class="btn btn-sm"
          data-testid="jump-admin-user-configs-btn"
          @click="switchAdminTab('users')"
        >
          前往「按用户管理」处理
        </button>
      </div>

      <div
        v-if="userByokBlocked"
        class="notice-box notice-warn"
        data-testid="user-byok-disabled-notice"
        title="allow_user_byok=false (USER_BYOK_DISABLED)"
      >
        <strong>个人自定义模型已停用：</strong>
        系统管理员已关闭普通用户自定义模型配置开关，当前统一继承全局默认配置；你仍可查看生效配置或清除既有个人密钥。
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

      <!-- 按用户管理子页签 -->
      <section
        v-else-if="isAdmin && activeAdminTab === 'users'"
        class="admin-users-section"
        data-testid="admin-user-configs-panel"
      >
        <div class="panel-card">
          <div class="subhead-row">
            <div>
              <h2 class="panel-title">
                用户个人模型配置列表（共 {{ adminUsersList?.total ?? 0 }} 人）
              </h2>
              <p class="panel-desc">
                仅显示密钥脱敏尾号与生效来源；单价字段仅系统管理员可修改。
              </p>
            </div>
            <div class="header-badges">
              <span
                class="badge"
                :class="adminUsersList?.allow_user_byok !== false ? 'badge-ok' : 'badge-danger'"
                data-testid="admin-allow-user-byok-badge"
                :title="`allow_user_byok=${adminUsersList?.allow_user_byok !== false ? 'true' : 'false'}`"
              >
                {{ adminUsersList?.allow_user_byok !== false ? '允许个人自定义模型' : '已关闭个人自定义模型' }}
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

          <div v-else class="table-scroll">
            <table class="data-table" data-testid="admin-user-configs-table">
              <thead>
                <tr>
                  <th>用户</th>
                  <th>角色</th>
                  <th>配置状态</th>
                  <th>生效模型 / 视觉路线</th>
                  <th>已存密钥掩码</th>
                  <th>自填单价（入/出，元/百万 Tokens）</th>
                  <th>更新时间</th>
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
                  <td :title="item.role">{{ formatRoleLabel(item.role) }}</td>
                  <td>
                    <span v-if="item.user_byok_blocked" class="badge badge-danger">策略已禁用·继承默认</span>
                    <span v-else-if="!item.inheriting_tenant_default" class="badge badge-ok">个人配置生效</span>
                    <span v-else class="badge badge-sky">继承全局默认</span>
                  </td>
                  <td class="mono">
                    <div :title="item.effective.model_source">
                      {{ formatModelSource(item.effective.model_source) }} / {{ item.effective.text_model }}
                    </div>
                    <div class="muted-text" :title="item.effective.vision_route_source">
                      视觉={{ item.effective.vision_model }}（{{ formatVisionRouteSource(item.effective.vision_route_source) }}）
                    </div>
                    <div class="muted-text">
                      步数 {{ formatStepBudgetLimit(item.effective.default_max_steps) }} · 看图 {{ formatVisionBudgetLimit(item.effective.default_max_vision_calls) }} · Token {{ formatTokenBudgetLimit(item.effective.default_max_total_tokens) }} · 费用 {{ formatCostBudgetLimit(item.effective.default_max_cost_rmb) }}
                    </div>
                  </td>
                  <td class="mono">{{ item.stored.api_key_masked || '未配置' }}</td>
                  <td class="mono">
                    {{ formatStoredPrice(item.stored.tenant_price_in_per_1m, item.stored.tenant_price_in_per_1k) }} / {{ formatStoredPrice(item.stored.tenant_price_out_per_1m, item.stored.tenant_price_out_per_1k) }}
                  </td>
                  <td class="mono nowrap" :title="item.stored.updated_at_iso ?? ''">
                    {{ formatLocalDateTime(item.stored.updated_at_iso) }}
                  </td>
                  <td>
                    <div class="action-cell">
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
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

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
              已存密钥：{{ adminSelectedKeyMasked }}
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
              <label class="field-label" for="admin-u-source">模型来源</label>
              <select
                id="admin-u-source"
                v-model="adminUserForm.model_source"
                class="select-control"
                data-testid="admin-user-source-select"
              >
                <option value="CATALOG">平台内置目录</option>
                <option value="BYOK">自定义接口（OpenAI 兼容，BYOK）</option>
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
                <option value="prod">企业内网接口</option>
                <option value="demo">硅基流动演示通道</option>
              </select>
            </div>

            <div v-if="adminUserForm.model_source === 'BYOK'" class="field-row">
              <label class="field-label" for="admin-u-url">接口地址（HTTPS 或允许的内网地址）</label>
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
                个人接口密钥（{{
                  isAdminUserMissingNewKey
                    ? '已切换服务商，请填写新接口密钥（不会沿用旧密钥）'
                    : adminSelectedKeyMasked
                      ? `已保存 ${adminSelectedKeyMasked}，留空保持不变`
                      : '加密存储'
                }}）
              </label>
              <input
                id="admin-u-key"
                v-model="adminUserForm.api_key"
                type="password"
                autocomplete="new-password"
                class="input-control mono"
                :placeholder="
                  isAdminUserMissingNewKey
                    ? '已切换服务商，请填写新接口密钥（不会沿用旧密钥）'
                    : adminSelectedKeyMasked
                      ? `已保存 ${adminSelectedKeyMasked}，留空保持不变`
                      : '请输入该用户自备密钥'
                "
                data-testid="admin-user-api-key-input"
              />
              <span
                v-if="isAdminUserMissingNewKey"
                class="state-error"
                data-testid="admin-user-url-changed-key-hint"
              >
                自定义接口地址已变更，请重新填写新服务商对应的接口密钥，禁止沿用旧密钥。
              </span>
              <label v-if="adminSelectedHasSavedKey && !isAdminUserBaseUrlChanged" class="checkbox-row">
                <input
                  v-model="adminUserForm.clear_api_key"
                  type="checkbox"
                  data-testid="admin-user-clear-key-checkbox"
                />
                <span>清空该用户已保存的个人密钥</span>
              </label>
            </div>

            <div class="field-row">
              <label class="field-label" for="admin-u-text">文本 / 规划模型</label>
              <input
                id="admin-u-text"
                v-model="adminUserForm.text_model"
                type="text"
                class="input-control mono"
                data-testid="admin-user-text-model-input"
              />
            </div>

            <div class="field-row">
              <label class="field-label" for="admin-u-vision">视觉 / 看图模型</label>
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
              <span title="require_byok_vision">强制视觉看图仅走自备接口（不回落平台）</span>
            </label>

            <div class="field-row">
              <label class="field-label" for="admin-u-pin">输入单价（元 / 百万 Tokens，仅管理员可改）</label>
              <input
                id="admin-u-pin"
                v-model="adminUserForm.tenant_price_in_per_1m"
                type="text"
                class="input-control mono"
                placeholder="如 2.0000"
                data-testid="admin-user-price-in-input"
              />
            </div>

            <div class="field-row">
              <label class="field-label" for="admin-u-pout">输出单价（元 / 百万 Tokens，仅管理员可改）</label>
              <input
                id="admin-u-pout"
                v-model="adminUserForm.tenant_price_out_per_1m"
                type="text"
                class="input-control mono"
                placeholder="如 8.0000"
                data-testid="admin-user-price-out-input"
              />
            </div>

            <div class="field-row field-span-2">
              <div class="price-helper-row">
                <button
                  type="button"
                  class="btn btn-sm"
                  data-testid="admin-user-fill-ref-price-btn"
                  @click="fillReferencePrices(adminUserForm)"
                >
                  填入参考单价
                </button>
                <button
                  type="button"
                  class="btn btn-sm"
                  data-testid="admin-user-clear-price-btn"
                  @click="clearPrices(adminUserForm)"
                >
                  清空单价（不计量）
                </button>
                <span class="muted-text">参考单价，可按实际服务商账单手动修改；中转接口可能与官方不同。</span>
              </div>
            </div>

            <div class="field-row">
              <label class="field-label" for="admin-u-tier">默认执行档位</label>
              <select
                id="admin-u-tier"
                v-model="adminUserForm.default_tier"
                class="select-control"
                data-testid="admin-user-tier-select"
              >
                <option value="">跟随租户/平台默认</option>
                <option value="fast">极速省费 (fast)</option>
                <option value="balanced">均衡模式 (balanced)</option>
                <option value="precision">高精度看图 (precision)</option>
              </select>
            </div>

            <div class="field-row field-span-2">
              <div class="price-helper-row">
                <button
                  type="button"
                  class="btn btn-sm"
                  data-testid="admin-user-unlimited-all-btn"
                  @click="applyAllUnlimitedLimits(adminUserForm)"
                >
                  一键取消全部上限
                </button>
                <span class="muted-text">一键将步数、看图次数、Token 与费用上限全部设为不限。</span>
              </div>
            </div>

            <div class="field-row">
              <label class="field-label" for="admin-u-steps">单任务最大步数（留空继承）</label>
              <input
                id="admin-u-steps"
                v-model="adminUserForm.default_max_steps"
                type="number"
                min="1"
                max="10000"
                class="input-control mono"
                :disabled="adminUserForm.unlimited_max_steps"
                placeholder="如 100"
                data-testid="admin-user-max-steps-input"
              />
              <label class="checkbox-row inline-check">
                <input
                  v-model="adminUserForm.unlimited_max_steps"
                  type="checkbox"
                  data-testid="admin-user-unlimited-steps"
                />
                <span>不设单任务步数上限</span>
              </label>
            </div>

            <div class="field-row">
              <label class="field-label" for="admin-u-vision">单任务最大看图次数（留空继承）</label>
              <input
                id="admin-u-vision"
                v-model="adminUserForm.default_max_vision_calls"
                type="number"
                min="1"
                max="5000"
                class="input-control mono"
                :disabled="adminUserForm.unlimited_max_vision_calls"
                placeholder="如 20"
                data-testid="admin-user-max-vision-calls-input"
              />
              <label class="checkbox-row inline-check">
                <input
                  v-model="adminUserForm.unlimited_max_vision_calls"
                  type="checkbox"
                  data-testid="admin-user-unlimited-vision"
                />
                <span>不设单任务看图次数上限</span>
              </label>
            </div>

            <div class="field-row">
              <label class="field-label" for="admin-u-tokens">单任务 Token 上限（留空继承）</label>
              <input
                id="admin-u-tokens"
                v-model="adminUserForm.default_max_total_tokens"
                type="number"
                min="10000"
                max="10000000"
                class="input-control mono"
                :disabled="adminUserForm.unlimited_max_tokens"
                placeholder="如 300000"
                data-testid="admin-user-max-total-tokens-input"
              />
              <label class="checkbox-row inline-check">
                <input
                  v-model="adminUserForm.unlimited_max_tokens"
                  type="checkbox"
                  data-testid="admin-user-unlimited-tokens"
                />
                <span>不设单任务 Token 上限</span>
              </label>
            </div>

            <div class="field-row">
              <label class="field-label" for="admin-u-cost">单任务费用上限（元，留空继承）</label>
              <input
                id="admin-u-cost"
                v-model="adminUserForm.default_max_cost_rmb"
                type="text"
                class="input-control mono"
                :disabled="adminUserForm.unlimited_max_cost"
                placeholder="如 2.0000"
                data-testid="admin-user-max-cost-input"
              />
              <label class="checkbox-row inline-check">
                <input
                  v-model="adminUserForm.unlimited_max_cost"
                  type="checkbox"
                  data-testid="admin-user-unlimited-cost"
                />
                <span>不设单任务费用上限</span>
              </label>
            </div>
          </div>

          <div class="action-bar">
            <button
              type="button"
              class="btn btn-primary"
              :disabled="adminUsersSaving || adminSelectedRequireByokIncomplete || isAdminUserMissingNewKey"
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

      <!-- 主表单区 -->
      <div v-else class="config-grid">
        <section class="panel-card">
          <h2 class="panel-title">1. 快捷填充模板</h2>
          <p class="panel-desc">
            点击一键填入接口地址与推荐模型；任何 OpenAI 兼容服务商均可手动填写。密钥需自行输入且绝不明文回显。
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

          <h2 class="panel-title" style="margin-top: 14px;">2. 路由模式与接口密钥</h2>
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
              <label class="field-label" for="model-source-select">模型来源</label>
              <select
                id="model-source-select"
                v-model="form.model_source"
                class="select-control"
                :disabled="!canEditMainForm"
                data-testid="model-source-select"
              >
                <option value="CATALOG">平台内置目录</option>
                <option value="BYOK">自定义接口（OpenAI 兼容，BYOK）</option>
              </select>
            </div>

            <div class="field-row">
              <label class="field-label" for="channel-env-select">
                {{ form.model_source === 'BYOK' ? '未配自备视觉时平台回落通道' : '平台内置通道环境' }}
              </label>
              <select
                id="channel-env-select"
                v-model="form.preferred_channel_env"
                class="select-control"
                :disabled="Boolean(catalog?.strict_inner_model_only) || !canEditMainForm"
                data-testid="preferred-channel-env-select"
              >
                <option value="">{{ isAdmin ? '跟随系统默认' : '跟随租户/系统默认' }}</option>
                <option value="prod">企业内网接口</option>
                <option value="demo">硅基流动演示通道</option>
              </select>
            </div>

            <div v-if="form.model_source === 'BYOK'" class="field-row">
              <label class="field-label" for="custom-base-url">接口地址（HTTPS 或允许的内网地址）</label>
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
                接口密钥（{{
                  isMainByokMissingNewKey
                    ? '已切换服务商，请填写新接口密钥（不会沿用旧密钥）'
                    : apiKeyMasked
                      ? `当前已存 ${apiKeyMasked}，不回显明文`
                      : '加密存储'
                }}）
              </label>
              <input
                id="byok-api-key"
                v-model="form.api_key"
                type="password"
                autocomplete="new-password"
                class="input-control mono"
                :disabled="!canEditMainForm"
                :placeholder="
                  isMainByokMissingNewKey
                    ? '已切换服务商，请填写新接口密钥（不会沿用旧密钥）'
                    : apiKeyMasked
                      ? `已保存 ${apiKeyMasked}，留空保持不变`
                      : (isAdmin ? '请输入租户自备密钥' : '请输入个人自备密钥')
                "
                data-testid="byok-api-key-input"
              />
              <span
                v-if="isMainByokMissingNewKey"
                class="state-error"
                data-testid="byok-url-changed-key-hint"
              >
                自定义接口地址已变更，请重新填写新服务商对应的接口密钥，禁止沿用旧密钥。
              </span>
              <label v-if="hasSavedKey && !isCustomBaseUrlChanged" class="checkbox-row">
                <input
                  v-model="form.clear_api_key"
                  type="checkbox"
                  :disabled="!canEditMainForm"
                  data-testid="clear-api-key-checkbox"
                />
                <span>清空已保存的接口密钥</span>
              </label>
            </div>

            <div class="field-row">
              <label class="field-label" for="text-model-input">文本 / 规划模型</label>
              <input
                id="text-model-input"
                v-model="form.text_model"
                type="text"
                class="input-control mono"
                :disabled="!canEditMainForm"
                placeholder="如 deepseek-ai/DeepSeek-V4.1-Flash"
                data-testid="text-model-input"
              />
            </div>

            <div class="field-row">
              <label class="field-label" for="vision-model-input">视觉 / 看图模型（需支持图像输入）</label>
              <input
                id="vision-model-input"
                v-model="form.vision_model"
                type="text"
                class="input-control mono"
                :disabled="!canEditMainForm"
                placeholder="留空则按下方开关决定是否回落平台；可与文本模型填同一多模态模型"
                data-testid="vision-model-input"
              />
            </div>
          </div>

          <div
            v-if="showVisionFallbackNotice"
            class="notice-box notice-warn"
            data-testid="vision-fallback-notice"
          >
            <strong>视觉数据去向提示：</strong>
            需要看图时将使用平台内置视觉通道 <code class="mono">{{ visionFallbackChannel }}</code>，脱敏截图会发送至
            <code class="mono">{{ visionFallbackEndpointHost }}</code>
          </div>

          <div
            v-if="draftByokTextOnlyIncomplete"
            class="notice-box notice-warn"
            data-testid="byok-text-only-notice"
          >
            当前仅填写了自定义文本模型，未填写自定义视觉模型；需要看图时会按上方去向回落平台通道或受下方开关阻断。
          </div>

          <div class="toggle-card">
            <label class="checkbox-row">
              <input
                v-model="form.require_byok_vision"
                type="checkbox"
                :disabled="!canEditMainForm"
                data-testid="require-byok-vision-toggle"
              />
              <strong title="require_byok_vision">强制视觉看图仅走自定义接口（不回落平台）</strong>
            </label>
            <p class="panel-desc" data-testid="require-byok-vision-notice" title="错误码：VISION_BYOK_REQUIRED">
              开启后看图步骤只能走自备视觉接口；若未填完整接口地址、密钥或视觉模型，执行时将直接中止（VISION_BYOK_REQUIRED）而不会回落平台。
            </p>
            <div
              v-if="showRequireByokIncompleteError"
              class="state-error"
              data-testid="vision-byok-incomplete-error"
            >
              VISION_BYOK_REQUIRED：已开启强制自定义视觉接口，请先补全接口地址、密钥和视觉模型，否则无法保存。
            </div>
          </div>

          <div
            v-if="effectiveVisionModelDisplay"
            class="notice-box notice-info"
            data-testid="vision-probe-disclaimer"
          >
            测速只验证连通性与模型存在，不证明支持视觉；请用真实截图验证。
          </div>

          <details class="toggle-card advanced-details" data-testid="advanced-budget-details">
            <summary class="details-summary">
              <span>
                {{
                  isAdmin
                    ? '3. 自填参考单价与默认执行上限（可选 · 点击展开）'
                    : '3. 默认档位与单任务预算上限（可选 · 点击展开）'
                }}
              </span>
            </summary>
            <div class="details-body">
              <p v-if="isAdmin" class="panel-desc" title="SELF_REPORTED">
                以下单价仅用于计算自建模型内部参考估算成本，不作为对账或结算依据；留空计为「未计量」。
              </p>
              <p v-else class="panel-desc" data-testid="user-budget-ceiling-hint">
                可设定个人默认执行档位与单任务预算上限；参考单价由系统管理员统一维护。{{ userTenantBudgetCeilingHint }}
              </p>
              <div class="two-col-grid">
                <div v-if="isAdmin" class="field-row">
                  <label class="field-label" for="price-in" title="Decimal 4 位小数">输入单价（元 / 百万 Tokens）</label>
                  <input
                    id="price-in"
                    v-model="form.tenant_price_in_per_1m"
                    type="text"
                    class="input-control mono"
                    placeholder="如 2.0000"
                    data-testid="tenant-price-in-input"
                  />
                </div>
                <div v-if="isAdmin" class="field-row">
                  <label class="field-label" for="price-out" title="Decimal 4 位小数">输出单价（元 / 百万 Tokens）</label>
                  <input
                    id="price-out"
                    v-model="form.tenant_price_out_per_1m"
                    type="text"
                    class="input-control mono"
                    placeholder="如 8.0000"
                    data-testid="tenant-price-out-input"
                  />
                </div>
                <div v-if="isAdmin" class="field-row field-span-2">
                  <div class="price-helper-row">
                    <button
                      type="button"
                      class="btn btn-sm"
                      data-testid="fill-ref-price-btn"
                      @click="fillReferencePrices(form)"
                    >
                      填入参考单价
                    </button>
                    <button
                      type="button"
                      class="btn btn-sm"
                      data-testid="clear-price-btn"
                      @click="clearPrices(form)"
                    >
                      清空单价（不计量）
                    </button>
                    <span class="muted-text">
                      参考单价，可按实际服务商账单手动修改；中转接口可能与官方不同（DeepSeek 按高峰档填入，空闲档 02:00-08:00 约 1.0000/4.0000 元/百万 Tokens）。
                    </span>
                  </div>
                </div>
                <div class="field-row">
                  <label class="field-label" for="default-tier-select">默认执行档位</label>
                  <select
                    id="default-tier-select"
                    v-model="form.default_tier"
                    class="select-control"
                    :disabled="!canEditMainForm"
                    data-testid="default-tier-select"
                  >
                    <option value="">{{ isAdmin ? '跟随平台默认' : '跟随租户/平台默认' }}</option>
                    <option value="fast">极速省费</option>
                    <option value="balanced">均衡模式</option>
                    <option value="precision">高精度看图</option>
                  </select>
                </div>
                <div class="field-row field-span-2">
                  <div class="price-helper-row">
                    <button
                      type="button"
                      class="btn btn-sm"
                      :disabled="!canEditMainForm"
                      data-testid="unlimited-all-limits-btn"
                      @click="applyAllUnlimitedLimits(form)"
                    >
                      一键取消全部上限
                    </button>
                    <span class="muted-text">将步数、看图次数、Token 与费用上限全部设为不限。</span>
                  </div>
                </div>
                <div class="field-row">
                  <label class="field-label" for="default-max-cost">单任务费用上限（元，留空继承）</label>
                  <input
                    id="default-max-cost"
                    v-model="form.default_max_cost_rmb"
                    type="text"
                    class="input-control mono"
                    :disabled="!canEditMainForm || form.unlimited_max_cost"
                    placeholder="如 2.0000（留空继承）"
                    data-testid="default-max-cost-input"
                  />
                  <label class="checkbox-row inline-check">
                    <input
                      v-model="form.unlimited_max_cost"
                      type="checkbox"
                      :disabled="!canEditMainForm"
                      data-testid="unlimited-max-cost-checkbox"
                    />
                    <span>不设单任务费用上限</span>
                  </label>
                </div>
                <div class="field-row">
                  <label class="field-label" for="default-max-total-tokens">单任务 Token 上限（留空继承）</label>
                  <input
                    id="default-max-total-tokens"
                    v-model="form.default_max_total_tokens"
                    type="number"
                    min="10000"
                    max="10000000"
                    class="input-control mono"
                    :disabled="!canEditMainForm || form.unlimited_max_tokens"
                    placeholder="如 300000（留空继承）"
                    data-testid="default-max-total-tokens-input"
                  />
                  <label class="checkbox-row inline-check">
                    <input
                      v-model="form.unlimited_max_tokens"
                      type="checkbox"
                      :disabled="!canEditMainForm"
                      data-testid="unlimited-max-tokens-checkbox"
                    />
                    <span>不设单任务 Token 上限</span>
                  </label>
                </div>
                <div class="field-row">
                  <label class="field-label" for="default-max-steps">单任务最大步数（留空继承）</label>
                  <input
                    id="default-max-steps"
                    v-model="form.default_max_steps"
                    type="number"
                    min="1"
                    max="10000"
                    class="input-control mono"
                    :disabled="!canEditMainForm || form.unlimited_max_steps"
                    placeholder="留空继承档位默认"
                    data-testid="default-max-steps-input"
                  />
                  <label class="checkbox-row inline-check">
                    <input
                      v-model="form.unlimited_max_steps"
                      type="checkbox"
                      :disabled="!canEditMainForm"
                      data-testid="unlimited-max-steps-checkbox"
                    />
                    <span>不设单任务步数上限</span>
                  </label>
                </div>
                <div class="field-row">
                  <label class="field-label" for="default-max-vision-calls">单任务最大看图次数（留空继承）</label>
                  <input
                    id="default-max-vision-calls"
                    v-model="form.default_max_vision_calls"
                    type="number"
                    min="1"
                    max="5000"
                    class="input-control mono"
                    :disabled="!canEditMainForm || form.unlimited_max_vision_calls"
                    placeholder="留空继承档位默认"
                    data-testid="default-max-vision-calls-input"
                  />
                  <label class="checkbox-row inline-check">
                    <input
                      v-model="form.unlimited_max_vision_calls"
                      type="checkbox"
                      :disabled="!canEditMainForm"
                      data-testid="unlimited-max-vision-calls-checkbox"
                    />
                    <span>不设单任务看图次数上限</span>
                  </label>
                </div>
              </div>
            </div>
          </details>

          <div class="action-bar">
            <button
              type="button"
              class="btn"
              :disabled="probing || !canEditMainForm"
              data-testid="probe-text-btn"
              @click="handleProbe('text')"
            >
              {{ probing ? '测试中...' : '测试文本模型连通性' }}
            </button>
            <button
              type="button"
              class="btn"
              :disabled="probing || !canEditMainForm"
              data-testid="probe-vision-btn"
              @click="handleProbe('vision')"
            >
              {{ probing ? '测试中...' : '测试视觉模型连通性' }}
            </button>
            <button
              type="button"
              class="btn btn-primary"
              :disabled="!canSave"
              data-testid="save-model-config-btn"
              @click="handleSave"
            >
              {{ saving ? '保存中...' : (isAdmin ? '保存全局配置' : '保存我的配置') }}
            </button>
            <button
              type="button"
              class="btn btn-danger"
              :disabled="!canResetMainForm"
              data-testid="reset-model-config-btn"
              @click="handleReset"
            >
              {{ isAdmin ? '清除并恢复默认' : '清除个人配置并继承默认' }}
            </button>
          </div>
        </section>

        <aside class="panel-card">
          <h2 class="panel-title">4. 连通性测试结果与当前生效路由</h2>
          <div v-if="probeResult" class="probe-card" data-testid="probe-result-card">
            <div class="probe-meta">
              <span
                :class="probeResult.ok ? 'badge badge-ok' : 'badge badge-danger'"
                data-testid="probe-ok-badge"
                :title="`ok=${probeResult.ok}`"
              >
                {{ probeResult.ok ? '连通正常' : '连通失败' }}
              </span>
              <span class="badge badge-sky mono" data-testid="probe-latency">
                延迟 {{ probeResult.latency_ms }}ms
              </span>
              <span
                class="badge badge-violet"
                data-testid="probe-model-present"
                :title="`model_present=${probeResult.model_present === null ? 'null' : String(probeResult.model_present)}`"
              >
                {{
                  probeResult.model_present === true
                    ? '列表已命中'
                    : probeResult.model_present === false
                      ? '未在列表命中'
                      : probeResult.models.length > 0
                        ? '已拉取可用列表'
                        : probeResult.ok
                          ? '实发探测通过'
                          : '未检测到列表'
                }}
              </span>
            </div>
            <div class="mono muted-text">
              通道={{ probeResult.effective_channel }} | 模型={{ probeResult.effective_model || '（列表探测）' }} | 地址={{ probeResult.target_endpoint }}
            </div>
            <p class="probe-msg" data-testid="probe-message">{{ probeResult.message }}</p>
            <div
              v-if="probeResult.model_present === false"
              class="state-error"
              data-testid="probe-model-missing-alert"
            >
              所选模型未出现在接口返回的可用模型列表中，请核对模型名称或从下方列表点击回填。
            </div>
            <div v-if="probeResult.models.length > 0" class="probe-models-box" data-testid="probe-models-list">
              <div class="models-toolbar">
                <span class="field-label">
                  接口返回的可用模型（共 {{ probeResult.models.length }} 个，点击直接填入）：
                </span>
                <div class="fill-target-switch">
                  <button
                    type="button"
                    class="btn btn-xs"
                    :class="{ 'btn-primary': probeFillTarget === 'text' }"
                    data-testid="probe-fill-target-text"
                    @click="probeFillTarget = 'text'"
                  >
                    填入文本模型
                  </button>
                  <button
                    type="button"
                    class="btn btn-xs"
                    :class="{ 'btn-primary': probeFillTarget === 'vision' }"
                    data-testid="probe-fill-target-vision"
                    @click="probeFillTarget = 'vision'"
                  >
                    填入视觉模型
                  </button>
                </div>
              </div>
              <input
                v-model="probeModelSearch"
                type="text"
                class="input-control mono"
                placeholder="输入关键字搜索可用模型名称..."
                data-testid="probe-models-search"
              />
              <div class="mono models-chips">
                <button
                  v-for="m in filteredProbeModels"
                  :key="m"
                  type="button"
                  class="chip-btn"
                  :title="`点击填入${probeFillTarget === 'vision' ? '视觉' : '文本'}模型：${m}`"
                  :data-testid="`probe-model-chip-${m}`"
                  @click="applyProbedModel(m)"
                >
                  {{ m }}
                </button>
                <span v-if="filteredProbeModels.length === 0" class="muted-text">
                  未匹配到包含「{{ probeModelSearch }}」的模型
                </span>
              </div>
            </div>
          </div>
          <div v-else class="state-box" data-testid="probe-empty-hint">
            尚未执行连通性测试；点击左侧「测试连通性」可校验接口地址与可用模型列表（密钥永不回显）。
          </div>

          <h2 class="panel-title" style="margin-top: 16px;">
            {{ isAdmin ? '当前租户生效配置' : '当前账号生效配置' }}
          </h2>
          <table v-if="activeEffective" class="data-table" data-testid="effective-config-table">
            <tbody>
              <tr>
                <th>生效接口</th>
                <td class="mono" data-testid="effective-endpoint-cell">
                  {{ formatEffectiveEndpointText(activeEffective) }}
                  <span
                    v-if="activeEffective.field_sources.custom_base_url || activeEffective.field_sources.channel_env"
                    class="chip"
                    :title="activeEffective.field_sources.custom_base_url || activeEffective.field_sources.channel_env"
                  >
                    {{ formatFieldSource(activeEffective.field_sources.custom_base_url || activeEffective.field_sources.channel_env) }}
                  </span>
                </td>
              </tr>
              <tr>
                <th>文本模型</th>
                <td class="mono">
                  {{ activeEffective.text_model }}
                  <span
                    v-if="activeEffective.field_sources.text_model"
                    class="chip"
                    :title="activeEffective.field_sources.text_model"
                  >
                    {{ formatFieldSource(activeEffective.field_sources.text_model) }}
                  </span>
                </td>
              </tr>
              <tr>
                <th>视觉模型 / 路线</th>
                <td class="mono" :title="activeEffective.vision_route_source">
                  {{ activeEffective.vision_model }}（{{ formatVisionRouteSource(activeEffective.vision_route_source) }}）
                  <span
                    v-if="activeEffective.field_sources.vision_model"
                    class="chip"
                    :title="activeEffective.field_sources.vision_model"
                  >
                    {{ formatFieldSource(activeEffective.field_sources.vision_model) }}
                  </span>
                </td>
              </tr>
              <tr>
                <th>强制视觉自备接口</th>
                <td class="mono">{{ activeEffective.require_byok_vision ? '已开启' : '未开启' }}</td>
              </tr>
              <tr
                v-if="activeEffective.vision_route_source !== 'BYOK' && !activeEffective.require_byok_vision"
                data-testid="effective-vision-fallback-row"
              >
                <th>未配视觉时回落通道</th>
                <td class="mono" :title="activeEffective.vision_fallback_channel">
                  {{ formatChannelEnv(activeEffective.vision_fallback_channel.split('/')[0]) }} → {{ activeEffective.vision_fallback_endpoint_host }}
                </td>
              </tr>
              <tr>
                <th>默认档位 / 预算上限</th>
                <td class="mono" data-testid="effective-budget-cell">
                  {{ formatTierMode(activeEffective.default_tier) }} /
                  步数 {{ formatStepBudgetLimit(activeEffective.default_max_steps) }} /
                  看图 {{ formatVisionBudgetLimit(activeEffective.default_max_vision_calls) }} /
                  Token {{ formatTokenBudgetLimit(activeEffective.default_max_total_tokens) }} /
                  费用 {{ formatCostBudgetLimit(activeEffective.default_max_cost_rmb) }}
                  <span
                    v-if="activeEffective.field_sources.default_tier"
                    class="chip"
                    :title="activeEffective.field_sources.default_tier"
                  >
                    {{ formatFieldSource(activeEffective.field_sources.default_tier) }}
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
            <h3 class="panel-subtitle">全局默认配置（未覆盖时自动继承）</h3>
            <div class="mono muted-text">
              接口={{ formatEffectiveEndpointText(userConfigData.tenant_default) }}
            </div>
            <div class="mono muted-text" :title="userConfigData.tenant_default.vision_route_source">
              文本={{ userConfigData.tenant_default.text_model }} | 视觉={{ userConfigData.tenant_default.vision_model }}（{{ formatVisionRouteSource(userConfigData.tenant_default.vision_route_source) }}）
            </div>
            <div class="mono muted-text">
              档位={{ formatTierMode(userConfigData.tenant_default.default_tier) }} |
              步数 {{ formatStepBudgetLimit(userConfigData.tenant_default.default_max_steps) }} |
              看图 {{ formatVisionBudgetLimit(userConfigData.tenant_default.default_max_vision_calls) }} |
              Token {{ formatTokenBudgetLimit(userConfigData.tenant_default.default_max_total_tokens) }} |
              费用 {{ formatCostBudgetLimit(userConfigData.tenant_default.default_max_cost_rmb) }}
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
  grid-template-columns: 1.35fr 1fr;
  gap: 14px;
}

.config-grid > * {
  min-width: 0;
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
  margin-bottom: 8px;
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

.nowrap {
  white-space: nowrap;
}

.btn-xs {
  padding: 2px 8px;
  font-size: 11px;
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

@media (max-width: 820px) {
  .form-grid,
  .two-col-grid {
    grid-template-columns: 1fr;
  }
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
  background: var(--warn-soft);
  border-color: var(--warn-border);
  color: var(--warn-text);
}

.notice-info {
  background: var(--accent-soft);
  border-color: var(--accent-border);
  color: var(--accent-text);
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
  position: sticky;
  bottom: 0;
  background: var(--bg-card, #ffffff);
  z-index: 2;
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 16px;
  padding: 10px 0 4px;
  border-top: 1px solid var(--border-subtle);
}

.advanced-details {
  padding: 8px 12px;
}

.details-summary {
  cursor: pointer;
  font-weight: 600;
  font-size: 13px;
  color: var(--text-primary);
  list-style: disclosure-closed;
}

.advanced-details[open] > .details-summary {
  list-style: disclosure-open;
  margin-bottom: 10px;
}

.details-body {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.field-span-2 {
  grid-column: 1 / -1;
}

.price-helper-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.inline-check {
  margin-top: 4px;
  font-size: 12px;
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

.probe-models-box {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.models-toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.fill-target-switch {
  display: flex;
  gap: 4px;
}

.models-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  max-height: 240px;
  overflow-y: auto;
  padding: 8px;
  border-radius: 8px;
  border: 1px solid var(--border-subtle);
  background: var(--bg-card);
}

.chip-btn {
  appearance: none;
  padding: 3px 8px;
  border-radius: 5px;
  background: var(--bg-panel);
  border: 1px solid var(--border-subtle);
  color: var(--text-primary);
  font-family: inherit;
  font-size: 11px;
  cursor: pointer;
}

.chip-btn:hover {
  border-color: var(--accent-sky);
  background: var(--accent-soft);
  color: var(--accent-text);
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
  background: var(--ok-soft);
  border: 1px solid var(--ok-border);
  color: var(--ok-text);
  font-size: 13px;
}
</style>
