<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { useRouter } from 'vue-router';
import {
  deleteTenantModelConfig,
  fetchModelCatalog,
  fetchTenantModelConfig,
  probeTenantModelConfig,
  updateTenantModelConfig,
} from '../api/batch_and_models';
import { ApiError } from '../api/client';
import TopNavShell from '../components/TopNavShell.vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import type {
  CatalogModelItem,
  TenantModelCatalogResponse,
  TenantModelConfigResponse,
  TenantModelProbeResponse,
  TierMode,
} from '../types/api';

const auth = useAuthStore();
const cockpit = useCockpitStore();
const router = useRouter();

const loading = ref(false);
const saving = ref(false);
const probing = ref(false);
const errorMsg = ref('');
const successMsg = ref('');

const catalog = ref<TenantModelCatalogResponse | null>(null);
const configData = ref<TenantModelConfigResponse | null>(null);
const probeResult = ref<TenantModelProbeResponse | null>(null);

const form = reactive({
  enabled: true,
  model_source: 'CATALOG' as 'CATALOG' | 'BYOK',
  preferred_channel_env: '' as '' | 'prod' | 'demo',
  text_model: '',
  vision_model: '',
  custom_base_url: '',
  api_key: '',
  clear_api_key: false,
  require_byok_vision: false,
  default_tier: '' as '' | TierMode,
  default_max_steps: '',
  default_max_vision_calls: '',
  default_max_cost_rmb: '',
  tenant_price_in_per_1k: '',
  tenant_price_out_per_1k: '',
});

const hasSavedKey = computed(() => Boolean(configData.value?.stored.has_custom_api_key));
const apiKeyMasked = computed(() => configData.value?.stored.api_key_masked ?? null);

// W13.4 两角色：USER 只读租户默认模型配置（GET 已开放），仅 ADMIN 可写 / 探活（W13.5 再开个人配置）
const canManageModelConfig = computed(() => auth.canManageModelConfig);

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
  return form.vision_model.trim() || configData.value?.effective.vision_model || '';
});

const visionFallbackChannel = computed(() => {
  return configData.value?.effective.vision_fallback_channel || 'demo/vision';
});

const visionFallbackEndpointHost = computed(() => {
  return configData.value?.effective.vision_fallback_endpoint_host || 'api.siliconflow.cn';
});

const canSave = computed(() => {
  if (!canManageModelConfig.value) {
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

function syncFormFromResponse(res: TenantModelConfigResponse): void {
  const s = res.stored;
  form.enabled = s.enabled;
  form.model_source = s.model_source === 'BYOK' ? 'BYOK' : 'CATALOG';
  form.preferred_channel_env = s.preferred_channel_env ?? '';
  form.text_model = s.text_model ?? '';
  form.vision_model = s.vision_model ?? '';
  form.custom_base_url = s.custom_base_url ?? '';
  form.api_key = '';
  form.clear_api_key = false;
  form.require_byok_vision = Boolean(s.require_byok_vision);
  form.default_tier = s.default_tier ?? '';
  form.default_max_steps = s.default_max_steps != null ? String(s.default_max_steps) : '';
  form.default_max_vision_calls = s.default_max_vision_calls != null ? String(s.default_max_vision_calls) : '';
  form.default_max_cost_rmb = s.default_max_cost_rmb ?? '';
  form.tenant_price_in_per_1k = s.tenant_price_in_per_1k ?? '';
  form.tenant_price_out_per_1k = s.tenant_price_out_per_1k ?? '';
}

async function loadData(): Promise<void> {
  loading.value = true;
  errorMsg.value = '';
  try {
    const [catRes, cfgRes] = await Promise.all([
      fetchModelCatalog(),
      fetchTenantModelConfig(),
    ]);
    catalog.value = catRes;
    configData.value = cfgRes;
    syncFormFromResponse(cfgRes);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载模型配置失败';
  } finally {
    loading.value = false;
  }
}

function applyCatalogTemplate(item: CatalogModelItem): void {
  form.model_source = 'CATALOG';
  form.preferred_channel_env = (item.channel_env === 'prod' || item.channel_env === 'demo')
    ? item.channel_env
    : '';
  form.custom_base_url = '';
  if (item.channel_kind === 'vision') {
    form.vision_model = item.model_name;
  } else {
    form.text_model = item.model_name;
  }
  successMsg.value = `已从平台目录填充模板：${item.channel_env}/${item.channel_kind} · ${item.model_name}`;
  errorMsg.value = '';
}

async function handleProbe(channelKind: 'text' | 'vision'): Promise<void> {
  if (!canManageModelConfig.value) {
    return;
  }
  probing.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const res = await probeTenantModelConfig({
      preferred_channel_env: form.preferred_channel_env || null,
      text_model: form.text_model.trim() || null,
      vision_model: form.vision_model.trim() || null,
      channel_kind: channelKind,
      model_source: form.model_source,
      custom_base_url: form.model_source === 'BYOK' ? (form.custom_base_url.trim() || null) : null,
      api_key: form.api_key.trim() || null,
    });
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

    const res = await updateTenantModelConfig({
      enabled: form.enabled,
      preferred_channel_env: form.preferred_channel_env || null,
      text_model: form.text_model.trim() || null,
      vision_model: form.vision_model.trim() || null,
      model_source: form.model_source,
      require_byok_vision: form.require_byok_vision,
      custom_base_url: form.model_source === 'BYOK' ? (form.custom_base_url.trim() || null) : null,
      api_key: apiKeyPayload,
      default_tier: form.default_tier || null,
      default_max_steps: form.default_max_steps.trim() ? Number(form.default_max_steps.trim()) : null,
      default_max_vision_calls: form.default_max_vision_calls.trim()
        ? Number(form.default_max_vision_calls.trim())
        : null,
      default_max_cost_rmb: form.default_max_cost_rmb.trim() || null,
      tenant_price_in_per_1k: form.tenant_price_in_per_1k.trim() || null,
      tenant_price_out_per_1k: form.tenant_price_out_per_1k.trim() || null,
    });
    configData.value = res;
    syncFormFromResponse(res);
    successMsg.value = '租户模型配置已保存并同步写入审计链';
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '保存模型配置失败';
  } finally {
    saving.value = false;
  }
}

async function handleReset(): Promise<void> {
  if (!canManageModelConfig.value) {
    return;
  }
  saving.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const res = await deleteTenantModelConfig();
    configData.value = res;
    syncFormFromResponse(res);
    probeResult.value = null;
    successMsg.value = '已解绑自定义模型配置并回落系统默认路由';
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
          <h1 class="view-title">租户模型与 BYOK 网关配置台</h1>
          <p class="view-subtitle">
            全局默认模型与 BYOK 网关配置：支持平台目录模板与 BYOK 自定义 OpenAI 兼容端点、视觉数据流向披露及 /probe 连通性验证
          </p>
        </div>
        <div v-if="!canManageModelConfig" class="readonly-notice" data-testid="model-config-readonly-hint">
          当前账号仅可查看租户全局默认模型配置，修改与探活仅 ADMIN 可操作。
        </div>
        <div class="header-badges">
          <span
            v-if="catalog?.strict_inner_model_only"
            class="badge badge-danger"
            data-testid="strict-inner-lock-badge"
          >
            STRICT_INNER_MODEL_ONLY 已锁定 prod 内网通道
          </span>
          <span v-if="apiKeyMasked" class="badge badge-ok mono" data-testid="stored-key-masked">
            已存密钥: {{ apiKeyMasked }}
          </span>
        </div>
      </div>

      <div v-if="errorMsg" class="state-error" data-testid="model-config-error">
        <span>{{ errorMsg }}</span>
      </div>
      <div v-if="successMsg" class="state-ok" data-testid="model-config-success">
        <span>{{ successMsg }}</span>
      </div>

      <section v-if="loading && !configData" class="panel-card" data-testid="model-config-loading">
        正在加载租户模型目录与生效配置...
      </section>

      <div v-else class="config-grid">
        <section class="panel-card">
          <h2 class="panel-title">1. 平台实测目录快捷模板（非静态白名单）</h2>
          <p class="panel-desc">点击一键回填模型与通道；选择 BYOK 模式时仍可自由输入任意 provider 模型名。</p>
          <div class="catalog-list" data-testid="catalog-template-list">
            <button
              v-for="item in catalog?.platform_models ?? []"
              :key="`${item.channel_env}:${item.channel_kind}:${item.model_key}`"
              type="button"
              class="btn btn-sm catalog-btn"
              :disabled="!canManageModelConfig"
              :data-testid="`catalog-tpl-${item.channel_env}-${item.channel_kind}-${item.model_key}`"
              @click="applyCatalogTemplate(item)"
            >
              <span>{{ item.channel_env }}/{{ item.channel_kind }} · {{ item.model_name }}</span>
              <span class="muted-text mono">¥{{ item.price_in_per_1k }} / ¥{{ item.price_out_per_1k }}</span>
            </button>
          </div>

          <h2 class="panel-title" style="margin-top: 16px;">2. 路由模式与端点凭据</h2>
          <div class="form-grid">
            <label class="checkbox-row">
              <input
                v-model="form.enabled"
                type="checkbox"
                :disabled="!canManageModelConfig"
                data-testid="model-enabled-checkbox"
              />
              <span>启用租户级模型覆盖配置</span>
            </label>

            <div class="field-row">
              <label class="field-label" for="model-source-select">模型来源（model_source）</label>
              <select
                id="model-source-select"
                v-model="form.model_source"
                class="select-control"
                :disabled="!canManageModelConfig"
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
                :disabled="Boolean(catalog?.strict_inner_model_only) || !canManageModelConfig"
                data-testid="preferred-channel-env-select"
              >
                <option value="">跟随系统默认</option>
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
                :disabled="!canManageModelConfig"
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
                :disabled="!canManageModelConfig"
                :placeholder="apiKeyMasked ? `已保存 ${apiKeyMasked}，留空保持原密钥` : '请输入租户自备 API Key'"
                data-testid="byok-api-key-input"
              />
              <label v-if="hasSavedKey" class="checkbox-row">
                <input
                  v-model="form.clear_api_key"
                  type="checkbox"
                  :disabled="!canManageModelConfig"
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
                :disabled="!canManageModelConfig"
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
                :disabled="!canManageModelConfig"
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
                :disabled="!canManageModelConfig"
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

          <h2 class="panel-title" style="margin-top: 16px;">3. 租户自填单价与降级预算封顶（可选）</h2>
          <p class="panel-desc">
            以下单价用于估算租户侧内部参考成本（tenant_cost_source=SELF_REPORTED），不作为对账或结算依据；留空时 BYOK 任务计为“未计量”。
          </p>
          <div class="two-col-grid">
            <div class="field-row">
              <label class="field-label" for="price-in">输入单价（元 / 1K Tokens，Decimal 4 位）</label>
              <input
                id="price-in"
                v-model="form.tenant_price_in_per_1k"
                type="text"
                class="input-control mono"
                :disabled="!canManageModelConfig"
                placeholder="如 0.0020"
                data-testid="tenant-price-in-input"
              />
            </div>
            <div class="field-row">
              <label class="field-label" for="price-out">输出单价（元 / 1K Tokens，Decimal 4 位）</label>
              <input
                id="price-out"
                v-model="form.tenant_price_out_per_1k"
                type="text"
                class="input-control mono"
                :disabled="!canManageModelConfig"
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
                :disabled="!canManageModelConfig"
                data-testid="default-tier-select"
              >
                <option value="">跟随平台默认</option>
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
                :disabled="!canManageModelConfig"
                placeholder="如 2.0000"
                data-testid="default-max-cost-input"
              />
            </div>
          </div>

          <div class="action-bar">
            <button
              type="button"
              class="btn"
              :disabled="probing || !canManageModelConfig"
              data-testid="probe-text-btn"
              @click="handleProbe('text')"
            >
              {{ probing ? '探测中...' : '测试连通性（text）' }}
            </button>
            <button
              type="button"
              class="btn"
              :disabled="probing || !canManageModelConfig"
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
              {{ saving ? '保存中...' : '保存配置' }}
            </button>
            <button
              type="button"
              class="btn btn-danger"
              :disabled="saving || !canManageModelConfig"
              data-testid="reset-model-config-btn"
              @click="handleReset"
            >
              解绑并恢复默认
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

          <h2 class="panel-title" style="margin-top: 16px;">当前租户生效快照</h2>
          <table v-if="configData" class="data-table" data-testid="effective-config-table">
            <tbody>
              <tr>
                <th>生效来源 / 通道</th>
                <td class="mono">{{ configData.effective.model_source }} / {{ configData.effective.channel_env }}</td>
              </tr>
              <tr>
                <th>text_model</th>
                <td class="mono">{{ configData.effective.text_model }}</td>
              </tr>
              <tr>
                <th>vision_model / 路由</th>
                <td class="mono">{{ configData.effective.vision_model }} ({{ configData.effective.vision_route_source }})</td>
              </tr>
              <tr>
                <th>require_byok_vision</th>
                <td class="mono">{{ configData.effective.require_byok_vision }}</td>
              </tr>
              <tr>
                <th>回落视觉通道 Host</th>
                <td class="mono">{{ configData.effective.vision_fallback_channel }} → {{ configData.effective.vision_fallback_endpoint_host }}</td>
              </tr>
              <tr>
                <th>默认档位 / 预算封顶</th>
                <td class="mono">{{ configData.effective.default_tier }} / ¥{{ configData.effective.default_max_cost_rmb }}</td>
              </tr>
            </tbody>
          </table>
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

.panel-title {
  margin: 0 0 6px;
  font-size: 15px;
  font-weight: 700;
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
