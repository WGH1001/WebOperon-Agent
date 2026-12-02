<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue';
import { useBrandingStore } from '../stores/branding';
import type { BrandTheme } from '../types/api';
import { formatThemeLabel } from '../utils/formatters';

const branding = useBrandingStore();

const form = reactive({
  brand_title: '',
  brand_subtitle: '',
  brand_theme: 'light' as BrandTheme,
});

const saving = ref(false);
const uploading = ref(false);
const errorMsg = ref('');
const successMsg = ref('');
const fileInputRef = ref<HTMLInputElement | null>(null);

const THEME_OPTIONS: BrandTheme[] = ['light', 'dark', 'slate'];

function syncFormFromStore(): void {
  form.brand_title = branding.tenantBranding?.brand_title ?? '';
  form.brand_subtitle = branding.tenantBranding?.brand_subtitle ?? '';
  form.brand_theme = branding.tenantBranding?.brand_theme ?? 'light';
}

onMounted(async () => {
  await branding.loadTenantBranding();
  syncFormFromStore();
});

async function handleSave(): Promise<void> {
  saving.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    await branding.saveTenantBranding({
      brand_title: form.brand_title,
      brand_subtitle: form.brand_subtitle,
      brand_theme: form.brand_theme,
    });
    syncFormFromStore();
    successMsg.value = '租户品牌与默认主题配置已保存生效';
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '保存品牌配置失败';
  } finally {
    saving.value = false;
  }
}

async function handleClearLogo(): Promise<void> {
  saving.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    await branding.saveTenantBranding({ clear_logo: true });
    syncFormFromStore();
    successMsg.value = '已恢复系统默认徽标';
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '清除徽标失败';
  } finally {
    saving.value = false;
  }
}

async function handleLogoChange(ev: Event): Promise<void> {
  const input = ev.target as HTMLInputElement;
  const file = input.files?.[0];
  if (!file) {
    return;
  }
  if (file.size > 512 * 1024) {
    errorMsg.value = '图片大小不能超过 512KB';
    input.value = '';
    return;
  }
  uploading.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    await branding.uploadLogo(file);
    syncFormFromStore();
    successMsg.value = '企业徽标上传成功，已完成安全校验与缩放';
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '上传徽标失败';
  } finally {
    uploading.value = false;
    input.value = '';
  }
}
</script>

<template>
  <section class="panel-card branding-panel" data-testid="branding-settings-panel">
    <h2 class="panel-title">品牌与主题样式设置</h2>
    <p class="field-hint">
      管理员可自定义租户系统徽标（仅支持 PNG / JPEG / WebP，最大 512KB，严禁 SVG）、主副标题与租户默认配色。
    </p>

    <div v-if="errorMsg" class="state-error" data-testid="branding-error">{{ errorMsg }}</div>
    <div v-if="successMsg" class="state-ok" data-testid="branding-success">{{ successMsg }}</div>

    <div class="branding-grid">
      <div class="sub-panel">
        <div class="field-label">当前效果预览</div>
        <div class="preview-card">
          <img
            v-if="branding.displayLogoUrl"
            :src="branding.displayLogoUrl"
            alt="租户徽标预览"
            class="preview-logo"
            data-testid="branding-preview-logo"
          />
          <span v-else class="preview-dot" />
          <div>
            <div class="preview-title">{{ form.brand_title.trim() || '行者 · WebOperon' }}</div>
            <div class="preview-sub">{{ form.brand_subtitle.trim() || '企业级网页自主执行工作台 · 多租户安全鉴权入口' }}</div>
          </div>
        </div>

        <div class="logo-actions">
          <input
            ref="fileInputRef"
            type="file"
            accept="image/png,image/jpeg,image/webp"
            class="hidden-file"
            data-testid="branding-logo-input"
            @change="handleLogoChange"
          />
          <button
            type="button"
            class="btn btn-sm btn-primary"
            :disabled="uploading"
            data-testid="branding-upload-btn"
            @click="fileInputRef?.click()"
          >
            {{ uploading ? '上传处理中...' : '上传企业徽标 (PNG/JPEG/WebP)' }}
          </button>
          <button
            type="button"
            class="btn btn-sm"
            :disabled="saving || !branding.displayLogoUrl"
            data-testid="branding-clear-logo-btn"
            @click="handleClearLogo"
          >
            清除自定义徽标
          </button>
        </div>
      </div>

      <form class="sub-panel branding-form" @submit.prevent="handleSave">
        <div>
          <label class="field-label" for="brand-title-input">系统主标题（留空恢复默认「行者 · WebOperon」）</label>
          <input
            id="brand-title-input"
            v-model="form.brand_title"
            type="text"
            maxlength="64"
            class="input-control"
            placeholder="例如：星辰集团智能协同平台"
            data-testid="branding-title-input"
          />
        </div>
        <div>
          <label class="field-label" for="brand-sub-input">系统副标题</label>
          <input
            id="brand-sub-input"
            v-model="form.brand_subtitle"
            type="text"
            maxlength="128"
            class="input-control"
            placeholder="例如：安全可控的跨系统流程执行中枢"
            data-testid="branding-subtitle-input"
          />
        </div>
        <div>
          <label class="field-label" for="brand-theme-select">租户默认主题配色</label>
          <select
            id="brand-theme-select"
            v-model="form.brand_theme"
            class="select-control"
            data-testid="branding-theme-select"
          >
            <option v-for="t in THEME_OPTIONS" :key="t" :value="t">
              {{ formatThemeLabel(t) }}
            </option>
          </select>
        </div>
        <div class="form-foot">
          <button
            type="submit"
            class="btn btn-primary btn-sm"
            :disabled="saving"
            data-testid="branding-save-btn"
          >
            {{ saving ? '保存中...' : '保存品牌与主题设置' }}
          </button>
        </div>
      </form>
    </div>
  </section>
</template>

<style scoped>
.branding-panel {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.branding-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

@media (max-width: 900px) {
  .branding-grid {
    grid-template-columns: 1fr;
  }
}

.preview-card {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 12px;
  border-radius: 8px;
  background: var(--bg-card);
  border: 1px solid var(--border-subtle);
  margin: 8px 0 12px;
}

.preview-logo {
  width: 40px;
  height: 40px;
  object-fit: contain;
  border-radius: 6px;
}

.preview-dot {
  width: 14px;
  height: 14px;
  border-radius: 50%;
  background: var(--accent-sky);
}

.preview-title {
  font-weight: 700;
  font-size: 14px;
  color: var(--text-primary);
}

.preview-sub {
  font-size: 12px;
  color: var(--text-muted);
}

.logo-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.hidden-file {
  display: none;
}

.branding-form {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.form-foot {
  display: flex;
  justify-content: flex-end;
}

.state-ok {
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--ok-soft);
  border: 1px solid var(--ok-border);
  color: var(--ok-text);
  font-size: 12px;
}
</style>
