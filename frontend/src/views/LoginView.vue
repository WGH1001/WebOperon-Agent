<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import { useAuthStore } from '../stores/auth';
import { useBrandingStore } from '../stores/branding';
import { useCockpitStore } from '../stores/cockpit';
import { formatRoleLabel } from '../utils/formatters';

const auth = useAuthStore();
const branding = useBrandingStore();
const cockpit = useCockpitStore();
const router = useRouter();

const tenantId = ref('tenant_a');
const showTenantField = ref(false);
const username = ref('admin1');
const password = ref('');
const errorMsg = ref('');

const captchaId = ref('');
const captchaImageBase64 = ref('');
const captchaCode = ref('');
const captchaLoading = ref(false);
const agreementAccepted = ref(false);
const showAgreementModal = ref<'service' | 'privacy' | null>(null);

const captchaImageUrl = computed(() =>
  captchaImageBase64.value ? `data:image/png;base64,${captchaImageBase64.value}` : '',
);

async function refreshCaptcha(): Promise<void> {
  if (!auth.captchaRequired || captchaLoading.value) {
    return;
  }
  captchaLoading.value = true;
  try {
    const cap = await auth.fetchCaptcha();
    captchaId.value = cap.captcha_id;
    captchaImageBase64.value = cap.image_base64;
    captchaCode.value = '';
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载图形验证码失败';
  } finally {
    captchaLoading.value = false;
  }
}

watch(
  () => auth.captchaRequired,
  (required) => {
    if (required) {
      if (!captchaImageBase64.value) {
        void refreshCaptcha();
      }
    } else {
      captchaId.value = '';
      captchaImageBase64.value = '';
      captchaCode.value = '';
    }
  },
);

onMounted(async () => {
  await auth.loadLoginOptions();
  if (auth.captchaRequired && !captchaImageBase64.value) {
    await refreshCaptcha();
  }
});

function ensureTenantIdOrDefault(): string {
  const clean = tenantId.value.trim();
  if (!clean) {
    tenantId.value = 'tenant_a';
    return 'tenant_a';
  }
  return clean;
}

function toggleTenantField(): void {
  if (showTenantField.value) {
    ensureTenantIdOrDefault();
    showTenantField.value = false;
  } else {
    showTenantField.value = true;
  }
}

async function handleTenantChange(): Promise<void> {
  const clean = ensureTenantIdOrDefault();
  await auth.loadLoginOptions(clean);
  if (auth.captchaRequired && !captchaImageBase64.value) {
    await refreshCaptcha();
  }
}

async function handleLogin(): Promise<void> {
  errorMsg.value = '';
  const resolvedTenantId = ensureTenantIdOrDefault();
  if (auth.agreementRequired && !agreementAccepted.value) {
    errorMsg.value = '请先阅读并同意《用户服务协议》与《隐私保护条例》';
    return;
  }
  if (auth.captchaRequired && !captchaCode.value.trim()) {
    errorMsg.value = '请输入图形验证码';
    return;
  }
  try {
    const options =
      auth.captchaRequired || auth.agreementRequired
        ? {
            captcha_id: auth.captchaRequired ? captchaId.value : undefined,
            captcha_code: auth.captchaRequired ? captchaCode.value.trim() : undefined,
            agreement_accepted: auth.agreementRequired ? agreementAccepted.value : undefined,
          }
        : undefined;
    await auth.login(resolvedTenantId, username.value, password.value, options);
    cockpit.resetWorkspace();
    await router.push('/');
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '登录认证失败';
    if (auth.captchaRequired) {
      void refreshCaptcha();
    }
  }
}

async function handleDemoLogin(targetUsername: string): Promise<void> {
  errorMsg.value = '';
  try {
    await auth.demoLogin(targetUsername);
    cockpit.resetWorkspace();
    await router.push('/');
  } catch (err) {
    errorMsg.value = auth.authError || (err instanceof Error ? err.message : '快捷登录失败');
  }
}
</script>

<template>
  <main class="login-page">
    <section class="panel-card login-card">
      <div class="login-header">
        <div class="login-brand-row">
          <img
            v-if="branding.displayLogoUrl"
            :src="branding.displayLogoUrl"
            alt="系统徽标"
            class="login-brand-logo"
            data-testid="login-brand-logo"
          />
          <div>
            <h1 class="login-title" data-testid="login-brand-title">{{ branding.displayTitle }}</h1>
            <p class="login-sub" data-testid="login-brand-subtitle">{{ branding.displaySubtitle }}</p>
          </div>
        </div>
      </div>

      <form class="login-form" @submit.prevent="handleLogin">
        <div v-if="showTenantField" class="tenant-field-block">
          <label class="field-label" for="tenant-input" title="tenant_id">企业空间标识</label>
          <input
            id="tenant-input"
            v-model="tenantId"
            type="text"
            class="input-control mono"
            data-testid="login-tenant-input"
            @blur="handleTenantChange"
          />
        </div>

        <div>
          <label class="field-label" for="user-input" title="username">登录账号</label>
          <input
            id="user-input"
            v-model="username"
            type="text"
            class="input-control mono"
            data-testid="login-username-input"
            required
          />
        </div>

        <div>
          <label class="field-label" for="pass-input">登录密码</label>
          <input
            id="pass-input"
            v-model="password"
            type="password"
            class="input-control"
            data-testid="login-password-input"
            required
          />
        </div>

        <div v-if="auth.captchaRequired" class="captcha-block" data-testid="login-captcha-block">
          <label class="field-label" for="captcha-input">图形验证码</label>
          <div class="captcha-row">
            <input
              id="captcha-input"
              v-model="captchaCode"
              type="text"
              class="input-control mono"
              placeholder="请输入右侧字符"
              data-testid="captcha-code-input"
              maxlength="8"
              required
            />
            <button
              type="button"
              class="captcha-refresh-btn"
              data-testid="refresh-captcha-btn"
              title="点击刷新验证码"
              @click="refreshCaptcha"
            >
              <img
                v-if="captchaImageUrl"
                :src="captchaImageUrl"
                alt="图形验证码"
                class="captcha-img"
                data-testid="captcha-image"
              />
              <span v-else class="captcha-loading">{{ captchaLoading ? '加载中...' : '刷新' }}</span>
            </button>
          </div>
        </div>

        <label v-if="auth.agreementRequired" class="agreement-row" data-testid="login-agreement-row">
          <input v-model="agreementAccepted" type="checkbox" data-testid="agreement-checkbox" />
          <span>
            我已阅读并同意
            <button
              type="button"
              class="link-btn"
              data-testid="open-service-agreement-btn"
              @click.prevent="showAgreementModal = 'service'"
            >
              《用户服务协议》
            </button>
            与
            <button
              type="button"
              class="link-btn"
              data-testid="open-privacy-policy-btn"
              @click.prevent="showAgreementModal = 'privacy'"
            >
              《隐私保护条例》
            </button>
          </span>
        </label>

        <div v-if="errorMsg" class="login-error" data-testid="login-error-box">
          {{ errorMsg }}
        </div>

        <button
          type="submit"
          class="btn btn-primary login-btn"
          :disabled="auth.loading"
          data-testid="login-submit-btn"
        >
          {{ auth.loading ? '正在验证登录...' : '登录任务工作台' }}
        </button>
      </form>

      <div class="tenant-toggle-row">
        <button
          type="button"
          class="tenant-toggle-btn"
          data-testid="toggle-tenant-field-btn"
          :aria-expanded="showTenantField"
          @click="toggleTenantField"
        >
          {{
            showTenantField
              ? '收起企业空间设置'
              : `切换企业空间（当前：${tenantId.trim() || 'tenant_a'}）`
          }}
        </button>
      </div>

      <section
        v-if="auth.loginOptions?.demo_login_enabled && auth.loginOptions.accounts.length > 0"
        class="demo-login-box"
        data-testid="demo-login-section"
      >
        <div class="demo-login-title">快捷登录（仅本地演示环境）</div>
        <div class="demo-login-grid">
          <button
            v-for="acc in auth.loginOptions.accounts"
            :key="acc.username"
            type="button"
            class="demo-card"
            :disabled="auth.loading"
            :data-testid="`demo-login-${acc.username}`"
            @click="handleDemoLogin(acc.username)"
          >
            <span class="demo-card-label">{{ acc.label }}</span>
            <span
              class="demo-card-role badge badge-sky"
              :data-testid="`demo-role-${acc.username}`"
              :title="acc.role"
            >
              {{ formatRoleLabel(acc.role) }}
            </span>
            <span class="demo-card-meta mono">{{ acc.username }} @ {{ auth.loginOptions.tenant_id }}</span>
          </button>
        </div>
      </section>
    </section>

    <div
      v-if="showAgreementModal"
      class="agreement-backdrop"
      role="dialog"
      aria-modal="true"
      data-testid="agreement-modal"
    >
      <section class="panel-card agreement-dialog">
        <div class="agreement-head">
          <h2 class="agreement-title">
            {{ showAgreementModal === 'service' ? '《用户服务协议》' : '《隐私保护条例》' }}（{{ auth.agreementVersion }}）
          </h2>
          <button type="button" class="btn btn-sm" data-testid="close-agreement-modal-btn" @click="showAgreementModal = null">
            关闭
          </button>
        </div>
        <div v-if="showAgreementModal === 'service'" class="agreement-body">
          <p>1. 本平台仅供授权租户人员开展合规的网页自动化执行与人工复核工作，严禁未经授权访问第三方站点或尝试绕过安全校验。</p>
          <p>2. 不可逆业务提交操作均须经人工核对金额、表单字段并确认放行后方可继续执行。</p>
          <p>3. 您的全部操作行为及接口调用记录将按租户隔离保存于不可篡改安全日志中，用于合规追溯。</p>
        </div>
        <div v-else class="agreement-body">
          <p>1. 您的登录口令采用高强度单向散列存储，目标系统账号密码采用加密托管且不向界面及模型回传明文。</p>
          <p>2. 任务执行过程中的截图留存与接口流量日志均自动对敏感参数和输入字段实施脱敏遮罩保护。</p>
          <p>3. 不同租户之间的业务数据、模型配置与操作日志严格隔离存储与访问。</p>
        </div>
        <div class="agreement-foot">
          <button
            type="button"
            class="btn btn-primary btn-sm"
            data-testid="accept-agreement-modal-btn"
            @click="agreementAccepted = true; showAgreementModal = null"
          >
            我已阅读并同意
          </button>
        </div>
      </section>
    </div>
  </main>
</template>

<style scoped>
.login-page {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
}

.login-card {
  width: 100%;
  max-width: 400px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.login-title {
  margin: 0 0 4px;
  font-size: 20px;
  color: var(--accent-sky);
}

.login-brand-row {
  display: flex;
  align-items: center;
  gap: 10px;
}

.login-brand-logo {
  width: 40px;
  height: 40px;
  object-fit: contain;
  border-radius: 6px;
  flex-shrink: 0;
}

.login-sub {
  margin: 0;
  color: var(--text-muted);
  font-size: 12px;
}

.login-form {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.login-error {
  padding: 8px 10px;
  border-radius: 7px;
  background: var(--danger-soft);
  border: 1px solid var(--danger-border);
  color: var(--danger-text);
  font-size: 12px;
}

.login-btn {
  width: 100%;
  padding: 9px 12px;
}

.tenant-field-block {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.tenant-toggle-row {
  display: flex;
  justify-content: center;
}

.tenant-toggle-btn {
  border: none;
  background: transparent;
  padding: 2px 6px;
  color: var(--text-muted);
  font-size: 12px;
  cursor: pointer;
  transition: color 0.15s ease;
}

.tenant-toggle-btn:hover {
  color: var(--accent-sky);
}

.demo-login-box {
  border-top: 1px solid var(--border-subtle, #e2e8f0);
  padding-top: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.demo-login-title {
  font-size: 12px;
  font-weight: 600;
  color: var(--text-muted);
}

.demo-login-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}

.demo-card {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  padding: 8px 10px;
  border-radius: 7px;
  border: 1px solid var(--border-subtle, #cbd5e1);
  background: var(--bg-panel);
  color: inherit;
  cursor: pointer;
  text-align: left;
  transition: border-color 0.15s ease, background 0.15s ease;
}

.demo-card:hover:not(:disabled) {
  border-color: var(--accent-sky, #2563eb);
  background: var(--accent-soft);
}

.demo-card:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

.demo-card-label {
  font-size: 12px;
  font-weight: 600;
}

.demo-card-meta {
  font-size: 11px;
  color: var(--text-muted);
}

.demo-card-role {
  align-self: flex-start;
  margin-top: 2px;
}

.captcha-block {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.captcha-row {
  display: flex;
  gap: 8px;
  align-items: center;
}

.captcha-refresh-btn {
  flex-shrink: 0;
  padding: 0;
  width: 140px;
  height: 40px;
  border: 1px solid var(--border-subtle, #cbd5e1);
  border-radius: 6px;
  background: var(--bg-panel);
  cursor: pointer;
  overflow: hidden;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.captcha-img {
  width: 100%;
  height: 100%;
  object-fit: cover;
  display: block;
}

.captcha-loading {
  font-size: 12px;
  color: var(--text-muted);
}

.agreement-row {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  font-size: 12px;
  color: var(--text-secondary, #475569);
}

.link-btn {
  border: none;
  background: transparent;
  padding: 0;
  color: var(--accent-sky, #2563eb);
  cursor: pointer;
  font-size: inherit;
  text-decoration: underline;
}

.agreement-backdrop {
  position: fixed;
  inset: 0;
  z-index: 60;
  background: rgba(15, 23, 42, 0.45);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
}

.agreement-dialog {
  width: 100%;
  max-width: 460px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.agreement-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.agreement-title {
  margin: 0;
  font-size: 15px;
  font-weight: 700;
}

.agreement-body {
  font-size: 13px;
  line-height: 1.6;
  color: var(--text-secondary, #334155);
}

.agreement-body p {
  margin: 0 0 8px;
}

.agreement-foot {
  display: flex;
  justify-content: flex-end;
}
</style>
