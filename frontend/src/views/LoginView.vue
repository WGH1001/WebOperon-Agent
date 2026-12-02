<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import { formatRoleLabel } from '../utils/formatters';

const auth = useAuthStore();
const cockpit = useCockpitStore();
const router = useRouter();

const tenantId = ref('tenant_a');
const username = ref('op1');
const password = ref('');
const errorMsg = ref('');

onMounted(() => {
  void auth.loadLoginOptions();
});

async function handleLogin(): Promise<void> {
  errorMsg.value = '';
  try {
    await auth.login(tenantId.value, username.value, password.value);
    cockpit.resetWorkspace();
    await router.push('/');
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '登录认证失败';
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
        <h1 class="login-title">行者 · WebOperon</h1>
        <p class="login-sub">企业级网页自主执行工作台 · 多租户安全鉴权入口</p>
      </div>

      <form class="login-form" @submit.prevent="handleLogin">
        <div>
          <label class="field-label" for="tenant-input" title="tenant_id">租户标识</label>
          <input
            id="tenant-input"
            v-model="tenantId"
            type="text"
            class="input-control mono"
            data-testid="login-tenant-input"
            required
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
  background: var(--bg-soft, #f8fafc);
  color: inherit;
  cursor: pointer;
  text-align: left;
  transition: border-color 0.15s ease, background 0.15s ease;
}

.demo-card:hover:not(:disabled) {
  border-color: var(--accent-sky, #2563eb);
  background: #eff6ff;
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
</style>
