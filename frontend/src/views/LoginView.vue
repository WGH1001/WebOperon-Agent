<script setup lang="ts">
import { ref } from 'vue';
import { useRouter } from 'vue-router';
import { useAuthStore } from '../stores/auth';

const auth = useAuthStore();
const router = useRouter();

const tenantId = ref('tenant_a');
const username = ref('op1');
const password = ref('');
const errorMsg = ref('');

async function handleLogin(): Promise<void> {
  errorMsg.value = '';
  try {
    await auth.login(tenantId.value, username.value, password.value);
    await router.push('/');
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '认证失败';
  }
}
</script>

<template>
  <main class="login-page">
    <section class="panel-card login-card">
      <div class="login-header">
        <h1 class="login-title">行者 · WebOperon</h1>
        <p class="login-sub">企业级 Web 自主执行驾驶舱 · 多租户 RBAC 鉴权入口</p>
      </div>

      <form class="login-form" @submit.prevent="handleLogin">
        <div>
          <label class="field-label" for="tenant-input">租户标识 (tenant_id)</label>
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
          <label class="field-label" for="user-input">操作账号 (username)</label>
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
          <label class="field-label" for="pass-input">登录口令</label>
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
          {{ auth.loading ? '认证鉴权中...' : '登录主驾驶舱' }}
        </button>
      </form>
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
</style>
