<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useAuthStore } from '../stores/auth';
import type { TenantPolicy } from '../types/api';

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'changed'): void;
}>();

const auth = useAuthStore();

const currentPassword = ref('');
const newPassword = ref('');
const confirmPassword = ref('');
const submitting = ref(false);
const errorMsg = ref('');
const successMsg = ref('');
const policy = ref<TenantPolicy | null>(null);

const minLength = computed(() => Math.max(8, Math.min(32, Number(policy.value?.password_min_length ?? 8))));

const policyRulesText = computed(() => {
  const parts = [`长度至少 ${minLength.value} 位`];
  if (policy.value?.password_require_upper) parts.push('含大写字母');
  if (policy.value?.password_require_lower) parts.push('含小写字母');
  if (policy.value?.password_require_digit) parts.push('含数字');
  if (policy.value?.password_require_special) parts.push('含特殊字符');
  return parts.join('、');
});

onMounted(async () => {
  try {
    policy.value = await auth.client.getTenantPolicy();
  } catch {
    policy.value = null;
  }
});

async function handleSubmit(): Promise<void> {
  if (submitting.value) {
    return;
  }
  errorMsg.value = '';
  successMsg.value = '';
  if (!currentPassword.value) {
    errorMsg.value = '请输入当前密码';
    return;
  }
  if (newPassword.value.length < minLength.value) {
    errorMsg.value = `新密码长度不能少于 ${minLength.value} 位`;
    return;
  }
  if (newPassword.value !== confirmPassword.value) {
    errorMsg.value = '两次输入的新密码不一致';
    return;
  }
  if (newPassword.value === currentPassword.value) {
    errorMsg.value = '新密码不能与当前密码相同';
    return;
  }
  submitting.value = true;
  try {
    await auth.changePassword({
      current_password: currentPassword.value,
      new_password: newPassword.value,
    });
    successMsg.value = '密码已更新，下次登录请使用新密码';
    currentPassword.value = '';
    newPassword.value = '';
    confirmPassword.value = '';
    emit('changed');
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '修改密码失败';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <div class="modal-backdrop" role="dialog" aria-modal="true" data-testid="change-password-modal">
    <section class="panel-card modal-card">
      <div class="modal-head">
        <h2 class="modal-title">修改登录密码</h2>
        <button
          type="button"
          class="btn btn-sm"
          data-testid="close-change-password-btn"
          @click="emit('close')"
        >
          关闭
        </button>
      </div>

      <p class="policy-hint" data-testid="change-password-policy-hint">
        当前租户密码要求：{{ policyRulesText }}
      </p>

      <form class="modal-form" @submit.prevent="handleSubmit">
        <div class="field-row">
          <label class="field-label" for="cp-current">当前密码</label>
          <input
            id="cp-current"
            v-model="currentPassword"
            type="password"
            class="input-control"
            data-testid="change-pw-current"
            autocomplete="current-password"
            required
          />
        </div>

        <div class="field-row">
          <label class="field-label" for="cp-new">新密码</label>
          <input
            id="cp-new"
            v-model="newPassword"
            type="password"
            class="input-control"
            data-testid="change-pw-new"
            autocomplete="new-password"
            required
          />
        </div>

        <div class="field-row">
          <label class="field-label" for="cp-confirm">确认新密码</label>
          <input
            id="cp-confirm"
            v-model="confirmPassword"
            type="password"
            class="input-control"
            data-testid="change-pw-confirm"
            autocomplete="new-password"
            required
          />
        </div>

        <div v-if="errorMsg" class="modal-error" data-testid="change-pw-error">
          {{ errorMsg }}
        </div>
        <div v-if="successMsg" class="modal-ok" data-testid="change-pw-success">
          {{ successMsg }}
        </div>

        <div class="modal-actions">
          <button
            type="submit"
            class="btn btn-primary"
            :disabled="submitting"
            data-testid="change-pw-submit"
          >
            {{ submitting ? '提交中...' : '确认修改密码' }}
          </button>
          <button type="button" class="btn" @click="emit('close')">
            取消
          </button>
        </div>
      </form>
    </section>
  </div>
</template>

<style scoped>
.modal-backdrop {
  position: fixed;
  inset: 0;
  z-index: 60;
  background: rgba(15, 23, 42, 0.45);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
}

.modal-card {
  width: 100%;
  max-width: 420px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.modal-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}

.modal-title {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
}

.policy-hint {
  margin: 0;
  font-size: 12px;
  color: var(--text-muted);
}

.modal-form {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.field-row {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.modal-error {
  padding: 8px 10px;
  border-radius: 7px;
  background: var(--danger-soft);
  border: 1px solid var(--danger-border);
  color: var(--danger-text);
  font-size: 12px;
}

.modal-ok {
  padding: 8px 10px;
  border-radius: 7px;
  background: var(--ok-soft);
  border: 1px solid var(--ok-border);
  color: var(--ok-text);
  font-size: 12px;
}

.modal-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 4px;
}
</style>
