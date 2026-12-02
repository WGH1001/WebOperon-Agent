<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { useRouter } from 'vue-router';
import TopNavShell from '../components/TopNavShell.vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import type { RoleKind, TenantPolicy, UserProfile } from '../types/api';
import { formatLocalDateTime, formatRoleLabel } from '../utils/formatters';

const auth = useAuthStore();
const cockpit = useCockpitStore();
const router = useRouter();

const loading = ref(false);
const errorMsg = ref('');
const successMsg = ref('');

const users = ref<UserProfile[]>([]);
const policy = ref<TenantPolicy | null>(null);

const showCreate = ref(false);
const creating = ref(false);
const createForm = reactive({
  username: '',
  password: '',
  role: 'USER' as RoleKind,
  display_name: '',
});

const resetTarget = ref<UserProfile | null>(null);
const resetPassword = ref('');
const resetting = ref(false);
const policySaving = ref(false);

const loginCaptchaRequired = ref(false);
const loginAgreementRequired = ref(false);
const pwMinLength = ref(8);
const pwRequireUpper = ref(false);
const pwRequireLower = ref(false);
const pwRequireDigit = ref(false);
const pwRequireSpecial = ref(false);

const adminCount = computed(() => users.value.filter((u) => u.role === 'ADMIN' && u.active).length);

const passwordPolicyHint = computed(() => {
  const parts = [`至少 ${Math.max(8, Math.min(32, Number(pwMinLength.value) || 8))} 位`];
  if (pwRequireUpper.value) parts.push('含大写字母');
  if (pwRequireLower.value) parts.push('含小写字母');
  if (pwRequireDigit.value) parts.push('含数字');
  if (pwRequireSpecial.value) parts.push('含特殊字符');
  return parts.join('、');
});

const createDisabled = computed(
  () =>
    !auth.canManageTenant ||
    creating.value ||
    createForm.username.trim().length < 2 ||
    createForm.password.length < pwMinLength.value,
);

function syncPolicyRefs(pol: TenantPolicy | null): void {
  if (!pol) {
    return;
  }
  loginCaptchaRequired.value = Boolean(pol.login_captcha_required ?? pol.effective_login_captcha_required ?? false);
  loginAgreementRequired.value = Boolean(
    pol.login_agreement_required ?? pol.effective_login_agreement_required ?? false,
  );
  pwMinLength.value = Math.max(8, Math.min(32, Number(pol.password_min_length ?? 8)));
  pwRequireUpper.value = Boolean(pol.password_require_upper ?? false);
  pwRequireLower.value = Boolean(pol.password_require_lower ?? false);
  pwRequireDigit.value = Boolean(pol.password_require_digit ?? false);
  pwRequireSpecial.value = Boolean(pol.password_require_special ?? false);
}

async function loadAll(): Promise<void> {
  loading.value = true;
  errorMsg.value = '';
  try {
    const [list, pol] = await Promise.all([auth.client.listTenantUsers(), auth.client.getTenantPolicy()]);
    users.value = list;
    policy.value = pol;
    syncPolicyRefs(pol);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载用户与策略失败';
  } finally {
    loading.value = false;
  }
}

async function handleCreate(): Promise<void> {
  if (createDisabled.value) {
    return;
  }
  creating.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    await auth.client.createTenantUser({
      username: createForm.username.trim(),
      password: createForm.password,
      role: createForm.role,
      display_name: createForm.display_name.trim(),
    });
    successMsg.value = `用户 ${createForm.username.trim()} 已创建`;
    createForm.username = '';
    createForm.password = '';
    createForm.display_name = '';
    showCreate.value = false;
    await loadAll();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '创建用户失败';
  } finally {
    creating.value = false;
  }
}

async function toggleActive(user: UserProfile): Promise<void> {
  if (!auth.canManageTenant || user.user_id === auth.user?.user_id) {
    return;
  }
  errorMsg.value = '';
  successMsg.value = '';
  try {
    await auth.client.updateTenantUser(user.user_id, { active: !user.active });
    successMsg.value = `用户 ${user.username} 已${user.active ? '停用' : '启用'}`;
    await loadAll();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '更新用户失败';
  }
}

function changeRole(user: UserProfile, event: Event): void {
  if (!auth.canManageTenant || user.user_id === auth.user?.user_id) {
    return;
  }
  const selectEl = event.target as HTMLSelectElement;
  const target = selectEl.value as RoleKind;
  if (target === user.role) {
    return;
  }
  void applyRoleChange(user, target, selectEl);
}

async function applyRoleChange(user: UserProfile, target: RoleKind, selectEl: HTMLSelectElement): Promise<void> {
  errorMsg.value = '';
  successMsg.value = '';
  try {
    await auth.client.updateTenantUser(user.user_id, { role: target });
    successMsg.value = `用户 ${user.username} 角色已更新为 ${formatRoleLabel(target)}`;
    await loadAll();
  } catch (err) {
    selectEl.value = user.role;
    errorMsg.value = err instanceof Error ? err.message : '更新角色失败';
  }
}

function openReset(user: UserProfile): void {
  resetTarget.value = user;
  resetPassword.value = '';
}

async function handleResetPassword(): Promise<void> {
  if (!auth.canManageTenant || !resetTarget.value || resetting.value) {
    return;
  }
  if (resetPassword.value.length < pwMinLength.value) {
    errorMsg.value = `新密码至少 ${pwMinLength.value} 位`;
    return;
  }
  resetting.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    await auth.client.resetTenantUserPassword(resetTarget.value.user_id, resetPassword.value);
    successMsg.value = `用户 ${resetTarget.value.username} 的密码已重置`;
    resetTarget.value = null;
    resetPassword.value = '';
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '重置密码失败';
  } finally {
    resetting.value = false;
  }
}

async function saveStrictPolicy(next: boolean): Promise<void> {
  if (!auth.canManageTenant || policySaving.value) {
    return;
  }
  policySaving.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    policy.value = await auth.client.updateTenantPolicy({ strict_admin_approval: next });
    successMsg.value = next
      ? '严格审批模式已开启：发起人不可自批，须由他人完成提交前人工确认'
      : '严格审批模式已关闭：发起人可自批，每次自批写入防篡改操作记录';
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '更新策略失败';
  } finally {
    policySaving.value = false;
  }
}

async function saveAllowUserByokPolicy(next: boolean): Promise<void> {
  if (!auth.canManageTenant || policySaving.value) {
    return;
  }
  policySaving.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    policy.value = await auth.client.updateTenantPolicy({ allow_user_byok: next });
    syncPolicyRefs(policy.value);
    successMsg.value = next
      ? '已允许普通用户配置个人模型与自定义密钥'
      : '已关闭普通用户自定义模型配置：普通用户将统一继承系统管理员全局默认';
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '更新策略失败';
  } finally {
    policySaving.value = false;
  }
}

async function saveSecurityAndPasswordPolicy(): Promise<void> {
  if (!auth.canManageTenant || policySaving.value) {
    return;
  }
  const minLen = Math.max(8, Math.min(32, Number(pwMinLength.value) || 8));
  pwMinLength.value = minLen;
  policySaving.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    policy.value = await auth.client.updateTenantPolicy({
      login_captcha_required: loginCaptchaRequired.value,
      login_agreement_required: loginAgreementRequired.value,
      password_min_length: minLen,
      password_require_upper: pwRequireUpper.value,
      password_require_lower: pwRequireLower.value,
      password_require_digit: pwRequireDigit.value,
      password_require_special: pwRequireSpecial.value,
    });
    syncPolicyRefs(policy.value);
    successMsg.value = '登录安全与密码复杂度策略已更新';
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '保存安全策略失败';
  } finally {
    policySaving.value = false;
  }
}

async function handleLogout(): Promise<void> {
  cockpit.resetWorkspace();
  auth.logout();
  await router.push('/login');
}

onMounted(() => {
  void loadAll();
});
</script>

<template>
  <div class="view-shell" data-testid="admin-users-view">
    <TopNavShell @logout="handleLogout" />
    <main class="view-container">
      <div class="view-header-row">
        <div>
          <h1 class="view-title">用户与租户策略管理</h1>
          <p class="view-subtitle">
            仅系统管理员可见：成员启停、角色调整、密码重置，以及租户级提交前确认与模型策略开关
          </p>
        </div>
        <div class="head-actions">
          <button
            type="button"
            class="btn btn-primary"
            data-testid="admin-toggle-create"
            @click="showCreate = !showCreate"
          >
            {{ showCreate ? '收起新建' : '新建用户' }}
          </button>
        </div>
      </div>

      <div v-if="errorMsg" class="state-error" data-testid="admin-error-box">
        <span>{{ errorMsg }}</span>
      </div>
      <div v-if="successMsg" class="state-ok" data-testid="admin-success-box">
        <span>{{ successMsg }}</span>
      </div>

      <section v-if="showCreate" class="panel-card" data-testid="admin-create-panel">
        <h2 class="panel-title">新建用户</h2>
        <form class="form-grid" @submit.prevent="handleCreate">
          <div class="field-row">
            <label class="field-label" for="new-username">用户名</label>
            <input
              id="new-username"
              v-model="createForm.username"
              type="text"
              class="input-control"
              data-testid="admin-new-username"
            />
          </div>
          <div class="field-row">
            <label class="field-label" for="new-password">初始密码（{{ passwordPolicyHint }}）</label>
            <input
              id="new-password"
              v-model="createForm.password"
              type="password"
              class="input-control"
              data-testid="admin-new-password"
            />
          </div>
          <div class="field-row">
            <label class="field-label" for="new-role">角色</label>
            <select id="new-role" v-model="createForm.role" class="select-control" data-testid="admin-new-role">
              <option value="USER">普通用户 (USER)</option>
              <option value="ADMIN">系统管理员 (ADMIN)</option>
            </select>
          </div>
          <div class="field-row">
            <label class="field-label" for="new-display">显示名（可选）</label>
            <input id="new-display" v-model="createForm.display_name" type="text" class="input-control" />
          </div>
          <button
            type="submit"
            class="btn btn-primary"
            :disabled="createDisabled"
            data-testid="admin-create-submit"
          >
            {{ creating ? '创建中…' : '创建用户' }}
          </button>
        </form>
      </section>

      <section class="panel-card" data-testid="admin-policy-panel">
        <div class="policy-head">
          <h2 class="panel-title">租户策略</h2>
          <span v-if="policy?.updated_at_iso" class="muted-text mono" :title="policy.updated_at_iso">
            更新于：{{ formatLocalDateTime(policy.updated_at_iso) }}
          </span>
        </div>
        <div class="policy-row">
          <div>
            <strong title="strict_admin_approval">严格审批模式</strong>
            <p class="field-hint" title="开启后不可自批；关闭时每次自批均记入 SELF_APPROVAL 防篡改操作记录">
              开启后发起人不可自批提交前高风险操作，必须由他人确认；关闭时发起人可自批，并如实写入防篡改操作记录。
            </p>
          </div>
          <div class="policy-actions">
            <button
              type="button"
              class="btn"
              :class="{ 'btn-primary': policy?.strict_admin_approval === false }"
              :disabled="policySaving"
              data-testid="toggle-strict-off"
              @click="saveStrictPolicy(false)"
            >
              允许自批
            </button>
            <button
              type="button"
              class="btn"
              :class="{ 'btn-primary': policy?.strict_admin_approval === true }"
              :disabled="policySaving"
              data-testid="toggle-strict-on"
              @click="saveStrictPolicy(true)"
            >
              要求他人审批
            </button>
          </div>
        </div>
        <div class="policy-row policy-row-divider" data-testid="allow-user-byok-policy-row">
          <div>
            <strong title="allow_user_byok">允许普通用户自备模型与密钥</strong>
            <p class="field-hint" title="allow_user_byok=false 时普通用户配置个人模型统一回落全局默认（BYOK 仅管理员生效）">
              开启后普通用户可配置个人模型与接口密钥并覆盖全局默认；关闭后普通用户将统一继承系统管理员全局默认配置。
            </p>
          </div>
          <div class="policy-actions">
            <button
              type="button"
              class="btn"
              :class="{ 'btn-primary': policy?.allow_user_byok !== false }"
              :disabled="policySaving"
              data-testid="toggle-user-byok-on"
              @click="saveAllowUserByokPolicy(true)"
            >
              允许个人配置
            </button>
            <button
              type="button"
              class="btn"
              :class="{ 'btn-primary': policy?.allow_user_byok === false }"
              :disabled="policySaving"
              data-testid="toggle-user-byok-off"
              @click="saveAllowUserByokPolicy(false)"
            >
              关闭个人配置
            </button>
          </div>
        </div>
        <div class="policy-row policy-row-divider" data-testid="security-password-policy-row">
          <div class="security-policy-body">
            <strong>登录安全与密码复杂度策略</strong>
            <p class="field-hint">
              配置租户登录页图形验证码、用户协议勾选，以及建号、重置和自助修改密码时的口令复杂度要求（当前：{{ passwordPolicyHint }}）。
            </p>
            <div class="security-checks-grid">
              <label class="check-item">
                <input v-model="loginCaptchaRequired" type="checkbox" data-testid="policy-login-captcha" />
                <span>开启登录图形验证码</span>
              </label>
              <label class="check-item">
                <input v-model="loginAgreementRequired" type="checkbox" data-testid="policy-login-agreement" />
                <span>开启用户协议勾选</span>
              </label>
              <label class="check-item">
                <span>密码最小长度</span>
                <input
                  v-model.number="pwMinLength"
                  type="number"
                  min="8"
                  max="32"
                  class="input-control len-input"
                  data-testid="policy-password-min-length"
                />
              </label>
              <label class="check-item">
                <input v-model="pwRequireUpper" type="checkbox" data-testid="policy-pw-upper" />
                <span>必须含大写字母</span>
              </label>
              <label class="check-item">
                <input v-model="pwRequireLower" type="checkbox" data-testid="policy-pw-lower" />
                <span>必须含小写字母</span>
              </label>
              <label class="check-item">
                <input v-model="pwRequireDigit" type="checkbox" data-testid="policy-pw-digit" />
                <span>必须含数字</span>
              </label>
              <label class="check-item">
                <input v-model="pwRequireSpecial" type="checkbox" data-testid="policy-pw-special" />
                <span>必须含特殊字符</span>
              </label>
            </div>
          </div>
          <div class="policy-actions">
            <button
              type="button"
              class="btn btn-primary"
              :disabled="policySaving"
              data-testid="save-security-policy-btn"
              @click="saveSecurityAndPasswordPolicy"
            >
              {{ policySaving ? '保存中...' : '保存安全策略' }}
            </button>
          </div>
        </div>
      </section>

      <section class="panel-card" data-testid="admin-users-panel">
        <h2 class="panel-title">用户列表（{{ users.length }}）</h2>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th>用户名</th>
                <th>角色</th>
                <th>状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="u in users" :key="u.user_id">
                <td>
                  <span class="mono">{{ u.username }}</span>
                  <span v-if="u.user_id === auth.user?.user_id" class="field-hint">（当前账号）</span>
                  <div class="field-hint">{{ u.display_name }}</div>
                </td>
                <td>
                  <select
                    class="select-control"
                    :value="u.role"
                    :disabled="u.user_id === auth.user?.user_id"
                    :data-testid="`admin-role-${u.username}`"
                    @change="changeRole(u, $event)"
                  >
                    <option value="USER">普通用户 (USER)</option>
                    <option value="ADMIN">系统管理员 (ADMIN)</option>
                  </select>
                </td>
                <td :data-testid="`admin-status-${u.username}`">
                  {{ u.active ? '启用' : '已停用' }}
                  <span v-if="u.role === 'ADMIN' && u.active && adminCount <= 1" class="field-hint">
                    · 最后一个管理员
                  </span>
                </td>
                <td>
                  <div class="action-cell">
                    <button
                      v-if="u.user_id !== auth.user?.user_id"
                      type="button"
                      class="btn btn-xs"
                      :data-testid="`admin-toggle-active-${u.username}`"
                      @click="toggleActive(u)"
                    >
                      {{ u.active ? '停用' : '启用' }}
                    </button>
                    <button
                      type="button"
                      class="btn btn-xs"
                      :data-testid="`admin-reset-open-${u.username}`"
                      @click="openReset(u)"
                    >
                      重置密码
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section v-if="resetTarget" class="panel-card" data-testid="admin-reset-panel">
        <h2 class="panel-title">重置密码：{{ resetTarget.username }}</h2>
        <form class="form-grid" @submit.prevent="handleResetPassword">
          <div class="field-row">
            <label class="field-label" for="reset-password">新密码（{{ passwordPolicyHint }}，不回显）</label>
            <input
              id="reset-password"
              v-model="resetPassword"
              type="password"
              class="input-control"
              data-testid="admin-reset-password"
            />
          </div>
          <div class="head-actions">
            <button type="submit" class="btn btn-primary" :disabled="resetting" data-testid="admin-reset-submit">
              {{ resetting ? '提交中…' : '确认重置' }}
            </button>
            <button type="button" class="btn" data-testid="admin-reset-cancel" @click="resetTarget = null">
              取消
            </button>
          </div>
        </form>
      </section>
    </main>
  </div>
</template>

<style scoped>
.head-actions {
  display: flex;
  gap: 8px;
  align-items: center;
}

.panel-title {
  margin: 0 0 8px;
  font-size: 15px;
  font-weight: 700;
  color: var(--text-primary);
}

.policy-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}

.muted-text {
  font-size: 11px;
  color: var(--text-muted);
}

.form-grid {
  display: flex;
  flex-direction: column;
  gap: 10px;
  max-width: 520px;
}

.field-row {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.field-hint {
  margin: 4px 0 0;
  font-size: 12px;
  color: var(--text-muted);
}

.policy-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px 16px;
}

.policy-row-divider {
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px solid var(--border-subtle);
}

.policy-actions {
  display: flex;
  gap: 8px;
  flex-shrink: 0;
}

.btn-xs {
  padding: 2px 8px;
  font-size: 11px;
}

.state-ok {
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--ok-soft);
  border: 1px solid var(--ok-border);
  color: var(--ok-text);
  font-size: 13px;
}

.security-policy-body {
  flex: 1 1 420px;
}

.security-checks-grid {
  margin-top: 10px;
  display: flex;
  flex-wrap: wrap;
  gap: 10px 16px;
  align-items: center;
}

.check-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
}

.len-input {
  width: 68px;
  padding: 3px 6px;
}
</style>
