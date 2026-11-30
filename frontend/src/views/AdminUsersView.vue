<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { useRouter } from 'vue-router';
import TopNavShell from '../components/TopNavShell.vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import type { RoleKind, TenantPolicy, UserProfile } from '../types/api';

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

const adminCount = computed(() => users.value.filter((u) => u.role === 'ADMIN' && u.active).length);

// 新建表单禁用条件：无权限、提交中、用户名 < 2 或密码 < 8 位
const createDisabled = computed(
  () =>
    !auth.canManageTenant ||
    creating.value ||
    createForm.username.trim().length < 2 ||
    createForm.password.length < 8,
);

async function loadAll(): Promise<void> {
  loading.value = true;
  errorMsg.value = '';
  try {
    const [list, pol] = await Promise.all([auth.client.listTenantUsers(), auth.client.getTenantPolicy()]);
    users.value = list;
    policy.value = pol;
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
    successMsg.value = `用户 ${user.username} 角色已更新为 ${target}`;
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
  if (resetPassword.value.length < 8) {
    errorMsg.value = '新密码至少 8 位';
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
      ? '严格审批模式已开启：发起人不可自批，须由他人审批'
      : '严格审批模式已关闭：发起人可自批，每次自批写入审计链（SELF_APPROVAL）';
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
    successMsg.value = next
      ? '已允许普通用户配置个人模型与 BYOK 密钥'
      : '已关闭普通用户自定义模型配置：普通用户将统一继承管理员全局默认（ADMIN 不受影响）';
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '更新策略失败';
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
    <main class="view-page">
      <div class="view-head">
        <div>
          <h1 class="view-title">管理 · 用户与策略</h1>
          <p class="view-sub">仅 ADMIN 可见：用户启停 / 改角色 / 重置密码与租户严格审批开关</p>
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
            <label class="field-label" for="new-password">初始密码（至少 8 位）</label>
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
            <select id="new-role" v-model="createForm.role" class="input-control" data-testid="admin-new-role">
              <option value="USER">USER · 普通用户</option>
              <option value="ADMIN">ADMIN · 管理员</option>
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
        <h2 class="panel-title">租户策略</h2>
        <div class="policy-row">
          <div>
            <strong>严格审批模式（strict_admin_approval）</strong>
            <p class="field-hint">
              开启后发起人不可自批 L3 不可逆动作，必须由他人审批；关闭时发起人可自批，但每次自批写入审计链（SELF_APPROVAL）。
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
            <strong>允许普通用户自带模型/Key（allow_user_byok）</strong>
            <p class="field-hint">
              开启后普通 USER 可配置个人模型与 BYOK 密钥并覆盖全局默认；关闭后普通 USER 的个人配置将全部回落至管理员全局默认（仍允许查看状态与清除既有密钥，ADMIN 不受影响）。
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
      </section>

      <section class="panel-card" data-testid="admin-users-panel">
        <h2 class="panel-title">用户列表（{{ users.length }}）</h2>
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
                  class="input-control"
                  :value="u.role"
                  :disabled="u.user_id === auth.user?.user_id"
                  :data-testid="`admin-role-${u.username}`"
                  @change="changeRole(u, $event)"
                >
                  <option value="USER">USER</option>
                  <option value="ADMIN">ADMIN</option>
                </select>
              </td>
              <td :data-testid="`admin-status-${u.username}`">
                {{ u.active ? '启用' : '已停用' }}
                <span v-if="u.role === 'ADMIN' && u.active && adminCount <= 1" class="field-hint">
                  · 最后一个 ADMIN
                </span>
              </td>
              <td class="row-actions">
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
              </td>
            </tr>
          </tbody>
        </table>
      </section>

      <section v-if="resetTarget" class="panel-card" data-testid="admin-reset-panel">
        <h2 class="panel-title">重置密码：{{ resetTarget.username }}</h2>
        <form class="form-grid" @submit.prevent="handleResetPassword">
          <div class="field-row">
            <label class="field-label" for="reset-password">新密码（至少 8 位，不回显）</label>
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
.view-page {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 16px 18px;
}

.view-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
}

.view-title {
  margin: 0;
  font-size: 18px;
  color: var(--text-primary);
}

.view-sub {
  margin: 4px 0 0;
  font-size: 12px;
  color: var(--text-muted);
}

.head-actions {
  display: flex;
  gap: 8px;
  align-items: center;
}

.form-grid {
  display: flex;
  flex-direction: column;
  gap: 10px;
  max-width: 520px;
}

.policy-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
}

.policy-row-divider {
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px solid var(--border-subtle);
}

.policy-actions {
  display: flex;
  gap: 8px;
}

.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}

.data-table th,
.data-table td {
  padding: 8px 10px;
  border-bottom: 1px solid var(--border-subtle);
  text-align: left;
  vertical-align: middle;
}

.row-actions {
  display: flex;
  gap: 6px;
}

.btn-xs {
  padding: 2px 8px;
  font-size: 11px;
}

.mono {
  font-family: var(--font-mono, ui-monospace, monospace);
}
</style>
