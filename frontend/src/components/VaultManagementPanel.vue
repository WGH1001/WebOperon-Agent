<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import {
  createTenantVaultCredential,
  fetchAllowlistProfiles,
  fetchVaultSummary,
  revokeTenantVaultCredential,
  rotateTenantVaultCredential,
} from '../api/analytics';
import type {
  AllowlistProfile,
  RoleKind,
  VaultCredentialSummaryItem,
  VaultSummaryResponse,
} from '../types/api';
import { formatRoleLabel, formatVaultAuthStatus } from '../utils/formatters';

const emit = defineEmits<{
  (e: 'changed'): void;
}>();

const loading = ref(false);
const saving = ref(false);
const createExpanded = ref(false);
const errorMsg = ref('');
const successMsg = ref('');

const summary = ref<VaultSummaryResponse | null>(null);
const profiles = ref<AllowlistProfile[]>([]);

const createForm = reactive({
  allowlist_profile_id: '',
  credential_id: '',
  display_name: '',
  login_url_pattern: '/',
  authorization_id: '',
  valid_days: 30,
  allow_user_role: true,
  allow_admin_role: true,
  username: '',
  password: '',
  current_password: '',
});

const rotateTarget = ref<VaultCredentialSummaryItem | null>(null);
const rotateForm = reactive({
  username: '',
  password: '',
  current_password: '',
});
const rotateSubmitting = ref(false);

const revokeTarget = ref<VaultCredentialSummaryItem | null>(null);
const revokePassword = ref('');
const revokeSubmitting = ref(false);

const enabledProfiles = computed(() => profiles.value.filter((p) => p.enabled));

const selectedProfile = computed(
  () => profiles.value.find((p) => p.profile_id === createForm.allowlist_profile_id) ?? null,
);

function deriveLoginPatternFromProfile(profile: AllowlistProfile | null): string {
  if (!profile) {
    return '/';
  }
  const rawStart = String(profile.default_start_url ?? '').trim();
  if (rawStart) {
    try {
      const parsed = new URL(rawStart);
      if (parsed.pathname && parsed.pathname !== '') {
        return parsed.pathname;
      }
    } catch {
      // Keep default path fallback when default_start_url is malformed
    }
  }
  const firstPrefix = profile.path_prefixes?.[0];
  return firstPrefix && firstPrefix.trim() ? firstPrefix.trim() : '/';
}

function handleProfileChange(): void {
  createForm.login_url_pattern = deriveLoginPatternFromProfile(selectedProfile.value);
}

function resetCreateForm(): void {
  const firstProfile = enabledProfiles.value[0] ?? profiles.value[0] ?? null;
  createForm.allowlist_profile_id = firstProfile ? firstProfile.profile_id : '';
  createForm.credential_id = '';
  createForm.display_name = '';
  createForm.login_url_pattern = deriveLoginPatternFromProfile(firstProfile);
  createForm.authorization_id = '';
  createForm.valid_days = 30;
  createForm.allow_user_role = true;
  createForm.allow_admin_role = true;
  createForm.username = '';
  createForm.password = '';
  createForm.current_password = '';
}

function toggleCreateForm(): void {
  createExpanded.value = !createExpanded.value;
  if (createExpanded.value && !createForm.allowlist_profile_id) {
    resetCreateForm();
  }
}

async function loadData(): Promise<void> {
  loading.value = true;
  errorMsg.value = '';
  try {
    const [vaultRes, profileRes] = await Promise.all([fetchVaultSummary(), fetchAllowlistProfiles()]);
    summary.value = vaultRes;
    profiles.value = profileRes;
    if (!createForm.allowlist_profile_id) {
      const firstProfile = profileRes.find((p) => p.enabled) ?? profileRes[0] ?? null;
      if (firstProfile) {
        createForm.allowlist_profile_id = firstProfile.profile_id;
        createForm.login_url_pattern = deriveLoginPatternFromProfile(firstProfile);
      }
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载托管登录账号列表失败';
  } finally {
    loading.value = false;
  }
}

function collectAllowedRoles(): RoleKind[] {
  const roles: RoleKind[] = [];
  if (createForm.allow_user_role) roles.push('USER');
  if (createForm.allow_admin_role) roles.push('ADMIN');
  return roles;
}

async function submitCreate(): Promise<void> {
  if (saving.value) return;
  errorMsg.value = '';
  successMsg.value = '';
  const roles = collectAllowedRoles();
  if (!createForm.allowlist_profile_id.trim()) {
    errorMsg.value = '请先选择关联的允许访问网站规则';
    return;
  }
  if (!createForm.credential_id.trim() || !createForm.display_name.trim()) {
    errorMsg.value = '请填写账号编号和显示名称';
    return;
  }
  if (roles.length === 0) {
    errorMsg.value = '至少勾选一个允许使用的角色';
    return;
  }
  if (!createForm.username.trim() || !createForm.password) {
    errorMsg.value = '目标系统用户名和密码不能为空';
    return;
  }
  if (!createForm.current_password) {
    errorMsg.value = '保存前必须输入当前管理员登录密码二次确认';
    return;
  }
  saving.value = true;
  try {
    const created = await createTenantVaultCredential({
      current_password: createForm.current_password,
      credential_id: createForm.credential_id.trim(),
      display_name: createForm.display_name.trim(),
      allowlist_profile_id: createForm.allowlist_profile_id.trim(),
      authorization_id: createForm.authorization_id.trim() || null,
      login_url_pattern: createForm.login_url_pattern.trim() || '/',
      username: createForm.username.trim(),
      password: createForm.password,
      allowed_roles: roles,
      valid_days: Number(createForm.valid_days) || 30,
    });
    successMsg.value = `已加密保存托管登录账号 ${created.credential_id}（绑定授权 ${created.authorization_id}，明文永不回显）`;
    createForm.username = '';
    createForm.password = '';
    createForm.current_password = '';
    resetCreateForm();
    createExpanded.value = false;
    await loadData();
    emit('changed');
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '新增托管登录账号失败';
  } finally {
    createForm.current_password = '';
    saving.value = false;
  }
}

function openRotate(cred: VaultCredentialSummaryItem): void {
  revokeTarget.value = null;
  revokePassword.value = '';
  rotateTarget.value = cred;
  rotateForm.username = '';
  rotateForm.password = '';
  rotateForm.current_password = '';
  errorMsg.value = '';
}

function closeRotate(): void {
  rotateTarget.value = null;
  rotateForm.username = '';
  rotateForm.password = '';
  rotateForm.current_password = '';
}

async function submitRotate(): Promise<void> {
  if (!rotateTarget.value || rotateSubmitting.value) return;
  errorMsg.value = '';
  successMsg.value = '';
  if (!rotateForm.username.trim() && !rotateForm.password) {
    errorMsg.value = '请至少填写新的用户名或新的密码之一';
    return;
  }
  if (!rotateForm.current_password) {
    errorMsg.value = '更新前必须输入当前管理员登录密码二次确认';
    return;
  }
  rotateSubmitting.value = true;
  const targetId = rotateTarget.value.credential_id;
  try {
    await rotateTenantVaultCredential(targetId, {
      current_password: rotateForm.current_password,
      username: rotateForm.username.trim() || null,
      password: rotateForm.password || null,
    });
    successMsg.value = `已轮换并重新加密托管登录账号 ${targetId}（仅影响新启动任务）`;
    closeRotate();
    await loadData();
    emit('changed');
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '更新托管登录账号密码失败';
  } finally {
    rotateForm.password = '';
    rotateForm.current_password = '';
    rotateSubmitting.value = false;
  }
}

function openRevoke(cred: VaultCredentialSummaryItem): void {
  closeRotate();
  revokeTarget.value = cred;
  revokePassword.value = '';
  errorMsg.value = '';
}

async function submitRevoke(): Promise<void> {
  if (!revokeTarget.value || revokeSubmitting.value) return;
  errorMsg.value = '';
  successMsg.value = '';
  if (!revokePassword.value) {
    errorMsg.value = '停用前必须输入当前管理员登录密码二次确认';
    return;
  }
  revokeSubmitting.value = true;
  const targetId = revokeTarget.value.credential_id;
  try {
    await revokeTenantVaultCredential(targetId, revokePassword.value);
    successMsg.value = `已停用托管登录账号 ${targetId}（仅拒绝新任务使用）`;
    revokeTarget.value = null;
    revokePassword.value = '';
    await loadData();
    emit('changed');
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '停用托管登录账号失败';
  } finally {
    revokePassword.value = '';
    revokeSubmitting.value = false;
  }
}

onMounted(() => {
  void loadData();
});
</script>

<template>
  <section class="panel-card vault-mgmt-panel" data-testid="vault-management-panel">
    <div class="panel-head">
      <div>
        <h2 class="panel-title">托管登录账号管理（仅系统管理员）</h2>
        <p class="panel-desc">
          录入的账号与密码即时使用 AES-256-GCM 加密入库，全链路零明文回显；操作须输入当前管理员密码二次确认并记入防篡改操作记录。
        </p>
      </div>
      <div class="head-actions">
        <span class="badge badge-warn" data-testid="vault-writeonly-badge">写入即加密 · 零明文回显</span>
        <button
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="vault-toggle-create-btn"
          @click="toggleCreateForm"
        >
          {{ createExpanded ? '收起新增表单' : '+ 新增托管登录账号' }}
        </button>
      </div>
    </div>

    <div v-if="errorMsg" class="state-error" data-testid="vault-mgmt-error-box">{{ errorMsg }}</div>
    <div v-if="successMsg" class="state-ok" data-testid="vault-mgmt-success-box">{{ successMsg }}</div>

    <div v-show="createExpanded" class="sub-panel editor-card" data-testid="vault-create-form">
      <div class="sub-head">
        <strong>新增托管登录账号（关联允许访问的网站后自动匹配授权）</strong>
        <span class="muted-text">保存后密码输入框立即清空且不可再次查看</span>
      </div>

      <div class="form-grid">
        <div class="field-row">
          <label class="field-label" for="vault-profile-select">关联允许访问的网站</label>
          <select
            id="vault-profile-select"
            v-model="createForm.allowlist_profile_id"
            class="select-control"
            data-testid="vault-create-profile-select"
            @change="handleProfileChange"
          >
            <option v-if="profiles.length === 0" value="">暂无可选网站规则</option>
            <option v-for="p in profiles" :key="p.profile_id" :value="p.profile_id">
              {{ p.name }} ({{ p.profile_id }}) {{ p.enabled ? '' : '[已停用]' }}
            </option>
          </select>
          <span class="field-hint">
            {{ selectedProfile ? `推荐授权编号：${selectedProfile.authorization_id}` : '若留空授权编号，系统自动关联或生成有效授权' }}
          </span>
        </div>

        <div class="field-row">
          <label class="field-label" for="vault-cred-id">账号编号（^[a-z][a-z0-9_-]{2,63}$）</label>
          <input
            id="vault-cred-id"
            v-model="createForm.credential_id"
            class="input-control mono"
            placeholder="例如 cred_bidguard_user"
            data-testid="vault-create-id-input"
          />
        </div>

        <div class="field-row">
          <label class="field-label" for="vault-display-name">账号显示名称</label>
          <input
            id="vault-display-name"
            v-model="createForm.display_name"
            class="input-control"
            placeholder="例如 标书系统商务专员"
            data-testid="vault-create-name-input"
          />
        </div>

        <div class="field-row">
          <label class="field-label" for="vault-login-pattern">登录入口路径规则</label>
          <input
            id="vault-login-pattern"
            v-model="createForm.login_url_pattern"
            class="input-control mono"
            placeholder="例如 /login 或 /"
            data-testid="vault-create-login-pattern-input"
          />
        </div>

        <div class="field-row">
          <label class="field-label" for="vault-auth-id">电子授权编号（留空自动关联）</label>
          <input
            id="vault-auth-id"
            v-model="createForm.authorization_id"
            class="input-control mono"
            placeholder="留空由系统自动复用或签发"
            data-testid="vault-create-auth-id-input"
          />
        </div>

        <div class="field-row">
          <label class="field-label" for="vault-valid-days">自动授权有效期（天，1–365）</label>
          <input
            id="vault-valid-days"
            v-model.number="createForm.valid_days"
            type="number"
            min="1"
            max="365"
            class="input-control"
            data-testid="vault-create-valid-days-input"
          />
        </div>

        <div class="field-row">
          <label class="field-label" for="vault-target-username">目标系统登录用户名</label>
          <input
            id="vault-target-username"
            v-model="createForm.username"
            type="text"
            autocomplete="off"
            class="input-control"
            placeholder="目标系统账号"
            data-testid="vault-create-username-input"
          />
        </div>

        <div class="field-row">
          <label class="field-label" for="vault-target-password">目标系统登录密码（只写不回显）</label>
          <input
            id="vault-target-password"
            v-model="createForm.password"
            type="password"
            autocomplete="new-password"
            class="input-control"
            placeholder="目标系统密码（加密保存）"
            data-testid="vault-create-password-input"
          />
        </div>

        <div class="field-row">
          <span class="field-label">可使用本托管账号的角色</span>
          <div class="role-checks">
            <label class="checkbox-row">
              <input v-model="createForm.allow_user_role" type="checkbox" data-testid="vault-role-user-checkbox" />
              普通用户 (USER)
            </label>
            <label class="checkbox-row">
              <input v-model="createForm.allow_admin_role" type="checkbox" data-testid="vault-role-admin-checkbox" />
              系统管理员 (ADMIN)
            </label>
          </div>
        </div>

        <div class="field-row">
          <label class="field-label" for="vault-create-current-password">当前管理员登录密码（二次确认）</label>
          <input
            id="vault-create-current-password"
            v-model="createForm.current_password"
            type="password"
            autocomplete="new-password"
            class="input-control"
            placeholder="输入当前管理员密码确认写入"
            data-testid="vault-create-current-password-input"
          />
        </div>
      </div>

      <div class="action-bar">
        <button
          type="button"
          class="btn btn-primary"
          :disabled="saving"
          data-testid="vault-create-submit-btn"
          @click="submitCreate"
        >
          {{ saving ? '加密保存中...' : '提交并加密保存' }}
        </button>
        <button type="button" class="btn" data-testid="vault-create-reset-btn" @click="resetCreateForm">
          重置表单
        </button>
      </div>
    </div>

    <div v-if="summary && summary.credentials.length > 0" class="table-scroll manage-table-wrap">
      <table class="data-table" data-testid="vault-manage-table">
        <thead>
          <tr>
            <th>账号编号</th>
            <th>显示名称</th>
            <th>关联网站规则</th>
            <th>电子授权编号</th>
            <th>登录入口路径</th>
            <th>可用角色</th>
            <th>当前状态</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="cred in summary.credentials" :key="cred.credential_id">
            <td class="mono">{{ cred.credential_id }}</td>
            <td>{{ cred.display_name }}</td>
            <td class="mono">{{ cred.allowlist_profile_id }}</td>
            <td class="mono">{{ cred.authorization_id || '—' }}</td>
            <td class="mono">{{ cred.login_url_pattern || '/' }}</td>
            <td>{{ cred.allowed_roles.map((r) => formatRoleLabel(r)).join('、') }}</td>
            <td>
              <span :class="cred.authorization_status === 'ACTIVE' ? 'badge badge-ok' : 'badge badge-danger'">
                {{ formatVaultAuthStatus(cred.authorization_status) }}
              </span>
            </td>
            <td>
              <div class="action-cell">
                <button
                  type="button"
                  class="btn btn-sm"
                  :disabled="cred.authorization_status === 'REVOKED'"
                  :data-testid="`vault-rotate-btn-${cred.credential_id}`"
                  @click="openRotate(cred)"
                >
                  更新账号密码
                </button>
                <button
                  type="button"
                  class="btn btn-sm btn-danger"
                  :disabled="cred.authorization_status === 'REVOKED'"
                  :data-testid="`vault-revoke-btn-${cred.credential_id}`"
                  @click="openRevoke(cred)"
                >
                  停用
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-if="rotateTarget" class="notice-box editor-card" data-testid="vault-rotate-panel">
      <div class="sub-head">
        <strong>更新托管登录账号：{{ rotateTarget.credential_id }}（{{ rotateTarget.display_name }}）</strong>
        <span class="muted-text">新凭据直接覆盖加密存储，仅影响新启动任务</span>
      </div>
      <div class="form-grid">
        <div class="field-row">
          <label class="field-label" for="vault-rotate-username">新用户名（可选，留空不变）</label>
          <input
            id="vault-rotate-username"
            v-model="rotateForm.username"
            type="text"
            autocomplete="off"
            class="input-control"
            placeholder="留空则保留原用户名"
            data-testid="vault-rotate-username-input"
          />
        </div>
        <div class="field-row">
          <label class="field-label" for="vault-rotate-password">新密码（可选，留空不变）</label>
          <input
            id="vault-rotate-password"
            v-model="rotateForm.password"
            type="password"
            autocomplete="new-password"
            class="input-control"
            placeholder="留空则保留原密码"
            data-testid="vault-rotate-password-input"
          />
        </div>
        <div class="field-row span-2">
          <label class="field-label" for="vault-rotate-current-password">当前管理员登录密码（二次确认）</label>
          <input
            id="vault-rotate-current-password"
            v-model="rotateForm.current_password"
            type="password"
            autocomplete="new-password"
            class="input-control"
            placeholder="请输入当前管理员密码"
            data-testid="vault-rotate-current-password-input"
          />
        </div>
      </div>
      <div class="action-bar">
        <button
          type="button"
          class="btn btn-primary btn-sm"
          :disabled="rotateSubmitting"
          data-testid="vault-rotate-confirm-btn"
          @click="submitRotate"
        >
          {{ rotateSubmitting ? '更新中...' : '确认更新账号密码' }}
        </button>
        <button type="button" class="btn btn-sm" data-testid="vault-rotate-cancel-btn" @click="closeRotate">
          取消
        </button>
      </div>
    </div>

    <div v-if="revokeTarget" class="notice-box notice-warn" data-testid="vault-revoke-confirm-box">
      <div>
        <strong>停用托管登录账号 {{ revokeTarget.credential_id }}：</strong>
        停用后仅拒绝新任务选用该账号；已结束任务的防篡改操作记录保持不变。
      </div>
      <div class="toggle-confirm-row">
        <input
          v-model="revokePassword"
          type="password"
          autocomplete="new-password"
          class="input-control"
          placeholder="请输入当前管理员密码确认停用"
          data-testid="vault-revoke-password-input"
        />
        <div class="action-bar">
          <button
            type="button"
            class="btn btn-sm btn-danger"
            :disabled="revokeSubmitting"
            data-testid="vault-revoke-confirm-btn"
            @click="submitRevoke"
          >
            {{ revokeSubmitting ? '停用中...' : '确认停用' }}
          </button>
          <button
            type="button"
            class="btn btn-sm"
            data-testid="vault-revoke-cancel-btn"
            @click="revokeTarget = null; revokePassword = ''"
          >
            取消
          </button>
        </div>
      </div>
    </div>
  </section>
</template>

<style scoped>
.vault-mgmt-panel {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.panel-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
}

.panel-title {
  margin: 0;
  font-size: 15px;
  font-weight: 700;
  color: var(--text-primary);
}

.panel-desc {
  margin: 2px 0 0;
  font-size: 12px;
  color: var(--text-muted);
}

.head-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.sub-panel {
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px;
  background: var(--bg-subtle);
}

.editor-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.sub-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 13px;
}

.muted-text {
  font-size: 11px;
  color: var(--text-muted);
}

.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}

.span-2 {
  grid-column: span 2;
}

.field-hint {
  font-size: 11px;
  color: var(--text-muted);
}

.role-checks {
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
  padding: 6px 0;
}

.checkbox-row {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
}

.action-bar {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}

.action-cell {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
}

.toggle-confirm-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 8px;
  align-items: center;
  margin-top: 8px;
}

@media (max-width: 900px) {
  .form-grid {
    grid-template-columns: minmax(0, 1fr);
  }
  .span-2 {
    grid-column: span 1;
  }
  .toggle-confirm-row {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
