<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import {
  checkAllowlistUrl,
  createTenantAllowlistProfile,
  disableTenantAllowlistProfile,
  enableTenantAllowlistProfile,
  fetchAllowlistProfiles,
  updateTenantAllowlistProfile,
} from '../api/analytics';
import type { AllowlistHostRule, AllowlistProfile } from '../types/api';

interface HostRuleDraft {
  pattern: string;
  ports: string;
  schemes: string[];
  allow_any_port: boolean;
}

function emptyRule(): HostRuleDraft {
  return { pattern: '', ports: '', schemes: ['http'], allow_any_port: false };
}

const profiles = ref<AllowlistProfile[]>([]);
const loading = ref(false);
const saving = ref(false);
const errorMsg = ref('');
const successMsg = ref('');

const form = reactive({
  profile_id: '',
  name: '',
  track: 'live_demo' as 'live_demo' | 'customer_prod',
  valid_days: 30,
  authorization_id: '',
  grantee_role: 'ADMIN' as 'USER' | 'ADMIN',
  current_password: '',
  path_prefixes: '/',
});

const hostRules = ref<HostRuleDraft[]>([emptyRule()]);
const redirectRules = ref<HostRuleDraft[]>([emptyRule()]);
const editingId = ref('');
const copyBuiltinId = ref('');
type ToggleAction = 'disable' | 'enable';
const toggleTarget = ref<AllowlistProfile | null>(null);
const toggleAction = ref<ToggleAction>('disable');
const togglePassword = ref('');
const toggleSubmitting = ref(false);
const toggleVerb = computed(() => (toggleAction.value === 'disable' ? '停用' : '启用'));
const toggleHint = computed(() =>
  toggleAction.value === 'disable'
    ? '仅影响新会话；运行中任务继续使用启动快照。需要立刻停止请到任务页取消对应任务。'
    : '启用后仅影响新会话；运行中任务保持启动快照，任务/批量下拉恢复可选。',
);

const testProfileId = ref('');
const testUrl = ref('');
const testResult = ref<{ allowed: boolean; matched_scope: string; reason: string } | null>(null);

const builtinProfiles = computed(() =>
  profiles.value.filter((p) => p.source !== 'tenant'),
);
const tenantProfiles = computed(() =>
  profiles.value.filter((p) => p.source === 'tenant'),
);
const allProfileOptions = computed(() => profiles.value);

function toRulePayload(rows: HostRuleDraft[]): AllowlistHostRule[] {
  return rows
    .filter((row) => row.pattern.trim())
    .map((row) => ({
      pattern: row.pattern.trim(),
      ports: row.ports
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean)
        .map((x) => Number(x)),
      allow_any_port: Boolean(row.allow_any_port),
      schemes: row.schemes.length > 0 ? row.schemes : ['http'],
    }));
}

function fromRules(rules: AllowlistHostRule[] | undefined): HostRuleDraft[] {
  if (!rules || rules.length === 0) {
    return [emptyRule()];
  }
  return rules.map((rule) => ({
    pattern: String(rule.pattern || ''),
    ports: (rule.ports || []).join(','),
    schemes: rule.schemes && rule.schemes.length > 0 ? [...rule.schemes] : ['http'],
    allow_any_port: Boolean(rule.allow_any_port),
  }));
}

function resetForm(): void {
  form.profile_id = '';
  form.name = '';
  form.track = 'live_demo';
  form.valid_days = 30;
  form.authorization_id = '';
  form.grantee_role = 'ADMIN';
  form.current_password = '';
  form.path_prefixes = '/';
  hostRules.value = [emptyRule()];
  redirectRules.value = [emptyRule()];
  editingId.value = '';
  testResult.value = null;
}

async function loadProfiles(): Promise<void> {
  loading.value = true;
  errorMsg.value = '';
  try {
    profiles.value = await fetchAllowlistProfiles();
    if (!testProfileId.value && profiles.value[0]) {
      testProfileId.value = profiles.value[0].profile_id;
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载白名单模板失败';
  } finally {
    loading.value = false;
  }
}

function copyFromBuiltin(): void {
  const source = builtinProfiles.value.find((p) => p.profile_id === copyBuiltinId.value);
  if (!source) {
    return;
  }
  hostRules.value = fromRules(source.allowed_hosts);
  redirectRules.value = fromRules(source.auth_redirect_hosts);
  form.path_prefixes = (source.path_prefixes || ['/']).join(',');
  if (!form.name) {
    form.name = `${source.name}（租户副本）`;
  }
  successMsg.value = `已从内置模板 ${source.profile_id} 复制主机规则，请填写新的模板 ID 与口令`;
}

function startEdit(profile: AllowlistProfile): void {
  editingId.value = profile.profile_id;
  form.profile_id = profile.profile_id;
  form.name = profile.name;
  form.track = profile.track === 'customer_prod' ? 'customer_prod' : 'live_demo';
  form.authorization_id = profile.authorization_id;
  form.current_password = '';
  const validUntil = new Date(profile.valid_until).getTime();
  const days = Math.max(1, Math.min(365, Math.ceil((validUntil - Date.now()) / 86400000)));
  form.valid_days = days;
  form.path_prefixes = (profile.path_prefixes || ['/']).join(',');
  hostRules.value = fromRules(profile.allowed_hosts);
  redirectRules.value = fromRules(profile.auth_redirect_hosts);
  errorMsg.value = '';
  successMsg.value = `正在编辑租户模板 ${profile.profile_id}`;
}

async function saveProfile(): Promise<void> {
  if (saving.value) {
    return;
  }
  errorMsg.value = '';
  successMsg.value = '';
  if (!form.current_password) {
    errorMsg.value = '保存前必须输入当前登录口令再验证';
    return;
  }
  const allowedHosts = toRulePayload(hostRules.value);
  if (allowedHosts.length === 0) {
    errorMsg.value = '至少填写一条允许主机规则';
    return;
  }
  saving.value = true;
  try {
    const payload = {
      current_password: form.current_password,
      profile_id: form.profile_id.trim(),
      name: form.name.trim(),
      track: form.track,
      valid_days: Number(form.valid_days),
      allowed_hosts: allowedHosts,
      auth_redirect_hosts: toRulePayload(redirectRules.value),
      path_prefixes: form.path_prefixes
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean),
      authorization_id: form.authorization_id.trim() || null,
      grantee_role: form.grantee_role,
    };
    if (editingId.value) {
      await updateTenantAllowlistProfile(editingId.value, payload);
      successMsg.value = `租户模板 ${editingId.value} 已更新；仅影响新会话`;
    } else {
      await createTenantAllowlistProfile(payload);
      successMsg.value = `租户模板 ${payload.profile_id} 已创建；任务下拉立即可选`;
    }
    form.current_password = '';
    await loadProfiles();
    resetForm();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '保存白名单模板失败';
  } finally {
    saving.value = false;
  }
}

function startToggle(profile: AllowlistProfile, action: ToggleAction): void {
  toggleTarget.value = profile;
  toggleAction.value = action;
  togglePassword.value = '';
  errorMsg.value = '';
  successMsg.value = '';
}

async function confirmToggle(): Promise<void> {
  if (!toggleTarget.value || toggleSubmitting.value) {
    return;
  }
  if (!togglePassword.value) {
    errorMsg.value = `${toggleVerb.value}前必须输入当前登录口令再验证`;
    return;
  }
  toggleSubmitting.value = true;
  errorMsg.value = '';
  try {
    if (toggleAction.value === 'disable') {
      await disableTenantAllowlistProfile(toggleTarget.value.profile_id, togglePassword.value);
      successMsg.value = `模板 ${toggleTarget.value.profile_id} 已停用；仅影响新会话，运行中任务继续使用启动快照`;
    } else {
      await enableTenantAllowlistProfile(toggleTarget.value.profile_id, togglePassword.value);
      successMsg.value = `模板 ${toggleTarget.value.profile_id} 已启用；仅影响新会话，任务/批量下拉恢复可选`;
    }
    toggleTarget.value = null;
    togglePassword.value = '';
    await loadProfiles();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : `${toggleVerb.value}白名单模板失败`;
  } finally {
    toggleSubmitting.value = false;
  }
}

async function runCheck(): Promise<void> {
  if (!testProfileId.value || !testUrl.value.trim()) {
    errorMsg.value = '测试 URL 需要选择模板并填写 URL';
    return;
  }
  errorMsg.value = '';
  try {
    testResult.value = await checkAllowlistUrl(testProfileId.value, testUrl.value.trim());
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '测试 URL 失败';
  }
}

onMounted(() => {
  void loadProfiles();
});
</script>

<template>
  <section class="panel-card" data-testid="allowlist-management-panel">
    <div class="panel-head">
      <div>
        <h2 class="panel-title">域名白名单模板管理（租户级）</h2>
        <p class="panel-desc">
          内置模板由部署期 YAML 管理且只读；租户模板仅本租户可见。写操作需 ADMIN 身份 + 当前登录口令再验证 + Append-Only 审计，LLM 无任何写入入口。
        </p>
      </div>
      <span class="badge badge-warn" data-testid="allowlist-admin-only-badge">白名单：仅 ADMIN 可维护</span>
    </div>

    <div v-if="errorMsg" class="state-error" data-testid="allowlist-error-box">{{ errorMsg }}</div>
    <div v-if="successMsg" class="state-ok" data-testid="allowlist-success-box">{{ successMsg }}</div>

    <div class="sub-head">
      <strong>全局内置模板（只读）</strong>
      <span class="muted-text">部署期配置，不可在租户界面修改</span>
    </div>
    <div class="table-scroll">
      <table class="data-table" data-testid="allowlist-builtin-table">
        <thead>
          <tr>
            <th>Profile ID</th>
            <th>名称</th>
            <th>轨道</th>
            <th>启用</th>
            <th>关联授权</th>
            <th>有效期截止</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="p in builtinProfiles" :key="p.profile_id">
            <td class="mono">{{ p.profile_id }}</td>
            <td>{{ p.name }}</td>
            <td class="mono">{{ p.track }}</td>
            <td><span :class="p.enabled ? 'badge badge-ok' : 'badge badge-danger'">{{ p.enabled ? '已启用' : '已停用' }}</span></td>
            <td class="mono">{{ p.authorization_id }}</td>
            <td class="mono">{{ p.valid_until }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="sub-head" style="margin-top: 16px;">
      <strong>本租户模板（{{ tenantProfiles.length }}）</strong>
      <span class="muted-text">停用/编辑仅影响新会话，运行中任务继续使用启动快照</span>
    </div>
    <div v-if="tenantProfiles.length === 0" class="state-box" data-testid="allowlist-tenant-empty">
      本租户暂无自定义白名单模板
    </div>
    <div v-else class="table-scroll">
      <table class="data-table" data-testid="allowlist-tenant-table">
        <thead>
          <tr>
            <th>Profile ID</th>
            <th>名称</th>
            <th>轨道</th>
            <th>启用</th>
            <th>关联授权</th>
            <th>有效期截止</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="p in tenantProfiles" :key="p.profile_id">
            <td class="mono">{{ p.profile_id }}</td>
            <td>{{ p.name }}</td>
            <td class="mono">{{ p.track }}</td>
            <td><span :class="p.enabled ? 'badge badge-ok' : 'badge badge-danger'">{{ p.enabled ? '已启用' : '已停用' }}</span></td>
            <td class="mono">{{ p.authorization_id }}</td>
            <td class="mono">{{ p.valid_until }}</td>
            <td>
              <button
                type="button"
                class="btn btn-sm"
                :data-testid="`allowlist-edit-${p.profile_id}`"
                @click="startEdit(p)"
              >
                编辑
              </button>
              <button
                v-if="p.enabled"
                type="button"
                class="btn btn-sm btn-danger"
                :data-testid="`allowlist-disable-${p.profile_id}`"
                @click="startToggle(p, 'disable')"
              >
                停用
              </button>
              <button
                v-else
                type="button"
                class="btn btn-sm btn-primary"
                :data-testid="`allowlist-enable-${p.profile_id}`"
                @click="startToggle(p, 'enable')"
              >
                启用
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <div
      v-if="toggleTarget"
      class="notice-box notice-warn"
      :data-testid="`allowlist-${toggleAction}-confirm-box`"
    >
      <strong>{{ toggleVerb }} {{ toggleTarget.profile_id }}：</strong>
      {{ toggleHint }}
      <div class="form-grid" style="margin-top: 8px;">
        <input
          v-model="togglePassword"
          type="password"
          autocomplete="new-password"
          class="input-control"
          placeholder="输入当前登录口令再验证"
          :data-testid="`allowlist-${toggleAction}-password`"
        />
        <div class="action-bar">
          <button
            type="button"
            class="btn"
            :class="toggleAction === 'disable' ? 'btn-danger' : 'btn-primary'"
            :disabled="toggleSubmitting"
            :data-testid="`allowlist-${toggleAction}-confirm-btn`"
            @click="confirmToggle"
          >
            {{ toggleSubmitting ? `${toggleVerb}中...` : `确认${toggleVerb}` }}
          </button>
          <button type="button" class="btn" @click="toggleTarget = null; togglePassword = ''">取消</button>
        </div>
      </div>
    </div>

    <div class="sub-head" style="margin-top: 16px;">
      <strong>{{ editingId ? `编辑租户模板 ${editingId}` : '新建租户白名单模板' }}</strong>
      <span class="muted-text">保存前必须再次输入当前登录口令</span>
    </div>
    <div class="form-grid">
      <div class="field-row">
        <label class="field-label" for="allowlist-copy-builtin">从内置模板复制规则</label>
        <select id="allowlist-copy-builtin" v-model="copyBuiltinId" class="select-control" data-testid="allowlist-copy-builtin-select">
          <option value="">（选择内置模板）</option>
          <option v-for="p in builtinProfiles" :key="p.profile_id" :value="p.profile_id">{{ p.profile_id }} · {{ p.name }}</option>
        </select>
        <button type="button" class="btn btn-sm" :disabled="!copyBuiltinId" data-testid="allowlist-copy-builtin-btn" @click="copyFromBuiltin">
          复制规则
        </button>
      </div>
      <div class="field-row">
        <label class="field-label" for="allowlist-profile-id">模板 ID（^[a-z][a-z0-9_]{2,31}$）</label>
        <input id="allowlist-profile-id" v-model="form.profile_id" :disabled="Boolean(editingId)" class="input-control mono" data-testid="allowlist-profile-id-input" />
      </div>
      <div class="field-row">
        <label class="field-label" for="allowlist-name">展示名称</label>
        <input id="allowlist-name" v-model="form.name" class="input-control" data-testid="allowlist-name-input" />
      </div>
      <div class="field-row">
        <label class="field-label" for="allowlist-track">轨道</label>
        <select id="allowlist-track" v-model="form.track" class="select-control" data-testid="allowlist-track-select">
          <option value="live_demo">live_demo</option>
          <option value="customer_prod">customer_prod</option>
        </select>
      </div>
      <div class="field-row">
        <label class="field-label" for="allowlist-valid-days">有效期（天，1–365）</label>
        <input id="allowlist-valid-days" v-model.number="form.valid_days" type="number" min="1" max="365" class="input-control" data-testid="allowlist-valid-days-input" />
      </div>
      <div class="field-row">
        <label class="field-label" for="allowlist-auth-id">关联授权 ID（留空自动创建）</label>
        <input id="allowlist-auth-id" v-model="form.authorization_id" :disabled="Boolean(editingId)" class="input-control mono" data-testid="allowlist-authorization-id-input" />
      </div>
      <div class="field-row">
        <label class="field-label" for="allowlist-grantee">授权角色</label>
        <select id="allowlist-grantee" v-model="form.grantee_role" class="select-control" data-testid="allowlist-grantee-select">
          <option value="ADMIN">ADMIN</option>
          <option value="USER">USER</option>
        </select>
      </div>
      <div class="field-row">
        <label class="field-label" for="allowlist-paths">允许路径前缀（逗号分隔）</label>
        <input id="allowlist-paths" v-model="form.path_prefixes" class="input-control mono" data-testid="allowlist-paths-input" />
      </div>
      <div class="field-row">
        <label class="field-label" for="allowlist-current-password">当前登录口令（再验证，SecretStr）</label>
        <input id="allowlist-current-password" v-model="form.current_password" type="password" autocomplete="new-password" class="input-control" data-testid="allowlist-current-password-input" />
      </div>
    </div>

    <div class="sub-head"><strong>允许主机规则</strong></div>
    <div v-for="(row, idx) in hostRules" :key="`host-${idx}`" class="form-grid allowlist-rule-row">
      <input v-model="row.pattern" class="input-control mono" placeholder="192.168.0.110 或 *.example.com" :data-testid="`allowlist-host-pattern-${idx}`" />
      <input v-model="row.ports" class="input-control mono" placeholder="端口，如 8000,8080" :data-testid="`allowlist-host-ports-${idx}`" />
      <label class="checkbox-row"><input v-model="row.allow_any_port" type="checkbox" />任意端口</label>
      <label class="checkbox-row"><input v-model="row.schemes" type="checkbox" value="http" />http</label>
      <label class="checkbox-row"><input v-model="row.schemes" type="checkbox" value="https" />https</label>
      <button type="button" class="btn btn-sm btn-danger" :disabled="hostRules.length <= 1" @click="hostRules.splice(idx, 1)">删除</button>
    </div>
    <button type="button" class="btn btn-sm" data-testid="allowlist-add-host-btn" @click="hostRules.push(emptyRule())">+ 增加主机规则</button>

    <div class="sub-head" style="margin-top: 12px;"><strong>认证跳转域（可选）</strong></div>
    <div v-for="(row, idx) in redirectRules" :key="`redirect-${idx}`" class="form-grid allowlist-rule-row">
      <input v-model="row.pattern" class="input-control mono" placeholder="认证跳转域" :data-testid="`allowlist-redirect-pattern-${idx}`" />
      <input v-model="row.ports" class="input-control mono" placeholder="端口" :data-testid="`allowlist-redirect-ports-${idx}`" />
      <label class="checkbox-row"><input v-model="row.allow_any_port" type="checkbox" />任意端口</label>
      <label class="checkbox-row"><input v-model="row.schemes" type="checkbox" value="http" />http</label>
      <label class="checkbox-row"><input v-model="row.schemes" type="checkbox" value="https" />https</label>
      <button type="button" class="btn btn-sm btn-danger" :disabled="redirectRules.length <= 1" @click="redirectRules.splice(idx, 1)">删除</button>
    </div>
    <button type="button" class="btn btn-sm" data-testid="allowlist-add-redirect-btn" @click="redirectRules.push(emptyRule())">+ 增加认证跳转域</button>

    <div class="action-bar" style="margin-top: 12px;">
      <button type="button" class="btn btn-primary" :disabled="saving" data-testid="allowlist-save-btn" @click="saveProfile">
        {{ saving ? '保存中...' : (editingId ? '保存修改' : '创建模板') }}
      </button>
      <button type="button" class="btn" data-testid="allowlist-reset-btn" @click="resetForm">清空表单</button>
    </div>

    <div class="sub-head" style="margin-top: 16px;"><strong>测试 URL（不产生浏览器会话）</strong></div>
    <div class="form-grid">
      <div class="field-row">
        <label class="field-label" for="allowlist-test-profile">模板</label>
        <select id="allowlist-test-profile" v-model="testProfileId" class="select-control" data-testid="allowlist-test-profile-select">
          <option v-for="p in allProfileOptions" :key="p.profile_id" :value="p.profile_id">{{ p.profile_id }}</option>
        </select>
      </div>
      <div class="field-row">
        <label class="field-label" for="allowlist-test-url">URL</label>
        <input id="allowlist-test-url" v-model="testUrl" class="input-control mono" placeholder="http://192.168.0.110:8000/login" data-testid="allowlist-test-url-input" />
      </div>
      <div class="action-bar">
        <button type="button" class="btn" data-testid="allowlist-test-btn" @click="runCheck">测试 URL</button>
      </div>
    </div>
    <div v-if="testResult" class="notice-box" :class="testResult.allowed ? 'notice-info' : 'notice-warn'" data-testid="allowlist-test-result">
      allowed={{ testResult.allowed }} · scope={{ testResult.matched_scope }} · {{ testResult.reason }}
    </div>
  </section>
</template>

<style scoped>
.allowlist-rule-row {
  align-items: center;
  grid-template-columns: 1.4fr 1fr auto auto auto auto;
}
</style>
