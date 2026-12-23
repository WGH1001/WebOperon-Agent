<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue';
import {
  checkAllowlistUrl,
  createTenantAllowlistProfile,
  disableTenantAllowlistProfile,
  enableTenantAllowlistProfile,
  fetchAllowlistProfiles,
  updateTenantAllowlistProfile,
} from '../api/analytics';
import type { AllowlistHostRule, AllowlistProfile } from '../types/api';
import {
  formatAllowlistTrack,
  formatLocalDateTime,
  parseTargetUrlToAllowlistRule,
} from '../utils/formatters';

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
const formExpanded = ref(false);
const quickUrlInput = ref('');
const quickParseError = ref('');

const form = reactive({
  profile_id: '',
  name: '',
  track: 'live_demo' as 'live_demo' | 'customer_prod',
  valid_days: 30,
  authorization_id: '',
  grantee_role: 'ADMIN' as 'USER' | 'ADMIN',
  current_password: '',
  path_prefixes: '/',
  default_start_url: '',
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
    ? '仅影响新会话；运行中任务继续使用启动快照。需要立刻停止请到任务列表取消对应任务。'
    : '启用后仅影响新会话；运行中任务保持启动快照，任务与批量页下拉将恢复可选。',
);

const testProfileId = ref('');
const testUrl = ref('');
const testChecking = ref(false);
const testResult = ref<{
  allowed: boolean;
  matched_scope: string;
  reason: string;
  profile_id: string;
  url: string;
  checked_at: string;
} | null>(null);

watch([testProfileId, testUrl], () => {
  testResult.value = null;
});

function formatLocalClock(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

const builtinProfiles = computed(() =>
  profiles.value.filter((p) => p.source !== 'tenant'),
);
const tenantProfiles = computed(() =>
  profiles.value.filter((p) => p.source === 'tenant'),
);
const allProfileOptions = computed(() => profiles.value);

function parseRulePorts(rawPorts: unknown, patternLabel: string): number[] {
  const text = String(rawPorts ?? '').trim();
  if (!text) {
    return [];
  }
  const parts = text
    .split(/[,，]/)
    .map((x) => x.trim())
    .filter(Boolean);
  const parsed: number[] = [];
  for (const token of parts) {
    if (!/^\d+$/.test(token)) {
      throw new Error(`规则「${patternLabel}」端口无效：${token}（须为 1～65535 整数或留空）`);
    }
    const num = Number(token);
    if (!Number.isInteger(num) || num < 1 || num > 65535) {
      throw new Error(`规则「${patternLabel}」端口超出范围：${token}（合法范围为 1～65535）`);
    }
    parsed.push(num);
  }
  return parsed;
}

function toRulePayload(rows: HostRuleDraft[]): AllowlistHostRule[] {
  return rows
    .filter((row) => row.pattern.trim())
    .map((row) => {
      const pattern = row.pattern.trim();
      return {
        pattern,
        ports: parseRulePorts(row.ports, pattern),
        allow_any_port: Boolean(row.allow_any_port),
        schemes: row.schemes.length > 0 ? row.schemes : ['http'],
      };
    });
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
  form.default_start_url = '';
  hostRules.value = [emptyRule()];
  redirectRules.value = [emptyRule()];
  editingId.value = '';
  testResult.value = null;
  quickUrlInput.value = '';
  quickParseError.value = '';
}

function toggleForm(): void {
  formExpanded.value = !formExpanded.value;
}

function applyQuickUrlParse(): void {
  quickParseError.value = '';
  errorMsg.value = '';
  try {
    const parsed = parseTargetUrlToAllowlistRule(quickUrlInput.value);
    hostRules.value = [
      {
        pattern: parsed.pattern,
        ports: parsed.portsText,
        schemes: [parsed.scheme],
        allow_any_port: parsed.allowAnyPort,
      },
    ];
    form.path_prefixes = parsed.pathPrefix;
    form.default_start_url = parsed.normalizedUrl;
    if (!editingId.value && !form.profile_id.trim()) {
      form.profile_id = parsed.suggestedProfileId;
    }
    if (!form.name.trim()) {
      form.name = parsed.suggestedName;
    }
    successMsg.value = `已从网址解析域名（${parsed.pattern}${parsed.portsText ? `:${parsed.portsText}` : ''}），请核对信息并输入当前登录密码保存`;
  } catch (err) {
    quickParseError.value = err instanceof Error ? err.message : '无法解析网址';
  }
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
    errorMsg.value = err instanceof Error ? err.message : '加载允许访问的网站列表失败';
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
  form.default_start_url = source.default_start_url || '';
  if (!form.name) {
    form.name = `${source.name}（租户副本）`;
  }
  successMsg.value = `已从内置模板 ${source.profile_id} 复制主机规则，请填写新的规则编号与当前密码`;
}

function startEdit(profile: AllowlistProfile): void {
  formExpanded.value = true;
  editingId.value = profile.profile_id;
  form.profile_id = profile.profile_id;
  form.name = profile.name;
  form.track = profile.track === 'customer_prod' ? 'customer_prod' : 'live_demo';
  form.authorization_id = profile.authorization_id;
  form.current_password = '';
  const validUntil = new Date(profile.valid_until).getTime();
  const days = Math.max(1, Math.min(365, Math.ceil((validUntil - Date.now()) / 86400000)));
  form.valid_days = Number.isFinite(days) ? days : 30;
  form.path_prefixes = (profile.path_prefixes || ['/']).join(',');
  form.default_start_url = profile.default_start_url || '';
  hostRules.value = fromRules(profile.allowed_hosts);
  redirectRules.value = fromRules(profile.auth_redirect_hosts);
  errorMsg.value = '';
  successMsg.value = `正在编辑网站规则 ${profile.profile_id}`;
}

async function saveProfile(): Promise<void> {
  if (saving.value) {
    return;
  }
  errorMsg.value = '';
  successMsg.value = '';
  if (!form.current_password) {
    errorMsg.value = '保存前必须输入当前登录密码再验证';
    return;
  }
  saving.value = true;
  try {
    const allowedHosts = toRulePayload(hostRules.value);
    if (allowedHosts.length === 0) {
      errorMsg.value = '至少填写一条允许访问的域名或 IP 规则';
      return;
    }
    const authRedirectHosts = toRulePayload(redirectRules.value);
    const payload = {
      current_password: form.current_password,
      profile_id: form.profile_id.trim(),
      name: form.name.trim(),
      track: form.track,
      valid_days: Number(form.valid_days),
      allowed_hosts: allowedHosts,
      auth_redirect_hosts: authRedirectHosts,
      path_prefixes: form.path_prefixes
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean),
      default_start_url: form.default_start_url.trim(),
      authorization_id: form.authorization_id.trim() || null,
      grantee_role: form.grantee_role,
    };
    if (editingId.value) {
      await updateTenantAllowlistProfile(editingId.value, payload);
      successMsg.value = `网站规则 ${editingId.value} 已更新；仅影响新会话`;
    } else {
      await createTenantAllowlistProfile(payload);
      successMsg.value = `网站规则 ${payload.profile_id} 已创建；下发任务时立即可选`;
    }
    form.current_password = '';
    await loadProfiles();
    resetForm();
    formExpanded.value = false;
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '保存网站规则失败';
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
    errorMsg.value = `${toggleVerb.value}前必须输入当前登录密码再验证`;
    return;
  }
  toggleSubmitting.value = true;
  errorMsg.value = '';
  try {
    if (toggleAction.value === 'disable') {
      await disableTenantAllowlistProfile(toggleTarget.value.profile_id, togglePassword.value);
      successMsg.value = `网站规则 ${toggleTarget.value.profile_id} 已停用；仅影响新会话，运行中任务继续使用启动快照`;
    } else {
      await enableTenantAllowlistProfile(toggleTarget.value.profile_id, togglePassword.value);
      successMsg.value = `网站规则 ${toggleTarget.value.profile_id} 已启用；仅影响新会话，任务与批量下拉恢复可选`;
    }
    toggleTarget.value = null;
    togglePassword.value = '';
    await loadProfiles();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : `${toggleVerb.value}网站规则失败`;
  } finally {
    toggleSubmitting.value = false;
  }
}

async function runCheck(): Promise<void> {
  if (testChecking.value) {
    return;
  }
  const profileId = testProfileId.value;
  const url = testUrl.value.trim();
  if (!profileId || !url) {
    errorMsg.value = '检测网址前请先选择规则并输入完整网址';
    return;
  }
  errorMsg.value = '';
  testChecking.value = true;
  try {
    const res = await checkAllowlistUrl(profileId, url);
    testResult.value = {
      allowed: res.allowed,
      matched_scope: res.matched_scope,
      reason: res.reason,
      profile_id: res.profile_id || profileId,
      url,
      checked_at: formatLocalClock(new Date()),
    };
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '检测网址失败';
  } finally {
    testChecking.value = false;
  }
}

onMounted(() => {
  void loadProfiles();
});
</script>

<template>
  <section class="panel-card allowlist-panel" data-testid="allowlist-management-panel">
    <div class="panel-head">
      <div>
        <h2 class="panel-title">允许访问的网站管理（租户级）</h2>
        <p class="panel-desc">
          内置系统网站规则由部署配置管理且只读；租户自定义网站规则仅本租户可见，变更须经系统管理员密码复核并记入防篡改操作记录。
        </p>
      </div>
      <div class="head-right">
        <span class="badge badge-warn" data-testid="allowlist-admin-only-badge">仅系统管理员可维护</span>
        <button
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="allowlist-toggle-form-btn"
          @click="toggleForm"
        >
          {{ formExpanded ? '收起表单' : '+ 新建允许访问的网站' }}
        </button>
      </div>
    </div>

    <div v-if="errorMsg" class="state-error" data-testid="allowlist-error-box">{{ errorMsg }}</div>
    <div v-if="successMsg" class="state-ok" data-testid="allowlist-success-box">{{ successMsg }}</div>

    <!-- 新建/编辑表单（v-show 保持 DOM 常驻，支持按钮折叠与编辑自动展开） -->
    <div v-show="formExpanded" class="sub-panel editor-card" data-testid="allowlist-form-container">
      <div class="sub-head">
        <strong>{{ editingId ? `编辑网站规则：${editingId}` : '新建允许访问的网站规则' }}</strong>
        <span class="muted-text">保存前须再次输入当前登录密码确认</span>
      </div>

      <div class="quick-parse-bar">
        <div class="quick-parse-inputs">
          <input
            v-model="quickUrlInput"
            type="text"
            class="input-control mono"
            placeholder="粘贴目标系统完整网址，例如 http://192.168.0.110:8000/login"
            data-testid="allowlist-quick-url-input"
          />
          <button
            type="button"
            class="btn btn-primary btn-sm"
            data-testid="allowlist-quick-parse-btn"
            @click="applyQuickUrlParse"
          >
            一键解析网址
          </button>
        </div>
        <div v-if="quickParseError" class="quick-error" data-testid="allowlist-quick-parse-error">
          {{ quickParseError }}
        </div>
      </div>

      <div class="form-grid">
        <div class="field-row">
          <label class="field-label" for="allowlist-copy-builtin">从内置网站复制规则</label>
          <div class="copy-row">
            <select id="allowlist-copy-builtin" v-model="copyBuiltinId" class="select-control" data-testid="allowlist-copy-builtin-select">
              <option value="">（选择内置网站模板）</option>
              <option v-for="p in builtinProfiles" :key="p.profile_id" :value="p.profile_id">
                {{ p.name }}（{{ p.profile_id }}）
              </option>
            </select>
            <button type="button" class="btn btn-sm" :disabled="!copyBuiltinId" data-testid="allowlist-copy-builtin-btn" @click="copyFromBuiltin">
              复制规则
            </button>
          </div>
        </div>

        <div class="field-row">
          <label class="field-label" for="allowlist-profile-id">规则编号（小写字母开头，例 site_demo）</label>
          <input id="allowlist-profile-id" v-model="form.profile_id" :disabled="Boolean(editingId)" class="input-control mono" placeholder="site_example" data-testid="allowlist-profile-id-input" />
        </div>

        <div class="field-row">
          <label class="field-label" for="allowlist-name">网站显示名称</label>
          <input id="allowlist-name" v-model="form.name" class="input-control" placeholder="例如：智能业务系统" data-testid="allowlist-name-input" />
        </div>

        <div class="field-row">
          <label class="field-label" for="allowlist-track">网站类型</label>
          <select id="allowlist-track" v-model="form.track" class="select-control" data-testid="allowlist-track-select">
            <option value="live_demo">演示与联调网站</option>
            <option value="customer_prod">正式业务网站</option>
          </select>
        </div>

        <div class="field-row">
          <label class="field-label" for="allowlist-valid-days">授权有效期（天，1–365）</label>
          <input id="allowlist-valid-days" v-model.number="form.valid_days" type="number" min="1" max="365" class="input-control" data-testid="allowlist-valid-days-input" />
        </div>

        <div class="field-row">
          <label class="field-label" for="allowlist-auth-id">电子授权编号（留空自动生成）</label>
          <input id="allowlist-auth-id" v-model="form.authorization_id" :disabled="Boolean(editingId)" class="input-control mono" data-testid="allowlist-authorization-id-input" />
        </div>

        <div class="field-row">
          <label class="field-label" for="allowlist-grantee">授权可用角色</label>
          <select id="allowlist-grantee" v-model="form.grantee_role" class="select-control" data-testid="allowlist-grantee-select">
            <option value="ADMIN">系统管理员 (ADMIN)</option>
            <option value="USER">普通用户 (USER)</option>
          </select>
        </div>

        <div class="field-row">
          <label class="field-label" for="allowlist-paths">允许访问路径前缀（逗号分隔）</label>
          <input id="allowlist-paths" v-model="form.path_prefixes" class="input-control mono" data-testid="allowlist-paths-input" />
        </div>

        <div class="field-row">
          <label class="field-label" for="allowlist-default-start-url">默认起始网址（可选）</label>
          <input
            id="allowlist-default-start-url"
            v-model="form.default_start_url"
            class="input-control mono"
            placeholder="如 http://192.168.0.110:8000/login"
            data-testid="allowlist-default-start-url-input"
          />
        </div>
      </div>

      <div class="rules-section">
        <div class="sub-head"><strong>允许访问的域名 / IP 与端口</strong></div>
        <div v-for="(row, idx) in hostRules" :key="`host-${idx}`" class="allowlist-rule-row">
          <input v-model="row.pattern" class="input-control mono" placeholder="域名或 IP，如 192.168.0.110" :data-testid="`allowlist-host-pattern-${idx}`" />
          <input v-model="row.ports" class="input-control mono" placeholder="端口，如 8000,8080" :data-testid="`allowlist-host-ports-${idx}`" />
          <label class="checkbox-row"><input v-model="row.allow_any_port" type="checkbox" />任意端口</label>
          <label class="checkbox-row"><input v-model="row.schemes" type="checkbox" value="http" />http</label>
          <label class="checkbox-row"><input v-model="row.schemes" type="checkbox" value="https" />https</label>
          <button type="button" class="btn btn-sm btn-danger" :disabled="hostRules.length <= 1" @click="hostRules.splice(idx, 1)">删除</button>
        </div>
        <button type="button" class="btn btn-sm" data-testid="allowlist-add-host-btn" @click="hostRules.push(emptyRule())">+ 增加主机规则</button>
      </div>

      <div class="rules-section">
        <div class="sub-head"><strong>单点登录跳转域名（可选，用于外部统一认证回跳）</strong></div>
        <div v-for="(row, idx) in redirectRules" :key="`redirect-${idx}`" class="allowlist-rule-row">
          <input v-model="row.pattern" class="input-control mono" placeholder="认证跳转域名" :data-testid="`allowlist-redirect-pattern-${idx}`" />
          <input v-model="row.ports" class="input-control mono" placeholder="端口" :data-testid="`allowlist-redirect-ports-${idx}`" />
          <label class="checkbox-row"><input v-model="row.allow_any_port" type="checkbox" />任意端口</label>
          <label class="checkbox-row"><input v-model="row.schemes" type="checkbox" value="http" />http</label>
          <label class="checkbox-row"><input v-model="row.schemes" type="checkbox" value="https" />https</label>
          <button type="button" class="btn btn-sm btn-danger" :disabled="redirectRules.length <= 1" @click="redirectRules.splice(idx, 1)">删除</button>
        </div>
        <button type="button" class="btn btn-sm" data-testid="allowlist-add-redirect-btn" @click="redirectRules.push(emptyRule())">+ 增加跳转域名</button>
      </div>

      <div class="field-row">
        <label class="field-label" for="allowlist-current-password">当前登录密码（安全二次确认）</label>
        <input id="allowlist-current-password" v-model="form.current_password" type="password" autocomplete="new-password" class="input-control" placeholder="请输入当前管理员登录密码" data-testid="allowlist-current-password-input" />
      </div>

      <div class="action-bar">
        <button type="button" class="btn btn-primary" :disabled="saving" data-testid="allowlist-save-btn" @click="saveProfile">
          {{ saving ? '保存中...' : (editingId ? '保存修改' : '保存并启用') }}
        </button>
        <button type="button" class="btn" data-testid="allowlist-reset-btn" @click="resetForm">清空表单</button>
        <button v-if="editingId" type="button" class="btn" @click="resetForm(); formExpanded = false">取消编辑</button>
      </div>
    </div>

    <!-- 全局内置规则表 -->
    <div class="section-block">
      <div class="sub-head">
        <strong>系统内置网站规则（只读）</strong>
        <span class="muted-text">部署期预设配置，不可在页面修改</span>
      </div>
      <div class="table-scroll">
        <table class="data-table" data-testid="allowlist-builtin-table">
          <thead>
            <tr>
              <th>规则编号</th>
              <th>名称</th>
              <th>网站类型</th>
              <th>状态</th>
              <th>电子授权编号</th>
              <th>有效期截止</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="p in builtinProfiles" :key="p.profile_id">
              <td class="mono">{{ p.profile_id }}</td>
              <td>{{ p.name }}</td>
              <td :title="p.track">{{ formatAllowlistTrack(p.track) }}</td>
              <td><span :class="p.enabled ? 'badge badge-ok' : 'badge badge-danger'">{{ p.enabled ? '已启用' : '已停用' }}</span></td>
              <td class="mono">{{ p.authorization_id }}</td>
              <td class="mono time-cell" :title="p.valid_until">{{ formatLocalDateTime(p.valid_until) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 本租户规则表 -->
    <div class="section-block">
      <div class="sub-head">
        <strong>本租户允许访问的网站（{{ tenantProfiles.length }}）</strong>
        <span class="muted-text">停用或修改仅影响新发起任务，执行中任务不受影响</span>
      </div>
      <div v-if="tenantProfiles.length === 0" class="state-box" data-testid="allowlist-tenant-empty">
        本租户暂无自定义网站规则，可点击右上角「+ 新建允许访问的网站」添加
      </div>
      <div v-else class="table-scroll">
        <table class="data-table" data-testid="allowlist-tenant-table">
          <thead>
            <tr>
              <th>规则编号</th>
              <th>名称</th>
              <th>网站类型</th>
              <th>状态</th>
              <th>电子授权编号</th>
              <th>有效期截止</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="p in tenantProfiles" :key="p.profile_id">
              <td class="mono">{{ p.profile_id }}</td>
              <td>{{ p.name }}</td>
              <td :title="p.track">{{ formatAllowlistTrack(p.track) }}</td>
              <td><span :class="p.enabled ? 'badge badge-ok' : 'badge badge-danger'">{{ p.enabled ? '已启用' : '已停用' }}</span></td>
              <td class="mono">{{ p.authorization_id }}</td>
              <td class="mono time-cell" :title="p.valid_until">{{ formatLocalDateTime(p.valid_until) }}</td>
              <td>
                <div class="action-cell">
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
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 启用/停用确认框 -->
    <div
      v-if="toggleTarget"
      class="notice-box notice-warn"
      :data-testid="`allowlist-${toggleAction}-confirm-box`"
    >
      <div><strong>{{ toggleVerb }} {{ toggleTarget.profile_id }}：</strong>{{ toggleHint }}</div>
      <div class="toggle-confirm-row">
        <input
          v-model="togglePassword"
          type="password"
          autocomplete="new-password"
          class="input-control"
          placeholder="输入当前登录密码确认"
          :data-testid="`allowlist-${toggleAction}-password`"
        />
        <div class="action-bar">
          <button
            type="button"
            class="btn btn-sm"
            :class="toggleAction === 'disable' ? 'btn-danger' : 'btn-primary'"
            :disabled="toggleSubmitting"
            :data-testid="`allowlist-${toggleAction}-confirm-btn`"
            @click="confirmToggle"
          >
            {{ toggleSubmitting ? `${toggleVerb}中...` : `确认${toggleVerb}` }}
          </button>
          <button type="button" class="btn btn-sm" @click="toggleTarget = null; togglePassword = ''">取消</button>
        </div>
      </div>
    </div>

    <!-- 网址规则预检 -->
    <div class="section-block sub-panel">
      <div class="sub-head">
        <strong>检测网址是否允许访问</strong>
        <span class="muted-text">纯规则校验，不打开真实浏览器</span>
      </div>
      <div class="url-test-grid">
        <div class="field-row">
          <label class="field-label" for="allowlist-test-profile">选择网站规则</label>
          <select id="allowlist-test-profile" v-model="testProfileId" class="select-control" data-testid="allowlist-test-profile-select">
            <option v-for="p in allProfileOptions" :key="p.profile_id" :value="p.profile_id">
              {{ p.name }}（{{ p.profile_id }}）
            </option>
          </select>
        </div>
        <div class="field-row">
          <label class="field-label" for="allowlist-test-url">待检测目标网址</label>
          <input id="allowlist-test-url" v-model="testUrl" class="input-control mono" placeholder="http://192.168.0.110:8000/login" data-testid="allowlist-test-url-input" />
        </div>
        <div class="test-btn-col">
          <button
            type="button"
            class="btn btn-primary"
            :disabled="testChecking"
            data-testid="allowlist-test-btn"
            @click="runCheck"
          >
            {{ testChecking ? '检测中...' : '检测网址' }}
          </button>
        </div>
      </div>
      <div
        v-if="testResult"
        class="notice-box"
        :class="testResult.allowed ? 'notice-info' : 'notice-warn'"
        data-testid="allowlist-test-result"
        :title="`allowed=${testResult.allowed} · matched_scope=${testResult.matched_scope}`"
      >
        {{ testResult.allowed ? '允许访问' : '已拦截' }} · 规则：{{ testResult.profile_id }} · 网址：{{ testResult.url }} · 匹配范围：{{ testResult.matched_scope }} · {{ testResult.reason }} · 检测时间：{{ testResult.checked_at }}
      </div>
    </div>
  </section>
</template>

<style scoped>
.allowlist-panel {
  display: flex;
  flex-direction: column;
  gap: 14px;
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

.head-right {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.section-block {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.sub-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 13px;
}

.muted-text {
  font-size: 11px;
  color: var(--text-muted);
}

.time-cell {
  white-space: nowrap;
}

.editor-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 14px;
}

.quick-parse-bar {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--accent-soft);
  border: 1px solid var(--accent-border);
}

.quick-parse-inputs {
  display: grid;
  grid-template-columns: 1fr auto;
  gap: 8px;
  align-items: center;
}

.quick-error {
  font-size: 12px;
  color: var(--danger-text);
}

.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 14px;
}

@media (max-width: 900px) {
  .form-grid {
    grid-template-columns: 1fr;
  }
}

.field-row {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.span-2 {
  grid-column: span 2;
}

@media (max-width: 900px) {
  .span-2 {
    grid-column: span 1;
  }
}

.copy-row {
  display: grid;
  grid-template-columns: 1fr auto;
  gap: 8px;
  align-items: center;
}

.rules-section {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.allowlist-rule-row {
  display: grid;
  grid-template-columns: 1.4fr 1fr auto auto auto auto;
  gap: 8px;
  align-items: center;
}

@media (max-width: 960px) {
  .allowlist-rule-row {
    grid-template-columns: 1fr 1fr;
  }
}

.checkbox-row {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 12px;
  color: var(--text-secondary);
  white-space: nowrap;
}

.action-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}

.toggle-confirm-row {
  display: grid;
  grid-template-columns: 1fr auto;
  gap: 10px;
  align-items: center;
  margin-top: 8px;
}

.url-test-grid {
  display: grid;
  grid-template-columns: minmax(280px, 340px) 1fr auto;
  gap: 10px;
  align-items: end;
}

@media (max-width: 900px) {
  .url-test-grid {
    grid-template-columns: 1fr;
  }
}

.test-btn-col {
  display: flex;
  align-items: flex-end;
}

.notice-box {
  padding: 10px 12px;
  border-radius: 8px;
  font-size: 12px;
}

.notice-info {
  background: var(--accent-soft);
  border: 1px solid var(--accent-border);
  color: var(--accent-text);
}

.notice-warn {
  background: var(--warn-soft);
  border: 1px solid var(--warn-border);
  color: var(--warn-text);
}

.state-ok {
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--ok-soft);
  border: 1px solid var(--ok-border);
  color: var(--ok-text);
  font-size: 12px;
  font-weight: 600;
}
</style>
