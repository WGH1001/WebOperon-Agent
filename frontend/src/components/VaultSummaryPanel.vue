<script setup lang="ts">
import { onMounted, ref, watch } from 'vue';
import { fetchAllowlistProfiles, fetchVaultSummary } from '../api/analytics';
import type { AllowlistProfile, VaultAuthorizationStatus, VaultSummaryResponse } from '../types/api';
import {
  formatAllowlistTrack,
  formatLocalDateTime,
  formatRoleLabel,
  formatVaultAuthStatus,
} from '../utils/formatters';

const props = withDefaults(defineProps<{ showAllowlist?: boolean; refreshSeq?: number }>(), {
  showAllowlist: true,
  refreshSeq: 0,
});

const loading = ref(false);
const errorMsg = ref('');
const vaultSummary = ref<VaultSummaryResponse | null>(null);
const allowlistProfiles = ref<AllowlistProfile[]>([]);

function statusBadgeClass(status: VaultAuthorizationStatus): string {
  switch (status) {
    case 'ACTIVE':
      return 'badge badge-ok';
    case 'REVOKED':
      return 'badge badge-danger';
    case 'EXPIRED':
      return 'badge badge-warn';
    case 'NOT_YET_VALID':
      return 'badge badge-sky';
    default:
      return 'badge';
  }
}

async function loadVaultAndAllowlist(): Promise<void> {
  loading.value = true;
  errorMsg.value = '';
  try {
    if (props.showAllowlist) {
      const [summaryRes, profilesRes] = await Promise.all([
        fetchVaultSummary(),
        fetchAllowlistProfiles(),
      ]);
      vaultSummary.value = summaryRes;
      allowlistProfiles.value = profilesRes;
    } else {
      vaultSummary.value = await fetchVaultSummary();
      allowlistProfiles.value = [];
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载托管登录账号摘要失败';
  } finally {
    loading.value = false;
  }
}

watch(
  () => props.refreshSeq,
  () => {
    void loadVaultAndAllowlist();
  },
);

onMounted(() => {
  void loadVaultAndAllowlist();
});
</script>

<template>
  <section class="panel-card" data-testid="vault-summary-panel">
    <div class="panel-head">
      <div>
        <h2 class="panel-title">托管登录账号只读摘要</h2>
        <p class="panel-desc">
          所有目标系统账号与密码均采用加密隔离保管，仅在执行登录时由后台直接填入页面，明文永不回显到界面或日志。
        </p>
      </div>
      <div class="panel-actions">
        <span class="badge badge-ok" data-testid="vault-readonly-badge">只读托管 · 零明文回传</span>
        <button
          type="button"
          class="btn btn-sm"
          :disabled="loading"
          data-testid="vault-refresh-btn"
          @click="loadVaultAndAllowlist"
        >
          {{ loading ? '加载中...' : '刷新摘要' }}
        </button>
      </div>
    </div>

    <div v-if="errorMsg" class="state-error" data-testid="vault-error-box">
      <span>{{ errorMsg }}</span>
      <button type="button" class="btn btn-sm" @click="loadVaultAndAllowlist">重试</button>
    </div>

    <div v-else-if="loading && !vaultSummary" class="state-box" data-testid="vault-loading-box">
      正在加载当前租户托管登录账号摘要...
    </div>

    <div v-else class="vault-sections">
      <div>
        <div class="sub-head">
          <strong>已托管登录账号（{{ vaultSummary?.total_count ?? 0 }}）</strong>
          <span v-if="vaultSummary" class="mono muted-text">租户：{{ vaultSummary.tenant_id }}</span>
        </div>
        <div
          v-if="!vaultSummary || vaultSummary.credentials.length === 0"
          class="state-box"
          data-testid="vault-empty-box"
        >
          当前租户暂无已绑定的托管登录账号
        </div>
        <div v-else class="table-scroll">
          <table class="data-table" data-testid="vault-credentials-table">
            <thead>
              <tr>
                <th>账号编号</th>
                <th>显示名称</th>
                <th>关联网站规则</th>
                <th>电子授权编号</th>
                <th>登录入口路径</th>
                <th>可用角色</th>
                <th>授权状态</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="cred in vaultSummary.credentials" :key="cred.credential_id">
                <td class="mono">{{ cred.credential_id }}</td>
                <td>{{ cred.display_name }}</td>
                <td class="mono">{{ cred.allowlist_profile_id }}</td>
                <td class="mono">{{ cred.authorization_id }}</td>
                <td class="mono wrap-cell">{{ cred.login_url_pattern }}</td>
                <td>{{ cred.allowed_roles.map((r) => formatRoleLabel(r)).join('、') }}</td>
                <td>
                  <span
                    :class="statusBadgeClass(cred.authorization_status)"
                    :data-testid="`vault-status-${cred.credential_id}`"
                    :title="cred.authorization_status"
                  >
                    {{ formatVaultAuthStatus(cred.authorization_status) }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div v-if="props.showAllowlist">
        <div class="sub-head">
          <strong>允许访问的网站规则（{{ allowlistProfiles.length }}）</strong>
          <span class="muted-text">只读查看</span>
        </div>
        <div v-if="allowlistProfiles.length === 0" class="state-box">
          暂无允许访问的网站配置
        </div>
        <div v-else class="table-scroll">
          <table class="data-table" data-testid="allowlist-profiles-table">
            <thead>
              <tr>
                <th>规则编号</th>
                <th>名称</th>
                <th>网站类型</th>
                <th>状态</th>
                <th>电子授权编号</th>
                <th>有效期截止</th>
                <th>允许路径前缀</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="prof in allowlistProfiles" :key="prof.profile_id">
                <td class="mono">{{ prof.profile_id }}</td>
                <td>{{ prof.name }}</td>
                <td :title="prof.track">{{ formatAllowlistTrack(prof.track) }}</td>
                <td>
                  <span :class="prof.enabled ? 'badge badge-ok' : 'badge badge-danger'">
                    {{ prof.enabled ? '已启用' : '已停用' }}
                  </span>
                </td>
                <td class="mono">{{ prof.authorization_id }}</td>
                <td class="mono time-cell" :title="prof.valid_until">
                  {{ formatLocalDateTime(prof.valid_until) }}
                </td>
                <td class="mono wrap-cell">{{ prof.path_prefixes.join(', ') }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </section>
</template>

<style scoped>
.panel-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 14px;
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

.panel-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.vault-sections {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.sub-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 8px;
  font-size: 13px;
}

.muted-text {
  font-size: 11px;
  color: var(--text-muted);
}

.wrap-cell {
  max-width: 240px;
  word-break: break-all;
}

.time-cell {
  white-space: nowrap;
}
</style>
