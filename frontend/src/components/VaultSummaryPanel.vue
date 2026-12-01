<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { fetchAllowlistProfiles, fetchVaultSummary } from '../api/analytics';
import type { AllowlistProfile, VaultAuthorizationStatus, VaultSummaryResponse } from '../types/api';

const props = withDefaults(defineProps<{ showAllowlist?: boolean }>(), {
  showAllowlist: true,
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
      // ADMIN 由 AllowlistManagementPanel 统一展示白名单，避免重复请求与重复表。
      vaultSummary.value = await fetchVaultSummary();
      allowlistProfiles.value = [];
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载 Vault 只读摘要与白名单失败';
  } finally {
    loading.value = false;
  }
}

onMounted(() => {
  void loadVaultAndAllowlist();
});
</script>

<template>
  <section class="panel-card" data-testid="vault-summary-panel">
    <div class="panel-head">
      <div>
        <h2 class="panel-title">Credential Vault 只读摘要与域名白名单</h2>
        <p class="panel-desc">
          Default-Deny 租户隔离只读视图：AES-256-GCM 密文与凭证明文永不出库、永不回显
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
      正在加载当前租户 Vault 摘要与白名单配置...
    </div>

    <div v-else class="vault-sections">
      <div>
        <div class="sub-head">
          <strong>已绑定托管凭证（{{ vaultSummary?.total_count ?? 0 }}）</strong>
          <span v-if="vaultSummary" class="mono muted-text">租户: {{ vaultSummary.tenant_id }}</span>
        </div>
        <div
          v-if="!vaultSummary || vaultSummary.credentials.length === 0"
          class="state-box"
          data-testid="vault-empty-box"
        >
          当前租户暂无已授权绑定的 Vault 凭证记录
        </div>
        <div v-else class="table-scroll">
          <table class="data-table" data-testid="vault-credentials-table">
            <thead>
              <tr>
                <th>凭证 ID</th>
                <th>显示名称</th>
                <th>白名单模板</th>
                <th>电子授权 ID</th>
                <th>登录入口模式</th>
                <th>允许角色</th>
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
                <td class="mono">{{ cred.allowed_roles.join(', ') }}</td>
                <td>
                  <span
                    :class="statusBadgeClass(cred.authorization_status)"
                    :data-testid="`vault-status-${cred.credential_id}`"
                  >
                    {{ cred.authorization_status }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div v-if="props.showAllowlist">
        <div class="sub-head">
          <strong>域名白名单配置（{{ allowlistProfiles.length }}）</strong>
          <span class="muted-text">来源：GET /api/v1/allowlist/profiles</span>
        </div>
        <div v-if="allowlistProfiles.length === 0" class="state-box">
          暂无域名白名单配置
        </div>
        <div v-else class="table-scroll">
          <table class="data-table" data-testid="allowlist-profiles-table">
            <thead>
              <tr>
                <th>Profile ID</th>
                <th>名称</th>
                <th>轨道</th>
                <th>启用</th>
                <th>关联授权</th>
                <th>有效期截止</th>
                <th>允许路径前缀</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="prof in allowlistProfiles" :key="prof.profile_id">
                <td class="mono">{{ prof.profile_id }}</td>
                <td>{{ prof.name }}</td>
                <td class="mono">{{ prof.track }}</td>
                <td>
                  <span :class="prof.enabled ? 'badge badge-ok' : 'badge badge-danger'">
                    {{ prof.enabled ? '已启用' : '已停用' }}
                  </span>
                </td>
                <td class="mono">{{ prof.authorization_id }}</td>
                <td class="mono">{{ prof.valid_until }}</td>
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
  max-width: 260px;
  word-break: break-all;
}
</style>
