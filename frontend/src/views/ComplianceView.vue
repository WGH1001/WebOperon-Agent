<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import AllowlistManagementPanel from '../components/AllowlistManagementPanel.vue';
import AuditTimelinePanel from '../components/AuditTimelinePanel.vue';
import TopNavShell from '../components/TopNavShell.vue';
import TrafficLogPanel from '../components/TrafficLogPanel.vue';
import VaultManagementPanel from '../components/VaultManagementPanel.vue';
import VaultSummaryPanel from '../components/VaultSummaryPanel.vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';

const auth = useAuthStore();
const cockpit = useCockpitStore();
const router = useRouter();
const isAdmin = computed(() => auth.role === 'ADMIN');

const activeTab = ref<'allowlist' | 'audit' | 'vault' | 'traffic'>(isAdmin.value ? 'allowlist' : 'audit');
const vaultRefreshSeq = ref(0);

const modeBadgeText = computed(() => {
  if (!isAdmin.value) {
    return '安全记录只读模式';
  }
  switch (activeTab.value) {
    case 'allowlist':
      return '内置规则只读 · 租户规则可维护';
    case 'audit':
      return '防篡改操作记录只读';
    case 'vault':
      return '登录账号只读托管 · 管理员可维护';
    case 'traffic':
      return '接口流量日志只读';
  }
});

watch(
  isAdmin,
  (adminVal) => {
    if (!adminVal && (activeTab.value === 'allowlist' || activeTab.value === 'traffic')) {
      activeTab.value = 'audit';
    }
  },
);

async function handleLogout(): Promise<void> {
  cockpit.resetWorkspace();
  auth.logout();
  await router.push('/login');
}
</script>

<template>
  <div class="view-shell" data-testid="compliance-view">
    <TopNavShell @logout="handleLogout" />
    <main class="view-container">
      <div class="view-header-row">
        <div>
          <h1 class="view-title">安全授权与防篡改操作记录</h1>
          <p class="view-subtitle">
            管理允许访问的网站、查看加密托管的登录账号摘要，以及检索防篡改操作记录与脱敏截图
          </p>
        </div>
        <span class="badge badge-sky" data-testid="compliance-mode-badge">
          {{ modeBadgeText }}
        </span>
      </div>

      <div class="subtabs-bar" role="tablist" data-testid="compliance-subtabs">
        <button
          v-if="isAdmin"
          type="button"
          class="btn"
          :class="{ 'btn-primary': activeTab === 'allowlist' }"
          data-testid="compliance-tab-allowlist"
          @click="activeTab = 'allowlist'"
        >
          允许访问的网站
        </button>
        <button
          type="button"
          class="btn"
          :class="{ 'btn-primary': activeTab === 'audit' }"
          data-testid="compliance-tab-audit"
          @click="activeTab = 'audit'"
        >
          防篡改操作记录
        </button>
        <button
          type="button"
          class="btn"
          :class="{ 'btn-primary': activeTab === 'vault' }"
          data-testid="compliance-tab-vault"
          @click="activeTab = 'vault'"
        >
          {{ isAdmin ? '托管登录账号' : '托管登录账号与网站' }}
        </button>
        <button
          v-if="isAdmin"
          type="button"
          class="btn"
          :class="{ 'btn-primary': activeTab === 'traffic' }"
          data-testid="compliance-tab-traffic"
          @click="activeTab = 'traffic'"
        >
          接口流量日志
        </button>
      </div>

      <AllowlistManagementPanel v-if="isAdmin" v-show="activeTab === 'allowlist'" />
      <AuditTimelinePanel v-show="activeTab === 'audit'" />
      <VaultManagementPanel v-if="isAdmin" v-show="activeTab === 'vault'" @changed="vaultRefreshSeq += 1" />
      <VaultSummaryPanel v-if="!isAdmin" v-show="activeTab === 'vault'" :show-allowlist="true" :refresh-seq="vaultRefreshSeq" />
      <TrafficLogPanel v-if="isAdmin && activeTab === 'traffic'" />
    </main>
  </div>
</template>

<style scoped>
.subtabs-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
</style>
