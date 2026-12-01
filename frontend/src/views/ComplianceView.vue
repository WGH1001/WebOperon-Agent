<script setup lang="ts">
import { computed } from 'vue';
import { useRouter } from 'vue-router';
import AllowlistManagementPanel from '../components/AllowlistManagementPanel.vue';
import AuditTimelinePanel from '../components/AuditTimelinePanel.vue';
import TopNavShell from '../components/TopNavShell.vue';
import VaultSummaryPanel from '../components/VaultSummaryPanel.vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';

const auth = useAuthStore();
const cockpit = useCockpitStore();
const router = useRouter();
const isAdmin = computed(() => auth.role === 'ADMIN');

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
          <h1 class="view-title">合规授权与 Vault 审计台</h1>
          <p class="view-subtitle">
            合规审计工作台（USER 看本人任务范围，ADMIN 可切全租户）：Credential Vault 脱敏摘要 + 域名白名单 + 不可篡改审计时间轴与脱敏截图核验
          </p>
        </div>
        <span class="badge badge-sky" data-testid="compliance-mode-badge">
          Vault 严格只读 · 白名单仅 ADMIN 可维护
        </span>
      </div>

      <AllowlistManagementPanel v-if="isAdmin" />
      <VaultSummaryPanel :show-allowlist="!isAdmin" />
      <AuditTimelinePanel />
    </main>
  </div>
</template>
