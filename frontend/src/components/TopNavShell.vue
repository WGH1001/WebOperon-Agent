<script setup lang="ts">
import { computed } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';

const emit = defineEmits<{
  (e: 'logout'): void;
}>();

const auth = useAuthStore();
const cockpit = useCockpitStore();
const route = useRoute();
const router = useRouter();

const roleLabelMap: Record<string, string> = {
  OPERATOR: 'OPERATOR · 任务操作员',
  APPROVER: 'APPROVER · L3 放行审批官',
  SCRIPT_ADMIN: 'SCRIPT_ADMIN · 凭证与策略管理员',
  AUDITOR: 'AUDITOR · 合规只读审计员',
};

const roleBadgeText = computed(() => {
  const role = auth.user?.role ?? '';
  return roleLabelMap[role] ?? role;
});

const currentRole = computed(() => auth.user?.role ?? null);
const canViewAuditorTabs = computed(() => currentRole.value === 'AUDITOR');
const canViewBatchTab = computed(() =>
  currentRole.value !== null && ['OPERATOR', 'SCRIPT_ADMIN', 'APPROVER'].includes(currentRole.value),
);
const canViewModelConfigTab = computed(() => currentRole.value === 'SCRIPT_ADMIN');
const currentRouteName = computed(() => String(route?.name ?? 'cockpit'));

function navigateTab(path: string): void {
  if (router && typeof router.push === 'function') {
    void router.push(path);
  }
}
</script>

<template>
  <header class="topnav">
    <div class="topnav-left">
      <div class="brand">
        <span class="brand-dot" />
        <strong>行者 · WebOperon</strong>
        <span class="brand-sub">跨系统自主执行工作台</span>
      </div>
      <nav class="nav-tabs" aria-label="驾驶舱导航">
        <button
          type="button"
          class="tab-btn"
          :class="{ 'tab-active': currentRouteName === 'cockpit' }"
          data-testid="tab-cockpit"
          @click="navigateTab('/cockpit')"
        >
          ① 三画面驾驶舱
        </button>
        <button
          type="button"
          class="tab-btn"
          :class="{ 'tab-active': currentRouteName === 'distill' }"
          data-testid="tab-distill"
          @click="navigateTab('/distill')"
        >
          ② 轨迹蒸馏台
        </button>
        <button
          v-if="canViewAuditorTabs"
          type="button"
          class="tab-btn"
          :class="{ 'tab-active': currentRouteName === 'cost' }"
          data-testid="tab-cost"
          @click="navigateTab('/cost')"
        >
          ③ 成本看板
        </button>
        <button
          v-if="canViewAuditorTabs"
          type="button"
          class="tab-btn"
          :class="{ 'tab-active': currentRouteName === 'compliance' }"
          data-testid="tab-compliance"
          @click="navigateTab('/compliance')"
        >
          ④ 合规审计台
        </button>
        <button
          v-if="canViewBatchTab"
          type="button"
          class="tab-btn"
          :class="{ 'tab-active': currentRouteName === 'batch' }"
          data-testid="tab-batch"
          @click="navigateTab('/batch')"
        >
          ⑤ 批量任务
        </button>
        <button
          v-if="canViewModelConfigTab"
          type="button"
          class="tab-btn"
          :class="{ 'tab-active': currentRouteName === 'model-config' }"
          data-testid="tab-model-config"
          @click="navigateTab('/model-config')"
        >
          ⑥ 模型配置
        </button>
      </nav>
    </div>

    <div class="topnav-right">
      <span class="badge badge-sky mono" data-testid="sse-status-pill">
        SSE: {{ cockpit.sseState }}
      </span>
      <span class="badge badge-violet mono" data-testid="ws-status-pill">
        WS: {{ cockpit.wsState }}
      </span>
      <span v-if="auth.user" class="badge badge-ok" data-testid="user-role-badge">
        {{ auth.user.tenant_id }} / {{ roleBadgeText }}
      </span>
      <button type="button" class="btn" data-testid="logout-btn" @click="emit('logout')">
        退出登录
      </button>
    </div>
  </header>
</template>

<style scoped>
.topnav {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 10px 18px;
  background: var(--bg-card);
  border-bottom: 1px solid var(--border-subtle);
  box-shadow: var(--shadow-card);
}

.topnav-left,
.topnav-right {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.brand {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 14px;
  color: var(--text-primary);
}

.brand-dot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background: var(--accent-sky);
  box-shadow: 0 0 0 3px var(--accent-soft);
}

.brand-sub {
  color: var(--text-muted);
  font-size: 12px;
}

.nav-tabs {
  display: flex;
  gap: 6px;
  margin-left: 8px;
  flex-wrap: wrap;
}

.tab-btn {
  border: 1px solid var(--border-subtle);
  background: var(--bg-panel);
  color: var(--text-secondary);
  padding: 6px 12px;
  border-radius: 7px;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease;
}

.tab-btn:hover {
  border-color: var(--accent-border);
  color: var(--accent-text);
}

.tab-active {
  color: var(--accent-text);
  border-color: var(--accent-sky);
  background: var(--accent-soft);
  font-weight: 600;
}
</style>
