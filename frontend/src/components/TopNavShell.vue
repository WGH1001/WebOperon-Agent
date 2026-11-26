<script setup lang="ts">
import { computed } from 'vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';

const emit = defineEmits<{
  (e: 'logout'): void;
}>();

const auth = useAuthStore();
const cockpit = useCockpitStore();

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
</script>

<template>
  <header class="topnav">
    <div class="topnav-left">
      <div class="brand">
        <span class="brand-dot" />
        <strong>行者 · WebOperon</strong>
        <span class="brand-sub">自主执行主驾驶舱</span>
      </div>
      <nav class="nav-tabs" aria-label="驾驶舱导航">
        <button type="button" class="tab-btn tab-active" data-testid="tab-cockpit">
          核心三画面驾驶舱
        </button>
        <button
          type="button"
          class="tab-btn tab-disabled"
          disabled
          title="策略与电子授权 Vault 管理台将于 W12 接入"
        >
          策略与 Vault (W12)
        </button>
        <button
          type="button"
          class="tab-btn tab-disabled"
          disabled
          title="审计取证包与哈希链核验台将于 W12 接入"
        >
          审计取证 (W12)
        </button>
        <button
          type="button"
          class="tab-btn tab-disabled"
          disabled
          title="夜间批量调度与异常中心将于 W12 接入"
        >
          夜间调度 (W12)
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
  padding: 10px 16px;
  background: var(--bg-card);
  border-bottom: 1px solid var(--border-subtle);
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
}

.brand-dot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background: var(--accent-sky);
  box-shadow: 0 0 8px rgba(56, 189, 248, 0.7);
}

.brand-sub {
  color: var(--text-muted);
  font-size: 12px;
}

.nav-tabs {
  display: flex;
  gap: 6px;
  margin-left: 8px;
}

.tab-btn {
  border: 1px solid var(--border-subtle);
  background: var(--bg-panel);
  color: var(--text-muted);
  padding: 5px 10px;
  border-radius: 6px;
  font-size: 12px;
  cursor: pointer;
}

.tab-active {
  color: var(--accent-sky);
  border-color: var(--accent-sky);
  background: rgba(56, 189, 248, 0.14);
  font-weight: 600;
}

.tab-disabled {
  opacity: 0.45;
  cursor: not-allowed;
}
</style>
