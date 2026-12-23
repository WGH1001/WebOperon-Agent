<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { useAuthStore } from '../stores/auth';
import { useBrandingStore } from '../stores/branding';
import { useNotificationStore } from '../stores/notifications';
import type { BrandTheme } from '../types/api';
import { formatRoleLabel, formatThemeLabel } from '../utils/formatters';
import ChangePasswordModal from './ChangePasswordModal.vue';
import NotificationDrawer from './NotificationDrawer.vue';

const emit = defineEmits<{
  (e: 'logout'): void;
}>();

const auth = useAuthStore();
const branding = useBrandingStore();
const notifications = useNotificationStore();
const route = useRoute();
const router = useRouter();
const showChangePassword = ref(false);

const roleBadgeText = computed(() => formatRoleLabel(auth.user?.role));

const currentRole = computed(() => auth.user?.role ?? null);
const isAdmin = computed(() => currentRole.value === 'ADMIN');
const currentRouteName = computed(() => String(route?.name ?? 'cockpit'));

function navigateTab(path: string): void {
  if (router && typeof router.push === 'function') {
    void router.push(path);
  }
}

function onThemeSelect(ev: Event): void {
  const raw = (ev.target as HTMLSelectElement).value;
  branding.setLocalTheme(raw ? (raw as BrandTheme) : null);
}

onMounted(() => {
  branding.syncDocumentChrome();
  if (auth.isAuthenticated) {
    void branding.loadTenantBranding();
    void notifications.refreshUnreadCount();
  }
});
</script>

<template>
  <header class="topnav">
    <div class="topnav-left">
      <div class="brand">
        <img
          v-if="branding.displayLogoUrl"
          :src="branding.displayLogoUrl"
          alt="系统徽标"
          class="brand-logo"
          data-testid="topnav-brand-logo"
        />
        <span v-else class="brand-dot" />
        <strong data-testid="topnav-brand-title">{{ branding.displayTitle }}</strong>
      </div>
      <nav class="nav-tabs" aria-label="主功能导航">
        <button
          type="button"
          class="tab-btn"
          :class="{ 'tab-active': currentRouteName === 'cockpit' }"
          data-testid="tab-cockpit"
          @click="navigateTab('/cockpit')"
        >
          ① 任务工作台
        </button>
        <button
          type="button"
          class="tab-btn"
          :class="{ 'tab-active': currentRouteName === 'distill' }"
          data-testid="tab-distill"
          @click="navigateTab('/distill')"
        >
          ② 操作模板
        </button>
        <button
          type="button"
          class="tab-btn"
          :class="{ 'tab-active': currentRouteName === 'cost' }"
          data-testid="tab-cost"
          @click="navigateTab('/cost')"
        >
          ③ 成本看板
        </button>
        <button
          type="button"
          class="tab-btn"
          :class="{ 'tab-active': currentRouteName === 'compliance' }"
          data-testid="tab-compliance"
          @click="navigateTab('/compliance')"
        >
          ④ 安全与记录
        </button>
        <button
          type="button"
          class="tab-btn"
          :class="{ 'tab-active': currentRouteName === 'batch' }"
          data-testid="tab-batch"
          @click="navigateTab('/batch')"
        >
          ⑤ 批量任务
        </button>
        <button
          type="button"
          class="tab-btn"
          :class="{ 'tab-active': currentRouteName === 'model-config' }"
          data-testid="tab-model-config"
          @click="navigateTab('/model-config')"
        >
          ⑥ 模型配置
        </button>
        <button
          type="button"
          class="tab-btn"
          :class="{ 'tab-active': currentRouteName === 'collect' }"
          data-testid="tab-collect"
          @click="navigateTab('/collect')"
        >
          ⑦ 一键采集
        </button>
        <button
          v-if="isAdmin"
          type="button"
          class="tab-btn tab-admin"
          :class="{ 'tab-active': currentRouteName === 'admin-users' }"
          data-testid="tab-admin-users"
          @click="navigateTab('/admin/users')"
        >
          用户与策略
        </button>
      </nav>
    </div>

    <div class="topnav-right">
      <select
        :value="branding.localThemePreference ?? ''"
        class="select-control theme-select"
        aria-label="界面主题配色"
        data-testid="theme-switcher"
        @change="onThemeSelect"
      >
        <option value="">
          跟随租户默认（{{ formatThemeLabel(branding.tenantBranding?.brand_theme || 'light') }}）
        </option>
        <option value="light">{{ formatThemeLabel('light') }}</option>
        <option value="dark">{{ formatThemeLabel('dark') }}</option>
        <option value="slate">{{ formatThemeLabel('slate') }}</option>
      </select>
      <button
        v-if="auth.isAuthenticated"
        type="button"
        class="btn btn-sm notif-bell-btn"
        aria-label="站内通知"
        data-testid="notification-bell-btn"
        @click="notifications.toggleDrawer()"
      >
        <span>通知</span>
        <span
          v-if="notifications.unreadCount > 0"
          class="notif-badge mono"
          data-testid="notification-unread-badge"
        >
          {{ notifications.unreadCount }}
        </span>
      </button>
      <span
        v-if="auth.user"
        class="badge badge-ok user-pill"
        data-testid="user-role-badge"
        :title="`${auth.user.username} (${auth.user.role})`"
      >
        {{ auth.user.tenant_id }} · {{ roleBadgeText }}
      </span>
      <button
        v-if="auth.user"
        type="button"
        class="btn btn-sm"
        data-testid="open-change-password-btn"
        @click="showChangePassword = true"
      >
        修改密码
      </button>
      <button type="button" class="btn btn-sm" data-testid="logout-btn" @click="emit('logout')">
        退出
      </button>
    </div>
  </header>
  <ChangePasswordModal v-if="showChangePassword" @close="showChangePassword = false" />
  <NotificationDrawer v-if="auth.isAuthenticated" />
</template>

<style scoped>
.topnav {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px 12px;
  padding: 8px 14px;
  background: var(--bg-card);
  border-bottom: 1px solid var(--border-subtle);
  box-shadow: var(--shadow-card);
}

.topnav-left,
.topnav-right {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.brand {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 14px;
  color: var(--text-primary);
  white-space: nowrap;
}

.brand-dot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background: var(--accent-sky);
  box-shadow: 0 0 0 3px var(--accent-soft);
}

.nav-tabs {
  display: flex;
  gap: 5px;
  margin-left: 4px;
  flex-wrap: wrap;
}

.tab-btn {
  border: 1px solid var(--border-subtle);
  background: var(--bg-panel);
  color: var(--text-secondary);
  padding: 5px 10px;
  border-radius: 7px;
  font-size: 12px;
  font-weight: 500;
  white-space: nowrap;
  cursor: pointer;
  transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease;
}

.tab-btn:hover {
  border-color: var(--accent-border);
  color: var(--accent-text);
}

.tab-admin {
  border-style: dashed;
}

.tab-active {
  color: var(--accent-text);
  border-color: var(--accent-sky);
  background: var(--accent-soft);
  font-weight: 600;
}

.user-pill {
  white-space: nowrap;
}

.brand-logo {
  width: 24px;
  height: 24px;
  object-fit: contain;
  border-radius: 5px;
}

.theme-select {
  width: auto;
  min-width: 102px;
  padding: 3px 8px;
  font-size: 12px;
}

.notif-bell-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.notif-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 18px;
  height: 18px;
  padding: 0 5px;
  border-radius: 999px;
  background: var(--danger-rose);
  color: #ffffff;
  font-size: 11px;
  font-weight: 700;
}
</style>
