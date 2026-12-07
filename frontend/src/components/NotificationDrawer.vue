<script setup lang="ts">
import { useRoute, useRouter } from 'vue-router';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import { useNotificationStore } from '../stores/notifications';
import type { NotificationCategory, NotificationItem } from '../types/api';
import { formatLocalDateTime, formatNotificationCategoryLabel } from '../utils/formatters';

const auth = useAuthStore();
const cockpit = useCockpitStore();
const store = useNotificationStore();
const route = useRoute();
const router = useRouter();

const CATEGORY_TABS: Array<{ key: NotificationCategory | 'all'; label: string }> = [
  { key: 'all', label: '全部' },
  { key: 'task', label: '任务进度' },
  { key: 'approval', label: '人工确认' },
  { key: 'permission', label: '权限与账号' },
  { key: 'system', label: '系统通知' },
];

async function selectCategory(cat: NotificationCategory | 'all'): Promise<void> {
  store.activeCategory = cat;
  await store.fetchNotifications();
}

async function toggleUnreadOnly(): Promise<void> {
  store.unreadOnly = !store.unreadOnly;
  await store.fetchNotifications();
}

async function handleMarkAllRead(): Promise<void> {
  await store.markAllRead(store.activeCategory === 'all' ? undefined : store.activeCategory);
}

async function handleItemClick(item: NotificationItem): Promise<void> {
  if (!item.is_read) {
    try {
      await store.markRead(item.notification_id);
    } catch {
      // ignore error so navigation still works cleanly
    }
  }
  store.closeDrawer();
  const rel = String(item.related_type || '').trim().toLowerCase();
  const relId = String(item.related_id || '').trim();
  if (rel === 'batch') {
    if (router && typeof router.push === 'function') {
      void router.push('/batch');
    }
    return;
  }
  if (rel === 'script') {
    if (router && typeof router.push === 'function') {
      void router.push('/distill');
    }
    return;
  }
  if (rel === 'user' || rel === 'policy') {
    if (router && typeof router.push === 'function') {
      void router.push(auth.isAdmin ? '/admin/users' : '/cockpit');
    }
    return;
  }
  if ((rel === 'task' || rel === 'approval') && relId) {
    if (route?.name === 'cockpit') {
      void cockpit.focusFromNotification(rel, relId);
      return;
    }
    cockpit.pendingNotificationFocus = { relatedType: rel, relatedId: relId };
    if (router && typeof router.push === 'function') {
      void router.push('/cockpit');
    }
    return;
  }
  if (router && typeof router.push === 'function' && route?.name !== 'cockpit') {
    void router.push('/cockpit');
  }
}

async function handleSingleRead(item: NotificationItem): Promise<void> {
  if (!item.is_read) {
    await store.markRead(item.notification_id);
  }
}
</script>

<template>
  <div
    v-if="store.drawerOpen"
    class="notif-backdrop"
    data-testid="notification-drawer-backdrop"
    @click.self="store.closeDrawer()"
  >
    <aside class="notif-drawer panel-card" data-testid="notification-drawer" aria-label="站内通知中心">
      <header class="notif-head">
        <div>
          <h2 class="panel-title">站内通知中心</h2>
          <p class="notif-sub">未读 {{ store.unreadCount }} 条 · 共 {{ store.total }} 条</p>
        </div>
        <div class="notif-head-actions">
          <button
            type="button"
            class="btn btn-sm"
            :disabled="store.unreadCount === 0"
            data-testid="notification-mark-all-btn"
            @click="handleMarkAllRead"
          >
            全部已读
          </button>
          <button
            type="button"
            class="btn btn-sm"
            data-testid="notification-close-btn"
            @click="store.closeDrawer()"
          >
            关闭
          </button>
        </div>
      </header>

      <div class="notif-filters">
        <div class="notif-tabs">
          <button
            v-for="tab in CATEGORY_TABS"
            :key="tab.key"
            type="button"
            class="btn btn-sm"
            :class="{ 'btn-primary': store.activeCategory === tab.key }"
            :data-testid="`notif-tab-${tab.key}`"
            @click="selectCategory(tab.key)"
          >
            {{ tab.label }}
          </button>
        </div>
        <label class="unread-toggle">
          <input
            type="checkbox"
            :checked="store.unreadOnly"
            data-testid="notif-unread-only-toggle"
            @change="toggleUnreadOnly"
          />
          <span>仅看未读</span>
        </label>
      </div>

      <div v-if="store.loading && store.items.length === 0" class="state-box">正在加载通知...</div>
      <div v-else-if="store.items.length === 0" class="state-box" data-testid="notification-empty">
        暂无匹配的通知记录
      </div>

      <ul v-else class="notif-list">
        <li
          v-for="item in store.items"
          :key="item.notification_id"
          class="notif-item"
          :class="{ 'notif-unread': !item.is_read }"
          :data-testid="`notification-item-${item.notification_id}`"
          @click="handleItemClick(item)"
        >
          <div class="notif-item-top">
            <span class="badge badge-sky">{{ formatNotificationCategoryLabel(item.category) }}</span>
            <span v-if="!item.is_read" class="badge badge-warn">未读</span>
            <span v-else class="badge badge-ok">已读</span>
            <span class="notif-time mono">{{ formatLocalDateTime(item.created_at_iso) }}</span>
          </div>
          <div class="notif-item-title">{{ item.title }}</div>
          <p class="notif-item-content">{{ item.content }}</p>
          <div v-if="!item.is_read" class="notif-item-foot">
            <button
              type="button"
              class="btn btn-sm"
              :data-testid="`notification-read-btn-${item.notification_id}`"
              @click.stop="handleSingleRead(item)"
            >
              标为已读
            </button>
          </div>
        </li>
      </ul>
    </aside>
  </div>
</template>

<style scoped>
.notif-backdrop {
  position: fixed;
  inset: 0;
  z-index: 60;
  background: rgba(15, 23, 42, 0.45);
  display: flex;
  justify-content: flex-end;
}

.notif-drawer {
  width: min(440px, 100vw);
  height: 100vh;
  border-radius: 0;
  border-left: 1px solid var(--border-subtle);
  display: flex;
  flex-direction: column;
  gap: 12px;
  overflow-y: auto;
}

.notif-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 8px;
}

.notif-sub {
  margin: 2px 0 0;
  color: var(--text-muted);
  font-size: 12px;
}

.notif-head-actions {
  display: flex;
  gap: 6px;
}

.notif-filters {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--border-subtle);
}

.notif-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.unread-toggle {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--text-secondary);
  cursor: pointer;
}

.notif-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.notif-item {
  border: 1px solid var(--border-subtle);
  background: var(--bg-panel);
  border-radius: 8px;
  padding: 10px 12px;
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.notif-item.notif-unread {
  border-color: var(--accent-border);
  background: var(--accent-soft);
}

.notif-item-top {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.notif-time {
  margin-left: auto;
  color: var(--text-muted);
  font-size: 11px;
}

.notif-item-title {
  font-weight: 700;
  color: var(--text-primary);
  font-size: 13px;
}

.notif-item-content {
  margin: 0;
  color: var(--text-secondary);
  font-size: 12px;
  line-height: 1.45;
  word-break: break-word;
}

.notif-item-foot {
  display: flex;
  justify-content: flex-end;
}
</style>
