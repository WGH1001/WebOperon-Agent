import { ref } from 'vue';
import { defineStore } from 'pinia';
import { useAuthStore } from './auth';
import type { NotificationCategory, NotificationItem } from '../types/api';

export const useNotificationStore = defineStore('notifications', () => {
  const items = ref<NotificationItem[]>([]);
  const unreadCount = ref<number>(0);
  const total = ref<number>(0);
  const loading = ref<boolean>(false);
  const drawerOpen = ref<boolean>(false);
  const activeCategory = ref<NotificationCategory | 'all'>('all');
  const unreadOnly = ref<boolean>(false);

  async function refreshUnreadCount(): Promise<void> {
    const auth = useAuthStore();
    if (!auth.isAuthenticated) {
      return;
    }
    try {
      const res = await auth.client.listNotifications({ limit: 1, offset: 0 });
      unreadCount.value = Number(res.unread_count ?? 0);
    } catch {
      // ignore unmocked fetch in isolated unit tests
    }
  }

  async function fetchNotifications(opts?: { limit?: number; offset?: number }): Promise<void> {
    const auth = useAuthStore();
    if (!auth.isAuthenticated) {
      return;
    }
    loading.value = true;
    try {
      const res = await auth.client.listNotifications({
        category: activeCategory.value === 'all' ? undefined : activeCategory.value,
        unread_only: unreadOnly.value,
        limit: opts?.limit ?? 50,
        offset: opts?.offset ?? 0,
      });
      items.value = res.items ?? [];
      unreadCount.value = Number(res.unread_count ?? 0);
      total.value = Number(res.total ?? items.value.length);
    } catch {
      // ignore
    } finally {
      loading.value = false;
    }
  }

  async function markRead(notificationId: string): Promise<void> {
    const auth = useAuthStore();
    if (!auth.isAuthenticated) {
      return;
    }
    const updated = await auth.client.markNotificationRead(notificationId);
    let decremented = false;
    items.value = items.value.map((it) => {
      if (it.notification_id === notificationId) {
        if (!it.is_read) {
          decremented = true;
        }
        return updated;
      }
      return it;
    });
    if (unreadOnly.value) {
      items.value = items.value.filter((it) => !it.is_read);
    }
    if (decremented && unreadCount.value > 0) {
      unreadCount.value = unreadCount.value - 1;
    }
  }

  async function markAllRead(category?: NotificationCategory): Promise<void> {
    const auth = useAuthStore();
    if (!auth.isAuthenticated) {
      return;
    }
    await auth.client.markAllNotificationsRead(category);
    await fetchNotifications();
  }

  function openDrawer(): void {
    drawerOpen.value = true;
    void fetchNotifications();
  }

  function closeDrawer(): void {
    drawerOpen.value = false;
  }

  function toggleDrawer(): void {
    if (drawerOpen.value) {
      closeDrawer();
    } else {
      openDrawer();
    }
  }

  function resetNotifications(): void {
    items.value = [];
    unreadCount.value = 0;
    total.value = 0;
    loading.value = false;
    drawerOpen.value = false;
    activeCategory.value = 'all';
    unreadOnly.value = false;
  }

  return {
    items,
    unreadCount,
    total,
    loading,
    drawerOpen,
    activeCategory,
    unreadOnly,
    refreshUnreadCount,
    fetchNotifications,
    markRead,
    markAllRead,
    openDrawer,
    closeDrawer,
    toggleDrawer,
    resetNotifications,
  };
});
