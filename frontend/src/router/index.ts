import { createRouter, createWebHistory } from 'vue-router';
import { registerUnauthorizedHandler, useAuthStore } from '../stores/auth';
import ComplianceView from '../views/ComplianceView.vue';
import BatchView from '../views/BatchView.vue';
import BulkCollectView from '../views/BulkCollectView.vue';
import CockpitView from '../views/CockpitView.vue';
import CostView from '../views/CostView.vue';
import DistillView from '../views/DistillView.vue';
import LoginView from '../views/LoginView.vue';
import ModelConfigView from '../views/ModelConfigView.vue';
import AdminUsersView from '../views/AdminUsersView.vue';
import type { RoleKind } from '../types/api';

const router = createRouter({
  history: createWebHistory(),
  routes: [
    {
      path: '/login',
      name: 'login',
      component: LoginView,
    },
    {
      path: '/',
      alias: '/cockpit',
      name: 'cockpit',
      component: CockpitView,
      meta: { requiresAuth: true },
    },
    {
      path: '/distill',
      name: 'distill',
      component: DistillView,
      meta: { requiresAuth: true },
    },
    {
      path: '/cost',
      name: 'cost',
      component: CostView,
      meta: { requiresAuth: true },
    },
    {
      path: '/compliance',
      name: 'compliance',
      component: ComplianceView,
      meta: { requiresAuth: true },
    },
    {
      path: '/batch',
      name: 'batch',
      component: BatchView,
      meta: { requiresAuth: true },
    },
    {
      path: '/model-config',
      name: 'model-config',
      component: ModelConfigView,
      meta: { requiresAuth: true },
    },
    {
      path: '/collect',
      name: 'collect',
      component: BulkCollectView,
      meta: { requiresAuth: true },
    },
    {
      path: '/admin/users',
      name: 'admin-users',
      component: AdminUsersView,
      meta: { requiresAuth: true, allowedRoles: ['ADMIN'] as RoleKind[] },
    },
    {
      path: '/:pathMatch(.*)*',
      redirect: '/',
    },
  ],
});

router.beforeEach((to) => {
  const auth = useAuthStore();
  if (to.meta.requiresAuth && !auth.isAuthenticated) {
    return { name: 'login' };
  }
  if (to.name === 'login' && auth.isAuthenticated) {
    return { name: 'cockpit' };
  }
  const allowedRoles = to.meta.allowedRoles as RoleKind[] | undefined;
  if (allowedRoles && auth.user && !allowedRoles.includes(auth.user.role)) {
    return { name: 'cockpit' };
  }
  return true;
});

registerUnauthorizedHandler(() => {
  if (router.currentRoute.value.name !== 'login') {
    void router.push('/login');
  }
});

export default router;
