import { createRouter, createWebHistory } from 'vue-router';
import { useAuthStore } from '../stores/auth';
import ComplianceView from '../views/ComplianceView.vue';
import BatchView from '../views/BatchView.vue';
import CockpitView from '../views/CockpitView.vue';
import CostView from '../views/CostView.vue';
import DistillView from '../views/DistillView.vue';
import LoginView from '../views/LoginView.vue';
import ModelConfigView from '../views/ModelConfigView.vue';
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
      meta: { requiresAuth: true, allowedRoles: ['AUDITOR'] as RoleKind[] },
    },
    {
      path: '/compliance',
      name: 'compliance',
      component: ComplianceView,
      meta: { requiresAuth: true, allowedRoles: ['AUDITOR'] as RoleKind[] },
    },
    {
      path: '/batch',
      name: 'batch',
      component: BatchView,
      meta: {
        requiresAuth: true,
        allowedRoles: ['OPERATOR', 'SCRIPT_ADMIN', 'APPROVER'] as RoleKind[],
      },
    },
    {
      path: '/model-config',
      name: 'model-config',
      component: ModelConfigView,
      meta: { requiresAuth: true, allowedRoles: ['SCRIPT_ADMIN'] as RoleKind[] },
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

export default router;
