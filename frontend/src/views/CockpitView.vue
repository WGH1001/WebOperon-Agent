<script setup lang="ts">
import { onBeforeUnmount, onMounted } from 'vue';
import { useRouter } from 'vue-router';
import ExecutionTimeline from '../components/ExecutionTimeline.vue';
import L3ApprovalPanel from '../components/L3ApprovalPanel.vue';
import LiveCanvasPanel from '../components/LiveCanvasPanel.vue';
import TaskSubmitPanel from '../components/TaskSubmitPanel.vue';
import TopNavShell from '../components/TopNavShell.vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';

const auth = useAuthStore();
const cockpit = useCockpitStore();
const router = useRouter();

onMounted(() => {
  void cockpit.loadInitialWorkspace();
});

onBeforeUnmount(() => {
  cockpit.cleanupStreams();
});

async function handleLogout(): Promise<void> {
  cockpit.cleanupStreams();
  cockpit.resetMemoryTelemetry();
  auth.logout();
  await router.push('/login');
}
</script>

<template>
  <div class="cockpit-shell">
    <TopNavShell @logout="handleLogout" />
    <main class="cockpit-grid">
      <TaskSubmitPanel />
      <div class="center-column">
        <LiveCanvasPanel />
        <ExecutionTimeline />
      </div>
      <L3ApprovalPanel />
    </main>
  </div>
</template>

<style scoped>
.cockpit-shell {
  min-height: 100vh;
  background: var(--bg-app);
}

.center-column {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
</style>
