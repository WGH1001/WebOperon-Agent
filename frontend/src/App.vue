<script setup lang="ts">
import { onMounted } from 'vue';
import { RouterView } from 'vue-router';
import { useAuthStore } from './stores/auth';
import { useBrandingStore } from './stores/branding';

const auth = useAuthStore();
const branding = useBrandingStore();

onMounted(() => {
  branding.syncDocumentChrome();
  if (auth.isAuthenticated) {
    void auth.refreshProfile();
    void branding.loadTenantBranding();
  }
});
</script>

<template>
  <RouterView />
</template>
