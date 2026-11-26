<script setup lang="ts">
import { onMounted } from 'vue';
import { RouterView } from 'vue-router';
import { useAuthStore } from './stores/auth';

const auth = useAuthStore();

onMounted(() => {
  if (auth.isAuthenticated) {
    void auth.refreshProfile();
  }
});
</script>

<template>
  <RouterView />
</template>
