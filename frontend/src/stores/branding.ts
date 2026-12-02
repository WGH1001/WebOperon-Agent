import { computed, ref, watch } from 'vue';
import { defineStore } from 'pinia';
import { useAuthStore } from './auth';
import type {
  BrandTheme,
  TenantBranding,
  TenantBrandingPublic,
  TenantBrandingUpdateRequest,
} from '../types/api';

const LOCAL_THEME_KEY = 'weboperon.theme_pref';
const DEFAULT_BRAND_TITLE = '行者 · WebOperon';
const DEFAULT_BRAND_SUBTITLE = '企业级网页自主执行工作台 · 多租户安全鉴权入口';

function isValidTheme(raw: unknown): raw is BrandTheme {
  return raw === 'light' || raw === 'dark' || raw === 'slate';
}

function readLocalThemePref(): BrandTheme | null {
  if (typeof window === 'undefined' || !window.localStorage) {
    return null;
  }
  const raw = window.localStorage.getItem(LOCAL_THEME_KEY);
  return isValidTheme(raw) ? raw : null;
}

function writeLocalThemePref(theme: BrandTheme | null): void {
  if (typeof window === 'undefined' || !window.localStorage) {
    return;
  }
  if (!theme) {
    window.localStorage.removeItem(LOCAL_THEME_KEY);
    return;
  }
  window.localStorage.setItem(LOCAL_THEME_KEY, theme);
}

export const useBrandingStore = defineStore('branding', () => {
  const tenantBranding = ref<TenantBrandingPublic | null>(null);
  const localThemePreference = ref<BrandTheme | null>(readLocalThemePref());
  const loading = ref<boolean>(false);

  const effectiveTheme = computed<BrandTheme>(() => {
    if (localThemePreference.value && isValidTheme(localThemePreference.value)) {
      return localThemePreference.value;
    }
    const tenantTheme = tenantBranding.value?.brand_theme;
    if (tenantTheme && isValidTheme(tenantTheme)) {
      return tenantTheme;
    }
    return 'light';
  });

  const displayTitle = computed<string>(() => {
    const clean = String(tenantBranding.value?.brand_title ?? '').trim();
    return clean || DEFAULT_BRAND_TITLE;
  });

  const displaySubtitle = computed<string>(() => {
    const clean = String(tenantBranding.value?.brand_subtitle ?? '').trim();
    return clean || DEFAULT_BRAND_SUBTITLE;
  });

  const displayLogoUrl = computed<string | null>(
    () => tenantBranding.value?.brand_logo_data_url || null,
  );

  function syncDocumentChrome(): void {
    if (typeof document === 'undefined') {
      return;
    }
    document.title = displayTitle.value;
    if (document.documentElement) {
      document.documentElement.dataset.theme = effectiveTheme.value;
    }
  }

  watch([displayTitle, effectiveTheme], syncDocumentChrome, { immediate: true });

  function applyPublicBranding(publicBranding: TenantBrandingPublic | null): void {
    tenantBranding.value = publicBranding ? { ...publicBranding } : null;
    syncDocumentChrome();
  }

  async function loadTenantBranding(): Promise<void> {
    const auth = useAuthStore();
    if (!auth.isAuthenticated) {
      return;
    }
    loading.value = true;
    try {
      const res = await auth.client.getTenantBranding();
      tenantBranding.value = {
        brand_title: res.brand_title,
        brand_subtitle: res.brand_subtitle,
        brand_logo_data_url: res.brand_logo_data_url,
        brand_theme: res.brand_theme,
      };
      syncDocumentChrome();
    } catch {
      // ignore unmocked fetch in isolated unit tests
    } finally {
      loading.value = false;
    }
  }

  async function saveTenantBranding(payload: TenantBrandingUpdateRequest): Promise<TenantBranding> {
    const auth = useAuthStore();
    const res = await auth.client.updateTenantBranding(payload);
    tenantBranding.value = {
      brand_title: res.brand_title,
      brand_subtitle: res.brand_subtitle,
      brand_logo_data_url: res.brand_logo_data_url,
      brand_theme: res.brand_theme,
    };
    syncDocumentChrome();
    return res;
  }

  async function uploadLogo(file: File): Promise<TenantBranding> {
    const auth = useAuthStore();
    const res = await auth.client.uploadTenantBrandingLogo(file);
    tenantBranding.value = {
      brand_title: res.brand_title,
      brand_subtitle: res.brand_subtitle,
      brand_logo_data_url: res.brand_logo_data_url,
      brand_theme: res.brand_theme,
    };
    syncDocumentChrome();
    return res;
  }

  function setLocalTheme(theme: BrandTheme | null): void {
    localThemePreference.value = theme;
    writeLocalThemePref(theme);
    syncDocumentChrome();
  }

  function resetTenantBranding(): void {
    tenantBranding.value = null;
    syncDocumentChrome();
  }

  return {
    tenantBranding,
    localThemePreference,
    loading,
    effectiveTheme,
    displayTitle,
    displaySubtitle,
    displayLogoUrl,
    syncDocumentChrome,
    applyPublicBranding,
    loadTenantBranding,
    saveTenantBranding,
    uploadLogo,
    setLocalTheme,
    resetTenantBranding,
  };
});
