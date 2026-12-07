import { computed, ref } from 'vue';
import { defineStore, getActivePinia } from 'pinia';
import { ApiClient } from '../api/client';
import { useBrandingStore } from './branding';
import { useNotificationStore } from './notifications';
import type {
  CaptchaResponse,
  ChangePasswordRequest,
  ChangePasswordResponse,
  LoginOptionsResponse,
  RoleKind,
  UserProfile,
} from '../types/api';

const SESSION_KEY = 'weboperon.auth.session';

let _unauthorizedHandler: (() => void) | null = null;

export function registerUnauthorizedHandler(handler: (() => void) | null): void {
  _unauthorizedHandler = handler;
}

interface PersistedSession {
  token: string;
  user: UserProfile;
}

function readSession(): PersistedSession | null {
  if (typeof window === 'undefined' || !window.sessionStorage) {
    return null;
  }
  const raw = window.sessionStorage.getItem(SESSION_KEY);
  if (!raw) {
    return null;
  }
  try {
    const parsed = JSON.parse(raw) as PersistedSession;
    if (parsed && typeof parsed.token === 'string' && parsed.user?.user_id) {
      return parsed;
    }
  } catch {
    return null;
  }
  return null;
}

function writeSession(session: PersistedSession | null): void {
  if (typeof window === 'undefined' || !window.sessionStorage) {
    return;
  }
  if (!session) {
    window.sessionStorage.removeItem(SESSION_KEY);
    return;
  }
  window.sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
}

export const useAuthStore = defineStore('auth', () => {
  const restored = readSession();
  const token = ref<string | null>(restored?.token ?? null);
  const user = ref<UserProfile | null>(restored?.user ?? null);
  const authError = ref<string>('');
  const loading = ref<boolean>(false);
  const loginOptions = ref<LoginOptionsResponse | null>(null);
  const captchaRequired = ref<boolean>(false);
  const agreementRequired = ref<boolean>(false);
  const agreementVersion = ref<string>('v1.0');

  const isAuthenticated = computed(() => Boolean(token.value && user.value));
  const role = computed<RoleKind | null>(() => user.value?.role ?? null);
  const isAdmin = computed(() => role.value === 'ADMIN');
  const isSignedInRole = computed(() => role.value === 'USER' || role.value === 'ADMIN');
  const canCreateTask = computed(() => isSignedInRole.value);
  const canTakeover = computed(() => isSignedInRole.value);
  const canCancelTask = computed(() => isSignedInRole.value);
  const canDecideApproval = computed(() => isSignedInRole.value);
  const canManageScripts = computed(() => isSignedInRole.value);
  const canManageTenant = computed(() => isAdmin.value);
  const canManageVault = computed(() => isAdmin.value);
  const canManageModelConfig = computed(() => isAdmin.value);
  const isReadOnlyRole = computed(() => !isSignedInRole.value);

  function clearSession(): void {
    token.value = null;
    user.value = null;
    writeSession(null);
    if (getActivePinia()) {
      useNotificationStore().resetNotifications();
      useBrandingStore().resetTenantBranding();
    }
    if (_unauthorizedHandler) {
      _unauthorizedHandler();
    }
  }

  const client = new ApiClient(
    () => token.value,
    () => {
      clearSession();
    },
  );

  async function login(
    tenantId: string,
    username: string,
    password: string,
    options?: {
      captcha_id?: string;
      captcha_code?: string;
      agreement_accepted?: boolean;
    },
  ): Promise<void> {
    loading.value = true;
    authError.value = '';
    try {
      const res = await client.login(tenantId.trim(), username.trim(), password, options);
      token.value = res.access_token;
      user.value = res.user;
      writeSession({ token: res.access_token, user: res.user });
    } catch (err) {
      authError.value = err instanceof Error ? err.message : '登录失败';
      throw err;
    } finally {
      loading.value = false;
    }
  }

  async function loadLoginOptions(tenantId?: string): Promise<void> {
    try {
      const res = await client.getLoginOptions(tenantId);
      loginOptions.value = res;
      captchaRequired.value = Boolean(res.captcha_required);
      agreementRequired.value = Boolean(res.agreement_required);
      agreementVersion.value = res.agreement_version || 'v1.0';
      if (getActivePinia()) {
        useBrandingStore().applyPublicBranding(res.branding ?? null);
      }
    } catch {
      loginOptions.value = null;
      captchaRequired.value = false;
      agreementRequired.value = false;
      agreementVersion.value = 'v1.0';
    }
  }

  async function fetchCaptcha(): Promise<CaptchaResponse> {
    return client.getCaptcha();
  }

  async function changePassword(payload: ChangePasswordRequest): Promise<ChangePasswordResponse> {
    return client.changePassword(payload);
  }

  async function demoLogin(username: string): Promise<void> {
    loading.value = true;
    authError.value = '';
    try {
      const res = await client.demoLogin(username.trim());
      token.value = res.access_token;
      user.value = res.user;
      writeSession({ token: res.access_token, user: res.user });
    } catch (err) {
      authError.value = err instanceof Error ? err.message : '快捷登录失败';
      throw err;
    } finally {
      loading.value = false;
    }
  }

  async function refreshProfile(): Promise<void> {
    if (!token.value) {
      return;
    }
    try {
      const me = await client.getMe();
      user.value = me;
      writeSession({ token: token.value, user: me });
    } catch {
      clearSession();
    }
  }

  function logout(): void {
    clearSession();
  }

  return {
    token,
    user,
    authError,
    loading,
    loginOptions,
    captchaRequired,
    agreementRequired,
    agreementVersion,
    isAuthenticated,
    role,
    isAdmin,
    canCreateTask,
    canTakeover,
    canCancelTask,
    canDecideApproval,
    canManageScripts,
    canManageTenant,
    canManageVault,
    canManageModelConfig,
    isReadOnlyRole,
    client,
    login,
    loadLoginOptions,
    fetchCaptcha,
    changePassword,
    demoLogin,
    refreshProfile,
    logout,
    clearSession,
  };
});
