import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const pushMock = vi.fn().mockResolvedValue(undefined);

vi.mock('vue-router', async () => {
  const actual = await vi.importActual<typeof import('vue-router')>('vue-router');
  return {
    ...actual,
    useRouter: () => ({
      push: pushMock,
    }),
  };
});

import LoginView from '../src/views/LoginView.vue';

function jsonResponse(status: number, payload: unknown): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('W13.3 LoginView demo quick-login', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    setActivePinia(createPinia());
    pushMock.mockClear();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('hides quick-login section when demo_login_enabled is false and keeps manual form', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse(200, { demo_login_enabled: false, tenant_id: '', accounts: [] }),
    );

    const wrap = mount(LoginView);
    await flushPromises();

    expect(fetchMock).toHaveBeenCalledWith('/api/v1/auth/login-options', expect.any(Object));
    expect(wrap.find('[data-testid="demo-login-section"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="demo-login-op1"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="login-submit-btn"]').exists()).toBe(true);
    expect(wrap.html().toLowerCase()).not.toContain('demopassword');
  });

  it('renders 4 demo cards (2 USER + 1 ADMIN) when enabled and posts strictly {username} without password', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        jsonResponse(200, {
          demo_login_enabled: true,
          tenant_id: 'tenant_a',
          // W13.4 两角色：后端固定 op1=USER, apr1=USER, admin1=ADMIN, aud1=USER
          accounts: [
            { username: 'op1', role: 'USER', label: '普通用户 · 任务执行' },
            { username: 'apr1', role: 'USER', label: '普通用户 · 他人复核' },
            { username: 'admin1', role: 'ADMIN', label: '管理员 · 全局管控' },
            { username: 'aud1', role: 'USER', label: '普通用户 · 台账核验' },
          ],
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse(200, {
          access_token: 'jwt_demo_op1',
          token_type: 'bearer',
          expires_at_iso: '2026-11-30T00:00:00Z',
          user: {
            user_id: 'usr_demo_op1',
            username: 'op1',
            tenant_id: 'tenant_a',
            role: 'USER',
            display_name: '普通用户 · 任务执行',
            active: true,
          },
        }),
      );

    const wrap = mount(LoginView);
    await flushPromises();

    expect(wrap.find('[data-testid="demo-login-op1"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="demo-login-apr1"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="demo-login-admin1"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="demo-login-aud1"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="demo-login-section"]').html()).not.toContain('password');
    expect(wrap.find('[data-testid="demo-login-section"]').text()).toContain('管理员 · 全局管控');
    expect(wrap.find('[data-testid="demo-login-section"]').text()).not.toContain('AUDITOR');
    expect(wrap.find('[data-testid="demo-login-section"]').text()).not.toContain('OPERATOR');

    await wrap.find('[data-testid="demo-login-op1"]').trigger('click');
    await flushPromises();

    const [, loginInit] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/auth/demo-login');
    expect(loginInit.body).toBe(JSON.stringify({ username: 'op1' }));
    expect(String(loginInit.body)).not.toContain('password');

    const stored = window.sessionStorage.getItem('weboperon.auth.session');
    expect(stored).toContain('jwt_demo_op1');
    expect(pushMock).toHaveBeenCalledWith('/');
  });

  it('displays error and writes no token when demo-login returns 404 or 401', async () => {
    for (const errCase of [
      { status: 404, detail: '演示快捷登录未启用' },
      { status: 401, detail: '演示账号未就绪或密码不匹配' },
    ]) {
      window.sessionStorage.clear();
      setActivePinia(createPinia());
      vi.restoreAllMocks();
      vi.spyOn(globalThis, 'fetch')
        .mockResolvedValueOnce(
          jsonResponse(200, {
            demo_login_enabled: true,
            tenant_id: 'tenant_a',
            accounts: [{ username: 'op1', role: 'USER', label: '普通用户 · 任务执行' }],
          }),
        )
        .mockResolvedValueOnce(jsonResponse(errCase.status, { detail: errCase.detail }));

      const wrap = mount(LoginView);
      await flushPromises();
      await wrap.find('[data-testid="demo-login-op1"]').trigger('click');
      await flushPromises();

      expect(wrap.find('[data-testid="login-error-box"]').text()).toContain(errCase.detail);
      expect(window.sessionStorage.getItem('weboperon.auth.session')).toBeNull();
      expect(pushMock).not.toHaveBeenCalled();
    }
  });

  it('never leaks password field in demo-login DOM or request payload across roles', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        jsonResponse(200, {
          demo_login_enabled: true,
          tenant_id: 'tenant_a',
          accounts: [
            { username: 'admin1', role: 'ADMIN', label: '管理员 · 全局管控' },
          ],
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse(200, {
          access_token: 'jwt_demo_admin1',
          token_type: 'bearer',
          expires_at_iso: '2026-11-30T00:00:00Z',
          user: {
            user_id: 'usr_demo_admin1',
            username: 'admin1',
            tenant_id: 'tenant_a',
            role: 'ADMIN',
            display_name: '管理员 · 全局管控',
            active: true,
          },
        }),
      );

    const wrap = mount(LoginView);
    await flushPromises();
    const demoSectionText = wrap.find('[data-testid="demo-login-section"]').text().toLowerCase();
    expect(demoSectionText).not.toContain('password');

    await wrap.find('[data-testid="demo-login-admin1"]').trigger('click');
    await flushPromises();
    const [, init] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(JSON.parse(String(init.body))).toEqual({ username: 'admin1' });
  });
});
