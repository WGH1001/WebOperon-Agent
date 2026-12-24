import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import LiveCanvasPanel from '../src/components/LiveCanvasPanel.vue';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type { TaskSummary } from '../src/types/api';
import LoginView from '../src/views/LoginView.vue';

const BANNED_TERM_RE =
  /驾驶舱|剧本|红队|封板|内置靶场|靶场|确定性|自愈|轨迹蒸馏|蒸馏|凭证|白名单|审计链|人工放行|\bL3\b/;

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeTask(overrides: Partial<TaskSummary> = {}): TaskSummary {
  return {
    task_id: 'tk_w29_8',
    tenant_id: 'tenant_a',
    initiator_id: 'u_w29_8',
    initiator_role: 'USER',
    profile_id: 'builtin_range',
    credential_id: null,
    tier: 'balanced',
    instruction: '实时指标聚合测试',
    status: 'RUNNING',
    circuit_break_reason: '',
    steps_used: 0,
    vision_calls_used: 0,
    total_tokens: 0,
    total_cost_rmb: '0.0000',
    receipt_summary: {},
    error_message: '',
    security_reason: '',
    pending_approval_id: null,
    clarification_questions: [],
    created_at_iso: '2026-12-08T06:00:00Z',
    updated_at_iso: '2026-12-08T06:00:00Z',
    ...overrides,
  };
}

describe('W29.8 · LiveCanvasPanel 实时指标聚合防抖去重与 LoginView 企业空间折叠', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    window.localStorage.clear();
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('LiveCanvasPanel 非终态按 task_id 过滤、event_id 去重、防 NaN 聚合步数/看图/Token，终态切换为权威值', async () => {
    const auth = useAuthStore();
    auth.token = 'jwt_w29_8';
    auth.user = {
      user_id: 'u_w29_8',
      username: 'op1',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '操作员',
      active: true,
    };

    const cockpit = useCockpitStore();
    cockpit.activeTaskId = 'tk_w29_8';
    cockpit.activeTask = makeTask();
    cockpit.sseEvents = [
      {
        event_id: 1,
        event: 'step_trace',
        task_id: 'tk_w29_8',
        timestamp_iso: '2026-12-08T06:00:01Z',
        payload: {
          step_index: 1,
          used_vision: true,
          prompt_tokens: 120,
          vision_tokens: 280,
          completion_tokens: 50,
          model_source: 'BYOK',
          tenant_cost_rmb: '0.0040',
        },
      },
      // 断线补播重复 event_id=1：绝不可重复累加 Token 与看图次数
      {
        event_id: 1,
        event: 'step_trace',
        task_id: 'tk_w29_8',
        timestamp_iso: '2026-12-08T06:00:01Z',
        payload: {
          step_index: 1,
          used_vision: true,
          prompt_tokens: 120,
          vision_tokens: 280,
          completion_tokens: 50,
        },
      },
      {
        event_id: 2,
        event: 'step_trace',
        task_id: 'tk_w29_8',
        timestamp_iso: '2026-12-08T06:00:03Z',
        payload: {
          step_index: 2,
          used_vision: false,
          total_tokens: 300,
        },
      },
      // 缺 token 字段（如 W28 桩事件）与异常字符串：绝不可出现 NaN
      {
        event_id: 3,
        event: 'step_trace',
        task_id: 'tk_w29_8',
        timestamp_iso: '2026-12-08T06:00:05Z',
        payload: {
          step_index: 3,
          prompt_tokens: 'invalid',
        },
      },
      // 其他任务事件：必须过滤隔离
      {
        event_id: 4,
        event: 'step_trace',
        task_id: 'tk_other_task',
        timestamp_iso: '2026-12-08T06:00:06Z',
        payload: {
          step_index: 99,
          used_vision: true,
          total_tokens: 99999,
        },
      },
    ];

    const wrap = mount(LiveCanvasPanel);
    await flushPromises();

    expect(wrap.get('[data-testid="live-task-steps"]').text()).toBe('已执行 3 步');
    expect(wrap.get('[data-testid="live-task-vision"]').text()).toBe('看图 1 次');
    expect(wrap.get('[data-testid="live-task-tokens"]').text()).toBe('Token 750');
    expect(wrap.text()).not.toContain('NaN');
    expect(wrap.text()).not.toMatch(BANNED_TERM_RE);

    // 切换终态后直接展示后端落库权威值
    cockpit.activeTask = makeTask({
      status: 'COMPLETED',
      steps_used: 5,
      vision_calls_used: 2,
      total_tokens: 2100,
      model_source: 'BYOK',
      tenant_cost_rmb: '0.0120',
      tenant_cost_status: 'MEASURED',
    });
    await flushPromises();

    expect(wrap.get('[data-testid="live-task-steps"]').text()).toBe('已执行 5 步');
    expect(wrap.get('[data-testid="live-task-vision"]').text()).toBe('看图 2 次');
    expect(wrap.get('[data-testid="live-task-tokens"]').text()).toBe('Token 2,100');
    expect(wrap.get('[data-testid="live-task-cost"]').text()).toBe('自备估算 ¥0.0120');
    expect(wrap.text()).not.toMatch(BANNED_TERM_RE);

    wrap.unmount();
  });

  it('LoginView 默认折叠企业空间标识、支持切换 tenant_b、空值自愈为 tenant_a 且零禁用词与硬编码亮色', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.startsWith('/api/v1/auth/login-options')) {
        const tenantParam = url.includes('tenant_id=')
          ? decodeURIComponent(url.split('tenant_id=')[1].split('&')[0])
          : 'tenant_a';
        return jsonResponse({
          demo_login_enabled: true,
          tenant_id: tenantParam,
          accounts: [
            { username: 'op1', role: 'USER', label: '普通用户 · 任务执行' },
            { username: 'admin1', role: 'ADMIN', label: '管理员 · 全局管控' },
          ],
          captcha_required: false,
          agreement_required: false,
        });
      }
      if (url === '/api/v1/auth/login') {
        const body = JSON.parse(String((init as RequestInit)?.body ?? '{}')) as {
          tenant_id?: string;
          username?: string;
        };
        return jsonResponse({
          access_token: `jwt_${body.tenant_id ?? 'none'}`,
          token_type: 'bearer',
          expires_at_iso: '2099-01-01T00:00:00Z',
          user: {
            user_id: 'u_login_test',
            username: body.username ?? 'op1',
            tenant_id: body.tenant_id ?? 'tenant_a',
            role: 'USER',
            display_name: '操作员',
            active: true,
          },
        });
      }
      return jsonResponse({ detail: `unexpected ${url}` }, 404);
    });

    await router.push('/login');
    await router.isReady();
    const wrap = mount(LoginView, { global: { plugins: [router] } });
    await flushPromises();

    // 1) 首屏默认折叠（v-if 不渲染在 DOM 中），按钮在登录按钮下方、快捷登录区上方
    expect(wrap.find('[data-testid="login-tenant-input"]').exists()).toBe(false);
    const toggleBtn = wrap.get('[data-testid="toggle-tenant-field-btn"]');
    expect(toggleBtn.text()).toBe('切换企业空间（当前：tenant_a）');
    const htmlStr = wrap.html();
    const submitIdx = htmlStr.indexOf('data-testid="login-submit-btn"');
    const toggleIdx = htmlStr.indexOf('data-testid="toggle-tenant-field-btn"');
    const demoIdx = htmlStr.indexOf('data-testid="demo-login-section"');
    expect(submitIdx).toBeGreaterThan(-1);
    expect(toggleIdx).toBeGreaterThan(submitIdx);
    expect(demoIdx).toBeGreaterThan(toggleIdx);

    // 2) 直接提交默认透传 tenant_a
    await wrap.get('[data-testid="login-password-input"]').setValue('Pass_12345!');
    await wrap.get('form').trigger('submit.prevent');
    await flushPromises();
    const firstLoginCall = fetchMock.mock.calls.filter(([u]) => u === '/api/v1/auth/login').at(-1);
    expect(JSON.parse(String((firstLoginCall?.[1] as RequestInit)?.body ?? '{}'))).toMatchObject({
      tenant_id: 'tenant_a',
      username: 'admin1',
    });

    // 3) 展开输入 tenant_b，失焦触发 loadLoginOptions('tenant_b') 并提交透传 tenant_b
    await toggleBtn.trigger('click');
    await flushPromises();
    const tenantInput = wrap.get('[data-testid="login-tenant-input"]');
    expect(wrap.text()).toContain('企业空间标识');
    expect(wrap.get('label[for="tenant-input"]').attributes('title')).toBe('tenant_id');
    await tenantInput.setValue('tenant_b');
    await tenantInput.trigger('blur');
    await flushPromises();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/auth/login-options?tenant_id=tenant_b',
      expect.any(Object),
    );
    await wrap.get('form').trigger('submit.prevent');
    await flushPromises();
    const secondLoginCall = fetchMock.mock.calls.filter(([u]) => u === '/api/v1/auth/login').at(-1);
    expect(JSON.parse(String((secondLoginCall?.[1] as RequestInit)?.body ?? '{}'))).toMatchObject({
      tenant_id: 'tenant_b',
    });

    // 4) 清空输入框后收起、失焦或直接提交均自动复位为 'tenant_a'，杜绝发空串 422
    await tenantInput.setValue('   ');
    await toggleBtn.trigger('click');
    await flushPromises();
    expect(wrap.find('[data-testid="login-tenant-input"]').exists()).toBe(false);
    expect(wrap.get('[data-testid="toggle-tenant-field-btn"]').text()).toBe(
      '切换企业空间（当前：tenant_a）',
    );

    await wrap.get('[data-testid="toggle-tenant-field-btn"]').trigger('click');
    await flushPromises();
    const tenantInputReopened = wrap.get('[data-testid="login-tenant-input"]');
    expect((tenantInputReopened.element as HTMLInputElement).value).toBe('tenant_a');
    await tenantInputReopened.setValue('');
    await wrap.get('form').trigger('submit.prevent');
    await flushPromises();
    const thirdLoginCall = fetchMock.mock.calls.filter(([u]) => u === '/api/v1/auth/login').at(-1);
    expect(JSON.parse(String((thirdLoginCall?.[1] as RequestInit)?.body ?? '{}'))).toMatchObject({
      tenant_id: 'tenant_a',
    });

    // 5) 禁用词与亮色硬编码检查
    expect(wrap.text()).not.toMatch(BANNED_TERM_RE);
    const loginSource = readFileSync(resolve(process.cwd(), 'src/views/LoginView.vue'), 'utf8');
    expect(loginSource).not.toContain('#eff6ff');
    expect(loginSource).not.toContain('#f8fafc');

    wrap.unmount();
  });
});
