import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  NON_RETRYABLE_WS_CLOSE_CODES,
  TaskLiveWSClient,
  WS_MAX_RECONNECT_ATTEMPTS,
  WS_RECONNECT_DELAYS_MS,
} from '../src/api/ws';
import LiveCanvasPanel from '../src/components/LiveCanvasPanel.vue';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type { RoleKind } from '../src/types/api';
import * as qrDecode from '../src/utils/qrDecode';
import router from '../src/router';
import AdminUsersView from '../src/views/AdminUsersView.vue';
import LoginView from '../src/views/LoginView.vue';

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedAuth(role: RoleKind, userId = `u_${role.toLowerCase()}`) {
  const auth = useAuthStore();
  auth.token = `jwt_${role.toLowerCase()}`;
  auth.user = {
    user_id: userId,
    username: role === 'ADMIN' ? 'admin1' : 'op1',
    tenant_id: 'tenant_a',
    role,
    display_name: role === 'ADMIN' ? '管理员' : '操作员',
    active: true,
  };
  return auth;
}

function makeFakeV1QrRgba(): { rgba: Uint8ClampedArray; width: number; height: number } {
  // Valid Version 1-L QR matrix encoding "https://a.cn/w24"
  const rows = [
    '111111100111001111111',
    '100000100101001000001',
    '101110101010001011101',
    '101110100101001011101',
    '101110100101001011101',
    '100000100111001000001',
    '111111101010101111111',
    '000000001010100000000',
    '111011111011111000100',
    '110000011100101110001',
    '101011101001110010111',
    '010100001000100010010',
    '101000110101000101000',
    '000000001111110110011',
    '111111101000111010111',
    '100000101101110110010',
    '101110101111000001001',
    '101110100011101011000',
    '101110101001100010101',
    '100000101000100010010',
    '111111101000100011011',
  ];
  const n = 21;
  const scale = 6;
  const quiet = 4;
  const side = (n + quiet * 2) * scale;
  const rgba = new Uint8ClampedArray(side * side * 4).fill(255);
  for (let r = 0; r < n; r += 1) {
    for (let c = 0; c < n; c += 1) {
      if (rows[r][c] === '1') {
        for (let dy = 0; dy < scale; dy += 1) {
          for (let dx = 0; dx < scale; dx += 1) {
            const y = (r + quiet) * scale + dy;
            const x = (c + quiet) * scale + dx;
            const idx = (y * side + x) * 4;
            rgba[idx] = 0;
            rgba[idx + 1] = 0;
            rgba[idx + 2] = 0;
          }
        }
      }
    }
  }
  return { rgba, width: side, height: side };
}

describe('W24 · 自由访问模式、WS 重连、主动接管、图片上传与二维码直填', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    window.localStorage.clear();
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('qrDecode.ts 通过 jsqr 解析真实二维码 RGBA 并拦截非 http/https 协议', () => {
    const { rgba, width, height } = makeFakeV1QrRgba();
    expect(qrDecode.decodeQrUrlFromRgba(rgba, width, height)).toBe('https://a.cn/w24');
    expect(qrDecode.extractHttpUrlFromQrText('javascript:alert(1)')).toBeNull();
    expect(qrDecode.extractHttpUrlFromQrText('file:///etc/passwd')).toBeNull();
    expect(qrDecode.extractHttpUrlFromQrText('普通文本不是链接')).toBeNull();

    const blank = new Uint8ClampedArray(64 * 64 * 4).fill(255);
    expect(qrDecode.decodeQrUrlFromRgba(blank, 64, 64)).toBeNull();
  });

  it('TaskLiveWSClient 指数退避重连、20s 心跳与非重试关闭码不重连', async () => {
    vi.useFakeTimers();

    class FakeSocket {
      url: string;
      readyState = 0;
      sent: string[] = [];
      onopen: (() => void) | null = null;
      onmessage: ((ev: MessageEvent<string>) => void) | null = null;
      onerror: (() => void) | null = null;
      onclose: ((ev: CloseEvent) => void) | null = null;
      constructor(url: string) {
        this.url = url;
      }
      send(data: string) {
        this.sent.push(data);
      }
      close() {
        this.readyState = 3;
      }
    }

    const sockets: FakeSocket[] = [];
    let ticketSeq = 0;
    const issueTicket = vi.fn(async () => {
      ticketSeq += 1;
      return {
        ticket: `tk_${ticketSeq}`,
        task_id: 'task_ws_1',
        channel: 'ws' as const,
        ttl_sec: 120,
        expires_at_iso: new Date().toISOString(),
      };
    });

    const states: string[] = [];
    const client = new TaskLiveWSClient({
      taskId: 'task_ws_1',
      issueTicket,
      onMessage: () => {},
      onStateChange: (s) => states.push(s),
      webSocketFactory: (url) => {
        const s = new FakeSocket(url);
        sockets.push(s);
        return s as unknown as WebSocket;
      },
    });

    await client.connect();
    expect(sockets).toHaveLength(1);
    sockets[0].readyState = 1;
    sockets[0].onopen?.();
    expect(states).toContain('open');

    // 20s 心跳
    vi.advanceTimersByTime(20000);
    expect(sockets[0].sent).toContain(JSON.stringify({ type: 'ping' }));

    // 异常断开 (1006) -> 按 500ms 退避并重新申请 ticket
    sockets[0].onclose?.({ code: 1006 } as CloseEvent);
    expect(issueTicket).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(WS_RECONNECT_DELAYS_MS[0]);
    await Promise.resolve();
    await Promise.resolve();
    expect(issueTicket).toHaveBeenCalledTimes(2);
    expect(sockets).toHaveLength(2);

    // 再次断开 -> 第二次按 1000ms
    sockets[1].onclose?.({ code: 1006 } as CloseEvent);
    vi.advanceTimersByTime(999);
    expect(issueTicket).toHaveBeenCalledTimes(2);
    vi.advanceTimersByTime(1);
    await Promise.resolve();
    await Promise.resolve();
    expect(issueTicket).toHaveBeenCalledTimes(3);

    // 打开后重试次数清零；遇到非重试关闭码 (如 4001 / 4403) 不应重连
    sockets[2].readyState = 1;
    sockets[2].onopen?.();
    for (const code of [4001, 4401, 4403, 4404, 4500, 4503]) {
      expect(NON_RETRYABLE_WS_CLOSE_CODES.has(code)).toBe(true);
    }
    sockets[2].onclose?.({ code: 4403 } as CloseEvent);
    vi.advanceTimersByTime(10000);
    await Promise.resolve();
    expect(issueTicket).toHaveBeenCalledTimes(3);

    // disconnect 后不再重连；且最大重试次数上限 10 次
    expect(WS_MAX_RECONNECT_ATTEMPTS).toBe(10);
    client.disconnect();
    vi.advanceTimersByTime(60000);
    expect(issueTicket).toHaveBeenCalledTimes(3);
  });

  it('TaskSubmitPanel 自由访问选项防回弹、禁用托管账号与脚本、支持图片且二维码自动填址', async () => {
    seedAuth('USER');
    const cockpit = useCockpitStore();
    cockpit.tenantPolicy = {
      tenant_id: 'tenant_a',
      name: '租户A',
      dual_review_enabled: false,
      dual_review_amount_threshold_yuan: null,
      strict_admin_approval: false,
      strict_allowlist_mode: false,
      allow_user_byok: true,
      updated_at_iso: new Date().toISOString(),
    };
    cockpit.allowlistProfiles = [
      {
        profile_id: 'builtin_range',
        name: '内网测试站点',
        track: 'automated_range',
        enabled: true,
        authorization_id: 'AUTH-1',
        valid_until: '2099-01-01T00:00:00Z',
        path_prefixes: ['/'],
        source: 'builtin',
        default_start_url: 'http://127.0.0.1:18900/portal',
        allowed_hosts: [{ pattern: '127.0.0.1', ports: [18900], schemes: ['http'] }],
      },
    ];
    cockpit.credentialOptions = [
      {
        credential_id: 'cred_1',
        display_name: '测试账号',
        allowlist_profile_id: 'builtin_range',
        status: 'active',
      },
    ];
    vi.spyOn(qrDecode, 'decodeQrUrlFromImageFile').mockResolvedValueOnce('https://qr-target.example/form');

    const wrapper = mount(TaskSubmitPanel);
    await flushPromises();

    const profSelect = wrapper.get('[data-testid="profile-select"]');
    const optValues = profSelect.findAll('option').map((o) => o.attributes('value'));
    expect(optValues).toContain('__free_browse__');

    // 选择 __free_browse__ 不被 watch 弹回
    await profSelect.setValue('__free_browse__');
    await flushPromises();
    expect((profSelect.element as HTMLSelectElement).value).toBe('__free_browse__');
    expect((wrapper.get('[data-testid="credential-select"]').element as HTMLSelectElement).disabled).toBe(true);
    expect((wrapper.get('[data-testid="script-select"]').element as HTMLSelectElement).disabled).toBe(true);
    expect(wrapper.find('[data-testid="free-browse-hint"]').exists()).toBe(true);

    // 切回 builtin_range 并上传图片触发二维码自动识别回填与切换自由访问
    await profSelect.setValue('builtin_range');
    await flushPromises();
    const createInput = wrapper.get('[data-testid="attachment-input"]');
    expect(createInput.attributes('accept')).toContain('.png');
    expect(createInput.attributes('accept')).toContain('.webp');

    const imgFile = new File([new Uint8Array([137, 80, 78, 71])], 'entry_qr.png', { type: 'image/png' });
    Object.defineProperty(createInput.element, 'files', {
      value: [imgFile],
      configurable: true,
    });
    await createInput.trigger('change');
    await flushPromises();
    expect((wrapper.get('[data-testid="start-url-input"]').element as HTMLInputElement).value).toBe(
      'https://qr-target.example/form',
    );
    expect((profSelect.element as HTMLSelectElement).value).toBe('__free_browse__');
    expect(wrapper.get('[data-testid="qr-autofill-banner"]').text()).toContain('entry_qr.png');

    // 澄清区也允许图片扩展名
    cockpit.activeTask = {
      task_id: 'task_clarify_img',
      tenant_id: 'tenant_a',
      initiator_id: 'u_user',
      initiator_role: 'USER',
      profile_id: 'builtin_range',
      credential_id: null,
      tier: 'balanced',
      instruction: '填表',
      status: 'NEEDS_CLARIFICATION',
      circuit_break_reason: 'NONE',
      steps_used: 1,
      vision_calls_used: 1,
      total_tokens: 100,
      total_cost_rmb: '0.0010',
      receipt_summary: {},
      error_message: '',
      security_reason: '',
      pending_approval_id: null,
      clarification_questions: ['请上传图片'],
      created_at_iso: new Date().toISOString(),
      updated_at_iso: new Date().toISOString(),
    };
    await flushPromises();
    expect(wrapper.get('[data-testid="clarify-attachment-input"]').attributes('accept')).toContain('.png');
  });

  it('LiveCanvasPanel 展示主动接管按钮、触发请求且支持放大扫码模态与 Esc 关闭', async () => {
    seedAuth('USER', 'u_user');
    const cockpit = useCockpitStore();
    cockpit.activeTask = {
      task_id: 'task_run_takeover',
      tenant_id: 'tenant_a',
      initiator_id: 'u_user',
      initiator_role: 'USER',
      profile_id: '__free_browse__',
      credential_id: null,
      tier: 'balanced',
      instruction: '扫码访问',
      status: 'RUNNING',
      circuit_break_reason: 'NONE',
      steps_used: 1,
      vision_calls_used: 0,
      total_tokens: 50,
      total_cost_rmb: '0.0005',
      receipt_summary: {},
      error_message: '',
      security_reason: '',
      pending_approval_id: null,
      clarification_questions: [],
      created_at_iso: new Date().toISOString(),
      updated_at_iso: new Date().toISOString(),
    };
    cockpit.latestFrame = {
      type: 'live_frame',
      task_id: 'task_run_takeover',
      view_mode: 'clean',
      url: 'https://example.com/login',
      dom_hash: '',
      width: 1280,
      height: 800,
      masked_regions_count: 0,
      image_mime: 'image/png',
      image_base64: 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+X2S8AAAAASUVORK5CYII=',
    };
    const reqSpy = vi.spyOn(cockpit, 'requestTakeover').mockResolvedValueOnce();

    const wrapper = mount(LiveCanvasPanel);
    await flushPromises();

    // 1) 运行中本人可见手动接管按钮并调用 requestTakeover
    const tkBtn = wrapper.get('[data-testid="request-takeover-btn"]');
    await tkBtn.trigger('click');
    expect(reqSpy).toHaveBeenCalledWith('task_run_takeover');

    // 2) 放大扫码模态打开与关闭
    await wrapper.get('[data-testid="zoom-scan-btn"]').trigger('click');
    expect(wrapper.find('[data-testid="scan-zoom-modal"]').exists()).toBe(true);
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    await flushPromises();
    expect(wrapper.find('[data-testid="scan-zoom-modal"]').exists()).toBe(false);

    // 3) 他人运行中任务对普通 USER 隐藏手动接管按钮
    cockpit.activeTask.initiator_id = 'other_user';
    await flushPromises();
    expect(wrapper.find('[data-testid="request-takeover-btn"]').exists()).toBe(false);
    wrapper.unmount();
  });

  it('AdminUsersView 支持切换 strict_allowlist_mode 且 LoginView 不再写死亮色背景色值', async () => {
    seedAuth('ADMIN');
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.includes('/api/v1/tenant/users')) return jsonResponse([]);
      if (url.includes('/api/v1/tenant/dictionaries')) return jsonResponse([]);
      if (url.includes('/api/v1/tenant/policy') && (!init?.method || init.method === 'GET')) {
        return jsonResponse({
          tenant_id: 'tenant_a',
          name: '租户A',
          dual_review_enabled: false,
          dual_review_amount_threshold_yuan: null,
          strict_admin_approval: false,
          strict_allowlist_mode: true,
          allow_user_byok: true,
          updated_at_iso: new Date().toISOString(),
        });
      }
      if (url.includes('/api/v1/tenant/policy') && init?.method === 'PATCH') {
        return jsonResponse({
          tenant_id: 'tenant_a',
          name: '租户A',
          dual_review_enabled: false,
          dual_review_amount_threshold_yuan: null,
          strict_admin_approval: false,
          strict_allowlist_mode: false,
          allow_user_byok: true,
          updated_at_iso: new Date().toISOString(),
        });
      }
      return jsonResponse({});
    });

    const wrapper = mount(AdminUsersView, {
      global: { plugins: [router], stubs: { TopNavShell: true } },
    });
    await flushPromises();

    expect(wrapper.find('[data-testid="strict-allowlist-policy-row"]').exists()).toBe(true);
    await wrapper.get('[data-testid="toggle-strict-allowlist-off"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('已开放自由访问模式');

    const loginSource = readFileSync(resolve(process.cwd(), 'src/views/LoginView.vue'), 'utf8');
    expect(loginSource).not.toContain('#eff6ff');
    expect(loginSource).toMatch(/\.demo-card:hover:not\(:disabled\)\s*\{[^}]*var\(--accent-soft\)/s);
    expect(loginSource).toMatch(/\.captcha-refresh-btn\s*\{[^}]*background:\s*var\(--bg-panel\)/s);
    expect(loginSource).not.toMatch(/\.captcha-refresh-btn\s*\{[^}]*#f8fafc/s);
  });

  it('LoginView 退出重进时 captchaRequired 已为 true 仍自动拉图，关闭态零多余请求', async () => {
    const auth = useAuthStore();
    auth.captchaRequired = true;

    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.includes('/api/v1/auth/login-options')) {
        return jsonResponse({
          demo_login_enabled: false,
          tenant_id: '',
          accounts: [],
          captcha_required: true,
          agreement_required: false,
        });
      }
      if (url.includes('/api/v1/auth/captcha')) {
        return jsonResponse({ captcha_id: 'cap_reentry_1', image_base64: 'Q0FQUVRDSEFfQkFTRTY0' });
      }
      return jsonResponse({});
    });

    const wrapReentry = mount(LoginView, {
      global: { plugins: [router] },
    });
    await flushPromises();

    const captchaCalls = fetchMock.mock.calls.filter(([req]) => String(req).includes('/api/v1/auth/captcha'));
    expect(captchaCalls).toHaveLength(1);
    const img = wrapReentry.find('[data-testid="captcha-image"]');
    expect(img.exists()).toBe(true);
    expect(img.attributes('src')).toContain('Q0FQUVRDSEFfQkFTRTY0');
    wrapReentry.unmount();

    // captcha_required=false 时不应多发任何 /api/v1/auth/captcha 请求
    setActivePinia(createPinia());
    fetchMock.mockClear();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.includes('/api/v1/auth/login-options')) {
        return jsonResponse({
          demo_login_enabled: false,
          tenant_id: '',
          accounts: [],
          captcha_required: false,
          agreement_required: false,
        });
      }
      return jsonResponse({});
    });
    const wrapNoCap = mount(LoginView, {
      global: { plugins: [router] },
    });
    await flushPromises();
    const zeroCalls = vi.mocked(globalThis.fetch).mock.calls.filter(([req]) =>
      String(req).includes('/api/v1/auth/captcha'),
    );
    expect(zeroCalls).toHaveLength(0);
    wrapNoCap.unmount();
  });

  it('cockpit SSE 回调拉起 ensureLiveWS 失败时捕获异常并写 streamNotice', async () => {
    const auth = seedAuth('USER');
    const cockpit = useCockpitStore();

    let latestEs: {
      listeners: Map<string, Array<(ev: Event) => void>>;
      emit: (type: string, dataObj: Record<string, unknown>) => void;
    } | null = null;
    let latestWs: { onclose: ((ev: CloseEvent) => void) | null } | null = null;

    class MockEventSource {
      static CONNECTING = 0;
      static OPEN = 1;
      static CLOSED = 2;
      readyState = 1;
      onopen: ((ev: Event) => unknown) | null = null;
      onerror: ((ev: Event) => unknown) | null = null;
      listeners = new Map<string, Array<(ev: Event) => void>>();
      nextEventId = 10;
      addEventListener(type: string, cb: (ev: Event) => void): void {
        const arr = this.listeners.get(type) ?? [];
        arr.push(cb);
        this.listeners.set(type, arr);
      }
      emit(type: string, dataObj: Record<string, unknown>): void {
        this.nextEventId += 1;
        const evt = new MessageEvent(type, { data: JSON.stringify(dataObj), lastEventId: String(this.nextEventId) });
        for (const cb of this.listeners.get(type) ?? []) cb(evt);
      }
      close(): void {
        this.readyState = 2;
      }
    }

    class MockWebSocket {
      static OPEN = 1;
      readyState = 1;
      onopen: ((ev: Event) => unknown) | null = null;
      onmessage: ((ev: MessageEvent) => unknown) | null = null;
      onerror: ((ev: Event) => unknown) | null = null;
      onclose: ((ev: CloseEvent) => unknown) | null = null;
      send(): void {}
      close(): void {
        this.readyState = 3;
      }
    }

    const origES = globalThis.EventSource;
    const origWS = globalThis.WebSocket;
    (globalThis as unknown as Record<string, unknown>).EventSource = class extends MockEventSource {
      constructor() {
        super();
        latestEs = this;
      }
    };
    (globalThis as unknown as Record<string, unknown>).WebSocket = class extends MockWebSocket {
      constructor() {
        super();
        latestWs = this;
      }
    };

    try {
      vi.spyOn(auth.client, 'getTask').mockResolvedValue({
        task_id: 'task_sse_catch',
        tenant_id: 'tenant_a',
        initiator_id: 'u_user',
        initiator_role: 'USER',
        profile_id: '__free_browse__',
        credential_id: null,
        tier: 'balanced',
        instruction: 'test',
        status: 'RUNNING',
        circuit_break_reason: 'NONE',
        steps_used: 0,
        vision_calls_used: 0,
        total_tokens: 0,
        total_cost_rmb: '0.0000',
        receipt_summary: {},
        error_message: '',
        security_reason: '',
        pending_approval_id: null,
        clarification_questions: [],
        created_at_iso: new Date().toISOString(),
        updated_at_iso: new Date().toISOString(),
      });
      vi.spyOn(auth.client, 'listPendingApprovals').mockResolvedValue([]);
      let wsTicketCalls = 0;
      vi.spyOn(auth.client, 'issueStreamTicket').mockImplementation(async (_id, streamType) => {
        if (streamType === 'sse') {
          return { ticket: 'sse_tk', stream_type: 'sse', expires_at_iso: new Date().toISOString() };
        }
        wsTicketCalls += 1;
        if (wsTicketCalls === 1) {
          return { ticket: 'ws_tk_1', stream_type: 'ws', expires_at_iso: new Date().toISOString() };
        }
        throw new Error('WS重连票据拒绝');
      });

      await cockpit.selectTask('task_sse_catch');
      latestWs?.onclose?.({ code: 4001 } as CloseEvent);
      expect(cockpit.wsState).toBe('closed');

      latestEs?.emit('task_status', { status: 'RUNNING' });
      await flushPromises();
      expect(cockpit.streamNotice).toContain('WS重连票据拒绝');

      cockpit.streamNotice = '';
      latestEs?.emit('takeover_required', {});
      await flushPromises();
      expect(cockpit.streamNotice).toContain('WS重连票据拒绝');
      cockpit.cleanupStreams();
    } finally {
      (globalThis as unknown as Record<string, unknown>).EventSource = origES;
      (globalThis as unknown as Record<string, unknown>).WebSocket = origWS;
    }
  });
});
