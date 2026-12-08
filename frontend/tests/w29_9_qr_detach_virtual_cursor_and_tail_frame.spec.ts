import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import LiveCanvasPanel from '../src/components/LiveCanvasPanel.vue';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import * as analyticsApi from '../src/api/analytics';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type { TaskSummary } from '../src/types/api';
import * as qrDecode from '../src/utils/qrDecode';

function seedAuth(role: 'USER' | 'ADMIN' = 'USER', userId = 'u_w29_9') {
  const auth = useAuthStore();
  auth.token = 'jwt_w29_9';
  auth.user = {
    user_id: userId,
    username: 'op1',
    tenant_id: 'tenant_a',
    role,
    display_name: '操作员',
    active: true,
  };
  return auth;
}

function makeTask(overrides: Partial<TaskSummary> = {}): TaskSummary {
  return {
    task_id: 'tk_w29_9',
    tenant_id: 'tenant_a',
    initiator_id: 'u_w29_9',
    initiator_role: 'USER',
    profile_id: '__free_browse__',
    credential_id: null,
    tier: 'balanced',
    instruction: '测试二维码免附件、虚拟光标与末帧回显',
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
    created_at_iso: '2026-12-08T08:00:00Z',
    updated_at_iso: '2026-12-08T08:00:00Z',
    ...overrides,
  };
}

class FakeEventSource {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSED = 2;
  static instances: FakeEventSource[] = [];

  url: string;
  readyState = FakeEventSource.OPEN;
  onopen: ((evt: Event) => void) | null = null;
  onerror: ((evt: Event) => void) | null = null;
  listeners: Record<string, Array<(evt: Event) => void>> = {};

  constructor(url: string) {
    this.url = url;
    FakeEventSource.instances.push(this);
  }

  addEventListener(name: string, fn: (evt: Event) => void): void {
    if (!this.listeners[name]) {
      this.listeners[name] = [];
    }
    this.listeners[name].push(fn);
  }

  emit(name: string, dataObj: Record<string, unknown>, id = '1'): void {
    const evt = {
      lastEventId: id,
      data: JSON.stringify(dataObj),
    } as MessageEvent<string>;
    for (const fn of this.listeners[name] ?? []) {
      fn(evt);
    }
  }

  close(): void {
    this.readyState = FakeEventSource.CLOSED;
  }
}

class FakeWebSocket {
  static OPEN = 1;
  static CLOSED = 3;

  readyState = FakeWebSocket.OPEN;
  onopen: (() => void) | null = null;
  onmessage: ((evt: MessageEvent<string>) => void) | null = null;
  onclose: ((evt: CloseEvent) => void) | null = null;
  onerror: ((evt: Event) => void) | null = null;

  constructor(_url: string) {
    queueMicrotask(() => this.onopen?.());
  }

  send(_data: string): void {}

  close(): void {
    this.readyState = FakeWebSocket.CLOSED;
  }
}

describe('W29.9 · 二维码免附件开关、虚拟鼠标光晕与终态末帧回显', () => {
  const origEventSource = globalThis.EventSource;
  const origWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    window.sessionStorage.clear();
    window.localStorage.clear();
    setActivePinia(createPinia());
    vi.restoreAllMocks();
    FakeEventSource.instances = [];
    (globalThis as Record<string, unknown>).EventSource = FakeEventSource;
    (globalThis as Record<string, unknown>).WebSocket = FakeWebSocket;
  });

  afterEach(() => {
    (globalThis as Record<string, unknown>).EventSource = origEventSource;
    (globalThis as Record<string, unknown>).WebSocket = origWebSocket;
    vi.restoreAllMocks();
  });

  it('TaskSubmitPanel 识别二维码后默认移出业务附件并保留原文件名，支持一键重挂与移出', async () => {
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
    vi.spyOn(qrDecode, 'decodeQrUrlFromImageFile').mockImplementation(async (f: File) =>
      f.name === 'entry_qr.png' ? 'https://survey.example.com/q1' : null,
    );

    const wrapper = mount(TaskSubmitPanel);
    await flushPromises();

    const input = wrapper.get('[data-testid="attachment-input"]');
    const qrImg = new File([new Uint8Array([137, 80, 78, 71])], 'entry_qr.png', { type: 'image/png' });
    const pdfDoc = new File([new Uint8Array([37, 80, 68, 70])], 'budget.pdf', { type: 'application/pdf' });

    Object.defineProperty(input.element, 'files', {
      value: [qrImg, pdfDoc],
      configurable: true,
    });
    await input.trigger('change');
    await flushPromises();

    expect((wrapper.get('[data-testid="start-url-input"]').element as HTMLInputElement).value).toBe(
      'https://survey.example.com/q1',
    );
    const banner = wrapper.get('[data-testid="qr-autofill-banner"]');
    expect(banner.text()).toContain('entry_qr.png');
    expect(cockpit.taskSubmitFiles.map((f) => f.name)).toEqual(['budget.pdf']);

    const toggleBtn = wrapper.get('[data-testid="qr-toggle-attachment-btn"]');
    expect(toggleBtn.text()).toContain('同时作为业务附件上传');
    await toggleBtn.trigger('click');
    await flushPromises();
    expect(cockpit.taskSubmitFiles.map((f) => f.name)).toEqual(['budget.pdf', 'entry_qr.png']);
    expect(wrapper.get('[data-testid="qr-toggle-attachment-btn"]').text()).toContain('移出业务附件');

    await wrapper.get('[data-testid="qr-toggle-attachment-btn"]').trigger('click');
    await flushPromises();
    expect(cockpit.taskSubmitFiles.map((f) => f.name)).toEqual(['budget.pdf']);
    expect(wrapper.get('[data-testid="qr-toggle-attachment-btn"]').text()).toContain('同时作为业务附件上传');
  });

  it('LiveCanvasPanel 在执行中展示 .stage-running 与虚拟鼠标气泡（兼容 w28 高亮），并中文化核验网址与标题', async () => {
    const auth = seedAuth('USER');
    const cockpit = useCockpitStore();

    vi.spyOn(auth.client, 'getTask').mockResolvedValue(makeTask({ task_id: 'tk_cursor', status: 'RUNNING' }));
    vi.spyOn(auth.client, 'issueStreamTicket').mockResolvedValue({
      ticket: 't_cursor',
      channel: 'sse',
      expires_in_sec: 60,
      expires_at_iso: '2026-12-08T09:00:00Z',
    });

    await cockpit.selectTask('tk_cursor');
    await flushPromises();

    cockpit.latestFrame = {
      type: 'live_frame',
      task_id: 'tk_cursor',
      view_mode: 'clean',
      url: 'https://survey.example.com/q1',
      dom_hash: 'h1',
      width: 1000,
      height: 500,
      image_base64: 'AAA',
      image_mime: 'image/webp',
      masked_regions_count: 0,
      timestamp_iso: '2026-12-08T08:01:00Z',
    };
    FakeEventSource.instances[0].emit('llm_thinking', { stage: 'deciding', channel: 'text', step_no: 1 }, 'ev_t');

    const wrapper = mount(LiveCanvasPanel);
    await flushPromises();
    expect(wrapper.get('[data-testid="live-canvas-stage"]').classes()).toContain('stage-running');
    expect(wrapper.find('[data-testid="live-thinking-badge"]').exists()).toBe(true);

    FakeEventSource.instances[0].emit(
      'step_trace',
      {
        task_id: 'tk_cursor',
        step_index: 1,
        action: 'click',
        execution_status: 'SUCCESS',
        target_bbox: { x: 100, y: 50, width: 200, height: 100 },
        viewport_width: 1000,
        viewport_height: 500,
      },
      'ev_1',
    );
    await flushPromises();

    expect(wrapper.find('[data-testid="live-action-highlight"]').exists()).toBe(true);
    const cursorEl = wrapper.get('[data-testid="live-virtual-cursor"]');
    expect((cursorEl.element as HTMLElement).style.left).toMatch(/^20(\.0+)?%$/);
    expect((cursorEl.element as HTMLElement).style.top).toMatch(/^20(\.0+)?%$/);
    expect(wrapper.get('[data-testid="live-cursor-bubble"]').text()).toBe('点击元素');

    FakeEventSource.instances[0].emit(
      'step_trace',
      {
        task_id: 'tk_cursor',
        step_index: 2,
        action: 'fill',
        execution_status: 'SUCCESS',
        target_bbox: { x: 500, y: 150, width: 200, height: 100 },
        viewport_width: 1000,
        viewport_height: 500,
      },
      'ev_2',
    );
    await flushPromises();
    expect((cursorEl.element as HTMLElement).style.left).toMatch(/^60(\.0+)?%$/);
    expect((cursorEl.element as HTMLElement).style.top).toMatch(/^40(\.0+)?%$/);
    expect(wrapper.get('[data-testid="live-cursor-bubble"]').text()).toBe('填写字段');

    cockpit.viewMode = 'axtree';
    await flushPromises();
    expect(wrapper.find('[data-testid="live-virtual-cursor"]').exists()).toBe(false);

    cockpit.viewMode = 'clean';
    cockpit.activeTask = makeTask({
      task_id: 'tk_cursor',
      status: 'COMPLETED',
      receipt_summary: {
        receipt_no: 'RC-9',
        summary: '已完成填报',
        verified_url: 'https://survey.example.com/done',
        verified_title: '问卷提交回执',
      },
    });
    await flushPromises();
    const htmlText = wrapper.text();
    expect(htmlText).toContain('核验网址');
    expect(htmlText).toContain('页面标题');
    expect(htmlText).toContain('https://survey.example.com/done');
    expect(htmlText).toContain('问卷提交回执');
  });

  it('终态任务选中自动拉取末帧脱敏留存画面，切任务与卸载严格 revokeObjectURL，404/无帧平滑回落文字提示', async () => {
    const auth = seedAuth('USER');
    const cockpit = useCockpitStore();

    const revokeSpy = vi.fn();
    if (!URL.revokeObjectURL) {
      Object.defineProperty(URL, 'revokeObjectURL', { value: revokeSpy, writable: true, configurable: true });
    } else {
      vi.spyOn(URL, 'revokeObjectURL').mockImplementation(revokeSpy);
    }

    vi.spyOn(auth.client, 'getTask').mockImplementation(async (id: string) =>
      makeTask({ task_id: id, status: 'COMPLETED' }),
    );
    vi.spyOn(auth.client, 'getTaskAuditBundle').mockImplementation(async (id: string) => ({
      task_id: id,
      chain_verification: { valid: true },
      entries:
        id === 'tk_has_frame'
          ? [
              {
                seq: 1,
                event_id: 'e1',
                task_id: id,
                step_index: 1,
                actor_role: 'AGENT',
                actor_id: 'planner',
                event_kind: 'FRAME_CAPTURED',
                frame_id: 'frm_first_1',
                target_url: 'https://survey.example.com/step1',
                payload_json: '{}',
                prev_hash: '',
                entry_hash: 'h1',
                created_at: '2026-12-08T08:01:00Z',
              },
              {
                seq: 2,
                event_id: 'e2',
                task_id: id,
                step_index: 2,
                actor_role: 'AGENT',
                actor_id: 'planner',
                event_kind: 'FRAME_CAPTURED',
                frame_id: 'frm_tail_9',
                target_url: 'https://survey.example.com/done',
                payload_json: '{}',
                prev_hash: 'h1',
                entry_hash: 'h2',
                created_at: '2026-12-08T08:02:00Z',
              },
            ]
          : [
              {
                seq: 1,
                event_id: 'e3',
                task_id: id,
                step_index: 1,
                actor_role: 'AGENT',
                actor_id: 'planner',
                event_kind: 'FRAME_CAPTURED',
                frame_id: 'frm_404',
                target_url: 'https://survey.example.com/missing',
                payload_json: '{}',
                prev_hash: '',
                entry_hash: 'h3',
                created_at: '2026-12-08T08:03:00Z',
              },
            ],
    }));

    const fetchFrameSpy = vi
      .spyOn(analyticsApi, 'fetchAuditFrameBlobUrl')
      .mockImplementation(async (_tid: string, fid: string) => {
        if (fid === 'frm_tail_9') return 'blob:http://localhost/tail-frame-9';
        throw new Error('加载脱敏画面失败 (404)');
      });

    await cockpit.selectTask('tk_has_frame');
    await flushPromises();
    expect(fetchFrameSpy).toHaveBeenCalledWith('tk_has_frame', 'frm_tail_9');

    const wrapper = mount(LiveCanvasPanel);
    await flushPromises();
    expect(wrapper.get('img.live-img').attributes('src')).toBe('blob:http://localhost/tail-frame-9');
    expect(wrapper.get('[data-testid="tail-frame-notice"]').text()).toContain('已展示末帧脱敏留存画面');

    // 卸载组件必须回收 Blob URL
    wrapper.unmount();
    expect(revokeSpy).toHaveBeenCalledWith('blob:http://localhost/tail-frame-9');

    // 重新挂载、再次选中有帧任务，再切换至 404 无帧任务：切任务回收旧 Blob 并平滑回落文字提示
    await cockpit.selectTask('tk_has_frame');
    await flushPromises();
    const wrapper2 = mount(LiveCanvasPanel);
    await flushPromises();
    await cockpit.selectTask('tk_missing_404');
    await flushPromises();

    expect(revokeSpy).toHaveBeenCalledTimes(2);
    expect(wrapper2.find('img.live-img').exists()).toBe(false);
    expect(wrapper2.text()).toContain('任务已结束');
    wrapper2.unmount();

    // 竞态切换：异步拉取帧滞后返回时也必须立刻 revoke，防止幽灵句柄泄露
    let resolveSlowFrame!: (u: string) => void;
    let markFrameEntered!: () => void;
    const frameEntered = new Promise<void>((resolve) => {
      markFrameEntered = resolve;
    });
    fetchFrameSpy.mockImplementationOnce(
      () =>
        new Promise<string>((resolve) => {
          resolveSlowFrame = resolve;
          markFrameEntered();
        }),
    );
    const slowPromise = cockpit.selectTask('tk_has_frame');
    await frameEntered;
    await cockpit.selectTask('tk_missing_404');
    resolveSlowFrame('blob:http://localhost/stale-late-frame');
    await slowPromise;
    await flushPromises();
    expect(revokeSpy).toHaveBeenCalledWith('blob:http://localhost/stale-late-frame');
  });
});
