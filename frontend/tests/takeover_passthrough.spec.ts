import { createPinia, setActivePinia } from 'pinia';
import { mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import LiveCanvasPanel from '../src/components/LiveCanvasPanel.vue';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import {
  HumanDragCollector,
  canSendTakeoverControl,
  scaleClientToViewport,
} from '../src/utils/takeoverInput';

const FORBIDDEN_AUTO_KEYS = [
  'offset',
  'offset_x',
  'target_x',
  'gap_x',
  'slider_offset',
  'trajectory',
  'auto_solve',
];

describe('Screen 2 · Pure passthrough human takeover (zero computation / zero interpolation)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
  });

  it('unlocks control only in WAITING_HUMAN_TAKEOVER: USER for own tasks, ADMIN for any task', () => {
    // 状态门禁：非 WAITING_HUMAN_TAKEOVER 一律 false（与角色、归属无关）
    expect(canSendTakeoverControl('USER', 'WAITING_HUMAN_TAKEOVER', 'u1', 'u1')).toBe(true);
    expect(canSendTakeoverControl('USER', 'WAITING_HUMAN_TAKEOVER', 'u1', 'u2')).toBe(false);
    expect(canSendTakeoverControl('USER', 'WAITING_HUMAN_TAKEOVER', 'u2', 'u1')).toBe(false);
    expect(canSendTakeoverControl('USER', 'PENDING_HUMAN_APPROVAL', 'u1', 'u1')).toBe(false);
    expect(canSendTakeoverControl('USER', 'RUNNING', 'u1', 'u1')).toBe(false);
    expect(canSendTakeoverControl('USER', null, 'u1', 'u1')).toBe(false);

    // ADMIN 可接管同租户全部任务，但仍受状态门禁
    expect(canSendTakeoverControl('ADMIN', 'WAITING_HUMAN_TAKEOVER', 'u1', 'u2')).toBe(true);
    expect(canSendTakeoverControl('ADMIN', 'WAITING_HUMAN_TAKEOVER', 'u1', 'u1')).toBe(true);
    expect(canSendTakeoverControl('ADMIN', 'WAITING_HUMAN_TAKEOVER')).toBe(true);
    expect(canSendTakeoverControl('ADMIN', 'PENDING_HUMAN_APPROVAL', 'u1', 'u2')).toBe(false);
    expect(canSendTakeoverControl('ADMIN', 'RUNNING')).toBe(false);

    // owner / current 任一缺省时 USER fail-closed（不因归属信息缺失而解锁人工接管画布）
    expect(canSendTakeoverControl('USER', 'WAITING_HUMAN_TAKEOVER')).toBe(false);
    expect(canSendTakeoverControl('USER', 'WAITING_HUMAN_TAKEOVER', 'u1', null)).toBe(false);
    expect(canSendTakeoverControl('USER', 'WAITING_HUMAN_TAKEOVER', null, 'u1')).toBe(false);
    expect(canSendTakeoverControl('USER', 'WAITING_HUMAN_TAKEOVER', '', 'u1')).toBe(false);

    // 未登录 / 旧四角色字符串不再放行（收敛为两角色后落入「非 USER」分支）
    expect(canSendTakeoverControl(null, 'WAITING_HUMAN_TAKEOVER', 'u1', 'u1')).toBe(false);
    expect(canSendTakeoverControl(undefined, 'WAITING_HUMAN_TAKEOVER')).toBe(false);
    expect(
      canSendTakeoverControl('OPERATOR' as unknown as 'USER', 'WAITING_HUMAN_TAKEOVER', 'u1', 'u1'),
    ).toBe(false);
    expect(canSendTakeoverControl('APPROVER' as unknown as 'USER', 'WAITING_HUMAN_TAKEOVER')).toBe(false);
    expect(canSendTakeoverControl('SCRIPT_ADMIN' as unknown as 'ADMIN', 'WAITING_HUMAN_TAKEOVER')).toBe(false);
    expect(canSendTakeoverControl('AUDITOR' as unknown as 'USER', 'WAITING_HUMAN_TAKEOVER')).toBe(false);
  });

  it('scales coordinates proportionally and collects exact human drag samples without synthetic interpolation', () => {
    const pt = scaleClientToViewport(
      350,
      250,
      { left: 100, top: 50, width: 500, height: 400 },
      { width: 1000, height: 800 },
    );
    expect(pt).toEqual({ x: 500, y: 400 });

    const collector = new HumanDragCollector();
    collector.start(100, 200, 1000);
    collector.move(145, 202, 1025);
    collector.move(210, 199, 1060);
    const points = collector.finish(255, 200, 1090);

    expect(points).toEqual([
      { x: 100, y: 200, dt_ms: 0 },
      { x: 145, y: 202, dt_ms: 25 },
      { x: 210, y: 199, dt_ms: 35 },
      { x: 255, y: 200, dt_ms: 30 },
    ]);
  });

  it('blocks pointer drag in PENDING_HUMAN_APPROVAL and forwards raw drag points in WAITING_HUMAN_TAKEOVER', async () => {
    const auth = useAuthStore();
    auth.token = 'jwt_user';
    auth.user = {
      user_id: 'user_1',
      username: 'user1',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '普通用户',
      active: true,
    };

    const cockpit = useCockpitStore();
    cockpit.latestFrame = {
      type: 'live_frame',
      task_id: 'task_takeover',
      view_mode: 'clean',
      url: 'http://127.0.0.1:18900/login',
      dom_hash: 'h_login',
      width: 1280,
      height: 800,
      masked_regions_count: 1,
      image_mime: 'image/jpeg',
      image_base64: 'AA==',
    };
    cockpit.activeTask = {
      task_id: 'task_takeover',
      tenant_id: 'tenant_a',
      // W13.4：isTakeoverUnlocked 依赖 initiator_id 与 auth.user.user_id 一致（USER 仅可接管本人任务）
      initiator_id: 'user_1',
      initiator_role: 'USER',
      profile_id: 'builtin_range',
      credential_id: 'cred_1',
      tier: 'balanced',
      instruction: '滑块验证',
      status: 'PENDING_HUMAN_APPROVAL',
      circuit_break_reason: '',
      steps_used: 4,
      vision_calls_used: 0,
      total_cost_rmb: '0.0050',
      receipt_summary: {},
      error_message: '',
      security_reason: '',
      pending_approval_id: 'apr_1',
      clarification_questions: [],
      created_at_iso: '2026-11-26T00:00:00Z',
      updated_at_iso: '2026-11-26T00:00:00Z',
    };

    const dragSpy = vi.spyOn(cockpit, 'sendTakeoverDrag').mockReturnValue(true);
    const clickSpy = vi.spyOn(cockpit, 'sendTakeoverClick').mockReturnValue(true);

    const wrapper = mount(LiveCanvasPanel);
    const surface = wrapper.find('[data-testid="live-canvas-surface"]');
    Object.defineProperty(surface.element, 'getBoundingClientRect', {
      value: () => ({ left: 0, top: 0, width: 1280, height: 800 }),
    });

    // Locked during PENDING_HUMAN_APPROVAL -> zero pointer forwarding
    expect(wrapper.find('[data-testid="complete-takeover-btn"]').exists()).toBe(false);
    await surface.trigger('pointerdown', { clientX: 100, clientY: 200 });
    await surface.trigger('pointermove', { clientX: 220, clientY: 200 });
    await surface.trigger('pointerup', { clientX: 280, clientY: 200 });
    expect(dragSpy).not.toHaveBeenCalled();
    expect(clickSpy).not.toHaveBeenCalled();

    // Unlocked during WAITING_HUMAN_TAKEOVER -> forwards exact sampled points
    cockpit.activeTask = { ...cockpit.activeTask, status: 'WAITING_HUMAN_TAKEOVER' };
    await wrapper.vm.$nextTick();
    expect(wrapper.find('[data-testid="complete-takeover-btn"]').exists()).toBe(true);

    await surface.trigger('pointerdown', { clientX: 100, clientY: 200 });
    await surface.trigger('pointermove', { clientX: 190, clientY: 201 });
    await surface.trigger('pointerup', { clientX: 280, clientY: 200 });

    expect(dragSpy).toHaveBeenCalledTimes(1);
    const forwardedPoints = dragSpy.mock.calls[0][0];
    expect(forwardedPoints.length).toBe(3);
    expect(forwardedPoints.map((p) => ({ x: p.x, y: p.y }))).toEqual([
      { x: 100, y: 200 },
      { x: 190, y: 201 },
      { x: 280, y: 200 },
    ]);
    for (const k of FORBIDDEN_AUTO_KEYS) {
      expect(Object.keys(forwardedPoints[0])).not.toContain(k);
    }
  });

  it('prefers rendered .live-img bounding rect at 75%/80%/100% browser zoom and falls back to surfaceRef', async () => {
    const auth = useAuthStore();
    auth.token = 'tok_zoom';
    auth.user = {
      user_id: 'user_1',
      username: 'op1',
      tenant_id: 'tenant_a',
      role: 'USER',
      display_name: '操作员',
      active: true,
    };

    const cockpit = useCockpitStore();
    cockpit.activeTaskId = 'task_zoom';
    cockpit.activeTask = {
      task_id: 'task_zoom',
      tenant_id: 'tenant_a',
      initiator_id: 'user_1',
      initiator_role: 'USER',
      profile_id: 'builtin_range',
      credential_id: 'cred_1',
      tier: 'balanced',
      instruction: '缩放坐标校准',
      status: 'WAITING_HUMAN_TAKEOVER',
      circuit_break_reason: '',
      steps_used: 1,
      vision_calls_used: 0,
      total_cost_rmb: '0.0010',
      receipt_summary: {},
      error_message: '',
      security_reason: '',
      pending_approval_id: null,
      clarification_questions: [],
      created_at_iso: '2026-12-07T00:00:00Z',
      updated_at_iso: '2026-12-07T00:00:00Z',
    };
    cockpit.latestFrame = {
      type: 'frame',
      task_id: 'task_zoom',
      view_mode: 'clean',
      timestamp_iso: '2026-12-07T00:00:01Z',
      url: 'https://example.local/zoom',
      dom_hash: 'h_zoom',
      width: 1280,
      height: 800,
      masked_regions_count: 0,
      image_mime: 'image/png',
      image_base64: 'iVBORw0KGgo=',
    };

    const clickSpy = vi.spyOn(cockpit, 'sendTakeoverClick').mockReturnValue(true);
    const wrapper = mount(LiveCanvasPanel);
    const stage = wrapper.get('[data-testid="live-canvas-stage"]');
    const surface = wrapper.get('[data-testid="live-canvas-surface"]');
    const img = wrapper.get('img.live-img');
    expect(stage.exists()).toBe(true);

    // Deliberately make outer surface wider/taller than the rendered <img> rect so imgRef priority is verified.
    Object.defineProperty(surface.element, 'getBoundingClientRect', {
      configurable: true,
      value: () => ({ left: 0, top: 0, width: 1600, height: 900 }),
    });

    const zoomCases = [
      {
        label: '75%',
        rect: { left: 40, top: 20, width: 960, height: 600 },
        clientX: 40 + 480,
        clientY: 20 + 300,
        expected: { x: 640, y: 400 },
      },
      {
        label: '80%',
        rect: { left: 24, top: 16, width: 1024, height: 640 },
        clientX: 24 + 256,
        clientY: 16 + 160,
        expected: { x: 320, y: 200 },
      },
      {
        label: '100%',
        rect: { left: 12, top: 8, width: 1280, height: 800 },
        clientX: 12 + 300,
        clientY: 8 + 450,
        expected: { x: 300, y: 450 },
      },
    ];

    for (const tc of zoomCases) {
      clickSpy.mockClear();
      Object.defineProperty(img.element, 'getBoundingClientRect', {
        configurable: true,
        value: () => tc.rect,
      });
      await surface.trigger('pointerdown', { clientX: tc.clientX, clientY: tc.clientY });
      await surface.trigger('pointerup', { clientX: tc.clientX, clientY: tc.clientY });
      expect(clickSpy, tc.label).toHaveBeenCalledWith(tc.expected.x, tc.expected.y);
    }

    // When img rect collapses to 0x0 (e.g. disconnected/hidden img), falls back cleanly to surfaceRef rect
    clickSpy.mockClear();
    Object.defineProperty(img.element, 'getBoundingClientRect', {
      configurable: true,
      value: () => ({ left: 0, top: 0, width: 0, height: 0 }),
    });
    await surface.trigger('pointerdown', { clientX: 800, clientY: 450 });
    await surface.trigger('pointerup', { clientX: 800, clientY: 450 });
    expect(clickSpy).toHaveBeenCalledWith(640, 400);
  });
});
