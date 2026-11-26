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

  it('strictly unlocks control only for OPERATOR in WAITING_HUMAN_TAKEOVER state', () => {
    expect(canSendTakeoverControl('OPERATOR', 'WAITING_HUMAN_TAKEOVER')).toBe(true);
    expect(canSendTakeoverControl('OPERATOR', 'PENDING_HUMAN_APPROVAL')).toBe(false);
    expect(canSendTakeoverControl('OPERATOR', 'RUNNING')).toBe(false);
    expect(canSendTakeoverControl('APPROVER', 'WAITING_HUMAN_TAKEOVER')).toBe(false);
    expect(canSendTakeoverControl('AUDITOR', 'WAITING_HUMAN_TAKEOVER')).toBe(false);
    expect(canSendTakeoverControl('SCRIPT_ADMIN', 'WAITING_HUMAN_TAKEOVER')).toBe(false);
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
    auth.token = 'jwt_op';
    auth.user = {
      user_id: 'op_1',
      username: 'op1',
      tenant_id: 'tenant_a',
      role: 'OPERATOR',
      display_name: '操作员',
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
      initiator_id: 'op_1',
      initiator_role: 'OPERATOR',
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
});
