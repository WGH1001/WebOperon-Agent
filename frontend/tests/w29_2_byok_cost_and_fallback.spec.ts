import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it } from 'vitest';
import ExecutionTimeline from '../src/components/ExecutionTimeline.vue';
import LiveCanvasPanel from '../src/components/LiveCanvasPanel.vue';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import type { TaskSummary } from '../src/types/api';

const BANNED_TERM_RE =
  /驾驶舱|剧本|红队|封板|内置靶场|靶场|确定性|自愈|轨迹蒸馏|蒸馏|凭证|白名单|审计链|人工放行|\bL3\b/;

function makeTask(overrides: Partial<TaskSummary> = {}): TaskSummary {
  return {
    task_id: 'tk_w29_2',
    tenant_id: 'tenant_a',
    initiator_id: 'u_1',
    initiator_role: 'USER',
    profile_id: 'builtin_range',
    credential_id: null,
    tier: 'balanced',
    instruction: 'BYOK 问卷测试',
    status: 'COMPLETED',
    steps_used: 2,
    vision_calls_used: 0,
    total_tokens: 1500,
    total_cost_rmb: '0.0000',
    pending_approval_id: null,
    circuit_break_reason: null,
    security_reason: null,
    error_message: null,
    receipt_summary: {},
    clarification_questions: [],
    created_at_iso: '2026-12-07T02:00:00Z',
    updated_at_iso: '2026-12-07T02:01:00Z',
    ...overrides,
  };
}

function seedAuth() {
  const auth = useAuthStore();
  auth.token = 'jwt_w29_2';
  auth.user = {
    user_id: 'u_1',
    username: 'op1',
    tenant_id: 'tenant_a',
    role: 'USER',
    display_name: '操作员',
    active: true,
  };
  return auth;
}

describe('W29.2 · LiveCanvasPanel 与 ExecutionTimeline 自备接口估算/未计量费用展示', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    window.localStorage.clear();
    setActivePinia(createPinia());
    seedAuth();
  });

  it('BYOK 有单价、BYOK 未填单价、MIXED、CATALOG 与 RUNNING 实时步流聚合展示均准确且零禁用词', async () => {
    const cockpit = useCockpitStore();

    // 1) BYOK + 已计量单价
    cockpit.activeTaskId = 'tk_byok_measured';
    cockpit.activeTask = makeTask({
      task_id: 'tk_byok_measured',
      model_source: 'BYOK',
      tenant_cost_rmb: '0.0123',
      tenant_cost_status: 'MEASURED',
    });
    cockpit.sseEvents = [
      {
        event_id: 1,
        event: 'step_trace',
        task_id: 'tk_byok_measured',
        timestamp_iso: '2026-12-07T02:00:05Z',
        payload: {
          action: 'click',
          target_id: 5,
          execution_status: 'SUCCEEDED',
          note: '勾选经常',
          model_source: 'BYOK',
          cost_rmb: '0.0000',
          tenant_cost_rmb: '0.0050',
        },
      },
      {
        event_id: 2,
        event: 'task_completed',
        task_id: 'tk_byok_measured',
        timestamp_iso: '2026-12-07T02:00:10Z',
        payload: {
          receipt_summary: { summary: '提交成功' },
          total_cost_rmb: '0.0000',
          model_source: 'BYOK',
          tenant_cost_rmb: '0.0123',
          tenant_cost_status: 'MEASURED',
        },
      },
    ];
    const canvas = mount(LiveCanvasPanel);
    const timeline = mount(ExecutionTimeline);
    await flushPromises();

    expect(canvas.get('[data-testid="live-task-cost"]').text()).toBe('自备估算 ¥0.0123');
    expect(timeline.text()).toContain('| 步费 自备估算 ¥0.0050');
    expect(timeline.text()).toContain('| 总费用 自备估算 ¥0.0123');
    expect(canvas.text()).not.toMatch(BANNED_TERM_RE);
    expect(timeline.text()).not.toMatch(BANNED_TERM_RE);

    // 2) BYOK 未填单价 -> 自备未计量
    cockpit.activeTask = makeTask({
      task_id: 'tk_byok_unmetered',
      model_source: 'BYOK',
      tenant_cost_rmb: null,
      tenant_cost_status: 'UNMETERED',
    });
    cockpit.sseEvents = [
      {
        event_id: 1,
        event: 'step_trace',
        task_id: 'tk_byok_unmetered',
        timestamp_iso: '2026-12-07T02:00:05Z',
        payload: {
          action: 'click',
          target_id: 5,
          execution_status: 'SUCCEEDED',
          model_source: 'BYOK',
          cost_rmb: '0.0000',
          tenant_cost_rmb: null,
        },
      },
      {
        event_id: 2,
        event: 'task_completed',
        task_id: 'tk_byok_unmetered',
        timestamp_iso: '2026-12-07T02:00:10Z',
        payload: {
          receipt_summary: { summary: '提交成功' },
          total_cost_rmb: '0.0000',
          model_source: 'BYOK',
          tenant_cost_rmb: null,
          tenant_cost_status: 'UNMETERED',
        },
      },
    ];
    await flushPromises();
    expect(canvas.get('[data-testid="live-task-cost"]').text()).toBe('自备未计量');
    expect(timeline.text()).not.toContain('| 步费 自备未计量');
    expect(timeline.text()).toContain('| 总费用 自备未计量');

    // 3) MIXED -> 同时显示平台费用与自备估算
    cockpit.activeTask = makeTask({
      task_id: 'tk_mixed',
      total_cost_rmb: '0.0020',
      model_source: 'MIXED',
      tenant_cost_rmb: '0.0100',
      tenant_cost_status: 'MEASURED',
    });
    cockpit.sseEvents = [
      {
        event_id: 1,
        event: 'task_completed',
        task_id: 'tk_mixed',
        timestamp_iso: '2026-12-07T02:00:10Z',
        payload: {
          receipt_summary: { summary: '混合完成' },
          total_cost_rmb: '0.0020',
          model_source: 'MIXED',
          tenant_cost_rmb: '0.0100',
          tenant_cost_status: 'MEASURED',
        },
      },
    ];
    await flushPromises();
    expect(canvas.get('[data-testid="live-task-cost"]').text()).toBe('平台 ¥0.0020 + 自备估算 ¥0.0100');
    expect(timeline.text()).toContain('| 总费用 平台 ¥0.0020 + 自备估算 ¥0.0100');

    // 4) RUNNING 尚无落表 model_source 时，实时 step_trace 带 BYOK 亦聚合展示自备估算
    cockpit.activeTask = makeTask({
      task_id: 'tk_live_byok',
      status: 'RUNNING',
      total_cost_rmb: '0.0000',
      model_source: null,
      tenant_cost_rmb: null,
      tenant_cost_status: null,
    });
    cockpit.sseEvents = [
      {
        event_id: 1,
        event: 'step_trace',
        task_id: 'tk_live_byok',
        timestamp_iso: '2026-12-07T02:00:03Z',
        payload: {
          action: 'click',
          target_id: 5,
          execution_status: 'SUCCEEDED',
          model_source: 'BYOK',
          tenant_cost_rmb: '0.0035',
        },
      },
      {
        event_id: 2,
        event: 'step_trace',
        task_id: 'tk_live_byok',
        timestamp_iso: '2026-12-07T02:00:06Z',
        payload: {
          action: 'click',
          target_id: 10,
          execution_status: 'SUCCEEDED',
          model_source: 'BYOK',
          tenant_cost_rmb: '0.0015',
        },
      },
    ];
    await flushPromises();
    expect(canvas.get('[data-testid="live-task-cost"]').text()).toBe('自备估算 ¥0.0050');

    expect(canvas.text()).not.toMatch(BANNED_TERM_RE);
    expect(timeline.text()).not.toMatch(BANNED_TERM_RE);
    canvas.unmount();
    timeline.unmount();
  });
});
