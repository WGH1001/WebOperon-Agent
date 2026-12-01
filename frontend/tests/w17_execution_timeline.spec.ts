import { createPinia, setActivePinia } from 'pinia';
import { mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it } from 'vitest';
import ExecutionTimeline from '../src/components/ExecutionTimeline.vue';
import { useCockpitStore } from '../src/stores/cockpit';
import type { SSEEventItem } from '../src/types/api';

function makeEvent(
  id: number,
  event: SSEEventItem['event'],
  payload: Record<string, unknown>,
): SSEEventItem {
  return {
    event_id: id,
    event,
    task_id: 'task_w17_ui',
    timestamp_iso: '2026-12-01T09:00:00.000Z',
    payload,
  };
}

describe('ExecutionTimeline W17 event summaries', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
  });

  it('renders backend SSE fields cleanly without empty question marks or raw JSON fallback', () => {
    const cockpit = useCockpitStore();
    cockpit.sseEvents = [
      makeEvent(1, 'task_status', { status: 'RUNNING' }),
      makeEvent(2, 'plan_ready', { step_count: 4, objective_summary: '登录工作台并读取体检结论' }),
      makeEvent(3, 'step_trace', {
        action: 'click',
        target_id: 7,
        execution_status: 'SUCCESS',
        note: '点击免密卡片',
        cost_rmb: '0.0012',
      }),
      makeEvent(4, 'heal_feedback', {
        round_no: 2,
        error_source: 'DECIMAL_MISMATCH',
        message: '字段校验差额已提示重填',
      }),
      makeEvent(5, 'l3_approval_required', {
        approval_id: 'apr_w17_01',
        target_label: '确认提交',
        page_url: 'http://127.0.0.1/portal',
      }),
      makeEvent(6, 'l3_approval_resolved', {
        approval_id: 'apr_w17_01',
        decision: 'APPROVE',
        approver_id: 'admin1',
      }),
      makeEvent(7, 'circuit_broken', {
        reason: 'STEP_LIMIT',
        error_message: '达到最大步数',
      }),
      makeEvent(8, 'task_completed', {
        receipt_summary: { summary: '体检报告 0 风险通过' },
        total_cost_rmb: '0.0034',
      }),
    ];

    const wrapper = mount(ExecutionTimeline);
    const txt = wrapper.text();

    expect(txt).toContain('任务状态：RUNNING');
    expect(txt).toContain('规划完成（4 步） · 登录工作台并读取体检结论');
    expect(txt).toContain('click #7 [SUCCESS] · 点击免密卡片 | 步费 ¥0.0012');
    expect(txt).toContain('自愈回灌（第 2 轮）：[DECIMAL_MISMATCH] 字段校验差额已提示重填');
    expect(txt).not.toContain('第 ? 轮');
    expect(txt).toContain('L3 待审批 「确认提交」（apr_w17_01） @ http://127.0.0.1/portal');
    expect(txt).toContain('L3 审批（apr_w17_01）已裁决：APPROVE（审批人 admin1）');
    expect(txt).toContain('触发熔断：STEP_LIMIT · 达到最大步数');
    expect(txt).toContain('任务完成：体检报告 0 风险通过 | 总费用 ¥0.0034');

    wrapper.unmount();
  });
});
