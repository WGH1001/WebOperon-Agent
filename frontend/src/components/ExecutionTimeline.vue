<script setup lang="ts">
import { useCockpitStore } from '../stores/cockpit';
import type { SSEEventItem } from '../types/api';

const cockpit = useCockpitStore();

function formatEventSummary(item: SSEEventItem): string {
  const p = (item.payload || {}) as Record<string, any>;
  if (item.event === 'step_trace') {
    const action = typeof p.action === 'string' && p.action ? p.action : (typeof p.decision === 'string' ? p.decision : 'step');
    const target = p.target_id !== undefined && p.target_id !== null ? ` #${String(p.target_id)}` : '';
    const status = typeof p.execution_status === 'string' && p.execution_status ? ` [${p.execution_status}]` : '';
    const detail = typeof p.note === 'string' && p.note
      ? p.note
      : (typeof p.thought === 'string' ? p.thought : '');
    const cost = typeof p.cost_rmb === 'string' ? ` | 步费 ¥${p.cost_rmb}` : '';
    return `${action}${target}${status}${detail ? ` · ${detail}` : ''}${cost}`;
  }
  if (item.event === 'heal_feedback') {
    const round = p.round_no ?? p.heal_round ?? '?';
    const src = typeof p.error_source === 'string' && p.error_source ? `[${p.error_source}] ` : '';
    const msg = String(p.message ?? p.error ?? '');
    return `自愈回灌（第 ${String(round)} 轮）：${src}${msg}`;
  }
  if (item.event === 'security_alert') {
    return `安全告警：${String(p.reason ?? '')} ${String(p.detail ?? '')}`.trim();
  }
  if (item.event === 'circuit_broken') {
    const msg = typeof p.error_message === 'string' && p.error_message ? ` · ${p.error_message}` : '';
    return `触发熔断：${String(p.reason ?? '')}${msg}`;
  }
  if (item.event === 'l3_approval_required') {
    const label = typeof p.target_label === 'string' && p.target_label ? `「${p.target_label}」` : '';
    const url = typeof p.page_url === 'string' && p.page_url ? ` @ ${p.page_url}` : '';
    return `L3 待审批 ${label}（${String(p.approval_id ?? '')}）${url}`.trim();
  }
  if (item.event === 'l3_approval_progressed') {
    return `L3 审批（${String(p.approval_id ?? '')}）阶段：${String(p.approval_stage ?? p.status ?? '')}`;
  }
  if (item.event === 'l3_approval_resolved') {
    return `L3 审批（${String(p.approval_id ?? '')}）已裁决：${String(p.decision ?? '')}${p.approver_id ? `（审批人 ${String(p.approver_id)}）` : ''}`;
  }
  if (item.event === 'plan_ready') {
    const steps = p.step_count !== undefined && p.step_count !== null ? `${String(p.step_count)} 步` : '';
    const obj = typeof p.objective_summary === 'string' && p.objective_summary ? ` · ${p.objective_summary}` : '';
    return `规划完成${steps ? `（${steps}）` : ''}${obj}`;
  }
  if (item.event === 'task_status') {
    const st = String(p.status ?? '');
    const extra = typeof p.error_message === 'string' && p.error_message
      ? ` · ${p.error_message}`
      : (typeof p.reason === 'string' && p.reason ? ` · ${p.reason}` : '');
    return `任务状态：${st}${extra}`;
  }
  if (item.event === 'task_completed') {
    const rcpt = (p.receipt_summary && typeof p.receipt_summary === 'object') ? p.receipt_summary : {};
    const summaryText = rcpt.receipt_no ? `回执 ${String(rcpt.receipt_no)}` : (rcpt.summary ? String(rcpt.summary) : '已完成');
    const cost = typeof p.total_cost_rmb === 'string' ? ` | 总费用 ¥${p.total_cost_rmb}` : '';
    return `任务完成：${summaryText}${cost}`;
  }
  if (item.event === 'task_failed') {
    return `任务失败：${String(p.reason ?? '')} ${String(p.error_message ?? p.detail ?? '')}`.trim();
  }
  if (item.event === 'takeover_required') {
    return `需人工接管（${String(p.takeover_id ?? '')}）：${String(p.reason ?? p.page_url ?? '')}`;
  }
  if (item.event === 'clarification_required') {
    const qs = Array.isArray(p.questions) ? p.questions.join('；') : '';
    return `等待澄清：${qs || String(p.reason ?? '')}`;
  }
  return JSON.stringify(p);
}
</script>

<template>
  <section class="panel-card timeline-pane" data-testid="execution-timeline">
    <div class="timeline-head">
      <h3 class="timeline-title">实时 SSE 执行轨迹（{{ cockpit.sseEvents.length }}）</h3>
      <span class="mono timeline-sub">断线由 EventSource + 60s 票据自适应续传</span>
    </div>

    <div v-if="cockpit.sseEvents.length === 0" class="timeline-empty">
      暂无实时事件推送
    </div>

    <div v-else class="timeline-list">
      <div
        v-for="evt in [...cockpit.sseEvents].reverse()"
        :key="`${evt.event_id}-${evt.event}`"
        class="timeline-row"
        :data-testid="`sse-event-${evt.event}`"
      >
        <div class="timeline-row-top">
          <span class="mono evt-id">#{{ evt.event_id }}</span>
          <span class="badge badge-violet mono">{{ evt.event }}</span>
          <span class="mono evt-time">{{ evt.timestamp_iso }}</span>
        </div>
        <div class="evt-summary">{{ formatEventSummary(evt) }}</div>
      </div>
    </div>
  </section>
</template>

<style scoped>
.timeline-pane {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.timeline-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}

.timeline-title {
  margin: 0;
  font-size: 13px;
}

.timeline-sub {
  font-size: 11px;
  color: var(--text-muted);
}

.timeline-empty {
  color: var(--text-muted);
  font-size: 12px;
}

.timeline-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 240px;
  overflow-y: auto;
}

.timeline-row {
  padding: 7px 9px;
  border-radius: 6px;
  background: var(--bg-panel);
  border: 1px solid var(--border-subtle);
}

.timeline-row-top {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 3px;
}

.evt-id {
  font-size: 11px;
  color: var(--accent-sky);
}

.evt-time {
  margin-left: auto;
  font-size: 10px;
  color: var(--text-muted);
}

.evt-summary {
  font-size: 12px;
  color: var(--text-primary);
  word-break: break-word;
}
</style>
