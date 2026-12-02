<script setup lang="ts">
import { ref } from 'vue';
import { useCockpitStore } from '../stores/cockpit';
import type { SSEEventItem } from '../types/api';
import {
  formatActionName,
  formatApprovalStage,
  formatCircuitReason,
  formatDecision,
  formatErrorSource,
  formatExecutionStatus,
  formatLocalDateTime,
  formatSSEEventKind,
  formatTaskStatus,
} from '../utils/formatters';

const cockpit = useCockpitStore();
const expanded = ref(false);

function formatEventSummary(item: SSEEventItem): string {
  const p = (item.payload || {}) as Record<string, any>;
  if (item.event === 'step_trace') {
    const rawAction = typeof p.action === 'string' && p.action ? p.action : (typeof p.decision === 'string' ? p.decision : 'step');
    const action = formatActionName(rawAction);
    const target = p.target_id !== undefined && p.target_id !== null ? ` #${String(p.target_id)}` : '';
    const rawStatus = typeof p.execution_status === 'string' && p.execution_status ? p.execution_status : '';
    const statusText = rawStatus ? ` [${formatExecutionStatus(rawStatus)}]` : '';
    const detail = typeof p.note === 'string' && p.note
      ? p.note
      : (typeof p.thought === 'string' ? p.thought : '');
    const cost = typeof p.cost_rmb === 'string' ? ` | 步费 ¥${p.cost_rmb}` : '';
    return `${action}${target}${statusText}${detail ? ` · ${detail}` : ''}${cost}`;
  }
  if (item.event === 'heal_feedback') {
    const round = p.round_no ?? p.heal_round ?? '?';
    const rawSrc = typeof p.error_source === 'string' && p.error_source ? p.error_source : '';
    const src = rawSrc ? `[${formatErrorSource(rawSrc)}] ` : '';
    const msg = String(p.message ?? p.error ?? '');
    return `出错重试（第 ${String(round)} 轮）：${src}${msg}`;
  }
  if (item.event === 'security_alert') {
    return `安全告警：${String(p.reason ?? '')} ${String(p.detail ?? '')}`.trim();
  }
  if (item.event === 'circuit_broken') {
    const reasonText = formatCircuitReason(typeof p.reason === 'string' ? p.reason : '');
    const msg = typeof p.error_message === 'string' && p.error_message ? ` · ${p.error_message}` : '';
    return `保护性中止：${reasonText}${msg}`;
  }
  if (item.event === 'l3_approval_required') {
    const label = typeof p.target_label === 'string' && p.target_label ? `「${p.target_label}」` : '';
    const url = typeof p.page_url === 'string' && p.page_url ? ` @ ${p.page_url}` : '';
    return `待提交前人工确认 ${label}（${String(p.approval_id ?? '')}）${url}`.trim();
  }
  if (item.event === 'l3_approval_progressed') {
    const stageText = formatApprovalStage(String(p.approval_stage ?? p.status ?? ''));
    return `提交前人工确认（${String(p.approval_id ?? '')}）阶段：${stageText}`;
  }
  if (item.event === 'l3_approval_resolved') {
    const decText = formatDecision(String(p.decision ?? ''));
    return `提交前人工确认（${String(p.approval_id ?? '')}）已处理：${decText}${p.approver_id ? `（确认人 ${String(p.approver_id)}）` : ''}`;
  }
  if (item.event === 'plan_ready') {
    const steps = p.step_count !== undefined && p.step_count !== null ? `${String(p.step_count)} 步` : '';
    const obj = typeof p.objective_summary === 'string' && p.objective_summary ? ` · ${p.objective_summary}` : '';
    return `步骤规划完成${steps ? `（${steps}）` : ''}${obj}`;
  }
  if (item.event === 'task_status') {
    const st = formatTaskStatus(String(p.status ?? ''));
    const extra = typeof p.error_message === 'string' && p.error_message
      ? ` · ${p.error_message}`
      : (typeof p.reason === 'string' && p.reason ? ` · ${p.reason}` : '');
    return `任务状态：${st}${extra}`;
  }
  if (item.event === 'task_completed') {
    const rcpt = (p.receipt_summary && typeof p.receipt_summary === 'object') ? p.receipt_summary : {};
    const summaryText = rcpt.receipt_no ? `回执号 ${String(rcpt.receipt_no)}` : (rcpt.summary ? String(rcpt.summary) : '已完成');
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
    return `等待补充信息：${qs || String(p.reason ?? '')}`;
  }
  return JSON.stringify(p);
}
</script>

<template>
  <section class="panel-card timeline-pane" data-testid="execution-timeline">
    <div class="timeline-head">
      <h3 class="timeline-title">实时执行进度（{{ cockpit.sseEvents.length }}）</h3>
      <div class="timeline-head-right">
        <span class="timeline-sub" title="实时推送由 SSE EventSource + 60s 票据断线自适应续传">
          实时推送 · 断线自动续传
        </span>
        <button
          type="button"
          class="btn btn-xs"
          data-testid="timeline-expand-btn"
          @click="expanded = !expanded"
        >
          {{ expanded ? '收起高度' : '展开更多' }}
        </button>
      </div>
    </div>

    <div v-if="cockpit.sseEvents.length === 0" class="timeline-empty">
      暂无实时执行记录
    </div>

    <div v-else class="timeline-list" :class="{ 'timeline-list-expanded': expanded }">
      <div
        v-for="evt in [...cockpit.sseEvents].reverse()"
        :key="`${evt.event_id}-${evt.event}`"
        class="timeline-row"
        :data-testid="`sse-event-${evt.event}`"
      >
        <div class="timeline-row-top">
          <span class="mono evt-id">#{{ evt.event_id }}</span>
          <span class="badge badge-violet" :title="evt.event">{{ formatSSEEventKind(evt.event) }}</span>
          <span class="mono evt-time" :title="evt.timestamp_iso">{{ formatLocalDateTime(evt.timestamp_iso) }}</span>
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
  flex-wrap: wrap;
  gap: 8px;
}

.timeline-head-right {
  display: flex;
  align-items: center;
  gap: 8px;
}

.btn-xs {
  padding: 2px 8px;
  font-size: 11px;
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
  max-height: 360px;
  overflow-y: auto;
}

.timeline-list-expanded {
  max-height: 680px;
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
