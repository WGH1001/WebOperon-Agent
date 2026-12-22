<script setup lang="ts">
import { computed, ref } from 'vue';
import { useCockpitStore } from '../stores/cockpit';
import type { SSEEventItem } from '../types/api';
import {
  formatActionName,
  formatApprovalStage,
  formatAuditEventKind,
  formatCircuitReason,
  formatDecision,
  formatErrorSource,
  formatExecutionStatus,
  formatFileSize,
  formatLocalDateTime,
  formatSSEEventKind,
  formatTaskStatus,
  isTerminalTaskStatus,
} from '../utils/formatters';

const cockpit = useCockpitStore();
const expanded = ref(false);

const visibleEvents = computed(() =>
  cockpit.sseEvents.filter((evt) => evt.event !== 'heartbeat' && evt.event !== 'llm_thinking'),
);

const isTerminalTask = computed(() =>
  isTerminalTaskStatus(cockpit.activeTask?.status ?? ''),
);

function formatStepCostSuffix(p: Record<string, any>): string {
  const ms = typeof p.model_source === 'string' ? p.model_source : '';
  const tCost = typeof p.tenant_cost_rmb === 'string' && p.tenant_cost_rmb.trim() ? p.tenant_cost_rmb.trim() : '';
  if (ms === 'BYOK') {
    return tCost ? ` | 步费 自备估算 ¥${tCost}` : '';
  }
  if (ms === 'MIXED') {
    const platPart = typeof p.cost_rmb === 'string' && p.cost_rmb ? `平台 ¥${p.cost_rmb}` : '';
    const byokPart = tCost ? `自备估算 ¥${tCost}` : '';
    if (platPart && byokPart) {
      return ` | 步费 ${platPart} + ${byokPart}`;
    }
    if (platPart) {
      return ` | 步费 ${platPart}`;
    }
    return byokPart ? ` | 步费 ${byokPart}` : '';
  }
  const rawCost = typeof p.cost_rmb === 'string' ? p.cost_rmb.trim() : '';
  if (!rawCost || (!ms && rawCost === '0.0000')) {
    return '';
  }
  return ` | 步费 ¥${rawCost}`;
}

function formatStepNote(rawNote: string): string {
  const trimmed = rawNote.trim();
  if (!trimmed) {
    return '';
  }
  const match = /^approver=(\S+)\s+receipt=(.*)$/.exec(trimmed);
  if (match) {
    const approverId = match[1];
    const receiptVal = match[2].trim();
    return receiptVal
      ? `人工确认放行（确认人 ${approverId} · 回执 ${receiptVal}）`
      : `人工确认放行（确认人 ${approverId}）`;
  }
  return rawNote;
}

function formatCompletedCostSuffix(p: Record<string, any>): string {
  const ms = typeof p.model_source === 'string' ? p.model_source : '';
  const tCost = typeof p.tenant_cost_rmb === 'string' && p.tenant_cost_rmb.trim() ? p.tenant_cost_rmb.trim() : '';
  const tStatus = typeof p.tenant_cost_status === 'string' ? p.tenant_cost_status : '';
  const platCost = typeof p.total_cost_rmb === 'string' && p.total_cost_rmb ? p.total_cost_rmb : '';
  if (ms === 'BYOK') {
    return tCost ? ` | 总费用 自备估算 ¥${tCost}` : ' | 总费用 自备未计量';
  }
  if (ms === 'MIXED') {
    const byokPart = tCost ? `自备估算 ¥${tCost}` : (tStatus === 'UNMETERED' || !tCost ? '自备未计量' : '');
    if (platCost && byokPart) {
      return ` | 总费用 平台 ¥${platCost} + ${byokPart}`;
    }
    if (byokPart) {
      return ` | 总费用 ${byokPart}`;
    }
  }
  return platCost ? ` | 总费用 ¥${platCost}` : '';
}

function formatEventSummary(item: SSEEventItem): string {
  const p = (item.payload || {}) as Record<string, any>;
  if (item.event === 'step_trace') {
    const rawDecision = typeof p.decision === 'string' && p.decision ? p.decision : '';
    const rawExecStatus = typeof p.execution_status === 'string' && p.execution_status ? p.execution_status : '';
    const rawAction =
      typeof p.action === 'string' && p.action
        ? p.action
        : (rawDecision || (rawExecStatus === 'COMPLETED' ? 'COMPLETE' : 'step'));
    const action = formatActionName(rawAction);
    const target = p.target_id !== undefined && p.target_id !== null ? ` #${String(p.target_id)}` : '';
    const rawStatus = typeof p.execution_status === 'string' && p.execution_status ? p.execution_status : '';
    const statusText = rawStatus ? ` [${formatExecutionStatus(rawStatus)}]` : '';
    const rawDetail = typeof p.note === 'string' && p.note
      ? p.note
      : (typeof p.thought === 'string' ? p.thought : '');
    const detail = formatStepNote(rawDetail);
    const cost = formatStepCostSuffix(p);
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
    const auditKind = typeof p.audit_event_kind === 'string' ? p.audit_event_kind : '';
    if (auditKind === 'TASK_STARTED') {
      const targetUrl = typeof p.target_url === 'string' && p.target_url ? ` · ${p.target_url}` : '';
      return `任务已启动${targetUrl}`;
    }
    if (auditKind === 'SELF_APPROVAL') {
      const decText = p.decision ? formatDecision(String(p.decision)) : '已核验';
      return `内部操作复核：${decText}`;
    }
    if (p.manual_takeover_requested === true) {
      return '已请求人工接管，当前步骤完成后暂停由人工操作';
    }
    const rawStatus = typeof p.status === 'string' ? p.status.trim() : '';
    if (!rawStatus) {
      return auditKind ? formatAuditEventKind(auditKind) : '执行状态已更新';
    }
    const st = formatTaskStatus(rawStatus);
    const extra = typeof p.error_message === 'string' && p.error_message
      ? ` · ${p.error_message}`
      : (typeof p.reason === 'string' && p.reason ? ` · ${p.reason}` : '');
    return `任务状态：${st}${extra}`;
  }
  if (item.event === 'task_completed') {
    const rcpt = (p.receipt_summary && typeof p.receipt_summary === 'object') ? p.receipt_summary : {};
    const summaryText = rcpt.receipt_no ? `回执号 ${String(rcpt.receipt_no)}` : (rcpt.summary ? String(rcpt.summary) : '已完成');
    const cost = formatCompletedCostSuffix(p);
    return `任务完成：${summaryText}${cost}`;
  }
  if (item.event === 'task_failed') {
    return `任务失败：${String(p.reason ?? '')} ${String(p.error_message ?? p.detail ?? '')}`.trim();
  }
  if (item.event === 'takeover_required') {
    const suffix = String(p.reason ?? p.page_url ?? p.target_url ?? '').trim();
    const idText = p.takeover_id ? `（${String(p.takeover_id)}）` : '';
    return `需人工接管${idText}${suffix ? `：${suffix}` : ''}`;
  }
  if (item.event === 'takeover_resumed') {
    const actor = p.actor_id ? `（确认人 ${String(p.actor_id)}）` : '';
    return `人工接管已完成，恢复自动执行${actor}`;
  }
  if (item.event === 'frame_captured') {
    const step = p.step_index !== undefined && p.step_index !== null ? `第 ${String(p.step_index)} 步 ` : '';
    const fid = p.frame_id ? ` · ${String(p.frame_id)}` : '';
    return `${step}执行画面已留存${fid}`;
  }
  if (item.event === 'clarification_required') {
    const qs = Array.isArray(p.questions) ? p.questions.join('；') : '';
    return `等待补充信息：${qs || String(p.reason ?? '')}`;
  }
  if (item.event === 'file_downloaded') {
    const fname = typeof p.filename === 'string' && p.filename ? p.filename : '未知文件';
    const sizeText = formatFileSize(typeof p.size_bytes === 'number' ? p.size_bytes : Number(p.size_bytes ?? 0));
    return `已成功捕获并保存下载文件 ${fname}（${sizeText}）`;
  }
  if (item.event === 'subtask_updated') {
    const subKey = typeof p.subtask_key === 'string' && p.subtask_key ? p.subtask_key : '';
    const stText = typeof p.status === 'string' && p.status ? formatTaskStatus(p.status) : '';
    const done = typeof p.completed_count === 'number' ? p.completed_count : null;
    const total = typeof p.total_subtasks === 'number' ? p.total_subtasks : null;
    const prog = done !== null && total !== null && total > 0 ? `（已完成 ${done}/${total}）` : '';
    const head = subKey ? `子任务 ${subKey}` : '并行子任务';
    return `${head}${stText ? ` · ${stText}` : ''}${prog}`;
  }
  if (typeof p.detail === 'string' && p.detail) {
    return p.detail;
  }
  if (typeof p.message === 'string' && p.message) {
    return p.message;
  }
  return `${formatSSEEventKind(item.event)}（已记录）`;
}
</script>

<template>
  <section class="panel-card timeline-pane" data-testid="execution-timeline">
    <div class="timeline-head">
      <h3 class="timeline-title">
        {{ isTerminalTask ? '历史执行记录' : '实时执行进度' }}（{{ visibleEvents.length }}）
      </h3>
      <div class="timeline-head-right">
        <span
          class="timeline-sub"
          :title="isTerminalTask ? '终态任务回显自不可篡改操作记录' : '实时推送由 SSE EventSource + 60s 票据断线自适应续传'"
        >
          {{ isTerminalTask ? '历史执行记录（已结束）' : '实时推送 · 断线自动续传' }}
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

    <div v-if="visibleEvents.length === 0" class="timeline-empty">
      {{ isTerminalTask ? '暂无历史执行记录' : '暂无实时执行记录' }}
    </div>

    <div v-else class="timeline-list" :class="{ 'timeline-list-expanded': expanded }">
      <div
        v-for="evt in [...visibleEvents].reverse()"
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
