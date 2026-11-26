<script setup lang="ts">
import { useCockpitStore } from '../stores/cockpit';
import type { SSEEventItem } from '../types/api';

const cockpit = useCockpitStore();

function formatEventSummary(item: SSEEventItem): string {
  const p = item.payload || {};
  if (item.event === 'step_trace') {
    const action = typeof p.action === 'string' ? p.action : 'step';
    const thought = typeof p.thought === 'string' ? p.thought : '';
    const cost = typeof p.cost_rmb === 'string' ? ` | 步费 ¥${p.cost_rmb}` : '';
    return `${action}${thought ? ` · ${thought}` : ''}${cost}`;
  }
  if (item.event === 'heal_feedback') {
    return `自愈回灌（第 ${String(p.heal_round ?? '?')} 轮）：${String(p.error ?? '')}`;
  }
  if (item.event === 'security_alert') {
    return `安全告警：${String(p.reason ?? '')} ${String(p.detail ?? '')}`;
  }
  if (item.event === 'circuit_broken') {
    return `触发熔断：${String(p.reason ?? '')}`;
  }
  if (item.event === 'l3_approval_required' || item.event === 'l3_approval_progressed') {
    return `L3 审批（${String(p.approval_id ?? '')}）阶段：${String(p.approval_stage ?? p.status ?? '')}`;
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
