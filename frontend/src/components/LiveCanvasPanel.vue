<script setup lang="ts">
import { computed, ref } from 'vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import type { LiveViewMode } from '../types/api';
import { HumanDragCollector, scaleClientToViewport } from '../utils/takeoverInput';

const auth = useAuthStore();
const cockpit = useCockpitStore();

const surfaceRef = ref<HTMLElement | null>(null);
const dragCollector = new HumanDragCollector();
const activePointerDownPos = ref<{ x: number; y: number } | null>(null);
const takeoverTypeText = ref('');

const viewModes: Array<{ value: LiveViewMode; label: string }> = [
  { value: 'clean', label: 'Clean 实时画面' },
  { value: 'som', label: 'SoM 标注视图' },
  { value: 'axtree', label: 'AXTree 脱敏结构' },
];

const statusBadgeClass = computed(() => {
  const st = cockpit.activeTask?.status;
  if (st === 'COMPLETED') return 'badge-ok';
  if (st === 'PENDING_HUMAN_APPROVAL' || st === 'FAILED' || st === 'CIRCUIT_BROKEN') {
    return 'badge-danger';
  }
  if (st === 'WAITING_HUMAN_TAKEOVER' || st === 'NEEDS_CLARIFICATION' || st === 'NEEDS_RERUN') {
    return 'badge-warn';
  }
  return 'badge-sky';
});

const frameDataUrl = computed(() => {
  const f = cockpit.latestFrame;
  if (!f || !f.image_base64) return '';
  const mime = f.image_mime || 'image/jpeg';
  return `data:${mime};base64,${f.image_base64}`;
});

function getMappedCoords(evt: PointerEvent | WheelEvent): { x: number; y: number } {
  const el = surfaceRef.value;
  const rect = el ? el.getBoundingClientRect() : { left: 0, top: 0, width: 1280, height: 800 };
  const vpW = cockpit.latestFrame?.width || 1280;
  const vpH = cockpit.latestFrame?.height || 800;
  return scaleClientToViewport(evt.clientX, evt.clientY, rect, { width: vpW, height: vpH });
}

function handlePointerDown(evt: PointerEvent): void {
  if (!cockpit.isTakeoverUnlocked) return;
  const pt = getMappedCoords(evt);
  activePointerDownPos.value = pt;
  dragCollector.start(pt.x, pt.y, evt.timeStamp || Date.now());
}

function handlePointerMove(evt: PointerEvent): void {
  if (!cockpit.isTakeoverUnlocked || !dragCollector.isDragging) return;
  const pt = getMappedCoords(evt);
  dragCollector.move(pt.x, pt.y, evt.timeStamp || Date.now());
}

function handlePointerUp(evt: PointerEvent): void {
  if (!cockpit.isTakeoverUnlocked || !dragCollector.isDragging) return;
  const pt = getMappedCoords(evt);
  const startPt = activePointerDownPos.value;
  const rawPoints = dragCollector.finish(pt.x, pt.y, evt.timeStamp || Date.now());
  activePointerDownPos.value = null;

  const movedDist = startPt ? Math.hypot(pt.x - startPt.x, pt.y - startPt.y) : 0;
  if (rawPoints.length >= 2 && movedDist >= 4) {
    // 严格「只透传、不计算」：原样转发人类采集到的轨迹采样点
    cockpit.sendTakeoverDrag(rawPoints);
  } else {
    cockpit.sendTakeoverClick(pt.x, pt.y);
  }
}

function handlePointerCancel(): void {
  dragCollector.cancel();
  activePointerDownPos.value = null;
}

function handleWheel(evt: WheelEvent): void {
  if (!cockpit.isTakeoverUnlocked) return;
  cockpit.sendTakeoverWheel(Math.round(evt.deltaX), Math.round(evt.deltaY));
}

function handleSendText(): void {
  if (!cockpit.isTakeoverUnlocked || !takeoverTypeText.value) return;
  cockpit.sendTakeoverText(takeoverTypeText.value);
  takeoverTypeText.value = '';
}
</script>

<template>
  <section class="panel-card live-pane" data-testid="screen-live-canvas">
    <div class="live-head">
      <div>
        <h2 class="section-title">画面二 · 实时操作直播与「只透传」接管</h2>
        <div v-if="cockpit.activeTask" class="task-summary-bar">
          <span class="mono">{{ cockpit.activeTask.task_id }}</span>
          <span class="badge" :class="statusBadgeClass" data-testid="active-task-status">
            {{ cockpit.activeTask.status }}
          </span>
          <span class="mono meta-text">
            步数 {{ cockpit.activeTask.steps_used }} | 视觉 {{ cockpit.activeTask.vision_calls_used }} |
            成本 ¥{{ cockpit.activeTask.total_cost_rmb }}
          </span>
        </div>
      </div>

      <div class="view-mode-group" role="group" aria-label="三视图切换">
        <button
          v-for="m in viewModes"
          :key="m.value"
          type="button"
          class="btn"
          :class="{ 'btn-primary': cockpit.viewMode === m.value }"
          :data-testid="`view-mode-${m.value}`"
          @click="cockpit.changeViewMode(m.value)"
        >
          {{ m.label }}
        </button>
      </div>
    </div>

    <div v-if="cockpit.controlAlert" class="alert-danger" data-testid="control-alert-banner">
      {{ cockpit.controlAlert }}
    </div>
    <div v-if="cockpit.streamNotice" class="alert-warn" data-testid="stream-notice-banner">
      {{ cockpit.streamNotice }}
    </div>

    <!-- 接管状态提示条 -->
    <div
      class="takeover-banner"
      :class="cockpit.isTakeoverUnlocked ? 'takeover-active' : 'takeover-locked'"
      data-testid="takeover-gate-banner"
    >
      <template v-if="cockpit.isTakeoverUnlocked">
        <span>人工接管已解锁：请在下方画布按真人操作拖曳滑块/输入验证码（前端零计算、零插值、原样透传）</span>
        <button
          type="button"
          class="btn btn-success"
          data-testid="complete-takeover-btn"
          @click="cockpit.activeTask && cockpit.submitTakeoverComplete(cockpit.activeTask.task_id)"
        >
          我已完成接管，交回继续
        </button>
      </template>
      <template v-else>
        <span>
          画布只读观测锁定（USER 仅可接管本人发起、ADMIN 可接管全部，且任务须处于 WAITING_HUMAN_TAKEOVER 时解锁；当前身份 {{ auth.role }}）
        </span>
      </template>
    </div>

    <!-- AXTree 纯内存脱敏视图 -->
    <div v-if="cockpit.viewMode === 'axtree'" class="axtree-panel sub-panel" data-testid="axtree-viewer">
      <div class="axtree-head">
        <span>AXTree 实时脱敏快照（严格只驻内存，绝不落本地磁盘存储）</span>
        <span class="mono">{{ cockpit.latestFrame?.dom_hash || '-' }}</span>
      </div>
      <pre class="axtree-pre mono">{{ cockpit.latestAxTreeCompact || '等待后端推送 AXTree 快照...' }}</pre>
    </div>

    <!-- Clean / SoM 直播画布 -->
    <div
      v-else
      ref="surfaceRef"
      class="canvas-surface"
      :class="{ 'surface-interactive': cockpit.isTakeoverUnlocked }"
      data-testid="live-canvas-surface"
      @pointerdown="handlePointerDown"
      @pointermove="handlePointerMove"
      @pointerup="handlePointerUp"
      @pointercancel="handlePointerCancel"
      @wheel.passive="handleWheel"
    >
      <img
        v-if="frameDataUrl"
        :src="frameDataUrl"
        alt="目标网页脱敏实时画面"
        class="live-img"
        draggable="false"
      />
      <div v-else class="canvas-placeholder">
        <div v-if="cockpit.activeTask">正在等待后端推送首帧脱敏画面...</div>
        <div v-else>请在左侧选择或下发任务以启动实时直播通道</div>
      </div>

      <div v-if="cockpit.latestFrame" class="frame-watermark mono">
        <span>已由后端脱敏遮罩 {{ cockpit.latestFrame.masked_regions_count }} 处</span>
        <span>{{ cockpit.latestFrame.width }}×{{ cockpit.latestFrame.height }}</span>
        <span>{{ cockpit.latestFrame.url }}</span>
      </div>
    </div>

    <!-- 人工键入辅助（仅接管解锁时可用，后端审计 CHAIN 脱敏记录） -->
    <div v-if="cockpit.isTakeoverUnlocked" class="takeover-keyboard sub-panel" data-testid="takeover-keyboard-box">
      <input
        v-model="takeoverTypeText"
        type="text"
        class="input-control"
        placeholder="如需在目标输入框键入人工口令/验证码，请输入后点击发送透传（日志脱敏）"
        data-testid="takeover-text-input"
      />
      <button
        type="button"
        class="btn btn-primary"
        data-testid="takeover-send-text-btn"
        @click="handleSendText"
      >
        透传键入文本
      </button>
    </div>

    <div v-if="cockpit.activeTask?.receipt_summary && Object.keys(cockpit.activeTask.receipt_summary).length > 0" class="sub-panel receipt-panel" data-testid="task-receipt-panel">
      <div class="field-label">终局完成回执摘要</div>
      <div class="receipt-grid mono">
        <div v-for="(val, key) in cockpit.activeTask.receipt_summary" :key="key">
          {{ key }}: {{ val }}
        </div>
      </div>
    </div>
  </section>
</template>

<style scoped>
.live-pane {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.live-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  flex-wrap: wrap;
  gap: 8px;
}

.section-title {
  margin: 0 0 4px;
  font-size: 14px;
}

.task-summary-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.meta-text {
  color: var(--text-muted);
  font-size: 11px;
}

.view-mode-group {
  display: flex;
  gap: 6px;
}

.takeover-banner {
  padding: 8px 10px;
  border-radius: 7px;
  font-size: 12px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
}

.takeover-active {
  background: var(--accent-soft);
  border: 1px solid var(--accent-border);
  color: var(--accent-text);
}

.takeover-locked {
  background: var(--bg-panel);
  border: 1px solid var(--border-subtle);
  color: var(--text-muted);
}

.alert-danger {
  padding: 8px 10px;
  border-radius: 7px;
  background: var(--danger-soft);
  border: 1px solid var(--danger-border);
  color: var(--danger-text);
}

.alert-warn {
  padding: 8px 10px;
  border-radius: 7px;
  background: var(--warn-soft);
  border: 1px solid var(--warn-border);
  color: var(--warn-text);
}

.canvas-surface {
  position: relative;
  min-height: 320px;
  background: var(--canvas-frame-bg);
  border: 1px solid var(--border-subtle);
  border-radius: 8px;
  overflow: hidden;
  display: flex;
  align-items: center;
  justify-content: center;
  user-select: none;
}

.surface-interactive {
  border-color: var(--accent-sky);
  box-shadow: 0 0 0 2px var(--accent-border);
  cursor: crosshair;
}

.live-img {
  width: 100%;
  height: auto;
  display: block;
}

.canvas-placeholder {
  color: var(--canvas-watermark-text);
  padding: 40px 16px;
  text-align: center;
}

.frame-watermark {
  position: absolute;
  left: 8px;
  right: 8px;
  bottom: 8px;
  display: flex;
  justify-content: space-between;
  gap: 8px;
  padding: 4px 8px;
  border-radius: 5px;
  background: var(--canvas-watermark-bg);
  border: 1px solid var(--border-subtle);
  font-size: 11px;
  color: var(--canvas-watermark-text);
}

.axtree-panel {
  min-height: 320px;
}

.axtree-head {
  display: flex;
  justify-content: space-between;
  color: var(--text-muted);
  font-size: 11px;
  margin-bottom: 8px;
}

.axtree-pre {
  margin: 0;
  max-height: 360px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 11px;
  color: var(--text-secondary);
}

.takeover-keyboard {
  display: flex;
  gap: 8px;
}

.receipt-grid {
  display: flex;
  flex-direction: column;
  gap: 4px;
  color: var(--ok-emerald);
  font-size: 12px;
}
</style>
