<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { useAuthStore } from '../stores/auth';
import { formatCursorActionLabel, useCockpitStore } from '../stores/cockpit';
import type { DownloadedFileItem, LiveViewMode } from '../types/api';
import {
  formatConnState,
  formatFileSize,
  formatRoleLabel,
  formatTaskStatus,
  formatTokenCount,
  isTerminalTaskStatus,
} from '../utils/formatters';
import { HumanDragCollector, scaleClientToViewport } from '../utils/takeoverInput';

const auth = useAuthStore();
const cockpit = useCockpitStore();

const surfaceRef = ref<HTMLElement | null>(null);
const imgRef = ref<HTMLImageElement | null>(null);
const cancelling = ref(false);
const dragCollector = new HumanDragCollector();
const activePointerDownPos = ref<{ x: number; y: number } | null>(null);
const takeoverTypeText = ref('');
const zoomOpen = ref(false);
const nowMs = ref(Date.now());
let thinkingTickTimer: ReturnType<typeof setInterval> | null = null;

const viewModes: Array<{ value: LiveViewMode; label: string; tip: string }> = [
  { value: 'clean', label: '纯净画面', tip: 'Clean 实时脱敏网页画面' },
  { value: 'som', label: '元素标注', tip: 'SoM 可交互控件编号视图' },
  { value: 'axtree', label: '页面结构', tip: 'AXTree 脱敏无障碍结构快照' },
];

const RECEIPT_KEY_LABELS: Record<string, string> = {
  summary: '执行结果',
  receipt_no: '回执编号',
  verified_url: '核验网址',
  verified_title: '页面标题',
  status: '状态',
  message: '说明',
  orchestration_mode: '编排模式',
  total_subtasks: '子任务总数',
  completed_count: '已完成数',
  failed_count: '未完成数',
  cancelled_count: '已取消数',
  completed_subtasks: '已完成子任务明细',
  failed_subtasks: '未完成子任务明细',
  downloaded_files: '已下载数据文件',
  download_dir: '保存目录',
};

function formatReceiptKey(key: string): string {
  return RECEIPT_KEY_LABELS[key] ?? key;
}

function formatReceiptValue(val: unknown): string {
  if (val === null || val === undefined) {
    return '—';
  }
  if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
    return String(val);
  }
  if (Array.isArray(val)) {
    if (val.length === 0) {
      return '无';
    }
    return val
      .map((item) => {
        if (item && typeof item === 'object') {
          const obj = item as Record<string, unknown>;
          const label = String(obj.title || obj.subtask_key || obj.task_id || '');
          const st = obj.status ? formatTaskStatus(String(obj.status)) : '';
          const err = obj.error_message ? `：${String(obj.error_message)}` : '';
          if (label) {
            return st ? `${label}（${st}${err}）` : `${label}${err}`;
          }
        }
        return JSON.stringify(item);
      })
      .join('；');
  }
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

const isParentDagTask = computed(() => cockpit.activeTask?.orchestration_mode === 'PARENT_DAG');

const showSubtaskTabBar = computed(
  () => Boolean(cockpit.activeDagParentId && cockpit.dagSubtasks.length > 0),
);

const dagSummaryCounts = computed(() => {
  const subs = cockpit.dagSubtasks;
  let running = 0;
  let waitingApproval = 0;
  let waitingTakeover = 0;
  let completed = 0;
  let failed = 0;
  for (const s of subs) {
    if (s.status === 'QUEUED' || s.status === 'RUNNING') {
      running += 1;
    } else if (s.status === 'PENDING_HUMAN_APPROVAL') {
      waitingApproval += 1;
    } else if (s.status === 'WAITING_HUMAN_TAKEOVER' || s.status === 'NEEDS_CLARIFICATION') {
      waitingTakeover += 1;
    } else if (s.status === 'COMPLETED') {
      completed += 1;
    } else if (isTerminalTaskStatus(s.status)) {
      failed += 1;
    }
  }
  return {
    total: subs.length,
    running,
    waitingApproval,
    waitingTakeover,
    completed,
    failed,
  };
});

function subtaskBadgeClass(status: string): string {
  if (status === 'COMPLETED') return 'badge-ok';
  if (
    status === 'PENDING_HUMAN_APPROVAL' ||
    status === 'FAILED' ||
    status === 'CIRCUIT_BROKEN' ||
    status === 'TERMINATED_SECURITY'
  ) {
    return 'badge-danger';
  }
  if (status === 'WAITING_HUMAN_TAKEOVER' || status === 'NEEDS_CLARIFICATION' || status === 'NEEDS_RERUN') {
    return 'badge-warn';
  }
  return 'badge-sky';
}

function subtaskJumpLabel(status: string): string {
  if (status === 'PENDING_HUMAN_APPROVAL') return '去处理人工确认';
  if (status === 'WAITING_HUMAN_TAKEOVER') return '去人工接管';
  if (status === 'NEEDS_CLARIFICATION') return '去补充信息';
  return '查看直播';
}

const statusBadgeClass = computed(() => {
  const st = cockpit.activeTask?.status;
  if (st === 'COMPLETED') return 'badge-ok';
  if (
    st === 'PENDING_HUMAN_APPROVAL' ||
    st === 'FAILED' ||
    st === 'CIRCUIT_BROKEN' ||
    st === 'TERMINATED_SECURITY'
  ) {
    return 'badge-danger';
  }
  if (st === 'WAITING_HUMAN_TAKEOVER' || st === 'NEEDS_CLARIFICATION' || st === 'NEEDS_RERUN') {
    return 'badge-warn';
  }
  return 'badge-sky';
});

const liveFrameDataUrl = computed(() => {
  const f = cockpit.latestFrame;
  if (!f || !f.image_base64) return '';
  const mime = f.image_mime || 'image/jpeg';
  return `data:${mime};base64,${f.image_base64}`;
});

const frameDataUrl = computed(() => liveFrameDataUrl.value || cockpit.tailFrameUrl || '');
const isShowingTailFrame = computed(() => !liveFrameDataUrl.value && Boolean(cockpit.tailFrameUrl));
const tailFrameVerifiedUrl = computed(() => {
  const raw = cockpit.activeTask?.receipt_summary?.verified_url;
  return typeof raw === 'string' && raw.trim() ? raw.trim() : '';
});
const isStageRunning = computed(
  () => cockpit.activeTask?.status === 'RUNNING' && !cockpit.isTakeoverUnlocked,
);

const isActiveTaskTerminal = computed(() =>
  isTerminalTaskStatus(cockpit.activeTask?.status),
);

const downloadError = ref('');
const downloadingKey = ref('');

const taskDownloadDir = computed(() => {
  const raw = cockpit.activeTask?.receipt_summary?.download_dir;
  return typeof raw === 'string' && raw.trim() ? raw.trim() : '';
});

const taskDownloadedFiles = computed<DownloadedFileItem[]>(() => {
  const raw = cockpit.activeTask?.receipt_summary?.downloaded_files;
  if (!Array.isArray(raw)) {
    return [];
  }
  return raw
    .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
    .map((item) => ({
      file_id: String(item.file_id || ''),
      filename: String(item.filename || ''),
      rel_path: String(item.rel_path || ''),
      size_bytes: Number(item.size_bytes ?? 0) || 0,
      sha256: String(item.sha256 || ''),
      source_url: typeof item.source_url === 'string' ? item.source_url : '',
      captured_at_iso: typeof item.captured_at_iso === 'string' ? item.captured_at_iso : '',
    }))
    .filter((item) => item.file_id && item.filename);
});

const visibleReceiptEntries = computed(() => {
  const rcpt = cockpit.activeTask?.receipt_summary;
  if (!rcpt || typeof rcpt !== 'object') {
    return [] as Array<[string, unknown]>;
  }
  return Object.entries(rcpt).filter(
    ([key]) => key !== 'downloaded_files' && key !== 'download_dir',
  );
});

function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function handleDownloadSingleFile(file: DownloadedFileItem): Promise<void> {
  const taskId = cockpit.activeTask?.task_id;
  if (!taskId || downloadingKey.value) return;
  downloadError.value = '';
  downloadingKey.value = file.file_id;
  try {
    const blob = await auth.client.fetchTaskDownloadBlob(taskId, file.file_id);
    triggerBlobDownload(blob, file.filename);
  } catch (err) {
    downloadError.value = err instanceof Error ? err.message : '文件下载失败';
  } finally {
    downloadingKey.value = '';
  }
}

async function handleDownloadAllZip(): Promise<void> {
  const taskId = cockpit.activeTask?.task_id;
  if (!taskId || downloadingKey.value || taskDownloadedFiles.value.length === 0) return;
  downloadError.value = '';
  downloadingKey.value = '__zip__';
  try {
    const blob = await auth.client.fetchTaskDownloadsZipBlob(taskId);
    triggerBlobDownload(blob, `${taskId}_downloads.zip`);
  } catch (err) {
    downloadError.value = err instanceof Error ? err.message : '打包下载失败';
  } finally {
    downloadingKey.value = '';
  }
}

function toNonNegInt(v: unknown): number {
  if (typeof v === 'boolean' || v === null || v === undefined || v === '') {
    return 0;
  }
  const n = Number(v);
  return Number.isFinite(n) ? Math.max(0, Math.trunc(n)) : 0;
}

const liveMetrics = computed(() => {
  const task = cockpit.activeTask;
  if (!task) {
    return { stepsUsed: 0, visionCallsUsed: 0, totalTokens: 0 };
  }
  const baseSteps = toNonNegInt(task.steps_used);
  const baseVision = toNonNegInt(task.vision_calls_used);
  const baseTokens = toNonNegInt(task.total_tokens);
  if (isActiveTaskTerminal.value) {
    return {
      stepsUsed: baseSteps,
      visionCallsUsed: baseVision,
      totalTokens: baseTokens,
    };
  }

  const seenEventIds = new Set<number>();
  let dedupedCount = 0;
  let maxStepIndex = 0;
  let visionStepCount = 0;
  let sumTotalTokens = 0;

  for (const evt of cockpit.sseEvents) {
    if (evt.event !== 'step_trace') continue;
    const evtTaskId = String(
      evt.task_id || (typeof evt.payload?.task_id === 'string' ? evt.payload.task_id : '') || '',
    ).trim();
    if (evtTaskId && evtTaskId !== task.task_id) continue;
    if (typeof evt.event_id === 'number' && Number.isFinite(evt.event_id) && evt.event_id > 0) {
      if (seenEventIds.has(evt.event_id)) continue;
      seenEventIds.add(evt.event_id);
    }
    dedupedCount += 1;
    const payload = evt.payload ?? {};
    const stepIdx = toNonNegInt(payload.step_index);
    if (stepIdx > maxStepIndex) {
      maxStepIndex = stepIdx;
    }
    if (payload.used_vision === true) {
      visionStepCount += 1;
    }
    const rowTotal = toNonNegInt(payload.total_tokens);
    if (rowTotal > 0) {
      sumTotalTokens += rowTotal;
    } else {
      sumTotalTokens +=
        toNonNegInt(payload.prompt_tokens) +
        toNonNegInt(payload.vision_tokens) +
        toNonNegInt(payload.completion_tokens);
    }
  }

  return {
    stepsUsed: Math.max(baseSteps, maxStepIndex, dedupedCount),
    visionCallsUsed: Math.max(baseVision, visionStepCount),
    totalTokens: Math.max(baseTokens, sumTotalTokens),
  };
});

const liveStepsUsed = computed(() => liveMetrics.value.stepsUsed);
const liveVisionCallsUsed = computed(() => liveMetrics.value.visionCallsUsed);
const liveTotalTokens = computed(() => liveMetrics.value.totalTokens);

const liveTaskCostText = computed(() => {
  const task = cockpit.activeTask;
  if (!task) return '';
  const ms = task.model_source;
  const rawTenantCost =
    typeof task.tenant_cost_rmb === 'string' && task.tenant_cost_rmb.trim()
      ? task.tenant_cost_rmb.trim()
      : '';
  if (ms === 'BYOK') {
    return rawTenantCost ? `自备估算 ¥${rawTenantCost}` : '自备未计量';
  }
  if (ms === 'MIXED') {
    const byokPart = rawTenantCost ? `自备估算 ¥${rawTenantCost}` : '自备未计量';
    return `平台 ¥${task.total_cost_rmb} + ${byokPart}`;
  }
  if (!ms) {
    // 运行中尚未落表前，如已有实时 step_trace 带出自备路由信息，提前聚合展示
    const stepTraces = cockpit.sseEvents.filter(
      (evt) => evt.event === 'step_trace' && typeof evt.payload?.model_source === 'string',
    );
    if (stepTraces.length > 0) {
      let hasByok = false;
      let hasCatalog = false;
      let unmetered = false;
      let tenantSumMicro = 0;
      for (const st of stepTraces) {
        const src = String(st.payload.model_source || '');
        if (src === 'BYOK') {
          hasByok = true;
          const tc = st.payload.tenant_cost_rmb;
          if (typeof tc === 'string' && tc.trim() && Number.isFinite(Number(tc))) {
            tenantSumMicro += Math.round(Number(tc) * 10000);
          } else {
            unmetered = true;
          }
        } else if (src === 'CATALOG') {
          hasCatalog = true;
        }
      }
      if (hasByok && !hasCatalog) {
        return unmetered ? '自备未计量' : `自备估算 ¥${(tenantSumMicro / 10000).toFixed(4)}`;
      }
      if (hasByok && hasCatalog) {
        const byokPart = unmetered
          ? '自备未计量'
          : `自备估算 ¥${(tenantSumMicro / 10000).toFixed(4)}`;
        return `平台 ¥${task.total_cost_rmb} + ${byokPart}`;
      }
    }
  }
  return `费用 ¥${task.total_cost_rmb}`;
});

const canRequestManualTakeover = computed(() => {
  const task = cockpit.activeTask;
  if (!task || task.orchestration_mode === 'PARENT_DAG' || cockpit.isTakeoverUnlocked) {
    return false;
  }
  if (task.status !== 'RUNNING' && task.status !== 'QUEUED') {
    return false;
  }
  if (auth.role === 'ADMIN') {
    return true;
  }
  return Boolean(auth.user?.user_id && task.initiator_id === auth.user.user_id);
});

const isManualTakeoverPending = computed(() =>
  Boolean(
    cockpit.activeTask?.task_id &&
      cockpit.manualTakeoverPendingTaskId === cockpit.activeTask.task_id,
  ),
);

const showThinkingBadge = computed(() => {
  const st = cockpit.activeTask?.status;
  return Boolean(cockpit.aiThinking && (st === 'RUNNING' || st === 'QUEUED'));
});

const thinkingElapsedSec = computed(() => {
  const t = cockpit.aiThinking;
  if (!t) return 0;
  return Math.max(0, Math.floor((nowMs.value - t.startedAtMs) / 1000));
});

const thinkingLabel = computed(() => {
  const stage = cockpit.aiThinking?.stage;
  const actionText =
    stage === 'decompose'
      ? '模型正在拆解并行子任务'
      : stage === 'planning'
        ? '模型正在规划步骤'
        : '模型正在分析页面';
  return `${actionText}（已等待 ${thinkingElapsedSec.value}s）`;
});

const actionHighlightStyle = computed(() => {
  const hl = cockpit.lastActionHighlight;
  if (!hl || cockpit.viewMode === 'axtree') return null;
  const vpW = hl.viewportWidth > 0 ? hl.viewportWidth : (cockpit.latestFrame?.width || 1280);
  const vpH = hl.viewportHeight > 0 ? hl.viewportHeight : (cockpit.latestFrame?.height || 800);
  if (vpW <= 0 || vpH <= 0) return null;
  const leftPct = Math.max(0, Math.min(100, (hl.x / vpW) * 100));
  const topPct = Math.max(0, Math.min(100, (hl.y / vpH) * 100));
  const widthPct = Math.max(0.5, Math.min(100 - leftPct, (hl.width / vpW) * 100));
  const heightPct = Math.max(0.5, Math.min(100 - topPct, (hl.height / vpH) * 100));
  return {
    left: `${leftPct.toFixed(2)}%`,
    top: `${topPct.toFixed(2)}%`,
    width: `${widthPct.toFixed(2)}%`,
    height: `${heightPct.toFixed(2)}%`,
  };
});

const activeCursor = computed(() => {
  if (cockpit.viewMode === 'axtree' || isShowingTailFrame.value) {
    return null;
  }
  if (cockpit.virtualCursor) {
    return cockpit.virtualCursor;
  }
  const hl = cockpit.lastActionHighlight;
  if (!hl) {
    return null;
  }
  const vpW = hl.viewportWidth > 0 ? hl.viewportWidth : (cockpit.latestFrame?.width || 1280);
  const vpH = hl.viewportHeight > 0 ? hl.viewportHeight : (cockpit.latestFrame?.height || 800);
  if (vpW <= 0 || vpH <= 0) {
    return null;
  }
  return {
    x: hl.x + hl.width / 2,
    y: hl.y + hl.height / 2,
    viewportWidth: vpW,
    viewportHeight: vpH,
    action: hl.action,
    label: formatCursorActionLabel(hl.action),
    ts: hl.ts,
  };
});

const virtualCursorStyle = computed<Record<string, string> | null>(() => {
  const cur = activeCursor.value;
  if (!cur || cur.viewportWidth <= 0 || cur.viewportHeight <= 0) {
    return null;
  }
  const leftPct = Math.max(1, Math.min(99, (cur.x / cur.viewportWidth) * 100));
  const topPct = Math.max(1, Math.min(99, (cur.y / cur.viewportHeight) * 100));
  return {
    left: `${leftPct.toFixed(2)}%`,
    top: `${topPct.toFixed(2)}%`,
  };
});

function stopThinkingTimer(): void {
  if (thinkingTickTimer !== null) {
    clearInterval(thinkingTickTimer);
    thinkingTickTimer = null;
  }
}

watch(
  () => cockpit.aiThinking,
  (next) => {
    stopThinkingTimer();
    if (next) {
      nowMs.value = Date.now();
      thinkingTickTimer = setInterval(() => {
        nowMs.value = Date.now();
      }, 1000);
    }
  },
  { immediate: true },
);

function handleWindowKeyDown(evt: KeyboardEvent): void {
  if (evt.key === 'Escape' && zoomOpen.value) {
    zoomOpen.value = false;
  }
}

onMounted(() => {
  if (typeof window !== 'undefined') {
    window.addEventListener('keydown', handleWindowKeyDown);
  }
});

onBeforeUnmount(() => {
  stopThinkingTimer();
  cockpit.revokeTailFrameUrl();
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', handleWindowKeyDown);
  }
});

function getMappedCoords(evt: PointerEvent | WheelEvent): { x: number; y: number } {
  const imgEl = imgRef.value;
  const imgRect = imgEl ? imgEl.getBoundingClientRect() : null;
  const surfaceEl = surfaceRef.value;
  const surfaceRect = surfaceEl ? surfaceEl.getBoundingClientRect() : null;
  const rect =
    imgRect && imgRect.width > 0 && imgRect.height > 0
      ? imgRect
      : (surfaceRect ?? { left: 0, top: 0, width: 1280, height: 800 });
  const vpW = cockpit.latestFrame?.width || 1280;
  const vpH = cockpit.latestFrame?.height || 800;
  return scaleClientToViewport(evt.clientX, evt.clientY, rect, { width: vpW, height: vpH });
}

async function handleLiveCancelTask(): Promise<void> {
  const task = cockpit.activeTask;
  if (!task || cancelling.value) return;
  cancelling.value = true;
  try {
    await cockpit.cancelActiveTask(task.task_id);
  } catch (err) {
    cockpit.streamNotice = err instanceof Error ? err.message : '取消任务失败';
  } finally {
    cancelling.value = false;
  }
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
        <div class="title-conn-row">
          <h2 class="section-title">实时操作画面与人工接管</h2>
          <span
            class="badge badge-sky"
            data-testid="sse-status-pill"
            :title="`实时进度推送通道 (SSE): ${cockpit.sseState}`"
          >
            进度：{{ formatConnState(cockpit.sseState) }}
          </span>
          <span
            class="badge badge-violet"
            data-testid="ws-status-pill"
            :title="`实时画面通道 (WebSocket): ${cockpit.wsState}`"
          >
            画面：{{ formatConnState(cockpit.wsState) }}
          </span>
        </div>
        <div v-if="cockpit.activeTask" class="task-summary-bar">
          <span class="mono">{{ cockpit.activeTask.task_id }}</span>
          <span
            class="badge"
            :class="statusBadgeClass"
            data-testid="active-task-status"
            :title="cockpit.activeTask.status"
          >
            {{ formatTaskStatus(cockpit.activeTask.status) }}
          </span>
          <span class="mono meta-text">
            <span data-testid="live-task-steps">已执行 {{ liveStepsUsed }} 步</span> |
            <span data-testid="live-task-vision">看图 {{ liveVisionCallsUsed }} 次</span> |
            <span data-testid="live-task-tokens">Token {{ formatTokenCount(liveTotalTokens) }}</span> |
            <span data-testid="live-task-cost">{{ liveTaskCostText }}</span>
          </span>
        </div>
      </div>

      <div class="view-mode-group" role="group" aria-label="画面模式切换">
        <button
          v-for="m in viewModes"
          :key="m.value"
          type="button"
          class="btn btn-sm"
          :class="{ 'btn-primary': cockpit.viewMode === m.value }"
          :title="m.tip"
          :data-testid="`view-mode-${m.value}`"
          @click="cockpit.changeViewMode(m.value)"
        >
          {{ m.label }}
        </button>
        <button
          type="button"
          class="btn btn-sm"
          :disabled="!frameDataUrl"
          title="放大显示当前脱敏实时画面以便手机扫码"
          data-testid="zoom-scan-btn"
          @click="zoomOpen = true"
        >
          放大扫码
        </button>
        <button
          v-if="cockpit.canOperateActiveTask && cockpit.isActiveTaskCancellable"
          type="button"
          class="btn btn-sm btn-danger"
          :disabled="cancelling"
          title="立即停止当前运行或挂起任务"
          data-testid="live-cancel-task-btn"
          @click="handleLiveCancelTask"
        >
          {{ cancelling ? '取消中...' : '取消任务' }}
        </button>
      </div>
    </div>

    <div v-if="cockpit.controlAlert" class="alert-danger" data-testid="control-alert-banner">
      {{ cockpit.controlAlert }}
    </div>
    <div v-if="cockpit.streamNotice" class="alert-warn" data-testid="stream-notice-banner">
      {{ cockpit.streamNotice }}
    </div>

    <!-- 并行子任务多页签切换条 -->
    <div v-if="showSubtaskTabBar" class="subtask-tab-bar" role="tablist" data-testid="subtask-tab-bar">
      <button
        type="button"
        class="btn btn-sm subtask-tab-btn"
        :class="{ 'btn-primary': cockpit.activeTaskId === cockpit.activeDagParentId }"
        data-testid="subtask-tab-overview"
        @click="cockpit.activeDagParentId && cockpit.selectTask(cockpit.activeDagParentId)"
      >
        <span>总览聚合</span>
        <span class="mono tab-count">{{ dagSummaryCounts.completed }}/{{ dagSummaryCounts.total }}</span>
      </button>
      <button
        v-for="sub in cockpit.dagSubtasks"
        :key="sub.task_id"
        type="button"
        class="btn btn-sm subtask-tab-btn"
        :class="{ 'btn-primary': cockpit.activeTaskId === sub.task_id }"
        :data-testid="`subtask-tab-${sub.task_id}`"
        :title="`${sub.subtask_key || sub.task_id} · ${formatTaskStatus(sub.status)}`"
        @click="cockpit.selectTask(sub.task_id)"
      >
        <span class="mono">{{ sub.subtask_key || sub.task_id }}</span>
        <span class="badge tab-status-badge" :class="subtaskBadgeClass(sub.status)">
          {{ formatTaskStatus(sub.status) }}
        </span>
      </button>
    </div>

    <!-- 接管状态提示条 -->
    <div
      class="takeover-banner"
      :class="cockpit.isTakeoverUnlocked ? 'takeover-active' : 'takeover-locked'"
      data-testid="takeover-gate-banner"
    >
      <template v-if="cockpit.isTakeoverUnlocked">
        <span>人工接管已解锁：请在下方画布按真人方式拖曳滑块或输入验证内容（前端原样透传）</span>
        <button
          type="button"
          class="btn btn-success btn-sm"
          :disabled="cockpit.takeoverCompleting"
          data-testid="complete-takeover-btn"
          @click="cockpit.activeTask && cockpit.submitTakeoverComplete(cockpit.activeTask.task_id)"
        >
          {{ cockpit.takeoverCompleting ? '正在交回执行...' : '我已完成接管，交回继续' }}
        </button>
      </template>
      <template v-else-if="isParentDagTask">
        <span>当前为并行编排父任务总览（不持有单独浏览器画面），请点击上方或下方子任务页签查看实时直播与处理人工确认/接管。</span>
      </template>
      <template v-else>
        <span :title="`任务状态：${cockpit.activeTask?.status ?? '-'} · 当前角色：${auth.role ?? '-'}`">
          画布当前只读查看（当任务等待人工接管时，发起人或系统管理员可操作接管；当前身份：{{ formatRoleLabel(auth.role) }}）
        </span>
        <button
          v-if="canRequestManualTakeover"
          type="button"
          class="btn btn-primary btn-sm"
          :disabled="cockpit.takeoverRequesting || isManualTakeoverPending"
          data-testid="request-takeover-btn"
          @click="cockpit.activeTask && cockpit.requestTakeover(cockpit.activeTask.task_id)"
        >
          {{
            cockpit.takeoverRequesting
              ? '正在切入人工接管...'
              : isManualTakeoverPending
                ? '已请求人工接管，等待当前步完成...'
                : '手动接管'
          }}
        </button>
      </template>
    </div>

    <!-- 并行子任务总览聚合卡 -->
    <div v-if="isParentDagTask" class="sub-panel dag-overview-card" data-testid="dag-overview-card">
      <div class="dag-overview-head">
        <span class="dag-overview-title">多标签页并行子任务总览</span>
        <div class="dag-overview-stats mono">
          <span>总计 {{ dagSummaryCounts.total }}</span>
          <span>执行中 {{ dagSummaryCounts.running }}</span>
          <span>待确认 {{ dagSummaryCounts.waitingApproval }}</span>
          <span>待接管/补充 {{ dagSummaryCounts.waitingTakeover }}</span>
          <span>已完成 {{ dagSummaryCounts.completed }}</span>
          <span>未完成 {{ dagSummaryCounts.failed }}</span>
        </div>
      </div>

      <div v-if="cockpit.dagSubtasks.length === 0" class="dag-empty">
        正在拆解并派发并行子任务...
      </div>

      <div v-else class="dag-subtask-list">
        <div
          v-for="sub in cockpit.dagSubtasks"
          :key="sub.task_id"
          class="dag-subtask-row"
          :data-testid="`dag-subtask-row-${sub.task_id}`"
        >
          <div class="dag-subtask-main">
            <div class="dag-subtask-top">
              <span class="mono dag-sub-key">{{ sub.subtask_key || sub.task_id }}</span>
              <span class="badge" :class="subtaskBadgeClass(sub.status)">
                {{ formatTaskStatus(sub.status) }}
              </span>
              <span class="dag-sub-deps mono">
                {{
                  sub.depends_on && sub.depends_on.length > 0
                    ? `前置依赖：${sub.depends_on.join(', ')}`
                    : '独立并行'
                }}
              </span>
            </div>
            <div class="dag-sub-inst">{{ sub.instruction }}</div>
            <div class="dag-sub-meta mono">
              <span>{{ sub.task_id }}</span>
              <span>已执行 {{ sub.steps_used }} 步</span>
              <span>Token {{ formatTokenCount(sub.total_tokens ?? 0) }}</span>
              <span>费用 ¥{{ sub.total_cost_rmb }}</span>
              <span v-if="sub.error_message" class="dag-sub-err">{{ sub.error_message }}</span>
            </div>
          </div>
          <button
            type="button"
            class="btn btn-sm"
            :class="
              sub.status === 'PENDING_HUMAN_APPROVAL' ||
              sub.status === 'WAITING_HUMAN_TAKEOVER' ||
              sub.status === 'NEEDS_CLARIFICATION'
                ? 'btn-primary'
                : ''
            "
            :data-testid="`subtask-jump-btn-${sub.task_id}`"
            @click="cockpit.selectTask(sub.task_id)"
          >
            {{ subtaskJumpLabel(sub.status) }}
          </button>
        </div>
      </div>
    </div>

    <!-- 页面结构纯内存脱敏视图 -->
    <div v-else-if="cockpit.viewMode === 'axtree'" class="axtree-panel sub-panel" data-testid="axtree-viewer">
      <div class="axtree-head">
        <span title="AXTree 实时脱敏快照，仅驻内存、不落本地存储">页面无障碍结构快照（仅驻内存，不写入本地缓存）</span>
        <span class="mono">{{ cockpit.latestFrame?.dom_hash || '-' }}</span>
      </div>
      <pre class="axtree-pre mono">{{ cockpit.latestAxTreeCompact || '等待后端推送页面结构快照...' }}</pre>
    </div>

    <!-- 直播画布 -->
    <div
      v-else
      class="canvas-stage"
      :class="{ 'stage-interactive': cockpit.isTakeoverUnlocked, 'stage-running': isStageRunning }"
      data-testid="live-canvas-stage"
    >
      <div
        ref="surfaceRef"
        class="canvas-surface"
        :class="{
          'surface-interactive': cockpit.isTakeoverUnlocked,
          'surface-has-frame': Boolean(frameDataUrl),
        }"
        data-testid="live-canvas-surface"
        @pointerdown="handlePointerDown"
        @pointermove="handlePointerMove"
        @pointerup="handlePointerUp"
        @pointercancel="handlePointerCancel"
        @wheel.passive="handleWheel"
      >
        <img
          v-if="frameDataUrl"
          ref="imgRef"
          :src="frameDataUrl"
          alt="目标网页脱敏实时画面"
          class="live-img"
          draggable="false"
        />
        <div v-else class="canvas-placeholder">
          <template v-if="cockpit.activeTask && isActiveTaskTerminal">
            <div class="terminal-title">
              任务已结束（{{ formatTaskStatus(cockpit.activeTask.status) }}），实时画面通道已自动关闭
            </div>
            <div v-if="cockpit.activeTask.error_message" class="terminal-sub">
              说明：{{ cockpit.activeTask.error_message }}
            </div>
            <div class="terminal-sub">
              如需查看脱敏留存截图，请前往顶部「安全与记录」页检索回放。
            </div>
          </template>
          <div v-else-if="cockpit.activeTask">正在等待后端推送首帧脱敏画面...</div>
          <div v-else>请在左侧选择或下发任务以启动实时画面查看</div>
        </div>

        <div
          v-if="showThinkingBadge"
          class="thinking-badge"
          data-testid="live-thinking-badge"
          aria-live="polite"
        >
          <span class="thinking-dot" aria-hidden="true"></span>
          <span>{{ thinkingLabel }}</span>
        </div>

        <div
          v-if="actionHighlightStyle"
          class="action-highlight-box"
          :style="actionHighlightStyle"
          data-testid="live-action-highlight"
          aria-hidden="true"
        ></div>

        <div
          v-if="virtualCursorStyle"
          class="virtual-cursor"
          data-testid="live-virtual-cursor"
          :style="virtualCursorStyle"
          aria-hidden="true"
        >
          <span :key="activeCursor?.ts" class="cursor-ripple"></span>
          <span class="cursor-dot"></span>
          <span class="cursor-bubble" data-testid="live-cursor-bubble">{{ activeCursor?.label }}</span>
        </div>

        <div v-if="cockpit.latestFrame" class="frame-watermark mono">
          <span>已脱敏遮罩 {{ cockpit.latestFrame.masked_regions_count }} 处</span>
          <span>{{ cockpit.latestFrame.width }}×{{ cockpit.latestFrame.height }}</span>
          <span>{{ cockpit.latestFrame.url }}</span>
        </div>
        <div v-else-if="isShowingTailFrame" class="frame-watermark mono" data-testid="tail-frame-notice">
          <span>{{ cockpit.tailFrameNotice || '已展示末帧脱敏留存画面' }}</span>
          <span v-if="tailFrameVerifiedUrl">{{ tailFrameVerifiedUrl }}</span>
        </div>
      </div>
    </div>

    <!-- 人工键入辅助 -->
    <div v-if="cockpit.isTakeoverUnlocked" class="takeover-keyboard sub-panel" data-testid="takeover-keyboard-box">
      <input
        v-model="takeoverTypeText"
        type="text"
        class="input-control"
        placeholder="如需在目标输入框键入验证码或口令，请输入后点击发送"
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

    <div
      v-if="taskDownloadedFiles.length > 0 || taskDownloadDir"
      class="sub-panel downloads-panel"
      data-testid="task-downloads-panel"
    >
      <div class="downloads-head">
        <div>
          <div class="field-label">已下载数据文件（{{ taskDownloadedFiles.length }}）</div>
          <div v-if="taskDownloadDir" class="downloads-dir mono" data-testid="task-download-dir">
            保存目录：{{ taskDownloadDir }}
          </div>
        </div>
        <button
          v-if="taskDownloadedFiles.length > 0"
          type="button"
          class="btn btn-sm btn-primary"
          :disabled="downloadingKey !== ''"
          data-testid="download-all-zip-btn"
          @click="handleDownloadAllZip"
        >
          {{ downloadingKey === '__zip__' ? '打包中…' : '一键打包下载（ZIP）' }}
        </button>
      </div>
      <div v-if="downloadError" class="error-box" data-testid="task-download-error">{{ downloadError }}</div>
      <ul v-if="taskDownloadedFiles.length > 0" class="downloads-list">
        <li
          v-for="file in taskDownloadedFiles"
          :key="file.file_id"
          class="download-row"
          :data-testid="`downloaded-file-row-${file.file_id}`"
        >
          <div class="download-file-meta">
            <span class="download-filename mono" :title="file.rel_path || file.filename">{{ file.filename }}</span>
            <span class="download-size mono">{{ formatFileSize(file.size_bytes) }}</span>
          </div>
          <button
            type="button"
            class="btn btn-sm"
            :disabled="downloadingKey !== ''"
            :data-testid="`download-file-btn-${file.file_id}`"
            @click="handleDownloadSingleFile(file)"
          >
            {{ downloadingKey === file.file_id ? '下载中…' : '下载' }}
          </button>
        </li>
      </ul>
      <div v-else class="downloads-empty">等待捕获导出文件…</div>
    </div>

    <div v-if="visibleReceiptEntries.length > 0" class="sub-panel receipt-panel" data-testid="task-receipt-panel">
      <div class="field-label">任务完成结果摘要</div>
      <div class="receipt-grid mono">
        <div v-for="[key, val] in visibleReceiptEntries" :key="key" :title="String(key)">
          {{ formatReceiptKey(String(key)) }}: {{ formatReceiptValue(val) }}
        </div>
      </div>
    </div>

    <div
      v-if="zoomOpen && frameDataUrl"
      class="zoom-modal-backdrop"
      data-testid="scan-zoom-modal"
      @click.self="zoomOpen = false"
    >
      <div class="zoom-modal-card">
        <div class="zoom-modal-head">
          <span>实时画面放大视图（便于手机扫码或核对页面细节）</span>
          <button
            type="button"
            class="btn btn-sm"
            data-testid="close-zoom-modal-btn"
            @click="zoomOpen = false"
          >
            关闭
          </button>
        </div>
        <div class="zoom-modal-body">
          <img :src="frameDataUrl" alt="放大实时画面" class="zoom-modal-img" />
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

.downloads-panel {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.downloads-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.downloads-dir {
  font-size: 11px;
  color: var(--text-muted);
  word-break: break-all;
}

.downloads-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.download-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 8px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--bg-panel);
}

.download-file-meta {
  display: flex;
  align-items: baseline;
  gap: 8px;
  min-width: 0;
  flex: 1;
}

.download-filename {
  font-size: 12px;
  font-weight: 500;
  color: var(--text-primary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.download-size {
  font-size: 11px;
  color: var(--text-muted);
  flex-shrink: 0;
}

.downloads-empty {
  font-size: 12px;
  color: var(--text-muted);
}

.live-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  flex-wrap: wrap;
  gap: 8px;
}

.title-conn-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 4px;
}

.section-title {
  margin: 0;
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

.canvas-stage {
  position: relative;
  min-height: 290px;
  background: var(--canvas-frame-bg);
  border: 1px solid var(--border-subtle);
  border-radius: 8px;
  overflow: hidden;
  display: flex;
  align-items: center;
  justify-content: center;
}

.stage-interactive {
  border-color: var(--accent-sky);
  box-shadow: 0 0 0 2px var(--accent-border);
}

.stage-running {
  border-color: var(--accent-sky);
  animation: stageRunningBreath 2.2s ease-in-out infinite;
}

@keyframes stageRunningBreath {
  0%,
  100% {
    box-shadow: 0 0 0 1px var(--accent-border);
  }
  50% {
    box-shadow: 0 0 0 3px var(--accent-border);
  }
}

.canvas-surface {
  position: relative;
  width: 100%;
  min-height: 290px;
  border: 0;
  padding: 0;
  margin: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  user-select: none;
}

.canvas-surface.surface-has-frame {
  width: fit-content;
  max-width: 100%;
  min-height: 0;
}

.surface-interactive {
  cursor: crosshair;
}

.live-img {
  display: block;
  max-width: 100%;
  max-height: clamp(320px, 54vh, 560px);
  width: auto;
  height: auto;
}

.canvas-placeholder {
  color: var(--canvas-watermark-text);
  padding: 36px 16px;
  text-align: center;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.terminal-title {
  font-weight: 600;
  font-size: 13px;
}

.terminal-sub {
  font-size: 12px;
  opacity: 0.85;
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

.thinking-badge {
  position: absolute;
  top: 10px;
  right: 10px;
  z-index: 4;
  pointer-events: none;
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 5px 10px;
  border-radius: 999px;
  background: rgba(15, 23, 42, 0.84);
  border: 1px solid rgba(56, 189, 248, 0.45);
  color: #e0f2fe;
  font-size: 12px;
  font-weight: 500;
  backdrop-filter: blur(4px);
}

.thinking-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: #38bdf8;
  box-shadow: 0 0 0 0 rgba(56, 189, 248, 0.7);
  animation: thinkingPulse 1.4s ease-in-out infinite;
}

@keyframes thinkingPulse {
  0% {
    transform: scale(0.95);
    box-shadow: 0 0 0 0 rgba(56, 189, 248, 0.7);
  }
  70% {
    transform: scale(1.1);
    box-shadow: 0 0 0 6px rgba(56, 189, 248, 0);
  }
  100% {
    transform: scale(0.95);
    box-shadow: 0 0 0 0 rgba(56, 189, 248, 0);
  }
}

.action-highlight-box {
  position: absolute;
  z-index: 3;
  pointer-events: none;
  box-sizing: border-box;
  border: 2px solid #38bdf8;
  border-radius: 6px;
  background: rgba(56, 189, 248, 0.14);
  box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.28);
  animation: actionHighlightFlash 0.9s ease-out infinite alternate;
}

@keyframes actionHighlightFlash {
  0% {
    opacity: 0.95;
    box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.35);
  }
  100% {
    opacity: 0.55;
    box-shadow: 0 0 0 6px rgba(56, 189, 248, 0.08);
  }
}

.axtree-panel {
  min-height: 290px;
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

.zoom-modal-backdrop {
  position: fixed;
  inset: 0;
  z-index: 60;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
  background: rgba(15, 23, 42, 0.72);
}

.zoom-modal-card {
  max-width: min(94vw, 1440px);
  max-height: 92vh;
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 14px;
  border-radius: 10px;
  background: var(--bg-panel);
  border: 1px solid var(--border-subtle);
}

.zoom-modal-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  font-size: 13px;
  font-weight: 600;
}

.zoom-modal-body {
  overflow: auto;
  display: flex;
  align-items: center;
  justify-content: center;
  background: var(--canvas-frame-bg);
  border-radius: 6px;
}

.zoom-modal-img {
  max-width: 100%;
  max-height: 82vh;
  object-fit: contain;
  display: block;
}

.virtual-cursor {
  position: absolute;
  z-index: 4;
  pointer-events: none;
  transform: translate(-50%, -50%);
  transition:
    left 240ms cubic-bezier(0.22, 1, 0.36, 1),
    top 240ms cubic-bezier(0.22, 1, 0.36, 1);
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.cursor-dot {
  position: relative;
  width: 12px;
  height: 12px;
  border-radius: 50%;
  background: var(--accent-sky);
  border: 2px solid var(--bg-card);
  box-shadow: 0 2px 6px rgba(15, 23, 42, 0.45);
}

.cursor-ripple {
  position: absolute;
  left: 6px;
  top: 50%;
  width: 24px;
  height: 24px;
  border-radius: 50%;
  border: 2px solid var(--accent-sky);
  transform: translate(-50%, -50%) scale(0.5);
  opacity: 0;
  animation: cursorClickRipple 0.65s ease-out forwards;
}

@keyframes cursorClickRipple {
  0% {
    transform: translate(-50%, -50%) scale(0.45);
    opacity: 0.9;
  }
  100% {
    transform: translate(-50%, -50%) scale(1.65);
    opacity: 0;
  }
}

.cursor-bubble {
  padding: 2px 7px;
  border-radius: 999px;
  background: var(--canvas-watermark-bg);
  border: 1px solid var(--accent-border);
  color: var(--canvas-watermark-text);
  font-size: 11px;
  font-weight: 500;
  white-space: nowrap;
  box-shadow: 0 2px 6px rgba(15, 23, 42, 0.35);
}

.subtask-tab-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  padding: 6px 8px;
  border-radius: 8px;
  background: var(--bg-panel);
  border: 1px solid var(--border-subtle);
}

.subtask-tab-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.tab-count {
  font-size: 11px;
  opacity: 0.85;
}

.tab-status-badge {
  font-size: 10px;
  padding: 1px 5px;
}

.dag-overview-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px;
}

.dag-overview-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}

.dag-overview-title {
  font-size: 13px;
  font-weight: 600;
}

.dag-overview-stats {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  font-size: 11px;
  color: var(--text-muted);
}

.dag-empty {
  font-size: 12px;
  color: var(--text-muted);
  padding: 12px 0;
}

.dag-subtask-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.dag-subtask-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 9px 11px;
  border-radius: 8px;
  background: var(--bg-card);
  border: 1px solid var(--border-subtle);
}

.dag-subtask-main {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  flex: 1;
}

.dag-subtask-top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.dag-sub-key {
  font-size: 12px;
  font-weight: 600;
}

.dag-sub-deps {
  font-size: 11px;
  color: var(--text-muted);
}

.dag-sub-inst {
  font-size: 12px;
  color: var(--text-primary);
  word-break: break-word;
}

.dag-sub-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  font-size: 11px;
  color: var(--text-muted);
}

.dag-sub-err {
  color: var(--accent-danger, #dc2626);
}
</style>
