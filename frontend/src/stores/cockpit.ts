import { computed, markRaw, ref, shallowRef } from 'vue';
import { defineStore } from 'pinia';
import { fetchAuditFrameBlobUrl } from '../api/analytics';
import { ApiError } from '../api/client';
import { TaskSSEClient } from '../api/sse';
import { TaskLiveWSClient } from '../api/ws';
import type {
  AllowlistProfile,
  ApprovalDetail,
  ApprovalSummary,
  CredentialOption,
  DistilledScriptSummary,
  DragSamplePoint,
  ExecutionStrategy,
  LiveFramePayload,
  LiveViewMode,
  ParentOrchestrationDetail,
  QueryScope,
  SSEEventItem,
  SSEEventName,
  TaskAuditBundleEntry,
  TaskSummary,
  TenantPolicy,
  TierMode,
} from '../types/api';
import { isTerminalTaskStatus } from '../utils/formatters';
import { loadHiddenTaskIds, saveHiddenTaskIds } from '../utils/hiddenTasks';
import { canSendTakeoverControl } from '../utils/takeoverInput';
import { useAuthStore } from './auth';

export interface RerunDraft {
  sourceTaskId: string;
  instruction: string;
  profile_id: string;
  credential_id: string;
  tier: TierMode;
  requiresAttachmentReconfirm: boolean;
}

export interface PendingNotificationFocus {
  relatedType: string;
  relatedId: string;
}

export interface TaskSubmitDraft {
  activeLeftTab: 'create' | 'tasks';
  selectedCategoryCode: string;
  instruction: string;
  selectedCredentialId: string;
  selectedProfileId: string;
  selectedScriptId: string;
  scriptParamsText: string;
  startUrl: string;
  lastAutoStartUrl: string;
  tier: TierMode;
  attachmentConfirmed: boolean;
  qrAutoFilledUrl: string;
  qrNotice: string;
  advancedOpen: boolean;
  parallelAuto: boolean;
  downloadSubdir: string;
  unlimitedBudget: boolean;
  userTouchedProfile: boolean;
  userTouchedCredential: boolean;
}

function createDefaultTaskSubmitDraft(): TaskSubmitDraft {
  return {
    activeLeftTab: 'create',
    selectedCategoryCode: '',
    instruction: '',
    selectedCredentialId: '',
    selectedProfileId: 'builtin_range',
    selectedScriptId: '',
    scriptParamsText: '{}',
    startUrl: '',
    lastAutoStartUrl: '',
    tier: 'balanced',
    attachmentConfirmed: true,
    qrAutoFilledUrl: '',
    qrNotice: '',
    advancedOpen: false,
    parallelAuto: false,
    downloadSubdir: '',
    unlimitedBudget: false,
    userTouchedProfile: false,
    userTouchedCredential: false,
  };
}

export interface AiThinkingState {
  stage: string;
  channel: string;
  stepNo: number;
  startedAtMs: number;
}

export interface ActionHighlightState {
  x: number;
  y: number;
  width: number;
  height: number;
  viewportWidth: number;
  viewportHeight: number;
  action: string;
  ts: number;
}

export interface VirtualCursorState {
  x: number;
  y: number;
  viewportWidth: number;
  viewportHeight: number;
  action: string;
  label: string;
  ts: number;
}

const CURSOR_ACTION_LABELS: Record<string, string> = {
  click: '点击元素',
  fill: '填写字段',
  select_option: '选择下拉项',
  upload_file: '上传文件',
  press_key: '按键确认',
  scroll: '滚动页面',
  wait_network_idle: '等待加载',
};

export function formatCursorActionLabel(action: string): string {
  const key = String(action || '').trim().toLowerCase();
  return CURSOR_ACTION_LABELS[key] || '定位操作';
}

const TERMINAL_TASK_STATUSES = new Set([
  'COMPLETED',
  'CIRCUIT_BROKEN',
  'TERMINATED_SECURITY',
  'FAILED',
  'CANCELLED',
  'NEEDS_RERUN',
  'ESCALATED_TO_HUMAN',
]);

const SUSPENDED_TASK_STATUSES = new Set([
  'PENDING_HUMAN_APPROVAL',
  'WAITING_HUMAN_TAKEOVER',
  'NEEDS_CLARIFICATION',
]);

const CANCELLABLE_TASK_STATUSES = new Set([
  'QUEUED',
  'PENDING',
  'RUNNING',
  'NEEDS_CLARIFICATION',
  'WAITING_HUMAN_TAKEOVER',
  'PENDING_HUMAN_APPROVAL',
]);

function parseAuditPayload(raw: string): Record<string, unknown> {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

export function mapAuditEntriesToSSEEvents(
  entries: TaskAuditBundleEntry[],
  fallbackTaskId: string,
): SSEEventItem[] {
  return entries.map((ent, idx) => {
    const payload = parseAuditPayload(ent.payload_json);
    const basePayload: Record<string, unknown> = {
      ...payload,
      step_index: ent.step_index,
      target_url: ent.target_url || payload.target_url,
    };
    let event: SSEEventName = 'task_status';
    if (ent.event_kind === 'ACTION_PLANNED') {
      event = payload.plan_status === 'NEEDS_CLARIFICATION' ? 'clarification_required' : 'plan_ready';
    } else if (ent.event_kind === 'ACTION_EXECUTED') {
      event = 'step_trace';
    } else if (ent.event_kind === 'L3_APPROVAL_REQUESTED') {
      event = 'l3_approval_required';
      if (!basePayload.page_url && ent.target_url) {
        basePayload.page_url = ent.target_url;
      }
    } else if (ent.event_kind === 'L3_APPROVAL_DECISION') {
      event = 'l3_approval_resolved';
    } else if (ent.event_kind === 'HUMAN_TAKEOVER') {
      event = payload.takeover_stage === 'RESUMED' ? 'takeover_resumed' : 'takeover_required';
    } else if (ent.event_kind === 'FRAME_CAPTURED') {
      event = 'frame_captured';
      if (ent.frame_id) basePayload.frame_id = ent.frame_id;
    } else if (ent.event_kind === 'SECURITY_ALERT') {
      event = 'security_alert';
    } else if (ent.event_kind === 'TASK_COMPLETED') {
      event = 'task_completed';
    } else if (ent.event_kind === 'TASK_FAILED') {
      if (payload.reason === 'CIRCUIT_BROKEN') {
        event = 'circuit_broken';
        basePayload.reason =
          typeof payload.circuit_break_reason === 'string' && payload.circuit_break_reason
            ? payload.circuit_break_reason
            : payload.reason;
        if (!basePayload.error_message && typeof payload.detail === 'string' && payload.detail) {
          basePayload.error_message = payload.detail;
        }
      } else {
        event = 'task_failed';
      }
    } else {
      basePayload.audit_event_kind = ent.event_kind;
      if (ent.event_kind === 'TASK_STARTED' && !basePayload.status) {
        basePayload.status = 'RUNNING';
      }
    }
    return {
      event_id: Number(ent.seq ?? idx + 1),
      event,
      task_id: ent.task_id || fallbackTaskId,
      timestamp_iso: ent.created_at,
      payload: basePayload,
    };
  });
}

export const useCockpitStore = defineStore('cockpit', () => {
  const auth = useAuthStore();
  let selectTaskSeq = 0;

  const allowlistProfiles = ref<AllowlistProfile[]>([]);
  const credentialOptions = ref<CredentialOption[]>([]);
  const scripts = ref<DistilledScriptSummary[]>([]);
  const tasks = ref<TaskSummary[]>([]);
  const activeTaskId = ref<string | null>(null);
  const activeTask = ref<TaskSummary | null>(null);
  const activeDagParentId = ref<string | null>(null);
  const dagSubtasks = ref<TaskSummary[]>([]);
  const dagDetail = ref<ParentOrchestrationDetail | null>(null);

  const pendingApprovals = ref<ApprovalSummary[]>([]);
  const activeApprovalId = ref<string | null>(null);
  const activeApprovalDetail = ref<ApprovalDetail | null>(null);
  const approvalNotice = ref<string>('');
  const approvalError = ref<string>('');
  const approvalLockedStale = ref<boolean>(false);
  const approvalSubmitting = ref<boolean>(false);

  // 实时直播帧与 axtree_compact 严格只驻内存，绝不写入 localStorage / sessionStorage
  const viewMode = ref<LiveViewMode>('clean');
  const latestFrame = ref<LiveFramePayload | null>(null);
  const tailFrameUrl = ref<string>('');
  const tailFrameNotice = ref<string>('');
  const latestAxTreeCompact = ref<string>('');
  const sseState = ref<'idle' | 'connecting' | 'open' | 'reissuing' | 'closed'>('idle');
  const wsState = ref<'idle' | 'connecting' | 'open' | 'closed'>('idle');
  const sseEvents = ref<SSEEventItem[]>([]);
  const aiThinking = ref<AiThinkingState | null>(null);
  const lastActionHighlight = ref<ActionHighlightState | null>(null);
  const virtualCursor = ref<VirtualCursorState | null>(null);
  const streamNotice = ref<string>('');
  const controlAlert = ref<string>('');
  const takeoverRequesting = ref<boolean>(false);
  const takeoverCompleting = ref<boolean>(false);
  const manualTakeoverPendingTaskId = ref<string | null>(null);
  const rerunDraft = ref<RerunDraft | null>(null);
  const pendingNotificationFocus = ref<PendingNotificationFocus | null>(null);
  // 下发草稿与待传文件严格只驻 Pinia 内存，绝不写入 localStorage / sessionStorage
  const taskSubmitDraft = ref<TaskSubmitDraft>(createDefaultTaskSubmitDraft());
  const taskSubmitFiles = shallowRef<File[]>([]);
  const taskSubmitQrFile = shallowRef<File | null>(null);
  // W13.4：ADMIN 可切换 own/all 视图；USER 恒为 own
  const taskScope = ref<QueryScope>('own');
  const tenantPolicy = ref<TenantPolicy | null>(null);
  const hiddenTaskIds = ref<string[]>([]);

  let sseClient: TaskSSEClient | null = null;
  let wsClient: TaskLiveWSClient | null = null;
  let actionHighlightTimer: ReturnType<typeof setTimeout> | null = null;

  const isTakeoverUnlocked = computed(() =>
    canSendTakeoverControl(
      auth.role,
      activeTask.value?.status,
      activeTask.value?.initiator_id ?? null,
      auth.user?.user_id ?? null,
    ),
  );

  const effectiveTaskScope = computed<QueryScope>(() =>
    auth.role === 'ADMIN' ? taskScope.value : 'own',
  );

  const isActiveTaskCancellable = computed(() =>
    CANCELLABLE_TASK_STATUSES.has(String(activeTask.value?.status ?? '')),
  );

  const canOperateActiveTask = computed(() => {
    const task = activeTask.value;
    if (!task || !auth.canCreateTask) return false;
    if (auth.role === 'ADMIN') return true;
    const currentUserId = auth.user?.user_id ?? '';
    return Boolean(task.initiator_id && currentUserId && task.initiator_id === currentUserId);
  });

  function setTaskSubmitFiles(files: File[]): void {
    taskSubmitFiles.value = files.map((file) => markRaw(file));
  }

  function setTaskSubmitQrFile(file: File | null): void {
    taskSubmitQrFile.value = file ? markRaw(file) : null;
  }

  function resetTaskSubmitDraft(): void {
    taskSubmitDraft.value = createDefaultTaskSubmitDraft();
    taskSubmitFiles.value = [];
    taskSubmitQrFile.value = null;
  }

  async function loadTenantPolicy(): Promise<void> {
    if (typeof auth.client.getTenantPolicy !== 'function') {
      tenantPolicy.value = null;
      return;
    }
    try {
      tenantPolicy.value = await auth.client.getTenantPolicy();
    } catch {
      tenantPolicy.value = null;
    }
  }

  async function setTaskScope(next: QueryScope): Promise<void> {
    taskScope.value = auth.role === 'ADMIN' ? next : 'own';
    await refreshTasks();
  }

  let streamCleanupSeq = 0;
  let workspaceLoadEpoch = 0;
  let terminalRefreshTimer: ReturnType<typeof setTimeout> | null = null;
  let suspendRefreshTimer: ReturnType<typeof setTimeout> | null = null;
  const TERMINAL_REFRESH_RETRY_DELAYS_MS = [250, 500, 1000] as const;
  const SUSPEND_REFRESH_RETRY_DELAYS_MS = [250, 600] as const;

  interface SuspendSyncExpectation {
    expectedApprovalId?: string;
    expectedSuspendedStatus?: string;
  }

  let suspendSyncInFlight: {
    taskId: string;
    cleanupSeq: number;
    selectSeq: number;
    expectation: SuspendSyncExpectation;
    promise: Promise<void>;
  } | null = null;

  function clearTerminalRefreshTimer(): void {
    if (terminalRefreshTimer !== null) {
      clearTimeout(terminalRefreshTimer);
      terminalRefreshTimer = null;
    }
  }

  function clearSuspendRefreshTimer(): void {
    if (suspendRefreshTimer !== null) {
      clearTimeout(suspendRefreshTimer);
      suspendRefreshTimer = null;
    }
  }

  function shouldRetrySuspendSync(taskId: string, exp: SuspendSyncExpectation): boolean {
    const cur = activeTask.value;
    if (!cur || cur.task_id !== taskId) {
      return false;
    }
    if (TERMINAL_TASK_STATUSES.has(cur.status) || isTerminalTaskStatus(cur.status)) {
      return false;
    }
    const wantApproval =
      exp.expectedSuspendedStatus === 'PENDING_HUMAN_APPROVAL' ||
      Boolean(exp.expectedApprovalId) ||
      cur.status === 'PENDING_HUMAN_APPROVAL';
    if (wantApproval) {
      const targetAid = exp.expectedApprovalId || cur.pending_approval_id || '';
      if (cur.status !== 'PENDING_HUMAN_APPROVAL') {
        return true;
      }
      if (targetAid) {
        const hasPending = pendingApprovals.value.some((a) => a.approval_id === targetAid);
        const hasDetail = activeApprovalDetail.value?.approval.approval_id === targetAid;
        return !hasPending || !hasDetail;
      }
      return pendingApprovals.value.length === 0;
    }
    if (
      exp.expectedSuspendedStatus &&
      SUSPENDED_TASK_STATUSES.has(exp.expectedSuspendedStatus) &&
      cur.status !== exp.expectedSuspendedStatus
    ) {
      return true;
    }
    return false;
  }

  function scheduleSuspendRefreshFallback(
    taskId: string,
    expectation: SuspendSyncExpectation,
    retryIdx = 0,
  ): void {
    if (retryIdx >= SUSPEND_REFRESH_RETRY_DELAYS_MS.length) {
      return;
    }
    clearSuspendRefreshTimer();
    const expectedCleanupSeq = streamCleanupSeq;
    const expectedSelectSeq = selectTaskSeq;
    const delayMs = SUSPEND_REFRESH_RETRY_DELAYS_MS[retryIdx];
    suspendRefreshTimer = setTimeout(() => {
      suspendRefreshTimer = null;
      if (
        expectedCleanupSeq !== streamCleanupSeq ||
        expectedSelectSeq !== selectTaskSeq ||
        activeTaskId.value !== taskId
      ) {
        return;
      }
      if (!shouldRetrySuspendSync(taskId, expectation)) {
        return;
      }
      void syncTaskAndApprovalsGuarded(taskId, expectation, retryIdx + 1);
    }, delayMs);
  }

  function syncTaskAndApprovalsGuarded(
    taskId: string,
    opts: SuspendSyncExpectation = {},
    nextRetryIdx = 0,
  ): Promise<void> {
    if (activeTaskId.value !== taskId) {
      return Promise.resolve();
    }
    const expectedCleanupSeq = streamCleanupSeq;
    const expectedSelectSeq = selectTaskSeq;
    if (
      suspendSyncInFlight &&
      suspendSyncInFlight.taskId === taskId &&
      suspendSyncInFlight.cleanupSeq === expectedCleanupSeq &&
      suspendSyncInFlight.selectSeq === expectedSelectSeq
    ) {
      if (opts.expectedApprovalId && !suspendSyncInFlight.expectation.expectedApprovalId) {
        suspendSyncInFlight.expectation.expectedApprovalId = opts.expectedApprovalId;
      }
      if (opts.expectedSuspendedStatus && !suspendSyncInFlight.expectation.expectedSuspendedStatus) {
        suspendSyncInFlight.expectation.expectedSuspendedStatus = opts.expectedSuspendedStatus;
      }
      return suspendSyncInFlight.promise;
    }

    const expectation: SuspendSyncExpectation = {
      expectedApprovalId: opts.expectedApprovalId,
      expectedSuspendedStatus: opts.expectedSuspendedStatus,
    };
    const promise = (async () => {
      try {
        await Promise.allSettled([
          refreshActiveTask(),
          refreshPendingApprovals(taskId, expectation.expectedApprovalId),
        ]);
        if (
          expectedCleanupSeq !== streamCleanupSeq ||
          expectedSelectSeq !== selectTaskSeq ||
          activeTaskId.value !== taskId
        ) {
          return;
        }
        if (shouldRetrySuspendSync(taskId, expectation)) {
          scheduleSuspendRefreshFallback(taskId, expectation, nextRetryIdx);
        } else {
          clearSuspendRefreshTimer();
        }
      } finally {
        if (suspendSyncInFlight?.promise === promise) {
          suspendSyncInFlight = null;
        }
      }
    })();

    suspendSyncInFlight = {
      taskId,
      cleanupSeq: expectedCleanupSeq,
      selectSeq: expectedSelectSeq,
      expectation,
      promise,
    };
    return promise;
  }

  function scheduleTerminalRefreshFallback(taskId: string, retryIdx = 0): void {
    if (retryIdx >= TERMINAL_REFRESH_RETRY_DELAYS_MS.length) {
      return;
    }
    clearTerminalRefreshTimer();
    const expectedCleanupSeq = streamCleanupSeq;
    const delayMs = TERMINAL_REFRESH_RETRY_DELAYS_MS[retryIdx];
    terminalRefreshTimer = setTimeout(() => {
      terminalRefreshTimer = null;
      if (expectedCleanupSeq !== streamCleanupSeq || activeTaskId.value !== taskId) {
        return;
      }
      if (
        activeTask.value &&
        (TERMINAL_TASK_STATUSES.has(activeTask.value.status) ||
          isTerminalTaskStatus(activeTask.value.status))
      ) {
        return;
      }
      void (async () => {
        await refreshActiveTask();
        await refreshPendingApprovals();
        if (
          expectedCleanupSeq === streamCleanupSeq &&
          activeTaskId.value === taskId &&
          activeTask.value &&
          !TERMINAL_TASK_STATUSES.has(activeTask.value.status) &&
          !isTerminalTaskStatus(activeTask.value.status)
        ) {
          scheduleTerminalRefreshFallback(taskId, retryIdx + 1);
        }
      })();
    }, delayMs);
  }

  function resetStreamsForTaskSwitch(): void {
    // 切换任务或断流时递增序号，阻止旧任务的在途连接与终态补查继续挂载后台通道
    streamCleanupSeq += 1;
    selectTaskSeq += 1;
    clearTerminalRefreshTimer();
    clearSuspendRefreshTimer();
    suspendSyncInFlight = null;
    if (sseClient) {
      sseClient.disconnect();
      sseClient = null;
    }
    if (wsClient) {
      wsClient.disconnect();
      wsClient = null;
    }
    sseState.value = 'idle';
    wsState.value = 'idle';
  }

  function cleanupStreams(): void {
    workspaceLoadEpoch += 1;
    resetStreamsForTaskSwitch();
  }

  function clearActionHighlightTimer(): void {
    if (actionHighlightTimer !== null) {
      clearTimeout(actionHighlightTimer);
      actionHighlightTimer = null;
    }
  }

  let tailFrameFetchedTaskId = '';

  function safeRevokeObjectUrl(url: string): void {
    if (url && typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // 兼容无对象 URL 回收实现的测试沙盒
      }
    }
  }

  function revokeTailFrameUrl(): void {
    const prev = tailFrameUrl.value;
    tailFrameUrl.value = '';
    tailFrameNotice.value = '';
    tailFrameFetchedTaskId = '';
    if (prev) {
      safeRevokeObjectUrl(prev);
    }
  }

  function clearLiveFeedback(): void {
    clearActionHighlightTimer();
    aiThinking.value = null;
    lastActionHighlight.value = null;
    virtualCursor.value = null;
  }

  function triggerActionHighlight(payload: Record<string, unknown>): void {
    const rawBox = payload.target_bbox;
    if (!rawBox || typeof rawBox !== 'object') {
      return;
    }
    const box = rawBox as Record<string, unknown>;
    const x = Number(box.x);
    const y = Number(box.y);
    const width = Number(box.width);
    const height = Number(box.height);
    const vpW = Number(payload.viewport_width ?? latestFrame.value?.width ?? 1280);
    const vpH = Number(payload.viewport_height ?? latestFrame.value?.height ?? 800);
    if (
      !Number.isFinite(x) ||
      !Number.isFinite(y) ||
      !Number.isFinite(width) ||
      !Number.isFinite(height) ||
      !Number.isFinite(vpW) ||
      !Number.isFinite(vpH) ||
      width <= 1 ||
      height <= 1 ||
      vpW <= 0 ||
      vpH <= 0
    ) {
      return;
    }
    clearActionHighlightTimer();
    const ts = Date.now();
    const actName = typeof payload.action === 'string' ? payload.action : '';
    lastActionHighlight.value = {
      x,
      y,
      width,
      height,
      viewportWidth: vpW,
      viewportHeight: vpH,
      action: actName,
      ts,
    };
    const centerX = Math.min(vpW, Math.max(0, x + width / 2));
    const centerY = Math.min(vpH, Math.max(0, y + height / 2));
    virtualCursor.value = {
      x: centerX,
      y: centerY,
      viewportWidth: vpW,
      viewportHeight: vpH,
      action: actName,
      label: formatCursorActionLabel(actName),
      ts,
    };
    actionHighlightTimer = setTimeout(() => {
      actionHighlightTimer = null;
      if (lastActionHighlight.value?.ts === ts) {
        lastActionHighlight.value = null;
      }
    }, 1800);
  }

  function resetMemoryTelemetry(): void {
    clearLiveFeedback();
    revokeTailFrameUrl();
    latestFrame.value = null;
    latestAxTreeCompact.value = '';
    sseEvents.value = [];
    controlAlert.value = '';
    streamNotice.value = '';
  }

  function syncHiddenTasksFromStorage(): void {
    hiddenTaskIds.value = loadHiddenTaskIds(auth.user?.tenant_id, auth.user?.user_id);
  }

  function persistHiddenTasks(next: string[]): void {
    const unique = Array.from(new Set(next.map((x) => x.trim()).filter(Boolean)));
    hiddenTaskIds.value = unique;
    saveHiddenTaskIds(auth.user?.tenant_id, auth.user?.user_id, unique);
  }

  function hideTask(taskId: string): void {
    const target = tasks.value.find((t) => t.task_id === taskId);
    if (target && !isTerminalTaskStatus(target.status)) {
      return;
    }
    persistHiddenTasks([...hiddenTaskIds.value, taskId]);
  }

  function hideAllTerminalTasks(): void {
    const termIds = tasks.value
      .filter((t) => isTerminalTaskStatus(t.status))
      .map((t) => t.task_id);
    persistHiddenTasks([...hiddenTaskIds.value, ...termIds]);
  }

  function unhideTask(taskId: string): void {
    persistHiddenTasks(hiddenTaskIds.value.filter((id) => id !== taskId));
  }

  function clearHiddenTasks(): void {
    persistHiddenTasks([]);
  }

  function syncManualTakeoverPending(task: TaskSummary | null | undefined): void {
    if (!task) return;
    if (
      manualTakeoverPendingTaskId.value === task.task_id &&
      task.status !== 'RUNNING' &&
      task.status !== 'QUEUED'
    ) {
      manualTakeoverPendingTaskId.value = null;
    }
  }

  // W13.4.1：登出/换号时彻底清空工作台状态，防止跨账号串数据或拿旧 task_id 请求后端误写 SECURITY_ALERT。
  function resetWorkspace(): void {
    cleanupStreams();
    resetMemoryTelemetry();
    tasks.value = [];
    activeTaskId.value = null;
    activeTask.value = null;
    activeDagParentId.value = null;
    dagSubtasks.value = [];
    dagDetail.value = null;
    pendingApprovals.value = [];
    activeApprovalId.value = null;
    activeApprovalDetail.value = null;
    approvalNotice.value = '';
    approvalError.value = '';
    approvalLockedStale.value = false;
    takeoverRequesting.value = false;
    takeoverCompleting.value = false;
    manualTakeoverPendingTaskId.value = null;
    taskScope.value = 'own';
    tenantPolicy.value = null;
    rerunDraft.value = null;
    pendingNotificationFocus.value = null;
    resetTaskSubmitDraft();
    scripts.value = [];
    credentialOptions.value = [];
    allowlistProfiles.value = [];
    hiddenTaskIds.value = [];
  }

  async function loadInitialWorkspace(): Promise<void> {
    const entryLoadEpoch = ++workspaceLoadEpoch;
    const hasPendingFocus = Boolean(pendingNotificationFocus.value);
    syncHiddenTasksFromStorage();
    const calls: Promise<unknown>[] = [
      auth.client.listAllowlistProfiles().then((res) => {
        allowlistProfiles.value = res;
      }),
      refreshTasks(),
      refreshPendingApprovals(undefined, undefined, { autoSelectFirst: !hasPendingFocus }),
      loadTenantPolicy(),
    ];
    if (typeof auth.client.listScripts === 'function') {
      calls.push(
        auth.client.listScripts().then((res) => {
          scripts.value = res;
        }),
      );
    }
    if (auth.canCreateTask) {
      calls.push(
        auth.client.listCredentialOptions().then((res) => {
          credentialOptions.value = res;
        }),
      );
    } else {
      credentialOptions.value = [];
    }
    await Promise.all(calls);
    if (entryLoadEpoch !== workspaceLoadEpoch) {
      return;
    }

    // 切回工作台时，若当前仍保留 activeTaskId（含处于子页签视图），保留并按实时状态续连长连接
    const activeInList = activeTaskId.value
      ? tasks.value.find((t) => t.task_id === activeTaskId.value)
      : undefined;
    const isActiveChildOfKnownParent = Boolean(
      !activeInList &&
        activeTaskId.value &&
        activeTask.value?.orchestration_mode === 'CHILD_SUBTASK' &&
        (activeTask.value.parent_task_id || activeDagParentId.value) &&
        tasks.value.some(
          (t) => t.task_id === (activeTask.value?.parent_task_id || activeDagParentId.value),
        ),
    );
    if (activeInList) {
      const targetIsTerminal =
        TERMINAL_TASK_STATUSES.has(activeInList.status) || isTerminalTaskStatus(activeInList.status);
      const isParentDag = activeInList.orchestration_mode === 'PARENT_DAG';
      const streamsNeedReconnect =
        !targetIsTerminal &&
        (!sseClient ||
          sseState.value === 'idle' ||
          sseState.value === 'closed' ||
          (!isParentDag &&
            (!wsClient || wsState.value === 'idle' || wsState.value === 'closed')));
      if (
        streamsNeedReconnect ||
        !activeTask.value ||
        activeTask.value.task_id !== activeInList.task_id ||
        activeTask.value.status !== activeInList.status ||
        (targetIsTerminal &&
          (sseEvents.value.length === 0 ||
            (!isParentDag &&
              !latestFrame.value &&
              !tailFrameUrl.value &&
              tailFrameFetchedTaskId !== activeInList.task_id)))
      ) {
        await selectTask(activeInList.task_id);
      } else if (isParentDag) {
        activeDagParentId.value = activeInList.task_id;
        await refreshDagSubtasks(activeInList.task_id);
      }
    } else if (isActiveChildOfKnownParent && activeTaskId.value) {
      const parentId = activeTask.value?.parent_task_id || activeDagParentId.value;
      if (parentId) {
        activeDagParentId.value = parentId;
        await refreshDagSubtasks(parentId);
      }
      const childSummary =
        dagSubtasks.value.find((s) => s.task_id === activeTaskId.value) ?? activeTask.value;
      const childIsTerminal = Boolean(
        childSummary &&
          (TERMINAL_TASK_STATUSES.has(childSummary.status) || isTerminalTaskStatus(childSummary.status)),
      );
      const childNeedsReconnect =
        !childIsTerminal &&
        (!sseClient ||
          sseState.value === 'idle' ||
          sseState.value === 'closed' ||
          !wsClient ||
          wsState.value === 'idle' ||
          wsState.value === 'closed');
      if (childNeedsReconnect || (childSummary && activeTask.value?.status !== childSummary.status)) {
        await selectTask(activeTaskId.value);
      }
    } else if (tasks.value.length > 0) {
      await selectTask(tasks.value[0].task_id);
    } else if (activeTaskId.value || activeTask.value) {
      resetStreamsForTaskSwitch();
      resetMemoryTelemetry();
      activeTaskId.value = null;
      activeTask.value = null;
      activeDagParentId.value = null;
      dagSubtasks.value = [];
      dagDetail.value = null;
    }
    if (entryLoadEpoch !== workspaceLoadEpoch) {
      return;
    }
    if (!pendingNotificationFocus.value && auth.canDecideApproval && !activeApprovalId.value && pendingApprovals.value.length > 0) {
      await selectApproval(pendingApprovals.value[0].approval_id);
    }
    if (entryLoadEpoch !== workspaceLoadEpoch) {
      return;
    }
    await consumePendingNotificationFocus();
  }

  async function focusFromNotification(relatedType: string, relatedId: string): Promise<void> {
    const rel = String(relatedType || '').trim().toLowerCase();
    const relId = String(relatedId || '').trim();
    if (!relId) {
      return;
    }
    if (rel === 'task') {
      await selectTask(relId);
      await refreshPendingApprovals(relId, undefined, { clearIfNoMatch: true });
      return;
    }
    if (rel === 'approval') {
      await refreshPendingApprovals(undefined, relId, { clearIfNoMatch: true });
      const matched = pendingApprovals.value.find((a) => a.approval_id === relId);
      if (matched) {
        if (matched.task_id && matched.task_id !== activeTaskId.value) {
          await selectTask(matched.task_id);
          await selectApproval(relId);
        }
      }
    }
  }

  async function consumePendingNotificationFocus(): Promise<void> {
    const pending = pendingNotificationFocus.value;
    if (!pending) {
      return;
    }
    pendingNotificationFocus.value = null;
    await focusFromNotification(pending.relatedType, pending.relatedId);
  }

  async function refreshTasks(): Promise<void> {
    const scope = effectiveTaskScope.value;
    const list = scope === 'all' ? await auth.client.listTasks(undefined, 'all') : await auth.client.listTasks();
    tasks.value = list;
    if (activeTaskId.value) {
      const matched = list.find((t) => t.task_id === activeTaskId.value);
      if (matched) {
        activeTask.value = matched;
        syncManualTakeoverPending(matched);
      }
    }
    if (manualTakeoverPendingTaskId.value) {
      const tracked = list.find((t) => t.task_id === manualTakeoverPendingTaskId.value);
      syncManualTakeoverPending(tracked);
    }
  }

  async function refreshDagSubtasks(parentId?: string): Promise<void> {
    const pid = parentId ?? activeDagParentId.value;
    if (!pid || typeof auth.client.getTaskSubtasks !== 'function') {
      return;
    }
    try {
      const detail = await auth.client.getTaskSubtasks(pid);
      if (activeDagParentId.value !== pid) {
        return;
      }
      dagDetail.value = detail;
      dagSubtasks.value = detail.subtasks ?? [];
      const pIdx = tasks.value.findIndex((t) => t.task_id === detail.parent.task_id);
      if (pIdx >= 0) {
        tasks.value.splice(pIdx, 1, detail.parent);
      }
      if (activeTaskId.value === detail.parent.task_id) {
        activeTask.value = detail.parent;
      } else if (activeTaskId.value) {
        const subHit = dagSubtasks.value.find((s) => s.task_id === activeTaskId.value);
        if (subHit) {
          activeTask.value = subHit;
        }
      }
    } catch {
      // 兼容未提供子任务接口桩的旧单测，不阻断主流程
    }
  }

  async function refreshActiveTask(): Promise<void> {
    const targetId = activeTaskId.value;
    if (!targetId) return;
    const summary = await auth.client.getTask(targetId);
    if (activeTaskId.value !== targetId) {
      return;
    }
    activeTask.value = summary;
    syncManualTakeoverPending(summary);
    if (summary.orchestration_mode === 'CHILD_SUBTASK') {
      const subIdx = dagSubtasks.value.findIndex((s) => s.task_id === summary.task_id);
      if (subIdx >= 0) {
        dagSubtasks.value.splice(subIdx, 1, summary);
      }
      if (summary.parent_task_id && activeDagParentId.value !== summary.parent_task_id) {
        activeDagParentId.value = summary.parent_task_id;
      }
      return;
    }
    const idx = tasks.value.findIndex((t) => t.task_id === summary.task_id);
    if (idx >= 0) {
      tasks.value.splice(idx, 1, summary);
    } else {
      tasks.value.unshift(summary);
    }
    if (summary.orchestration_mode === 'PARENT_DAG') {
      activeDagParentId.value = summary.task_id;
      if (wsClient) {
        wsClient.disconnect();
        wsClient = null;
        wsState.value = 'idle';
      }
      void refreshDagSubtasks(summary.task_id);
    }
  }

  async function refreshPendingApprovals(
    preferredTaskId?: string,
    preferredApprovalId?: string,
    options?: { clearIfNoMatch?: boolean; autoSelectFirst?: boolean },
  ): Promise<void> {
    const clearIfNoMatch = options?.clearIfNoMatch ?? false;
    const autoSelectFirst = options?.autoSelectFirst ?? true;
    const reqCleanupSeq = streamCleanupSeq;
    const reqSelectSeq = selectTaskSeq;
    const list = await auth.client.listPendingApprovals();
    if (reqCleanupSeq !== streamCleanupSeq || reqSelectSeq !== selectTaskSeq) {
      return;
    }
    pendingApprovals.value = list;
    const preferred =
      (preferredApprovalId ? list.find((a) => a.approval_id === preferredApprovalId) : undefined) ??
      (preferredTaskId ? list.find((a) => a.task_id === preferredTaskId) : undefined);
    if (preferred) {
      if (
        activeApprovalId.value !== preferred.approval_id ||
        !activeApprovalDetail.value ||
        activeApprovalDetail.value.approval_id !== preferred.approval_id
      ) {
        await selectApproval(preferred.approval_id);
      }
      return;
    }
    if (clearIfNoMatch) {
      activeApprovalId.value = null;
      activeApprovalDetail.value = null;
      return;
    }
    if (activeApprovalId.value) {
      const stillPresent = list.some((a) => a.approval_id === activeApprovalId.value);
      if (!stillPresent) {
        if (autoSelectFirst && list.length > 0) {
          await selectApproval(list[0].approval_id);
        } else {
          activeApprovalId.value = null;
          activeApprovalDetail.value = null;
        }
      }
    } else if (autoSelectFirst && list.length > 0) {
      await selectApproval(list[0].approval_id);
    }
  }

  async function selectApproval(approvalId: string): Promise<void> {
    const reqCleanupSeq = streamCleanupSeq;
    const reqSelectSeq = selectTaskSeq;
    activeApprovalId.value = approvalId;
    approvalError.value = '';
    approvalLockedStale.value = false;
    const detail = await auth.client.getApprovalDetail(approvalId);
    if (reqCleanupSeq !== streamCleanupSeq || reqSelectSeq !== selectTaskSeq) {
      return;
    }
    activeApprovalDetail.value = detail;
  }

  async function ensureLiveWS(targetTaskId?: string, expectedSelectSeq?: number): Promise<void> {
    const taskId = targetTaskId ?? activeTaskId.value;
    if (
      !taskId ||
      !activeTask.value ||
      activeTask.value.orchestration_mode === 'PARENT_DAG' ||
      TERMINAL_TASK_STATUSES.has(activeTask.value.status)
    ) {
      return;
    }
    const startSelectSeq = expectedSelectSeq ?? selectTaskSeq;
    const startCleanupSeq = streamCleanupSeq;
    if (wsClient && (wsState.value === 'open' || wsState.value === 'connecting')) {
      return;
    }
    if (wsClient) {
      wsClient.disconnect();
      wsClient = null;
    }
    const ws = new TaskLiveWSClient({
      taskId,
      issueTicket: (id) => auth.client.issueStreamTicket(id, 'ws'),
      onStateChange: (st) => {
        if (
          wsClient === ws &&
          startSelectSeq === selectTaskSeq &&
          startCleanupSeq === streamCleanupSeq
        ) {
          wsState.value = st;
        }
      },
      onError: (msg) => {
        if (
          wsClient === ws &&
          startSelectSeq === selectTaskSeq &&
          startCleanupSeq === streamCleanupSeq
        ) {
          streamNotice.value = msg;
        }
      },
      onMessage: (msg) => {
        if (
          wsClient !== ws ||
          startSelectSeq !== selectTaskSeq ||
          startCleanupSeq !== streamCleanupSeq
        ) {
          return;
        }
        if (msg.type === 'live_frame') {
          revokeTailFrameUrl();
          latestFrame.value = msg;
          streamNotice.value = '';
          if (typeof msg.axtree_compact === 'string') {
            latestAxTreeCompact.value = msg.axtree_compact;
          }
        } else if (msg.type === 'control_rejected') {
          controlAlert.value = `接管指令被后端拦截（${msg.reason}）：${msg.detail}`;
        } else if (msg.type === 'session_released') {
          controlAlert.value = `浏览器会话已强制释放（${msg.reason}），当前任务需重新发起执行`;
          clearLiveFeedback();
          void refreshActiveTask();
          resetStreamsForTaskSwitch();
        } else if (msg.type === 'view_mode_changed' || msg.type === 'view_mode_updated') {
          viewMode.value = msg.view_mode;
        }
      },
    });
    wsClient = ws;
    await ws.connect();
    if (
      startSelectSeq !== selectTaskSeq ||
      startCleanupSeq !== streamCleanupSeq ||
      activeTaskId.value !== taskId
    ) {
      if (wsClient === ws) {
        ws.disconnect();
        wsClient = null;
      }
    }
  }

  async function selectTask(taskId: string): Promise<void> {
    resetStreamsForTaskSwitch();
    const reqSeq = ++selectTaskSeq;
    resetMemoryTelemetry();
    takeoverRequesting.value = false;
    approvalNotice.value = '';
    approvalError.value = '';
    approvalLockedStale.value = false;
    activeTaskId.value = taskId;
    const detail = await auth.client.getTask(taskId);
    if (reqSeq !== selectTaskSeq) {
      return;
    }
    activeTask.value = detail;
    syncManualTakeoverPending(detail);

    if (detail.orchestration_mode === 'PARENT_DAG') {
      activeDagParentId.value = detail.task_id;
      await refreshDagSubtasks(detail.task_id);
      if (reqSeq !== selectTaskSeq) {
        return;
      }
    } else if (detail.orchestration_mode === 'CHILD_SUBTASK' && detail.parent_task_id) {
      activeDagParentId.value = detail.parent_task_id;
      await refreshDagSubtasks(detail.parent_task_id);
      if (reqSeq !== selectTaskSeq) {
        return;
      }
    } else {
      activeDagParentId.value = null;
      dagSubtasks.value = [];
      dagDetail.value = null;
    }

    if (detail.status === 'PENDING_HUMAN_APPROVAL' && detail.pending_approval_id) {
      void refreshPendingApprovals(detail.task_id, detail.pending_approval_id).catch(() => undefined);
    }

    if (TERMINAL_TASK_STATUSES.has(detail.status) || isTerminalTaskStatus(detail.status)) {
      if (typeof auth.client.getTaskAuditBundle === 'function') {
        try {
          const bundle = await auth.client.getTaskAuditBundle(taskId);
          if (reqSeq !== selectTaskSeq) {
            return;
          }
          const entries = bundle.entries ?? [];
          sseEvents.value = mapAuditEntriesToSSEEvents(entries, detail.task_id);
          let lastFrameId = '';
          for (let i = entries.length - 1; i >= 0; i -= 1) {
            const rawFid = entries[i]?.frame_id;
            const fid = typeof rawFid === 'string' ? rawFid.trim() : '';
            if (fid) {
              lastFrameId = fid;
              break;
            }
          }
          tailFrameFetchedTaskId = detail.task_id;
          if (lastFrameId && !latestFrame.value) {
            try {
              const blobUrl = await fetchAuditFrameBlobUrl(detail.task_id, lastFrameId);
              if (
                reqSeq !== selectTaskSeq ||
                activeTaskId.value !== detail.task_id ||
                latestFrame.value !== null
              ) {
                safeRevokeObjectUrl(blobUrl);
                return;
              }
              if (blobUrl) {
                revokeTailFrameUrl();
                tailFrameFetchedTaskId = detail.task_id;
                tailFrameUrl.value = blobUrl;
                tailFrameNotice.value = '已展示末帧脱敏留存画面';
              }
            } catch {
              // 无留存帧或 404 时平滑回落原文字结束占位
            }
          }
        } catch {
          // 兼容未 mock 审计束的旧测试或非权限场景，不阻断页面切换
        }
      }
      return;
    }

    const sse = new TaskSSEClient({
      taskId,
      issueTicket: (id) => auth.client.issueStreamTicket(id, 'sse'),
      onStateChange: (st) => {
        if (sseClient === sse && reqSeq === selectTaskSeq) {
          sseState.value = st;
        }
      },
      onError: (msg) => {
        if (sseClient === sse && reqSeq === selectTaskSeq) {
          streamNotice.value = msg;
        }
      },
      onReconnectSync: async () => {
        if (sseClient !== sse || reqSeq !== selectTaskSeq) return;
        await refreshActiveTask();
        await refreshPendingApprovals();
        if (activeDagParentId.value) {
          await refreshDagSubtasks();
        }
      },
      onEvent: (item) => {
        if (sseClient !== sse || reqSeq !== selectTaskSeq || activeTaskId.value !== taskId) {
          return;
        }
        if (item.event === 'heartbeat') {
          return;
        }
        if (item.event === 'llm_thinking') {
          const stage =
            typeof item.payload.stage === 'string' && item.payload.stage.trim()
              ? item.payload.stage.trim()
              : 'deciding';
          const channel =
            typeof item.payload.channel === 'string' && item.payload.channel.trim()
              ? item.payload.channel.trim()
              : 'text';
          const rawStepNo = Number(item.payload.step_no ?? 0);
          aiThinking.value = {
            stage,
            channel,
            stepNo: Number.isFinite(rawStepNo) ? Math.max(0, Math.trunc(rawStepNo)) : 0,
            startedAtMs: Date.now(),
          };
          return;
        }
        if (sseEvents.value.length >= 200) {
          sseEvents.value.shift();
        }
        sseEvents.value.push(item);

        if (item.event === 'step_trace') {
          aiThinking.value = null;
          triggerActionHighlight(item.payload);
        }

        if (item.event === 'file_downloaded') {
          const fid = typeof item.payload.file_id === 'string' ? item.payload.file_id.trim() : '';
          const fname = typeof item.payload.filename === 'string' ? item.payload.filename.trim() : '';
          const relPath = typeof item.payload.rel_path === 'string' ? item.payload.rel_path.trim() : '';
          const dlDir = typeof item.payload.download_dir === 'string' ? item.payload.download_dir.trim() : '';
          if (activeTask.value && fid && fname) {
            const curRcpt = (activeTask.value.receipt_summary || {}) as Record<string, unknown>;
            const prevFiles = Array.isArray(curRcpt.downloaded_files)
              ? (curRcpt.downloaded_files as Array<Record<string, unknown>>)
              : [];
            const exists = prevFiles.some((f) => String(f?.file_id || '') === fid);
            const nextFiles = exists
              ? prevFiles
              : [
                  ...prevFiles,
                  {
                    file_id: fid,
                    filename: fname,
                    rel_path: relPath,
                    size_bytes: Number(item.payload.size_bytes ?? 0) || 0,
                    sha256: typeof item.payload.sha256 === 'string' ? item.payload.sha256 : '',
                    source_url: typeof item.payload.source_url === 'string' ? item.payload.source_url : '',
                    captured_at_iso:
                      typeof item.payload.captured_at_iso === 'string' ? item.payload.captured_at_iso : '',
                  },
                ];
            activeTask.value = {
              ...activeTask.value,
              receipt_summary: {
                ...curRcpt,
                ...(dlDir ? { download_dir: dlDir } : {}),
                downloaded_files: nextFiles,
              },
            };
          }
          return;
        }

        if (item.event === 'subtask_updated') {
          const parentIdFromEvt =
            typeof item.payload.parent_task_id === 'string' && item.payload.parent_task_id.trim()
              ? item.payload.parent_task_id.trim()
              : activeDagParentId.value || taskId;
          activeDagParentId.value = parentIdFromEvt;
          void refreshDagSubtasks(parentIdFromEvt);
          if (
            item.payload.status === 'PENDING_HUMAN_APPROVAL' ||
            (typeof item.payload.waiting_approval_count === 'number' &&
              item.payload.waiting_approval_count > 0)
          ) {
            void refreshPendingApprovals().catch(() => undefined);
          }
          return;
        }

        const payloadStatus =
          typeof item.payload.status === 'string' ? item.payload.status : '';
        const payloadOrchMode =
          typeof item.payload.orchestration_mode === 'string'
            ? item.payload.orchestration_mode
            : '';
        const isTerminalEvent =
          item.event === 'task_completed' ||
          item.event === 'task_failed' ||
          item.event === 'circuit_broken' ||
          (item.event === 'task_status' &&
            Boolean(payloadStatus) &&
            (TERMINAL_TASK_STATUSES.has(payloadStatus) || isTerminalTaskStatus(payloadStatus)));

        if (
          item.event === 'plan_ready' ||
          item.event === 'clarification_required' ||
          item.event === 'takeover_required' ||
          item.event === 'l3_approval_required' ||
          item.event === 'security_alert' ||
          isTerminalEvent ||
          (item.event === 'task_status' &&
            Boolean(payloadStatus) &&
            payloadStatus !== 'RUNNING' &&
            payloadStatus !== 'QUEUED')
        ) {
          clearLiveFeedback();
        }

        if (item.event === 'task_status' && payloadStatus && activeTask.value) {
          const nextMode =
            payloadOrchMode === 'PARENT_DAG' ||
            payloadOrchMode === 'CHILD_SUBTASK' ||
            payloadOrchMode === 'SINGLE'
              ? payloadOrchMode
              : activeTask.value.orchestration_mode;
          activeTask.value = {
            ...activeTask.value,
            status: payloadStatus as TaskSummary['status'],
            orchestration_mode: nextMode,
          };
          syncManualTakeoverPending(activeTask.value);
          if (nextMode === 'PARENT_DAG') {
            aiThinking.value = null;
            activeDagParentId.value = taskId;
            if (wsClient) {
              wsClient.disconnect();
              wsClient = null;
              wsState.value = 'idle';
            }
            void refreshDagSubtasks(taskId);
          } else if (!TERMINAL_TASK_STATUSES.has(payloadStatus) && !isTerminalTaskStatus(payloadStatus)) {
            void ensureLiveWS(taskId).catch((err) => {
              streamNotice.value = err instanceof Error ? err.message : '直播连接重连失败';
            });
          }
        }
        if (
          item.event === 'task_status' &&
          payloadStatus &&
          manualTakeoverPendingTaskId.value === taskId &&
          payloadStatus !== 'RUNNING' &&
          payloadStatus !== 'QUEUED'
        ) {
          manualTakeoverPendingTaskId.value = null;
        }
        if (item.event === 'takeover_required') {
          if (manualTakeoverPendingTaskId.value === taskId) {
            manualTakeoverPendingTaskId.value = null;
          }
          const errMsg =
            typeof item.payload.error_message === 'string' ? item.payload.error_message.trim() : '';
          const reasonMsg =
            typeof item.payload.reason === 'string' ? item.payload.reason.trim() : '';
          const noticeText = errMsg || reasonMsg;
          if (noticeText) {
            if (
              errMsg ||
              reasonMsg === 'TAKEOVER_CHALLENGE_STILL_ACTIVE' ||
              reasonMsg === 'AUDIT_PERSISTENCE_FAILED'
            ) {
              controlAlert.value = noticeText;
            }
            streamNotice.value = noticeText;
            void refreshActiveTask();
          }
          void ensureLiveWS(taskId).catch((err) => {
            streamNotice.value = err instanceof Error ? err.message : '直播连接重连失败';
          });
        }
        if (isTerminalEvent) {
          if (manualTakeoverPendingTaskId.value === taskId) {
            manualTakeoverPendingTaskId.value = null;
          }
          resetStreamsForTaskSwitch();
        }
        const isSuspendStatus = Boolean(payloadStatus) && SUSPENDED_TASK_STATUSES.has(payloadStatus);
        const statusTriggeredRefresh =
          item.event === 'task_status' &&
          Boolean(payloadStatus) &&
          (payloadStatus === 'RUNNING' ||
            isSuspendStatus ||
            TERMINAL_TASK_STATUSES.has(payloadStatus) ||
            isTerminalTaskStatus(payloadStatus));
        if (isTerminalEvent) {
          const cleanupSeqAtTerminal = streamCleanupSeq;
          void Promise.allSettled([refreshActiveTask(), refreshPendingApprovals()]).then(() => {
            if (
              cleanupSeqAtTerminal === streamCleanupSeq &&
              activeTaskId.value === taskId &&
              activeTask.value &&
              !TERMINAL_TASK_STATUSES.has(activeTask.value.status) &&
              !isTerminalTaskStatus(activeTask.value.status)
            ) {
              scheduleTerminalRefreshFallback(taskId, 0);
            }
          });
        } else if (
          statusTriggeredRefresh ||
          item.event === 'security_alert' ||
          item.event === 'l3_approval_required' ||
          item.event === 'l3_approval_progressed' ||
          item.event === 'l3_approval_resolved' ||
          item.event === 'clarification_required' ||
          item.event === 'takeover_required' ||
          item.event === 'takeover_resumed' ||
          item.event === 'task_completed' ||
          item.event === 'task_failed' ||
          item.event === 'circuit_broken'
        ) {
          const eventApprovalId =
            typeof item.payload.approval_id === 'string' && item.payload.approval_id.trim()
              ? item.payload.approval_id.trim()
              : undefined;
          const expectedSuspendedStatus =
            item.event === 'l3_approval_required'
              ? 'PENDING_HUMAN_APPROVAL'
              : item.event === 'takeover_required'
                ? 'WAITING_HUMAN_TAKEOVER'
                : item.event === 'clarification_required'
                  ? 'NEEDS_CLARIFICATION'
                  : isSuspendStatus
                    ? payloadStatus
                    : undefined;
          void syncTaskAndApprovalsGuarded(taskId, {
            expectedApprovalId: eventApprovalId,
            expectedSuspendedStatus,
          });
        }
      },
    });
    sseClient = sse;
    await sse.connect();
    if (reqSeq !== selectTaskSeq) {
      if (sseClient === sse) {
        sse.disconnect();
        sseClient = null;
      }
      return;
    }

    if (activeTask.value?.orchestration_mode !== 'PARENT_DAG') {
      await ensureLiveWS(taskId, reqSeq);
    }
  }

  function changeViewMode(mode: LiveViewMode): void {
    viewMode.value = mode;
    wsClient?.setViewMode(mode);
  }

  function sendTakeoverClick(x: number, y: number): boolean {
    if (!isTakeoverUnlocked.value || !wsClient) return false;
    return wsClient.sendClick(x, y);
  }

  function sendTakeoverDrag(points: DragSamplePoint[]): boolean {
    if (!isTakeoverUnlocked.value || !wsClient) return false;
    return wsClient.sendDragPoints(points);
  }

  function sendTakeoverWheel(dx: number, dy: number): boolean {
    if (!isTakeoverUnlocked.value || !wsClient) return false;
    return wsClient.sendWheel(dx, dy);
  }

  function sendTakeoverKey(kind: 'key_down' | 'key_up', key: string): boolean {
    if (!isTakeoverUnlocked.value || !wsClient) return false;
    return wsClient.sendKey(kind, key);
  }

  function sendTakeoverText(text: string): boolean {
    if (!isTakeoverUnlocked.value || !wsClient) return false;
    return wsClient.sendTypeText(text);
  }

  async function createTaskAndFocus(payload: {
    instruction: string;
    profile_id: string;
    start_url: string;
    credential_id: string;
    tier: TierMode;
    files: File[];
    script_id?: string;
    script_params?: Record<string, string>;
    execution_strategy?: ExecutionStrategy;
    wait_for_initial_pause?: boolean;
  }): Promise<TaskSummary> {
    const task = await auth.client.createTask(payload);
    rerunDraft.value = null;
    await refreshTasks();
    await selectTask(task.task_id);
    return task;
  }

  async function submitClarification(
    taskId: string,
    answers: Record<string, string> | string,
    files: File[] = [],
  ): Promise<void> {
    const updated = await auth.client.clarifyTask(taskId, answers, files);
    activeTask.value = updated;
    syncManualTakeoverPending(updated);
    await refreshTasks();
  }

  async function requestTakeover(taskId: string): Promise<void> {
    takeoverRequesting.value = true;
    streamNotice.value = '正在暂停并切入人工接管...';
    try {
      const updated = await auth.client.requestTakeover(taskId);
      activeTask.value = updated;
      if (updated.status === 'RUNNING' || updated.status === 'QUEUED') {
        manualTakeoverPendingTaskId.value = taskId;
      } else {
        syncManualTakeoverPending(updated);
      }
      void ensureLiveWS(taskId).catch((err) => {
        streamNotice.value = err instanceof Error ? err.message : '直播连接重连失败';
      });
      await refreshTasks();
    } catch (err) {
      streamNotice.value = err instanceof Error ? err.message : '请求人工接管失败';
      throw err;
    } finally {
      takeoverRequesting.value = false;
    }
  }

  async function submitTakeoverComplete(taskId: string): Promise<void> {
    if (takeoverCompleting.value) return;
    takeoverCompleting.value = true;
    try {
      const updated = await auth.client.completeTakeover(taskId);
      activeTask.value = updated;
      syncManualTakeoverPending(updated);
      controlAlert.value = '';
      if (updated.status === 'WAITING_HUMAN_TAKEOVER') {
        streamNotice.value = '已收到交回请求，正在后台核验界面并恢复执行...';
      }
      await refreshTasks();
    } catch (err) {
      streamNotice.value = err instanceof Error ? err.message : '交回执行失败';
      throw err;
    } finally {
      takeoverCompleting.value = false;
    }
  }

  async function cancelActiveTask(taskId: string): Promise<void> {
    const updated = await auth.client.cancelTask(taskId);
    activeTask.value = updated;
    syncManualTakeoverPending(updated);
    await refreshTasks();
    if (activeDagParentId.value) {
      await refreshDagSubtasks();
    }
  }

  function prepareRerunFromTask(task: TaskSummary): void {
    rerunDraft.value = {
      sourceTaskId: task.task_id,
      instruction: task.instruction,
      profile_id: task.profile_id,
      credential_id: task.credential_id ?? '',
      tier: task.tier,
      requiresAttachmentReconfirm: true,
    };
  }

  async function submitApprovalDecision(
    approvalId: string,
    decision: 'APPROVE' | 'REJECT',
    comment: string,
  ): Promise<void> {
    approvalSubmitting.value = true;
    approvalError.value = '';
    approvalNotice.value = '';
    try {
      const res = await auth.client.decideApproval(approvalId, decision, comment);
      activeTask.value = res.task;
      const tIdx = tasks.value.findIndex((t) => t.task_id === res.task.task_id);
      if (tIdx >= 0) {
        tasks.value.splice(tIdx, 1, res.task);
      }
      const sIdx = dagSubtasks.value.findIndex((s) => s.task_id === res.task.task_id);
      if (sIdx >= 0) {
        dagSubtasks.value.splice(sIdx, 1, res.task);
      }
      const awaitingSecond =
        res.approval.status === 'AWAITING_SECOND_APPROVER' ||
        res.approval.approval_stage === 'AWAITING_SECOND_APPROVER';
      if (awaitingSecond) {
        approvalNotice.value = '首次确认已记录，等待第二位不同审批官完成二次复核会签。';
      } else {
        approvalNotice.value =
          decision === 'APPROVE' ? '提交前人工确认已同意并触发后续执行。' : '已拒绝本次动作并交由系统重新规划。';
        if (res.task.status === 'RUNNING') {
          void ensureLiveWS(res.task.task_id).catch(() => undefined);
        }
      }
      await refreshPendingApprovals(
        res.task.task_id,
        awaitingSecond ? approvalId : undefined,
        awaitingSecond ? undefined : { clearIfNoMatch: true },
      );
      if (activeApprovalId.value) {
        activeApprovalDetail.value = await auth.client.getApprovalDetail(activeApprovalId.value);
      }
      await refreshTasks();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        if (err.errorCode === 'TASK_CANCELLED') {
          approvalError.value = err.message || '任务已取消，终止提交前人工确认';
          await refreshPendingApprovals(undefined, undefined, { clearIfNoMatch: true });
          await refreshActiveTask();
          await refreshTasks();
          return;
        }
        if (
          (err.errorCode === 'L3_CHALLENGE_EXPIRED' || err.errorCode === 'L3_DOM_DRIFT_REISSUED') &&
          err.newApprovalId
        ) {
          approvalNotice.value =
            '页面状态已变化或确认单超时，系统已自动重新拍照签发新确认单，请核对最新局部截图与金额对账表后再次确认。';
          await refreshPendingApprovals();
          await selectApproval(err.newApprovalId);
          return;
        }
        if (
          err.errorCode === 'L3_REISSUE_FAILED_REQUIRES_REPLAN' ||
          err.errorCode === 'SESSION_EXPIRED_REQUIRES_RERUN'
        ) {
          approvalLockedStale.value = true;
          approvalError.value = err.message;
          await refreshPendingApprovals();
          await refreshActiveTask();
          return;
        }
      }
      approvalError.value = err instanceof Error ? err.message : '提交前人工确认提交失败';
    } finally {
      approvalSubmitting.value = false;
    }
  }

  return {
    allowlistProfiles,
    credentialOptions,
    scripts,
    tasks,
    activeTaskId,
    activeTask,
    activeDagParentId,
    dagSubtasks,
    dagDetail,
    pendingApprovals,
    activeApprovalId,
    activeApprovalDetail,
    approvalNotice,
    approvalError,
    approvalLockedStale,
    approvalSubmitting,
    viewMode,
    latestFrame,
    tailFrameUrl,
    tailFrameNotice,
    latestAxTreeCompact,
    sseState,
    wsState,
    sseEvents,
    aiThinking,
    lastActionHighlight,
    virtualCursor,
    streamNotice,
    controlAlert,
    takeoverRequesting,
    takeoverCompleting,
    manualTakeoverPendingTaskId,
    rerunDraft,
    pendingNotificationFocus,
    taskSubmitDraft,
    taskSubmitFiles,
    taskSubmitQrFile,
    taskScope,
    effectiveTaskScope,
    tenantPolicy,
    hiddenTaskIds,
    isTakeoverUnlocked,
    isActiveTaskCancellable,
    canOperateActiveTask,
    setTaskSubmitFiles,
    setTaskSubmitQrFile,
    resetTaskSubmitDraft,
    revokeTailFrameUrl,
    loadTenantPolicy,
    setTaskScope,
    syncHiddenTasksFromStorage,
    hideTask,
    hideAllTerminalTasks,
    unhideTask,
    clearHiddenTasks,
    loadInitialWorkspace,
    focusFromNotification,
    consumePendingNotificationFocus,
    refreshTasks,
    refreshActiveTask,
    refreshDagSubtasks,
    refreshPendingApprovals,
    selectTask,
    ensureLiveWS,
    selectApproval,
    changeViewMode,
    sendTakeoverClick,
    sendTakeoverDrag,
    sendTakeoverWheel,
    sendTakeoverKey,
    sendTakeoverText,
    createTaskAndFocus,
    submitClarification,
    requestTakeover,
    submitTakeoverComplete,
    cancelActiveTask,
    prepareRerunFromTask,
    submitApprovalDecision,
    cleanupStreams,
    resetMemoryTelemetry,
    resetWorkspace,
  };
});
