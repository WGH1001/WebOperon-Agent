<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import {
  cancelBulkCollectBackfillAll,
  cancelBulkCollectJob,
  cleanupBulkCollectJobs,
  createBulkCollectJob,
  deleteBulkCollectJob,
  downloadBulkCollectArchive,
  downloadBulkCollectFile,
  fetchBulkCollectBackfillAllStatus,
  fetchBulkCollectCatalog,
  fetchBulkCollectCredentialOptions,
  fetchBulkCollectJob,
  fetchBulkCollectJobs,
  fetchBulkCollectSchedule,
  retryBulkCollectJob,
  runBulkCollectScheduleNow,
  startBulkCollectBackfillAll,
  updateBulkCollectSchedule,
} from '../api/bulk_collect';
import { ApiError } from '../api/client';
import TopNavShell from '../components/TopNavShell.vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import type {
  BulkCollectBackfillAllStatus,
  BulkCollectCatalog,
  BulkCollectCleanupResult,
  BulkCollectItem,
  BulkCollectJob,
  BulkCollectRetryMode,
  BulkCollectSchedule,
  CredentialOption,
} from '../types/api';

const auth = useAuthStore();
const router = useRouter();

const catalog = ref<BulkCollectCatalog | null>(null);
const credentialOptions = ref<CredentialOption[]>([]);
const jobs = ref<BulkCollectJob[]>([]);
const activeJob = ref<BulkCollectJob | null>(null);
const loading = ref(false);
const cancelling = ref(false);
const retrying = ref(false);
const retryingReportKey = ref('');
const backfillingJobId = ref('');
const backfillBatch = ref<BulkCollectBackfillAllStatus | null>(null);
const backfillBatchStarting = ref(false);
const backfillBatchCancelling = ref(false);
const downloading = ref(false);
const detailsCollapsed = ref(false);
const historyCollapsed = ref(false);
type HistorySortMode = 'month_desc' | 'created_desc' | 'month_asc';
const historyYearFilter = ref<string>('all');
const historySort = ref<HistorySortMode>('month_desc');
const deleteConfirmJob = ref<BulkCollectJob | null>(null);
const deleteFilesChecked = ref(false);
const deletingJobId = ref('');
const cleanupLoading = ref(false);
const cleanupExecuting = ref(false);
const cleanupPreview = ref<BulkCollectCleanupResult | null>(null);
const cleanupNoticeMsg = ref('');
const errorMsg = ref('');
const successMsg = ref('');
const pollWarningMsg = ref('');
const pollDisconnected = ref(false);
const nowTickMs = ref(Date.now());
const activeJobSyncedAtMs = ref(Date.now());
let pollTimer: number | null = null;
let backfillPollTimer: number | null = null;
let elapsedTimer: number | null = null;
let isUnmounted = false;
let pollSeq = 0;
let backfillPollSeq = 0;
let pollFailureCount = 0;
const POLL_BACKOFF_MS = [3000, 5000, 10000] as const;

const form = reactive({
  targetMonth: '',
  areaCode: 'QY1201',
  subdir: '',
  biCred: '',
  posCred: '',
  ecCred: '',
});

const scheduleInfo = ref<BulkCollectSchedule | null>(null);
const scheduleSaving = ref(false);
const scheduleRunningNow = ref(false);
const scheduleErrorMsg = ref('');
const scheduleSuccessMsg = ref('');
const newScheduleTime = ref('');
const scheduleForm = reactive({
  enabled: false,
  runTimes: ['09:30', '16:30'] as string[],
  areaCode: 'QY1201',
  biCred: '',
  posCred: '',
  ecCred: '',
});

const HHMM_RE = /^(?:[01]\d|2[0-3]):[0-5]\d$/;

function applySchedule(sched: BulkCollectSchedule): void {
  scheduleInfo.value = sched;
  scheduleForm.enabled = Boolean(sched.enabled);
  scheduleForm.runTimes = sched.run_times?.length ? [...sched.run_times] : ['09:30', '16:30'];
  scheduleForm.areaCode = sched.area_code || 'QY1201';
  scheduleForm.biCred = sched.credentials?.bi || '';
  scheduleForm.posCred = sched.credentials?.pos || '';
  scheduleForm.ecCred = sched.credentials?.ec || '';
}

function scheduleStatusLabel(status: string | null | undefined): string {
  switch (status) {
    case 'triggered':
      return '已触发采集中';
    case 'completed':
      return '全部完成';
    case 'partial_failed':
      return '部分成功';
    case 'failed':
      return '执行失败';
    case 'cancelled':
      return '已中断';
    case 'skipped_running':
      return '已有作业运行中（已跳过）';
    default:
      return '尚未触发';
  }
}

function scheduleStatusBadgeClass(status: string | null | undefined): string {
  switch (status) {
    case 'completed':
      return 'badge-ok';
    case 'failed':
      return 'badge-danger';
    case 'partial_failed':
    case 'skipped_running':
    case 'cancelled':
      return 'badge-warn';
    case 'triggered':
      return 'badge-sky';
    default:
      return 'badge-muted';
  }
}

function formatBeijingDateTime(raw: string | null | undefined): string {
  if (!raw) {
    return '-';
  }
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) {
    return raw;
  }
  const bjMs = d.getTime() + 8 * 3600 * 1000;
  const bj = new Date(bjMs);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${bj.getUTCFullYear()}-${pad(bj.getUTCMonth() + 1)}-${pad(bj.getUTCDate())} ${pad(bj.getUTCHours())}:${pad(bj.getUTCMinutes())}:${pad(bj.getUTCSeconds())}`;
}

function credentialDisplayName(credId: string): string {
  const clean = String(credId || '').trim();
  if (!clean) {
    return '未绑定';
  }
  const found = credentialOptions.value.find((o) => o.credential_id === clean);
  return found ? found.display_name : clean;
}

const scheduleCredentialsReady = computed(() =>
  Boolean(scheduleForm.biCred.trim() && scheduleForm.posCred.trim() && scheduleForm.ecCred.trim()),
);

const savedScheduleCredentialsReady = computed(() => {
  const creds = scheduleInfo.value?.credentials;
  return Boolean(creds?.bi?.trim() && creds?.pos?.trim() && creds?.ec?.trim());
});

function addScheduleTime(): void {
  scheduleErrorMsg.value = '';
  const val = newScheduleTime.value.trim();
  if (!HHMM_RE.test(val)) {
    scheduleErrorMsg.value = '请输入 24 小时制时刻（格式 HH:MM，如 09:30）';
    return;
  }
  if (scheduleForm.runTimes.includes(val)) {
    scheduleErrorMsg.value = `时刻 ${val} 已存在`;
    return;
  }
  if (scheduleForm.runTimes.length >= 4) {
    scheduleErrorMsg.value = '每日最多配置 4 个执行时刻';
    return;
  }
  scheduleForm.runTimes = [...scheduleForm.runTimes, val].sort();
  newScheduleTime.value = '';
}

function removeScheduleTime(target: string): void {
  if (scheduleForm.runTimes.length <= 1) {
    scheduleErrorMsg.value = '至少需保留 1 个执行时刻';
    return;
  }
  scheduleErrorMsg.value = '';
  scheduleForm.runTimes = scheduleForm.runTimes.filter((t) => t !== target);
}

function copyCurrentFormToSchedule(): void {
  scheduleErrorMsg.value = '';
  scheduleSuccessMsg.value = '';
  scheduleForm.areaCode = form.areaCode.trim() || catalog.value?.area_code_default || 'QY1201';
  scheduleForm.biCred = form.biCred;
  scheduleForm.posCred = form.posCred;
  scheduleForm.ecCred = form.ecCred;
  scheduleSuccessMsg.value = '已引用当前所选区域与 BI / POS / EC 托管账号，请点击「保存定时配置」生效';
}

async function refreshSchedule(): Promise<void> {
  try {
    const sched = await fetchBulkCollectSchedule();
    if (sched && typeof sched === 'object') {
      applySchedule(sched);
    }
  } catch {
    // 定时配置读取失败不影响手动一键采集使用
  }
}

async function saveSchedule(): Promise<void> {
  if (!auth.isAdmin || scheduleSaving.value) {
    return;
  }
  scheduleErrorMsg.value = '';
  scheduleSuccessMsg.value = '';
  if (!scheduleForm.runTimes.length) {
    scheduleErrorMsg.value = '至少需保留 1 个执行时刻';
    return;
  }
  if (scheduleForm.enabled && !scheduleCredentialsReady.value) {
    scheduleErrorMsg.value = '启用定时采集前请先绑定 BI / POS / EC 三个托管账号';
    return;
  }
  scheduleSaving.value = true;
  try {
    const saved = await updateBulkCollectSchedule({
      enabled: scheduleForm.enabled,
      run_times: [...scheduleForm.runTimes],
      area_code: scheduleForm.areaCode.trim() || 'QY1201',
      credentials: {
        bi: scheduleForm.biCred.trim(),
        pos: scheduleForm.posCred.trim(),
        ec: scheduleForm.ecCred.trim(),
      },
      month_strategy: 'auto_t_minus_1',
    });
    applySchedule(saved);
    scheduleSuccessMsg.value = saved.enabled
      ? `已保存并启用定时自动采集（每日 ${saved.run_times.join('、')} 北京时间）`
      : '已保存定时采集配置（当前已停用）';
  } catch (err) {
    scheduleErrorMsg.value = err instanceof ApiError ? err.message : '保存定时配置失败';
  } finally {
    scheduleSaving.value = false;
  }
}

async function triggerScheduleRunNow(): Promise<void> {
  if (!auth.isAdmin || scheduleRunningNow.value) {
    return;
  }
  scheduleErrorMsg.value = '';
  scheduleSuccessMsg.value = '';
  scheduleRunningNow.value = true;
  try {
    const res = await runBulkCollectScheduleNow();
    if (res.schedule) {
      applySchedule(res.schedule);
    }
    if (res.job) {
      activeJob.value = res.job;
      detailsCollapsed.value = false;
      syncJobIntoHistory(res.job);
      if (shouldPollJob(res.job)) {
        schedulePoll(res.job.job_id);
      }
    }
    scheduleSuccessMsg.value = `已按跨月规则立即试跑 ${res.target_month} 批量采集（作业 ${res.job.job_id}）`;
    await refreshJobs();
  } catch (err) {
    scheduleErrorMsg.value = err instanceof ApiError ? err.message : '立即试跑失败';
  } finally {
    scheduleRunningNow.value = false;
  }
}

const TERMINAL_JOB = new Set(['completed', 'partial_failed', 'failed', 'cancelled']);

function isJobRunning(job: BulkCollectJob | null | undefined): boolean {
  const st = job?.status || '';
  return st === 'queued' || st === 'running';
}

function hasPendingAutoRetry(job: BulkCollectJob | null | undefined): boolean {
  return Boolean(job && job.status === 'partial_failed' && job.auto_retry_scheduled_at);
}

function shouldPollJob(job: BulkCollectJob | null | undefined): boolean {
  return isJobRunning(job) || hasPendingAutoRetry(job);
}

function missingCatalogCount(job: BulkCollectJob | null | undefined): number {
  return Array.isArray(job?.missing_catalog_keys) ? job.missing_catalog_keys.length : 0;
}

function emptyDataCount(job: BulkCollectJob | null | undefined): number {
  if (!job) {
    return 0;
  }
  if (typeof job.empty_data_count === 'number') {
    return Math.max(0, job.empty_data_count);
  }
  if (Array.isArray(job.empty_data_reports)) {
    return job.empty_data_reports.length;
  }
  return 0;
}

function emptyDataTooltip(job: BulkCollectJob | null | undefined): string {
  const names = Array.isArray(job?.empty_data_reports) ? job.empty_data_reports : [];
  if (!names.length) {
    return '存在仅表头无数据行的报表，展开详情可查看并单独重采';
  }
  return `仅表头无数据行：${names.join('、')}`;
}

function canBackfillMissing(job: BulkCollectJob | null | undefined): boolean {
  return Boolean(
    job &&
      TERMINAL_JOB.has(job.status) &&
      missingCatalogCount(job) > 0 &&
      auth.canCreateTask,
  );
}

const missingBackfillMonthCount = computed(() => {
  const byGroup = new Map<string, BulkCollectJob[]>();
  for (const job of jobs.value) {
    if (!TERMINAL_JOB.has(job.status)) {
      continue;
    }
    const monthKey = String(job.target_month || '').trim();
    if (!monthKey) {
      continue;
    }
    const areaKey = String(job.area_code || 'QY1201').trim() || 'QY1201';
    const gKey = `${monthKey}::${areaKey}`;
    const arr = byGroup.get(gKey) ?? [];
    arr.push(job);
    byGroup.set(gKey, arr);
  }
  let count = 0;
  for (const group of byGroup.values()) {
    const hasFullComplete = group.some(
      (j) =>
        j.status === 'completed' &&
        j.summary.total > 0 &&
        j.summary.success === j.summary.total &&
        missingCatalogCount(j) === 0,
    );
    if (hasFullComplete) {
      continue;
    }
    if (group.some((j) => missingCatalogCount(j) > 0)) {
      count += 1;
    }
  }
  return count;
});

const backfillBatchProgressStep = computed(() => {
  const st = backfillBatch.value;
  if (!st || st.total <= 0) {
    return 0;
  }
  const finished = st.completed_count + st.failed_count + st.cancelled_count;
  return Math.min(st.total, finished + 1);
});

function extractJobYear(job: BulkCollectJob): string {
  const m = /^(\d{4})-/.exec(String(job.target_month || '').trim());
  if (m?.[1]) {
    return m[1];
  }
  const c = /^(\d{4})-/.exec(String(job.created_at || '').trim());
  return c?.[1] || '';
}

function parseCreatedAtMs(raw: string | null | undefined): number {
  if (!raw) {
    return 0;
  }
  const ms = Date.parse(raw);
  return Number.isNaN(ms) ? 0 : ms;
}

const availableHistoryYears = computed(() => {
  const years = new Set<string>();
  for (const job of jobs.value) {
    const y = extractJobYear(job);
    if (y) {
      years.add(y);
    }
  }
  return Array.from(years).sort((a, b) => b.localeCompare(a));
});

watch(availableHistoryYears, (years) => {
  if (historyYearFilter.value !== 'all' && !years.includes(historyYearFilter.value)) {
    historyYearFilter.value = 'all';
  }
});

const displayedHistoryJobs = computed(() => {
  const year = historyYearFilter.value;
  const filtered =
    year === 'all'
      ? [...jobs.value]
      : jobs.value.filter((job) => extractJobYear(job) === year);

  const mode = historySort.value;
  filtered.sort((a, b) => {
    const monthA = String(a.target_month || '');
    const monthB = String(b.target_month || '');
    const timeA = parseCreatedAtMs(a.created_at);
    const timeB = parseCreatedAtMs(b.created_at);
    if (mode === 'created_desc') {
      if (timeB !== timeA) {
        return timeB - timeA;
      }
      return monthB.localeCompare(monthA);
    }
    if (mode === 'month_asc') {
      const cmp = monthA.localeCompare(monthB);
      if (cmp !== 0) {
        return cmp;
      }
      return timeB - timeA;
    }
    const cmp = monthB.localeCompare(monthA);
    if (cmp !== 0) {
      return cmp;
    }
    return timeB - timeA;
  });
  return filtered;
});

const isRunning = computed(() => isJobRunning(activeJob.value));

const isTerminal = computed(() => {
  const st = activeJob.value?.status || '';
  return TERMINAL_JOB.has(st);
});

const isAutoRetryScheduled = computed(() => hasPendingAutoRetry(activeJob.value));

const isAutoRetryRunning = computed(() => {
  const job = activeJob.value;
  if (!job || !isJobRunning(job)) {
    return false;
  }
  return Number(job.auto_retry_count || 0) > 0 && Number(job.auto_retry_max || 0) > 0;
});

const autoRetryNextRound = computed(() => Number(activeJob.value?.auto_retry_count || 0) + 1);

const autoRetryTotalRounds = computed(() =>
  Math.max(autoRetryNextRound.value, Number(activeJob.value?.auto_retry_max || 0)),
);

const autoRetryBannerText = computed(() => {
  const job = activeJob.value;
  if (!job) {
    return '';
  }
  if (isAutoRetryScheduled.value) {
    const atText = formatBeijingDateTime(job.auto_retry_scheduled_at);
    return `第 ${autoRetryNextRound.value}/${autoRetryTotalRounds.value} 轮自动补采已排程（预计北京时间 ${atText} 自动重试未成功报表）`;
  }
  if (isAutoRetryRunning.value) {
    const curRound = Number(job.auto_retry_count || 0);
    const maxRounds = Math.max(curRound, Number(job.auto_retry_max || 0));
    return `第 ${curRound}/${maxRounds} 轮自动补采进行中，正在原地补采未成功报表…`;
  }
  return '';
});

const hasRetryableItems = computed(() => {
  const job = activeJob.value;
  if (!job || !TERMINAL_JOB.has(job.status)) {
    return false;
  }
  if (
    job.summary.failed > 0 ||
    (job.summary.cancelled ?? 0) > 0 ||
    (job.summary.pending ?? 0) > 0
  ) {
    return true;
  }
  return job.reports.some((r) => r.status !== 'success');
});

const progressPercent = computed(() => {
  const job = activeJob.value;
  if (!job || !job.total) {
    return 0;
  }
  const done = job.summary.success + job.summary.failed + (job.summary.cancelled ?? 0);
  return Math.min(100, Math.round((done / job.total) * 100));
});

const DEFAULT_CATALOG_TOTAL = 25;
const STANDARD_MONTH_RE = /^\d{4}-(0[1-9]|1[0-2])$/;

function normalizeTargetMonthInput(raw: string): string {
  const trimmed = String(raw || '').trim();
  const m = /^(\d{4})-(\d{1,2})$/.exec(trimmed);
  if (!m) {
    return trimmed;
  }
  const monthNum = Number(m[2]);
  if (monthNum < 1 || monthNum > 12) {
    return trimmed;
  }
  return `${m[1]}-${String(monthNum).padStart(2, '0')}`;
}

function normalizeFormTargetMonth(): void {
  const normalized = normalizeTargetMonthInput(form.targetMonth);
  if (STANDARD_MONTH_RE.test(normalized) && normalized !== form.targetMonth) {
    form.targetMonth = normalized;
  }
}

const canSubmit = computed(() => {
  const normalizedMonth = normalizeTargetMonthInput(form.targetMonth);
  return (
    !loading.value &&
    STANDARD_MONTH_RE.test(normalizedMonth) &&
    Boolean(form.biCred && form.posCred && form.ecCred) &&
    Boolean(auth.canCreateTask)
  );
});

function itemStatusLabel(status: string): string {
  switch (status) {
    case 'success':
      return '已完成';
    case 'failed':
      return '失败';
    case 'cancelled':
      return '已中断';
    case 'running':
      return '采集中';
    default:
      return '等待中';
  }
}

function itemStatusBadgeClass(status: string): string {
  switch (status) {
    case 'success':
      return 'badge-ok';
    case 'failed':
      return 'badge-danger';
    case 'cancelled':
      return 'badge-warn';
    default:
      return 'badge-sky';
  }
}

function jobStatusLabel(status: string): string {
  switch (status) {
    case 'completed':
      return '全部完成';
    case 'partial_failed':
      return '部分成功';
    case 'failed':
      return '采集失败';
    case 'cancelled':
      return '已中断';
    case 'running':
      return '采集中';
    default:
      return '排队中';
  }
}

function periodLabel(period: string): string {
  return period === 'prior' ? '同期' : '当期';
}

function formatSize(bytes: number | null | undefined): string {
  const value = Number(bytes || 0);
  if (!value) {
    return '-';
  }
  if (value >= 1024 * 1024) {
    return `${(value / 1024 / 1024).toFixed(2)} MB`;
  }
  if (value >= 1024) {
    return `${(value / 1024).toFixed(1)} KB`;
  }
  return `${value} B`;
}

function formatStorageBytes(bytes: number | null | undefined): string {
  const value = Math.max(0, Number(bytes || 0));
  if (value >= 1024 * 1024 * 1024) {
    return `${(value / 1024 / 1024 / 1024).toFixed(2)} GB`;
  }
  if (value >= 1024 * 1024) {
    return `${(value / 1024 / 1024).toFixed(2)} MB`;
  }
  if (value >= 1024) {
    return `${(value / 1024).toFixed(1)} KB`;
  }
  return `${value} B`;
}

function formatDuration(ms: number | null | undefined): string {
  const value = Number(ms || 0);
  if (!value) {
    return '-';
  }
  return value >= 1000 ? `${(value / 1000).toFixed(1)} s` : `${value} ms`;
}

function formatClockDuration(ms: number | null | undefined): string {
  const safeMs = Math.max(0, Number(ms || 0));
  const totalSec = Math.floor(safeMs / 1000);
  const hours = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  const pad = (n: number) => String(n).padStart(2, '0');
  return hours > 0 ? `${pad(hours)}:${pad(mins)}:${pad(secs)}` : `${pad(mins)}:${pad(secs)}`;
}

function jobTotalDurationMs(
  job: BulkCollectJob | null | undefined,
  nowMs = nowTickMs.value,
  isActive = false,
): number {
  if (!job) {
    return 0;
  }
  const reported = Math.max(0, Number(job.total_duration_ms || 0));
  if (isJobRunning(job)) {
    if (isActive && reported > 0) {
      return reported + Math.max(0, nowMs - activeJobSyncedAtMs.value);
    }
    if (job.started_at) {
      const startMs = Date.parse(job.started_at);
      if (!Number.isNaN(startMs)) {
        return Math.max(reported, Math.max(0, nowMs - startMs));
      }
    }
    return reported;
  }
  if (reported > 0) {
    return reported;
  }
  if (job.started_at && job.finished_at) {
    const s = Date.parse(job.started_at);
    const e = Date.parse(job.finished_at);
    if (!Number.isNaN(s) && !Number.isNaN(e)) {
      return Math.max(0, e - s);
    }
  }
  return 0;
}

const activeJobElapsedMs = computed(() => jobTotalDurationMs(activeJob.value, nowTickMs.value, true));

watch(
  activeJob,
  () => {
    const now = Date.now();
    activeJobSyncedAtMs.value = now;
    nowTickMs.value = now;
  },
  { flush: 'sync' },
);

function syncElapsedTimer(running: boolean): void {
  if (running) {
    nowTickMs.value = Date.now();
    if (elapsedTimer === null) {
      elapsedTimer = window.setInterval(() => {
        nowTickMs.value = Date.now();
      }, 1000);
    }
  } else if (elapsedTimer !== null) {
    window.clearInterval(elapsedTimer);
    elapsedTimer = null;
  }
}

watch(isRunning, (running) => {
  syncElapsedTimer(running);
}, { immediate: true });

function formatTime(raw: string | null | undefined): string {
  if (!raw) {
    return '-';
  }
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) {
    return raw;
  }
  return d.toLocaleString('zh-CN', { hour12: false });
}

function guessCredential(kind: 'bi' | 'pos' | 'ec', options: CredentialOption[]): string {
  if (!options.length) {
    return '';
  }
  const keywords: Record<string, RegExp> = {
    bi: /(^|[^a-z])(bi|fine|finer)|帆软|报表/i,
    pos: /pos|收银|门店/i,
    ec: /(^|[^a-z])ec([^a-z]|$)|企微|社群/i,
  };
  const matched = options.find((o) => keywords[kind].test(`${o.display_name} ${o.credential_id}`));
  return matched ? matched.credential_id : '';
}

function stopPolling(): void {
  pollSeq += 1;
  if (pollTimer !== null) {
    window.clearTimeout(pollTimer);
    pollTimer = null;
  }
}

function stopBackfillPolling(): void {
  backfillPollSeq += 1;
  if (backfillPollTimer !== null) {
    window.clearTimeout(backfillPollTimer);
    backfillPollTimer = null;
  }
}

function scheduleBackfillPoll(delayMs = 1500): void {
  if (isUnmounted) {
    return;
  }
  stopBackfillPolling();
  const mySeq = backfillPollSeq;
  backfillPollTimer = window.setTimeout(() => {
    void pollBackfillBatch(mySeq);
  }, delayMs);
}

async function pollBackfillBatch(seq: number): Promise<void> {
  if (isUnmounted || seq !== backfillPollSeq) {
    return;
  }
  try {
    const status = await fetchBulkCollectBackfillAllStatus();
    if (isUnmounted || seq !== backfillPollSeq) {
      return;
    }
    backfillBatch.value = status;
    await refreshJobs();
    if (isUnmounted || seq !== backfillPollSeq) {
      return;
    }
    if (activeJob.value) {
      const updatedActive = jobs.value.find((j) => j.job_id === activeJob.value?.job_id);
      if (updatedActive) {
        activeJob.value = updatedActive;
      }
    }
    if (status.running) {
      scheduleBackfillPoll();
      return;
    }
    stopBackfillPolling();
    await refreshSchedule();
    if (status.total > 0) {
      if (status.cancelled_count > 0) {
        successMsg.value = `已中止批量补采队列（已完成 ${status.completed_count}/${status.total} 个月，已中止 ${status.cancelled_count} 个月）`;
      } else if (status.failed_count > 0) {
        successMsg.value = `批量补采全部缺失月已结束：成功 ${status.completed_count} 个月，失败 ${status.failed_count} 个月`;
      } else {
        successMsg.value = `批量补采全部缺失月已完成：共补齐 ${status.completed_count} 个月`;
      }
    }
  } catch {
    if (isUnmounted || seq !== backfillPollSeq) {
      return;
    }
    scheduleBackfillPoll(3000);
  }
}

async function refreshBackfillBatchStatus(): Promise<void> {
  if (!auth.canCreateTask) {
    return;
  }
  try {
    const status = await fetchBulkCollectBackfillAllStatus();
    if (isUnmounted) {
      return;
    }
    if (status && typeof status === 'object') {
      backfillBatch.value = status;
      if (status.running) {
        scheduleBackfillPoll();
      }
    }
  } catch {
    // 批量补采状态查询失败不影响主采集流程
  }
}

async function handleStartBackfillAll(): Promise<void> {
  if (
    !auth.canCreateTask ||
    backfillBatchStarting.value ||
    backfillBatch.value?.running ||
    isRunning.value
  ) {
    return;
  }
  backfillBatchStarting.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    let status: BulkCollectBackfillAllStatus;
    try {
      status = await startBulkCollectBackfillAll();
    } catch (firstErr) {
      const canSupplyCreds = Boolean(form.biCred && form.posCred && form.ecCred);
      if (
        firstErr instanceof ApiError &&
        firstErr.status === 409 &&
        firstErr.message.includes('托管账号') &&
        canSupplyCreds
      ) {
        status = await startBulkCollectBackfillAll({
          bi: form.biCred,
          pos: form.posCred,
          ec: form.ecCred,
        });
      } else {
        throw firstErr;
      }
    }
    backfillBatch.value = status;
    successMsg.value = `已启动串行补采队列（共 ${status.total} 个缺失月，按月份倒序逐月执行）`;
    if (status.running) {
      scheduleBackfillPoll();
    } else {
      await Promise.all([refreshJobs(), refreshSchedule()]);
    }
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '启动批量补采全部缺失月失败';
  } finally {
    backfillBatchStarting.value = false;
  }
}

async function handleCancelBackfillAll(): Promise<void> {
  if (!backfillBatch.value?.running || backfillBatchCancelling.value) {
    return;
  }
  backfillBatchCancelling.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const status = await cancelBulkCollectBackfillAll();
    backfillBatch.value = status;
    stopBackfillPolling();
    successMsg.value = `已中止批量补采队列（已完成 ${status.completed_count}/${status.total} 个月）`;
    await Promise.all([refreshJobs(), refreshSchedule()]);
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '中止批量补采队列失败';
  } finally {
    backfillBatchCancelling.value = false;
  }
}

function stopElapsedTimer(): void {
  if (elapsedTimer !== null) {
    window.clearInterval(elapsedTimer);
    elapsedTimer = null;
  }
}

function schedulePoll(jobId: string, delayMs = 1500): void {
  if (isUnmounted) {
    return;
  }
  stopPolling();
  const mySeq = pollSeq;
  pollTimer = window.setTimeout(() => {
    void pollJob(jobId, mySeq);
  }, delayMs);
}

function reconnectPolling(): void {
  const job = activeJob.value;
  if (!job || isUnmounted) {
    return;
  }
  pollFailureCount = 0;
  pollDisconnected.value = false;
  pollWarningMsg.value = '';
  errorMsg.value = '';
  stopPolling();
  const mySeq = pollSeq;
  void pollJob(job.job_id, mySeq);
}

function syncJobIntoHistory(job: BulkCollectJob): void {
  const idx = jobs.value.findIndex((item) => item.job_id === job.job_id);
  if (idx >= 0) {
    jobs.value[idx] = {
      ...jobs.value[idx],
      status: job.status,
      summary: { ...job.summary },
      total: job.total,
      success_count: job.success_count,
      failed_count: job.failed_count,
      cancelled_count: job.cancelled_count,
      auto_retry_count: job.auto_retry_count,
      auto_retry_max: job.auto_retry_max,
      auto_retry_scheduled_at: job.auto_retry_scheduled_at,
      period_anchor_at: job.period_anchor_at,
      period_window: job.period_window,
      missing_catalog_keys: job.missing_catalog_keys,
      empty_data_count: job.empty_data_count,
      empty_data_reports: job.empty_data_reports,
      total_duration_ms: job.total_duration_ms,
      started_at: job.started_at,
      finished_at: job.finished_at,
      archive_ready: job.archive_ready,
      reports: job.reports,
    };
  } else {
    jobs.value = [job, ...jobs.value];
  }
}

async function pollJob(jobId: string, seq: number): Promise<void> {
  if (isUnmounted || seq !== pollSeq) {
    return;
  }
  try {
    const job = await fetchBulkCollectJob(jobId);
    if (isUnmounted || seq !== pollSeq) {
      return;
    }
    pollFailureCount = 0;
    pollDisconnected.value = false;
    pollWarningMsg.value = '';
    if (activeJob.value?.job_id === jobId) {
      activeJob.value = job;
    }
    syncJobIntoHistory(job);
    if (!shouldPollJob(job)) {
      stopPolling();
      void refreshJobs();
      void refreshSchedule();
      return;
    }
    schedulePoll(jobId);
  } catch (err) {
    if (isUnmounted || seq !== pollSeq) {
      return;
    }
    const isTerminalAuthOrMissing =
      err instanceof ApiError && (err.status === 401 || err.status === 404);
    if (isTerminalAuthOrMissing) {
      stopPolling();
      pollDisconnected.value = false;
      pollWarningMsg.value = '';
      errorMsg.value = err.message;
      return;
    }
    if (pollFailureCount < POLL_BACKOFF_MS.length) {
      const waitMs = POLL_BACKOFF_MS[pollFailureCount];
      pollFailureCount += 1;
      pollWarningMsg.value = `进度轮询暂时抖动，${Math.round(waitMs / 1000)} 秒后自动重连（第 ${pollFailureCount}/${POLL_BACKOFF_MS.length} 次）…`;
      schedulePoll(jobId, waitMs);
      return;
    }
    stopPolling();
    pollDisconnected.value = true;
    pollWarningMsg.value = '';
    errorMsg.value =
      err instanceof ApiError
        ? `${err.message}（连续重连失败，可点击「重新连接」继续跟踪进度）`
        : '获取采集进度连续失败，网络恢复后可点击「重新连接」继续跟踪进度';
  }
}

async function refreshJobs(): Promise<void> {
  try {
    const resp = await fetchBulkCollectJobs();
    jobs.value = resp.jobs || [];
  } catch {
    // 历史列表加载失败不影响当前采集展示
  }
}

async function loadInitial(): Promise<void> {
  errorMsg.value = '';
  try {
    const [cat, opts] = await Promise.all([
      fetchBulkCollectCatalog(),
      fetchBulkCollectCredentialOptions(),
    ]);
    catalog.value = cat;
    credentialOptions.value = opts;
    form.targetMonth = cat.target_month_default;
    form.areaCode = cat.area_code_default || 'QY1201';
    form.biCred = guessCredential('bi', opts);
    form.posCred = guessCredential('pos', opts);
    form.ecCred = guessCredential('ec', opts);
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '加载采集配置失败';
  }
  await Promise.all([refreshJobs(), refreshSchedule(), refreshBackfillBatchStatus()]);
  if (!activeJob.value && jobs.value.length > 0) {
    const running = jobs.value.find((j) => shouldPollJob(j));
    if (running) {
      activeJob.value = running;
      detailsCollapsed.value = false;
      schedulePoll(running.job_id);
    } else {
      const latestHistorical = displayedHistoryJobs.value[0] ?? jobs.value[0];
      activeJob.value = latestHistorical;
      detailsCollapsed.value = true;
    }
  }
}

async function submitJob(): Promise<void> {
  if (!canSubmit.value) {
    return;
  }
  const normalizedMonth = normalizeTargetMonthInput(form.targetMonth);
  if (STANDARD_MONTH_RE.test(normalizedMonth)) {
    form.targetMonth = normalizedMonth;
  }
  loading.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const job = await createBulkCollectJob({
      target_month: normalizedMonth,
      area_code: form.areaCode.trim() || catalog.value?.area_code_default || 'QY1201',
      subdir: form.subdir.trim(),
      credentials: {
        bi: form.biCred,
        pos: form.posCred,
        ec: form.ecCred,
      },
    });
    activeJob.value = job;
    detailsCollapsed.value = false;
    successMsg.value = `已启动 ${job.target_month} 批量采集（共 ${job.total} 份报表）`;
    if (shouldPollJob(job)) {
      schedulePoll(job.job_id);
    }
    await Promise.all([refreshJobs(), refreshSchedule(), refreshBackfillBatchStatus()]);
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '启动批量采集失败';
  } finally {
    loading.value = false;
  }
}

function selectHistoryJob(job: BulkCollectJob): void {
  activeJob.value = job;
  detailsCollapsed.value = !shouldPollJob(job);
  pollFailureCount = 0;
  pollDisconnected.value = false;
  pollWarningMsg.value = '';
  stopPolling();
  if (shouldPollJob(job)) {
    schedulePoll(job.job_id);
  }
}

function toggleDetails(): void {
  detailsCollapsed.value = !detailsCollapsed.value;
}

function toggleHistoryPanel(): void {
  historyCollapsed.value = !historyCollapsed.value;
}

async function handleCancelJob(): Promise<void> {
  const job = activeJob.value;
  if (!job || (!isJobRunning(job) && !hasPendingAutoRetry(job)) || cancelling.value) {
    return;
  }
  const cancellingAutoRetryOnly = !isJobRunning(job) && hasPendingAutoRetry(job);
  cancelling.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const updated = await cancelBulkCollectJob(job.job_id);
    activeJob.value = updated;
    stopPolling();
    successMsg.value = cancellingAutoRetryOnly
      ? `已取消作业 ${updated.job_id} 的自动补采排程，已成功文件已保留`
      : `已中断采集作业 ${updated.job_id}，已成功文件已保留`;
    await Promise.all([refreshJobs(), refreshSchedule(), refreshBackfillBatchStatus()]);
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '中断采集作业失败';
  } finally {
    cancelling.value = false;
  }
}

async function handleRetryJob(mode: BulkCollectRetryMode): Promise<void> {
  const job = activeJob.value;
  if (!job || isJobRunning(job) || retrying.value) {
    return;
  }
  retrying.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const nextJob = await retryBulkCollectJob(job.job_id, mode);
    activeJob.value = nextJob;
    detailsCollapsed.value = false;
    successMsg.value =
      mode === 'failed_only'
        ? `已启动仅重试失败项（作业 ${nextJob.job_id}）`
        : `已启动重新全量采集（新作业 ${nextJob.job_id}）`;
    if (shouldPollJob(nextJob)) {
      schedulePoll(nextJob.job_id);
    }
    await Promise.all([refreshJobs(), refreshSchedule(), refreshBackfillBatchStatus()]);
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '重采启动失败';
  } finally {
    retrying.value = false;
  }
}

async function handleBackfillMissing(targetJob?: BulkCollectJob): Promise<void> {
  const job = targetJob ?? activeJob.value;
  if (
    !job ||
    !canBackfillMissing(job) ||
    isJobRunning(job) ||
    retrying.value ||
    Boolean(backfillingJobId.value)
  ) {
    return;
  }
  const missingCnt = missingCatalogCount(job);
  backfillingJobId.value = job.job_id;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    let nextJob: BulkCollectJob;
    try {
      nextJob = await retryBulkCollectJob(job.job_id, 'missing_catalog');
    } catch (firstErr) {
      const canSupplyCreds = Boolean(form.biCred && form.posCred && form.ecCred);
      if (
        firstErr instanceof ApiError &&
        firstErr.status === 409 &&
        firstErr.message.includes('托管账号') &&
        canSupplyCreds
      ) {
        nextJob = await retryBulkCollectJob(job.job_id, 'missing_catalog', {
          credentials: {
            bi: form.biCred,
            pos: form.posCred,
            ec: form.ecCred,
          },
        });
      } else {
        throw firstErr;
      }
    }
    activeJob.value = nextJob;
    detailsCollapsed.value = false;
    pollFailureCount = 0;
    pollDisconnected.value = false;
    pollWarningMsg.value = '';
    syncJobIntoHistory(nextJob);
    successMsg.value = `已启动补采新增表（+${missingCnt}，作业 ${nextJob.job_id}）`;
    if (shouldPollJob(nextJob)) {
      schedulePoll(nextJob.job_id);
    }
    await Promise.all([refreshJobs(), refreshSchedule(), refreshBackfillBatchStatus()]);
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '补采新增表启动失败';
  } finally {
    backfillingJobId.value = '';
  }
}

async function handleRetrySingleReport(reportKey: string): Promise<void> {
  const job = activeJob.value;
  if (!job || isJobRunning(job) || retrying.value || Boolean(retryingReportKey.value)) {
    return;
  }
  retryingReportKey.value = reportKey;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    let nextJob: BulkCollectJob;
    try {
      nextJob = await retryBulkCollectJob(job.job_id, 'failed_only', {
        reportKeys: [reportKey],
      });
    } catch (firstErr) {
      const canSupplyCreds = Boolean(form.biCred && form.posCred && form.ecCred);
      if (firstErr instanceof ApiError && firstErr.status === 409 && canSupplyCreds) {
        nextJob = await retryBulkCollectJob(job.job_id, 'failed_only', {
          reportKeys: [reportKey],
          credentials: {
            bi: form.biCred,
            pos: form.posCred,
            ec: form.ecCred,
          },
        });
      } else {
        throw firstErr;
      }
    }
    activeJob.value = nextJob;
    detailsCollapsed.value = false;
    pollFailureCount = 0;
    pollDisconnected.value = false;
    pollWarningMsg.value = '';
    successMsg.value = `已启动单表重采（${reportKey}，作业 ${nextJob.job_id}）`;
    if (shouldPollJob(nextJob)) {
      schedulePoll(nextJob.job_id);
    }
    await Promise.all([refreshJobs(), refreshSchedule(), refreshBackfillBatchStatus()]);
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '单表重采启动失败';
  } finally {
    retryingReportKey.value = '';
  }
}

function requestDeleteJob(job: BulkCollectJob): void {
  if (isJobRunning(job)) {
    return;
  }
  deleteConfirmJob.value = job;
  deleteFilesChecked.value = false;
  errorMsg.value = '';
}

function cancelDeleteJob(): void {
  deleteConfirmJob.value = null;
  deleteFilesChecked.value = false;
}

async function previewRetentionCleanup(): Promise<void> {
  if (cleanupLoading.value || cleanupExecuting.value) {
    return;
  }
  historyCollapsed.value = false;
  cleanupLoading.value = true;
  cleanupNoticeMsg.value = '';
  errorMsg.value = '';
  try {
    const res = await cleanupBulkCollectJobs(true);
    if (!res.candidates || res.candidates.length === 0) {
      cleanupPreview.value = null;
      cleanupNoticeMsg.value = '当前没有可清理的冗余批次';
    } else {
      cleanupPreview.value = res;
    }
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '扫描冗余批次失败';
  } finally {
    cleanupLoading.value = false;
  }
}

function closeCleanupPreview(): void {
  if (cleanupExecuting.value) {
    return;
  }
  cleanupPreview.value = null;
}

async function confirmRetentionCleanup(): Promise<void> {
  if (!cleanupPreview.value || cleanupExecuting.value) {
    return;
  }
  cleanupExecuting.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const res = await cleanupBulkCollectJobs(false);
    const deletedSet = new Set(res.deleted_job_ids || res.candidates.map((c) => c.job_id));
    if (activeJob.value && deletedSet.has(activeJob.value.job_id)) {
      stopPolling();
      activeJob.value = null;
    }
    cleanupPreview.value = null;
    const freed = res.freed_bytes ?? res.reclaimable_bytes;
    cleanupNoticeMsg.value = `已清理 ${res.deleted_count} 个冗余批次，释放磁盘空间 ${formatStorageBytes(freed)}`;
    successMsg.value = cleanupNoticeMsg.value;
    await refreshJobs();
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '清理冗余批次失败';
  } finally {
    cleanupExecuting.value = false;
  }
}

async function confirmDeleteJob(): Promise<void> {
  const target = deleteConfirmJob.value;
  if (!target || deletingJobId.value) {
    return;
  }
  deletingJobId.value = target.job_id;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const res = await deleteBulkCollectJob(target.job_id, deleteFilesChecked.value);
    jobs.value = jobs.value.filter((j) => j.job_id !== target.job_id);
    if (activeJob.value?.job_id === target.job_id) {
      stopPolling();
      activeJob.value = null;
    }
    deleteConfirmJob.value = null;
    deleteFilesChecked.value = false;
    successMsg.value = res.files_deleted
      ? `已删除采集记录 ${target.job_id} 及磁盘文件`
      : `已删除采集记录 ${target.job_id}`;
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '删除采集记录失败';
  } finally {
    deletingJobId.value = '';
  }
}

function triggerBrowserDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function formatAreaBadge(areaCode: string | null | undefined): string {
  const clean = String(areaCode || 'QY1201').trim() || 'QY1201';
  if (clean === 'QY1201') {
    return `东北区域(${clean})`;
  }
  return clean;
}

function shortJobId(jobId: string): string {
  const parts = String(jobId || '').split('_');
  const tail = parts[parts.length - 1] || jobId;
  return `#${tail.slice(-6)}`;
}

function isActiveHistoryJob(job: BulkCollectJob): boolean {
  return activeJob.value?.job_id === job.job_id;
}

function buildArchiveFallbackName(job: BulkCollectJob): string {
  const m = /^bc_(\d{8,14})_([A-Za-z0-9]+)$/.exec(job.job_id);
  const tsPart = m?.[1] || job.target_month.replace(/-/g, '');
  const shortPart = m?.[2]?.slice(-6) || job.job_id.slice(-6);
  return `零售经营数据采集_${job.target_month}_${job.area_code || 'QY1201'}_${tsPart}_${shortPart}.zip`;
}

async function downloadArchive(): Promise<void> {
  const job = activeJob.value;
  if (!job || !job.archive_ready || downloading.value) {
    return;
  }
  downloading.value = true;
  errorMsg.value = '';
  try {
    const { blob, filename } = await downloadBulkCollectArchive(
      job.job_id,
      buildArchiveFallbackName(job),
    );
    triggerBrowserDownload(blob, filename);
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '下载压缩包失败';
  } finally {
    downloading.value = false;
  }
}

async function downloadSingle(item: BulkCollectItem): Promise<void> {
  const job = activeJob.value;
  if (!job || item.status !== 'success') {
    return;
  }
  errorMsg.value = '';
  try {
    const { blob, filename } = await downloadBulkCollectFile(
      job.job_id,
      item.report_key,
      item.filename || `${item.report_key}.xlsx`,
    );
    triggerBrowserDownload(blob, filename);
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '下载单表失败';
  }
}

function handleLogout(): void {
  isUnmounted = true;
  stopPolling();
  stopBackfillPolling();
  stopElapsedTimer();
  useCockpitStore().resetWorkspace();
  auth.logout();
  void router.push('/login');
}

onMounted(() => {
  isUnmounted = false;
  void loadInitial();
});

onBeforeUnmount(() => {
  isUnmounted = true;
  stopPolling();
  stopBackfillPolling();
  stopElapsedTimer();
});
</script>

<template>
  <div class="view-shell" data-testid="bulk-collect-view">
    <TopNavShell @logout="handleLogout" />
    <main class="view-container">
      <div class="view-header-row">
        <div>
          <h1 class="view-title">一键批量采集本月数据</h1>
          <p class="view-subtitle">
            零模型调用，按北京时间自动计算目标月份日期区间，一次性采集 BI / POS / EC 三个系统共
            {{ catalog?.total ?? DEFAULT_CATALOG_TOTAL }} 份标准报表并生成数据清单
          </p>
        </div>
        <span class="badge badge-sky" data-testid="bulk-catalog-badge">
          标准报表 {{ catalog?.total ?? DEFAULT_CATALOG_TOTAL }} 份
        </span>
      </div>

      <div v-if="errorMsg" class="state-error" data-testid="bulk-error-box">
        <span>{{ errorMsg }}</span>
      </div>
      <div v-if="successMsg" class="state-ok" data-testid="bulk-success-box">
        <span>{{ successMsg }}</span>
      </div>

      <section class="panel-card" data-testid="bulk-form-panel">
        <h2 class="panel-title">采集参数</h2>
        <div class="form-grid">
          <div class="field-row">
            <label class="field-label" for="bulk-month">目标月份（默认当月，格式 YYYY-MM）</label>
            <input
              id="bulk-month"
              v-model="form.targetMonth"
              type="text"
              class="input-control"
              placeholder="2026-12"
              data-testid="bulk-month-input"
              @blur="normalizeFormTargetMonth"
            />
          </div>
          <div class="field-row">
            <label class="field-label" for="bulk-area">
              采集区域（当前仅支持东北区域 QY1201，留空默认东北区域；汇总对标表自动采集全区域）
            </label>
            <input
              id="bulk-area"
              v-model="form.areaCode"
              type="text"
              list="bulk-area-presets"
              class="input-control"
              placeholder="QY1201（东北区域）"
              data-testid="bulk-area-input"
            />
            <datalist id="bulk-area-presets">
              <option value="QY1201">东北区域（QY1201）</option>
            </datalist>
            <span class="field-hint" data-testid="bulk-area-hint">
              默认东北区域 QY1201，留空仍按东北区域采集；全国/全区域汇总表不受此限制
            </span>
          </div>
          <div class="field-row">
            <label class="field-label" for="bulk-subdir">保存子目录（可选，相对下载根目录）</label>
            <input
              id="bulk-subdir"
              v-model="form.subdir"
              type="text"
              class="input-control"
              placeholder="如 eeka_retail/2026-12"
              data-testid="bulk-subdir-input"
            />
          </div>
          <div class="field-row">
            <label class="field-label" for="bulk-cred-bi">BI 系统托管账号</label>
            <select id="bulk-cred-bi" v-model="form.biCred" class="select-control" data-testid="bulk-cred-bi">
              <option value="">请选择</option>
              <option v-for="c in credentialOptions" :key="c.credential_id" :value="c.credential_id">
                {{ c.display_name }}（{{ c.credential_id }}）
              </option>
            </select>
          </div>
          <div class="field-row">
            <label class="field-label" for="bulk-cred-pos">POS 系统托管账号</label>
            <select id="bulk-cred-pos" v-model="form.posCred" class="select-control" data-testid="bulk-cred-pos">
              <option value="">请选择</option>
              <option v-for="c in credentialOptions" :key="c.credential_id" :value="c.credential_id">
                {{ c.display_name }}（{{ c.credential_id }}）
              </option>
            </select>
          </div>
          <div class="field-row">
            <label class="field-label" for="bulk-cred-ec">EC 系统托管账号</label>
            <select id="bulk-cred-ec" v-model="form.ecCred" class="select-control" data-testid="bulk-cred-ec">
              <option value="">请选择</option>
              <option v-for="c in credentialOptions" :key="c.credential_id" :value="c.credential_id">
                {{ c.display_name }}（{{ c.credential_id }}）
              </option>
            </select>
          </div>
        </div>
        <div class="action-row">
          <button
            type="button"
            class="btn btn-primary"
            :disabled="!canSubmit"
            data-testid="bulk-start-btn"
            @click="submitJob"
          >
            {{ loading ? '正在启动…' : '一键批量采集本月数据' }}
          </button>
          <span class="field-hint">
            账号密码由账号保险柜加密保管，采集过程仅在内存中解密使用，不落盘、不写日志
          </span>
        </div>
      </section>

      <section class="panel-card schedule-card" data-testid="bulk-schedule-panel">
        <div class="schedule-header">
          <div class="schedule-title-wrap">
            <h2 class="panel-title">定时自动采集</h2>
            <span
              class="badge"
              :class="scheduleInfo?.enabled ? 'badge-ok' : 'badge-muted'"
              data-testid="bulk-schedule-enabled-badge"
            >
              {{ scheduleInfo?.enabled ? '已启用' : '未启用' }}
            </span>
            <span class="schedule-rule-pill" data-testid="bulk-schedule-month-rule">
              每月 1 号自动采上月月结，2 号起采当月 T-1
            </span>
          </div>
          <div class="schedule-meta-summary">
            <span class="field-hint" data-testid="bulk-schedule-next-run">
              下次预计（北京时间）：<strong>{{ scheduleInfo?.enabled ? formatBeijingDateTime(scheduleInfo?.next_run_at) : '未启用' }}</strong>
            </span>
            <span class="field-hint" data-testid="bulk-schedule-last-run">
              最近执行：
              <span class="badge badge-inline" :class="scheduleStatusBadgeClass(scheduleInfo?.last_status)">
                {{ scheduleStatusLabel(scheduleInfo?.last_status) }}
              </span>
              <template v-if="scheduleInfo?.last_triggered_at">
                {{ formatBeijingDateTime(scheduleInfo.last_triggered_at) }}
              </template>
            </span>
          </div>
        </div>

        <div
          v-if="scheduleInfo && !scheduleInfo.scheduler_enabled"
          class="scheduler-disabled-warn"
          data-testid="bulk-scheduler-disabled-warn"
        >
          <span>
            当前后台定时调度开关未开启（BULK_COLLECT_SCHEDULER_ENABLED=0），定时配置不会自动触发，请在部署环境变量中设为 1 后重启服务。
          </span>
        </div>

        <p v-if="scheduleInfo?.last_message" class="field-hint schedule-last-msg" data-testid="bulk-schedule-last-message">
          最近回执：{{ scheduleInfo.last_message }}
        </p>

        <div v-if="scheduleErrorMsg" class="state-error schedule-feedback" data-testid="bulk-schedule-error">
          <span>{{ scheduleErrorMsg }}</span>
        </div>
        <div v-if="scheduleSuccessMsg" class="state-ok schedule-feedback" data-testid="bulk-schedule-success">
          <span>{{ scheduleSuccessMsg }}</span>
        </div>

        <template v-if="auth.isAdmin">
          <div class="schedule-editor">
            <div class="schedule-top-controls">
              <label class="schedule-switch-label">
                <input
                  v-model="scheduleForm.enabled"
                  type="checkbox"
                  data-testid="bulk-schedule-enabled-toggle"
                />
                <span>启用每日定时自动采集（北京时间 UTC+8）</span>
              </label>
              <button
                type="button"
                class="btn btn-sm"
                data-testid="bulk-schedule-copy-current-btn"
                @click="copyCurrentFormToSchedule"
              >
                一键引用当前已选账号与区域
              </button>
            </div>

            <div class="schedule-times-row">
              <span class="field-label schedule-inline-label">每日执行时刻（1–4 个）：</span>
              <div class="time-chip-list" data-testid="bulk-schedule-time-list">
                <span
                  v-for="slot in scheduleForm.runTimes"
                  :key="slot"
                  class="time-chip"
                  :data-testid="`bulk-schedule-time-chip-${slot}`"
                >
                  {{ slot }}
                  <button
                    type="button"
                    class="time-chip-remove"
                    :disabled="scheduleForm.runTimes.length <= 1"
                    :title="scheduleForm.runTimes.length <= 1 ? '至少保留 1 个时刻' : `移除 ${slot}`"
                    :data-testid="`bulk-schedule-remove-time-${slot}`"
                    @click="removeScheduleTime(slot)"
                  >
                    ×
                  </button>
                </span>
              </div>
              <div class="time-add-group">
                <input
                  v-model="newScheduleTime"
                  type="text"
                  maxlength="5"
                  class="input-control time-input"
                  placeholder="HH:MM"
                  data-testid="bulk-schedule-new-time-input"
                  @keyup.enter="addScheduleTime"
                />
                <button
                  type="button"
                  class="btn btn-sm"
                  :disabled="scheduleForm.runTimes.length >= 4"
                  data-testid="bulk-schedule-add-time-btn"
                  @click="addScheduleTime"
                >
                  添加时刻
                </button>
              </div>
            </div>

            <div class="schedule-binding-grid">
              <div class="field-row">
                <label class="field-label" for="bulk-sched-area">定时区域编码</label>
                <input
                  id="bulk-sched-area"
                  v-model="scheduleForm.areaCode"
                  type="text"
                  list="bulk-area-presets"
                  class="input-control"
                  placeholder="QY1201"
                  data-testid="bulk-schedule-area-input"
                />
              </div>
              <div class="field-row">
                <label class="field-label" for="bulk-sched-bi">BI 托管账号</label>
                <select
                  id="bulk-sched-bi"
                  v-model="scheduleForm.biCred"
                  class="select-control"
                  data-testid="bulk-schedule-cred-bi"
                >
                  <option value="">请选择</option>
                  <option v-for="c in credentialOptions" :key="c.credential_id" :value="c.credential_id">
                    {{ c.display_name }}（{{ c.credential_id }}）
                  </option>
                </select>
              </div>
              <div class="field-row">
                <label class="field-label" for="bulk-sched-pos">POS 托管账号</label>
                <select
                  id="bulk-sched-pos"
                  v-model="scheduleForm.posCred"
                  class="select-control"
                  data-testid="bulk-schedule-cred-pos"
                >
                  <option value="">请选择</option>
                  <option v-for="c in credentialOptions" :key="c.credential_id" :value="c.credential_id">
                    {{ c.display_name }}（{{ c.credential_id }}）
                  </option>
                </select>
              </div>
              <div class="field-row">
                <label class="field-label" for="bulk-sched-ec">EC 托管账号</label>
                <select
                  id="bulk-sched-ec"
                  v-model="scheduleForm.ecCred"
                  class="select-control"
                  data-testid="bulk-schedule-cred-ec"
                >
                  <option value="">请选择</option>
                  <option v-for="c in credentialOptions" :key="c.credential_id" :value="c.credential_id">
                    {{ c.display_name }}（{{ c.credential_id }}）
                  </option>
                </select>
              </div>
            </div>

            <div class="action-row schedule-actions">
              <button
                type="button"
                class="btn btn-primary btn-sm"
                :disabled="scheduleSaving"
                data-testid="bulk-schedule-save-btn"
                @click="saveSchedule"
              >
                {{ scheduleSaving ? '正在保存…' : '保存定时配置' }}
              </button>
              <button
                type="button"
                class="btn btn-sm"
                :disabled="scheduleRunningNow || !savedScheduleCredentialsReady"
                :title="!savedScheduleCredentialsReady ? '请先保存 BI / POS / EC 托管账号配置' : '按跨月规则立即试跑一次'"
                data-testid="bulk-schedule-run-now-btn"
                @click="triggerScheduleRunNow"
              >
                {{ scheduleRunningNow ? '正在启动试跑…' : '立即试跑一次' }}
              </button>
              <span class="field-hint">
                同一时刻仅触发一次，若已有采集作业运行中将自动跳过防重入
              </span>
            </div>
          </div>
        </template>

        <div v-else class="schedule-readonly" data-testid="bulk-schedule-readonly">
          <div class="schedule-readonly-items">
            <span>每日执行时刻：<strong>{{ (scheduleInfo?.run_times ?? ['09:30', '16:30']).join('、') }}</strong>（北京时间）</span>
            <span>采集区域：<strong>{{ formatAreaBadge(scheduleInfo?.area_code || 'QY1201') }}</strong></span>
            <span>
              托管账号：
              <strong>
                BI {{ credentialDisplayName(scheduleInfo?.credentials?.bi || '') }} /
                POS {{ credentialDisplayName(scheduleInfo?.credentials?.pos || '') }} /
                EC {{ credentialDisplayName(scheduleInfo?.credentials?.ec || '') }}
              </strong>
            </span>
          </div>
          <span class="field-hint">定时自动采集配置仅管理员可修改或立即试跑</span>
        </div>
      </section>

      <section v-if="activeJob" class="panel-card" data-testid="bulk-progress-panel">
        <div class="progress-header">
          <div>
            <h2 class="panel-title">
              采集进度 · {{ activeJob.target_month }}（{{ activeJob.area_code }}）
            </h2>
            <p class="field-hint">
              作业编号 {{ activeJob.job_id }} ｜ 保存目录 {{ activeJob.download_dir }}
            </p>
            <p
              v-if="activeJob.period_window"
              class="field-hint"
              data-testid="bulk-period-window"
            >
              统计时间窗：当期 {{ activeJob.period_window.current_start }} ~ {{ activeJob.period_window.current_end }}
              ｜ 同期 {{ activeJob.period_window.prior_start }} ~ {{ activeJob.period_window.prior_end }}
              （自然月末 {{ activeJob.period_window.natural_month_end }}）
            </p>
          </div>
          <div class="progress-actions">
            <span class="badge badge-sky" data-testid="bulk-job-status">{{ jobStatusLabel(activeJob.status) }}</span>
            <span
              v-if="emptyDataCount(activeJob) > 0"
              class="badge badge-warn"
              :title="emptyDataTooltip(activeJob)"
              data-testid="bulk-active-empty-badge"
            >
              {{ emptyDataCount(activeJob) }} 表无数据
            </span>
            <span
              v-if="isAutoRetryRunning"
              class="badge badge-warn"
              data-testid="bulk-auto-retry-badge"
            >
              第 {{ activeJob.auto_retry_count }}/{{ activeJob.auto_retry_max }} 轮自动补采进行中
            </span>
            <span
              v-else-if="isAutoRetryScheduled"
              class="badge badge-warn"
              data-testid="bulk-auto-retry-badge"
            >
              第 {{ autoRetryNextRound }}/{{ autoRetryTotalRounds }} 轮自动补采已排程
            </span>
            <span class="badge badge-time" data-testid="bulk-job-duration">
              {{ isRunning ? `已用 ${formatClockDuration(activeJobElapsedMs)}` : `总耗时 ${formatClockDuration(activeJobElapsedMs)}` }}
            </span>
            <button
              v-if="isRunning"
              type="button"
              class="btn btn-danger btn-sm"
              :disabled="cancelling"
              data-testid="bulk-cancel-btn"
              @click="handleCancelJob"
            >
              {{ cancelling ? '正在中断…' : '中断采集' }}
            </button>
            <button
              v-if="isAutoRetryScheduled"
              type="button"
              class="btn btn-danger btn-sm"
              :disabled="cancelling"
              data-testid="bulk-cancel-auto-retry-btn"
              @click="handleCancelJob"
            >
              {{ cancelling ? '正在取消…' : '取消自动补采' }}
            </button>
            <button
              v-if="canBackfillMissing(activeJob)"
              type="button"
              class="btn btn-primary btn-sm"
              :disabled="retrying || Boolean(backfillingJobId)"
              data-testid="bulk-backfill-missing-btn"
              @click="handleBackfillMissing(activeJob ?? undefined)"
            >
              {{ backfillingJobId === activeJob?.job_id ? '正在启动补采…' : `补采新增表（+${missingCatalogCount(activeJob)}）` }}
            </button>
            <button
              v-if="hasRetryableItems"
              type="button"
              class="btn btn-primary btn-sm"
              :disabled="retrying"
              data-testid="bulk-retry-failed-btn"
              @click="handleRetryJob('failed_only')"
            >
              {{ retrying ? '正在重采…' : isAutoRetryScheduled ? '立即重试失败项' : '仅重试失败项' }}
            </button>
            <button
              v-if="isTerminal"
              type="button"
              class="btn btn-sm"
              :disabled="retrying"
              data-testid="bulk-retry-all-btn"
              @click="handleRetryJob('all')"
            >
              重新全量采集
            </button>
            <button
              type="button"
              class="btn btn-success"
              :disabled="!activeJob.archive_ready || downloading"
              data-testid="bulk-zip-btn"
              @click="downloadArchive"
            >
              {{ downloading ? '正在打包…' : '一键下载 ZIP' }}
            </button>
            <button
              type="button"
              class="btn btn-sm"
              data-testid="bulk-toggle-details-btn"
              @click="toggleDetails"
            >
              {{ detailsCollapsed ? '展开详情' : '收起详情' }}
            </button>
          </div>
        </div>

        <div
          v-if="pollWarningMsg || pollDisconnected"
          class="auto-retry-banner poll-reconnect-banner"
          data-testid="bulk-poll-status-banner"
        >
          <span v-if="pollWarningMsg">{{ pollWarningMsg }}</span>
          <span v-else>进度连接已断开，网络恢复后可手动重新连接继续跟踪</span>
          <button
            v-if="pollDisconnected"
            type="button"
            class="btn btn-sm"
            data-testid="bulk-poll-reconnect-btn"
            @click="reconnectPolling"
          >
            重新连接
          </button>
        </div>

        <div
          v-if="autoRetryBannerText"
          class="auto-retry-banner"
          data-testid="bulk-auto-retry-banner"
        >
          <span>{{ autoRetryBannerText }}</span>
        </div>

        <div class="progress-bar-wrap">
          <div class="progress-bar-track">
            <div
              class="progress-bar-fill"
              :style="{ width: progressPercent + '%' }"
              data-testid="bulk-progress-bar"
            />
          </div>
          <span class="progress-text" data-testid="bulk-progress-summary">
            已完成 {{ activeJob.summary.success }} / {{ activeJob.summary.total }}，失败
            {{ activeJob.summary.failed }}<template v-if="activeJob.summary.cancelled">，已中断 {{ activeJob.summary.cancelled }}</template>，待处理 {{ activeJob.summary.pending }}（{{ progressPercent }}%）
          </span>
        </div>

        <div v-if="activeJob.error" class="state-error" data-testid="bulk-job-error">
          <span>{{ activeJob.error }}</span>
        </div>

        <table v-if="!detailsCollapsed" class="report-table" data-testid="bulk-report-table">
          <thead>
            <tr>
              <th>报表</th>
              <th>系统</th>
              <th>期间</th>
              <th>区域</th>
              <th>状态</th>
              <th>行数</th>
              <th>大小</th>
              <th>耗时</th>
              <th>说明</th>
              <th>文件</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="item in activeJob.reports"
              :key="item.report_key"
              :data-testid="`bulk-report-row-${item.report_key}`"
            >
              <td>
                <div class="report-name">{{ item.name }}</div>
                <div class="report-key">{{ item.report_key }}</div>
              </td>
              <td>{{ item.system_label }}</td>
              <td>{{ periodLabel(item.period) }}</td>
              <td>{{ item.area_code }}</td>
              <td>
                <span
                  class="badge"
                  :class="itemStatusBadgeClass(item.status)"
                  :data-testid="`bulk-report-status-${item.report_key}`"
                >
                  {{ itemStatusLabel(item.status) }}
                </span>
                <span
                  v-if="item.attempts > 1"
                  class="badge badge-muted badge-inline attempts-badge"
                  :data-testid="`bulk-report-attempts-${item.report_key}`"
                >
                  第 {{ item.attempts }} 次
                </span>
              </td>
              <td>{{ item.row_count ?? '-' }}</td>
              <td>{{ formatSize(item.size_bytes) }}</td>
              <td>{{ formatDuration(item.duration_ms) }}</td>
              <td class="note-cell">
                <span
                  v-if="item.data_warning === 'EMPTY_DATA_ROWS'"
                  class="badge badge-warn badge-inline warning-badge"
                  :data-testid="`bulk-report-warning-${item.report_key}`"
                >
                  仅表头无数据行
                </span>
                <span v-if="item.error">{{ item.error }}</span>
                <span v-else-if="item.note">{{ item.note }}</span>
                <span v-else-if="item.data_warning !== 'EMPTY_DATA_ROWS'">-</span>
              </td>
              <td>
                <div class="row-action-group">
                  <button
                    v-if="item.status === 'success'"
                    type="button"
                    class="btn btn-sm"
                    :data-testid="`bulk-download-${item.report_key}`"
                    @click="downloadSingle(item)"
                  >
                    下载
                  </button>
                  <button
                    type="button"
                    class="btn btn-sm"
                    :disabled="isRunning || retrying || Boolean(retryingReportKey)"
                    :data-testid="`bulk-retry-report-${item.report_key}`"
                    @click="handleRetrySingleReport(item.report_key)"
                  >
                    {{ retryingReportKey === item.report_key ? '重采中…' : '重采' }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </section>

      <section class="panel-card" data-testid="bulk-history-panel">
        <div class="history-header">
          <div class="history-title-wrap">
            <h2 class="panel-title">最近采集记录</h2>
            <span class="field-hint" data-testid="bulk-history-count">
              共 {{ displayedHistoryJobs.length }} 条
            </span>
          </div>
          <div class="history-controls">
            <select
              v-model="historyYearFilter"
              class="select-control select-sm"
              aria-label="按年份筛选采集记录"
              data-testid="bulk-history-year-filter"
            >
              <option value="all">全部年份</option>
              <option v-for="yr in availableHistoryYears" :key="yr" :value="yr">
                {{ yr }} 年
              </option>
            </select>
            <select
              v-model="historySort"
              class="select-control select-sm"
              aria-label="采集记录排序方式"
              data-testid="bulk-history-sort-select"
            >
              <option value="month_desc">目标月份倒序</option>
              <option value="created_desc">采集时间倒序</option>
              <option value="month_asc">目标月份正序</option>
            </select>
            <button
              v-if="auth.canCreateTask && missingBackfillMonthCount > 0 && !backfillBatch?.running"
              type="button"
              class="btn btn-primary btn-sm"
              :disabled="isRunning || backfillBatchStarting || Boolean(backfillingJobId)"
              data-testid="bulk-backfill-all-btn"
              @click="handleStartBackfillAll"
            >
              {{ backfillBatchStarting ? '正在启动队列…' : `一键补采全部缺失月（${missingBackfillMonthCount} 个月）` }}
            </button>
            <button
              type="button"
              class="btn btn-sm"
              :disabled="cleanupLoading || cleanupExecuting"
              data-testid="bulk-cleanup-btn"
              @click="previewRetentionCleanup"
            >
              {{ cleanupLoading ? '正在扫描…' : '清理冗余批次' }}
            </button>
            <button
              type="button"
              class="btn btn-sm"
              data-testid="bulk-history-toggle-btn"
              @click="toggleHistoryPanel"
            >
              {{ historyCollapsed ? '展开' : '收起' }}
            </button>
          </div>
        </div>
        <div
          v-if="backfillBatch && backfillBatch.running"
          class="backfill-queue-bar"
          data-testid="bulk-backfill-all-bar"
        >
          <div class="backfill-queue-info">
            <span class="badge badge-sky badge-inline">串行补采队列</span>
            <span data-testid="bulk-backfill-all-text">
              正在顺序补采 {{ backfillBatchProgressStep }}/{{ backfillBatch.total }}：{{ backfillBatch.current_month || '准备中' }}
              （已完成 {{ backfillBatch.completed_count }}<template v-if="backfillBatch.failed_count">，失败 {{ backfillBatch.failed_count }}</template>）
            </span>
          </div>
          <button
            type="button"
            class="btn btn-danger btn-sm"
            :disabled="backfillBatchCancelling"
            data-testid="bulk-backfill-all-cancel-btn"
            @click="handleCancelBackfillAll"
          >
            {{ backfillBatchCancelling ? '正在中止…' : '中止队列' }}
          </button>
        </div>
        <div v-if="!historyCollapsed" data-testid="bulk-history-body">
        <div
          v-if="cleanupNoticeMsg"
          class="cleanup-notice"
          data-testid="bulk-cleanup-notice"
        >
          <span>{{ cleanupNoticeMsg }}</span>
        </div>
        <div
          v-if="cleanupPreview"
          class="cleanup-confirm-box"
          role="dialog"
          aria-label="确认清理冗余批次"
          data-testid="bulk-cleanup-confirm-box"
        >
          <div class="cleanup-confirm-head">
            <strong>确认清理冗余批次？</strong>
            <span class="field-hint" data-testid="bulk-cleanup-summary">
              共 {{ cleanupPreview.candidates.length }} 个待清理批次（保留 {{ cleanupPreview.kept_count }} 个有效批次），预计释放磁盘空间
              <strong>{{ formatStorageBytes(cleanupPreview.reclaimable_bytes) }}</strong>
            </span>
          </div>
          <p v-if="cleanupPreview.policy" class="field-hint cleanup-policy-hint">
            保留策略：当月留最新 {{ cleanupPreview.policy.keep_current_month }} 份完整批次，历史月各留最新
            {{ cleanupPreview.policy.keep_history_month }} 份，残缺终态批次超过
            {{ cleanupPreview.policy.incomplete_ttl_days }} 天可清理。
          </p>
          <ul class="cleanup-candidate-list" data-testid="bulk-cleanup-candidate-list">
            <li
              v-for="item in cleanupPreview.candidates"
              :key="item.job_id"
              class="cleanup-candidate-item"
              :data-testid="`bulk-cleanup-candidate-${item.job_id}`"
            >
              <span class="cleanup-candidate-main">
                <strong>{{ item.target_month }}</strong>
                <span class="job-short-id">{{ item.job_id }}</span>
                <span class="badge badge-muted badge-inline">{{ jobStatusLabel(item.status) }}</span>
                <span class="field-hint">{{ item.reason }}</span>
              </span>
              <span class="cleanup-candidate-size">{{ formatStorageBytes(item.size_bytes) }}</span>
            </li>
          </ul>
          <div class="delete-confirm-actions">
            <button
              type="button"
              class="btn btn-danger btn-sm"
              :disabled="cleanupExecuting"
              data-testid="bulk-cleanup-confirm-btn"
              @click="confirmRetentionCleanup"
            >
              {{ cleanupExecuting ? '正在清理…' : `确认清理（释放 ${formatStorageBytes(cleanupPreview.reclaimable_bytes)}）` }}
            </button>
            <button
              type="button"
              class="btn btn-sm"
              :disabled="cleanupExecuting"
              data-testid="bulk-cleanup-cancel-btn"
              @click="closeCleanupPreview"
            >
              取消
            </button>
          </div>
        </div>
        <div
          v-if="deleteConfirmJob"
          class="delete-confirm-bar"
          data-testid="bulk-delete-confirm-box"
        >
          <div class="delete-confirm-text">
            <strong>确认删除采集记录 {{ deleteConfirmJob.job_id }}？</strong>
            <span class="field-hint">（{{ deleteConfirmJob.target_month }} · {{ deleteConfirmJob.area_code }}）</span>
          </div>
          <label class="delete-files-option">
            <input
              v-model="deleteFilesChecked"
              type="checkbox"
              data-testid="bulk-delete-files-checkbox"
            />
            同时删除磁盘已采集文件
          </label>
          <div class="delete-confirm-actions">
            <button
              type="button"
              class="btn btn-danger btn-sm"
              :disabled="Boolean(deletingJobId)"
              data-testid="bulk-delete-confirm-btn"
              @click="confirmDeleteJob"
            >
              {{ deletingJobId ? '删除中…' : '确认删除' }}
            </button>
            <button
              type="button"
              class="btn btn-sm"
              data-testid="bulk-delete-cancel-btn"
              @click="cancelDeleteJob"
            >
              取消
            </button>
          </div>
        </div>
        <p v-if="!jobs.length" class="field-hint">暂无采集记录</p>
        <p v-else-if="!displayedHistoryJobs.length" class="field-hint" data-testid="bulk-history-filtered-empty">
          当前筛选条件下暂无采集记录
        </p>
        <ul v-else class="job-list" data-testid="bulk-history-list">
          <li v-for="(job, idx) in displayedHistoryJobs" :key="job.job_id" class="job-item">
            <button
              type="button"
              class="job-link"
              :class="{ 'job-link-active': isActiveHistoryJob(job) }"
              :aria-current="isActiveHistoryJob(job) ? 'true' : undefined"
              :data-testid="`bulk-history-item-${idx}`"
              @click="selectHistoryJob(job)"
            >
              <span class="job-primary" :data-testid="`bulk-history-title-${idx}`">
                <strong>{{ job.target_month }} · {{ formatAreaBadge(job.area_code) }}</strong>
                <span v-if="job.subdir" class="job-subdir">{{ job.subdir }}</span>
                <span class="job-short-id">{{ shortJobId(job.job_id) }}</span>
                <span
                  v-if="emptyDataCount(job) > 0"
                  class="badge badge-warn badge-inline empty-data-badge"
                  :title="emptyDataTooltip(job)"
                  :data-testid="`bulk-history-empty-badge-${job.job_id}`"
                >
                  {{ emptyDataCount(job) }} 表无数据
                </span>
                <span
                  v-if="isActiveHistoryJob(job)"
                  class="badge badge-current"
                  :data-testid="`bulk-history-active-badge-${idx}`"
                >
                  当前查看
                </span>
              </span>
              <span class="job-meta" :data-testid="`bulk-history-meta-${idx}`">
                {{ jobStatusLabel(job.status) }} ｜ 成功 {{ job.summary.success }} / {{ job.summary.total }} ｜
                {{ isJobRunning(job) ? `已用 ${formatClockDuration(jobTotalDurationMs(job))}` : `总耗时 ${formatClockDuration(jobTotalDurationMs(job))}` }}<template v-if="hasPendingAutoRetry(job)"> ｜ 自动补采已排程</template>
                ｜ {{ formatTime(job.created_at) }}
              </span>
            </button>
            <button
              v-if="canBackfillMissing(job)"
              type="button"
              class="btn btn-primary btn-sm job-backfill-btn"
              :disabled="isJobRunning(job) || retrying || Boolean(backfillingJobId) || deletingJobId === job.job_id"
              :data-testid="`bulk-backfill-job-${job.job_id}`"
              @click="handleBackfillMissing(job)"
            >
              {{ backfillingJobId === job.job_id ? '补采中…' : `补采新增表（+${missingCatalogCount(job)}）` }}
            </button>
            <button
              type="button"
              class="btn btn-danger btn-sm job-delete-btn"
              :disabled="isJobRunning(job) || deletingJobId === job.job_id"
              :title="isJobRunning(job) ? '运行中的采集作业不可删除，请先中断' : '删除该采集记录'"
              :data-testid="`bulk-delete-job-${job.job_id}`"
              @click="requestDeleteJob(job)"
            >
              删除
            </button>
          </li>
        </ul>
        </div>
      </section>
    </main>
  </div>
</template>

<style scoped>
.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 12px;
}

.action-row {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-top: 12px;
  flex-wrap: wrap;
}

.field-hint {
  color: var(--text-muted, #6b7280);
  font-size: 12px;
}

.progress-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  flex-wrap: wrap;
}

.progress-actions {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
}

.progress-bar-wrap {
  margin: 10px 0 14px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.auto-retry-banner {
  margin-top: 10px;
  padding: 8px 12px;
  border-radius: 8px;
  border: 1px solid rgba(245, 158, 11, 0.35);
  background: rgba(245, 158, 11, 0.1);
  color: #92400e;
  font-size: 12px;
}

.poll-reconnect-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.scheduler-disabled-warn {
  margin-top: 8px;
  padding: 8px 12px;
  border-radius: 8px;
  border: 1px solid rgba(245, 158, 11, 0.45);
  background: rgba(245, 158, 11, 0.12);
  color: #92400e;
  font-size: 12px;
}

.attempts-badge {
  margin-left: 4px;
}

.warning-badge {
  margin-right: 6px;
}

.row-action-group {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: nowrap;
}

.progress-bar-track {
  height: 10px;
  border-radius: 6px;
  background: rgba(100, 116, 139, 0.18);
  overflow: hidden;
}

.progress-bar-fill {
  height: 100%;
  border-radius: 6px;
  background: linear-gradient(90deg, #3b82f6, #22c55e);
  transition: width 0.3s ease;
}

.progress-text {
  font-size: 12px;
  color: var(--text-muted, #4b5563);
}

.report-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}

.report-table th,
.report-table td {
  padding: 6px 8px;
  border-bottom: 1px solid rgba(148, 163, 184, 0.25);
  text-align: left;
  vertical-align: top;
}

.report-name {
  font-weight: 600;
}

.report-key {
  color: var(--text-muted, #6b7280);
  font-family: monospace;
  font-size: 11px;
}

.note-cell {
  max-width: 260px;
  word-break: break-word;
}

.badge-danger {
  background: rgba(239, 68, 68, 0.15);
  color: #b91c1c;
}

.badge-warn {
  background: rgba(245, 158, 11, 0.16);
  color: #b45309;
}

.badge-time {
  background: rgba(15, 23, 42, 0.08);
  color: var(--text-primary, #1e293b);
  font-variant-numeric: tabular-nums;
}

.job-list {
  list-style: none;
  padding: 0;
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.job-item {
  display: flex;
  align-items: center;
  gap: 8px;
}

.job-link {
  flex: 1;
  min-width: 0;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  padding: 8px 10px;
  border: 1px solid rgba(148, 163, 184, 0.3);
  border-radius: 8px;
  background: transparent;
  cursor: pointer;
  text-align: left;
  transition: border-color 0.15s ease, background-color 0.15s ease;
}

.job-link-active {
  border-color: var(--accent, #2563eb);
  border-left: 4px solid var(--accent, #2563eb);
  background: rgba(37, 99, 235, 0.08);
  box-shadow: 0 0 0 1px rgba(37, 99, 235, 0.14);
}

.job-primary {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.job-subdir {
  font-size: 11px;
  color: var(--text-muted, #64748b);
  background: rgba(148, 163, 184, 0.14);
  padding: 1px 6px;
  border-radius: 4px;
}

.job-short-id {
  font-family: monospace;
  font-size: 11px;
  color: var(--text-muted, #64748b);
}

.badge-current {
  background: rgba(37, 99, 235, 0.16);
  color: var(--accent, #1d4ed8);
  font-size: 11px;
  padding: 1px 6px;
}

.job-backfill-btn,
.job-delete-btn {
  flex-shrink: 0;
}

.history-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  margin-bottom: 10px;
  flex-wrap: wrap;
}

.history-title-wrap {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.history-controls {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.select-sm {
  height: 30px;
  padding: 2px 8px;
  font-size: 12px;
  width: auto;
  min-width: 108px;
}

.history-header .panel-title {
  margin: 0;
}

.backfill-queue-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 10px;
  padding: 8px 12px;
  border-radius: 8px;
  border: 1px solid rgba(37, 99, 235, 0.3);
  background: rgba(37, 99, 235, 0.07);
  font-size: 12px;
}

.backfill-queue-info {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.empty-data-badge {
  cursor: help;
}

.cleanup-notice {
  margin-bottom: 10px;
  padding: 8px 12px;
  border-radius: 8px;
  border: 1px solid rgba(37, 99, 235, 0.25);
  background: rgba(37, 99, 235, 0.06);
  color: var(--text-primary, #1e293b);
  font-size: 12px;
}

.cleanup-confirm-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  margin-bottom: 12px;
  border-radius: 8px;
  border: 1px solid rgba(239, 68, 68, 0.35);
  background: rgba(239, 68, 68, 0.05);
  font-size: 12px;
}

.cleanup-confirm-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px 12px;
  flex-wrap: wrap;
}

.cleanup-policy-hint {
  margin: 0;
}

.cleanup-candidate-list {
  list-style: none;
  padding: 0;
  margin: 0;
  max-height: 200px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.cleanup-candidate-item {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  padding: 6px 8px;
  border-radius: 6px;
  background: rgba(255, 255, 255, 0.75);
  border: 1px solid rgba(148, 163, 184, 0.25);
}

.cleanup-candidate-main {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.cleanup-candidate-size {
  flex-shrink: 0;
  font-variant-numeric: tabular-nums;
  font-weight: 600;
}

.delete-confirm-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  padding: 10px 12px;
  margin-bottom: 10px;
  border-radius: 8px;
  border: 1px solid rgba(239, 68, 68, 0.35);
  background: rgba(239, 68, 68, 0.06);
  font-size: 12px;
}

.delete-confirm-text {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.delete-files-option {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
}

.delete-confirm-actions {
  display: flex;
  align-items: center;
  gap: 6px;
}

.job-meta {
  color: var(--text-muted, #6b7280);
  font-size: 12px;
}

.schedule-card {
  padding-top: 12px;
  padding-bottom: 12px;
}

.schedule-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px 14px;
  flex-wrap: wrap;
}

.schedule-title-wrap {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.schedule-title-wrap .panel-title {
  margin: 0;
}

.schedule-rule-pill {
  font-size: 12px;
  color: var(--accent, #1d4ed8);
  background: rgba(37, 99, 235, 0.08);
  padding: 2px 8px;
  border-radius: 999px;
}

.schedule-meta-summary {
  display: inline-flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}

.schedule-last-msg {
  margin: 6px 0 0;
}

.schedule-feedback {
  margin-top: 8px;
}

.schedule-editor {
  margin-top: 10px;
  padding-top: 10px;
  border-top: 1px solid rgba(148, 163, 184, 0.22);
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.schedule-top-controls {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.schedule-switch-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
}

.schedule-times-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.schedule-inline-label {
  margin: 0;
}

.time-chip-list {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.time-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: 999px;
  background: rgba(37, 99, 235, 0.1);
  color: var(--text-primary, #1e293b);
  font-size: 12px;
  font-variant-numeric: tabular-nums;
}

.time-chip-remove {
  border: none;
  background: transparent;
  color: var(--text-muted, #64748b);
  cursor: pointer;
  padding: 0 2px;
  font-size: 13px;
  line-height: 1;
}

.time-chip-remove:disabled {
  opacity: 0.35;
  cursor: not-allowed;
}

.time-add-group {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.time-input {
  width: 82px;
  padding: 4px 8px;
  font-size: 12px;
  font-variant-numeric: tabular-nums;
}

.schedule-binding-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px 10px;
}

.schedule-actions {
  margin-top: 2px;
}

.schedule-readonly {
  margin-top: 8px;
  padding-top: 8px;
  border-top: 1px solid rgba(148, 163, 184, 0.22);
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px 12px;
  flex-wrap: wrap;
  font-size: 12px;
}

.schedule-readonly-items {
  display: inline-flex;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
}

.badge-muted {
  background: rgba(148, 163, 184, 0.2);
  color: var(--text-muted, #475569);
}

.badge-inline {
  font-size: 11px;
  padding: 1px 6px;
  vertical-align: middle;
}

@media (max-width: 900px) {
  .form-grid,
  .schedule-binding-grid {
    grid-template-columns: 1fr;
  }
}
</style>
