<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import {
  cancelBulkCollectJob,
  createBulkCollectJob,
  deleteBulkCollectJob,
  downloadBulkCollectArchive,
  downloadBulkCollectFile,
  fetchBulkCollectCatalog,
  fetchBulkCollectCredentialOptions,
  fetchBulkCollectJob,
  fetchBulkCollectJobs,
  retryBulkCollectJob,
} from '../api/bulk_collect';
import { ApiError } from '../api/client';
import TopNavShell from '../components/TopNavShell.vue';
import { useAuthStore } from '../stores/auth';
import type {
  BulkCollectCatalog,
  BulkCollectItem,
  BulkCollectJob,
  BulkCollectRetryMode,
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
const downloading = ref(false);
const detailsCollapsed = ref(false);
const deleteConfirmJob = ref<BulkCollectJob | null>(null);
const deleteFilesChecked = ref(false);
const deletingJobId = ref('');
const errorMsg = ref('');
const successMsg = ref('');
const nowTickMs = ref(Date.now());
const activeJobSyncedAtMs = ref(Date.now());
let pollTimer: number | null = null;
let elapsedTimer: number | null = null;

const form = reactive({
  targetMonth: '',
  areaCode: 'QY1201',
  subdir: '',
  biCred: '',
  posCred: '',
  ecCred: '',
});

const TERMINAL_JOB = new Set(['completed', 'partial_failed', 'failed', 'cancelled']);

function isJobRunning(job: BulkCollectJob | null | undefined): boolean {
  const st = job?.status || '';
  return st === 'queued' || st === 'running';
}

const isRunning = computed(() => isJobRunning(activeJob.value));

const isTerminal = computed(() => {
  const st = activeJob.value?.status || '';
  return TERMINAL_JOB.has(st);
});

const hasRetryableItems = computed(() => {
  const job = activeJob.value;
  if (!job || !TERMINAL_JOB.has(job.status)) {
    return false;
  }
  if (job.summary.failed > 0 || (job.summary.cancelled ?? 0) > 0) {
    return true;
  }
  return job.reports.some((r) => r.status === 'failed' || r.status === 'cancelled');
});

const progressPercent = computed(() => {
  const job = activeJob.value;
  if (!job || !job.total) {
    return 0;
  }
  const done = job.summary.success + job.summary.failed + (job.summary.cancelled ?? 0);
  return Math.min(100, Math.round((done / job.total) * 100));
});

const canSubmit = computed(() => {
  return (
    !loading.value &&
    /^\d{4}-(0[1-9]|1[0-2])$/.test(form.targetMonth.trim()) &&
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
  if (pollTimer !== null) {
    window.clearTimeout(pollTimer);
    pollTimer = null;
  }
}

function stopElapsedTimer(): void {
  if (elapsedTimer !== null) {
    window.clearInterval(elapsedTimer);
    elapsedTimer = null;
  }
}

function schedulePoll(jobId: string): void {
  stopPolling();
  pollTimer = window.setTimeout(() => {
    void pollJob(jobId);
  }, 1500);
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

async function pollJob(jobId: string): Promise<void> {
  try {
    const job = await fetchBulkCollectJob(jobId);
    if (activeJob.value?.job_id === jobId) {
      activeJob.value = job;
    }
    syncJobIntoHistory(job);
    if (TERMINAL_JOB.has(job.status)) {
      stopPolling();
      void refreshJobs();
      return;
    }
    schedulePoll(jobId);
  } catch (err) {
    stopPolling();
    if (err instanceof ApiError) {
      errorMsg.value = err.message;
    } else {
      errorMsg.value = '获取采集进度失败，请稍后重试';
    }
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
  await refreshJobs();
  if (!activeJob.value && jobs.value.length > 0) {
    const running = jobs.value.find((j) => isJobRunning(j));
    if (running) {
      activeJob.value = running;
      detailsCollapsed.value = false;
      schedulePoll(running.job_id);
    } else {
      activeJob.value = jobs.value[0];
    }
  }
}

async function submitJob(): Promise<void> {
  if (!canSubmit.value) {
    return;
  }
  loading.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const job = await createBulkCollectJob({
      target_month: form.targetMonth.trim(),
      area_code: form.areaCode.trim() || catalog.value?.area_code_default || 'QY1201',
      subdir: form.subdir.trim(),
      credentials: {
        bi: form.biCred,
        pos: form.posCred,
        ec: form.ecCred,
      },
    });
    activeJob.value = job;
    successMsg.value = `已启动 ${job.target_month} 批量采集（共 ${job.total} 份报表）`;
    if (!TERMINAL_JOB.has(job.status)) {
      schedulePoll(job.job_id);
    }
    await refreshJobs();
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '启动批量采集失败';
  } finally {
    loading.value = false;
  }
}

function selectHistoryJob(job: BulkCollectJob): void {
  activeJob.value = job;
  stopPolling();
  if (!TERMINAL_JOB.has(job.status)) {
    schedulePoll(job.job_id);
  }
}

function toggleDetails(): void {
  detailsCollapsed.value = !detailsCollapsed.value;
}

async function handleCancelJob(): Promise<void> {
  const job = activeJob.value;
  if (!job || !isJobRunning(job) || cancelling.value) {
    return;
  }
  cancelling.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const updated = await cancelBulkCollectJob(job.job_id);
    activeJob.value = updated;
    stopPolling();
    successMsg.value = `已中断采集作业 ${updated.job_id}，已成功文件已保留`;
    await refreshJobs();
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
    successMsg.value =
      mode === 'failed_only'
        ? `已启动仅重试失败项（作业 ${nextJob.job_id}）`
        : `已启动重新全量采集（新作业 ${nextJob.job_id}）`;
    if (!TERMINAL_JOB.has(nextJob.status)) {
      schedulePoll(nextJob.job_id);
    }
    await refreshJobs();
  } catch (err) {
    errorMsg.value = err instanceof ApiError ? err.message : '重采启动失败';
  } finally {
    retrying.value = false;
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
  stopPolling();
  stopElapsedTimer();
  auth.logout();
  void router.push('/login');
}

onMounted(() => {
  void loadInitial();
});

onBeforeUnmount(() => {
  stopPolling();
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
            {{ catalog?.total ?? 24 }} 份标准报表并生成数据清单
          </p>
        </div>
        <span class="badge badge-sky" data-testid="bulk-catalog-badge">
          标准报表 {{ catalog?.total ?? 24 }} 份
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

      <section v-if="activeJob" class="panel-card" data-testid="bulk-progress-panel">
        <div class="progress-header">
          <div>
            <h2 class="panel-title">
              采集进度 · {{ activeJob.target_month }}（{{ activeJob.area_code }}）
            </h2>
            <p class="field-hint">
              作业编号 {{ activeJob.job_id }} ｜ 保存目录 {{ activeJob.download_dir }}
            </p>
          </div>
          <div class="progress-actions">
            <span class="badge badge-sky" data-testid="bulk-job-status">{{ jobStatusLabel(activeJob.status) }}</span>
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
              v-if="hasRetryableItems"
              type="button"
              class="btn btn-primary btn-sm"
              :disabled="retrying"
              data-testid="bulk-retry-failed-btn"
              @click="handleRetryJob('failed_only')"
            >
              {{ retrying ? '正在重采…' : '仅重试失败项' }}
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
              </td>
              <td>{{ item.row_count ?? '-' }}</td>
              <td>{{ formatSize(item.size_bytes) }}</td>
              <td>{{ formatDuration(item.duration_ms) }}</td>
              <td class="note-cell">
                <span v-if="item.error">{{ item.error }}</span>
                <span v-else-if="item.note">{{ item.note }}</span>
                <span v-else>-</span>
              </td>
              <td>
                <button
                  v-if="item.status === 'success'"
                  type="button"
                  class="btn btn-sm"
                  :data-testid="`bulk-download-${item.report_key}`"
                  @click="downloadSingle(item)"
                >
                  下载
                </button>
                <span v-else>-</span>
              </td>
            </tr>
          </tbody>
        </table>
      </section>

      <section class="panel-card" data-testid="bulk-history-panel">
        <h2 class="panel-title">最近采集记录</h2>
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
        <ul v-else class="job-list">
          <li v-for="(job, idx) in jobs" :key="job.job_id" class="job-item">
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
                  v-if="isActiveHistoryJob(job)"
                  class="badge badge-current"
                  :data-testid="`bulk-history-active-badge-${idx}`"
                >
                  当前查看
                </span>
              </span>
              <span class="job-meta" :data-testid="`bulk-history-meta-${idx}`">
                {{ jobStatusLabel(job.status) }} ｜ 成功 {{ job.summary.success }} / {{ job.summary.total }} ｜
                {{ isJobRunning(job) ? `已用 ${formatClockDuration(jobTotalDurationMs(job))}` : `总耗时 ${formatClockDuration(jobTotalDurationMs(job))}` }}
                ｜ {{ formatTime(job.created_at) }}
              </span>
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

.job-delete-btn {
  flex-shrink: 0;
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

@media (max-width: 900px) {
  .form-grid {
    grid-template-columns: 1fr;
  }
}
</style>
