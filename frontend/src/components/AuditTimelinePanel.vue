<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import { fetchAuditFrameBlobUrl, fetchAuditTimeline } from '../api/analytics';
import {
  downloadTaskAuditReport,
  isExportableAuditTaskId,
  triggerBlobDownload,
} from '../api/batch_and_models';
import { useAuthStore } from '../stores/auth';
import type { AuditTimelineEntry, ExportFormat } from '../types/api';

const auth = useAuthStore();

const EVENT_KIND_OPTIONS = [
  'TASK_STARTED',
  'ACTION_PLANNED',
  'ACTION_EXECUTED',
  'FRAME_CAPTURED',
  'L3_APPROVAL_REQUESTED',
  'L3_APPROVAL_DECISION',
  'SELF_APPROVAL',
  'HUMAN_TAKEOVER',
  'SECURITY_ALERT',
  'FRAME_RECLAIMED',
  'TASK_COMPLETED',
  'TASK_FAILED',
  'ALLOWLIST_PROFILE_CREATED',
  'ALLOWLIST_PROFILE_UPDATED',
  'ALLOWLIST_PROFILE_DISABLED',
  'ALLOWLIST_PROFILE_ENABLED',
  'ALLOWLIST_PROFILE_REAUTH_FAILED',
];

// W13.4：ADMIN 可切换 own / all；USER 恒为 own，且看不到 SECURITY_ALERT 全量
const isAdmin = computed(() => auth.role === 'ADMIN');
const timelineScope = ref<'own' | 'all'>('own');
const effectiveTimelineScope = computed<'own' | 'all'>(() => (isAdmin.value ? timelineScope.value : 'own'));

function switchTimelineScope(next: 'own' | 'all'): void {
  timelineScope.value = isAdmin.value ? next : 'own';
  void loadTimeline();
}

const loading = ref(false);
const errorMsg = ref('');
const entries = ref<AuditTimelineEntry[]>([]);
const nextBeforeSeq = ref<number | null>(null);
const chainValid = ref<boolean>(true);
const rangePreset = ref<'all' | '7d' | '30d'>('all');
const taskIdFilter = ref('');
const eventKindFilter = ref('');
const appliedFrom = ref<string | null>(null);
const appliedTo = ref<string | null>(null);

const previewFrameId = ref<string | null>(null);
const previewTaskId = ref<string | null>(null);
const previewUrl = ref<string | null>(null);
const previewLoading = ref(false);
const previewError = ref('');
const exportingKey = ref<string | null>(null);
const exportError = ref('');

function revokePreviewUrl(): void {
  if (previewUrl.value) {
    URL.revokeObjectURL(previewUrl.value);
    previewUrl.value = null;
  }
}

function closeFrameModal(): void {
  revokePreviewUrl();
  previewFrameId.value = null;
  previewTaskId.value = null;
  previewError.value = '';
}

function buildRangeParams(): { from?: string; to?: string } {
  if (rangePreset.value === 'all') {
    return {};
  }
  const days = rangePreset.value === '7d' ? 7 : 30;
  const now = new Date();
  const fromDt = new Date(now.getTime() - days * 24 * 60 * 60 * 1000);
  return {
    from: fromDt.toISOString(),
    to: now.toISOString(),
  };
}

async function loadTimeline(beforeSeq: number | null = null): Promise<void> {
  loading.value = true;
  errorMsg.value = '';
  try {
    const range = buildRangeParams();
    const res = await fetchAuditTimeline({
      limit: 50,
      before_seq: beforeSeq,
      from: range.from,
      to: range.to,
      task_id: taskIdFilter.value.trim() || undefined,
      event_kind: eventKindFilter.value || undefined,
      scope: effectiveTimelineScope.value,
    });
    entries.value = res.entries;
    nextBeforeSeq.value = res.next_before_seq;
    chainValid.value = Boolean(res.chain_verification.valid);
    appliedFrom.value = res.from;
    appliedTo.value = res.to;
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载审计时间轴失败';
  } finally {
    loading.value = false;
  }
}

async function openMaskedFrame(entry: AuditTimelineEntry): Promise<void> {
  if (!entry.frame_id) {
    return;
  }
  revokePreviewUrl();
  previewTaskId.value = entry.task_id;
  previewFrameId.value = entry.frame_id;
  previewError.value = '';
  previewLoading.value = true;
  try {
    previewUrl.value = await fetchAuditFrameBlobUrl(entry.task_id, entry.frame_id);
  } catch (err) {
    previewError.value = err instanceof Error ? err.message : '无法加载脱敏审计帧';
  } finally {
    previewLoading.value = false;
  }
}

async function handleExportTaskReport(entry: AuditTimelineEntry, format: ExportFormat): Promise<void> {
  if (!isExportableAuditTaskId(entry.task_id)) {
    return;
  }
  const key = `${entry.seq}:${format}`;
  exportingKey.value = key;
  exportError.value = '';
  try {
    const { blob, filename } = await downloadTaskAuditReport(entry.task_id, format);
    triggerBlobDownload(blob, filename);
  } catch (err) {
    exportError.value = err instanceof Error ? err.message : '导出审计报告失败';
  } finally {
    exportingKey.value = null;
  }
}

onMounted(() => {
  void loadTimeline(null);
});

onBeforeUnmount(() => {
  revokePreviewUrl();
});
</script>

<template>
  <section class="panel-card" data-testid="audit-timeline-panel">
    <div class="panel-head">
      <div>
        <h2 class="panel-title">租户不可篡改审计时间轴与脱敏帧回放</h2>
        <p class="panel-desc">
          严格按 UTC <code class="mono">created_at_ts</code> 检索；历史缺省时间戳条目在全量模式下回退显示
          <code class="mono">created_at</code>
        </p>
      </div>
      <span
        :class="chainValid ? 'badge badge-ok' : 'badge badge-danger'"
        data-testid="chain-valid-badge"
      >
        {{ chainValid ? '哈希链完整性：校验通过 (valid=true)' : '哈希链完整性：检测到异常 (valid=false)' }}
      </span>
    </div>

    <form class="filter-bar" @submit.prevent="loadTimeline(null)">
      <div v-if="isAdmin" class="filter-item">
        <label class="field-label">视图范围</label>
        <div class="scope-switch" role="group" aria-label="审计视图范围" data-testid="audit-scope-switch">
          <button
            type="button"
            class="btn btn-xs"
            :class="{ 'btn-primary': effectiveTimelineScope === 'own' }"
            data-testid="audit-scope-own"
            @click="switchTimelineScope('own')"
          >
            我的
          </button>
          <button
            type="button"
            class="btn btn-xs"
            :class="{ 'btn-primary': effectiveTimelineScope === 'all' }"
            data-testid="audit-scope-all"
            @click="switchTimelineScope('all')"
          >
            全部
          </button>
        </div>
      </div>
      <div class="filter-item">
        <label class="field-label" for="audit-range-select">UTC 时间范围</label>
        <select
          id="audit-range-select"
          v-model="rangePreset"
          class="select-control"
          data-testid="audit-range-select"
        >
          <option value="all">全部时间（含历史记录）</option>
          <option value="7d">最近 7 天 (UTC)</option>
          <option value="30d">最近 30 天 (UTC)</option>
        </select>
      </div>
      <div class="filter-item">
        <label class="field-label" for="audit-task-input">任务 ID 过滤</label>
        <input
          id="audit-task-input"
          v-model="taskIdFilter"
          type="text"
          class="input-control mono"
          placeholder="可选 task_id"
          data-testid="audit-task-filter"
        />
      </div>
      <div class="filter-item">
        <label class="field-label" for="audit-kind-select">事件类型</label>
        <select
          id="audit-kind-select"
          v-model="eventKindFilter"
          class="select-control mono"
          data-testid="audit-kind-filter"
        >
          <option value="">全部事件类型</option>
          <option v-for="kind in EVENT_KIND_OPTIONS" :key="kind" :value="kind">
            {{ kind }}
          </option>
        </select>
      </div>
      <div class="filter-submit">
        <button
          type="submit"
          class="btn btn-primary"
          :disabled="loading"
          data-testid="audit-search-btn"
        >
          {{ loading ? '查询中...' : '查询时间轴' }}
        </button>
      </div>
    </form>

    <div v-if="appliedFrom || appliedTo" class="window-meta mono">
      UTC 过滤窗: [{{ appliedFrom ?? '-∞' }}, {{ appliedTo ?? '+∞' }})
    </div>
    <div v-if="exportError" class="state-error" data-testid="audit-export-error">
      <span>{{ exportError }}</span>
    </div>

    <div v-if="errorMsg" class="state-error" data-testid="audit-error-box">
      <span>{{ errorMsg }}</span>
      <button type="button" class="btn btn-sm" @click="loadTimeline(null)">重试</button>
    </div>

    <div v-else-if="loading && entries.length === 0" class="state-box" data-testid="audit-loading-box">
      正在加载当前租户审计哈希链时间轴...
    </div>

    <div v-else-if="entries.length === 0" class="state-box" data-testid="audit-empty-box">
      当前过滤条件下暂无审计留痕记录
    </div>

    <div v-else class="table-scroll">
      <table class="data-table" data-testid="audit-timeline-table">
        <thead>
          <tr>
            <th>Seq</th>
            <th>UTC 时间 (created_at_ts / 回退)</th>
            <th>事件类型</th>
            <th>任务 ID / 步序</th>
            <th>操作主体</th>
            <th>目标 URL</th>
            <th>记录哈希</th>
            <th>脱敏帧</th>
            <th>审计导出</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="entry in entries" :key="entry.seq">
            <td class="mono">#{{ entry.seq }}</td>
            <td class="mono">
              <div :data-testid="`entry-time-${entry.seq}`">
                {{ entry.created_at_ts ?? entry.created_at }}
              </div>
              <span
                v-if="entry.created_at_ts === null"
                class="badge badge-warn"
                :data-testid="`entry-fallback-${entry.seq}`"
              >
                历史回退
              </span>
            </td>
            <td>
              <span class="badge badge-violet mono">{{ entry.event_kind }}</span>
            </td>
            <td class="mono">
              <div>{{ entry.task_id }}</div>
              <span class="muted-text">step {{ entry.step_index }}</span>
            </td>
            <td class="mono">{{ entry.actor_role }} / {{ entry.actor_id }}</td>
            <td class="mono wrap-url">{{ entry.target_url || '-' }}</td>
            <td class="mono" :title="entry.entry_hash">{{ entry.entry_hash.slice(0, 12) }}...</td>
            <td>
              <button
                v-if="entry.frame_id"
                type="button"
                class="btn btn-sm"
                :data-testid="`view-frame-btn-${entry.seq}`"
                @click="openMaskedFrame(entry)"
              >
                查看脱敏帧
              </button>
              <span v-else class="muted-text">-</span>
            </td>
            <td>
              <div v-if="isExportableAuditTaskId(entry.task_id)" class="export-btn-group">
                <button
                  type="button"
                  class="btn btn-sm"
                  :disabled="exportingKey !== null"
                  :data-testid="`export-task-html-${entry.seq}`"
                  @click="handleExportTaskReport(entry, 'html')"
                >
                  HTML
                </button>
                <button
                  type="button"
                  class="btn btn-sm"
                  :disabled="exportingKey !== null"
                  :data-testid="`export-task-pdf-${entry.seq}`"
                  @click="handleExportTaskReport(entry, 'pdf')"
                >
                  PDF
                </button>
                <button
                  type="button"
                  class="btn btn-sm"
                  :disabled="exportingKey !== null"
                  :data-testid="`export-task-zip-${entry.seq}`"
                  @click="handleExportTaskReport(entry, 'zip')"
                >
                  ZIP
                </button>
              </div>
              <span v-else class="muted-text" :data-testid="`export-disabled-${entry.seq}`">-</span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-if="nextBeforeSeq !== null" class="pager-row">
      <button
        type="button"
        class="btn"
        :disabled="loading"
        data-testid="audit-next-page-btn"
        @click="loadTimeline(nextBeforeSeq)"
      >
        加载更早记录 (before seq {{ nextBeforeSeq }})
      </button>
    </div>

    <div v-if="previewFrameId" class="frame-modal-mask" data-testid="frame-preview-modal">
      <div class="frame-modal-card panel-card">
        <div class="frame-modal-head">
          <div>
            <strong>脱敏审计截图回放</strong>
            <div class="mono muted-text">{{ previewTaskId }} / {{ previewFrameId }}</div>
          </div>
          <button
            type="button"
            class="btn btn-sm"
            data-testid="close-frame-modal-btn"
            @click="closeFrameModal"
          >
            关闭
          </button>
        </div>
        <div v-if="previewLoading" class="state-box">正在核验磁盘 SHA-256 并加载脱敏截图...</div>
        <div v-else-if="previewError" class="state-error" data-testid="frame-preview-error">
          <span>{{ previewError }}</span>
        </div>
        <div v-else-if="previewUrl" class="frame-img-box">
          <img
            :src="previewUrl"
            alt="服务端脱敏审计帧"
            class="frame-img"
            data-testid="frame-preview-img"
          />
        </div>
      </div>
    </div>
  </section>
</template>

<style scoped>
.panel-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 14px;
}

.panel-title {
  margin: 0;
  font-size: 15px;
  font-weight: 700;
  color: var(--text-primary);
}

.panel-desc {
  margin: 2px 0 0;
  font-size: 12px;
  color: var(--text-muted);
}

.scope-switch {
  display: flex;
  gap: 4px;
}

.btn-xs {
  padding: 2px 8px;
  font-size: 11px;
}

.filter-bar {
  display: grid;
  grid-template-columns: auto 200px 1fr 220px auto;
  gap: 10px;
  align-items: end;
  margin-bottom: 12px;
}

@media (max-width: 960px) {
  .filter-bar {
    grid-template-columns: 1fr;
  }
}

.window-meta {
  font-size: 11px;
  color: var(--text-muted);
  margin-bottom: 10px;
}

.muted-text {
  font-size: 11px;
  color: var(--text-muted);
}

.wrap-url {
  max-width: 240px;
  word-break: break-all;
}

.pager-row {
  margin-top: 12px;
  display: flex;
  justify-content: flex-end;
}

.frame-modal-mask {
  position: fixed;
  inset: 0;
  background: rgba(15, 23, 42, 0.55);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
  z-index: 60;
}

.frame-modal-card {
  width: min(880px, 95vw);
  max-height: 90vh;
  overflow: auto;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.frame-modal-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
}

.frame-img-box {
  background: var(--canvas-frame-bg);
  border-radius: 8px;
  padding: 8px;
  text-align: center;
}

.frame-img {
  max-width: 100%;
  max-height: 70vh;
  border-radius: 6px;
}

.export-btn-group {
  display: flex;
  gap: 4px;
  flex-wrap: wrap;
}
</style>
