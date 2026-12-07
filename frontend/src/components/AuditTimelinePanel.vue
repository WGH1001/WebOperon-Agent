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
import {
  formatAuditEventKind,
  formatLocalDateTime,
  formatRoleLabel,
} from '../utils/formatters';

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
  'VAULT_CREDENTIAL_CREATED',
  'VAULT_CREDENTIAL_ROTATED',
  'VAULT_CREDENTIAL_REVOKED',
  'VAULT_CREDENTIAL_REAUTH_FAILED',
  'USER_CREATED',
  'USER_UPDATED',
  'USER_PASSWORD_RESET',
  'USER_PASSWORD_CHANGED',
  'TENANT_POLICY_UPDATED',
];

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
const keywordFilter = ref('');
const displayOrder = ref<'desc' | 'asc'>('desc');
const appliedFrom = ref<string | null>(null);
const appliedTo = ref<string | null>(null);

const displayedEntries = computed(() =>
  displayOrder.value === 'asc' ? [...entries.value].reverse() : entries.value,
);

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
      q: keywordFilter.value.trim() || undefined,
      scope: effectiveTimelineScope.value,
    });
    entries.value = res.entries;
    nextBeforeSeq.value = res.next_before_seq;
    chainValid.value = Boolean(res.chain_verification.valid);
    appliedFrom.value = res.from;
    appliedTo.value = res.to;
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载防篡改操作记录失败';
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
    previewError.value = err instanceof Error ? err.message : '无法加载脱敏画面';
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
    exportError.value = err instanceof Error ? err.message : '导出记录文件失败';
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
        <h2 class="panel-title">防篡改操作记录与脱敏画面回放</h2>
        <p class="panel-desc" title="按 UTC created_at_ts 检索；历史缺省时间戳条目回退显示 created_at">
          只追加不可篡改记录，支持按任务编号、操作类型查询与导出留存证明
        </p>
      </div>
      <span
        :class="chainValid ? 'badge badge-ok' : 'badge badge-danger'"
        data-testid="chain-valid-badge"
        :title="`完整性校验结果：valid=${chainValid}`"
      >
        {{ chainValid ? '防篡改校验通过' : '防篡改校验异常' }}
      </span>
    </div>

    <form class="filter-bar" @submit.prevent="loadTimeline(null)">
      <div v-if="isAdmin" class="filter-item">
        <label class="field-label">查看范围</label>
        <div class="scope-switch" role="group" aria-label="记录查看范围" data-testid="audit-scope-switch">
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
        <label class="field-label" for="audit-range-select">时间范围</label>
        <select
          id="audit-range-select"
          v-model="rangePreset"
          class="select-control"
          data-testid="audit-range-select"
        >
          <option value="all">全部记录（含历史）</option>
          <option value="7d">最近 7 天</option>
          <option value="30d">最近 30 天</option>
        </select>
      </div>
      <div class="filter-item">
        <label class="field-label" for="audit-task-input">任务编号过滤</label>
        <input
          id="audit-task-input"
          v-model="taskIdFilter"
          type="text"
          class="input-control mono"
          placeholder="可选：输入任务编号"
          data-testid="audit-task-filter"
        />
      </div>
      <div class="filter-item">
        <label class="field-label" for="audit-kind-select">操作类型</label>
        <select
          id="audit-kind-select"
          v-model="eventKindFilter"
          class="select-control"
          data-testid="audit-kind-filter"
        >
          <option value="">全部操作类型</option>
          <option v-for="kind in EVENT_KIND_OPTIONS" :key="kind" :value="kind">
            {{ formatAuditEventKind(kind) }}
          </option>
        </select>
      </div>
      <div class="filter-item">
        <label class="field-label" for="audit-q-input">关键词过滤</label>
        <input
          id="audit-q-input"
          v-model="keywordFilter"
          type="text"
          class="input-control"
          placeholder="任务 / 网址 / 操作人"
          data-testid="audit-q-filter"
        />
      </div>
      <div class="filter-item">
        <label class="field-label" for="audit-order-select">时间排序</label>
        <select
          id="audit-order-select"
          v-model="displayOrder"
          class="select-control"
          data-testid="audit-order-select"
        >
          <option value="desc">时间倒序</option>
          <option value="asc">时间正序</option>
        </select>
      </div>
      <div class="filter-submit">
        <button
          type="submit"
          class="btn btn-primary"
          :disabled="loading"
          data-testid="audit-search-btn"
        >
          {{ loading ? '查询中...' : '查询记录' }}
        </button>
      </div>
    </form>

    <div v-if="appliedFrom || appliedTo" class="window-meta mono" :title="`UTC 检索窗：[${appliedFrom ?? '-∞'}, ${appliedTo ?? '+∞'})`">
      查询时段：{{ formatLocalDateTime(appliedFrom) }} ~ {{ formatLocalDateTime(appliedTo) }}
    </div>
    <div v-if="exportError" class="state-error" data-testid="audit-export-error">
      <span>{{ exportError }}</span>
    </div>

    <div v-if="errorMsg" class="state-error" data-testid="audit-error-box">
      <span>{{ errorMsg }}</span>
      <button type="button" class="btn btn-sm" @click="loadTimeline(null)">重试</button>
    </div>

    <div v-else-if="loading && entries.length === 0" class="state-box" data-testid="audit-loading-box">
      正在加载防篡改操作记录...
    </div>

    <div v-else-if="entries.length === 0" class="state-box" data-testid="audit-empty-box">
      当前筛选条件下暂无操作留痕记录
    </div>

    <div v-else class="table-scroll">
      <table class="data-table compact-table" data-testid="audit-timeline-table">
        <thead>
          <tr>
            <th>序号</th>
            <th>本地时间</th>
            <th>操作类型</th>
            <th>任务与步序</th>
            <th>操作人</th>
            <th>目标网址</th>
            <th>校验摘要</th>
            <th>脱敏画面</th>
            <th>导出</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="entry in displayedEntries" :key="entry.seq">
            <td class="mono nowrap">#{{ entry.seq }}</td>
            <td class="mono nowrap">
              <div
                :data-testid="`entry-time-${entry.seq}`"
                :title="entry.created_at_ts ?? entry.created_at"
              >
                {{ formatLocalDateTime(entry.created_at_ts ?? entry.created_at) }}
              </div>
              <span
                v-if="entry.created_at_ts === null"
                class="badge badge-warn"
                :data-testid="`entry-fallback-${entry.seq}`"
              >
                历史回退
              </span>
            </td>
            <td class="nowrap">
              <span class="badge badge-violet" :title="entry.event_kind">
                {{ formatAuditEventKind(entry.event_kind) }}
              </span>
            </td>
            <td class="mono task-step-cell">
              <div class="ellipsis" :title="entry.task_id">{{ entry.task_id }}</div>
              <span class="muted-text">第 {{ entry.step_index }} 步</span>
            </td>
            <td class="actor-cell">
              <div>{{ formatRoleLabel(entry.actor_role) }}</div>
              <div class="mono muted-text ellipsis" :title="entry.actor_id">{{ entry.actor_id }}</div>
            </td>
            <td class="mono url-cell">
              <div class="ellipsis" :title="entry.target_url">{{ entry.target_url || '-' }}</div>
            </td>
            <td class="mono nowrap" :title="entry.entry_hash">{{ entry.entry_hash.slice(0, 8) }}...</td>
            <td class="nowrap">
              <button
                v-if="entry.frame_id"
                type="button"
                class="btn btn-xs"
                :data-testid="`view-frame-btn-${entry.seq}`"
                @click="openMaskedFrame(entry)"
              >
                查看画面
              </button>
              <span v-else class="muted-text">-</span>
            </td>
            <td>
              <div v-if="isExportableAuditTaskId(entry.task_id)" class="action-cell">
                <button
                  type="button"
                  class="btn btn-xs"
                  :disabled="exportingKey !== null"
                  :data-testid="`export-task-html-${entry.seq}`"
                  @click="handleExportTaskReport(entry, 'html')"
                >
                  HTML
                </button>
                <button
                  type="button"
                  class="btn btn-xs"
                  :disabled="exportingKey !== null"
                  :data-testid="`export-task-pdf-${entry.seq}`"
                  @click="handleExportTaskReport(entry, 'pdf')"
                >
                  PDF
                </button>
                <button
                  type="button"
                  class="btn btn-xs"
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
        加载更早记录（序号 {{ nextBeforeSeq }} 之前）
      </button>
    </div>

    <div v-if="previewFrameId" class="frame-modal-mask" data-testid="frame-preview-modal">
      <div class="frame-modal-card panel-card">
        <div class="frame-modal-head">
          <div>
            <strong>脱敏画面回放</strong>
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
        <div v-if="previewLoading" class="state-box">正在核验文件完整性并加载脱敏截图...</div>
        <div v-else-if="previewError" class="state-error" data-testid="frame-preview-error">
          <span>{{ previewError }}</span>
        </div>
        <div v-else-if="previewUrl" class="frame-img-box">
          <img
            :src="previewUrl"
            alt="服务端脱敏画面截图"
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
  padding: 2px 7px;
  font-size: 11px;
}

.filter-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 10px;
  margin-bottom: 12px;
}

.filter-item {
  display: flex;
  flex-direction: column;
  gap: 4px;
  flex: 1 1 160px;
  min-width: 145px;
}

.filter-submit {
  display: flex;
  align-items: flex-end;
}

@media (max-width: 680px) {
  .filter-item,
  .filter-submit {
    flex: 1 1 100%;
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

.compact-table th,
.compact-table td {
  padding: 7px 8px;
}

.nowrap {
  white-space: nowrap;
}

.ellipsis {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.task-step-cell {
  max-width: 145px;
}

.actor-cell {
  max-width: 125px;
}

.url-cell {
  max-width: 165px;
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
</style>
