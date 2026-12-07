<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { fetchTrafficLogs } from '../api/analytics';
import type { HttpTrafficLogItem, HttpTrafficLogSummary } from '../types/api';
import { formatLocalDateTime, formatRoleLabel } from '../utils/formatters';

const loading = ref(false);
const errorMsg = ref('');
const items = ref<HttpTrafficLogItem[]>([]);
const total = ref(0);
const summary = ref<HttpTrafficLogSummary>({
  total_requests: 0,
  error_requests: 0,
  avg_latency_ms: 0,
  total_response_bytes: 0,
});

const pathPrefix = ref('');
const methodFilter = ref('');
const statusCodeFilter = ref('');
const fromInput = ref('');
const toInput = ref('');
const limit = 50;
const offset = ref(0);

const hasPrev = computed(() => offset.value > 0);
const hasNext = computed(() => offset.value + items.value.length < total.value);

function toIsoParam(localValue: string): string | undefined {
  const clean = localValue.trim();
  if (!clean) {
    return undefined;
  }
  const dt = new Date(clean);
  if (Number.isNaN(dt.getTime())) {
    return undefined;
  }
  return dt.toISOString();
}

function formatByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return '0 B';
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

async function loadLogs(nextOffset = 0): Promise<void> {
  loading.value = true;
  errorMsg.value = '';
  offset.value = Math.max(0, nextOffset);
  try {
    const rawStatus = String(statusCodeFilter.value ?? '').trim();
    let statusCodeParam: number | undefined;
    if (rawStatus) {
      const parsedStatus = Number(rawStatus);
      if (!Number.isInteger(parsedStatus) || parsedStatus < 100 || parsedStatus > 599) {
        errorMsg.value = '状态码需为 100～599 的整数';
        return;
      }
      statusCodeParam = parsedStatus;
    }
    const res = await fetchTrafficLogs({
      path_prefix: pathPrefix.value.trim() || undefined,
      method: methodFilter.value || undefined,
      status_code: statusCodeParam,
      from: toIsoParam(fromInput.value),
      to: toIsoParam(toInput.value),
      limit,
      offset: offset.value,
    });
    total.value = res.total;
    items.value = res.items;
    summary.value = res.summary;
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载接口流量日志失败';
  } finally {
    loading.value = false;
  }
}

function resetFilters(): void {
  pathPrefix.value = '';
  methodFilter.value = '';
  statusCodeFilter.value = '';
  fromInput.value = '';
  toInput.value = '';
  void loadLogs(0);
}

onMounted(() => {
  void loadLogs(0);
});
</script>

<template>
  <section class="panel-card traffic-panel" data-testid="traffic-log-panel">
    <div class="panel-head">
      <div>
        <h2 class="panel-title">接口流量日志（只读）</h2>
        <p class="panel-desc">
          仅展示本租户下接口调用记录与聚合指标，敏感查询参数与账号口令均已自动脱敏
        </p>
      </div>
      <span class="badge badge-sky">仅管理员可见</span>
    </div>

    <div class="summary-grid" data-testid="traffic-summary-cards">
      <div class="summary-card">
        <div class="summary-label">总请求数</div>
        <div class="summary-value mono" data-testid="traffic-summary-total">{{ summary.total_requests }}</div>
      </div>
      <div class="summary-card">
        <div class="summary-label">异常请求数</div>
        <div class="summary-value mono" data-testid="traffic-summary-errors">{{ summary.error_requests }}</div>
      </div>
      <div class="summary-card">
        <div class="summary-label">平均耗时</div>
        <div class="summary-value mono" data-testid="traffic-summary-latency">{{ summary.avg_latency_ms }} ms</div>
      </div>
      <div class="summary-card">
        <div class="summary-label">总响应流量</div>
        <div class="summary-value mono" data-testid="traffic-summary-bytes">{{ formatByteSize(summary.total_response_bytes) }}</div>
      </div>
    </div>

    <div class="filter-bar">
      <input
        v-model="pathPrefix"
        type="text"
        class="input-control mono"
        placeholder="路径前缀，如 /api/v1/tasks"
        data-testid="traffic-filter-path"
      />
      <select v-model="methodFilter" class="select-control" data-testid="traffic-filter-method">
        <option value="">全部方法</option>
        <option value="GET">GET</option>
        <option value="POST">POST</option>
        <option value="PUT">PUT</option>
        <option value="PATCH">PATCH</option>
        <option value="DELETE">DELETE</option>
      </select>
      <input
        v-model="statusCodeFilter"
        type="number"
        min="100"
        max="599"
        class="input-control status-input"
        placeholder="状态码"
        data-testid="traffic-filter-status"
      />
      <input
        v-model="fromInput"
        type="datetime-local"
        class="input-control"
        title="起始时间"
        data-testid="traffic-filter-from"
      />
      <input
        v-model="toInput"
        type="datetime-local"
        class="input-control"
        title="结束时间"
        data-testid="traffic-filter-to"
      />
      <button
        type="button"
        class="btn btn-primary"
        :disabled="loading"
        data-testid="traffic-query-btn"
        @click="loadLogs(0)"
      >
        {{ loading ? '查询中...' : '查询' }}
      </button>
      <button type="button" class="btn" :disabled="loading" data-testid="traffic-reset-btn" @click="resetFilters">
        重置
      </button>
    </div>

    <div v-if="errorMsg" class="state-error" data-testid="traffic-error-box">
      {{ errorMsg }}
    </div>

    <div class="table-scroll">
      <table class="data-table" data-testid="traffic-log-table">
        <thead>
          <tr>
            <th class="col-nowrap">时间</th>
            <th>方法与路径</th>
            <th class="col-nowrap">状态码</th>
            <th class="col-nowrap">耗时</th>
            <th class="col-nowrap">来源 IP</th>
            <th class="col-actor">操作人</th>
            <th class="col-nowrap">请求/响应大小</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in items" :key="item.log_id">
            <td class="mono col-nowrap" :title="item.created_at_iso">{{ formatLocalDateTime(item.created_at_iso) }}</td>
            <td class="mono">
              <span class="method-tag">{{ item.method }}</span>
              <span>{{ item.path }}</span>
              <span v-if="item.query_redacted" class="query-hint">?{{ item.query_redacted }}</span>
            </td>
            <td class="col-nowrap">
              <span
                class="badge"
                :class="item.status_code >= 400 ? 'badge-danger' : 'badge-ok'"
              >
                {{ item.status_code }}
              </span>
            </td>
            <td class="mono col-nowrap">{{ item.latency_ms }} ms</td>
            <td class="mono col-nowrap">{{ item.client_ip || '—' }}</td>
            <td class="col-actor">
              <span v-if="item.user_id">{{ item.user_id }} · {{ formatRoleLabel(item.actor_role) }}</span>
              <span v-else>—</span>
            </td>
            <td class="mono col-nowrap">{{ formatByteSize(item.request_bytes) }} / {{ formatByteSize(item.response_bytes) }}</td>
          </tr>
          <tr v-if="!loading && items.length === 0">
            <td colspan="7" class="empty-cell">暂无匹配的接口流量日志</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="pager-row">
      <span class="muted-text">共 {{ total }} 条记录</span>
      <div class="pager-actions">
        <button
          type="button"
          class="btn btn-sm"
          :disabled="loading || !hasPrev"
          data-testid="traffic-prev-btn"
          @click="loadLogs(Math.max(0, offset - limit))"
        >
          上一页
        </button>
        <button
          type="button"
          class="btn btn-sm"
          :disabled="loading || !hasNext"
          data-testid="traffic-next-btn"
          @click="loadLogs(offset + limit)"
        >
          下一页
        </button>
      </div>
    </div>
  </section>
</template>

<style scoped>
.traffic-panel {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.panel-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}

.panel-title {
  margin: 0;
  font-size: 15px;
  font-weight: 700;
}

.panel-desc {
  margin: 4px 0 0;
  font-size: 12px;
  color: var(--text-muted);
}

.summary-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 10px;
}

.summary-card {
  padding: 10px 12px;
  border: 1px solid var(--border-subtle);
  border-radius: 8px;
  background: var(--bg-panel);
}

.summary-label {
  font-size: 12px;
  color: var(--text-muted);
}

.summary-value {
  margin-top: 4px;
  font-size: 16px;
  font-weight: 700;
}

.filter-bar {
  display: grid;
  grid-template-columns: minmax(180px, 1.4fr) 115px 96px minmax(165px, 1fr) minmax(165px, 1fr) auto auto;
  gap: 8px;
  align-items: center;
}

.filter-bar > .input-control,
.filter-bar > .select-control {
  min-width: 0;
}

@media (max-width: 1120px) {
  .filter-bar {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
}

@media (max-width: 680px) {
  .filter-bar {
    grid-template-columns: 1fr;
  }
}

.status-input {
  width: 100%;
  min-width: 0;
}

.col-nowrap {
  white-space: nowrap;
}

.col-actor {
  min-width: 140px;
  white-space: nowrap;
}

.method-tag {
  display: inline-block;
  margin-right: 6px;
  font-weight: 700;
}

.query-hint {
  color: var(--text-muted);
}

.empty-cell {
  text-align: center;
  color: var(--text-muted);
  padding: 16px 8px;
}

.pager-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}

.pager-actions {
  display: flex;
  gap: 8px;
}

.muted-text {
  font-size: 12px;
  color: var(--text-muted);
}
</style>
