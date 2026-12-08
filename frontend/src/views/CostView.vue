<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';
import TopNavShell from '../components/TopNavShell.vue';
import {
  decimalCostToTenThousandths,
  fetchAnalyticsSummary,
  fetchCostSeries,
  fetchTierPolicy,
  formatIntegerPercent,
  formatRmb,
  formatTenantCostCell,
  formatTenantCostDisplay,
} from '../api/analytics';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import type {
  AnalyticsSummary,
  CostSeriesResponse,
  TenantCostStatus,
  TierPolicyResponse,
} from '../types/api';
import {
  formatCostBudgetLimit,
  formatCostSource,
  formatCostStatus,
  formatLocalDate,
  formatStepBudgetLimit,
  formatTaskStatus,
  formatTierMode,
  formatTokenBudgetLimit,
  formatTokenCount,
  formatVisionBudgetLimit,
  formatVisionMode,
} from '../utils/formatters';

const auth = useAuthStore();
const cockpit = useCockpitStore();
const router = useRouter();

const daysWindow = ref<7 | 14 | 30>(7);
const loading = ref(false);
const errorMsg = ref('');
const summary = ref<AnalyticsSummary | null>(null);
const costSeries = ref<CostSeriesResponse | null>(null);
const tierPolicy = ref<TierPolicyResponse | null>(null);

const isAdmin = computed(() => auth.role === 'ADMIN');
const costScope = ref<'own' | 'all'>('own');
const effectiveCostScope = computed<'own' | 'all'>(() => (isAdmin.value ? costScope.value : 'own'));
const seriesMetric = ref<'platform' | 'tenant' | 'count'>('platform');
const userPickedSeriesMetric = ref(false);

function switchSeriesMetric(metric: 'platform' | 'tenant' | 'count'): void {
  userPickedSeriesMetric.value = true;
  seriesMetric.value = metric;
}

function formatTierDescription(raw: string): string {
  if (!raw) {
    return '';
  }
  return raw
    .replace(/ROI\s+SoM/gi, '局部标注')
    .replace(/\bAXTree\b/gi, '文本结构')
    .replace(/\bCanvas\b/gi, '画布')
    .replace(/\bROI\b/gi, '局部')
    .replace(/\bSoM\b/gi, '元素标注')
    .replace(/\bTokens?\b/gi, '用量');
}

function switchCostScope(next: 'own' | 'all'): void {
  costScope.value = isAdmin.value ? next : 'own';
  void loadCostBoard();
}

const axTreeSharePct = computed(() => {
  if (!summary.value) {
    return '0.0%';
  }
  return formatIntegerPercent(summary.value.ax_tree_steps, summary.value.steps_total);
});

const axTreeShareWidth = computed(() => {
  if (!summary.value || summary.value.steps_total <= 0) {
    return '0%';
  }
  const pct = Math.min(100, Math.round((summary.value.ax_tree_steps * 100) / summary.value.steps_total));
  return `${pct}%`;
});

const vlmShareWidth = computed(() => {
  if (!summary.value || summary.value.steps_total <= 0) {
    return '0%';
  }
  const axPct = Math.min(100, Math.round((summary.value.ax_tree_steps * 100) / summary.value.steps_total));
  return `${100 - axPct}%`;
});

function effTenantCost(pt: {
  tenant_cost_status?: TenantCostStatus;
  tenant_cost_rmb?: string | null;
  tenant_cost_measured_count?: number;
  tenant_cost_measured_rmb?: string | null;
}): string | null {
  const full = pt.tenant_cost_status === 'MEASURED' ? pt.tenant_cost_rmb : null;
  if (full && String(full).trim()) {
    return full;
  }
  const measured = (pt.tenant_cost_measured_count ?? 0) > 0 ? pt.tenant_cost_measured_rmb : null;
  if (measured && String(measured).trim()) {
    return measured;
  }
  return null;
}

const seriesBars = computed(() => {
  const pts = costSeries.value?.points ?? [];
  if (pts.length === 0) {
    return [];
  }
  const metric = seriesMetric.value;
  const unitsList = pts.map((p) => {
    if (metric === 'count') {
      return BigInt(Math.max(0, Math.trunc(p.task_count || 0)));
    }
    if (metric === 'tenant') {
      const effCost = effTenantCost(p);
      return effCost ? decimalCostToTenThousandths(effCost) : 0n;
    }
    return decimalCostToTenThousandths(p.platform_cost_rmb ?? p.cost_rmb);
  });
  let maxUnits = 0n;
  for (const u of unitsList) {
    if (u > maxUnits) {
      maxUnits = u;
    }
  }
  return pts.map((pt, idx) => {
    const units = unitsList[idx] ?? 0n;
    const heightPct =
      maxUnits > 0n ? Math.max(8, Number((units * 100n) / maxUnits)) : 8;
    const effCost = effTenantCost(pt);
    const displayValue =
      metric === 'count'
        ? `${pt.task_count} 次`
        : metric === 'tenant'
          ? effCost
            ? formatRmb(effCost)
            : formatTenantCostCell(pt.tenant_cost_rmb, pt.tenant_cost_status)
          : formatRmb(pt.platform_cost_rmb ?? pt.cost_rmb);
    return {
      ...pt,
      platformDisplayCost: pt.platform_cost_rmb ?? pt.cost_rmb,
      displayValue,
      shortDate: formatLocalDate(pt.bucket_start),
      heightPct,
    };
  });
});

const summaryPlatformCost = computed(() => {
  if (!summary.value) {
    return '0.0000';
  }
  return summary.value.platform_cost_rmb ?? summary.value.total_cost_rmb;
});

const summaryTenantCostDisplay = computed(() => {
  if (!summary.value) {
    return '—';
  }
  const measuredClean = String(summary.value.tenant_cost_measured_rmb ?? '').trim();
  if (
    summary.value.tenant_cost_status !== 'MEASURED' &&
    (summary.value.tenant_cost_measured_count ?? 0) > 0 &&
    measuredClean
  ) {
    return formatRmb(measuredClean);
  }
  return formatTenantCostCell(summary.value.tenant_cost_rmb, summary.value.tenant_cost_status);
});

const summaryTenantBadgeText = computed(() => {
  if (!summary.value) {
    return '暂无数据';
  }
  if (summary.value.tenant_cost_source === 'SELF_REPORTED') {
    return formatCostSource(summary.value.tenant_cost_source);
  }
  return formatCostStatus(summary.value.tenant_cost_status);
});

async function loadCostBoard(): Promise<void> {
  loading.value = true;
  errorMsg.value = '';
  try {
    const now = new Date();
    const from = new Date(now.getTime() - daysWindow.value * 24 * 60 * 60 * 1000);
    const range = { from: from.toISOString(), to: now.toISOString(), scope: effectiveCostScope.value };
    const [sumRes, seriesRes, policyRes] = await Promise.all([
      fetchAnalyticsSummary(range),
      fetchCostSeries(range),
      fetchTierPolicy(),
    ]);
    summary.value = sumRes;
    costSeries.value = seriesRes;
    tierPolicy.value = policyRes;
    if (!userPickedSeriesMetric.value) {
      const pts = seriesRes.points ?? [];
      const hasPositivePlatform = pts.some(
        (p) => decimalCostToTenThousandths(p.platform_cost_rmb ?? p.cost_rmb) > 0n,
      );
      const hasPositiveTenant = pts.some(
        (p) =>
          decimalCostToTenThousandths(effTenantCost(p)) > 0n ||
          decimalCostToTenThousandths(p.tenant_cost_measured_rmb) > 0n,
      );
      seriesMetric.value = !hasPositivePlatform && hasPositiveTenant ? 'tenant' : 'platform';
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载成本看板失败';
  } finally {
    loading.value = false;
  }
}

async function handleLogout(): Promise<void> {
  cockpit.resetWorkspace();
  auth.logout();
  await router.push('/login');
}

onMounted(() => {
  void loadCostBoard();
});
</script>

<template>
  <div class="view-shell" data-testid="cost-view">
    <TopNavShell @logout="handleLogout" />
    <main class="view-container">
      <div class="view-header-row">
        <div>
          <h1 class="view-title">执行与成本看板</h1>
          <p class="view-subtitle" title="高精度 Decimal 字符串核算 · AXTree 主通道 vs VLM ROI 视觉占比">
            高精度金额统计 · 文本结构优先与按需看图占比 · 实时执行保护策略
          </p>
        </div>
        <div class="controls-row">
          <div
            v-if="isAdmin"
            class="scope-switch"
            role="group"
            aria-label="成本统计范围"
            data-testid="cost-scope-switch"
          >
            <button
              type="button"
              class="btn btn-xs"
              :class="{ 'btn-primary': effectiveCostScope === 'own' }"
              data-testid="cost-scope-own"
              @click="switchCostScope('own')"
            >
              我的
            </button>
            <button
              type="button"
              class="btn btn-xs"
              :class="{ 'btn-primary': effectiveCostScope === 'all' }"
              data-testid="cost-scope-all"
              @click="switchCostScope('all')"
            >
              全部
            </button>
          </div>
          <select
            v-model="daysWindow"
            class="select-control window-select"
            data-testid="cost-window-select"
            @change="loadCostBoard"
          >
            <option :value="7">最近 7 天</option>
            <option :value="14">最近 14 天</option>
            <option :value="30">最近 30 天</option>
          </select>
          <button
            type="button"
            class="btn btn-primary"
            :disabled="loading"
            data-testid="cost-refresh-btn"
            @click="loadCostBoard"
          >
            {{ loading ? '统计中...' : '刷新看板' }}
          </button>
        </div>
      </div>

      <div v-if="errorMsg" class="state-error" data-testid="cost-error-box">
        <span>{{ errorMsg }}</span>
        <button type="button" class="btn btn-sm" @click="loadCostBoard">重试</button>
      </div>

      <div v-else-if="loading && !summary" class="state-box" data-testid="cost-loading-box">
        正在汇总成本与感知统计指标...
      </div>

      <template v-else-if="summary">
        <section class="kpi-grid-5">
          <div class="kpi-card">
            <div class="kpi-label">
              <span>窗口平台实付成本</span>
              <span class="badge badge-sky" :title="`统计时区：${summary.timezone}`">近 {{ daysWindow }} 天</span>
            </div>
            <div class="kpi-value" data-testid="cost-total-rmb">
              {{ formatRmb(summaryPlatformCost) }}
            </div>
            <div class="kpi-sub">累计执行 {{ summary.total_tasks }} 个任务 · 按平台目录核算</div>
          </div>

          <div class="kpi-card">
            <div class="kpi-label">
              <span>自建模型参考估算</span>
              <span
                class="badge badge-violet"
                data-testid="cost-tenant-source"
                :title="summary.tenant_cost_source || summary.tenant_cost_status || 'UNKNOWN'"
              >
                {{ summaryTenantBadgeText }}
              </span>
            </div>
            <div class="kpi-value" data-testid="cost-tenant-rmb">
              {{ summaryTenantCostDisplay }}
            </div>
            <div class="kpi-sub badge-inline-row">
              <span class="badge badge-ok" data-testid="cost-tenant-measured-badge">
                已计量 {{ summary.tenant_cost_measured_count ?? 0 }}
              </span>
              <span class="badge badge-warn" data-testid="cost-tenant-unmetered-badge">
                未计量 {{ summary.tenant_cost_unmetered_count ?? 0 }}
              </span>
              <span class="badge badge-sky" data-testid="cost-tenant-unknown-badge">
                未知 {{ summary.tenant_cost_unknown_count ?? 0 }}
              </span>
            </div>
            <div class="kpi-sub" data-testid="cost-tenant-disclaimer">
              估算（租户自填单价，仅供内部参考，不作为对账或结算依据）
            </div>
          </div>

          <div class="kpi-card">
            <div class="kpi-label">
              <span title="AXTree 纯文本免视觉步骤占比">纯文本免看图占比</span>
              <span class="badge badge-ok">零视觉消耗</span>
            </div>
            <div class="kpi-value" data-testid="cost-ax-share">{{ axTreeSharePct }}</div>
            <div class="kpi-sub mono">
              文本 {{ summary.ax_tree_steps }} 步 / 看图 {{ summary.vision_calls }} 次 / 共 {{ summary.steps_total }} 步
            </div>
          </div>

          <div class="kpi-card">
            <div class="kpi-label">
              <span>免模型模板回放任务</span>
              <span class="badge badge-violet">窗口内</span>
            </div>
            <div class="kpi-value" data-testid="cost-replay-count">
              {{ summary.replay_task_count }}
            </div>
            <div class="kpi-sub mono" :title="`UTC: ${summary.from} ~ ${summary.to}`">
              {{ formatLocalDate(summary.from) }} ~ {{ formatLocalDate(summary.to) }}
            </div>
          </div>

          <div class="kpi-card">
            <div class="kpi-label">
              <span>操作模板 / 待审建议</span>
              <span class="badge badge-warn">当前存量</span>
            </div>
            <div class="kpi-value" data-testid="cost-inventory">
              {{ summary.script_count }} / {{ summary.proposal_count }}
            </div>
            <div class="kpi-sub">当前已沉淀操作模板与待审修复建议（全量存量）</div>
          </div>

          <div class="kpi-card">
            <div class="kpi-label">
              <span>窗口 Token 总消耗</span>
              <span class="badge badge-sky">实际累计</span>
            </div>
            <div class="kpi-value mono" data-testid="cost-summary-total-tokens">
              {{ formatTokenCount(summary.total_tokens) }}
            </div>
            <div class="kpi-sub">当前时间窗内全部匹配任务累计 Token 用量</div>
          </div>
        </section>

        <section class="two-col-grid">
          <div class="panel-card">
            <div class="sub-head">
              <strong>感知方式结构与任务分布</strong>
              <span class="badge badge-ok" title="AXTree 优先 · ROI 按需看图">文本结构优先 · 按需看图</span>
            </div>
            <div v-if="summary.steps_total === 0" class="state-box" data-testid="cost-dual-empty">
              当前时间窗内暂无已执行步骤
            </div>
            <div v-else class="dual-body">
              <div class="ratio-bar" aria-label="纯文本感知与视觉看图占比条">
                <div class="ratio-ax" :style="{ width: axTreeShareWidth }" />
                <div class="ratio-vlm" :style="{ width: vlmShareWidth }" />
              </div>
              <div class="ratio-legend">
                <span>● 纯文本结构步：{{ summary.ax_tree_steps }} 步 ({{ axTreeSharePct }})</span>
                <span>● 局部看图调用：{{ summary.vision_calls }} 次</span>
              </div>
            </div>

            <div class="dist-block">
              <div class="field-label">任务状态分布</div>
              <div class="pill-wrap">
                <span
                  v-for="(cnt, st) in summary.status_counts"
                  :key="st"
                  class="badge badge-sky"
                  :title="String(st)"
                >
                  {{ formatTaskStatus(String(st)) }}: {{ cnt }}
                </span>
                <span v-if="Object.keys(summary.status_counts).length === 0" class="muted-text">
                  暂无任务分布
                </span>
              </div>
            </div>

            <div class="dist-block">
              <div class="field-label">执行档位调用分布</div>
              <div class="pill-wrap">
                <span
                  v-for="(cnt, tier) in summary.tier_counts"
                  :key="tier"
                  class="badge badge-violet"
                  :title="String(tier)"
                >
                  {{ formatTierMode(String(tier)) }}: {{ cnt }}
                </span>
                <span v-if="Object.keys(summary.tier_counts).length === 0" class="muted-text">
                  暂无档位分布
                </span>
              </div>
            </div>
          </div>

          <div class="panel-card">
            <div class="sub-head">
              <strong title="按 UTC 自然日聚合的高精度 Decimal 金额">按天成本趋势</strong>
              <div class="pill-wrap" data-testid="cost-series-metric-switch">
                <button
                  type="button"
                  class="btn btn-sm"
                  :class="{ 'btn-primary': seriesMetric === 'platform' }"
                  data-testid="cost-metric-platform"
                  @click="switchSeriesMetric('platform')"
                >
                  平台实付
                </button>
                <button
                  type="button"
                  class="btn btn-sm"
                  :class="{ 'btn-primary': seriesMetric === 'tenant' }"
                  data-testid="cost-metric-tenant"
                  @click="switchSeriesMetric('tenant')"
                >
                  自备估算
                </button>
                <button
                  type="button"
                  class="btn btn-sm"
                  :class="{ 'btn-primary': seriesMetric === 'count' }"
                  data-testid="cost-metric-count"
                  @click="switchSeriesMetric('count')"
                >
                  任务数
                </button>
              </div>
            </div>
            <div v-if="seriesBars.length === 0" class="state-box" data-testid="cost-series-empty">
              当前时间窗内暂无按天成本数据
            </div>
            <template v-else>
              <div class="bar-chart" data-testid="cost-series-chart">
                <div v-for="bar in seriesBars" :key="bar.bucket_start" class="bar-col">
                  <div class="bar-amount mono">{{ bar.displayValue }}</div>
                  <div class="bar-track">
                    <div class="bar-fill" :style="{ height: `${bar.heightPct}%` }" />
                  </div>
                  <div class="bar-date mono">{{ bar.shortDate }}</div>
                </div>
              </div>
              <div class="table-scroll">
                <table class="data-table" data-testid="cost-series-table">
                  <thead>
                    <tr>
                      <th>日期</th>
                      <th>任务数</th>
                      <th>平台实付成本</th>
                      <th>租户成本估算</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="pt in costSeries?.points ?? []" :key="pt.bucket_start">
                      <td class="mono date-col" :title="pt.bucket_start">
                        {{ formatLocalDate(pt.bucket_start) }}
                      </td>
                      <td class="mono">{{ pt.task_count }}</td>
                      <td class="mono" data-testid="cost-series-platform-cell">
                        {{ formatRmb(pt.platform_cost_rmb ?? pt.cost_rmb) }}
                      </td>
                      <td class="mono" data-testid="cost-series-tenant-cell">
                        {{
                          formatTenantCostDisplay(
                            pt.tenant_cost_rmb,
                            pt.tenant_cost_status,
                            pt.tenant_cost_measured_rmb,
                            pt.tenant_cost_measured_count,
                          )
                        }}
                      </td>
                    </tr>
                  </tbody>
                  <tfoot>
                    <tr>
                      <td colspan="4" class="muted-text">
                        说明：估算基于租户自填单价，仅供内部参考，不作为对账或结算依据。
                      </td>
                    </tr>
                  </tfoot>
                </table>
              </div>
            </template>
          </div>
        </section>

        <section class="panel-card">
          <div class="sub-head">
            <div>
              <strong>三档执行与成本保护策略</strong>
              <span class="muted-text policy-baseline-note" data-testid="tier-policy-baseline-note">
                以下为平台默认档位基线；自定义上限以模型配置页生效值为准
              </span>
            </div>
            <span v-if="tierPolicy" class="badge badge-sky" :title="tierPolicy.default_tier">
              默认档位：{{ formatTierMode(tierPolicy.default_tier) }}
            </span>
          </div>
          <div v-if="!tierPolicy || tierPolicy.tiers.length === 0" class="state-box">
            未获取到三档预算策略
          </div>
          <div v-else class="table-scroll">
            <table class="data-table" data-testid="tier-policy-table">
              <thead>
                <tr>
                  <th>档位名称</th>
                  <th>策略说明</th>
                  <th>最大步数</th>
                  <th>看图次数上限</th>
                  <th>连续出错重试上限</th>
                  <th>用量上限</th>
                  <th>单任务费用上限</th>
                  <th>看图策略</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="tp in tierPolicy.tiers" :key="tp.tier">
                  <td :title="tp.tier">
                    <strong>{{ formatTierMode(tp.tier) }}</strong>
                    <span v-if="tp.tier === tierPolicy.default_tier" class="badge badge-ok">
                      默认
                    </span>
                  </td>
                  <td :title="tp.description">{{ formatTierDescription(tp.description) }}</td>
                  <td class="mono">{{ formatStepBudgetLimit(tp.max_steps) }}</td>
                  <td class="mono">{{ formatVisionBudgetLimit(tp.max_vision_calls) }}</td>
                  <td class="mono">{{ tp.max_consecutive_heals }}</td>
                  <td class="mono">{{ formatTokenBudgetLimit(tp.max_total_tokens) }}</td>
                  <td class="mono">{{ formatCostBudgetLimit(tp.max_cost_rmb) }}</td>
                  <td :title="tp.vision_mode">{{ formatVisionMode(tp.vision_mode) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </template>
    </main>
  </div>
</template>

<style scoped>
.scope-switch {
  display: flex;
  gap: 4px;
}

.btn-xs {
  padding: 2px 8px;
  font-size: 11px;
}

.controls-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.window-select {
  width: 130px;
}

.kpi-grid-5 {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
}

.policy-baseline-note {
  margin-left: 10px;
}

@media (max-width: 1024px) {
  .kpi-grid-5 {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 640px) {
  .kpi-grid-5 {
    grid-template-columns: 1fr;
  }
}

.kpi-grid-5 .kpi-card {
  padding: 12px 13px;
}

.kpi-grid-5 .kpi-value {
  font-size: 22px;
}

.sub-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  margin-bottom: 12px;
}

.muted-text {
  font-size: 11px;
  color: var(--text-muted);
}

.date-col {
  white-space: nowrap;
}

.dual-body {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-bottom: 14px;
}

.ratio-bar {
  height: 14px;
  border-radius: 999px;
  overflow: hidden;
  display: flex;
  background: var(--bg-table-head);
  border: 1px solid var(--border-subtle);
}

.ratio-ax {
  background: var(--ok-emerald);
}

.ratio-vlm {
  background: var(--accent-sky);
}

.ratio-legend {
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 11px;
  color: var(--text-secondary);
}

.dist-block {
  margin-top: 10px;
}

.pill-wrap {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.bar-chart {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(70px, 1fr));
  gap: 10px;
  align-items: end;
  padding: 8px 4px 12px;
  margin-bottom: 12px;
  border-bottom: 1px solid var(--border-subtle);
}

.bar-col {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
}

.bar-amount {
  font-size: 11px;
  color: var(--text-secondary);
}

.bar-track {
  width: 100%;
  max-width: 44px;
  height: 92px;
  background: var(--bg-panel);
  border: 1px solid var(--border-subtle);
  border-radius: 6px;
  display: flex;
  align-items: flex-end;
  overflow: hidden;
}

.bar-fill {
  width: 100%;
  background: var(--accent-sky);
  border-radius: 4px 4px 0 0;
}

.bar-date {
  font-size: 10px;
  color: var(--text-muted);
}

.badge-inline-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 4px;
}
</style>
