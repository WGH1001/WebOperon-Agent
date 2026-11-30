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
} from '../api/analytics';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import type {
  AnalyticsSummary,
  CostSeriesResponse,
  TierPolicyResponse,
} from '../types/api';

const auth = useAuthStore();
const cockpit = useCockpitStore();
const router = useRouter();

const daysWindow = ref<7 | 14 | 30>(7);
const loading = ref(false);
const errorMsg = ref('');
const summary = ref<AnalyticsSummary | null>(null);
const costSeries = ref<CostSeriesResponse | null>(null);
const tierPolicy = ref<TierPolicyResponse | null>(null);

// W13.4：ADMIN 可切换 own / all；USER 恒为 own（后端对 scope=all 返回 403）
const isAdmin = computed(() => auth.role === 'ADMIN');
const costScope = ref<'own' | 'all'>('own');
const effectiveCostScope = computed<'own' | 'all'>(() => (isAdmin.value ? costScope.value : 'own'));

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

const seriesBars = computed(() => {
  const pts = costSeries.value?.points ?? [];
  if (pts.length === 0) {
    return [];
  }
  const unitsList = pts.map((p) => decimalCostToTenThousandths(p.platform_cost_rmb ?? p.cost_rmb));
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
    return {
      ...pt,
      platformDisplayCost: pt.platform_cost_rmb ?? pt.cost_rmb,
      shortDate: pt.bucket_start.slice(0, 10),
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
  return formatTenantCostCell(summary.value.tenant_cost_rmb, summary.value.tenant_cost_status);
});

const summaryTenantBadgeText = computed(() => {
  if (!summary.value) {
    return 'UNKNOWN';
  }
  if (summary.value.tenant_cost_source === 'SELF_REPORTED') {
    return 'SELF_REPORTED · 估算';
  }
  if (summary.value.tenant_cost_status === 'UNMETERED') {
    return 'UNMETERED · 未计量';
  }
  return 'UNKNOWN · 未知/不适用';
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
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载成本治理看板失败';
  } finally {
    loading.value = false;
  }
}

async function handleLogout(): Promise<void> {
  cockpit.cleanupStreams();
  cockpit.resetMemoryTelemetry();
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
          <h1 class="view-title">双模感知与成本治理看板</h1>
          <p class="view-subtitle">
            全口径 Decimal 字符串核算 · AXTree 主通道 vs VLM ROI 视觉占比 · 后端实时下发三档熔断策略
          </p>
        </div>
        <div class="controls-row">
          <div
            v-if="isAdmin"
            class="scope-switch"
            role="group"
            aria-label="成本视图范围"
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
            <option :value="7">最近 7 天 (UTC)</option>
            <option :value="14">最近 14 天 (UTC)</option>
            <option :value="30">最近 30 天 (UTC)</option>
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
        正在聚合租户成本与双模感知指标...
      </div>

      <template v-else-if="summary">
        <section class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-label">
              <span>窗口平台实付成本</span>
              <span class="badge badge-sky">{{ summary.timezone }}</span>
            </div>
            <div class="kpi-value" data-testid="cost-total-rmb">
              {{ formatRmb(summaryPlatformCost) }}
            </div>
            <div class="kpi-sub">累计执行 {{ summary.total_tasks }} 个任务 · 平台内置目录核算</div>
          </div>

          <div class="kpi-card">
            <div class="kpi-label">
              <span>租户成本估算（BYOK）</span>
              <span class="badge badge-violet" data-testid="cost-tenant-source">
                {{ summaryTenantBadgeText }}
              </span>
            </div>
            <div class="kpi-value" data-testid="cost-tenant-rmb">
              {{ summaryTenantCostDisplay }}
            </div>
            <div class="kpi-sub badge-inline-row">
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
              <span>AXTree 文本免视觉占比</span>
              <span class="badge badge-ok">0 视觉 Token</span>
            </div>
            <div class="kpi-value" data-testid="cost-ax-share">{{ axTreeSharePct }}</div>
            <div class="kpi-sub mono">
              AXTree {{ summary.ax_tree_steps }} 步 / VLM {{ summary.vision_calls }} 次 / 总步
              {{ summary.steps_total }}
            </div>
          </div>

          <div class="kpi-card">
            <div class="kpi-label">
              <span>0-Token 混合回放任务</span>
              <span class="badge badge-violet">窗口内</span>
            </div>
            <div class="kpi-value" data-testid="cost-replay-count">
              {{ summary.replay_task_count }}
            </div>
            <div class="kpi-sub mono">UTC [{{ summary.from.slice(0, 10) }}, {{ summary.to.slice(0, 10) }})</div>
          </div>

          <div class="kpi-card">
            <div class="kpi-label">
              <span>剧本 / 待审提案</span>
              <span class="badge badge-warn">当前存量</span>
            </div>
            <div class="kpi-value" data-testid="cost-inventory">
              {{ summary.script_count }} / {{ summary.proposal_count }}
            </div>
            <div class="kpi-sub">当前租户剧本总存量与待审批提案（不受时间窗影响）</div>
          </div>
        </section>

        <section class="two-col-grid">
          <div class="panel-card">
            <div class="sub-head">
              <strong>双模感知结构与任务分布</strong>
              <span class="badge badge-ok">AXTree 优先 · ROI 兜底</span>
            </div>
            <div v-if="summary.steps_total === 0" class="state-box" data-testid="cost-dual-empty">
              当前时间窗内暂无已执行步骤
            </div>
            <div v-else class="dual-body">
              <div class="ratio-bar" aria-label="AXTree与VLM占比条">
                <div class="ratio-ax" :style="{ width: axTreeShareWidth }" />
                <div class="ratio-vlm" :style="{ width: vlmShareWidth }" />
              </div>
              <div class="ratio-legend mono">
                <span>● AXTree 文本通道：{{ summary.ax_tree_steps }} 步 ({{ axTreeSharePct }})</span>
                <span>● VLM 局部视觉唤醒：{{ summary.vision_calls }} 次</span>
              </div>
            </div>

            <div class="dist-block">
              <div class="field-label">任务状态分布</div>
              <div class="pill-wrap">
                <span
                  v-for="(cnt, st) in summary.status_counts"
                  :key="st"
                  class="badge badge-sky mono"
                >
                  {{ st }}: {{ cnt }}
                </span>
                <span v-if="Object.keys(summary.status_counts).length === 0" class="muted-text">
                  暂无任务分布
                </span>
              </div>
            </div>

            <div class="dist-block">
              <div class="field-label">降级档位调用分布</div>
              <div class="pill-wrap">
                <span
                  v-for="(cnt, tier) in summary.tier_counts"
                  :key="tier"
                  class="badge badge-violet mono"
                >
                  {{ tier }}: {{ cnt }}
                </span>
                <span v-if="Object.keys(summary.tier_counts).length === 0" class="muted-text">
                  暂无档位分布
                </span>
              </div>
            </div>
          </div>

          <div class="panel-card">
            <div class="sub-head">
              <strong>UTC 按天成本趋势（Decimal 精确字符串）</strong>
              <span class="mono muted-text">granularity=day</span>
            </div>
            <div v-if="seriesBars.length === 0" class="state-box" data-testid="cost-series-empty">
              当前时间窗内暂无按天成本序列数据
            </div>
            <template v-else>
              <div class="bar-chart" data-testid="cost-series-chart">
                <div v-for="bar in seriesBars" :key="bar.bucket_start" class="bar-col">
                  <div class="bar-amount mono">{{ formatRmb(bar.platformDisplayCost) }}</div>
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
                      <th>UTC 日期</th>
                      <th>任务数</th>
                      <th>平台实付成本</th>
                      <th>租户成本估算（租户自填单价，仅供内部参考，不作为对账或结算依据）</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="pt in costSeries?.points ?? []" :key="pt.bucket_start">
                      <td class="mono">{{ pt.bucket_start.slice(0, 10) }}</td>
                      <td class="mono">{{ pt.task_count }}</td>
                      <td class="mono" data-testid="cost-series-platform-cell">
                        {{ formatRmb(pt.platform_cost_rmb ?? pt.cost_rmb) }}
                      </td>
                      <td class="mono" data-testid="cost-series-tenant-cell">
                        {{ formatTenantCostCell(pt.tenant_cost_rmb, pt.tenant_cost_status) }}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </template>
          </div>
        </section>

        <section class="panel-card">
          <div class="sub-head">
            <strong>三档降级熔断策略（后端权威配置实时下发）</strong>
            <span v-if="tierPolicy" class="badge badge-sky mono">
              默认档位: {{ tierPolicy.default_tier }}
            </span>
          </div>
          <div v-if="!tierPolicy || tierPolicy.tiers.length === 0" class="state-box">
            未获取到三档预算策略
          </div>
          <div v-else class="table-scroll">
            <table class="data-table" data-testid="tier-policy-table">
              <thead>
                <tr>
                  <th>档位</th>
                  <th>策略说明</th>
                  <th>步数上限</th>
                  <th>视觉唤醒上限</th>
                  <th>连续自愈上限</th>
                  <th>Token 上限</th>
                  <th>单任务预算上限</th>
                  <th>视觉模式</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="tp in tierPolicy.tiers" :key="tp.tier">
                  <td class="mono">
                    <strong>{{ tp.tier }}</strong>
                    <span v-if="tp.tier === tierPolicy.default_tier" class="badge badge-ok">
                      默认
                    </span>
                  </td>
                  <td>{{ tp.description }}</td>
                  <td class="mono">{{ tp.max_steps }}</td>
                  <td class="mono">{{ tp.max_vision_calls }}</td>
                  <td class="mono">{{ tp.max_consecutive_heals }}</td>
                  <td class="mono">{{ tp.max_total_tokens }}</td>
                  <td class="mono">{{ formatRmb(tp.max_cost_rmb) }}</td>
                  <td class="mono">{{ tp.vision_mode }}</td>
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
  width: 170px;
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
