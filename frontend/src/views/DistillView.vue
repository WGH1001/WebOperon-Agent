<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';
import TopNavShell from '../components/TopNavShell.vue';
import {
  approveScriptVersion,
  fetchAnalyticsSummary,
  fetchScriptVersions,
  fetchScripts,
  rejectScriptVersion,
  rollbackScriptVersion,
} from '../api/analytics';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import type {
  AnalyticsSummary,
  DistilledScriptSummary,
  DistilledScriptVersionDetail,
} from '../types/api';

const auth = useAuthStore();
const cockpit = useCockpitStore();
const router = useRouter();

const loading = ref(false);
const detailLoading = ref(false);
const actionSubmitting = ref(false);
const errorMsg = ref('');
const actionMsg = ref('');
const scripts = ref<DistilledScriptSummary[]>([]);
const selectedScriptId = ref<string>('');
const versions = ref<DistilledScriptVersionDetail[]>([]);
const analyticsSummary = ref<AnalyticsSummary | null>(null);
const governanceComment = ref('');

// W13.4 两角色：USER 与 ADMIN 均可治理自己范围内的剧本；ADMIN 额外可切全租户视图
const canManageScripts = computed(() => auth.canManageScripts);
const isAdmin = computed(() => auth.role === 'ADMIN');

const scriptScope = ref<'own' | 'all'>('own');
const effectiveScriptScope = computed<'own' | 'all'>(() => (isAdmin.value ? scriptScope.value : 'own'));

function switchScriptScope(next: 'own' | 'all'): void {
  scriptScope.value = isAdmin.value ? next : 'own';
  selectedScriptId.value = '';
  void loadWorkspace();
}

const publishedCount = computed(
  () => scripts.value.filter((s) => s.published_version !== null).length,
);
const pendingProposalCount = computed(
  () => scripts.value.filter((s) => s.pending_proposal_version !== null).length,
);
const selectedScript = computed(
  () => scripts.value.find((s) => s.script_id === selectedScriptId.value) ?? null,
);

function statusBadgeClass(status: string): string {
  switch (status) {
    case 'PUBLISHED':
      return 'badge badge-ok';
    case 'PROPOSAL_PENDING':
      return 'badge badge-warn';
    case 'REJECTED':
      return 'badge badge-danger';
    default:
      return 'badge badge-sky';
  }
}

async function loadVersions(scriptId: string): Promise<void> {
  if (!scriptId) {
    versions.value = [];
    return;
  }
  detailLoading.value = true;
  try {
    versions.value = await fetchScriptVersions(scriptId);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载剧本版本明细失败';
  } finally {
    detailLoading.value = false;
  }
}

async function selectScript(scriptId: string): Promise<void> {
  selectedScriptId.value = scriptId;
  actionMsg.value = '';
  await loadVersions(scriptId);
}

async function loadWorkspace(): Promise<void> {
  loading.value = true;
  errorMsg.value = '';
  try {
    const scriptList = await fetchScripts(undefined, effectiveScriptScope.value);
    scripts.value = scriptList;
    analyticsSummary.value = await fetchAnalyticsSummary({ scope: effectiveScriptScope.value });
    const targetId =
      selectedScriptId.value && scriptList.some((s) => s.script_id === selectedScriptId.value)
        ? selectedScriptId.value
        : scriptList[0]?.script_id ?? '';
    selectedScriptId.value = targetId;
    if (targetId) {
      await loadVersions(targetId);
    } else {
      versions.value = [];
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载蒸馏剧本列表失败';
  } finally {
    loading.value = false;
  }
}

async function handleApprove(ver: DistilledScriptVersionDetail): Promise<void> {
  actionSubmitting.value = true;
  errorMsg.value = '';
  actionMsg.value = '';
  try {
    const updated = await approveScriptVersion(
      ver.script_id,
      ver.version,
      governanceComment.value.trim(),
    );
    actionMsg.value = `已批准发布 ${updated.script_id} v${updated.version}`;
    governanceComment.value = '';
    await loadWorkspace();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '发布批准失败';
  } finally {
    actionSubmitting.value = false;
  }
}

async function handleReject(ver: DistilledScriptVersionDetail): Promise<void> {
  actionSubmitting.value = true;
  errorMsg.value = '';
  actionMsg.value = '';
  try {
    const updated = await rejectScriptVersion(
      ver.script_id,
      ver.version,
      governanceComment.value.trim() || '管理员驳回提案',
    );
    actionMsg.value = `已驳回提案 ${updated.script_id} v${updated.version}`;
    governanceComment.value = '';
    await loadWorkspace();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '驳回提案失败';
  } finally {
    actionSubmitting.value = false;
  }
}

async function handleRollback(ver: DistilledScriptVersionDetail): Promise<void> {
  actionSubmitting.value = true;
  errorMsg.value = '';
  actionMsg.value = '';
  try {
    const updated = await rollbackScriptVersion(
      ver.script_id,
      ver.version,
      governanceComment.value.trim() || `回滚恢复至 v${ver.version}`,
    );
    actionMsg.value = `已回滚激活 ${updated.script_id} v${updated.version}`;
    governanceComment.value = '';
    await loadWorkspace();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '版本回滚失败';
  } finally {
    actionSubmitting.value = false;
  }
}

async function handleLogout(): Promise<void> {
  cockpit.cleanupStreams();
  cockpit.resetMemoryTelemetry();
  auth.logout();
  await router.push('/login');
}

onMounted(() => {
  void loadWorkspace();
});
</script>

<template>
  <div class="view-shell" data-testid="distill-view">
    <TopNavShell @logout="handleLogout" />
    <main class="view-container">
      <div class="view-header-row">
        <div>
          <h1 class="view-title">轨迹蒸馏与剧本版本治理台</h1>
          <p class="view-subtitle">
            基于语义定位（Role + AccessibleName + 状态断言）的可复用剧本仓库与 vNext 自愈提案审批
          </p>
        </div>
        <div class="header-actions">
          <div
            v-if="isAdmin"
            class="scope-switch"
            role="group"
            aria-label="剧本视图范围"
            data-testid="distill-scope-switch"
          >
            <button
              type="button"
              class="btn btn-xs"
              :class="{ 'btn-primary': effectiveScriptScope === 'own' }"
              data-testid="distill-scope-own"
              @click="switchScriptScope('own')"
            >
              我的
            </button>
            <button
              type="button"
              class="btn btn-xs"
              :class="{ 'btn-primary': effectiveScriptScope === 'all' }"
              data-testid="distill-scope-all"
              @click="switchScriptScope('all')"
            >
              全部
            </button>
          </div>
          <button
            type="button"
            class="btn"
            :disabled="loading"
            data-testid="distill-refresh-btn"
            @click="loadWorkspace"
          >
            {{ loading ? '刷新中...' : '刷新剧本台' }}
          </button>
        </div>
      </div>

      <section class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label">
            <span>沉淀剧本总数</span>
            <span class="badge badge-sky">当前存量</span>
          </div>
          <div class="kpi-value" data-testid="distill-kpi-total">{{ scripts.length }}</div>
          <div class="kpi-sub">本租户所有已蒸馏剧本</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">
            <span>已发布生效剧本</span>
            <span class="badge badge-ok">PUBLISHED</span>
          </div>
          <div class="kpi-value" data-testid="distill-kpi-published">{{ publishedCount }}</div>
          <div class="kpi-sub">可直接参与 0-Token 混合回放</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">
            <span>待审自愈提案</span>
            <span class="badge badge-warn">当前存量</span>
          </div>
          <div class="kpi-value" data-testid="distill-kpi-proposals">{{ pendingProposalCount }}</div>
          <div class="kpi-sub">由站点变更原地 VLM 自愈聚合生成</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">
            <span>近 7 天回放任务数</span>
            <span class="badge badge-violet">UTC</span>
          </div>
          <div class="kpi-value" data-testid="distill-kpi-replay">
            {{ analyticsSummary ? analyticsSummary.replay_task_count : '-' }}
          </div>
          <div class="kpi-sub">
            来源：/api/v1/analytics/summary（{{ effectiveScriptScope === 'all' ? '全租户' : '本人任务' }}）
          </div>
        </div>
      </section>

      <div v-if="errorMsg" class="state-error" data-testid="distill-error-box">
        <span>{{ errorMsg }}</span>
        <button type="button" class="btn btn-sm" @click="loadWorkspace">重试</button>
      </div>
      <div v-if="actionMsg" class="action-banner" data-testid="distill-action-msg">
        {{ actionMsg }}
      </div>

      <section class="distill-split">
        <div class="panel-card">
          <div class="sub-head">
            <strong>剧本资产清单</strong>
            <span class="muted-text">点击行查看版本演化与提案 diff</span>
          </div>
          <div v-if="loading && scripts.length === 0" class="state-box" data-testid="distill-loading-box">
            正在加载蒸馏剧本清单...
          </div>
          <div v-else-if="scripts.length === 0" class="state-box" data-testid="distill-empty-box">
            当前租户尚无蒸馏剧本，请先完成任务执行后在后端触发蒸馏
          </div>
          <div v-else class="table-scroll">
            <table class="data-table" data-testid="distill-scripts-table">
              <thead>
                <tr>
                  <th>剧本 ID / 名称</th>
                  <th>白名单模板</th>
                  <th>当前生效</th>
                  <th>待审提案</th>
                  <th>最近更新</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="sc in scripts"
                  :key="sc.script_id"
                  class="clickable-row"
                  :class="{ 'row-selected': sc.script_id === selectedScriptId }"
                  :data-testid="`script-row-${sc.script_id}`"
                  @click="selectScript(sc.script_id)"
                >
                  <td>
                    <div class="mono"><strong>{{ sc.script_id }}</strong></div>
                    <div class="muted-text">{{ sc.name || '未命名剧本' }}</div>
                  </td>
                  <td class="mono">{{ sc.profile_id }}</td>
                  <td class="mono">
                    <span v-if="sc.published_version !== null" class="badge badge-ok">
                      v{{ sc.published_version }}
                    </span>
                    <span v-else class="muted-text">未发布</span>
                  </td>
                  <td class="mono">
                    <span v-if="sc.pending_proposal_version !== null" class="badge badge-warn">
                      v{{ sc.pending_proposal_version }} ({{ sc.pending_occurrence_count ?? 1 }}次)
                    </span>
                    <span v-else class="muted-text">-</span>
                  </td>
                  <td class="mono">{{ sc.updated_at_iso }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="panel-card">
          <div class="sub-head">
            <strong>版本链与自愈提案治理</strong>
            <span v-if="selectedScript" class="mono muted-text">{{ selectedScript.script_id }}</span>
          </div>

          <div v-if="canManageScripts && selectedScript" class="comment-box">
            <label class="field-label" for="gov-comment-input">审批 / 回滚备注（可选）</label>
            <input
              id="gov-comment-input"
              v-model="governanceComment"
              type="text"
              class="input-control"
              placeholder="例如：核验语义锚点无误后准予发布"
              data-testid="distill-comment-input"
            />
          </div>

          <div v-if="detailLoading" class="state-box">正在核验版本 SHA-256 与加载轨迹步骤...</div>
          <div v-else-if="versions.length === 0" class="state-box">
            请选择左侧剧本以查看不可变版本快照
          </div>
          <div v-else class="version-list">
            <article
              v-for="ver in versions"
              :key="ver.version"
              class="sub-panel version-card"
              :data-testid="`version-card-v${ver.version}`"
            >
              <div class="version-head">
                <div class="version-title">
                  <strong class="mono">v{{ ver.version }}</strong>
                  <span :class="statusBadgeClass(ver.status)" class="mono">{{ ver.status }}</span>
                  <span v-if="ver.parent_version" class="muted-text mono">
                    ← v{{ ver.parent_version }}
                  </span>
                </div>
                <span class="mono muted-text">出现 {{ ver.occurrence_count }} 次 · {{ ver.steps.length }} 步</span>
              </div>

              <div class="mono meta-line">
                SHA-256: {{ ver.content_sha256.slice(0, 16) }}... · 来源任务: {{ ver.source_task_id }}
              </div>

              <div v-if="ver.required_params.length > 0" class="param-row mono">
                参数槽位：{{ ver.required_params.map((p) => p.field_key).join(', ') }}
              </div>

              <div v-if="canManageScripts" class="gov-actions">
                <button
                  v-if="ver.status === 'DRAFT' || ver.status === 'PROPOSAL_PENDING'"
                  type="button"
                  class="btn btn-success btn-sm"
                  :disabled="actionSubmitting"
                  :data-testid="`approve-v${ver.version}-btn`"
                  @click="handleApprove(ver)"
                >
                  批准发布
                </button>
                <button
                  v-if="ver.status === 'PROPOSAL_PENDING'"
                  type="button"
                  class="btn btn-danger btn-sm"
                  :disabled="actionSubmitting"
                  :data-testid="`reject-v${ver.version}-btn`"
                  @click="handleReject(ver)"
                >
                  驳回提案
                </button>
                <button
                  v-if="ver.status === 'SUPERSEDED' || ver.status === 'ROLLED_BACK'"
                  type="button"
                  class="btn btn-sm"
                  :disabled="actionSubmitting"
                  :data-testid="`rollback-v${ver.version}-btn`"
                  @click="handleRollback(ver)"
                >
                  回滚至 v{{ ver.version }}
                </button>
              </div>
            </article>
          </div>
        </div>
      </section>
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

.header-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.action-banner {
  padding: 10px 14px;
  border-radius: 8px;
  background: var(--ok-soft);
  border: 1px solid var(--ok-border);
  color: var(--ok-text);
  font-size: 12px;
  font-weight: 600;
}

.distill-split {
  display: grid;
  grid-template-columns: 1.1fr 0.9fr;
  gap: 14px;
  align-items: start;
}

@media (max-width: 1080px) {
  .distill-split {
    grid-template-columns: 1fr;
  }
}

.sub-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 10px;
}

.muted-text {
  font-size: 11px;
  color: var(--text-muted);
}

.clickable-row {
  cursor: pointer;
}

.row-selected {
  background: var(--accent-soft);
}

.comment-box {
  margin-bottom: 10px;
}

.version-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.version-card {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.version-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.version-title {
  display: flex;
  align-items: center;
  gap: 8px;
}

.meta-line,
.param-row {
  font-size: 11px;
  color: var(--text-secondary);
  word-break: break-all;
}

.gov-actions {
  display: flex;
  gap: 8px;
  margin-top: 4px;
}
</style>
