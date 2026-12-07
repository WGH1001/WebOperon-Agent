<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';
import TopNavShell from '../components/TopNavShell.vue';
import {
  approveScriptVersion,
  archiveScript,
  distillScriptFromTask,
  fetchAnalyticsSummary,
  fetchScriptVersions,
  fetchScripts,
  rejectScriptVersion,
  renameScript,
  rollbackScriptVersion,
} from '../api/analytics';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import type {
  AnalyticsSummary,
  DistilledScriptSummary,
  DistilledScriptVersionDetail,
  TaskSummary,
} from '../types/api';
import { formatActionName, formatLocalDateTime, formatScriptStatus } from '../utils/formatters';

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

const showCreatePanel = ref(false);
const completedTasks = ref<TaskSummary[]>([]);
const loadingCompletedTasks = ref(false);
const distillTaskId = ref('');
const distillScriptId = ref('');
const distillScriptName = ref('');
const creatingTemplate = ref(false);

const editingRename = ref(false);
const renameDraft = ref('');
const confirmingArchive = ref(false);

const canManageScripts = computed(() => auth.canManageScripts);
const isAdmin = computed(() => auth.role === 'ADMIN');

const scriptScope = ref<'own' | 'all'>('own');
const effectiveScriptScope = computed<'own' | 'all'>(() => (isAdmin.value ? scriptScope.value : 'own'));

function switchScriptScope(next: 'own' | 'all'): void {
  scriptScope.value = isAdmin.value ? next : 'own';
  selectedScriptId.value = '';
  editingRename.value = false;
  confirmingArchive.value = false;
  void loadWorkspace();
  if (showCreatePanel.value) {
    void loadCompletedTasks();
  }
}

const scriptQuery = ref('');
const scriptProfileFilter = ref('');
const scriptSortBy = ref<'updated_at' | 'latest_version' | 'script_id'>('updated_at');
const scriptSortOrder = ref<'asc' | 'desc'>('desc');

const scriptProfileOptions = computed(() =>
  Array.from(new Set(scripts.value.map((s) => s.profile_id).filter(Boolean))).sort(),
);

const filteredSortedScripts = computed(() => {
  const cleanQ = scriptQuery.value.trim().toLowerCase();
  const profFilter = scriptProfileFilter.value;
  let list = scripts.value.filter((s) => {
    if (profFilter && s.profile_id !== profFilter) {
      return false;
    }
    if (cleanQ) {
      const hay = `${s.script_id} ${s.name ?? ''} ${s.profile_id}`.toLowerCase();
      if (!hay.includes(cleanQ)) {
        return false;
      }
    }
    return true;
  });
  const mult = scriptSortOrder.value === 'asc' ? 1 : -1;
  list = [...list].sort((a, b) => {
    if (scriptSortBy.value === 'latest_version') {
      return (Number(a.latest_version) - Number(b.latest_version)) * mult;
    }
    if (scriptSortBy.value === 'script_id') {
      return String(a.script_id).localeCompare(String(b.script_id)) * mult;
    }
    return String(a.updated_at_iso ?? '').localeCompare(String(b.updated_at_iso ?? '')) * mult;
  });
  return list;
});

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

async function loadCompletedTasks(): Promise<void> {
  loadingCompletedTasks.value = true;
  try {
    const all = await auth.client.listTasks('COMPLETED', effectiveScriptScope.value);
    completedTasks.value = all;
    if (all.length === 0) {
      distillTaskId.value = '';
      return;
    }
    const stillPresent = all.some((t) => t.task_id === distillTaskId.value);
    if (!distillTaskId.value || !stillPresent) {
      selectSourceTask(all[0]);
    }
  } catch {
    completedTasks.value = [];
  } finally {
    loadingCompletedTasks.value = false;
  }
}

async function toggleCreatePanel(): Promise<void> {
  showCreatePanel.value = !showCreatePanel.value;
  if (!showCreatePanel.value) return;
  await loadCompletedTasks();
}

function selectSourceTask(task: TaskSummary): void {
  distillTaskId.value = task.task_id;
  if (!distillScriptId.value) {
    const clean = task.task_id.replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 24);
    distillScriptId.value = `tpl_${clean}`;
  }
  if (!distillScriptName.value) {
    distillScriptName.value = task.instruction.slice(0, 40) || '操作模板';
  }
}

function onPickCompletedTask(evt: Event): void {
  const tid = (evt.target as HTMLSelectElement).value;
  const matched = completedTasks.value.find((t) => t.task_id === tid);
  if (matched) {
    distillTaskId.value = matched.task_id;
    const clean = matched.task_id.replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 24);
    distillScriptId.value = `tpl_${clean}`;
    distillScriptName.value = matched.instruction.slice(0, 40) || '操作模板';
  }
}

async function handleCreateTemplate(): Promise<void> {
  if (!distillTaskId.value.trim() || !distillScriptId.value.trim()) {
    errorMsg.value = '请填写来源任务编号与新模板编号';
    return;
  }
  creatingTemplate.value = true;
  errorMsg.value = '';
  actionMsg.value = '';
  try {
    const created = await distillScriptFromTask({
      task_id: distillTaskId.value.trim(),
      script_id: distillScriptId.value.trim(),
      name: distillScriptName.value.trim() || distillScriptId.value.trim(),
    });
    actionMsg.value = `已从成功任务生成操作模板 ${created.script_id} v${created.version}`;
    selectedScriptId.value = created.script_id;
    showCreatePanel.value = false;
    distillTaskId.value = '';
    distillScriptId.value = '';
    distillScriptName.value = '';
    await loadWorkspace();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '从成功操作生成模板失败';
  } finally {
    creatingTemplate.value = false;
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
    errorMsg.value = err instanceof Error ? err.message : '加载操作模板版本明细失败';
  } finally {
    detailLoading.value = false;
  }
}

async function selectScript(scriptId: string): Promise<void> {
  selectedScriptId.value = scriptId;
  editingRename.value = false;
  confirmingArchive.value = false;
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
    errorMsg.value = err instanceof Error ? err.message : '加载操作模板列表失败';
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
      governanceComment.value.trim() || '驳回修复建议',
    );
    actionMsg.value = `已驳回修复建议 ${updated.script_id} v${updated.version}`;
    governanceComment.value = '';
    await loadWorkspace();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '驳回修复建议失败';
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

function openRename(): void {
  if (!selectedScript.value) return;
  renameDraft.value = selectedScript.value.name;
  editingRename.value = true;
  confirmingArchive.value = false;
  errorMsg.value = '';
}

function cancelRename(): void {
  editingRename.value = false;
  renameDraft.value = '';
}

async function handleSaveRename(): Promise<void> {
  if (!selectedScript.value || actionSubmitting.value) return;
  const cleanName = renameDraft.value.trim();
  if (!cleanName) {
    errorMsg.value = '操作模板名称不能为空';
    return;
  }
  actionSubmitting.value = true;
  errorMsg.value = '';
  actionMsg.value = '';
  try {
    const updated = await renameScript(selectedScript.value.script_id, cleanName);
    editingRename.value = false;
    actionMsg.value = `已重命名操作模板为「${updated.name ?? cleanName}」`;
    await loadWorkspace();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '重命名操作模板失败';
  } finally {
    actionSubmitting.value = false;
  }
}

async function handleConfirmArchive(): Promise<void> {
  if (!selectedScript.value || actionSubmitting.value) return;
  const targetId = selectedScript.value.script_id;
  const targetName = selectedScript.value.name;
  actionSubmitting.value = true;
  errorMsg.value = '';
  actionMsg.value = '';
  try {
    await archiveScript(targetId);
    confirmingArchive.value = false;
    editingRename.value = false;
    selectedScriptId.value = '';
    versions.value = [];
    actionMsg.value = `已删除模板「${targetName}」，历史操作记录仍保留`;
    await loadWorkspace();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '删除操作模板失败';
  } finally {
    actionSubmitting.value = false;
  }
}

function formatStepIndex(step: Record<string, unknown>, idx: number): number {
  const raw = step.step_index;
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : idx + 1;
}

function formatStepPhase(step: Record<string, unknown>): string {
  const loc = (step.locator && typeof step.locator === 'object' ? step.locator : {}) as Record<string, unknown>;
  const phase = String(loc.expected_phase ?? step.stage ?? '').trim().toUpperCase();
  if (phase === 'LOGIN' || phase === 'AUTH') return '登录阶段';
  if (phase === 'BUSINESS') return '业务操作';
  return phase || '执行阶段';
}

function formatStepTarget(step: Record<string, unknown>): string {
  const loc = (step.locator && typeof step.locator === 'object' ? step.locator : {}) as Record<string, unknown>;
  const name = String(loc.accessible_name ?? step.target_label ?? loc.testid ?? loc.role ?? '').trim();
  return name;
}

function formatStepValue(step: Record<string, unknown>): string {
  const fieldKey = String(step.matched_field_key ?? '').trim();
  const valTpl = String(step.action_value_template ?? step.option_label_template ?? step.file_path_template ?? '').trim();
  if (fieldKey && valTpl) {
    return `参数 ${fieldKey} (${valTpl})`;
  }
  if (valTpl) return valTpl;
  if (fieldKey) return `参数 ${fieldKey}`;
  return '';
}

async function handleLogout(): Promise<void> {
  cockpit.resetWorkspace();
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
          <h1 class="view-title">操作模板与版本管理台</h1>
          <p class="view-subtitle">
            从成功操作生成可重复执行的操作模板，集中审批页面改版后生成的自动修复建议与版本回滚
          </p>
        </div>
        <div class="header-actions">
          <div
            v-if="isAdmin"
            class="scope-switch"
            role="group"
            aria-label="操作模板视图范围"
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
            v-if="canManageScripts"
            type="button"
            class="btn btn-primary"
            data-testid="distill-from-task-toggle"
            @click="toggleCreatePanel"
          >
            {{ showCreatePanel ? '收起生成面板' : '+ 从成功操作生成模板' }}
          </button>
          <button
            type="button"
            class="btn"
            :disabled="loading"
            data-testid="distill-refresh-btn"
            @click="loadWorkspace"
          >
            {{ loading ? '刷新中...' : '刷新列表' }}
          </button>
        </div>
      </div>

      <section
        v-if="showCreatePanel && canManageScripts"
        class="panel-card create-template-card"
        data-testid="distill-from-task-panel"
      >
        <div class="sub-head">
          <strong>从已完成任务生成操作模板</strong>
          <span class="muted-text">自动提取操作路径与可填写参数，不保存任何密码明文</span>
        </div>
        <div class="create-grid">
          <div v-if="completedTasks.length > 0">
            <label class="field-label" for="distill-task-select">选择近期已完成任务</label>
            <select
              id="distill-task-select"
              class="select-control"
              :value="distillTaskId"
              data-testid="distill-task-select"
              @change="onPickCompletedTask"
            >
              <option v-for="t in completedTasks" :key="t.task_id" :value="t.task_id">
                {{ t.task_id }} · {{ t.instruction.slice(0, 36) }}{{ (t.profile_id === '_free_browse' || t.profile_id === '__free_browse__') ? '（自由访问）' : '' }}
              </option>
            </select>
          </div>
          <div>
            <label class="field-label" for="distill-task-id-input">来源任务编号</label>
            <input
              id="distill-task-id-input"
              v-model="distillTaskId"
              type="text"
              class="input-control mono"
              :placeholder="loadingCompletedTasks ? '加载已完成任务中...' : '输入已完成的任务 ID'"
              data-testid="distill-task-id-input"
            />
          </div>
          <div>
            <label class="field-label" for="distill-script-id-input">新模板编号（字母/数字/下划线）</label>
            <input
              id="distill-script-id-input"
              v-model="distillScriptId"
              type="text"
              class="input-control mono"
              placeholder="例如：tpl_expense_flow"
              data-testid="distill-script-id-input"
            />
          </div>
          <div>
            <label class="field-label" for="distill-script-name-input">模板显示名称</label>
            <input
              id="distill-script-name-input"
              v-model="distillScriptName"
              type="text"
              class="input-control"
              placeholder="例如：月度费用报销模板"
              data-testid="distill-script-name-input"
            />
          </div>
        </div>
        <div class="create-actions">
          <button
            type="button"
            class="btn btn-success"
            :disabled="creatingTemplate"
            data-testid="distill-create-btn"
            @click="handleCreateTemplate"
          >
            {{ creatingTemplate ? '生成中...' : '立即生成操作模板' }}
          </button>
        </div>
      </section>

      <section class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label">
            <span>沉淀操作模板总数</span>
            <span class="badge badge-sky">当前存量</span>
          </div>
          <div class="kpi-value" data-testid="distill-kpi-total">{{ scripts.length }}</div>
          <div class="kpi-sub">本租户所有已生成的操作模板</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">
            <span>已发布生效模板</span>
            <span class="badge badge-ok" title="PUBLISHED">已发布</span>
          </div>
          <div class="kpi-value" data-testid="distill-kpi-published">{{ publishedCount }}</div>
          <div class="kpi-sub">可直接参与免模型快速回放</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">
            <span>待审自动修复建议</span>
            <span class="badge badge-warn">当前存量</span>
          </div>
          <div class="kpi-value" data-testid="distill-kpi-proposals">{{ pendingProposalCount }}</div>
          <div class="kpi-sub">网站改版后系统自动适应并生成的版本建议</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">
            <span>近 7 天模板回放任务数</span>
            <span class="badge badge-violet" title="按后端自然日窗口汇总">近 7 天</span>
          </div>
          <div class="kpi-value" data-testid="distill-kpi-replay">
            {{ analyticsSummary ? analyticsSummary.replay_task_count : '-' }}
          </div>
          <div class="kpi-sub">
            统计范围：{{ effectiveScriptScope === 'all' ? '全租户任务' : '本人任务' }}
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
            <strong>操作模板清单（{{ filteredSortedScripts.length }}）</strong>
            <span class="muted-text">点击列表项查看版本演进与修复对比</span>
          </div>
          <div class="distill-filter-bar" data-testid="distill-filter-bar">
            <input
              v-model="scriptQuery"
              type="text"
              class="input-control distill-q"
              placeholder="搜索模板编号 / 名称 / 规则"
              data-testid="distill-search-input"
            />
            <select v-model="scriptProfileFilter" class="select-control distill-sel" data-testid="distill-profile-filter">
              <option value="">全部网站规则</option>
              <option v-for="pid in scriptProfileOptions" :key="pid" :value="pid">{{ pid }}</option>
            </select>
            <select v-model="scriptSortBy" class="select-control distill-sel" data-testid="distill-sort-by">
              <option value="updated_at">按更新时间</option>
              <option value="latest_version">按版本号</option>
              <option value="script_id">按模板编号</option>
            </select>
            <select v-model="scriptSortOrder" class="select-control distill-ord" data-testid="distill-sort-order">
              <option value="desc">降序</option>
              <option value="asc">升序</option>
            </select>
          </div>
          <div v-if="loading && scripts.length === 0" class="state-box" data-testid="distill-loading-box">
            正在加载操作模板清单...
          </div>
          <div v-else-if="filteredSortedScripts.length === 0" class="state-box" data-testid="distill-empty-box">
            当前筛选条件下暂无操作模板
          </div>
          <div v-else class="table-scroll">
            <table class="data-table" data-testid="distill-scripts-table">
              <thead>
                <tr>
                  <th>模板编号 / 名称</th>
                  <th>关联网站规则</th>
                  <th>当前生效</th>
                  <th>待审建议</th>
                  <th>最近更新</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="sc in filteredSortedScripts"
                  :key="sc.script_id"
                  class="clickable-row"
                  :class="{ 'row-selected': sc.script_id === selectedScriptId }"
                  :data-testid="`script-row-${sc.script_id}`"
                  @click="selectScript(sc.script_id)"
                >
                  <td>
                    <div class="mono"><strong>{{ sc.script_id }}</strong></div>
                    <div class="muted-text">{{ sc.name || '未命名操作模板' }}</div>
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
                  <td class="mono time-nowrap" :title="sc.updated_at_iso">
                    {{ formatLocalDateTime(sc.updated_at_iso) }}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="panel-card">
          <div class="sub-head">
            <div class="sub-head-left">
              <strong>{{ selectedScript ? selectedScript.name : '版本链与修复建议审批' }}</strong>
              <span v-if="selectedScript" class="mono muted-text">{{ selectedScript.script_id }}</span>
            </div>
            <div v-if="canManageScripts && selectedScript" class="script-manage-actions">
              <button
                v-if="!editingRename"
                type="button"
                class="btn btn-xs"
                data-testid="rename-script-btn"
                @click="openRename"
              >
                重命名
              </button>
              <button
                v-if="!confirmingArchive"
                type="button"
                class="btn btn-danger btn-xs"
                data-testid="archive-script-btn"
                @click="confirmingArchive = true; editingRename = false"
              >
                删除模板
              </button>
            </div>
          </div>

          <div
            v-if="canManageScripts && selectedScript && editingRename"
            class="inline-action-box"
            data-testid="rename-script-box"
          >
            <input
              v-model="renameDraft"
              type="text"
              class="input-control rename-input"
              maxlength="120"
              placeholder="输入新的操作模板名称"
              data-testid="rename-script-input"
            />
            <button
              type="button"
              class="btn btn-primary btn-xs"
              :disabled="actionSubmitting"
              data-testid="rename-script-save-btn"
              @click="handleSaveRename"
            >
              保存
            </button>
            <button
              type="button"
              class="btn btn-xs"
              :disabled="actionSubmitting"
              data-testid="rename-script-cancel-btn"
              @click="cancelRename"
            >
              取消
            </button>
          </div>

          <div
            v-if="canManageScripts && selectedScript && confirmingArchive"
            class="inline-confirm-box"
            data-testid="archive-script-confirm-box"
          >
            <p class="confirm-hint">
              删除后将从列表和下发选项中隐藏且不再参与回放，历史操作记录仍保留。确认删除「{{ selectedScript.name }}」？
            </p>
            <div class="confirm-actions">
              <button
                type="button"
                class="btn btn-danger btn-xs"
                :disabled="actionSubmitting"
                data-testid="archive-script-confirm-btn"
                @click="handleConfirmArchive"
              >
                确认删除
              </button>
              <button
                type="button"
                class="btn btn-xs"
                :disabled="actionSubmitting"
                data-testid="archive-script-cancel-btn"
                @click="confirmingArchive = false"
              >
                取消
              </button>
            </div>
          </div>

          <div v-if="canManageScripts && selectedScript" class="comment-box">
            <label class="field-label" for="gov-comment-input">审批 / 回滚备注（可选）</label>
            <input
              id="gov-comment-input"
              v-model="governanceComment"
              type="text"
              class="input-control"
              placeholder="例如：核对步骤无误后批准发布"
              data-testid="distill-comment-input"
            />
          </div>

          <div v-if="detailLoading" class="state-box">正在核验版本完整性与加载操作步骤...</div>
          <div v-else-if="versions.length === 0" class="state-box">
            请选择左侧操作模板以查看不可变版本快照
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
                  <span :class="statusBadgeClass(ver.status)" :title="ver.status">
                    {{ formatScriptStatus(ver.status) }}
                  </span>
                  <span v-if="ver.parent_version" class="muted-text mono">
                    ← v{{ ver.parent_version }}
                  </span>
                </div>
                <span class="mono muted-text">命中 {{ ver.occurrence_count }} 次 · {{ ver.steps.length }} 步</span>
              </div>

              <div class="mono meta-line" :title="`SHA-256: ${ver.content_sha256}`">
                校验摘要: {{ ver.content_sha256.slice(0, 16) }}... · 来源任务: {{ ver.source_task_id }} · 更新: {{ formatLocalDateTime(ver.updated_at_iso) }}
              </div>

              <div v-if="ver.required_params.length > 0" class="param-row mono">
                可填参数：{{ ver.required_params.map((p) => p.field_key).join(', ') }}
              </div>

              <details class="steps-details" :data-testid="`version-steps-v${ver.version}`">
                <summary class="steps-summary">查看录制步骤（{{ ver.steps.length }} 步）</summary>
                <ol v-if="ver.steps.length > 0" class="steps-list">
                  <li v-for="(st, idx) in ver.steps" :key="idx" class="step-item">
                    <span class="mono step-idx">#{{ formatStepIndex(st, idx) }}</span>
                    <span class="badge badge-sky step-phase">{{ formatStepPhase(st) }}</span>
                    <span class="step-act">{{ formatActionName(String(st.action ?? '')) }}</span>
                    <span v-if="formatStepTarget(st)" class="step-target">「{{ formatStepTarget(st) }}」</span>
                    <span v-if="formatStepValue(st)" class="mono muted-text step-val">{{ formatStepValue(st) }}</span>
                  </li>
                </ol>
                <div v-else class="muted-text steps-empty">暂无录制步骤明细</div>
              </details>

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
                  驳回建议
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

.create-template-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.create-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}

@media (max-width: 900px) {
  .create-grid {
    grid-template-columns: 1fr;
  }
}

.create-actions {
  display: flex;
  justify-content: flex-end;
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
  grid-template-columns: 1.15fr 0.85fr;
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

.distill-filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 10px;
}

.distill-q {
  flex: 1 1 180px;
  min-width: 150px;
}

.distill-sel {
  flex: 0 1 140px;
}

.distill-ord {
  flex: 0 0 85px;
}

.time-nowrap {
  white-space: nowrap;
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

.sub-head-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex-wrap: wrap;
}

.script-manage-actions {
  display: flex;
  gap: 6px;
  flex-shrink: 0;
}

.inline-action-box,
.inline-confirm-box {
  margin-bottom: 10px;
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--bg-soft, #f8fafc);
  border: 1px solid var(--border-subtle);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.rename-input {
  flex: 1 1 200px;
}

.confirm-hint {
  margin: 0;
  font-size: 12px;
  color: var(--danger-text, #b91c1c);
  flex: 1 1 260px;
}

.confirm-actions {
  display: flex;
  gap: 6px;
}

.steps-details {
  margin-top: 2px;
  font-size: 12px;
}

.steps-summary {
  cursor: pointer;
  color: var(--accent-text, #2563eb);
  user-select: none;
}

.steps-list {
  margin: 6px 0 0;
  padding-left: 20px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.step-item {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  line-height: 1.4;
}

.step-val {
  font-size: 11px;
  word-break: break-all;
}

.steps-empty {
  margin-top: 6px;
  font-size: 12px;
}
</style>
