<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue';
import { useRouter } from 'vue-router';
import {
  cancelBatchJob,
  createBatchJob,
  decideApprovalForBatch,
  downloadBatchAuditReport,
  downloadTaskAuditReport,
  fetchApprovalDetailForBatch,
  fetchBatchCredentials,
  fetchBatchDetail,
  fetchBatches,
  fetchBatchProfiles,
  fetchBatchScripts,
  fetchParkedSnapshot,
  fetchPendingApprovalsForBatch,
  previewBatchUpload,
  replayBatchItem,
  resumeBatchJob,
  triggerBlobDownload,
} from '../api/batch_and_models';
import { ApiError } from '../api/client';
import TopNavShell from '../components/TopNavShell.vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import type {
  AllowlistProfile,
  ApprovalDetail,
  ApprovalSummary,
  BatchExecutionMode,
  BatchItem,
  BatchJobDetail,
  BatchJobSummary,
  BatchPreviewResponse,
  BatchScheduleMode,
  CredentialOption,
  DistilledScriptSummary,
  ExportFormat,
  ParkedSnapshotResponse,
  TierMode,
} from '../types/api';

const TERMINAL_JOB_STATUSES = new Set(['COMPLETED', 'PARTIAL_FAILED', 'FAILED', 'CANCELLED', 'PENDING_BUDGET']);

const auth = useAuthStore();
const cockpit = useCockpitStore();
const router = useRouter();

// W13.4 两角色：USER 与 ADMIN 均可创建批次、签批 L3；ADMIN 额外可管理全租户批次
const isSignedInRole = computed(() => auth.role === 'USER' || auth.role === 'ADMIN');
const isAdmin = computed(() => auth.role === 'ADMIN');
const canCreateBatch = computed(() => isSignedInRole.value);
const canDecideLiveApproval = computed(() => isSignedInRole.value);

// ADMIN 可切换 own / all；USER 恒为 own（后端对 scope=all 返回 403）
const batchScope = ref<'own' | 'all'>('own');
const effectiveBatchScope = computed<'own' | 'all'>(() => (isAdmin.value ? batchScope.value : 'own'));

function switchBatchScope(next: 'own' | 'all'): void {
  batchScope.value = isAdmin.value ? next : 'own';
  selectedBatch.value = null;
  stopPolling();
  void initPage();
}

const loadingList = ref(false);
const loadingDetail = ref(false);
const previewing = ref(false);
const creating = ref(false);
const controlling = ref(false);
const errorMsg = ref('');
const successMsg = ref('');

const profiles = ref<AllowlistProfile[]>([]);
const credentials = ref<CredentialOption[]>([]);
const scripts = ref<DistilledScriptSummary[]>([]);
const batches = ref<BatchJobSummary[]>([]);
const selectedBatch = ref<BatchJobDetail | null>(null);
const pendingApprovals = ref<ApprovalSummary[]>([]);

const selectedFile = ref<File | null>(null);
const previewResult = ref<BatchPreviewResponse | null>(null);
const columnMapping = reactive<Record<string, string>>({});

const form = reactive({
  title: '',
  execution_mode: 'script' as BatchExecutionMode,
  schedule_mode: 'immediate' as BatchScheduleMode,
  profile_id: '',
  credential_id: '',
  script_id: '',
  tier: 'balanced' as TierMode,
  start_url: '',
  instruction_column: '',
  instruction_template: '',
  max_cost_rmb: '',
});

const resumeRetryFailed = ref(false);
const resumeMaxCost = ref('');

const parkedModal = ref<ParkedSnapshotResponse | null>(null);
const parkedLoading = ref(false);

const liveApprovalModal = ref<ApprovalDetail | null>(null);
const liveApprovalComment = ref('');
const liveApprovalSubmitting = ref(false);

// W13.4.1：鲜活 L3 弹窗与 L3ApprovalPanel 口径一致——ROI/Decimal 对账、自批提示与二审同人拦截。
const liveIsInitiator = computed(() => {
  const modal = liveApprovalModal.value;
  if (!modal || !auth.user) {
    return false;
  }
  return modal.initiator_id === auth.user.user_id;
});

const liveStrictApproval = computed(() => Boolean(cockpit.tenantPolicy?.strict_admin_approval));

const liveSelfApprovalBlocked = computed(() => {
  const modal = liveApprovalModal.value;
  if (!modal || !liveIsInitiator.value) {
    return false;
  }
  return liveStrictApproval.value || Boolean(modal.dual_review_required);
});

const liveSecondStageSameApprover = computed(() => {
  const modal = liveApprovalModal.value;
  if (!modal || !auth.user) {
    return false;
  }
  return modal.status === 'AWAITING_SECOND_APPROVER' && modal.first_approver_id === auth.user.user_id;
});

const liveApprovalDecidable = computed(() => {
  const modal = liveApprovalModal.value;
  if (!modal) {
    return false;
  }
  if (modal.status !== 'PENDING' && modal.status !== 'AWAITING_SECOND_APPROVER') {
    return false;
  }
  return !liveSelfApprovalBlocked.value && !liveSecondStageSameApprover.value;
});

const liveRoiDataUrl = computed(() => {
  const b64 = liveApprovalModal.value?.roi_image_base64 ?? '';
  if (!b64) {
    return '';
  }
  let mime = 'image/png';
  if (b64.startsWith('UklGR')) mime = 'image/webp';
  else if (b64.startsWith('/9j/')) mime = 'image/jpeg';
  return `data:${mime};base64,${b64}`;
});

const liveComparisons = computed(() => liveApprovalModal.value?.reconciliation?.comparisons ?? []);

let pollTimer: number | null = null;

function stopPolling(): void {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
}

function startPollingIfNeeded(detail: BatchJobDetail | null): void {
  stopPolling();
  if (!detail || TERMINAL_JOB_STATUSES.has(detail.status)) {
    return;
  }
  pollTimer = window.setInterval(() => {
    if (!selectedBatch.value || TERMINAL_JOB_STATUSES.has(selectedBatch.value.status)) {
      stopPolling();
      return;
    }
    void refreshSelectedBatch(selectedBatch.value.batch_id);
  }, 2000);
}

const canSubmitBatch = computed(() => {
  if (!canCreateBatch.value || creating.value || !selectedFile.value || !previewResult.value) {
    return false;
  }
  if (!previewResult.value.valid || previewResult.value.missing_params.length > 0 || previewResult.value.errors.length > 0) {
    return false;
  }
  return Boolean(form.profile_id.trim());
});

const canManageSelectedBatch = computed(() => {
  const job = selectedBatch.value;
  if (!job || !auth.user) {
    return false;
  }
  // ADMIN 可管理全租户批次；USER 仅可管理本人创建的批次（后端 _assert_can_manage_batch 兜底）
  if (isAdmin.value) {
    return true;
  }
  return isSignedInRole.value && job.created_by === auth.user.user_id;
});

const isBatchCancelled = computed(() =>
  Boolean(selectedBatch.value && (selectedBatch.value.status === 'CANCELLED' || selectedBatch.value.cancel_requested)),
);

const pendingApprovalByTaskId = computed(() => {
  const map = new Map<string, ApprovalSummary>();
  for (const apr of pendingApprovals.value) {
    map.set(apr.task_id, apr);
  }
  return map;
});

function clearColumnMapping(): void {
  for (const k of Object.keys(columnMapping)) {
    delete columnMapping[k];
  }
}

function hydratePreview(res: BatchPreviewResponse, preserveCustom = false): void {
  previewResult.value = res;
  if (!preserveCustom) {
    clearColumnMapping();
    for (const pk of res.required_params) {
      columnMapping[pk] = res.suggested_mapping[pk] ?? '';
    }
  } else {
    for (const pk of res.required_params) {
      if (!(pk in columnMapping)) {
        columnMapping[pk] = res.suggested_mapping[pk] ?? '';
      }
    }
  }
}

function onFileChange(evt: Event): void {
  const target = evt.target as HTMLInputElement;
  selectedFile.value = target.files?.[0] ?? null;
  previewResult.value = null;
  clearColumnMapping();
}

function buildUploadFormData(includeExplicitMapping: boolean): FormData {
  const fd = new FormData();
  if (selectedFile.value) {
    fd.append('file', selectedFile.value, selectedFile.value.name);
  }
  fd.append('execution_mode', form.execution_mode);
  if (form.script_id.trim()) {
    fd.append('script_id', form.script_id.trim());
  }
  if (includeExplicitMapping) {
    if (form.execution_mode === 'script') {
      const cleaned: Record<string, string> = {};
      for (const [k, v] of Object.entries(columnMapping)) {
        if (v && v.trim()) {
          cleaned[k] = v.trim();
        }
      }
      fd.append('column_mapping', JSON.stringify(cleaned));
    } else {
      fd.append('instruction_column', form.instruction_column.trim());
      fd.append('instruction_template', form.instruction_template.trim());
    }
  }
  return fd;
}

async function runPreview(includeExplicitMapping: boolean): Promise<void> {
  if (!selectedFile.value) {
    errorMsg.value = '请先选择 .csv 或 .xlsx 文件';
    return;
  }
  previewing.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const res = await previewBatchUpload(buildUploadFormData(includeExplicitMapping));
    hydratePreview(res, includeExplicitMapping);
  } catch (err) {
    if (err instanceof ApiError && err.status === 422 && err.rawBody.detail && typeof err.rawBody.detail === 'object') {
      hydratePreview(err.rawBody.detail as unknown as BatchPreviewResponse, includeExplicitMapping);
      errorMsg.value = '表格映射预览校验未通过，请查看下列错误明细并调整映射';
    } else {
      errorMsg.value = err instanceof Error ? err.message : '预览解析失败';
    }
  } finally {
    previewing.value = false;
  }
}

async function handleCreateBatch(): Promise<void> {
  if (!canSubmitBatch.value || !selectedFile.value) {
    return;
  }
  creating.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    const fd = buildUploadFormData(true);
    fd.append('title', form.title.trim() || selectedFile.value.name);
    fd.append('schedule_mode', form.schedule_mode);
    fd.append('profile_id', form.profile_id.trim());
    if (form.credential_id.trim()) {
      fd.append('credential_id', form.credential_id.trim());
    }
    fd.append('tier', form.tier);
    if (form.start_url.trim()) {
      fd.append('start_url', form.start_url.trim());
    }
    if (form.max_cost_rmb.trim()) {
      fd.append('max_cost_rmb', form.max_cost_rmb.trim());
    }
    const created = await createBatchJob(fd);
    selectedBatch.value = created;
    successMsg.value = `批量任务 ${created.batch_id} 已创建 (${created.status})，编码 ${created.source_encoding}`;
    await loadBatchesOnly();
    startPollingIfNeeded(created);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '创建批量任务失败';
  } finally {
    creating.value = false;
  }
}

async function loadBatchesOnly(): Promise<void> {
  const listRes = await fetchBatches(50, 0, effectiveBatchScope.value);
  batches.value = listRes.items;
}

async function refreshSelectedBatch(batchId: string): Promise<void> {
  loadingDetail.value = true;
  try {
    const [detail, aprs] = await Promise.all([
      fetchBatchDetail(batchId),
      canDecideLiveApproval.value ? fetchPendingApprovalsForBatch() : Promise.resolve([]),
    ]);
    selectedBatch.value = detail;
    pendingApprovals.value = aprs;
    await loadBatchesOnly();
    startPollingIfNeeded(detail);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载批量详情失败';
    stopPolling();
  } finally {
    loadingDetail.value = false;
  }
}

async function handleResume(): Promise<void> {
  if (!selectedBatch.value) {
    return;
  }
  controlling.value = true;
  errorMsg.value = '';
  try {
    const detail = await resumeBatchJob(selectedBatch.value.batch_id, {
      retry_failed: resumeRetryFailed.value,
      max_cost_rmb: resumeMaxCost.value.trim() || null,
    });
    selectedBatch.value = detail;
    successMsg.value = `批次 ${detail.batch_id} 已触发断点续跑 (${detail.status})`;
    startPollingIfNeeded(detail);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '断点续跑失败';
  } finally {
    controlling.value = false;
  }
}

async function handleCancel(): Promise<void> {
  if (!selectedBatch.value) {
    return;
  }
  controlling.value = true;
  errorMsg.value = '';
  try {
    const detail = await cancelBatchJob(selectedBatch.value.batch_id);
    await refreshSelectedBatch(detail.batch_id);
    successMsg.value = `批次 ${detail.batch_id} 已取消 (${detail.status})；若存在重放待签的鲜活 L3 审批，已同步作废并释放浏览器席位`;
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '取消批次失败';
  } finally {
    controlling.value = false;
  }
}

async function handleReplayItem(item: BatchItem): Promise<void> {
  if (!selectedBatch.value) {
    return;
  }
  controlling.value = true;
  errorMsg.value = '';
  try {
    await replayBatchItem(selectedBatch.value.batch_id, item.row_index);
    successMsg.value = `第 ${item.row_index} 行已重放并重新提交核验`;
    await refreshSelectedBatch(selectedBatch.value.batch_id);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '重放行失败';
  } finally {
    controlling.value = false;
  }
}

async function handleOpenParkedSnapshot(item: BatchItem): Promise<void> {
  if (!selectedBatch.value) {
    return;
  }
  parkedLoading.value = true;
  errorMsg.value = '';
  try {
    parkedModal.value = await fetchParkedSnapshot(selectedBatch.value.batch_id, item.row_index);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载停靠快照失败';
  } finally {
    parkedLoading.value = false;
  }
}

async function handleOpenLiveApproval(aprSummary: ApprovalSummary): Promise<void> {
  errorMsg.value = '';
  try {
    const [detail] = await Promise.all([
      fetchApprovalDetailForBatch(aprSummary.approval_id),
      cockpit.loadTenantPolicy(),
    ]);
    liveApprovalModal.value = detail;
    liveApprovalComment.value = '';
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载鲜活审批单失败';
  }
}

async function handleDecideLiveApproval(decision: 'APPROVE' | 'REJECT'): Promise<void> {
  if (!liveApprovalModal.value) {
    return;
  }
  liveApprovalSubmitting.value = true;
  errorMsg.value = '';
  try {
    await decideApprovalForBatch(
      liveApprovalModal.value.approval_id,
      decision,
      liveApprovalComment.value.trim(),
    );
    liveApprovalModal.value = null;
    if (selectedBatch.value) {
      await refreshSelectedBatch(selectedBatch.value.batch_id);
    }
    successMsg.value = decision === 'APPROVE' ? '鲜活 L3 签批已放行' : '鲜活 L3 已驳回';
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '审批决策失败';
  } finally {
    liveApprovalSubmitting.value = false;
  }
}

async function handleExportBatch(format: ExportFormat): Promise<void> {
  if (!selectedBatch.value) {
    return;
  }
  errorMsg.value = '';
  try {
    const { blob, filename } = await downloadBatchAuditReport(selectedBatch.value.batch_id, format);
    triggerBlobDownload(blob, filename);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '导出批量报告失败';
  }
}

async function handleExportTask(taskId: string, format: ExportFormat): Promise<void> {
  errorMsg.value = '';
  try {
    const { blob, filename } = await downloadTaskAuditReport(taskId, format);
    triggerBlobDownload(blob, filename);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '导出单任务报告失败';
  }
}

async function initPage(): Promise<void> {
  loadingList.value = true;
  errorMsg.value = '';
  try {
    const tasks: Promise<unknown>[] = [loadBatchesOnly()];
    if (canCreateBatch.value) {
      tasks.push(
        fetchBatchProfiles().then((allProfiles) => {
          const enabledProfiles = allProfiles.filter((p) => p.enabled !== false);
          profiles.value = enabledProfiles;
          if (
            (!form.profile_id || !enabledProfiles.some((p) => p.profile_id === form.profile_id)) &&
            enabledProfiles[0]
          ) {
            form.profile_id = enabledProfiles[0].profile_id;
          }
        }),
        fetchBatchCredentials().then((list) => {
          credentials.value = list;
        }),
        fetchBatchScripts().then((list) => {
          scripts.value = list.filter((s) => s.published_version !== null);
          if (!form.script_id && scripts.value[0]) {
            form.script_id = scripts.value[0].script_id;
          }
        }),
      );
    }
    if (canDecideLiveApproval.value) {
      tasks.push(
        fetchPendingApprovalsForBatch().then((aprs) => {
          pendingApprovals.value = aprs;
        }),
      );
    }
    await Promise.all(tasks);
    if (batches.value[0]) {
      await refreshSelectedBatch(batches.value[0].batch_id);
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '初始化批量工作台失败';
  } finally {
    loadingList.value = false;
  }
}

async function handleLogout(): Promise<void> {
  stopPolling();
  cockpit.resetWorkspace();
  auth.logout();
  await router.push('/login');
}

onMounted(() => {
  void initPage();
});

onBeforeUnmount(() => {
  stopPolling();
});
</script>

<template>
  <div class="view-shell" data-testid="batch-view">
    <TopNavShell @logout="handleLogout" />
    <main class="view-container">
      <div class="view-header-row">
        <div>
          <h1 class="view-title">批量队列、夜间调度与停靠复核台</h1>
          <p class="view-subtitle">
            支持 Excel/CSV 确定性解析、列映射两段式预览、script 0-Token 回放 / instruction 智能编排、夜间低谷半价与 L3 停靠重放
          </p>
        </div>
        <span class="badge badge-sky" data-testid="batch-seat-policy-badge">
          并发由 BROWSER_POOL_MAX_SESSIONS 与 BATCH_MAX_CONCURRENCY 联合约束
        </span>
      </div>

      <div v-if="errorMsg" class="state-error" data-testid="batch-error-box">
        <span>{{ errorMsg }}</span>
      </div>
      <div v-if="successMsg" class="state-ok" data-testid="batch-success-box">
        <span>{{ successMsg }}</span>
      </div>

      <!-- 创建与两段式列映射预览区（USER / ADMIN 均可创建） -->
      <section v-if="canCreateBatch" class="panel-card" data-testid="batch-creator-panel">
        <h2 class="panel-title">新建批量任务</h2>
        <div class="form-grid">
          <div class="field-row">
            <label class="field-label" for="batch-title">任务标题</label>
            <input id="batch-title" v-model="form.title" type="text" class="input-control" placeholder="可选批次名称" />
          </div>
          <div class="field-row">
            <label class="field-label" for="batch-file">上传表格（.csv / .xlsx）</label>
            <input
              id="batch-file"
              type="file"
              accept=".csv,.xlsx"
              class="input-control"
              data-testid="batch-file-input"
              @change="onFileChange"
            />
          </div>
          <div class="field-row">
            <label class="field-label" for="batch-exec-mode">执行模式</label>
            <select
              id="batch-exec-mode"
              v-model="form.execution_mode"
              class="select-control"
              data-testid="batch-exec-mode-select"
            >
              <option value="script">script · 0-Token 剧本回放</option>
              <option value="instruction">instruction · LLM-First 自主执行</option>
            </select>
          </div>
          <div class="field-row">
            <label class="field-label" for="batch-sched-mode">调度时机</label>
            <select
              id="batch-sched-mode"
              v-model="form.schedule_mode"
              class="select-control"
              data-testid="batch-schedule-mode-select"
            >
              <option value="immediate">immediate · 立即调度</option>
              <option value="offpeak">offpeak · 夜间低谷半价窗调度</option>
            </select>
          </div>
          <div class="field-row">
            <label class="field-label" for="batch-profile">白名单站点（profile_id）</label>
            <select
              id="batch-profile"
              v-model="form.profile_id"
              class="select-control mono"
              data-testid="batch-profile-select"
            >
              <option v-for="p in profiles" :key="p.profile_id" :value="p.profile_id">
                {{ p.profile_id }} · {{ p.name }}
              </option>
            </select>
          </div>
          <div class="field-row">
            <label class="field-label" for="batch-cred">Vault 凭证（可选）</label>
            <select id="batch-cred" v-model="form.credential_id" class="select-control mono">
              <option value="">不绑定登录凭证</option>
              <option v-for="c in credentials" :key="c.credential_id" :value="c.credential_id">
                {{ c.credential_id }} · {{ c.display_name }}
              </option>
            </select>
          </div>
          <div v-if="form.execution_mode === 'script'" class="field-row">
            <label class="field-label" for="batch-script">已发布剧本（script_id）</label>
            <select
              id="batch-script"
              v-model="form.script_id"
              class="select-control mono"
              data-testid="batch-script-select"
            >
              <option v-for="s in scripts" :key="s.script_id" :value="s.script_id">
                {{ s.script_id }} (v{{ s.published_version }}) · {{ s.name }}
              </option>
            </select>
          </div>
          <div class="field-row">
            <label class="field-label" for="batch-max-cost">批次平台预算上限（元，Decimal 4 位）</label>
            <input
              id="batch-max-cost"
              v-model="form.max_cost_rmb"
              type="text"
              class="input-control mono"
              placeholder="留空用平台上限"
              data-testid="batch-max-cost-input"
            />
          </div>
        </div>

        <div class="action-bar">
          <button
            type="button"
            class="btn"
            :disabled="previewing || !selectedFile"
            data-testid="batch-preview-btn"
            @click="runPreview(false)"
          >
            {{ previewing ? '解析预览中...' : '1. 预览表头与建议映射' }}
          </button>
          <button
            v-if="previewResult"
            type="button"
            class="btn"
            :disabled="previewing"
            data-testid="batch-revalidate-btn"
            @click="runPreview(true)"
          >
            2. 复验当前列映射
          </button>
          <button
            type="button"
            class="btn btn-primary"
            :disabled="!canSubmitBatch"
            data-testid="batch-create-btn"
            @click="handleCreateBatch"
          >
            {{ creating ? '创建中...' : '3. 确认并提交批量任务' }}
          </button>
        </div>

        <!-- 列映射预览面板 -->
        <div v-if="previewResult" class="preview-panel" data-testid="batch-preview-panel">
          <div class="preview-summary mono">
            <span>文件={{ previewResult.source_filename }}</span>
            <span>编码=<strong data-testid="preview-encoding">{{ previewResult.detected_encoding }}</strong></span>
            <span>数据行数={{ previewResult.row_count }}</span>
            <span :class="previewResult.valid ? 'badge badge-ok' : 'badge badge-warn'">
              valid={{ previewResult.valid }}
            </span>
          </div>

          <div v-if="previewResult.errors.length > 0" class="state-error" data-testid="preview-errors-list">
            <ul>
              <li v-for="(e, idx) in previewResult.errors" :key="idx">{{ e }}</li>
            </ul>
          </div>

          <div v-if="form.execution_mode === 'script' && previewResult.required_params.length > 0" class="mapping-box">
            <div class="field-label">表头 → 脚本必填参数映射（仅精确同名自动建议，禁止模糊猜测）：</div>
            <table class="data-table" data-testid="preview-mapping-table">
              <thead>
                <tr>
                  <th>参数名（required_param）</th>
                  <th>映射表头列</th>
                  <th>状态</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="pk in previewResult.required_params" :key="pk">
                  <td class="mono">{{ pk }}</td>
                  <td>
                    <select
                      v-model="columnMapping[pk]"
                      class="select-control mono"
                      :data-testid="`mapping-select-${pk}`"
                    >
                      <option value="">-- 请选择表头列 --</option>
                      <option v-for="h in previewResult.headers" :key="h" :value="h">{{ h }}</option>
                    </select>
                  </td>
                  <td class="mono">
                    <span v-if="columnMapping[pk]" class="badge badge-ok">已映射</span>
                    <span v-else class="badge badge-danger">缺失</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div v-if="form.execution_mode === 'instruction'" class="two-col-grid">
            <div class="field-row">
              <label class="field-label" for="inst-col-select">指令列（instruction_column）</label>
              <select
                id="inst-col-select"
                v-model="form.instruction_column"
                class="select-control mono"
                data-testid="instruction-column-select"
              >
                <option value="">-- 可选或改用模板 --</option>
                <option v-for="h in previewResult.headers" :key="h" :value="h">{{ h }}</option>
              </select>
            </div>
            <div class="field-row">
              <label class="field-label" for="inst-tpl-input">指令模板（纯 {header_name} 占位）</label>
              <input
                id="inst-tpl-input"
                v-model="form.instruction_template"
                type="text"
                class="input-control mono"
                placeholder="如：替{company_name}提交{amount}元申请"
                data-testid="instruction-template-input"
              />
            </div>
          </div>

          <div class="unused-row mono" data-testid="preview-unused-headers">
            未使用表头：{{ previewResult.unused_headers.length > 0 ? previewResult.unused_headers.join(', ') : '无' }}
          </div>
        </div>
      </section>

      <!-- 批次列表与行详情工作台 -->
      <div class="batch-split">
        <section class="panel-card">
          <div class="list-head">
            <h2 class="panel-title">
              {{ effectiveBatchScope === 'all' ? '全租户批量任务' : '我的批量任务' }}（{{ batches.length }}）
            </h2>
            <div
              v-if="isAdmin"
              class="scope-switch"
              role="group"
              aria-label="批量任务视图范围"
              data-testid="batch-scope-switch"
            >
              <button
                type="button"
                class="btn btn-xs"
                :class="{ 'btn-primary': effectiveBatchScope === 'own' }"
                data-testid="batch-scope-own"
                @click="switchBatchScope('own')"
              >
                我的
              </button>
              <button
                type="button"
                class="btn btn-xs"
                :class="{ 'btn-primary': effectiveBatchScope === 'all' }"
                data-testid="batch-scope-all"
                @click="switchBatchScope('all')"
              >
                全部
              </button>
            </div>
          </div>
          <div v-if="loadingList && batches.length === 0" class="state-box">正在加载批量任务...</div>
          <div v-else-if="batches.length === 0" class="state-box" data-testid="batch-list-empty">
            暂无批量任务记录
          </div>
          <table v-else class="data-table" data-testid="batch-list-table">
            <thead>
              <tr>
                <th>批次 ID</th>
                <th>模式/调度</th>
                <th>编码</th>
                <th>进度</th>
                <th>状态</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="b in batches"
                :key="b.batch_id"
                :class="{ 'selected-row': selectedBatch?.batch_id === b.batch_id }"
                :data-testid="`batch-row-${b.batch_id}`"
                @click="refreshSelectedBatch(b.batch_id)"
              >
                <td class="mono">{{ b.batch_id }}</td>
                <td class="mono">{{ b.execution_mode }} / {{ b.schedule_mode }}</td>
                <td class="mono">{{ b.source_encoding }}</td>
                <td class="mono">{{ b.completed_rows }}/{{ b.total_rows }}</td>
                <td><span class="badge badge-sky mono">{{ b.status }}</span></td>
              </tr>
            </tbody>
          </table>
        </section>

        <section v-if="selectedBatch" class="panel-card" data-testid="batch-detail-panel">
          <div class="detail-head">
            <div>
              <h2 class="panel-title">批次详情 · {{ selectedBatch.batch_id }}</h2>
              <div class="mono muted-text" data-testid="batch-detail-meta">
                状态={{ selectedBatch.status }} | 编码={{ selectedBatch.source_encoding }} | 模式={{ selectedBatch.execution_mode }}
                <span v-if="selectedBatch.script_id"> | 钉死剧本={{ selectedBatch.script_id }} v{{ selectedBatch.script_version }}</span>
              </div>
              <div class="mono muted-text" data-testid="batch-detail-cost">
                平台累计=¥{{ selectedBatch.platform_cost_rmb }} / 上限=¥{{ selectedBatch.max_cost_rmb }} |
                租户估算={{ selectedBatch.tenant_cost_rmb ? `¥${selectedBatch.tenant_cost_rmb} (${selectedBatch.tenant_cost_source})` : selectedBatch.tenant_cost_status }}
              </div>
            </div>
            <div class="action-bar" style="margin-top: 0;">
              <button
                v-if="canManageSelectedBatch"
                type="button"
                class="btn btn-sm"
                :disabled="controlling"
                data-testid="batch-export-html-btn"
                @click="handleExportBatch('html')"
              >
                导出 HTML
              </button>
              <button
                v-if="canManageSelectedBatch"
                type="button"
                class="btn btn-sm"
                :disabled="controlling"
                data-testid="batch-export-pdf-btn"
                @click="handleExportBatch('pdf')"
              >
                导出 PDF
              </button>
              <button
                v-if="canManageSelectedBatch"
                type="button"
                class="btn btn-sm"
                :disabled="controlling"
                data-testid="batch-export-zip-btn"
                @click="handleExportBatch('zip')"
              >
                导出 ZIP
              </button>
            </div>
          </div>

          <div class="notice-box notice-warn" data-testid="takeover-seat-notice">
            注意：人工接管（<code class="mono">TAKEOVER_HOLD</code>）行将保留浏览器会话并占用 1 个浏览器席位，直至人工完成或超时释放；
            <code class="mono">L3_PARKED</code> 停靠行已立即归还席位并作废旧审批单。
          </div>

          <div v-if="canManageSelectedBatch" class="control-bar">
            <label class="checkbox-inline">
              <input v-model="resumeRetryFailed" type="checkbox" data-testid="resume-retry-failed-checkbox" />
              <span>同时重试失败行</span>
            </label>
            <input
              v-model="resumeMaxCost"
              type="text"
              class="input-control mono"
              style="width: 150px;"
              placeholder="调高上限 (元)"
              data-testid="resume-max-cost-input"
            />
            <button
              type="button"
              class="btn btn-sm btn-primary"
              :disabled="controlling || isBatchCancelled"
              data-testid="batch-resume-btn"
              @click="handleResume"
            >
              断点续跑
            </button>
            <button
              type="button"
              class="btn btn-sm btn-danger"
              :disabled="controlling"
              data-testid="batch-cancel-btn"
              @click="handleCancel"
            >
              安全取消
            </button>
          </div>

          <div v-if="loadingDetail && selectedBatch.items.length === 0" class="state-box">正在加载行明细...</div>
          <table v-else class="data-table" data-testid="batch-items-table">
            <thead>
              <tr>
                <th>行号</th>
                <th>状态 / 停靠</th>
                <th>任务 ID</th>
                <th>错误码</th>
                <th>成本（平台 / 租户）</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="item in selectedBatch.items" :key="item.item_id" :data-testid="`batch-item-row-${item.row_index}`">
                <td class="mono">#{{ item.row_index }}</td>
                <td class="mono">
                  <span class="badge badge-sky">{{ item.status }}</span>
                  <span v-if="item.suspended_kind" class="badge badge-warn">{{ item.suspended_kind }}</span>
                  <span v-if="item.is_offpeak_routed" class="badge badge-ok">offpeak</span>
                </td>
                <td class="mono">{{ item.task_id || '-' }}</td>
                <td class="mono">{{ item.error_code || '-' }}</td>
                <td class="mono">¥{{ item.platform_cost_rmb }} / {{ item.tenant_cost_rmb ? `¥${item.tenant_cost_rmb}` : item.tenant_cost_status }}</td>
                <td class="row-actions">
                  <button
                    v-if="item.parked_approval_id"
                    type="button"
                    class="btn btn-sm"
                    :disabled="parkedLoading"
                    :data-testid="`view-parked-btn-${item.row_index}`"
                    @click="handleOpenParkedSnapshot(item)"
                  >
                    停靠快照
                  </button>
                  <button
                    v-if="canManageSelectedBatch && !isBatchCancelled && ((item.status === 'SUSPENDED' && item.suspended_kind === 'L3_PARKED' && item.error_code !== 'PENDING_FRESH_L3_APPROVAL') || (item.status === 'FAILED' && item.error_retryable))"
                    type="button"
                    class="btn btn-sm btn-primary"
                    :disabled="controlling"
                    :data-testid="`replay-item-btn-${item.row_index}`"
                    @click="handleReplayItem(item)"
                  >
                    重新执行并复核
                  </button>
                  <button
                    v-if="canDecideLiveApproval && item.task_id && pendingApprovalByTaskId.has(item.task_id)"
                    type="button"
                    class="btn btn-sm btn-primary"
                    :data-testid="`approve-live-item-btn-${item.row_index}`"
                    @click="handleOpenLiveApproval(pendingApprovalByTaskId.get(item.task_id)!)"
                  >
                    鲜活 L3 签批
                  </button>
                  <span
                    v-else-if="canDecideLiveApproval && item.suspended_kind === 'L3_PARKED'"
                    class="muted-text"
                    :data-testid="`parked-need-replay-hint-${item.row_index}`"
                  >
                    需重放后重新签批
                  </span>
                  <button
                    v-if="canManageSelectedBatch && item.task_id"
                    type="button"
                    class="btn btn-sm"
                    :data-testid="`export-item-html-btn-${item.row_index}`"
                    @click="handleExportTask(item.task_id, 'html')"
                  >
                    导出任务
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </section>
      </div>

      <!-- 停靠快照只读展示弹窗（严禁出现批准签章按钮） -->
      <div v-if="parkedModal" class="modal-mask" data-testid="parked-snapshot-modal">
        <div class="modal-card panel-card">
          <div class="detail-head">
            <div>
              <strong>停靠 L3 快照（只读 · 已作废）</strong>
              <div class="mono muted-text">
                行 #{{ parkedModal.row_index }} | 原审批单={{ parkedModal.parked_approval_id }} ({{ parkedModal.original_approval_status }})
              </div>
            </div>
            <button
              type="button"
              class="btn btn-sm"
              data-testid="close-parked-modal-btn"
              @click="parkedModal = null"
            >
              关闭
            </button>
          </div>
          <p class="notice-box notice-warn" data-testid="parked-status-note">{{ parkedModal.status_note }}</p>
          <div class="mono">目标控件：{{ parkedModal.target_label }} | URL：{{ parkedModal.page_url }}</div>
          <table class="data-table">
            <thead>
              <tr><th>字段</th><th>期望值</th><th>页面实值</th><th>差值</th><th>状态</th></tr>
            </thead>
            <tbody>
              <tr v-for="c in parkedModal.comparisons" :key="c.field_key">
                <td>{{ c.label }} ({{ c.field_key }})</td>
                <td class="mono">{{ c.expected_value }}</td>
                <td class="mono">{{ c.actual_value }}</td>
                <td class="mono">{{ c.diff_yuan ?? '-' }}</td>
                <td class="mono">{{ c.matched ? '一致' : '不一致' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- 鲜活 L3 签批弹窗（USER / ADMIN 均可签批；自批受租户严格模式与双人复核约束） -->
      <div v-if="liveApprovalModal" class="modal-mask" data-testid="live-approval-modal">
        <div class="modal-card panel-card">
          <div class="detail-head">
            <strong>鲜活 L3 审批签批 · {{ liveApprovalModal.approval_id }}</strong>
            <button type="button" class="btn btn-sm" @click="liveApprovalModal = null">关闭</button>
          </div>
          <div class="mono">目标：{{ liveApprovalModal.target_label }} | 页面：{{ liveApprovalModal.page_url }}</div>
          <div class="mono muted-text">
            状态：{{ liveApprovalModal.status }} | 阶段：{{ liveApprovalModal.approval_stage }}
            <template v-if="liveApprovalModal.first_approver_id">
              | 一审签章人：{{ liveApprovalModal.first_approver_id }}
            </template>
          </div>

          <!-- 局部 ROI 核验截图 -->
          <div class="preview-panel">
            <div class="field-label">局部 ROI 核验截图</div>
            <img
              v-if="liveRoiDataUrl"
              :src="liveRoiDataUrl"
              alt="鲜活 L3 动作局部 ROI 核验截图"
              class="live-roi-img"
              data-testid="live-approval-roi-image"
            />
            <div v-else class="muted-text">暂无 ROI 核验截图</div>
          </div>

          <!-- Decimal 逐字段反读对账表（零前端浮点运算） -->
          <div class="preview-panel">
            <div class="list-head">
              <span class="field-label">Decimal 逐字段回读对账表</span>
              <span
                class="badge mono"
                :class="liveApprovalModal.reconciliation?.all_matched ? 'badge-ok' : 'badge-danger'"
              >
                {{ liveApprovalModal.reconciliation?.all_matched ? '全字段一致' : '存在不一致' }}
                (总差额 ¥{{ liveApprovalModal.reconciliation?.total_diff_yuan ?? '0.00' }})
              </span>
            </div>
            <table class="data-table" data-testid="live-approval-reconciliation-table">
              <thead>
                <tr><th>字段</th><th>预期值</th><th>网页回读</th><th>差额</th></tr>
              </thead>
              <tbody>
                <tr
                  v-for="row in liveComparisons"
                  :key="row.field_key"
                  :class="{ 'row-mismatch': !row.matched }"
                >
                  <td>{{ row.label }}</td>
                  <td class="mono">{{ row.expected_value }}</td>
                  <td class="mono">{{ row.actual_value }}</td>
                  <td class="mono">{{ row.diff_yuan ?? '-' }}</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div
            v-if="liveSecondStageSameApprover"
            class="notice-box notice-warn"
            data-testid="live-approval-second-approver-guard"
          >
            你已完成一审签章，双人复核二审须由另一名用户完成。
          </div>
          <div
            v-else-if="liveSelfApprovalBlocked"
            class="notice-box notice-warn"
            data-testid="live-approval-self-guard"
          >
            {{ liveStrictApproval
              ? '当前租户要求他人审批：已开启严格审批模式，发起人不可放行本人发起的 L3 动作。'
              : '当前任务启用双人复核，禁止发起人自批，必须由另一名用户完成审批。' }}
          </div>
          <div
            v-else-if="liveIsInitiator"
            class="notice-box notice-warn"
            data-testid="live-approval-self-warning"
          >
            你正在放行自己发起的不可逆操作，本次操作会写入审计链（SELF_APPROVAL）。请再次核对 ROI 截图与 Decimal 对账表。
          </div>

          <textarea
            v-model="liveApprovalComment"
            class="input-control"
            rows="2"
            placeholder="请输入审批意见"
            data-testid="live-approval-comment"
          />
          <div class="action-bar">
            <button
              type="button"
              class="btn btn-primary"
              :disabled="liveApprovalSubmitting || !liveApprovalDecidable"
              data-testid="live-approval-approve-btn"
              @click="handleDecideLiveApproval('APPROVE')"
            >
              签批放行
            </button>
            <button
              type="button"
              class="btn btn-danger"
              :disabled="liveApprovalSubmitting || !liveApprovalDecidable"
              data-testid="live-approval-reject-btn"
              @click="handleDecideLiveApproval('REJECT')"
            >
              驳回
            </button>
          </div>
        </div>
      </div>
    </main>
  </div>
</template>

<style scoped>
.form-grid,
.two-col-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 12px;
}

.field-row {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.action-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
}

.preview-panel {
  margin-top: 14px;
  padding: 12px;
  border-radius: 8px;
  background: var(--bg-panel);
  border: 1px solid var(--border-subtle);
}

.preview-summary {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  font-size: 12px;
  margin-bottom: 10px;
}

.unused-row {
  margin-top: 8px;
  font-size: 12px;
  color: var(--text-muted);
}

.batch-split {
  display: grid;
  grid-template-columns: 0.9fr 1.5fr;
  gap: 14px;
  margin-top: 14px;
}

.list-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}

.scope-switch {
  display: flex;
  gap: 4px;
}

.btn-xs {
  padding: 2px 8px;
  font-size: 11px;
}

@media (max-width: 1120px) {
  .batch-split {
    grid-template-columns: 1fr;
  }
}

.detail-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 10px;
}

.control-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  margin: 10px 0;
}

.checkbox-inline {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
}

.selected-row {
  background: var(--accent-soft);
}

.live-roi-img {
  width: 100%;
  max-height: 260px;
  object-fit: contain;
  border-radius: 6px;
  border: 1px solid var(--border-subtle);
  display: block;
}

.row-mismatch {
  background: var(--danger-soft);
  color: var(--danger-text);
}

.row-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.notice-box {
  padding: 9px 11px;
  border-radius: 7px;
  font-size: 12px;
  margin: 8px 0;
}

.notice-warn {
  background: #fffbeb;
  border: 1px solid #fde68a;
  color: #92400e;
}

.state-ok {
  padding: 10px 12px;
  border-radius: 8px;
  background: #f0fdf4;
  border: 1px solid #bbf7d0;
  color: #166534;
  font-size: 13px;
}

.modal-mask {
  position: fixed;
  inset: 0;
  background: rgba(15, 23, 42, 0.45);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 18px;
  z-index: 40;
}

.modal-card {
  width: min(760px, 100%);
  max-height: 85vh;
  overflow: auto;
}
</style>
