<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import type {
  AllowlistProfile,
  TaskListQuery,
  TaskSummary,
  TenantDictionaryItem,
  TierMode,
} from '../types/api';
import {
  formatAllowlistTrack,
  formatLocalDateTime,
  formatTaskStatus,
  formatTierMode,
  formatTokenCount,
  isTerminalTaskStatus,
  suggestStartUrlFromProfile,
} from '../utils/formatters';
import {
  decodeQrUrlFromImageFile,
  FREE_BROWSE_PROFILE_ID,
  isImageFilename,
} from '../utils/qrDecode';

const ALLOWED_EXT = ['.xlsx', '.pdf', '.docx', '.png', '.jpg', '.jpeg', '.webp'];
const MAX_UPLOAD_FILE_MB = 200;
const MAX_UPLOAD_FILE_BYTES = MAX_UPLOAD_FILE_MB * 1024 * 1024;

const auth = useAuthStore();
const cockpit = useCockpitStore();

const activeLeftTab = computed<'create' | 'tasks'>({
  get: () => cockpit.taskSubmitDraft.activeLeftTab,
  set: (val) => {
    cockpit.taskSubmitDraft.activeLeftTab = val;
  },
});
const taskStatusFilter = ref<'all' | 'active' | 'waiting' | 'terminal'>('all');
const showHiddenTasks = ref(false);

const taskCategories = ref<TenantDictionaryItem[]>([]);
const selectedCategoryCode = computed<string>({
  get: () => cockpit.taskSubmitDraft.selectedCategoryCode,
  set: (val) => {
    cockpit.taskSubmitDraft.selectedCategoryCode = val;
  },
});
const taskQuery = ref('');
const taskCategoryFilter = ref('');
const taskSortBy = ref<'created_at' | 'updated_at' | 'steps_used' | 'total_cost_rmb' | 'total_tokens'>('created_at');
const taskSortOrder = ref<'desc' | 'asc'>('desc');
const serverTasksOverride = ref<TaskSummary[] | null>(null);
const searchingTasks = ref(false);

const hasServerTaskFilterOrSort = computed(() =>
  Boolean(
    taskQuery.value.trim() ||
      taskCategoryFilter.value ||
      taskSortBy.value !== 'created_at' ||
      taskSortOrder.value !== 'desc',
  ),
);

async function loadTaskCategoriesBestEffort(): Promise<void> {
  if (!auth.isAuthenticated) return;
  try {
    taskCategories.value = await auth.client.listTenantDictionaries('task_category', false);
  } catch {
    // ignore in isolated unit tests that don't mock dictionaries
  }
}

async function applyTaskSearchOrSort(): Promise<void> {
  if (!hasServerTaskFilterOrSort.value) {
    serverTasksOverride.value = null;
    return;
  }
  searchingTasks.value = true;
  try {
    const query: TaskListQuery = {
      scope: cockpit.effectiveTaskScope,
      sort_by: taskSortBy.value,
      sort_order: taskSortOrder.value,
    };
    if (taskQuery.value.trim()) query.q = taskQuery.value.trim();
    if (taskCategoryFilter.value) query.category_code = taskCategoryFilter.value;
    serverTasksOverride.value = await auth.client.listTasks(undefined, cockpit.effectiveTaskScope, query);
  } catch {
    serverTasksOverride.value = null;
  } finally {
    searchingTasks.value = false;
  }
}

onMounted(() => {
  void loadTaskCategoriesBestEffort();
});

watch(
  () => cockpit.effectiveTaskScope,
  () => {
    if (hasServerTaskFilterOrSort.value) {
      void applyTaskSearchOrSort();
    }
  },
);

const instruction = computed<string>({
  get: () => cockpit.taskSubmitDraft.instruction,
  set: (val) => {
    cockpit.taskSubmitDraft.instruction = val;
  },
});
const selectedCredentialId = computed<string>({
  get: () => cockpit.taskSubmitDraft.selectedCredentialId,
  set: (val) => {
    cockpit.taskSubmitDraft.selectedCredentialId = val;
    cockpit.taskSubmitDraft.userTouchedCredential = true;
  },
});
const selectedProfileId = computed<string>({
  get: () => cockpit.taskSubmitDraft.selectedProfileId,
  set: (val) => {
    cockpit.taskSubmitDraft.selectedProfileId = val;
    cockpit.taskSubmitDraft.userTouchedProfile = true;
  },
});
const selectedScriptId = computed<string>({
  get: () => cockpit.taskSubmitDraft.selectedScriptId,
  set: (val) => {
    cockpit.taskSubmitDraft.selectedScriptId = val;
  },
});
const scriptParamsText = computed<string>({
  get: () => cockpit.taskSubmitDraft.scriptParamsText,
  set: (val) => {
    cockpit.taskSubmitDraft.scriptParamsText = val;
  },
});
const startUrl = computed<string>({
  get: () => cockpit.taskSubmitDraft.startUrl,
  set: (val) => {
    cockpit.taskSubmitDraft.startUrl = val;
  },
});
const lastAutoStartUrl = computed<string>({
  get: () => cockpit.taskSubmitDraft.lastAutoStartUrl,
  set: (val) => {
    cockpit.taskSubmitDraft.lastAutoStartUrl = val;
  },
});
const tier = computed<TierMode>({
  get: () => cockpit.taskSubmitDraft.tier,
  set: (val) => {
    cockpit.taskSubmitDraft.tier = val;
  },
});
const parallelAuto = computed<boolean>({
  get: () => cockpit.taskSubmitDraft.parallelAuto,
  set: (val) => {
    cockpit.taskSubmitDraft.parallelAuto = val;
  },
});

const downloadSubdir = computed<string>({
  get: () => cockpit.taskSubmitDraft.downloadSubdir,
  set: (val) => {
    cockpit.taskSubmitDraft.downloadSubdir = val;
  },
});

const unlimitedBudget = computed<boolean>({
  get: () => cockpit.taskSubmitDraft.unlimitedBudget,
  set: (val) => {
    cockpit.taskSubmitDraft.unlimitedBudget = val;
  },
});
const selectedFiles = computed<File[]>({
  get: () => cockpit.taskSubmitFiles,
  set: (val) => {
    cockpit.setTaskSubmitFiles(val);
  },
});
const attachmentInputRef = ref<HTMLInputElement | null>(null);
const attachmentConfirmed = computed<boolean>({
  get: () => cockpit.taskSubmitDraft.attachmentConfirmed,
  set: (val) => {
    cockpit.taskSubmitDraft.attachmentConfirmed = val;
  },
});
const formError = ref('');
const clarifyError = ref('');
const qrAutoFilledUrl = computed<string>({
  get: () => cockpit.taskSubmitDraft.qrAutoFilledUrl,
  set: (val) => {
    cockpit.taskSubmitDraft.qrAutoFilledUrl = val;
  },
});
const qrNotice = computed<string>({
  get: () => cockpit.taskSubmitDraft.qrNotice,
  set: (val) => {
    cockpit.taskSubmitDraft.qrNotice = val;
  },
});
const qrSourceFile = computed<File | null>({
  get: () => cockpit.taskSubmitQrFile,
  set: (val) => {
    cockpit.setTaskSubmitQrFile(val);
  },
});
const qrAttachedAsBusinessFile = computed(() =>
  Boolean(qrSourceFile.value && selectedFiles.value.some((f) => fileKey(f) === fileKey(qrSourceFile.value!))),
);
const submitting = ref(false);
const cancelling = ref(false);
const clarifying = ref(false);

function onAdvancedToggle(evt: Event): void {
  const details = evt.target as HTMLDetailsElement | null;
  if (details) {
    cockpit.taskSubmitDraft.advancedOpen = Boolean(details.open);
  }
}

const clarificationAnswers = reactive<Record<string, string>>({});
const freeClarifyText = ref('');
const clarifyFiles = ref<File[]>([]);
const clarifyInputRef = ref<HTMLInputElement | null>(null);

watch(
  () => cockpit.activeTaskId,
  () => {
    clarifyError.value = '';
    clarifyFiles.value = [];
    freeClarifyText.value = '';
    resetFileInputDom(clarifyInputRef.value);
  },
);

const tierOptions: Array<{ value: TierMode; label: string; desc: string }> = [
  { value: 'fast', label: '极速省费', desc: '常规步不看图，仅异常时辅助看图' },
  { value: 'balanced', label: '均衡模式（默认）', desc: '文本结构主导 + 按需局部看图' },
  { value: 'precision', label: '高精度看图', desc: '高频全屏与局部联合看图校准' },
];

function resetFileInputDom(el: HTMLInputElement | null): void {
  if (el) {
    el.value = '';
  }
}

function fileKey(file: File): string {
  return `${file.name}::${file.size}::${file.lastModified}`;
}

function mergeAcceptedFiles(current: File[], fileList: FileList | null): { files: File[]; error: string } {
  if (!fileList || fileList.length === 0) {
    return { files: current, error: '' };
  }
  const existingKeys = new Set(current.map(fileKey));
  const next = [...current];
  for (const file of Array.from(fileList)) {
    const lower = file.name.toLowerCase();
    const ok = ALLOWED_EXT.some((ext) => lower.endsWith(ext));
    if (!ok) {
      return {
        files: current,
        error: `不支持的附件格式：${file.name}（仅允许 .xlsx / .pdf / .docx / .png / .jpg / .jpeg / .webp）`,
      };
    }
    if (file.size > MAX_UPLOAD_FILE_BYTES) {
      return {
        files: current,
        error: `附件 ${file.name} 超过单文件上限 ${MAX_UPLOAD_FILE_MB}MB`,
      };
    }
    const key = fileKey(file);
    if (!existingKeys.has(key)) {
      existingKeys.add(key);
      next.push(file);
    }
  }
  return { files: next, error: '' };
}

watch(
  () => cockpit.credentialOptions,
  (opts) => {
    if (
      !cockpit.taskSubmitDraft.userTouchedProfile &&
      !cockpit.taskSubmitDraft.userTouchedCredential &&
      !selectedCredentialId.value &&
      opts.length > 0 &&
      selectedProfileId.value !== FREE_BROWSE_PROFILE_ID
    ) {
      cockpit.taskSubmitDraft.selectedCredentialId = opts[0].credential_id;
      cockpit.taskSubmitDraft.selectedProfileId = opts[0].allowlist_profile_id;
    }
  },
  { immediate: true },
);

watch(
  () => cockpit.allowlistProfiles,
  (profiles) => {
    if (!selectedProfileId.value && profiles.length > 0) {
      cockpit.taskSubmitDraft.selectedProfileId = profiles[0].profile_id;
    }
  },
  { immediate: true },
);

watch(selectedCredentialId, (credId) => {
  const matched = cockpit.credentialOptions.find((c) => c.credential_id === credId);
  if (matched) {
    cockpit.taskSubmitDraft.selectedProfileId = matched.allowlist_profile_id;
  }
});

watch(
  () => cockpit.rerunDraft,
  (draft) => {
    if (!draft) return;
    cockpit.taskSubmitDraft.userTouchedProfile = true;
    cockpit.taskSubmitDraft.userTouchedCredential = true;
    activeLeftTab.value = 'create';
    instruction.value = draft.instruction;
    cockpit.taskSubmitDraft.selectedProfileId = draft.profile_id;
    cockpit.taskSubmitDraft.selectedCredentialId = draft.credential_id;
    tier.value = draft.tier;
    selectedFiles.value = [];
    qrSourceFile.value = null;
    qrAutoFilledUrl.value = '';
    qrNotice.value = '';
    resetFileInputDom(attachmentInputRef.value);
    attachmentConfirmed.value = false;
  },
);

const isFreeBrowseUnlocked = computed(() => cockpit.tenantPolicy?.strict_allowlist_mode === false);

const enabledProfiles = computed(() =>
  cockpit.allowlistProfiles.filter((p) => p.enabled !== false),
);

const selectableProfiles = computed<AllowlistProfile[]>(() => {
  if (!isFreeBrowseUnlocked.value) {
    return enabledProfiles.value;
  }
  const freeOption: AllowlistProfile = {
    profile_id: FREE_BROWSE_PROFILE_ID,
    name: '自由访问任意网址（免配规则）',
    track: 'customer_prod',
    enabled: true,
    authorization_id: 'FREE_BROWSE',
    valid_until: '',
    path_prefixes: ['/'],
    source: 'free',
    editable: false,
    tenant_id: null,
    default_start_url: '',
  };
  return [freeOption, ...enabledProfiles.value];
});

const isFreeBrowseSelected = computed(() => selectedProfileId.value === FREE_BROWSE_PROFILE_ID);

watch(
  selectableProfiles,
  (profiles) => {
    if (
      cockpit.taskSubmitDraft.userTouchedProfile &&
      selectedProfileId.value === FREE_BROWSE_PROFILE_ID &&
      cockpit.tenantPolicy === null
    ) {
      return;
    }
    if (profiles.length > 0 && !profiles.some((p) => p.profile_id === selectedProfileId.value)) {
      cockpit.taskSubmitDraft.selectedProfileId = profiles[0].profile_id;
    }
  },
  { immediate: true },
);

watch(selectedProfileId, (profileId) => {
  if (
    cockpit.taskSubmitDraft.userTouchedProfile &&
    profileId === FREE_BROWSE_PROFILE_ID &&
    cockpit.tenantPolicy === null
  ) {
    return;
  }
  if (
    profileId &&
    selectableProfiles.value.length > 0 &&
    !selectableProfiles.value.some((p) => p.profile_id === profileId)
  ) {
    cockpit.taskSubmitDraft.selectedProfileId = selectableProfiles.value[0].profile_id;
  }
});

watch(isFreeBrowseSelected, (isFree) => {
  if (isFree) {
    cockpit.taskSubmitDraft.selectedCredentialId = '';
    cockpit.taskSubmitDraft.selectedScriptId = '';
  }
});

const matchedProfile = computed(() =>
  selectableProfiles.value.find((p) => p.profile_id === selectedProfileId.value),
);

watch(
  matchedProfile,
  (prof) => {
    const suggested = suggestStartUrlFromProfile(prof);
    const current = startUrl.value.trim();
    if (qrAutoFilledUrl.value && current === qrAutoFilledUrl.value) {
      return;
    }
    if (prof?.profile_id === FREE_BROWSE_PROFILE_ID && current) {
      return;
    }
    if (!current || current === lastAutoStartUrl.value) {
      startUrl.value = suggested;
      lastAutoStartUrl.value = suggested;
    }
  },
  { immediate: true },
);

const publishedScripts = computed(() =>
  (cockpit.scripts || []).filter(
    (s) =>
      s.published_version !== null &&
      (!selectedProfileId.value || s.profile_id === selectedProfileId.value),
  ),
);

const selectedScriptMeta = computed(() =>
  publishedScripts.value.find((s) => s.script_id === selectedScriptId.value) ?? null,
);

watch(selectedScriptId, (sid) => {
  const matched = publishedScripts.value.find((s) => s.script_id === sid);
  if (matched) {
    cockpit.taskSubmitDraft.selectedProfileId = matched.profile_id;
    cockpit.taskSubmitDraft.userTouchedProfile = true;
  }
});

watch(selectedProfileId, (profId) => {
  if (selectedScriptId.value) {
    const current = (cockpit.scripts || []).find((s) => s.script_id === selectedScriptId.value);
    if (!current || (profId && current.profile_id !== profId)) {
      cockpit.taskSubmitDraft.selectedScriptId = '';
    }
  }
  if (selectedCredentialId.value && cockpit.credentialOptions.length > 0) {
    const matchedCred = cockpit.credentialOptions.find(
      (c) => c.credential_id === selectedCredentialId.value,
    );
    if (!matchedCred || (profId && matchedCred.allowlist_profile_id !== profId)) {
      cockpit.taskSubmitDraft.selectedCredentialId = '';
    }
  }
});

const selectedCredentialSummary = computed(() => {
  if (!selectedCredentialId.value) {
    return '未绑定登录账号';
  }
  const matched = cockpit.credentialOptions.find(
    (c) => c.credential_id === selectedCredentialId.value,
  );
  return matched ? `已选登录账号：${matched.display_name}` : `已选登录账号：${selectedCredentialId.value}`;
});

const canSubmitForm = computed(() => {
  if (!auth.canCreateTask || submitting.value) return false;
  if (!instruction.value.trim() || !selectedProfileId.value.trim()) return false;
  if (isFreeBrowseSelected.value && !startUrl.value.trim()) return false;
  if (cockpit.rerunDraft?.requiresAttachmentReconfirm && !attachmentConfirmed.value) return false;
  return true;
});

function matchesEnabledProfileHost(urlStr: string): boolean {
  try {
    const parsed = new URL(urlStr);
    const host = parsed.hostname.toLowerCase();
    return enabledProfiles.value.some((p) =>
      (p.allowed_hosts || []).some((rule) => {
        const pat = String(rule.pattern || '').toLowerCase();
        if (!pat) return false;
        if (pat.startsWith('*.')) {
          const suffix = pat.slice(1);
          return host.endsWith(suffix) && host.length > suffix.length;
        }
        return host === pat;
      }),
    );
  } catch {
    return false;
  }
}

async function onFileChange(evt: Event): Promise<void> {
  const target = evt.target as HTMLInputElement;
  formError.value = '';
  const prevKeys = new Set(selectedFiles.value.map(fileKey));
  const merged = mergeAcceptedFiles(selectedFiles.value, target.files);
  resetFileInputDom(target);
  if (merged.error) {
    formError.value = merged.error;
    return;
  }
  let nextFiles = merged.files;
  const newlyAdded = merged.files.filter((f) => !prevKeys.has(fileKey(f)) && isImageFilename(f.name));
  for (const imgFile of newlyAdded) {
    const decodedUrl = await decodeQrUrlFromImageFile(imgFile);
    if (decodedUrl) {
      startUrl.value = decodedUrl;
      qrAutoFilledUrl.value = decodedUrl;
      qrSourceFile.value = imgFile;
      const imgKey = fileKey(imgFile);
      nextFiles = nextFiles.filter((f) => fileKey(f) !== imgKey);
      qrNotice.value = `已从图片 ${imgFile.name} 自动识别二维码链接并填入起始网址（默认仅识别网址，不作为业务附件上传）`;
      if (isFreeBrowseUnlocked.value && !matchesEnabledProfileHost(decodedUrl)) {
        selectedProfileId.value = FREE_BROWSE_PROFILE_ID;
      }
      break;
    }
  }
  selectedFiles.value = nextFiles;
  if (nextFiles.length > 0) {
    attachmentConfirmed.value = true;
  }
}

function toggleQrAttachment(): void {
  const file = qrSourceFile.value;
  if (!file) return;
  const key = fileKey(file);
  if (selectedFiles.value.some((f) => fileKey(f) === key)) {
    selectedFiles.value = selectedFiles.value.filter((f) => fileKey(f) !== key);
  } else {
    selectedFiles.value = [...selectedFiles.value, file];
    attachmentConfirmed.value = true;
  }
  resetFileInputDom(attachmentInputRef.value);
}

function removeSelectedFile(idx: number): void {
  selectedFiles.value = selectedFiles.value.filter((_, i) => i !== idx);
  resetFileInputDom(attachmentInputRef.value);
}

function clearSelectedFiles(): void {
  selectedFiles.value = [];
  qrSourceFile.value = null;
  qrAutoFilledUrl.value = '';
  qrNotice.value = '';
  resetFileInputDom(attachmentInputRef.value);
}

function onClarifyFileChange(evt: Event): void {
  const target = evt.target as HTMLInputElement;
  clarifyError.value = '';
  const merged = mergeAcceptedFiles(clarifyFiles.value, target.files);
  resetFileInputDom(target);
  if (merged.error) {
    clarifyError.value = merged.error;
    return;
  }
  clarifyFiles.value = merged.files;
}

function removeClarifyFile(idx: number): void {
  clarifyError.value = '';
  clarifyFiles.value = clarifyFiles.value.filter((_, i) => i !== idx);
  resetFileInputDom(clarifyInputRef.value);
}

async function handleCreateTask(): Promise<void> {
  if (!canSubmitForm.value) return;
  formError.value = '';
  let parsedScriptParams: Record<string, string> = {};
  if (selectedScriptId.value) {
    const rawParams = scriptParamsText.value.trim() || '{}';
    try {
      const obj = JSON.parse(rawParams) as unknown;
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        formError.value = '操作模板参数必须为合法 JSON 对象（键值对）';
        return;
      }
      for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
        if (k.trim()) {
          parsedScriptParams[k.trim()] = v === null || v === undefined ? '' : String(v);
        }
      }
    } catch {
      formError.value = '操作模板参数 JSON 解析失败，请检查引号与括号格式';
      return;
    }
  }
  submitting.value = true;
  try {
    const payload = {
      instruction: instruction.value.trim(),
      profile_id: selectedProfileId.value,
      start_url: startUrl.value.trim(),
      credential_id: selectedCredentialId.value,
      tier: tier.value,
      ...(selectedCategoryCode.value ? { category_code: selectedCategoryCode.value } : {}),
      files: selectedFiles.value,
      ...(selectedScriptId.value
        ? {
            script_id: selectedScriptId.value,
            script_params: parsedScriptParams,
          }
        : {}),
      ...(parallelAuto.value ? { execution_strategy: 'parallel_auto' as const } : {}),
      ...(downloadSubdir.value.trim() ? { download_subdir: downloadSubdir.value.trim() } : {}),
      ...(unlimitedBudget.value ? { unlimited_budget: true } : {}),
    };
    await cockpit.createTaskAndFocus(payload as Parameters<typeof cockpit.createTaskAndFocus>[0]);
    selectedFiles.value = [];
    qrSourceFile.value = null;
    qrAutoFilledUrl.value = '';
    qrNotice.value = '';
    resetFileInputDom(attachmentInputRef.value);
    attachmentConfirmed.value = true;
  } catch (err) {
    formError.value = err instanceof Error ? err.message : '下发任务失败';
  } finally {
    submitting.value = false;
  }
}

async function handleClarify(): Promise<void> {
  const task = cockpit.activeTask;
  if (!task || !auth.canCreateTask || clarifying.value) return;
  clarifyError.value = '';
  const questions = task.clarification_questions || [];
  const extraFiles = clarifyFiles.value;
  let answersPayload: Record<string, string> | string;
  if (questions.length > 0) {
    const payload: Record<string, string> = {};
    for (const q of questions) {
      payload[q] = (clarificationAnswers[q] || '').trim();
    }
    const hasText = Object.values(payload).some((v) => v.length > 0);
    if (!hasText && extraFiles.length === 0) {
      clarifyError.value = '请至少填写补充说明或上传至少一个附件';
      return;
    }
    answersPayload = payload;
  } else {
    const freeText = freeClarifyText.value.trim();
    if (!freeText && extraFiles.length === 0) {
      clarifyError.value = '请至少填写补充说明或上传至少一个附件';
      return;
    }
    answersPayload = freeText;
  }
  clarifying.value = true;
  try {
    if (extraFiles.length > 0) {
      await cockpit.submitClarification(task.task_id, answersPayload, extraFiles);
    } else {
      await cockpit.submitClarification(task.task_id, answersPayload);
    }
    clarifyFiles.value = [];
    freeClarifyText.value = '';
    resetFileInputDom(clarifyInputRef.value);
  } catch (err) {
    clarifyError.value = err instanceof Error ? err.message : '提交补充信息失败';
  } finally {
    clarifying.value = false;
  }
}

async function handleCancelActiveTask(): Promise<void> {
  const task = cockpit.activeTask;
  if (!task || cancelling.value) return;
  cancelling.value = true;
  try {
    await cockpit.cancelActiveTask(task.task_id);
  } catch (err) {
    cockpit.streamNotice = err instanceof Error ? err.message : '取消任务失败';
  } finally {
    cancelling.value = false;
  }
}

function formatTaskCardCost(item: TaskSummary): string {
  const ms = item.model_source;
  const rawTenantCost =
    typeof item.tenant_cost_rmb === 'string' && item.tenant_cost_rmb.trim()
      ? item.tenant_cost_rmb.trim()
      : '';
  if (ms === 'BYOK') {
    return rawTenantCost ? `自备估算 ¥${rawTenantCost}` : '自备未计量';
  }
  if (ms === 'MIXED') {
    const byokPart = rawTenantCost ? `自备估算 ¥${rawTenantCost}` : '自备未计量';
    return `平台 ¥${item.total_cost_rmb} + ${byokPart}`;
  }
  return `¥${item.total_cost_rmb}`;
}

const queueTitle = computed(() =>
  cockpit.effectiveTaskScope === 'all' ? '全租户任务' : '我的任务',
);

const hiddenSet = computed(() => new Set(cockpit.hiddenTaskIds));

const hiddenCountInList = computed(() =>
  cockpit.tasks.filter((t) => hiddenSet.value.has(t.task_id)).length,
);

watch(hiddenCountInList, (cnt) => {
  if (cnt === 0 && showHiddenTasks.value) {
    showHiddenTasks.value = false;
  }
});

const baseTaskList = computed(() =>
  serverTasksOverride.value !== null ? serverTasksOverride.value : cockpit.tasks,
);

const filteredTasks = computed(() =>
  baseTaskList.value.filter((t) => {
    if (!showHiddenTasks.value && hiddenSet.value.has(t.task_id)) {
      return false;
    }
    if (taskStatusFilter.value === 'active') {
      return t.status === 'QUEUED' || t.status === 'PENDING' || t.status === 'RUNNING';
    }
    if (taskStatusFilter.value === 'waiting') {
      return (
        t.status === 'NEEDS_CLARIFICATION' ||
        t.status === 'WAITING_HUMAN_TAKEOVER' ||
        t.status === 'PENDING_HUMAN_APPROVAL'
      );
    }
    if (taskStatusFilter.value === 'terminal') {
      return isTerminalTaskStatus(t.status);
    }
    return true;
  }),
);

function taskStatusBadgeClass(status: string): string {
  if (status === 'COMPLETED') return 'badge-ok';
  if (status === 'FAILED' || status === 'CIRCUIT_BROKEN' || status === 'TERMINATED_SECURITY') {
    return 'badge-danger';
  }
  if (
    status === 'NEEDS_CLARIFICATION' ||
    status === 'WAITING_HUMAN_TAKEOVER' ||
    status === 'PENDING_HUMAN_APPROVAL' ||
    status === 'NEEDS_RERUN'
  ) {
    return 'badge-warn';
  }
  return 'badge-sky';
}

function switchScope(next: 'own' | 'all'): void {
  void cockpit.setTaskScope(next);
}
</script>

<template>
  <aside class="panel-card left-pane" data-testid="screen-task-submit">
    <div class="section-head">
      <h2 class="section-title">任务下发与列表</h2>
      <div class="left-tabs" role="tablist">
        <button
          type="button"
          class="btn btn-xs"
          :class="{ 'btn-primary': activeLeftTab === 'create' }"
          data-testid="left-tab-create"
          @click="activeLeftTab = 'create'"
        >
          新建任务
        </button>
        <button
          type="button"
          class="btn btn-xs"
          :class="{ 'btn-primary': activeLeftTab === 'tasks' }"
          data-testid="left-tab-tasks"
          @click="activeLeftTab = 'tasks'"
        >
          任务列表 ({{ filteredTasks.length }})
        </button>
      </div>
    </div>

    <div v-show="activeLeftTab === 'create'" class="tab-panel-body">
      <div v-if="!auth.canCreateTask" class="sub-panel readonly-notice" data-testid="create-task-role-guard">
        当前角色仅可查看：无权下发或取消任务，仅可观测任务列表与实时画面。
      </div>

      <form v-else class="submit-form" @submit.prevent="handleCreateTask">
        <div v-if="cockpit.rerunDraft?.requiresAttachmentReconfirm" class="rerun-alert" data-testid="rerun-attachment-alert">
          <div>
            <strong>已回填重跑参数（来源 {{ cockpit.rerunDraft.sourceTaskId }}）：</strong>
            服务器不复用历史磁盘附件，请重新添加或确认本次无需附件后再下发。
          </div>
          <label class="confirm-check">
            <input v-model="attachmentConfirmed" type="checkbox" data-testid="rerun-confirm-checkbox" />
            <span>我已确认新任务所需附件状态</span>
          </label>
        </div>

        <div>
          <label class="field-label" for="profile-select">允许访问的网站</label>
          <select
            id="profile-select"
            v-model="selectedProfileId"
            class="select-control"
            data-testid="profile-select"
          >
            <option
              v-for="prof in selectableProfiles"
              :key="prof.profile_id"
              :value="prof.profile_id"
            >
              {{ prof.name }}（{{ prof.profile_id }} · {{ prof.source === 'free' ? '自由访问' : prof.source === 'tenant' ? '租户' : '内置' }}）
            </option>
          </select>
          <div v-if="matchedProfile" class="profile-meta" :title="`授权编号：${matchedProfile.authorization_id}`">
            类型：{{ isFreeBrowseSelected ? '自由访问任意网址' : formatAllowlistTrack(matchedProfile.track) }} · 授权：{{ matchedProfile.authorization_id }}
          </div>
          <div v-if="isFreeBrowseSelected" class="field-hint" data-testid="free-browse-hint">
            自由访问模式需填写 http/https 起始网址，不可绑定托管登录账号或操作模板，必要时请用实时画面「手动接管」完成登录。
          </div>
        </div>

        <div>
          <label class="field-label" for="start-url-input">
            {{ isFreeBrowseSelected ? '起始网址（自由访问必填）' : '起始网址（已按所选网站自动带出，可修改）' }}
          </label>
          <input
            id="start-url-input"
            v-model="startUrl"
            type="url"
            class="input-control mono"
            placeholder="留空则使用默认入口，或输入目标网址"
            data-testid="start-url-input"
          />
          <div v-if="qrNotice" class="field-hint qr-banner" data-testid="qr-autofill-banner">
            <span>{{ qrNotice }}</span>
            <button
              v-if="qrSourceFile"
              type="button"
              class="btn btn-xs qr-toggle-btn"
              data-testid="qr-toggle-attachment-btn"
              @click="toggleQrAttachment"
            >
              {{ qrAttachedAsBusinessFile ? '移出业务附件' : '同时作为业务附件上传' }}
            </button>
          </div>
        </div>

        <div>
          <label class="field-label" for="instruction-input">任务说明</label>
          <textarea
            id="instruction-input"
            v-model="instruction"
            rows="3"
            class="textarea-control"
            placeholder="例如：打开系统登录并进入填报页，上传表格附件并填写申报金额"
            data-testid="instruction-input"
          />
        </div>

        <div>
          <div class="attach-head">
            <label class="field-label" for="attachment-input">
              业务附件（可跨文件夹多次添加，单文件 ≤200MB，支持 .xlsx / .pdf / .docx / .png / .jpg / .jpeg / .webp）
            </label>
            <button
              v-if="selectedFiles.length > 0"
              type="button"
              class="btn btn-xs"
              data-testid="clear-files-btn"
              @click="clearSelectedFiles"
            >
              清空 ({{ selectedFiles.length }})
            </button>
          </div>
          <input
            ref="attachmentInputRef"
            id="attachment-input"
            type="file"
            multiple
            accept=".xlsx,.pdf,.docx,.png,.jpg,.jpeg,.webp"
            class="input-control"
            data-testid="attachment-input"
            @change="onFileChange"
          />
          <div v-if="selectedFiles.length > 0" class="file-chip-list">
            <span
              v-for="(f, idx) in selectedFiles"
              :key="`${f.name}-${f.size}-${f.lastModified}`"
              class="file-chip"
              :data-testid="`selected-file-chip-${idx}`"
            >
              <span class="file-chip-name mono">{{ f.name }}</span>
              <button
                type="button"
                class="chip-remove-btn"
                title="移除此文件"
                :data-testid="`remove-file-btn-${idx}`"
                @click="removeSelectedFile(idx)"
              >
                ×
              </button>
            </span>
          </div>
        </div>

        <details
          class="sub-panel advanced-options"
          data-testid="advanced-options-details"
          :open="cockpit.taskSubmitDraft.advancedOpen"
          @toggle="onAdvancedToggle"
        >
          <summary class="advanced-summary" data-testid="advanced-options-summary">
            <span>高级选项（{{ selectedCredentialSummary }} · 操作模板 · 执行档位：{{ formatTierMode(tier) }}）</span>
          </summary>

          <div class="advanced-body">
            <div v-if="taskCategories.length > 0">
              <label class="field-label" for="task-category-select">任务分类（可选）</label>
              <select
                id="task-category-select"
                v-model="selectedCategoryCode"
                class="select-control"
                data-testid="task-category-select"
              >
                <option value="">（未指定分类）</option>
                <option v-for="c in taskCategories" :key="c.dict_id" :value="c.code">
                  {{ c.label }}
                </option>
              </select>
            </div>
            <div>
              <label class="field-label" for="cred-select">托管登录账号（可选，不填则由页面引导登录）</label>
              <select
                id="cred-select"
                v-model="selectedCredentialId"
                :disabled="isFreeBrowseSelected"
                class="select-control"
                data-testid="credential-select"
              >
                <option value="">（不绑定托管登录账号）</option>
                <option
                  v-for="opt in cockpit.credentialOptions"
                  :key="opt.credential_id"
                  :value="opt.credential_id"
                >
                  {{ opt.display_name }} [{{ opt.allowlist_profile_id }}]
                </option>
              </select>
            </div>

            <div>
              <label class="field-label" for="script-select">已发布操作模板（可选，免模型按模板回放）</label>
              <select
                id="script-select"
                v-model="selectedScriptId"
                :disabled="isFreeBrowseSelected"
                class="select-control"
                data-testid="script-select"
              >
                <option value="">（智能自由规划执行）</option>
                <option
                  v-for="sc in publishedScripts"
                  :key="sc.script_id"
                  :value="sc.script_id"
                >
                  {{ sc.name || sc.script_id }} (v{{ sc.published_version }} · {{ sc.profile_id }})
                </option>
              </select>
            </div>

            <div v-if="selectedScriptId">
              <label class="field-label" for="script-params-input">
                操作模板参数（JSON 键值对）
              </label>
              <textarea
                id="script-params-input"
                v-model="scriptParamsText"
                rows="2"
                class="textarea-control mono"
                placeholder='{"applicant_name": "张三"}'
                data-testid="script-params-input"
              />
              <div
                v-if="selectedScriptMeta && selectedScriptMeta.required_params.length > 0"
                class="profile-meta mono"
                data-testid="script-required-params-hint"
              >
                声明参数：{{ selectedScriptMeta.required_params.map((p) => p.field_key).join(', ') }}
              </div>
            </div>

            <div>
              <label class="confirm-check" data-testid="parallel-auto-option">
                <input
                  v-model="parallelAuto"
                  type="checkbox"
                  data-testid="parallel-auto-checkbox"
                />
                <span>自动拆解并行执行</span>
              </label>
              <div class="profile-meta">
                开启后，多子目标任务将自动拆分为多个独立标签页并发执行（选用已发布操作模板时仍按单流程回放）。
              </div>
            </div>

            <div>
              <label for="download-subdir-input" class="field-label">
                下载保存子目录（可选，如 eeka_weekly/2026-12）
              </label>
              <input
                id="download-subdir-input"
                v-model="downloadSubdir"
                type="text"
                class="input-control mono"
                placeholder="例如：eeka_weekly/2026-12（留空自动按任务编号归档）"
                data-testid="download-subdir-input"
              />
              <div class="profile-meta">
                文件会统一保存至受控下载目录；仅允许安全相对路径段，禁止 .. 与绝对路径。
              </div>
            </div>

            <div>
              <label class="confirm-check" data-testid="unlimited-budget-option">
                <input
                  v-model="unlimitedBudget"
                  type="checkbox"
                  data-testid="unlimited-budget-checkbox"
                />
                <span>本次不限步数与看图次数（防长任务熔断）</span>
              </label>
              <div class="profile-meta">
                仅在管理员或企业未设置更严格上限时跳过本次步数与看图次数限制，仍受企业硬上限约束。
              </div>
            </div>

            <div>
              <span class="field-label">执行与看图预算档位</span>
              <div class="tier-list">
                <label
                  v-for="opt in tierOptions"
                  :key="opt.value"
                  class="tier-option"
                  :class="{ 'tier-selected': tier === opt.value }"
                  :title="opt.value"
                >
                  <input
                    v-model="tier"
                    type="radio"
                    name="tier-mode"
                    :value="opt.value"
                    :data-testid="`tier-radio-${opt.value}`"
                  />
                  <div>
                    <div class="tier-name">{{ opt.label }}</div>
                    <div class="tier-desc">{{ opt.desc }}</div>
                  </div>
                </label>
              </div>
            </div>
          </div>
        </details>

        <div v-if="formError" class="error-box" data-testid="submit-form-error">{{ formError }}</div>

        <div class="submit-sticky-bar" data-testid="submit-sticky-bar">
          <button
            type="submit"
            class="btn btn-primary submit-btn"
            :disabled="!canSubmitForm"
            data-testid="submit-task-btn"
          >
            {{ submitting ? '正在启动任务...' : '下发执行任务' }}
          </button>
          <button
            v-if="activeLeftTab === 'create' && cockpit.activeTask && cockpit.canOperateActiveTask && cockpit.isActiveTaskCancellable"
            type="button"
            class="btn btn-danger submit-sticky-cancel"
            :disabled="cancelling"
            data-testid="cancel-task-btn"
            @click="handleCancelActiveTask"
          >
            {{ cancelling ? '取消中...' : '取消当前任务' }}
          </button>
        </div>
      </form>
    </div>

    <!-- 缺参挂起原地澄清与补传附件（无论停留在哪个页签均可操作） -->
    <section
      v-if="cockpit.activeTask?.status === 'NEEDS_CLARIFICATION' && cockpit.canOperateActiveTask"
      class="sub-panel clarify-box"
      data-testid="clarification-panel"
    >
      <div class="clarify-title" title="NEEDS_CLARIFICATION">任务等待补充信息后继续执行</div>
      <div v-for="q in cockpit.activeTask.clarification_questions" :key="q" class="clarify-item">
        <label class="field-label">{{ q }}</label>
        <input
          v-model="clarificationAnswers[q]"
          type="text"
          class="input-control"
          :data-testid="`clarify-input-${q}`"
          placeholder="请输入补充信息"
        />
      </div>
      <div v-if="(cockpit.activeTask.clarification_questions || []).length === 0">
        <input
          v-model="freeClarifyText"
          type="text"
          class="input-control"
          data-testid="clarify-free-input"
          placeholder="请输入补充说明"
        />
      </div>
      <div>
        <label class="field-label" for="clarify-attachment-input">
          补充上传附件（可选，单文件 ≤200MB，支持 .xlsx / .pdf / .docx / .png / .jpg / .jpeg / .webp）
        </label>
        <input
          ref="clarifyInputRef"
          id="clarify-attachment-input"
          type="file"
          multiple
          accept=".xlsx,.pdf,.docx,.png,.jpg,.jpeg,.webp"
          class="input-control"
          data-testid="clarify-attachment-input"
          @change="onClarifyFileChange"
        />
        <div v-if="clarifyFiles.length > 0" class="file-chip-list">
          <span
            v-for="(cf, idx) in clarifyFiles"
            :key="`${cf.name}-${cf.size}-${cf.lastModified}`"
            class="file-chip"
            :data-testid="`clarify-file-chip-${idx}`"
          >
            <span class="file-chip-name mono">{{ cf.name }}</span>
            <button
              type="button"
              class="chip-remove-btn"
              title="移除补充文件"
              :data-testid="`remove-clarify-file-btn-${idx}`"
              @click="removeClarifyFile(idx)"
            >
              ×
            </button>
          </span>
        </div>
      </div>
      <div v-if="clarifyError" class="error-box" data-testid="clarify-form-error">{{ clarifyError }}</div>
      <button
        type="button"
        class="btn btn-success"
        :disabled="clarifying"
        data-testid="clarify-submit-btn"
        @click="handleClarify"
      >
        {{ clarifying ? '正在提交并继续...' : '提交补充信息并继续' }}
      </button>
    </section>

    <!-- 当前任务快捷操作 -->
    <div v-if="cockpit.activeTask && auth.canCreateTask && !cockpit.canOperateActiveTask" class="sub-panel readonly-notice" data-testid="task-owner-guard">
      当前任务由其他用户发起，仅可查看。
    </div>
    <div v-if="cockpit.activeTask && cockpit.canOperateActiveTask" class="task-ops">
      <button
        v-if="activeLeftTab === 'tasks' && cockpit.isActiveTaskCancellable"
        type="button"
        class="btn btn-danger"
        :disabled="cancelling"
        data-testid="cancel-task-btn"
        @click="handleCancelActiveTask"
      >
        {{ cancelling ? '正在取消...' : '取消当前任务' }}
      </button>
      <button
        v-if="cockpit.activeTask.status === 'NEEDS_RERUN'"
        type="button"
        class="btn btn-primary"
        data-testid="prepare-rerun-btn"
        @click="cockpit.prepareRerunFromTask(cockpit.activeTask)"
      >
        回填重跑参数
      </button>
    </div>

    <!-- 任务列表页签 -->
    <section v-show="activeLeftTab === 'tasks'" class="task-queue-section">
      <div class="queue-head">
        <div class="field-label">{{ queueTitle }}（{{ filteredTasks.length }}/{{ baseTaskList.length }}）</div>
        <div v-if="auth.role === 'ADMIN'" class="scope-switch" role="group" aria-label="任务视图范围" data-testid="task-scope-switch">
          <button
            type="button"
            class="btn btn-xs"
            :class="{ 'btn-primary': cockpit.taskScope === 'own' }"
            data-testid="task-scope-own"
            @click="switchScope('own')"
          >
            我的
          </button>
          <button
            type="button"
            class="btn btn-xs"
            :class="{ 'btn-primary': cockpit.taskScope === 'all' }"
            data-testid="task-scope-all"
            @click="switchScope('all')"
          >
            全部
          </button>
        </div>
      </div>

      <div class="queue-toolbar">
        <div class="filter-pills">
          <button
            type="button"
            class="btn btn-xs"
            :class="{ 'btn-primary': taskStatusFilter === 'all' }"
            data-testid="task-filter-all"
            @click="taskStatusFilter = 'all'"
          >
            全部
          </button>
          <button
            type="button"
            class="btn btn-xs"
            :class="{ 'btn-primary': taskStatusFilter === 'active' }"
            data-testid="task-filter-active"
            @click="taskStatusFilter = 'active'"
          >
            执行中
          </button>
          <button
            type="button"
            class="btn btn-xs"
            :class="{ 'btn-primary': taskStatusFilter === 'waiting' }"
            data-testid="task-filter-waiting"
            @click="taskStatusFilter = 'waiting'"
          >
            待处理
          </button>
          <button
            type="button"
            class="btn btn-xs"
            :class="{ 'btn-primary': taskStatusFilter === 'terminal' }"
            data-testid="task-filter-terminal"
            @click="taskStatusFilter = 'terminal'"
          >
            已结束
          </button>
        </div>

        <div class="hide-controls">
          <button
            type="button"
            class="btn btn-xs"
            title="仅在当前账号浏览列表本地隐藏，不会删除防篡改操作记录"
            data-testid="hide-terminal-tasks-btn"
            @click="cockpit.hideAllTerminalTasks(); showHiddenTasks = false"
          >
            隐藏已结束
          </button>
          <button
            v-if="hiddenCountInList > 0"
            type="button"
            class="btn btn-xs"
            data-testid="toggle-hidden-tasks-btn"
            @click="showHiddenTasks = !showHiddenTasks"
          >
            {{ showHiddenTasks ? '收起已隐藏' : `显示已隐藏 (${hiddenCountInList})` }}
          </button>
        </div>
      </div>

      <form class="task-search-bar" data-testid="task-search-bar" @submit.prevent="applyTaskSearchOrSort">
        <input
          v-model="taskQuery"
          type="text"
          class="input-control task-search-q"
          placeholder="搜索任务编号 / 指令 / 分类"
          data-testid="task-search-input"
        />
        <select
          v-if="taskCategories.length > 0"
          v-model="taskCategoryFilter"
          class="select-control task-search-sel"
          data-testid="task-category-filter"
          @change="applyTaskSearchOrSort"
        >
          <option value="">全部分类</option>
          <option v-for="c in taskCategories" :key="c.dict_id" :value="c.code">{{ c.label }}</option>
        </select>
        <select v-model="taskSortBy" class="select-control task-search-sel" data-testid="task-sort-by" @change="applyTaskSearchOrSort">
          <option value="created_at">创建时间</option>
          <option value="updated_at">更新时间</option>
          <option value="steps_used">步数</option>
          <option value="total_cost_rmb">费用</option>
          <option value="total_tokens">用量</option>
        </select>
        <select v-model="taskSortOrder" class="select-control task-search-ord" data-testid="task-sort-order" @change="applyTaskSearchOrSort">
          <option value="desc">降序</option>
          <option value="asc">正序</option>
        </select>
        <button type="submit" class="btn btn-xs" :disabled="searchingTasks" data-testid="task-search-btn">查找</button>
      </form>

      <div class="task-queue">
        <div v-if="filteredTasks.length === 0" class="empty-tip">暂无符合条件的任务记录</div>
        <div
          v-for="item in filteredTasks"
          :key="item.task_id"
          role="button"
          tabindex="0"
          class="task-row"
          :class="{ 'task-row-active': cockpit.activeTaskId === item.task_id }"
          :data-testid="`task-item-${item.task_id}`"
          @click="cockpit.selectTask(item.task_id)"
          @keydown.enter.self="cockpit.selectTask(item.task_id)"
        >
          <div class="task-row-top">
            <span class="mono task-id">{{ item.task_id }}</span>
            <span class="badge" :class="taskStatusBadgeClass(item.status)" :title="item.status">
              {{ formatTaskStatus(item.status) }}
            </span>
          </div>
          <div class="task-inst" :title="item.instruction">{{ item.instruction }}</div>
          <div class="task-meta">
            <span>
              {{ formatTierMode(item.tier) }} · {{ item.steps_used }} 步 ·
              <span data-testid="task-item-tokens">用量 {{ formatTokenCount(item.total_tokens) }} Token</span> ·
              <span data-testid="task-item-cost">{{ formatTaskCardCost(item) }}</span>
            </span>
            <span :title="item.updated_at_iso">{{ formatLocalDateTime(item.updated_at_iso) }}</span>
          </div>
          <div v-if="isTerminalTaskStatus(item.status)" class="task-row-ops">
            <button
              v-if="hiddenSet.has(item.task_id)"
              type="button"
              class="btn btn-xs"
              :data-testid="`unhide-task-btn-${item.task_id}`"
              @click.stop="cockpit.unhideTask(item.task_id)"
            >
              恢复显示
            </button>
            <button
              v-else
              type="button"
              class="btn btn-xs"
              title="仅从列表隐藏，防篡改操作记录永久保留"
              :data-testid="`hide-task-btn-${item.task_id}`"
              @click.stop="cockpit.hideTask(item.task_id)"
            >
              隐藏
            </button>
          </div>
        </div>
      </div>
    </section>
  </aside>
</template>

<style scoped>
.left-pane {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.section-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}

.section-title {
  margin: 0;
  font-size: 14px;
}

.left-tabs {
  display: flex;
  gap: 4px;
}

.tab-panel-body {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.queue-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}

.queue-toolbar {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-bottom: 6px;
}

.filter-pills,
.hide-controls,
.scope-switch {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.btn-xs {
  padding: 2px 8px;
  font-size: 11px;
}

.submit-form {
  display: flex;
  flex-direction: column;
  gap: 9px;
}

.attach-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 6px;
}

.file-chip-list {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  margin-top: 6px;
}

.file-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 7px;
  border-radius: 6px;
  background: var(--accent-soft);
  border: 1px solid var(--accent-border);
  font-size: 11px;
  max-width: 100%;
}

.file-chip-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  max-width: 210px;
}

.chip-remove-btn {
  border: none;
  background: transparent;
  color: var(--danger-text);
  font-weight: 700;
  cursor: pointer;
  padding: 0 2px;
  font-size: 13px;
  line-height: 1;
}

.advanced-options {
  padding: 8px 10px;
}

.advanced-summary {
  cursor: pointer;
  font-size: 12px;
  font-weight: 600;
  color: var(--text-secondary);
  user-select: none;
}

.advanced-body {
  display: flex;
  flex-direction: column;
  gap: 9px;
  margin-top: 9px;
}

.profile-meta {
  margin-top: 4px;
  font-size: 11px;
  color: var(--text-muted);
}

.tier-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.tier-option {
  display: flex;
  gap: 8px;
  align-items: flex-start;
  padding: 6px 8px;
  border-radius: 7px;
  border: 1px solid var(--border-subtle);
  background: var(--bg-panel);
  cursor: pointer;
}

.tier-selected {
  border-color: var(--accent-sky);
  background: var(--accent-soft);
}

.tier-name {
  font-size: 12px;
  font-weight: 600;
}

.tier-desc {
  font-size: 11px;
  color: var(--text-muted);
}

.rerun-alert {
  background: var(--warn-soft);
  border: 1px solid var(--warn-border);
  color: var(--warn-text);
  border-radius: 8px;
  padding: 9px 10px;
  font-size: 12px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.confirm-check {
  display: flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
  font-weight: 600;
}

.clarify-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
  border-color: var(--warn-amber);
}

.clarify-title {
  color: var(--warn-amber);
  font-weight: 600;
}

.task-ops {
  display: flex;
  gap: 8px;
}

.error-box {
  padding: 8px 10px;
  border-radius: 7px;
  background: var(--danger-soft);
  border: 1px solid var(--danger-border);
  color: var(--danger-text);
  font-size: 12px;
}

.readonly-notice,
.empty-tip {
  color: var(--text-muted);
  font-size: 12px;
}

.submit-sticky-bar {
  position: sticky;
  bottom: 0;
  z-index: 2;
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  padding-top: 8px;
  padding-bottom: 4px;
  background: var(--bg-panel);
  border-top: 1px solid var(--border-subtle);
}

.submit-btn {
  flex: 1 1 140px;
  padding: 9px 12px;
}

.submit-sticky-cancel {
  flex: 0 0 auto;
  padding: 9px 12px;
}

.task-queue-section {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.task-queue {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: calc(100vh - 250px);
  min-height: min(480px, calc(100vh - 250px));
  overflow-y: auto;
}

.task-row {
  text-align: left;
  border: 1px solid var(--border-subtle);
  background: var(--bg-panel);
  color: var(--text-primary);
  border-radius: 7px;
  padding: 8px 10px;
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.task-row-active {
  border-color: var(--accent-sky);
  background: var(--accent-soft);
}

.task-row-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 6px;
}

.task-id {
  font-size: 11px;
  color: var(--accent-text);
}

.task-inst {
  font-size: 12px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.task-meta {
  display: flex;
  justify-content: space-between;
  gap: 6px;
  font-size: 11px;
  color: var(--text-muted);
}

.task-row-ops {
  display: flex;
  justify-content: flex-end;
  margin-top: 2px;
}

.task-search-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  align-items: center;
}

.task-search-q {
  flex: 1 1 130px;
  min-width: 110px;
}

.task-search-sel {
  flex: 0 1 95px;
}

.task-search-ord {
  flex: 0 0 70px;
}

.qr-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 6px;
}

.qr-toggle-btn {
  flex-shrink: 0;
}
</style>
