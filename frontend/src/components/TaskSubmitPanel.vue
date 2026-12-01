<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import type { TierMode } from '../types/api';

const ALLOWED_EXT = ['.xlsx', '.pdf', '.docx'];

const auth = useAuthStore();
const cockpit = useCockpitStore();

const instruction = ref('');
const selectedCredentialId = ref('');
const selectedProfileId = ref('builtin_range');
const selectedScriptId = ref('');
const scriptParamsText = ref('{}');
const startUrl = ref('');
const tier = ref<TierMode>('balanced');
const selectedFiles = ref<File[]>([]);
const attachmentConfirmed = ref(true);
const formError = ref('');
const submitting = ref(false);

const clarificationAnswers = reactive<Record<string, string>>({});
const freeClarifyText = ref('');

const tierOptions: Array<{ value: TierMode; label: string; desc: string }> = [
  { value: 'fast', label: 'fast · 极速经济', desc: '常规步 0 视觉，仅异常求助' },
  { value: 'balanced', label: 'balanced · 均衡双模（默认）', desc: 'AXTree 主导 + 按需局部 ROI' },
  { value: 'precision', label: 'precision · 高精度攻坚', desc: '高频全屏+ROI 联合视觉校准' },
];

watch(
  () => cockpit.credentialOptions,
  (opts) => {
    if (!selectedCredentialId.value && opts.length > 0) {
      selectedCredentialId.value = opts[0].credential_id;
      selectedProfileId.value = opts[0].allowlist_profile_id;
    }
  },
  { immediate: true },
);

watch(
  () => cockpit.allowlistProfiles,
  (profiles) => {
    if (!selectedProfileId.value && profiles.length > 0) {
      selectedProfileId.value = profiles[0].profile_id;
    }
  },
  { immediate: true },
);

watch(selectedCredentialId, (credId) => {
  const matched = cockpit.credentialOptions.find((c) => c.credential_id === credId);
  if (matched) {
    selectedProfileId.value = matched.allowlist_profile_id;
  }
});

watch(
  () => cockpit.rerunDraft,
  (draft) => {
    if (!draft) return;
    instruction.value = draft.instruction;
    selectedProfileId.value = draft.profile_id;
    selectedCredentialId.value = draft.credential_id;
    tier.value = draft.tier;
    selectedFiles.value = [];
    attachmentConfirmed.value = false;
  },
);

const enabledProfiles = computed(() =>
  cockpit.allowlistProfiles.filter((p) => p.enabled !== false),
);

watch(
  enabledProfiles,
  (profiles) => {
    if (profiles.length > 0 && !profiles.some((p) => p.profile_id === selectedProfileId.value)) {
      selectedProfileId.value = profiles[0].profile_id;
    }
  },
  { immediate: true },
);

watch(selectedProfileId, (profileId) => {
  if (
    profileId &&
    enabledProfiles.value.length > 0 &&
    !enabledProfiles.value.some((p) => p.profile_id === profileId)
  ) {
    selectedProfileId.value = enabledProfiles.value[0].profile_id;
  }
});

const matchedProfile = computed(() =>
  cockpit.allowlistProfiles.find((p) => p.profile_id === selectedProfileId.value),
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
    selectedProfileId.value = matched.profile_id;
  }
});

watch(selectedProfileId, (profId) => {
  if (!selectedScriptId.value) return;
  const current = (cockpit.scripts || []).find((s) => s.script_id === selectedScriptId.value);
  if (!current || (profId && current.profile_id !== profId)) {
    selectedScriptId.value = '';
  }
});

const canSubmitForm = computed(() => {
  if (!auth.canCreateTask || submitting.value) return false;
  if (!instruction.value.trim() || !selectedProfileId.value.trim()) return false;
  if (cockpit.rerunDraft?.requiresAttachmentReconfirm && !attachmentConfirmed.value) return false;
  return true;
});

function validateAndSetFiles(fileList: FileList | null): void {
  formError.value = '';
  if (!fileList) {
    selectedFiles.value = [];
    return;
  }
  const accepted: File[] = [];
  for (const file of Array.from(fileList)) {
    const lower = file.name.toLowerCase();
    const ok = ALLOWED_EXT.some((ext) => lower.endsWith(ext));
    if (!ok) {
      formError.value = `不支持的附件格式：${file.name}（仅允许 .xlsx / .pdf / .docx）`;
      return;
    }
    accepted.push(file);
  }
  selectedFiles.value = accepted;
  if (accepted.length > 0) {
    attachmentConfirmed.value = true;
  }
}

function onFileChange(evt: Event): void {
  const target = evt.target as HTMLInputElement;
  validateAndSetFiles(target.files);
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
        formError.value = '剧本参数必须为合法 JSON 对象（键值对）';
        return;
      }
      for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
        if (k.trim()) {
          parsedScriptParams[k.trim()] = v === null || v === undefined ? '' : String(v);
        }
      }
    } catch {
      formError.value = '剧本参数 JSON 解析失败，请检查引号与括号格式';
      return;
    }
  }
  submitting.value = true;
  try {
    await cockpit.createTaskAndFocus({
      instruction: instruction.value.trim(),
      profile_id: selectedProfileId.value,
      start_url: startUrl.value.trim(),
      credential_id: selectedCredentialId.value,
      tier: tier.value,
      files: selectedFiles.value,
      ...(selectedScriptId.value
        ? {
            script_id: selectedScriptId.value,
            script_params: parsedScriptParams,
          }
        : {}),
    });
    selectedFiles.value = [];
    attachmentConfirmed.value = true;
  } catch (err) {
    formError.value = err instanceof Error ? err.message : '下发任务失败';
  } finally {
    submitting.value = false;
  }
}

async function handleClarify(): Promise<void> {
  const task = cockpit.activeTask;
  if (!task || !auth.canCreateTask) return;
  formError.value = '';
  try {
    const questions = task.clarification_questions || [];
    if (questions.length > 0) {
      const payload: Record<string, string> = {};
      for (const q of questions) {
        payload[q] = (clarificationAnswers[q] || '').trim();
      }
      await cockpit.submitClarification(task.task_id, payload);
    } else {
      await cockpit.submitClarification(task.task_id, freeClarifyText.value.trim());
    }
  } catch (err) {
    formError.value = err instanceof Error ? err.message : '提交澄清失败';
  }
}

const isCancellable = computed(() => {
  const st = cockpit.activeTask?.status;
  return (
    st === 'PENDING' ||
    st === 'RUNNING' ||
    st === 'NEEDS_CLARIFICATION' ||
    st === 'WAITING_HUMAN_TAKEOVER' ||
    st === 'PENDING_HUMAN_APPROVAL'
  );
});

// W13.4：USER 只能操作本人发起的任务，ADMIN 可操作全租户任务（后端 owner 校验兜底）
// 归属信息缺省时对 USER 一律 fail-closed（不显示操作入口），避免前端放行无归属的历史任务
const canOperateActiveTask = computed(() => {
  const task = cockpit.activeTask;
  if (!task || !auth.canCreateTask) return false;
  if (auth.role === 'ADMIN') return true;
  const currentUserId = auth.user?.user_id ?? '';
  return Boolean(task.initiator_id && currentUserId && task.initiator_id === currentUserId);
});

const queueTitle = computed(() =>
  cockpit.effectiveTaskScope === 'all' ? '本租户全部任务' : '我的任务',
);

function switchScope(next: 'own' | 'all'): void {
  void cockpit.setTaskScope(next);
}
</script>

<template>
  <aside class="panel-card left-pane" data-testid="screen-task-submit">
    <div class="section-head">
      <h2 class="section-title">画面一 · 任务下发与澄清</h2>
      <span class="badge badge-sky">左栏控制台</span>
    </div>

    <div v-if="!auth.canCreateTask" class="sub-panel readonly-notice" data-testid="create-task-role-guard">
      当前角色仅可查看（{{ auth.role }}）：无权下发或取消任务，仅可观测任务队列与实时画面。
    </div>

    <form v-else class="submit-form" @submit.prevent="handleCreateTask">
      <div v-if="cockpit.rerunDraft?.requiresAttachmentReconfirm" class="rerun-alert" data-testid="rerun-attachment-alert">
        <div>
          <strong>已回填重跑参数（来源 {{ cockpit.rerunDraft.sourceTaskId }}）：</strong>
          服务器不复用历史磁盘附件，请重新选择或确认本次无需附件后再下发。
        </div>
        <label class="confirm-check">
          <input v-model="attachmentConfirmed" type="checkbox" data-testid="rerun-confirm-checkbox" />
          <span>我已确认新任务所需附件状态</span>
        </label>
      </div>

      <div>
        <label class="field-label" for="cred-select">目标系统托管凭证（只读摘要，零明文）</label>
        <select
          id="cred-select"
          v-model="selectedCredentialId"
          class="select-control"
          data-testid="credential-select"
        >
          <option value="">（不绑定 Vault 凭证）</option>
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
        <label class="field-label" for="profile-select">域名白名单模板</label>
        <select
          id="profile-select"
          v-model="selectedProfileId"
          class="select-control"
          data-testid="profile-select"
        >
          <option
            v-for="prof in enabledProfiles"
            :key="prof.profile_id"
            :value="prof.profile_id"
          >
            {{ prof.profile_id }} · {{ prof.name }}{{ prof.source === 'tenant' ? '（租户）' : '（内置）' }}
          </option>
        </select>
        <div v-if="matchedProfile" class="profile-meta mono">
          轨道: {{ matchedProfile.track }} | 授权: {{ matchedProfile.authorization_id }}
        </div>
      </div>

      <div>
        <label class="field-label" for="script-select">已发布确定性剧本（可选，0-Token 混合回放）</label>
        <select
          id="script-select"
          v-model="selectedScriptId"
          class="select-control"
          data-testid="script-select"
        >
          <option value="">（自由规划执行 · LLM-First）</option>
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
          剧本运行参数 JSON（script_params）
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
        <label class="field-label" for="start-url-input">起始 URL（留空使用模板默认入口）</label>
        <input
          id="start-url-input"
          v-model="startUrl"
          type="url"
          class="input-control mono"
          placeholder="http://127.0.0.1:18900/"
          data-testid="start-url-input"
        />
      </div>

      <div>
        <label class="field-label" for="instruction-input">自然语言任务指令</label>
        <textarea
          id="instruction-input"
          v-model="instruction"
          rows="3"
          class="textarea-control"
          placeholder="例如：登录测试靶场，上传附件明细并提交专项费用申报"
          data-testid="instruction-input"
        />
      </div>

      <div>
        <span class="field-label">降级预算档位（TierMode）</span>
        <div class="tier-list">
          <label
            v-for="opt in tierOptions"
            :key="opt.value"
            class="tier-option"
            :class="{ 'tier-selected': tier === opt.value }"
          >
            <input
              v-model="tier"
              type="radio"
              name="tier-mode"
              :value="opt.value"
              :data-testid="`tier-radio-${opt.value}`"
            />
            <div>
              <div class="tier-name mono">{{ opt.label }}</div>
              <div class="tier-desc">{{ opt.desc }}</div>
            </div>
          </label>
        </div>
      </div>

      <div>
        <label class="field-label" for="attachment-input">
          业务附件（仅限 .xlsx / .pdf / .docx）
        </label>
        <input
          id="attachment-input"
          type="file"
          multiple
          accept=".xlsx,.pdf,.docx"
          class="input-control"
          data-testid="attachment-input"
          @change="onFileChange"
        />
        <div v-if="selectedFiles.length > 0" class="file-list mono">
          已选 {{ selectedFiles.length }} 份：{{ selectedFiles.map((f) => f.name).join(', ') }}
        </div>
      </div>

      <div v-if="formError" class="error-box" data-testid="submit-form-error">{{ formError }}</div>

      <button
        type="submit"
        class="btn btn-primary submit-btn"
        :disabled="!canSubmitForm"
        data-testid="submit-task-btn"
      >
        {{ submitting ? '任务调度启动中...' : '下发执行任务' }}
      </button>
    </form>

    <!-- 缺参挂起原地澄清 -->
    <section
      v-if="cockpit.activeTask?.status === 'NEEDS_CLARIFICATION' && canOperateActiveTask"
      class="sub-panel clarify-box"
      data-testid="clarification-panel"
    >
      <div class="clarify-title">任务挂起待澄清（NEEDS_CLARIFICATION）</div>
      <div v-for="q in cockpit.activeTask.clarification_questions" :key="q" class="clarify-item">
        <label class="field-label">{{ q }}</label>
        <input
          v-model="clarificationAnswers[q]"
          type="text"
          class="input-control"
          :data-testid="`clarify-input-${q}`"
          placeholder="请输入补充参数值"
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
      <button
        type="button"
        class="btn btn-success"
        data-testid="clarify-submit-btn"
        @click="handleClarify"
      >
        提交澄清继续执行
      </button>
    </section>

    <!-- 当前任务快捷运维动作 -->
    <div v-if="cockpit.activeTask && auth.canCreateTask && !canOperateActiveTask" class="sub-panel readonly-notice" data-testid="task-owner-guard">
      当前任务由其他用户发起，仅可查看。
    </div>
    <div v-if="cockpit.activeTask && canOperateActiveTask" class="task-ops">
      <button
        v-if="isCancellable"
        type="button"
        class="btn btn-danger"
        data-testid="cancel-task-btn"
        @click="cockpit.cancelActiveTask(cockpit.activeTask.task_id)"
      >
        取消当前任务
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

    <!-- 同租户任务列表 -->
    <section class="task-queue">
      <div class="queue-head">
        <div class="field-label">{{ queueTitle }}（{{ cockpit.tasks.length }}）</div>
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
      <div v-if="cockpit.tasks.length === 0" class="empty-tip">暂无任务记录</div>
      <button
        v-for="item in cockpit.tasks"
        :key="item.task_id"
        type="button"
        class="task-row"
        :class="{ 'task-row-active': cockpit.activeTaskId === item.task_id }"
        :data-testid="`task-item-${item.task_id}`"
        @click="cockpit.selectTask(item.task_id)"
      >
        <div class="task-row-top">
          <span class="mono task-id">{{ item.task_id }}</span>
          <span class="badge badge-sky">{{ item.status }}</span>
        </div>
        <div class="task-inst">{{ item.instruction }}</div>
        <div class="task-meta mono">
          {{ item.tier }} | 步数 {{ item.steps_used }} | ¥{{ item.total_cost_rmb }}
        </div>
      </button>
    </section>
  </aside>
</template>

<style scoped>
.queue-head {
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

.left-pane {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.section-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.section-title {
  margin: 0;
  font-size: 14px;
}

.submit-form {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.profile-meta,
.file-list {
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
  padding: 7px 9px;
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

.submit-btn {
  width: 100%;
  padding: 9px 12px;
}

.task-queue {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 280px;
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
  color: var(--accent-sky);
}

.task-inst {
  font-size: 12px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.task-meta {
  font-size: 11px;
  color: var(--text-muted);
}
</style>
