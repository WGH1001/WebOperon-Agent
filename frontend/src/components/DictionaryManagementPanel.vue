<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { useAuthStore } from '../stores/auth';
import type { DictionaryType, TenantDictionaryItem } from '../types/api';
import { formatDictionaryTypeLabel } from '../utils/formatters';

const auth = useAuthStore();

const DICT_TABS: DictionaryType[] = ['task_category', 'department', 'position'];
const activeType = ref<DictionaryType>('task_category');
const items = ref<TenantDictionaryItem[]>([]);
const loading = ref(false);
const saving = ref(false);
const errorMsg = ref('');
const successMsg = ref('');

const createForm = reactive({
  code: '',
  label: '',
  sort_order: 10,
});

const editingId = ref<string | null>(null);
const editForm = reactive({
  label: '',
  sort_order: 0,
});

const filteredItems = computed(() => items.value.filter((it) => it.dict_type === activeType.value));

async function loadDictionaries(): Promise<void> {
  loading.value = true;
  errorMsg.value = '';
  try {
    items.value = await auth.client.listTenantDictionaries(undefined, true);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '加载数据字典失败';
  } finally {
    loading.value = false;
  }
}

onMounted(() => {
  void loadDictionaries();
});

async function handleCreate(): Promise<void> {
  saving.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    await auth.client.createTenantDictionary({
      dict_type: activeType.value,
      code: createForm.code.trim(),
      label: createForm.label.trim(),
      sort_order: Number(createForm.sort_order) || 0,
      enabled: true,
    });
    createForm.code = '';
    createForm.label = '';
    createForm.sort_order = 10;
    successMsg.value = '字典项已创建';
    await loadDictionaries();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '新增字典项失败';
  } finally {
    saving.value = false;
  }
}

function startEdit(it: TenantDictionaryItem): void {
  editingId.value = it.dict_id;
  editForm.label = it.label;
  editForm.sort_order = it.sort_order;
}

async function saveEdit(it: TenantDictionaryItem): Promise<void> {
  saving.value = true;
  errorMsg.value = '';
  successMsg.value = '';
  try {
    await auth.client.updateTenantDictionary(it.dict_id, {
      label: editForm.label.trim(),
      sort_order: Number(editForm.sort_order) || 0,
    });
    editingId.value = null;
    successMsg.value = '字典项已更新';
    await loadDictionaries();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '更新字典项失败';
  } finally {
    saving.value = false;
  }
}

async function handleToggle(it: TenantDictionaryItem): Promise<void> {
  errorMsg.value = '';
  successMsg.value = '';
  try {
    await auth.client.toggleTenantDictionary(it.dict_id);
    successMsg.value = `字典项 ${it.code} 已${it.enabled ? '停用' : '启用'}`;
    await loadDictionaries();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : '切换启停状态失败';
  }
}
</script>

<template>
  <section class="panel-card dict-panel" data-testid="dictionary-management-panel">
    <div class="dict-head">
      <div>
        <h2 class="panel-title">数据字典管理</h2>
        <p class="field-hint">维护当前租户的「任务分类」「所属部门」「岗位职位」标准编码，供账号管理与任务下发联动使用。</p>
      </div>
      <div class="dict-tabs">
        <button
          v-for="t in DICT_TABS"
          :key="t"
          type="button"
          class="btn btn-sm"
          :class="{ 'btn-primary': activeType === t }"
          :data-testid="`dict-type-tab-${t}`"
          @click="activeType = t"
        >
          {{ formatDictionaryTypeLabel(t) }}
        </button>
      </div>
    </div>

    <div v-if="errorMsg" class="state-error" data-testid="dict-error">{{ errorMsg }}</div>
    <div v-if="successMsg" class="state-ok" data-testid="dict-success">{{ successMsg }}</div>

    <form class="sub-panel dict-create-row" @submit.prevent="handleCreate">
      <div class="field-item">
        <label class="field-label" for="dict-code-in">编码（字母/数字/_/-）</label>
        <input
          id="dict-code-in"
          v-model="createForm.code"
          type="text"
          maxlength="32"
          class="input-control mono"
          placeholder="如: finance_reimburse"
          data-testid="dict-create-code"
          required
        />
      </div>
      <div class="field-item">
        <label class="field-label" for="dict-label-in">显示名称</label>
        <input
          id="dict-label-in"
          v-model="createForm.label"
          type="text"
          maxlength="64"
          class="input-control"
          placeholder="如: 费用报销"
          data-testid="dict-create-label"
          required
        />
      </div>
      <div class="field-item sort-col">
        <label class="field-label" for="dict-sort-in">排序权重</label>
        <input
          id="dict-sort-in"
          v-model.number="createForm.sort_order"
          type="number"
          class="input-control mono"
          data-testid="dict-create-sort"
        />
      </div>
      <div class="submit-col">
        <button
          type="submit"
          class="btn btn-primary btn-sm"
          :disabled="saving || !createForm.code.trim() || !createForm.label.trim()"
          data-testid="dict-create-submit"
        >
          新增{{ formatDictionaryTypeLabel(activeType) }}
        </button>
      </div>
    </form>

    <div v-if="loading && filteredItems.length === 0" class="state-box">正在加载数据字典...</div>
    <div v-else-if="filteredItems.length === 0" class="state-box" data-testid="dict-empty">
      当前「{{ formatDictionaryTypeLabel(activeType) }}」暂无字典项，可在上方新增。
    </div>

    <div v-else class="table-scroll">
      <table class="data-table">
        <thead>
          <tr>
            <th>编码</th>
            <th>名称</th>
            <th>排序</th>
            <th>状态</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="it in filteredItems" :key="it.dict_id" :data-testid="`dict-row-${it.code}`">
            <td class="mono">{{ it.code }}</td>
            <td>
              <input
                v-if="editingId === it.dict_id"
                v-model="editForm.label"
                type="text"
                maxlength="64"
                class="input-control"
              />
              <span v-else>{{ it.label }}</span>
            </td>
            <td class="mono">
              <input
                v-if="editingId === it.dict_id"
                v-model.number="editForm.sort_order"
                type="number"
                class="input-control mono sort-input"
              />
              <span v-else>{{ it.sort_order }}</span>
            </td>
            <td>
              <span class="badge" :class="it.enabled ? 'badge-ok' : 'badge-warn'">
                {{ it.enabled ? '已启用' : '已停用' }}
              </span>
            </td>
            <td class="action-cell">
              <template v-if="editingId === it.dict_id">
                <button type="button" class="btn btn-sm btn-primary" @click="saveEdit(it)">保存</button>
                <button type="button" class="btn btn-sm" @click="editingId = null">取消</button>
              </template>
              <template v-else>
                <button type="button" class="btn btn-sm" @click="startEdit(it)">编辑</button>
                <button
                  type="button"
                  class="btn btn-sm"
                  :data-testid="`dict-toggle-${it.code}`"
                  @click="handleToggle(it)"
                >
                  {{ it.enabled ? '停用' : '启用' }}
                </button>
              </template>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>

<style scoped>
.dict-panel {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.dict-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
}

.dict-tabs {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
}

.dict-create-row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: flex-end;
}

.field-item {
  flex: 1 1 180px;
}

.sort-col {
  flex: 0 0 110px;
}

.submit-col {
  flex: 0 0 auto;
}

.sort-input {
  width: 80px;
}

.action-cell {
  display: flex;
  gap: 6px;
}

.state-ok {
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--ok-soft);
  border: 1px solid var(--ok-border);
  color: var(--ok-text);
  font-size: 12px;
}
</style>
