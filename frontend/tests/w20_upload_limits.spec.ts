import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as batchModelsApi from '../src/api/batch_and_models';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import BatchView from '../src/views/BatchView.vue';

const LIMIT_200MB = 200 * 1024 * 1024;

function makeSizedFile(name: string, size: number, type = 'application/octet-stream'): File {
  const f = new File(['x'], name, { type, lastModified: 1700000000000 });
  Object.defineProperty(f, 'size', { value: size, configurable: true });
  return f;
}

function attachFilesToInput(inputEl: HTMLInputElement, files: File[]): void {
  Object.defineProperty(inputEl, 'files', {
    value: files,
    configurable: true,
  });
  inputEl.dispatchEvent(new Event('change'));
}

function seedUser(role: 'USER' | 'ADMIN' = 'USER'): void {
  const auth = useAuthStore();
  auth.token = 'jwt_w20_user';
  auth.user = {
    user_id: 'u_w20',
    username: 'op1',
    tenant_id: 'tenant_a',
    role,
    display_name: 'op1',
    active: true,
  };
}

describe('W20 · 200MB single-file upload boundary & hints', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    setActivePinia(createPinia());
    vi.restoreAllMocks();
  });

  it('TaskSubmitPanel displays 单文件 ≤200MB on create & clarify inputs and enforces exact 200MB cap', async () => {
    seedUser('USER');
    const cockpit = useCockpitStore();
    cockpit.tasks = [
      {
        task_id: 'task_w20_clarify',
        tenant_id: 'tenant_a',
        initiator_id: 'u_w20',
        initiator_role: 'USER',
        instruction: '需补充大文件',
        profile_id: 'builtin_range',
        tier: 'balanced',
        start_url: 'http://127.0.0.1:18900/login',
        status: 'NEEDS_CLARIFICATION',
        clarification_questions: ['请提供附件'],
        total_steps: 1,
        vision_calls: 0,
        total_cost_rmb: '0.0000',
        created_at_iso: '2026-12-02T00:00:00+00:00',
        updated_at_iso: '2026-12-02T00:00:00+00:00',
      },
    ];
    cockpit.activeTask = cockpit.tasks[0];
    cockpit.activeTaskId = 'task_w20_clarify';

    const wrap = mount(TaskSubmitPanel);
    await flushPromises();

    expect(wrap.text()).toContain('单文件 ≤200MB');
    const createLabels = wrap.findAll('label[for="attachment-input"], label[for="clarify-attachment-input"]');
    expect(createLabels.length).toBe(2);
    for (const lbl of createLabels) {
      expect(lbl.text()).toContain('单文件 ≤200MB');
    }

    const createInput = wrap.find('[data-testid="attachment-input"]').element as HTMLInputElement;
    attachFilesToInput(createInput, [makeSizedFile('ok_200mb.pdf', LIMIT_200MB)]);
    await flushPromises();
    expect(wrap.find('[data-testid="selected-file-chip-0"]').text()).toContain('ok_200mb.pdf');

    attachFilesToInput(createInput, [makeSizedFile('too_large.pdf', LIMIT_200MB + 1)]);
    await flushPromises();
    expect(wrap.find('[data-testid="submit-form-error"]').text()).toContain('超过单文件上限 200MB');

    const clarifyInput = wrap.find('[data-testid="clarify-attachment-input"]').element as HTMLInputElement;
    attachFilesToInput(clarifyInput, [makeSizedFile('clarify_ok.docx', LIMIT_200MB)]);
    await flushPromises();
    expect(wrap.find('[data-testid="clarify-file-chip-0"]').text()).toContain('clarify_ok.docx');

    attachFilesToInput(clarifyInput, [makeSizedFile('clarify_bad.docx', LIMIT_200MB + 1)]);
    await flushPromises();
    expect(wrap.find('[data-testid="clarify-form-error"]').text()).toContain('超过单文件上限 200MB');
    wrap.unmount();
  });

  it('BatchView displays 单文件 ≤200MB and rejects CSV/XLSX over 200MB client-side', async () => {
    seedUser('USER');
    await router.push('/batch');
    vi.spyOn(batchModelsApi, 'fetchBatchProfiles').mockResolvedValue([
      {
        profile_id: 'builtin_range',
        name: '内置测试站点',
        track: 'automated_range',
        enabled: true,
        authorization_id: 'AUTH-1',
        valid_until: '2099-01-01T00:00:00Z',
        path_prefixes: ['/'],
      },
    ]);
    vi.spyOn(batchModelsApi, 'fetchBatchCredentials').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatchScripts').mockResolvedValue([]);
    vi.spyOn(batchModelsApi, 'fetchBatches').mockResolvedValue({ total: 0, items: [] });
    vi.spyOn(batchModelsApi, 'fetchPendingApprovalsForBatch').mockResolvedValue([]);

    const wrap = mount(BatchView, { global: { plugins: [router] } });
    await flushPromises();

    expect(wrap.find('label[for="batch-file"]').text()).toContain('单文件 ≤200MB');

    const fileInput = wrap.find('[data-testid="batch-file-input"]').element as HTMLInputElement;
    attachFilesToInput(fileInput, [makeSizedFile('batch_over.xlsx', LIMIT_200MB + 1)]);
    await flushPromises();
    expect(wrap.text()).toContain('超过单文件上限 200MB');

    attachFilesToInput(fileInput, [makeSizedFile('batch_exact_200.xlsx', LIMIT_200MB)]);
    await flushPromises();
    expect(wrap.text()).not.toContain('超过单文件上限 200MB');
    wrap.unmount();
  });
});
