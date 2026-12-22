import { mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import ExecutionTimeline from '../src/components/ExecutionTimeline.vue';
import LiveCanvasPanel from '../src/components/LiveCanvasPanel.vue';
import TaskSubmitPanel from '../src/components/TaskSubmitPanel.vue';
import { useAuthStore } from '../src/stores/auth';
import { useCockpitStore } from '../src/stores/cockpit';
import { formatFileSize, formatSSEEventKind } from '../src/utils/formatters';

function setupAuthAndCockpit() {
  const pinia = createPinia();
  setActivePinia(pinia);
  const auth = useAuthStore();
  auth.token = 'tok-w34';
  auth.user = {
    user_id: 'u_op1',
    tenant_id: 'tenant_a',
    username: 'op1',
    role: 'USER',
    active: true,
    created_at_iso: '2026-12-22T00:00:00+00:00',
  };
  const cockpit = useCockpitStore();
  cockpit.allowlistProfiles = [
    {
      profile_id: 'builtin_range',
      name: '内置测试系统',
      description: 'desc',
      host_rules: [{ host: '127.0.0.1', ports: [9000] }],
      default_start_url: 'http://127.0.0.1:9000/portal',
      enabled: true,
      source: 'builtin',
    },
  ];
  return { pinia, auth, cockpit };
}

describe('W34 download subdir, unlimited budget & downloaded files panel', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('TaskSubmitPanel submits download_subdir and unlimited_budget from advanced options', async () => {
    const { pinia, cockpit } = setupAuthAndCockpit();
    const createSpy = vi.spyOn(cockpit, 'createTaskAndFocus').mockResolvedValue(undefined as never);

    const wrapper = mount(TaskSubmitPanel, { global: { plugins: [pinia] } });
    await wrapper.find('[data-testid="instruction-input"]').setValue('导出本月销售周报');
    await wrapper.find('[data-testid="download-subdir-input"]').setValue('eeka_weekly/2026-12');
    await wrapper.find('[data-testid="unlimited-budget-checkbox"]').setValue(true);
    await wrapper.find('form').trigger('submit.prevent');

    expect(createSpy).toHaveBeenCalledTimes(1);
    const payload = createSpy.mock.calls[0][0] as unknown as Record<string, unknown>;
    expect(payload.download_subdir).toBe('eeka_weekly/2026-12');
    expect(payload.unlimited_budget).toBe(true);
    wrapper.unmount();
  });

  it('LiveCanvasPanel renders downloaded files panel and triggers single/ZIP downloads', async () => {
    const { pinia, auth, cockpit } = setupAuthAndCockpit();
    cockpit.activeTaskId = 'task_dl_ui';
    cockpit.activeTask = {
      task_id: 'task_dl_ui',
      tenant_id: 'tenant_a',
      initiator_id: 'u_op1',
      initiator_role: 'USER',
      profile_id: 'builtin_range',
      credential_id: null,
      tier: 'balanced',
      instruction: '导出报表',
      status: 'COMPLETED',
      circuit_break_reason: 'NONE',
      steps_used: 3,
      vision_calls_used: 0,
      total_cost_rmb: '0.0100',
      receipt_summary: {
        download_dir: 'downloads/tenant_a/eeka_weekly/2026-12',
        downloaded_files: [
          {
            file_id: 'dl_a1',
            filename: '销售周报.xlsx',
            rel_path: 'tenant_a/eeka_weekly/2026-12/销售周报.xlsx',
            size_bytes: 2048,
            sha256: 'abc123',
          },
        ],
        summary: '导出完成',
      },
      error_message: '',
      security_reason: '',
      pending_approval_id: null,
      clarification_questions: [],
      created_at_iso: '2026-12-22T01:00:00+00:00',
      updated_at_iso: '2026-12-22T01:01:00+00:00',
    };

    const singleSpy = vi
      .spyOn(auth.client, 'fetchTaskDownloadBlob')
      .mockResolvedValue(new Blob(['excel'], { type: 'application/octet-stream' }));
    const zipSpy = vi
      .spyOn(auth.client, 'fetchTaskDownloadsZipBlob')
      .mockResolvedValue(new Blob(['zip'], { type: 'application/zip' }));

    const origCreateObjectURL = URL.createObjectURL;
    const origRevokeObjectURL = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn(() => 'blob:mock-url');
    URL.revokeObjectURL = vi.fn();

    try {
      const wrapper = mount(LiveCanvasPanel, { global: { plugins: [pinia] } });
      expect(wrapper.find('[data-testid="task-downloads-panel"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="task-download-dir"]').text()).toContain(
        'downloads/tenant_a/eeka_weekly/2026-12',
      );
      expect(wrapper.find('[data-testid="downloaded-file-row-dl_a1"]').text()).toContain('销售周报.xlsx');
      expect(wrapper.find('[data-testid="downloaded-file-row-dl_a1"]').text()).toContain('2.0 KB');
      // Generic receipt panel should not duplicate raw downloaded_files JSON
      expect(wrapper.find('[data-testid="task-receipt-panel"]').text()).not.toContain('dl_a1');

      await wrapper.find('[data-testid="download-file-btn-dl_a1"]').trigger('click');
      expect(singleSpy).toHaveBeenCalledWith('task_dl_ui', 'dl_a1');

      await wrapper.find('[data-testid="download-all-zip-btn"]').trigger('click');
      expect(zipSpy).toHaveBeenCalledWith('task_dl_ui');
      wrapper.unmount();
    } finally {
      URL.createObjectURL = origCreateObjectURL;
      URL.revokeObjectURL = origRevokeObjectURL;
    }
  });

  it('ExecutionTimeline and formatters display file_downloaded in Chinese', () => {
    const { pinia, cockpit } = setupAuthAndCockpit();
    expect(formatSSEEventKind('file_downloaded')).toBe('文件已下载');
    expect(formatFileSize(1536)).toBe('1.5 KB');
    cockpit.sseEvents = [
      {
        event_id: 9,
        event: 'file_downloaded',
        task_id: 'task_dl_ui',
        timestamp_iso: '2026-12-22T01:02:00+00:00',
        payload: {
          file_id: 'dl_9',
          filename: '周报汇总.xlsx',
          size_bytes: 4096,
        },
      },
    ];
    const wrapper = mount(ExecutionTimeline, { global: { plugins: [pinia] } });
    expect(wrapper.text()).toContain('已成功捕获并保存下载文件 周报汇总.xlsx（4.0 KB）');
    wrapper.unmount();
  });
});
