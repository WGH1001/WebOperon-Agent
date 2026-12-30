import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as analyticsApi from '../src/api/analytics';
import * as bulkApi from '../src/api/bulk_collect';
import AllowlistManagementPanel from '../src/components/AllowlistManagementPanel.vue';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import BulkCollectView from '../src/views/BulkCollectView.vue';
import LoginView from '../src/views/LoginView.vue';
import type {
  AllowlistProfile,
  BulkCollectBackfillAllStatus,
  BulkCollectCatalog,
  BulkCollectJob,
  BulkCollectSchedule,
} from '../src/types/api';

vi.mock('../src/api/bulk_collect', () => ({
  fetchBulkCollectCatalog: vi.fn(),
  fetchBulkCollectCredentialOptions: vi.fn(),
  fetchBulkCollectJobs: vi.fn(),
  createBulkCollectJob: vi.fn(),
  fetchBulkCollectJob: vi.fn(),
  cancelBulkCollectJob: vi.fn(),
  retryBulkCollectJob: vi.fn(),
  deleteBulkCollectJob: vi.fn(),
  cleanupBulkCollectJobs: vi.fn(),
  startBulkCollectBackfillAll: vi.fn(),
  fetchBulkCollectBackfillAllStatus: vi.fn(),
  cancelBulkCollectBackfillAll: vi.fn(),
  downloadBulkCollectArchive: vi.fn(),
  downloadBulkCollectFile: vi.fn(),
  fetchBulkCollectManifest: vi.fn(),
  fetchBulkCollectSchedule: vi.fn(),
  updateBulkCollectSchedule: vi.fn(),
  runBulkCollectScheduleNow: vi.fn(),
}));

const BANNED_TERM_RE =
  /驾驶舱|剧本|红队|封板|内置靶场|靶场|确定性|自愈|轨迹蒸馏|蒸馏|凭证|白名单|审计链|人工放行|\bL3\b/;

function seedAuth(role: 'USER' | 'ADMIN' = 'USER') {
  const auth = useAuthStore();
  auth.token = 'jwt_w35_test';
  auth.user = {
    user_id: 'u_w35',
    tenant_id: 'tenant_a',
    username: role === 'ADMIN' ? 'admin1' : 'op1',
    role,
    active: true,
    created_at_iso: '2026-12-01T00:00:00Z',
  };
}

const CATALOG: BulkCollectCatalog = {
  target_month_default: '2026-12',
  area_code_default: 'QY1201',
  total: 25,
  systems: [
    { key: 'bi_finereport', label: 'BI 普通报表' },
    { key: 'bi_finebi', label: 'BI 仪表板' },
    { key: 'pos', label: 'POS 系统' },
    { key: 'ec', label: 'EC 报表' },
  ],
  reports: [
    {
      report_key: 'bi_4204_current',
      name: '4204-新老顾客消费行为分析-门店',
      system: 'bi_finereport',
      system_label: 'BI FineReport',
      period: 'current',
      area_policy: 'region',
      date_mode: 'range',
    },
  ],
};

const CRED_OPTIONS = [
  { credential_id: 'cred_bi', display_name: 'BI 帆软报表账号', allowlist_profile_id: 'eeka', status: 'active' as const },
  { credential_id: 'cred_pos', display_name: 'POS 收银账号', allowlist_profile_id: 'eeka', status: 'active' as const },
  { credential_id: 'cred_ec', display_name: 'EC 社群账号', allowlist_profile_id: 'eeka', status: 'active' as const },
];

function makeJob(overrides: Partial<BulkCollectJob> = {}): BulkCollectJob {
  return {
    job_id: 'bc_20261223_abc123',
    tenant_id: 'tenant_a',
    owner_user_id: 'u_w35',
    target_month: '2026-12',
    area_code: 'QY1201',
    subdir: '',
    download_dir: 'downloads/tenant_a/bc_20261223_abc123',
    status: 'partial_failed',
    created_at: '2026-12-23T05:00:00+00:00',
    started_at: '2026-12-23T05:00:01+00:00',
    finished_at: '2026-12-23T05:01:00+00:00',
    error: null,
    summary: { total: 20, success: 19, failed: 1, pending: 0 },
    reports: [
      {
        report_key: 'bi_4204_current',
        name: '4204-新老顾客消费行为分析-门店',
        system: 'bi_finereport',
        system_label: 'BI FineReport',
        period: 'current',
        area_code: 'QY1201',
        area_filter: 'QY1201',
        filename: 'bi_4204_current_2026-12_QY1201.xlsx',
        size_bytes: 32563,
        sha256: 'abc123',
        row_count: 91,
        status: 'success',
        attempts: 1,
        duration_ms: 1400,
        error: null,
        note: null,
        started_at: null,
        finished_at: null,
        target_month: '2026-12',
      },
      {
        report_key: 'ec_task_store_current',
        name: 'EC-邀约任务完成_店铺',
        system: 'ec',
        system_label: 'EC',
        period: 'current',
        area_code: 'ALL',
        area_filter: '',
        filename: null,
        size_bytes: 0,
        sha256: null,
        row_count: null,
        status: 'failed',
        attempts: 2,
        duration_ms: 5200,
        error: 'TimeoutError: 导出轮询超时',
        note: '日期过滤仅返回表头，已回退全量导出（manifest 标注）',
        started_at: null,
        finished_at: null,
        target_month: '2026-12',
      },
    ],
    total: 20,
    success_count: 19,
    failed_count: 1,
    archive_ready: true,
    manifest_url: '/api/v1/bulk-collect/jobs/bc_20261223_abc123/manifest',
    archive_url: '/api/v1/bulk-collect/jobs/bc_20261223_abc123/archive.zip',
    ...overrides,
  };
}

function makeSchedule(overrides: Partial<BulkCollectSchedule> = {}): BulkCollectSchedule {
  return {
    tenant_id: 'tenant_a',
    enabled: false,
    run_times: ['09:30', '16:30'],
    area_code: 'QY1201',
    credentials: { bi: '', pos: '', ec: '' },
    month_strategy: 'auto_t_minus_1',
    last_triggered_at: null,
    last_slot_key: null,
    last_status: null,
    last_job_id: null,
    last_message: null,
    next_run_at: null,
    updated_at: null,
    updated_by_user_id: null,
    scheduler_enabled: true,
    ...overrides,
  };
}

function makeBackfillStatus(
  overrides: Partial<BulkCollectBackfillAllStatus> = {},
): BulkCollectBackfillAllStatus {
  return {
    batch_id: null,
    tenant_id: 'tenant_a',
    owner_user_id: 'u_w35',
    running: false,
    cancel_requested: false,
    total: 0,
    completed_count: 0,
    failed_count: 0,
    cancelled_count: 0,
    pending_count: 0,
    current_month: null,
    current_job_id: null,
    started_at: null,
    finished_at: null,
    items: [],
    ...overrides,
  };
}

describe('W35 BulkCollectView 一键批量采集', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    setActivePinia(createPinia());
    seedAuth('USER');
    vi.mocked(bulkApi.fetchBulkCollectSchedule).mockResolvedValue(makeSchedule());
    vi.mocked(bulkApi.fetchBulkCollectBackfillAllStatus).mockResolvedValue(makeBackfillStatus());
  });

  async function mountView() {
    await router.push('/collect');
    await router.isReady();
    const wrapper = mount(BulkCollectView, {
      global: { plugins: [router], stubs: { TopNavShell: true } },
    });
    await flushPromises();
    return wrapper;
  }

  it('loads catalog & accounts, submits locked payload and renders progress + partial failure', async () => {
    vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
    vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);
    vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [] });
    const job = makeJob();
    vi.mocked(bulkApi.createBulkCollectJob).mockResolvedValue(job);

    const wrapper = await mountView();
    expect(bulkApi.fetchBulkCollectCatalog).toHaveBeenCalledTimes(1);
    expect((wrapper.find('[data-testid="bulk-month-input"]').element as HTMLInputElement).value).toBe('2026-12');
    expect((wrapper.find('[data-testid="bulk-area-input"]').element as HTMLInputElement).value).toBe('QY1201');
    // 三个系统账号自动识别
    expect((wrapper.find('[data-testid="bulk-cred-bi"]').element as HTMLSelectElement).value).toBe('cred_bi');
    expect((wrapper.find('[data-testid="bulk-cred-pos"]').element as HTMLSelectElement).value).toBe('cred_pos');
    expect((wrapper.find('[data-testid="bulk-cred-ec"]').element as HTMLSelectElement).value).toBe('cred_ec');

    await wrapper.find('[data-testid="bulk-subdir-input"]').setValue('eeka/2026-12');
    await wrapper.find('[data-testid="bulk-start-btn"]').trigger('click');
    await flushPromises();

    expect(bulkApi.createBulkCollectJob).toHaveBeenCalledTimes(1);
    expect(bulkApi.createBulkCollectJob).toHaveBeenCalledWith({
      target_month: '2026-12',
      area_code: 'QY1201',
      subdir: 'eeka/2026-12',
      credentials: { bi: 'cred_bi', pos: 'cred_pos', ec: 'cred_ec' },
    });

    expect(wrapper.find('[data-testid="bulk-progress-panel"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="bulk-job-status"]').text()).toContain('部分成功');
    expect(wrapper.find('[data-testid="bulk-progress-summary"]').text()).toContain('已完成 19 / 20');
    expect(wrapper.find('[data-testid="bulk-report-status-bi_4204_current"]').text()).toContain('已完成');
    expect(wrapper.find('[data-testid="bulk-report-status-ec_task_store_current"]').text()).toContain('失败');
    expect(wrapper.find('[data-testid="bulk-report-row-ec_task_store_current"]').text()).toContain(
      'TimeoutError: 导出轮询超时',
    );
    const zipBtn = wrapper.find('[data-testid="bulk-zip-btn"]');
    expect(zipBtn.attributes('disabled')).toBeUndefined();
    wrapper.unmount();
  });

  it('downloads ZIP archive and single successful file', async () => {
    vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
    vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);
    vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [] });
    vi.mocked(bulkApi.createBulkCollectJob).mockResolvedValue(makeJob());
    vi.mocked(bulkApi.downloadBulkCollectArchive).mockResolvedValue({
      blob: new Blob(['zip-bytes']),
      filename: 'bc_20261223_abc123_2026-12.zip',
    });
    vi.mocked(bulkApi.downloadBulkCollectFile).mockResolvedValue({
      blob: new Blob(['xlsx-bytes']),
      filename: 'bi_4204_current_2026-12_QY1201.xlsx',
    });
    const createObjectURL = vi.fn(() => 'blob:mock-url');
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', { value: createObjectURL, writable: true });
    Object.defineProperty(URL, 'revokeObjectURL', { value: revokeObjectURL, writable: true });
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const wrapper = await mountView();
    await wrapper.find('[data-testid="bulk-start-btn"]').trigger('click');
    await flushPromises();

    await wrapper.find('[data-testid="bulk-zip-btn"]').trigger('click');
    await flushPromises();
    expect(bulkApi.downloadBulkCollectArchive).toHaveBeenCalledWith(
      'bc_20261223_abc123',
      '零售经营数据采集_2026-12_QY1201_20261223_abc123.zip',
    );
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(clickSpy).toHaveBeenCalled();

    await wrapper.find('[data-testid="bulk-download-bi_4204_current"]').trigger('click');
    await flushPromises();
    expect(bulkApi.downloadBulkCollectFile).toHaveBeenCalledWith(
      'bc_20261223_abc123',
      'bi_4204_current',
      'bi_4204_current_2026-12_QY1201.xlsx',
    );
    wrapper.unmount();
  });

  it('prevents submission when required accounts are missing and shows API errors', async () => {
    vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
    vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue([
      { credential_id: 'cred_bi', display_name: 'BI 账号', allowlist_profile_id: 'eeka', status: 'active' },
    ]);
    vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [] });

    const wrapper = await mountView();
    const startBtn = wrapper.find('[data-testid="bulk-start-btn"]');
    expect(startBtn.attributes('disabled')).toBeDefined();
    await startBtn.trigger('click');
    expect(bulkApi.createBulkCollectJob).not.toHaveBeenCalled();

    vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);
    wrapper.unmount();
  });

  it('view copy has zero banned engineering terms', async () => {
    vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
    vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);
    vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [] });
    vi.mocked(bulkApi.createBulkCollectJob).mockResolvedValue(makeJob());

    const wrapper = await mountView();
    await wrapper.find('[data-testid="bulk-start-btn"]').trigger('click');
    await flushPromises();
    const text = wrapper.text();
    expect(text).not.toMatch(BANNED_TERM_RE);
    expect(text).toContain('一键批量采集本月数据');
    wrapper.unmount();
  });

  it('W35.3 supports collapsing/expanding details, cancelling running job, retrying failed/all, and deleting history records', async () => {
    vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
    vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);

    const runningJob = makeJob({
      job_id: 'bc_running_1',
      status: 'running',
      summary: { total: 20, success: 1, failed: 0, pending: 19 },
      archive_ready: true,
    });
    const cancelledJob = makeJob({
      job_id: 'bc_running_1',
      status: 'cancelled',
      summary: { total: 20, success: 1, failed: 0, pending: 0, cancelled: 19 },
      reports: [
        makeJob().reports[0],
        {
          ...makeJob().reports[1],
          status: 'cancelled',
          error: '已由用户中断',
        },
      ],
      archive_ready: true,
    });
    const retriedAllJob = makeJob({
      job_id: 'bc_retry_all_2',
      status: 'completed',
      summary: { total: 20, success: 20, failed: 0, pending: 0 },
      reports: [makeJob().reports[0]],
    });

    vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [runningJob] });
    vi.mocked(bulkApi.createBulkCollectJob).mockResolvedValue(runningJob);
    vi.mocked(bulkApi.cancelBulkCollectJob).mockResolvedValue(cancelledJob);
    vi.mocked(bulkApi.retryBulkCollectJob)
      .mockResolvedValueOnce(cancelledJob)
      .mockResolvedValueOnce(retriedAllJob);
    vi.mocked(bulkApi.deleteBulkCollectJob).mockResolvedValue({
      deleted: true,
      job_id: 'bc_running_1',
      files_deleted: true,
    });

    const wrapper = await mountView();
    // 历史列表中运行中的作业删除按钮禁用
    expect(wrapper.find('[data-testid="bulk-delete-job-bc_running_1"]').attributes('disabled')).toBeDefined();

    await wrapper.find('[data-testid="bulk-start-btn"]').trigger('click');
    await flushPromises();

    // 收起详情仅折叠下方 20 行明细表，保留进度条与操作按钮
    expect(wrapper.find('[data-testid="bulk-report-table"]').exists()).toBe(true);
    await wrapper.find('[data-testid="bulk-toggle-details-btn"]').trigger('click');
    expect(wrapper.find('[data-testid="bulk-report-table"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="bulk-progress-bar"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="bulk-cancel-btn"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="bulk-toggle-details-btn"]').text()).toBe('展开详情');
    await wrapper.find('[data-testid="bulk-toggle-details-btn"]').trigger('click');
    expect(wrapper.find('[data-testid="bulk-report-table"]').exists()).toBe(true);

    // 运行中显示中断按钮、不显示重采按钮
    expect(wrapper.find('[data-testid="bulk-cancel-btn"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="bulk-retry-failed-btn"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="bulk-retry-all-btn"]').exists()).toBe(false);

    // 点击中断采集
    vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [cancelledJob] });
    await wrapper.find('[data-testid="bulk-cancel-btn"]').trigger('click');
    await flushPromises();
    expect(bulkApi.cancelBulkCollectJob).toHaveBeenCalledWith('bc_running_1');
    expect(wrapper.find('[data-testid="bulk-job-status"]').text()).toBe('已中断');
    expect(wrapper.find('[data-testid="bulk-report-status-ec_task_store_current"]').text()).toBe('已中断');
    expect(wrapper.find('[data-testid="bulk-progress-summary"]').text()).toContain('已中断 19');

    // 终态且有中断/失败项时同时显示「仅重试失败项」与「重新全量采集」
    expect(wrapper.find('[data-testid="bulk-retry-failed-btn"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="bulk-retry-all-btn"]').exists()).toBe(true);
    await wrapper.find('[data-testid="bulk-retry-failed-btn"]').trigger('click');
    await flushPromises();
    expect(bulkApi.retryBulkCollectJob).toHaveBeenCalledWith('bc_running_1', 'failed_only');

    await wrapper.find('[data-testid="bulk-retry-all-btn"]').trigger('click');
    await flushPromises();
    expect(bulkApi.retryBulkCollectJob).toHaveBeenCalledWith('bc_running_1', 'all');
    expect(wrapper.find('[data-testid="bulk-job-status"]').text()).toBe('全部完成');
    expect(wrapper.find('[data-testid="bulk-retry-failed-btn"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="bulk-retry-all-btn"]').exists()).toBe(true);

    // 删除历史记录（带二次确认与可选清理磁盘文件）
    const delBtn = wrapper.find('[data-testid="bulk-delete-job-bc_running_1"]');
    expect(delBtn.attributes('disabled')).toBeUndefined();
    await delBtn.trigger('click');
    expect(wrapper.find('[data-testid="bulk-delete-confirm-box"]').exists()).toBe(true);
    expect(wrapper.text()).not.toMatch(BANNED_TERM_RE);
    await wrapper.find('[data-testid="bulk-delete-files-checkbox"]').setValue(true);
    await wrapper.find('[data-testid="bulk-delete-confirm-btn"]').trigger('click');
    await flushPromises();
    expect(bulkApi.deleteBulkCollectJob).toHaveBeenCalledWith('bc_running_1', true);
    expect(wrapper.find('[data-testid="bulk-delete-job-bc_running_1"]').exists()).toBe(false);
    wrapper.unmount();
  });

  it('W35.3 AllowlistManagementPanel shows checking state, echoes rule/url/time, clears stale result, and analytics parses 422 array detail', async () => {
    seedAuth('ADMIN');
    const profile: AllowlistProfile = {
      profile_id: 'site_eeka_all',
      name: 'EEKA 业务站点',
      track: 'live_demo',
      enabled: true,
      authorization_id: 'AUTH-EEKA',
      valid_until: '2099-01-01T00:00:00Z',
      path_prefixes: ['/'],
      source: 'tenant',
      editable: true,
      tenant_id: 'tenant_a',
      allowed_hosts: [{ pattern: 'fbi.eeka.com', ports: [], allow_any_port: true, schemes: ['https'] }],
      auth_redirect_hosts: [],
    };
    vi.spyOn(analyticsApi, 'fetchAllowlistProfiles').mockResolvedValue([profile]);
    let resolveCheck!: (v: analyticsApi.AllowlistCheckResult) => void;
    const pendingCheck = new Promise<analyticsApi.AllowlistCheckResult>((resolve) => {
      resolveCheck = resolve;
    });
    vi.spyOn(analyticsApi, 'checkAllowlistUrl').mockReturnValue(pendingCheck);

    const panel = mount(AllowlistManagementPanel);
    await flushPromises();
    await panel.find('[data-testid="allowlist-test-url-input"]').setValue('https://fbi.eeka.com:47797/webroot/decision');
    await panel.find('[data-testid="allowlist-test-btn"]').trigger('click');

    // 请求中显示「检测中...」且禁用按钮
    const btn = panel.find('[data-testid="allowlist-test-btn"]');
    expect(btn.text()).toBe('检测中...');
    expect(btn.attributes('disabled')).toBeDefined();

    resolveCheck({
      allowed: true,
      profile_id: 'site_eeka_all',
      matched_scope: 'primary',
      reason: 'matched',
    });
    await flushPromises();
    const resBox = panel.find('[data-testid="allowlist-test-result"]');
    expect(resBox.exists()).toBe(true);
    expect(resBox.text()).toContain('site_eeka_all');
    expect(resBox.text()).toContain('https://fbi.eeka.com:47797/webroot/decision');
    expect(resBox.text()).toMatch(/\d{2}:\d{2}:\d{2}/);
    expect(panel.text()).not.toMatch(BANNED_TERM_RE);

    // 修改输入自动清空旧结果
    await panel.find('[data-testid="allowlist-test-url-input"]').setValue('https://other.example.com/');
    await flushPromises();
    expect(panel.find('[data-testid="allowlist-test-result"]').exists()).toBe(false);
    panel.unmount();
    vi.restoreAllMocks();

    // analytics.ts 解析 FastAPI 422 数组 detail 为可读字段提示
    const origFetch = globalThis.fetch;
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          detail: [
            { loc: ['body', 'profile_id'], msg: 'String should match pattern', type: 'string_pattern_mismatch' },
            { loc: ['body', 'valid_days'], msg: 'Input should be <= 365', type: 'less_than_equal' },
          ],
        }),
        { status: 422, headers: { 'Content-Type': 'application/json' } },
      ),
    ) as unknown as typeof fetch;
    try {
      await expect(analyticsApi.fetchAllowlistProfiles()).rejects.toThrow(
        'profile_id: String should match pattern；valid_days: Input should be <= 365',
      );
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('W35.4 auto-restores running job progress & polling on mount, and shows latest terminal job when idle', async () => {
    vi.useFakeTimers();
    try {
      vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
      vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);

      const runningJob = makeJob({
        job_id: 'bc_inflight_99',
        status: 'running',
        summary: { total: 20, success: 5, failed: 0, pending: 15 },
      });
      const doneJob = makeJob({
        job_id: 'bc_inflight_99',
        status: 'completed',
        summary: { total: 20, success: 20, failed: 0, pending: 0 },
      });
      const olderJob = makeJob({
        job_id: 'bc_older_01',
        status: 'partial_failed',
        summary: { total: 20, success: 18, failed: 2, pending: 0 },
      });

      // 场景 1：切页返回时历史列表存在运行中作业 -> 自动选中、默认展开明细并恢复轮询
      vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [olderJob, runningJob] });
      vi.mocked(bulkApi.fetchBulkCollectJob).mockResolvedValue(doneJob);

      const wrapper1 = await mountView();
      expect(wrapper1.find('[data-testid="bulk-progress-panel"]').exists()).toBe(true);
      expect(wrapper1.find('[data-testid="bulk-job-status"]').text()).toBe('采集中');
      expect(wrapper1.find('[data-testid="bulk-report-table"]').exists()).toBe(true);
      expect(wrapper1.find('[data-testid="bulk-cancel-btn"]').exists()).toBe(true);
      expect(wrapper1.text()).not.toMatch(BANNED_TERM_RE);

      // 推进 1.5s 触发恢复后的轮询，状态刷新为全部完成
      await vi.advanceTimersByTimeAsync(1500);
      await flushPromises();
      expect(bulkApi.fetchBulkCollectJob).toHaveBeenCalledWith('bc_inflight_99');
      expect(wrapper1.find('[data-testid="bulk-job-status"]').text()).toBe('全部完成');
      wrapper1.unmount();

      // 场景 2：无运行中作业且列表非空 -> W35.16 自动展示最近一笔作业摘要，明细表默认折叠，点击展开后可见
      vi.clearAllMocks();
      vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
      vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);
      vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [olderJob] });

      const wrapper2 = await mountView();
      expect(wrapper2.find('[data-testid="bulk-progress-panel"]').exists()).toBe(true);
      expect(wrapper2.find('[data-testid="bulk-job-status"]').text()).toBe('部分成功');
      expect(wrapper2.find('[data-testid="bulk-report-table"]').exists()).toBe(false);
      await wrapper2.find('[data-testid="bulk-toggle-details-btn"]').trigger('click');
      expect(wrapper2.find('[data-testid="bulk-report-table"]').exists()).toBe(true);
      await wrapper2.find('[data-testid="bulk-toggle-details-btn"]').trigger('click');
      expect(wrapper2.find('[data-testid="bulk-report-table"]').exists()).toBe(false);
      expect(bulkApi.fetchBulkCollectJob).not.toHaveBeenCalled();
      wrapper2.unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it('W35.5 renders live elapsed timer, fixed total duration in header & history, and clear area guidance', async () => {
    vi.useFakeTimers();
    try {
      const baseNow = new Date('2026-12-23T08:05:00Z');
      vi.setSystemTime(baseNow);
      vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
      vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);

      const runningJob = makeJob({
        job_id: 'bc_timer_run',
        status: 'running',
        started_at: new Date(baseNow.getTime() - 84_000).toISOString(),
        finished_at: null,
        total_duration_ms: 84_000,
        summary: { total: 20, success: 3, failed: 0, pending: 17 },
      });
      const doneJob = makeJob({
        job_id: 'bc_timer_done',
        status: 'completed',
        started_at: '2026-12-23T07:00:00Z',
        finished_at: '2026-12-23T07:02:48Z',
        total_duration_ms: 168_000,
        summary: { total: 20, success: 20, failed: 0, pending: 0 },
      });

      vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [doneJob, runningJob] });
      vi.mocked(bulkApi.fetchBulkCollectJob).mockResolvedValue(runningJob);

      const wrapper = await mountView();
      // 区域编码标签与提示清晰说明仅支持东北区域 QY1201
      expect(wrapper.find('label[for="bulk-area"]').text()).toContain(
        '采集区域（当前仅支持东北区域 QY1201，留空默认东北区域；汇总对标表自动采集全区域）',
      );
      expect(wrapper.find('[data-testid="bulk-area-hint"]').text()).toContain('QY1201');
      expect(wrapper.find('#bulk-area-presets option[value="QY1201"]').exists()).toBe(true);

      // 运行中头部显示动态已用耗时并随 1s 定时器递增
      expect(wrapper.find('[data-testid="bulk-job-duration"]').text()).toBe('已用 01:24');
      await vi.advanceTimersByTimeAsync(1000);
      await flushPromises();
      expect(wrapper.find('[data-testid="bulk-job-duration"]').text()).toBe('已用 01:25');

      // 历史列表每行也展示总耗时
      expect(wrapper.find('[data-testid="bulk-history-meta-0"]').text()).toContain('总耗时 02:48');

      // 切换到已完成历史作业后头部固定展示总耗时
      await wrapper.find('[data-testid="bulk-history-item-0"]').trigger('click');
      await flushPromises();
      expect(wrapper.find('[data-testid="bulk-job-duration"]').text()).toBe('总耗时 02:48');

      // W35.6：重跑失败项时后端返回累计 total_duration_ms（120s 上轮 + 5s 本轮 = 125s），前端应从 02:05 继续递增而不归零
      const retriedRunningJob = makeJob({
        job_id: 'bc_timer_done',
        status: 'running',
        started_at: new Date(baseNow.getTime() - 4_000).toISOString(),
        finished_at: null,
        total_duration_ms: 125_000,
        summary: { total: 20, success: 18, failed: 0, pending: 2 },
      });
      vi.mocked(bulkApi.retryBulkCollectJob).mockResolvedValue(retriedRunningJob);
      vi.mocked(bulkApi.fetchBulkCollectJob).mockResolvedValue(retriedRunningJob);
      await wrapper.find('[data-testid="bulk-retry-all-btn"]').trigger('click');
      await flushPromises();
      expect(wrapper.find('[data-testid="bulk-job-duration"]').text()).toBe('已用 02:05');
      await vi.advanceTimersByTimeAsync(1000);
      await flushPromises();
      expect(wrapper.find('[data-testid="bulk-job-duration"]').text()).toBe('已用 02:06');

      expect(wrapper.text()).not.toMatch(BANNED_TERM_RE);
      wrapper.unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it('W35.7 highlights active history item with 当前查看 badge and differentiates same-month batches', async () => {
    vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
    vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);

    const jobA = makeJob({
      job_id: 'bc_20261224101000_b64b01',
      target_month: '2026-12',
      area_code: 'QY1201',
      subdir: 'eeka_retail/2026-12',
      status: 'completed',
      summary: { total: 21, success: 21, failed: 0, pending: 0 },
      total: 21,
    });
    const jobB = makeJob({
      job_id: 'bc_20261224090000_99ff02',
      target_month: '2026-12',
      area_code: 'QY1201',
      subdir: '',
      status: 'partial_failed',
      summary: { total: 21, success: 19, failed: 2, pending: 0 },
      total: 21,
    });
    vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [jobA, jobB] });

    const wrapper = await mountView();
    // 目录徽章动态展示 catalog.total（25 份）
    expect(wrapper.find('[data-testid="bulk-catalog-badge"]').text()).toContain(`${CATALOG.total} 份`);

    // 默认自动选中首条 jobA：具备高亮样式与「当前查看」徽章，左侧展示东北区域、子目录与短编号
    const item0 = wrapper.find('[data-testid="bulk-history-item-0"]');
    const item1 = wrapper.find('[data-testid="bulk-history-item-1"]');
    expect(item0.classes()).toContain('job-link-active');
    expect(item1.classes()).not.toContain('job-link-active');
    expect(wrapper.find('[data-testid="bulk-history-active-badge-0"]').text()).toBe('当前查看');
    expect(wrapper.find('[data-testid="bulk-history-active-badge-1"]').exists()).toBe(false);

    const title0 = wrapper.find('[data-testid="bulk-history-title-0"]').text();
    const title1 = wrapper.find('[data-testid="bulk-history-title-1"]').text();
    expect(title0).toContain('2026-12 · 东北区域(QY1201)');
    expect(title0).toContain('eeka_retail/2026-12');
    expect(title0).toContain('#b64b01');
    expect(title1).toContain('2026-12 · 东北区域(QY1201)');
    expect(title1).toContain('#99ff02');

    // 点击第二条后高亮与「当前查看」切换至 jobB
    await item1.trigger('click');
    await flushPromises();
    expect(item0.classes()).not.toContain('job-link-active');
    expect(item1.classes()).toContain('job-link-active');
    expect(wrapper.find('[data-testid="bulk-history-active-badge-0"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="bulk-history-active-badge-1"]').text()).toBe('当前查看');
    expect(wrapper.text()).not.toMatch(BANNED_TERM_RE);
    wrapper.unmount();
  });

  it('W35.8 syncs pollJob live progress into history list and defaults LoginView username to admin1', async () => {
    vi.useFakeTimers();
    try {
      vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
      vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);

      const initialRunning = makeJob({
        job_id: 'bc_20261224113000_sync01',
        status: 'running',
        total: 24,
        summary: { total: 24, success: 2, failed: 0, pending: 22 },
        total_duration_ms: 10_000,
      });
      const updatedRunning = makeJob({
        job_id: 'bc_20261224113000_sync01',
        status: 'running',
        total: 24,
        summary: { total: 24, success: 15, failed: 0, pending: 9 },
        total_duration_ms: 42_000,
      });
      vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [initialRunning] });
      vi.mocked(bulkApi.fetchBulkCollectJob).mockResolvedValue(updatedRunning);

      const wrapper = await mountView();
      expect(wrapper.find('[data-testid="bulk-history-meta-0"]').text()).toContain('成功 2 / 24');

      // 轮询触发后，下方历史列表同步原地刷新为「成功 15 / 24」，与上方进度条一致
      await vi.advanceTimersByTimeAsync(1500);
      await flushPromises();
      expect(wrapper.find('[data-testid="bulk-progress-summary"]').text()).toContain('已完成 15 / 24');
      expect(wrapper.find('[data-testid="bulk-history-meta-0"]').text()).toContain('成功 15 / 24');
      wrapper.unmount();
    } finally {
      vi.useRealTimers();
    }

    // LoginView 默认预填账号改为 admin1，且保留双快捷登录卡片能力
    const origFetch = globalThis.fetch;
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          demo_login_enabled: true,
          tenant_id: 'tenant_a',
          accounts: [
            { username: 'op1', role: 'USER', label: '普通用户' },
            { username: 'admin1', role: 'ADMIN', label: '管理员' },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    ) as unknown as typeof fetch;
    try {
      await router.push('/login');
      await router.isReady();
      const loginWrap = mount(LoginView, { global: { plugins: [router] } });
      await flushPromises();
      expect((loginWrap.find('[data-testid="login-username-input"]').element as HTMLInputElement).value).toBe('admin1');
      expect(loginWrap.find('[data-testid="demo-login-op1"]').exists()).toBe(true);
      expect(loginWrap.find('[data-testid="demo-login-admin1"]').exists()).toBe(true);
      loginWrap.unmount();
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('W35.11 renders scheduled bulk-collect card for ADMIN (edit/copy/save/run-now) and read-only view for USER with zero banned terms', async () => {
    vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
    vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);
    vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [] });

    // 1. 普通用户（USER）仅只读展示定时状态，隐藏修改与操作按钮
    seedAuth('USER');
    vi.mocked(bulkApi.fetchBulkCollectSchedule).mockResolvedValue(
      makeSchedule({
        enabled: true,
        run_times: ['09:30', '16:30'],
        credentials: { bi: 'cred_bi', pos: 'cred_pos', ec: 'cred_ec' },
        last_status: 'completed',
        last_triggered_at: '2026-12-27T09:30:00+08:00',
        next_run_at: '2026-12-27T16:30:00+08:00',
        last_message: '采集完成（2026-12，成功 24/24）',
      }),
    );
    const userWrap = await mountView();
    expect(userWrap.find('[data-testid="bulk-schedule-panel"]').exists()).toBe(true);
    expect(userWrap.find('[data-testid="bulk-schedule-enabled-badge"]').text()).toBe('已启用');
    expect(userWrap.find('[data-testid="bulk-schedule-month-rule"]').text()).toContain(
      '每月 1 号自动采上月月结，2 号起采当月 T-1',
    );
    expect(userWrap.find('[data-testid="bulk-schedule-readonly"]').exists()).toBe(true);
    expect(userWrap.find('[data-testid="bulk-schedule-enabled-toggle"]').exists()).toBe(false);
    expect(userWrap.find('[data-testid="bulk-schedule-save-btn"]').exists()).toBe(false);
    expect(userWrap.find('[data-testid="bulk-schedule-run-now-btn"]').exists()).toBe(false);
    expect(userWrap.text()).not.toMatch(BANNED_TERM_RE);
    userWrap.unmount();

    // 2. 管理员（ADMIN）可编辑时间点、一键引用当前已选账号与区域、保存并立即试跑一次
    seedAuth('ADMIN');
    vi.mocked(bulkApi.fetchBulkCollectSchedule).mockResolvedValue(makeSchedule());
    const savedSchedule = makeSchedule({
      enabled: true,
      run_times: ['09:30', '12:00', '16:30'],
      area_code: 'QY1201',
      credentials: { bi: 'cred_bi', pos: 'cred_pos', ec: 'cred_ec' },
      next_run_at: '2026-12-27T12:00:00+08:00',
    });
    vi.mocked(bulkApi.updateBulkCollectSchedule).mockResolvedValue(savedSchedule);
    const runNowJob = makeJob({
      job_id: 'bc_20261227100000_sched1',
      status: 'completed',
      summary: { total: 24, success: 24, failed: 0, pending: 0 },
      total: 24,
    });
    vi.mocked(bulkApi.runBulkCollectScheduleNow).mockResolvedValue({
      target_month: '2026-12',
      job: runNowJob,
      schedule: {
        ...savedSchedule,
        last_status: 'triggered',
        last_job_id: runNowJob.job_id,
        last_triggered_at: '2026-12-27T10:00:00+08:00',
      },
    });

    const adminWrap = await mountView();
    expect(adminWrap.find('[data-testid="bulk-schedule-readonly"]').exists()).toBe(false);
    expect(adminWrap.find('[data-testid="bulk-schedule-time-chip-09:30"]').exists()).toBe(true);
    expect(adminWrap.find('[data-testid="bulk-schedule-time-chip-16:30"]').exists()).toBe(true);

    // 添加新时刻 12:00
    await adminWrap.find('[data-testid="bulk-schedule-new-time-input"]').setValue('12:00');
    await adminWrap.find('[data-testid="bulk-schedule-add-time-btn"]').trigger('click');
    await flushPromises();
    expect(adminWrap.find('[data-testid="bulk-schedule-time-chip-12:00"]').exists()).toBe(true);

    // 一键引用当前已选托管账号与区域
    await adminWrap.find('[data-testid="bulk-schedule-copy-current-btn"]').trigger('click');
    await flushPromises();
    expect((adminWrap.find('[data-testid="bulk-schedule-cred-bi"]').element as HTMLSelectElement).value).toBe('cred_bi');
    expect((adminWrap.find('[data-testid="bulk-schedule-cred-pos"]').element as HTMLSelectElement).value).toBe('cred_pos');
    expect((adminWrap.find('[data-testid="bulk-schedule-cred-ec"]').element as HTMLSelectElement).value).toBe('cred_ec');

    // 开启开关并保存
    await adminWrap.find('[data-testid="bulk-schedule-enabled-toggle"]').setValue(true);
    await adminWrap.find('[data-testid="bulk-schedule-save-btn"]').trigger('click');
    await flushPromises();
    expect(bulkApi.updateBulkCollectSchedule).toHaveBeenCalledWith({
      enabled: true,
      run_times: ['09:30', '12:00', '16:30'],
      area_code: 'QY1201',
      credentials: { bi: 'cred_bi', pos: 'cred_pos', ec: 'cred_ec' },
      month_strategy: 'auto_t_minus_1',
    });
    expect(adminWrap.find('[data-testid="bulk-schedule-enabled-badge"]').text()).toBe('已启用');

    // 立即试跑一次并刷新进度面板
    await adminWrap.find('[data-testid="bulk-schedule-run-now-btn"]').trigger('click');
    await flushPromises();
    expect(bulkApi.runBulkCollectScheduleNow).toHaveBeenCalledTimes(1);
    expect(adminWrap.find('[data-testid="bulk-progress-panel"]').exists()).toBe(true);
    expect(adminWrap.find('[data-testid="bulk-job-status"]').text()).toBe('全部完成');
    expect(adminWrap.text()).not.toMatch(BANNED_TERM_RE);
    adminWrap.unmount();
  });

  it('W35.12 displays auto-retry scheduled/running status, allows immediate retry & cancel during countdown, and retries residual pending items', async () => {
    vi.useFakeTimers();
    try {
      seedAuth('ADMIN');
      vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
      vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);

      // 场景 1：终态部分失败但仅残留 pending 项（无 failed/cancelled）仍展示重试按钮
      const pendingResidualJob = makeJob({
        job_id: 'bc_pending_residual',
        status: 'partial_failed',
        summary: { total: 24, success: 23, failed: 0, pending: 1 },
        reports: [
          makeJob().reports[0],
          {
            ...makeJob().reports[1],
            status: 'pending',
            error: null,
          },
        ],
        total: 24,
        success_count: 23,
        failed_count: 0,
      });
      vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [pendingResidualJob] });
      vi.mocked(bulkApi.retryBulkCollectJob).mockResolvedValue({
        ...pendingResidualJob,
        status: 'completed',
        summary: { total: 24, success: 24, failed: 0, pending: 0 },
        reports: [makeJob().reports[0]],
      });

      const wrapPending = await mountView();
      const retryPendingBtn = wrapPending.find('[data-testid="bulk-retry-failed-btn"]');
      expect(retryPendingBtn.exists()).toBe(true);
      expect(retryPendingBtn.text()).toBe('仅重试失败项');
      await retryPendingBtn.trigger('click');
      await flushPromises();
      expect(bulkApi.retryBulkCollectJob).toHaveBeenCalledWith('bc_pending_residual', 'failed_only');
      expect(wrapPending.text()).not.toMatch(BANNED_TERM_RE);
      wrapPending.unmount();

      // 场景 2：自动补采已排程 -> 展示排程状态、支持「立即重试失败项」与「取消自动补采」、轮询衔接进行中与完成
      vi.clearAllMocks();
      vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
      vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);
      vi.mocked(bulkApi.fetchBulkCollectSchedule).mockResolvedValue(makeSchedule());

      const scheduledJob = makeJob({
        job_id: 'bc_auto_retry_1',
        status: 'partial_failed',
        summary: { total: 24, success: 22, failed: 2, pending: 0 },
        total: 24,
        success_count: 22,
        failed_count: 2,
        auto_retry_count: 0,
        auto_retry_max: 2,
        auto_retry_scheduled_at: '2026-12-29T02:30:00+00:00',
      });
      const autoRetryingRunningJob = makeJob({
        ...scheduledJob,
        status: 'running',
        auto_retry_count: 1,
        auto_retry_max: 2,
        auto_retry_scheduled_at: null,
        summary: { total: 24, success: 22, failed: 0, pending: 2 },
      });
      const autoRetriedDoneJob = makeJob({
        ...scheduledJob,
        status: 'completed',
        auto_retry_count: 1,
        auto_retry_max: 2,
        auto_retry_scheduled_at: null,
        summary: { total: 24, success: 24, failed: 0, pending: 0 },
        reports: [makeJob().reports[0]],
      });
      const cancelledCountdownJob = makeJob({
        ...scheduledJob,
        auto_retry_scheduled_at: null,
      });

      vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [scheduledJob] });
      vi.mocked(bulkApi.fetchBulkCollectJob)
        .mockResolvedValueOnce(autoRetryingRunningJob)
        .mockResolvedValueOnce(autoRetriedDoneJob);

      const wrapAuto = await mountView();
      expect(wrapAuto.find('[data-testid="bulk-auto-retry-badge"]').text()).toContain('第 1/2 轮自动补采已排程');
      expect(wrapAuto.find('[data-testid="bulk-auto-retry-banner"]').text()).toContain('2026-12-29 10:30:00');
      expect(wrapAuto.find('[data-testid="bulk-retry-failed-btn"]').text()).toBe('立即重试失败项');
      expect(wrapAuto.find('[data-testid="bulk-cancel-auto-retry-btn"]').exists()).toBe(true);
      expect(wrapAuto.find('[data-testid="bulk-history-meta-0"]').text()).toContain('自动补采已排程');
      expect(wrapAuto.text()).not.toMatch(BANNED_TERM_RE);

      // 倒计时期间保持轮询，进入第 1/2 轮自动补采进行中
      await vi.advanceTimersByTimeAsync(1500);
      await flushPromises();
      expect(wrapAuto.find('[data-testid="bulk-job-status"]').text()).toBe('采集中');
      expect(wrapAuto.find('[data-testid="bulk-auto-retry-badge"]').text()).toContain('第 1/2 轮自动补采进行中');
      expect(wrapAuto.find('[data-testid="bulk-auto-retry-banner"]').text()).toContain('第 1/2 轮自动补采进行中');
      expect(wrapAuto.text()).not.toMatch(BANNED_TERM_RE);

      // 自动补采完成
      await vi.advanceTimersByTimeAsync(1500);
      await flushPromises();
      expect(wrapAuto.find('[data-testid="bulk-job-status"]').text()).toBe('全部完成');
      expect(wrapAuto.find('[data-testid="bulk-auto-retry-badge"]').exists()).toBe(false);
      wrapAuto.unmount();

      // 场景 3：倒计时期间点击「取消自动补采」调用 cancel 接口并清除排程提示
      vi.clearAllMocks();
      vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
      vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);
      vi.mocked(bulkApi.fetchBulkCollectSchedule).mockResolvedValue(makeSchedule());
      vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [scheduledJob] });
      vi.mocked(bulkApi.cancelBulkCollectJob).mockResolvedValue(cancelledCountdownJob);

      const wrapCancel = await mountView();
      await wrapCancel.find('[data-testid="bulk-cancel-auto-retry-btn"]').trigger('click');
      await flushPromises();
      expect(bulkApi.cancelBulkCollectJob).toHaveBeenCalledWith('bc_auto_retry_1');
      expect(wrapCancel.find('[data-testid="bulk-auto-retry-badge"]').exists()).toBe(false);
      expect(wrapCancel.find('[data-testid="bulk-cancel-auto-retry-btn"]').exists()).toBe(false);
      expect(wrapCancel.find('[data-testid="bulk-retry-failed-btn"]').text()).toBe('仅重试失败项');
      expect(wrapCancel.text()).not.toMatch(BANNED_TERM_RE);
      wrapCancel.unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it('W35.13 previews retention cleanup via dry_run, shows empty notice when clean, and executes cleanup after confirmation', async () => {
    seedAuth('ADMIN');
    vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
    vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);
    const keepJob = makeJob({
      job_id: 'bc_keep_1',
      status: 'completed',
      summary: { total: 24, success: 24, failed: 0, pending: 0 },
      total: 24,
    });
    const oldJob = makeJob({
      job_id: 'bc_old_1',
      target_month: '2026-11',
      status: 'completed',
      summary: { total: 24, success: 24, failed: 0, pending: 0 },
      total: 24,
    });
    vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [keepJob, oldJob] });

    // 1. 无冗余批次时提示「当前没有可清理的冗余批次」，不弹确认框
    vi.mocked(bulkApi.cleanupBulkCollectJobs).mockResolvedValueOnce({
      dry_run: true,
      current_month: '2026-12',
      policy: { keep_current_month: 3, keep_history_month: 1, incomplete_ttl_days: 3 },
      candidates: [],
      kept_count: 2,
      reclaimable_bytes: 0,
      deleted_count: 0,
      deleted_job_ids: [],
      freed_bytes: 0,
    });

    const wrapper = await mountView();
    await wrapper.find('[data-testid="bulk-cleanup-btn"]').trigger('click');
    await flushPromises();
    expect(bulkApi.cleanupBulkCollectJobs).toHaveBeenCalledWith(true);
    expect(wrapper.find('[data-testid="bulk-cleanup-confirm-box"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="bulk-cleanup-notice"]').text()).toContain('当前没有可清理的冗余批次');
    expect(wrapper.text()).not.toMatch(BANNED_TERM_RE);

    // 2. 有冗余批次时先 dry_run 展示逐项明细与预计释放空间，点击取消不执行；再确认后调用 dry_run: false 并刷新列表
    const previewRes = {
      dry_run: true,
      current_month: '2026-12',
      policy: { keep_current_month: 3, keep_history_month: 1, incomplete_ttl_days: 3 },
      candidates: [
        {
          job_id: 'bc_old_1',
          target_month: '2026-11',
          status: 'completed',
          size_bytes: 2 * 1024 * 1024,
          reason: '历史月（2026-11）超出按月锚点保留（保留最新 1 份完整批次）',
        },
      ],
      kept_count: 1,
      reclaimable_bytes: 2 * 1024 * 1024,
      deleted_count: 0,
      deleted_job_ids: [],
      freed_bytes: 0,
    };
    vi.mocked(bulkApi.cleanupBulkCollectJobs)
      .mockResolvedValueOnce(previewRes)
      .mockResolvedValueOnce(previewRes)
      .mockResolvedValueOnce({
        ...previewRes,
        dry_run: false,
        deleted_count: 1,
        deleted_job_ids: ['bc_old_1'],
        freed_bytes: 2 * 1024 * 1024,
      });

    await wrapper.find('[data-testid="bulk-cleanup-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="bulk-cleanup-confirm-box"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="bulk-cleanup-summary"]').text()).toContain('共 1 个待清理批次');
    expect(wrapper.find('[data-testid="bulk-cleanup-summary"]').text()).toContain('2.00 MB');
    expect(wrapper.find('[data-testid="bulk-cleanup-candidate-bc_old_1"]').text()).toContain('2026-11');
    expect(wrapper.text()).not.toMatch(BANNED_TERM_RE);

    // 点击取消关闭弹窗，不调用 dry_run: false
    await wrapper.find('[data-testid="bulk-cleanup-cancel-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="bulk-cleanup-confirm-box"]').exists()).toBe(false);
    expect(bulkApi.cleanupBulkCollectJobs).not.toHaveBeenCalledWith(false);

    // 重新预览并确认执行清理
    vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [keepJob] });
    await wrapper.find('[data-testid="bulk-cleanup-btn"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="bulk-cleanup-confirm-btn"]').trigger('click');
    await flushPromises();
    expect(bulkApi.cleanupBulkCollectJobs).toHaveBeenLastCalledWith(false);
    expect(wrapper.find('[data-testid="bulk-cleanup-confirm-box"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="bulk-cleanup-notice"]').text()).toContain('已清理 1 个冗余批次');
    expect(wrapper.find('[data-testid="bulk-cleanup-notice"]').text()).toContain('2.00 MB');
    expect(wrapper.text()).not.toMatch(BANNED_TERM_RE);
    wrapper.unmount();
  });

  it('W35.14 renders scheduler-disabled warn, attempts badge, EMPTY_DATA_ROWS warning, period_window, single-report retry, and polling backoff reconnect', async () => {
    vi.useFakeTimers();
    try {
      seedAuth('ADMIN');
      vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
      vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);
      vi.mocked(bulkApi.fetchBulkCollectSchedule).mockResolvedValue(
        makeSchedule({ enabled: true, scheduler_enabled: false }),
      );

      const enrichedJob = makeJob({
        job_id: 'bc_w3514_ui',
        status: 'partial_failed',
        period_window: {
          current_start: '2026-12-01',
          current_end: '2026-12-28',
          prior_start: '2025-12-01',
          prior_end: '2025-12-28',
          natural_month_end: '2026-12-31',
        },
        reports: [
          {
            ...makeJob().reports[0],
            attempts: 2,
            row_count: 1,
            data_warning: 'EMPTY_DATA_ROWS',
          },
          makeJob().reports[1],
        ],
      });
      vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [enrichedJob] });
      vi.mocked(bulkApi.retryBulkCollectJob).mockResolvedValue({
        ...enrichedJob,
        status: 'completed',
      });

      const wrapper = await mountView();
      // 1. scheduler_enabled=false 黄色告警条 + period_window；历史终态默认折叠，展开后可见第 2 次徽章与仅表头预警
      expect(wrapper.find('[data-testid="bulk-scheduler-disabled-warn"]').text()).toContain(
        'BULK_COLLECT_SCHEDULER_ENABLED=0',
      );
      expect(wrapper.find('[data-testid="bulk-period-window"]').text()).toContain('2026-12-01 ~ 2026-12-28');
      expect(wrapper.find('[data-testid="bulk-report-table"]').exists()).toBe(false);
      await wrapper.find('[data-testid="bulk-toggle-details-btn"]').trigger('click');
      expect(wrapper.find('[data-testid="bulk-report-table"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="bulk-report-attempts-bi_4204_current"]').text()).toContain('第 2 次');
      expect(wrapper.find('[data-testid="bulk-report-warning-bi_4204_current"]').text()).toContain(
        '仅表头无数据行',
      );
      expect(wrapper.text()).not.toMatch(BANNED_TERM_RE);

      // 2. 单表精准重采按钮
      await wrapper.find('[data-testid="bulk-retry-report-ec_task_store_current"]').trigger('click');
      await flushPromises();
      expect(bulkApi.retryBulkCollectJob).toHaveBeenCalledWith('bc_w3514_ui', 'failed_only', {
        reportKeys: ['ec_task_store_current'],
      });
      wrapper.unmount();

      // 3. 轮询瞬时失败退避（3s -> 5s -> 10s）后展示「重新连接」按钮，点击后恢复拉取；卸载后不再轮询
      vi.clearAllMocks();
      vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
      vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);
      vi.mocked(bulkApi.fetchBulkCollectSchedule).mockResolvedValue(makeSchedule());
      const runningJob = makeJob({
        job_id: 'bc_poll_backoff',
        status: 'running',
        summary: { total: 24, success: 1, failed: 0, pending: 23 },
      });
      const recoveredJob = makeJob({
        job_id: 'bc_poll_backoff',
        status: 'completed',
        summary: { total: 24, success: 24, failed: 0, pending: 0 },
      });
      vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [runningJob] });
      vi.mocked(bulkApi.fetchBulkCollectJob)
        .mockRejectedValueOnce(new Error('network glitch 1'))
        .mockRejectedValueOnce(new Error('network glitch 2'))
        .mockRejectedValueOnce(new Error('network glitch 3'))
        .mockRejectedValueOnce(new Error('network glitch 4'))
        .mockResolvedValueOnce(recoveredJob);

      const wrapPoll = await mountView();
      // 初次 1.5s 轮询失败 -> 第 1 次退避 3s
      await vi.advanceTimersByTimeAsync(1500);
      await flushPromises();
      expect(wrapPoll.find('[data-testid="bulk-poll-status-banner"]').text()).toContain('3 秒后自动重连');
      // 3s 后失败 -> 第 2 次退避 5s
      await vi.advanceTimersByTimeAsync(3000);
      await flushPromises();
      expect(wrapPoll.find('[data-testid="bulk-poll-status-banner"]').text()).toContain('5 秒后自动重连');
      // 5s 后失败 -> 第 3 次退避 10s
      await vi.advanceTimersByTimeAsync(5000);
      await flushPromises();
      expect(wrapPoll.find('[data-testid="bulk-poll-status-banner"]').text()).toContain('10 秒后自动重连');
      // 10s 后第 4 次仍失败 -> 停轮询并显示「重新连接」按钮
      await vi.advanceTimersByTimeAsync(10000);
      await flushPromises();
      const reconnectBtn = wrapPoll.find('[data-testid="bulk-poll-reconnect-btn"]');
      expect(reconnectBtn.exists()).toBe(true);
      expect(wrapPoll.text()).not.toMatch(BANNED_TERM_RE);

      // 点击重新连接立即恢复并刷新至 completed
      await reconnectBtn.trigger('click');
      await flushPromises();
      expect(wrapPoll.find('[data-testid="bulk-job-status"]').text()).toBe('全部完成');
      wrapPoll.unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it('W35.15 renders 25-report catalog badge and auto zero-pads single-digit month on blur and submit', async () => {
    vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
    vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);
    vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [] });
    vi.mocked(bulkApi.createBulkCollectJob).mockImplementation(async (payload) =>
      makeJob({
        target_month: payload.target_month || '2026-09',
        summary: { total: 25, success: 25, failed: 0, pending: 0 },
        total: 25,
        status: 'completed',
      }),
    );

    const wrapper = await mountView();
    expect(wrapper.find('[data-testid="bulk-catalog-badge"]').text()).toContain('25');

    const monthInput = wrapper.find('[data-testid="bulk-month-input"]');
    const startBtn = wrapper.find('[data-testid="bulk-start-btn"]');

    // 1. 输入 2026-9：按钮立即可点击，失焦后自动补零为 2026-09
    await monthInput.setValue('2026-9');
    expect(startBtn.attributes('disabled')).toBeUndefined();
    await monthInput.trigger('blur');
    expect((monthInput.element as HTMLInputElement).value).toBe('2026-09');

    // 2. 直接输入 2026-1 不失焦立即点提交：自动补零并发出标准 target_month="2026-01"
    await monthInput.setValue('2026-1');
    expect(startBtn.attributes('disabled')).toBeUndefined();
    await startBtn.trigger('click');
    await flushPromises();
    expect((monthInput.element as HTMLInputElement).value).toBe('2026-01');
    expect(bulkApi.createBulkCollectJob).toHaveBeenCalledWith(
      expect.objectContaining({
        target_month: '2026-01',
      }),
    );

    // 3. 非法月份（0 月、13 月、斜杠）仍禁用提交，不发往后端
    vi.mocked(bulkApi.createBulkCollectJob).mockClear();
    for (const invalidMonth of ['2026-0', '2026-00', '2026-13', '2026/9', '2026-009']) {
      await monthInput.setValue(invalidMonth);
      await monthInput.trigger('blur');
      expect((monthInput.element as HTMLInputElement).value).toBe(invalidMonth);
      expect(startBtn.attributes('disabled')).toBeDefined();
    }
    expect(bulkApi.createBulkCollectJob).not.toHaveBeenCalled();
    expect(wrapper.text()).not.toMatch(BANNED_TERM_RE);
    wrapper.unmount();
  });

  it('W35.16 supports progress/history collapse, year filter, multi-sort, and one-click missing_catalog backfill', async () => {
    seedAuth('ADMIN');
    vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
    vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);

    const job2025Dec = makeJob({
      job_id: 'bc_20251231_old24',
      target_month: '2025-12',
      created_at: '2025-12-31T08:00:00+00:00',
      status: 'completed',
      summary: { total: 24, success: 24, failed: 0, pending: 0 },
      total: 24,
      missing_catalog_keys: ['bi_4409_current'],
    });
    const job2026NovEarly = makeJob({
      job_id: 'bc_20261110_early',
      target_month: '2026-11',
      created_at: '2026-11-10T02:00:00+00:00',
      status: 'completed',
      summary: { total: 25, success: 25, failed: 0, pending: 0 },
      total: 25,
      missing_catalog_keys: [],
    });
    const job2026NovLate = makeJob({
      job_id: 'bc_20261125_late',
      target_month: '2026-11',
      created_at: '2026-12-29T09:00:00+00:00',
      status: 'completed',
      summary: { total: 24, success: 24, failed: 0, pending: 0 },
      total: 24,
      missing_catalog_keys: ['bi_4409_current'],
    });
    const job2026Dec = makeJob({
      job_id: 'bc_20261220_cur25',
      target_month: '2026-12',
      created_at: '2026-12-20T05:00:00+00:00',
      status: 'completed',
      summary: { total: 25, success: 25, failed: 0, pending: 0 },
      total: 25,
      missing_catalog_keys: [],
    });

    vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({
      jobs: [job2025Dec, job2026NovEarly, job2026NovLate, job2026Dec],
    });

    const wrapper = await mountView();

    // 1. 默认排序「目标月份倒序（同月按创建时间倒序）」：2026-12 -> 2026-11(late) -> 2026-11(early) -> 2025-12
    const getRenderedTitles = () =>
      wrapper.findAll('[data-testid^="bulk-history-title-"]').map((el) => el.text());
    let titles = getRenderedTitles();
    expect(titles).toHaveLength(4);
    expect(titles[0]).toContain('2026-12');
    expect(titles[1]).toContain('#late');
    expect(titles[2]).toContain('#early');
    expect(titles[3]).toContain('2025-12');

    // 默认选中历史终态 job2026Dec 时明细默认折叠，无缺失表不显示「补采新增表」
    expect(wrapper.find('[data-testid="bulk-report-table"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="bulk-backfill-missing-btn"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="bulk-backfill-job-bc_20261220_cur25"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="bulk-backfill-job-bc_20261125_late"]').text()).toBe('补采新增表（+1）');
    expect(wrapper.find('[data-testid="bulk-backfill-job-bc_20251231_old24"]').text()).toBe('补采新增表（+1）');

    // 2. 切换排序：采集时间倒序 -> job2026NovLate (2026-12-29) 排首位
    await wrapper.find('[data-testid="bulk-history-sort-select"]').setValue('created_desc');
    titles = getRenderedTitles();
    expect(titles[0]).toContain('#late');
    expect(titles[1]).toContain('2026-12');
    expect(titles[3]).toContain('2025-12');

    // 切换排序：目标月份正序 -> 2025-12 排首位，同月 2026-11 仍按创建时间倒序
    await wrapper.find('[data-testid="bulk-history-sort-select"]').setValue('month_asc');
    titles = getRenderedTitles();
    expect(titles[0]).toContain('2025-12');
    expect(titles[1]).toContain('#late');
    expect(titles[2]).toContain('#early');
    expect(titles[3]).toContain('2026-12');

    // 3. 年份下拉自动提取 2026 / 2025；选 2025 仅留 1 条
    const yearOpts = wrapper
      .findAll('[data-testid="bulk-history-year-filter"] option')
      .map((o) => o.attributes('value'));
    expect(yearOpts).toEqual(['all', '2026', '2025']);
    await wrapper.find('[data-testid="bulk-history-year-filter"]').setValue('2025');
    expect(getRenderedTitles()).toHaveLength(1);
    expect(getRenderedTitles()[0]).toContain('2025-12');
    expect(wrapper.find('[data-testid="bulk-history-count"]').text()).toContain('共 1 条');
    await wrapper.find('[data-testid="bulk-history-year-filter"]').setValue('all');

    // 4. 「最近采集记录」收起 / 展开切换
    expect(wrapper.find('[data-testid="bulk-history-body"]').exists()).toBe(true);
    await wrapper.find('[data-testid="bulk-history-toggle-btn"]').trigger('click');
    expect(wrapper.find('[data-testid="bulk-history-body"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="bulk-history-toggle-btn"]').text()).toBe('展开');
    await wrapper.find('[data-testid="bulk-history-toggle-btn"]').trigger('click');
    expect(wrapper.find('[data-testid="bulk-history-body"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="bulk-history-toggle-btn"]').text()).toBe('收起');

    // 5. 切换查看缺失 1 表的历史批次 -> 进度默认折叠、头部出现「补采新增表（+1）」按钮，点击展开后可见明细
    await wrapper.find('[data-testid="bulk-history-item-0"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="bulk-report-table"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="bulk-backfill-missing-btn"]').text()).toBe('补采新增表（+1）');
    await wrapper.find('[data-testid="bulk-toggle-details-btn"]').trigger('click');
    expect(wrapper.find('[data-testid="bulk-report-table"]').exists()).toBe(true);

    // 6. 点击行内「补采新增表（+1）」调用 mode='missing_catalog'；返回升级后的 25/25 并自动展开进度与消除按钮
    const upgraded25 = makeJob({
      ...job2025Dec,
      status: 'completed',
      summary: { total: 25, success: 25, failed: 0, pending: 0 },
      total: 25,
      missing_catalog_keys: [],
    });
    vi.mocked(bulkApi.retryBulkCollectJob).mockResolvedValueOnce(upgraded25);
    vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({
      jobs: [upgraded25, job2026NovEarly, job2026NovLate, job2026Dec],
    });
    await wrapper.find('[data-testid="bulk-backfill-job-bc_20251231_old24"]').trigger('click');
    await flushPromises();
    expect(bulkApi.retryBulkCollectJob).toHaveBeenCalledWith('bc_20251231_old24', 'missing_catalog');
    expect(wrapper.find('[data-testid="bulk-report-table"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="bulk-backfill-missing-btn"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="bulk-backfill-job-bc_20251231_old24"]').exists()).toBe(false);
    expect(wrapper.text()).not.toMatch(BANNED_TERM_RE);
    wrapper.unmount();
  });

  it('W35.17 displays yellow empty-data warning badge on history items and runs/cancels serial backfill-all queue', async () => {
    vi.useFakeTimers();
    try {
      seedAuth('ADMIN');
      vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
      vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);

      // 2026-12 已有满表 25/25 completed（且含 1 张无数据表预警）-> 不计入待补采月份
      const job12FullWithEmpty = makeJob({
        job_id: 'bc_20261228_full_empty',
        target_month: '2026-12',
        created_at: '2026-12-28T05:00:00+00:00',
        status: 'completed',
        summary: { total: 25, success: 25, failed: 0, pending: 0 },
        total: 25,
        missing_catalog_keys: [],
        empty_data_count: 1,
        empty_data_reports: ['EC-群发执行明细'],
      });
      // 2026-12 旧 24/24 -> 同月已有 25/25 completed，应被跳过不重复计月
      const job12Old24 = makeJob({
        job_id: 'bc_20261210_old24',
        target_month: '2026-12',
        created_at: '2026-12-10T05:00:00+00:00',
        status: 'completed',
        summary: { total: 24, success: 24, failed: 0, pending: 0 },
        total: 24,
        missing_catalog_keys: ['bi_4409_current'],
        empty_data_count: 0,
        empty_data_reports: [],
      });
      // 2026-11 与 2026-10 均缺失 bi_4409_current -> 合并统计为 2 个待补采月份
      const job11Missing = makeJob({
        job_id: 'bc_20261125_miss11',
        target_month: '2026-11',
        created_at: '2026-11-25T05:00:00+00:00',
        status: 'completed',
        summary: { total: 24, success: 24, failed: 0, pending: 0 },
        total: 24,
        missing_catalog_keys: ['bi_4409_current'],
        empty_data_count: 2,
        empty_data_reports: ['EC-群发执行明细', '4406-礼品核销-门店'],
      });
      const job10Missing = makeJob({
        job_id: 'bc_20261025_miss10',
        target_month: '2026-10',
        created_at: '2026-10-25T05:00:00+00:00',
        status: 'completed',
        summary: { total: 24, success: 24, failed: 0, pending: 0 },
        total: 24,
        missing_catalog_keys: ['bi_4409_current'],
        empty_data_count: 0,
        empty_data_reports: [],
      });

      vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({
        jobs: [job12FullWithEmpty, job12Old24, job11Missing, job10Missing],
      });

      const wrapper = await mountView();

      // 1. 历史列表中直接渲染黄色「N 表无数据」徽章与悬停表名提示（无需展开详情）
      const badge12 = wrapper.find('[data-testid="bulk-history-empty-badge-bc_20261228_full_empty"]');
      expect(badge12.exists()).toBe(true);
      expect(badge12.text()).toBe('1 表无数据');
      expect(badge12.attributes('title')).toBe('仅表头无数据行：EC-群发执行明细');

      const badge11 = wrapper.find('[data-testid="bulk-history-empty-badge-bc_20261125_miss11"]');
      expect(badge11.exists()).toBe(true);
      expect(badge11.text()).toBe('2 表无数据');
      expect(badge11.attributes('title')).toBe('仅表头无数据行：EC-群发执行明细、4406-礼品核销-门店');

      expect(wrapper.find('[data-testid="bulk-history-empty-badge-bc_20261025_miss10"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="bulk-active-empty-badge"]').text()).toBe('1 表无数据');

      // 2. 顶栏去重展示「一键补采全部缺失月（2 个月）」（已跳过去重满表月 2026-12）
      const batchBtn = wrapper.find('[data-testid="bulk-backfill-all-btn"]');
      expect(batchBtn.exists()).toBe(true);
      expect(batchBtn.text()).toBe('一键补采全部缺失月（2 个月）');

      // 3. 点击启动队列 -> 展示串行进度条并轮询直至全部完成
      const stRunning1 = makeBackfillStatus({
        batch_id: 'bf_test_1',
        running: true,
        total: 2,
        completed_count: 0,
        pending_count: 2,
        current_month: '2026-11',
        current_job_id: 'bc_20261125_miss11',
      });
      const stRunning2 = makeBackfillStatus({
        batch_id: 'bf_test_1',
        running: true,
        total: 2,
        completed_count: 1,
        pending_count: 1,
        current_month: '2026-10',
        current_job_id: 'bc_20261025_miss10',
      });
      const stDone = makeBackfillStatus({
        batch_id: 'bf_test_1',
        running: false,
        total: 2,
        completed_count: 2,
        pending_count: 0,
      });

      vi.mocked(bulkApi.startBulkCollectBackfillAll).mockResolvedValueOnce(stRunning1);
      vi.mocked(bulkApi.fetchBulkCollectBackfillAllStatus)
        .mockResolvedValueOnce(stRunning2)
        .mockResolvedValueOnce(stDone);

      await batchBtn.trigger('click');
      await flushPromises();
      expect(bulkApi.startBulkCollectBackfillAll).toHaveBeenCalledTimes(1);
      expect(wrapper.find('[data-testid="bulk-backfill-all-bar"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="bulk-backfill-all-text"]').text()).toContain('正在顺序补采 1/2：2026-11');

      await vi.advanceTimersByTimeAsync(1500);
      await flushPromises();
      expect(wrapper.find('[data-testid="bulk-backfill-all-text"]').text()).toContain('正在顺序补采 2/2：2026-10');

      vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({
        jobs: [
          job12FullWithEmpty,
          { ...job11Missing, summary: { total: 25, success: 25, failed: 0, pending: 0 }, total: 25, missing_catalog_keys: [] },
          { ...job10Missing, summary: { total: 25, success: 25, failed: 0, pending: 0 }, total: 25, missing_catalog_keys: [] },
        ],
      });
      await vi.advanceTimersByTimeAsync(1500);
      await flushPromises();
      expect(wrapper.find('[data-testid="bulk-backfill-all-bar"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="bulk-success-box"]').text()).toContain('共补齐 2 个月');
      expect(wrapper.find('[data-testid="bulk-backfill-all-btn"]').exists()).toBe(false);
      expect(wrapper.text()).not.toMatch(BANNED_TERM_RE);
      wrapper.unmount();

      // 4. 运行中点击「中止队列」调用 cancel 接口并停止轮询
      vi.clearAllMocks();
      vi.mocked(bulkApi.fetchBulkCollectCatalog).mockResolvedValue(CATALOG);
      vi.mocked(bulkApi.fetchBulkCollectCredentialOptions).mockResolvedValue(CRED_OPTIONS);
      vi.mocked(bulkApi.fetchBulkCollectSchedule).mockResolvedValue(makeSchedule());
      vi.mocked(bulkApi.fetchBulkCollectJobs).mockResolvedValue({ jobs: [job11Missing, job10Missing] });
      vi.mocked(bulkApi.fetchBulkCollectBackfillAllStatus).mockResolvedValue(stRunning1);
      vi.mocked(bulkApi.cancelBulkCollectBackfillAll).mockResolvedValue(
        makeBackfillStatus({
          batch_id: 'bf_test_1',
          running: false,
          cancel_requested: true,
          total: 2,
          completed_count: 0,
          cancelled_count: 2,
        }),
      );

      const wrapCancel = await mountView();
      expect(wrapCancel.find('[data-testid="bulk-backfill-all-bar"]').exists()).toBe(true);
      await wrapCancel.find('[data-testid="bulk-backfill-all-cancel-btn"]').trigger('click');
      await flushPromises();
      expect(bulkApi.cancelBulkCollectBackfillAll).toHaveBeenCalledTimes(1);
      expect(wrapCancel.find('[data-testid="bulk-backfill-all-bar"]').exists()).toBe(false);
      expect(wrapCancel.text()).not.toMatch(BANNED_TERM_RE);
      wrapCancel.unmount();
    } finally {
      vi.useRealTimers();
    }
  });
});
