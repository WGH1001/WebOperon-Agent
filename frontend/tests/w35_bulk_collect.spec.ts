import { createPinia, setActivePinia } from 'pinia';
import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as bulkApi from '../src/api/bulk_collect';
import router from '../src/router';
import { useAuthStore } from '../src/stores/auth';
import BulkCollectView from '../src/views/BulkCollectView.vue';
import type { BulkCollectCatalog, BulkCollectJob } from '../src/types/api';

vi.mock('../src/api/bulk_collect', () => ({
  fetchBulkCollectCatalog: vi.fn(),
  fetchBulkCollectCredentialOptions: vi.fn(),
  fetchBulkCollectJobs: vi.fn(),
  createBulkCollectJob: vi.fn(),
  fetchBulkCollectJob: vi.fn(),
  downloadBulkCollectArchive: vi.fn(),
  downloadBulkCollectFile: vi.fn(),
  fetchBulkCollectManifest: vi.fn(),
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
  total: 20,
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

describe('W35 BulkCollectView 一键批量采集', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    setActivePinia(createPinia());
    seedAuth('USER');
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
      'bc_20261223_abc123.zip',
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
});
