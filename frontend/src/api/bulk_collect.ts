import { useAuthStore } from '../stores/auth';
import { ApiError } from './client';
import type {
  BulkCollectBackfillAllStatus,
  BulkCollectCatalog,
  BulkCollectCleanupResult,
  BulkCollectCreatePayload,
  BulkCollectDeleteResult,
  BulkCollectJob,
  BulkCollectRetryMode,
  BulkCollectSchedule,
  BulkCollectScheduleRunNowResponse,
  BulkCollectScheduleUpdatePayload,
  CredentialOption,
} from '../types/api';

function formatDetailError(rawDetail: unknown, fallback: string): string {
  if (typeof rawDetail === 'string' && rawDetail.trim()) {
    return rawDetail;
  }
  if (Array.isArray(rawDetail) && rawDetail.length > 0) {
    const parts = rawDetail
      .map((item) => {
        if (typeof item === 'string') {
          return item.trim();
        }
        if (item && typeof item === 'object') {
          const rec = item as Record<string, unknown>;
          const msg = typeof rec.msg === 'string' ? rec.msg.trim() : '';
          const locRaw = Array.isArray(rec.loc) ? rec.loc : [];
          const locClean =
            locRaw.length > 1 && ['body', 'query', 'path'].includes(String(locRaw[0]))
              ? locRaw.slice(1)
              : locRaw;
          const field = locClean.map((seg) => String(seg)).join('.');
          if (field && msg) {
            return `${field}: ${msg}`;
          }
          return msg || field;
        }
        return '';
      })
      .filter(Boolean);
    if (parts.length > 0) {
      return parts.join('；');
    }
  }
  return fallback;
}

async function requestAuthedJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  const auth = useAuthStore();
  const headers = new Headers(init.headers);
  if (auth.token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${auth.token}`);
  }
  if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const resp = await fetch(path, { ...init, headers });
  if (resp.status === 401) {
    auth.clearSession();
  }
  const rawText = await resp.text();
  let parsed: Record<string, unknown> = {};
  if (rawText) {
    try {
      parsed = JSON.parse(rawText) as Record<string, unknown>;
    } catch {
      parsed = { detail: rawText };
    }
  }
  if (!resp.ok) {
    const errorCode = typeof parsed.error_code === 'string' ? parsed.error_code : '';
    const detail = formatDetailError(parsed.detail, errorCode || `请求失败 (${resp.status})`);
    throw new ApiError(resp.status, detail, errorCode, parsed);
  }
  return parsed as T;
}

async function fetchAuthedBlob(path: string, fallbackName: string): Promise<{ blob: Blob; filename: string }> {
  const auth = useAuthStore();
  const headers = new Headers();
  if (auth.token) {
    headers.set('Authorization', `Bearer ${auth.token}`);
  }
  const resp = await fetch(path, { headers });
  if (resp.status === 401) {
    auth.clearSession();
  }
  if (!resp.ok) {
    const txt = await resp.text();
    let parsed: Record<string, unknown> = {};
    try {
      parsed = JSON.parse(txt) as Record<string, unknown>;
    } catch {
      parsed = { detail: txt };
    }
    const code = typeof parsed.error_code === 'string' ? parsed.error_code : '';
    const msg = typeof parsed.detail === 'string' ? parsed.detail : `下载失败 (${resp.status})`;
    throw new ApiError(resp.status, msg, code, parsed);
  }
  const cd = resp.headers.get('Content-Disposition') || '';
  const utf8Match = /filename\*=UTF-8''([^;]+)/i.exec(cd);
  let filename = fallbackName;
  if (utf8Match?.[1]) {
    try {
      filename = decodeURIComponent(utf8Match[1].trim());
    } catch {
      filename = fallbackName;
    }
  } else {
    const match = /filename="?([^";]+)"?/i.exec(cd);
    if (match?.[1]) {
      filename = match[1];
    }
  }
  const blob = await resp.blob();
  return { blob, filename };
}

export function fetchBulkCollectCatalog(): Promise<BulkCollectCatalog> {
  return requestAuthedJson<BulkCollectCatalog>('/api/v1/bulk-collect/catalog');
}

export function fetchBulkCollectCredentialOptions(): Promise<CredentialOption[]> {
  return requestAuthedJson<CredentialOption[]>('/api/v1/tasks/credential-options');
}

export function createBulkCollectJob(payload: BulkCollectCreatePayload): Promise<BulkCollectJob> {
  return requestAuthedJson<BulkCollectJob>('/api/v1/bulk-collect/jobs', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function fetchBulkCollectJobs(limit = 100): Promise<{ jobs: BulkCollectJob[] }> {
  return requestAuthedJson<{ jobs: BulkCollectJob[] }>(`/api/v1/bulk-collect/jobs?limit=${limit}`);
}

export function fetchBulkCollectJob(jobId: string): Promise<BulkCollectJob> {
  return requestAuthedJson<BulkCollectJob>(`/api/v1/bulk-collect/jobs/${encodeURIComponent(jobId)}`);
}

export function cancelBulkCollectJob(jobId: string): Promise<BulkCollectJob> {
  return requestAuthedJson<BulkCollectJob>(
    `/api/v1/bulk-collect/jobs/${encodeURIComponent(jobId)}/cancel`,
    { method: 'POST' },
  );
}

export interface BulkCollectRetryOptions {
  reportKeys?: string[];
  credentials?: {
    bi: string;
    pos: string;
    ec: string;
  };
}

export function retryBulkCollectJob(
  jobId: string,
  mode: BulkCollectRetryMode = 'failed_only',
  options?: BulkCollectRetryOptions,
): Promise<BulkCollectJob> {
  const body: Record<string, unknown> = { mode };
  if (options?.reportKeys && options.reportKeys.length > 0) {
    body.report_keys = options.reportKeys;
  }
  if (options?.credentials) {
    body.credentials = options.credentials;
  }
  return requestAuthedJson<BulkCollectJob>(
    `/api/v1/bulk-collect/jobs/${encodeURIComponent(jobId)}/retry`,
    {
      method: 'POST',
      body: JSON.stringify(body),
    },
  );
}

export function deleteBulkCollectJob(
  jobId: string,
  deleteFiles = false,
): Promise<BulkCollectDeleteResult> {
  const qs = deleteFiles ? '?delete_files=true' : '';
  return requestAuthedJson<BulkCollectDeleteResult>(
    `/api/v1/bulk-collect/jobs/${encodeURIComponent(jobId)}${qs}`,
    { method: 'DELETE' },
  );
}

export function cleanupBulkCollectJobs(dryRun = true): Promise<BulkCollectCleanupResult> {
  return requestAuthedJson<BulkCollectCleanupResult>('/api/v1/bulk-collect/cleanup', {
    method: 'POST',
    body: JSON.stringify({ dry_run: dryRun }),
  });
}

export function startBulkCollectBackfillAll(
  credentials?: { bi: string; pos: string; ec: string },
): Promise<BulkCollectBackfillAllStatus> {
  const body = credentials ? { credentials } : {};
  return requestAuthedJson<BulkCollectBackfillAllStatus>(
    '/api/v1/bulk-collect/backfill-missing-all',
    {
      method: 'POST',
      body: JSON.stringify(body),
    },
  );
}

export function fetchBulkCollectBackfillAllStatus(): Promise<BulkCollectBackfillAllStatus> {
  return requestAuthedJson<BulkCollectBackfillAllStatus>(
    '/api/v1/bulk-collect/backfill-missing-all/status',
  );
}

export function cancelBulkCollectBackfillAll(): Promise<BulkCollectBackfillAllStatus> {
  return requestAuthedJson<BulkCollectBackfillAllStatus>(
    '/api/v1/bulk-collect/backfill-missing-all/cancel',
    { method: 'POST' },
  );
}

export function fetchBulkCollectManifest(jobId: string): Promise<Record<string, unknown>> {
  return requestAuthedJson<Record<string, unknown>>(
    `/api/v1/bulk-collect/jobs/${encodeURIComponent(jobId)}/manifest`,
  );
}

export function downloadBulkCollectArchive(
  jobId: string,
  fallbackName = 'bulk_collect.zip',
): Promise<{ blob: Blob; filename: string }> {
  return fetchAuthedBlob(
    `/api/v1/bulk-collect/jobs/${encodeURIComponent(jobId)}/archive.zip`,
    fallbackName,
  );
}

export function downloadBulkCollectFile(
  jobId: string,
  reportKey: string,
  fallbackName = 'report.xlsx',
): Promise<{ blob: Blob; filename: string }> {
  return fetchAuthedBlob(
    `/api/v1/bulk-collect/jobs/${encodeURIComponent(jobId)}/files/${encodeURIComponent(reportKey)}`,
    fallbackName,
  );
}

export function fetchBulkCollectSchedule(): Promise<BulkCollectSchedule> {
  return requestAuthedJson<BulkCollectSchedule>('/api/v1/bulk-collect/schedule');
}

export function updateBulkCollectSchedule(
  payload: BulkCollectScheduleUpdatePayload,
): Promise<BulkCollectSchedule> {
  return requestAuthedJson<BulkCollectSchedule>('/api/v1/bulk-collect/schedule', {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export function runBulkCollectScheduleNow(): Promise<BulkCollectScheduleRunNowResponse> {
  return requestAuthedJson<BulkCollectScheduleRunNowResponse>(
    '/api/v1/bulk-collect/schedule/run-now',
    { method: 'POST' },
  );
}
