import { useAuthStore } from '../stores/auth';
import { ApiError } from './client';
import type {
  BulkCollectCatalog,
  BulkCollectCreatePayload,
  BulkCollectJob,
  CredentialOption,
} from '../types/api';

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
    const detail =
      typeof parsed.detail === 'string'
        ? parsed.detail
        : errorCode || `请求失败 (${resp.status})`;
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
  const match = /filename="?([^";]+)"?/i.exec(cd);
  const filename = match?.[1] ? match[1] : fallbackName;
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

export function fetchBulkCollectJobs(limit = 20): Promise<{ jobs: BulkCollectJob[] }> {
  return requestAuthedJson<{ jobs: BulkCollectJob[] }>(`/api/v1/bulk-collect/jobs?limit=${limit}`);
}

export function fetchBulkCollectJob(jobId: string): Promise<BulkCollectJob> {
  return requestAuthedJson<BulkCollectJob>(`/api/v1/bulk-collect/jobs/${encodeURIComponent(jobId)}`);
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
