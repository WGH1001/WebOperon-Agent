import { useAuthStore } from '../stores/auth';
import { ApiError } from './client';
import type {
  AdminUserModelConfigListResponse,
  AllowlistProfile,
  ApprovalDecisionResponse,
  ApprovalDetail,
  ApprovalSummary,
  BatchItem,
  BatchJobDetail,
  BatchListQuery,
  BatchListResponse,
  BatchPreviewResponse,
  BatchResumeRequest,
  CredentialOption,
  DistilledScriptSummary,
  ExportFormat,
  ParkedSnapshotResponse,
  QueryScope,
  TenantModelCatalogResponse,
  TenantModelConfigResponse,
  TenantModelConfigUpdateRequest,
  TenantModelProbeRequest,
  TenantModelProbeResponse,
  UserModelConfigResponse,
  UserModelConfigUpdateRequest,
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
    const msg = typeof parsed.detail === 'string' ? parsed.detail : `导出失败 (${resp.status})`;
    throw new ApiError(resp.status, msg, code, parsed);
  }

  const cd = resp.headers.get('Content-Disposition') || '';
  const match = /filename="?([^";]+)"?/i.exec(cd);
  const filename = match?.[1] ? match[1] : fallbackName;
  const blob = await resp.blob();
  return { blob, filename };
}

export function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function isExportableAuditTaskId(taskId: string | null | undefined): boolean {
  const clean = String(taskId ?? '').trim();
  if (!clean) {
    return false;
  }
  if (
    clean.startsWith('model_config:') ||
    clean.startsWith('script-gov:') ||
    clean.startsWith('script:') ||
    clean.startsWith('batch:') ||
    clean.startsWith('admin-') ||
    clean.startsWith('owner-violation:') ||
    clean.startsWith('sec_allowlist_') ||
    clean === 'cross-tenant-probe'
  ) {
    return false;
  }
  return true;
}

// ---------- W12.5 模型配置治理 API ----------

export function fetchModelCatalog(): Promise<TenantModelCatalogResponse> {
  return requestAuthedJson<TenantModelCatalogResponse>('/api/v1/tenant/model-catalog');
}

export function fetchTenantModelConfig(): Promise<TenantModelConfigResponse> {
  return requestAuthedJson<TenantModelConfigResponse>('/api/v1/tenant/model-config');
}

export function updateTenantModelConfig(
  payload: TenantModelConfigUpdateRequest,
): Promise<TenantModelConfigResponse> {
  return requestAuthedJson<TenantModelConfigResponse>('/api/v1/tenant/model-config', {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export function deleteTenantModelConfig(): Promise<TenantModelConfigResponse> {
  return requestAuthedJson<TenantModelConfigResponse>('/api/v1/tenant/model-config', {
    method: 'DELETE',
  });
}

export function probeTenantModelConfig(
  payload: TenantModelProbeRequest,
): Promise<TenantModelProbeResponse> {
  return requestAuthedJson<TenantModelProbeResponse>('/api/v1/tenant/model-config/probe', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

// ---------- W13.5 个人模型配置与管理员按用户管理 API ----------

export function fetchUserModelConfig(): Promise<UserModelConfigResponse> {
  return requestAuthedJson<UserModelConfigResponse>('/api/v1/user/model-config');
}

export function updateUserModelConfig(
  payload: UserModelConfigUpdateRequest,
): Promise<UserModelConfigResponse> {
  return requestAuthedJson<UserModelConfigResponse>('/api/v1/user/model-config', {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export function deleteUserModelConfig(): Promise<UserModelConfigResponse> {
  return requestAuthedJson<UserModelConfigResponse>('/api/v1/user/model-config', {
    method: 'DELETE',
  });
}

export function probeUserModelConfig(
  payload: TenantModelProbeRequest,
): Promise<TenantModelProbeResponse> {
  return requestAuthedJson<TenantModelProbeResponse>('/api/v1/user/model-config/probe', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function fetchAdminUserModelConfigs(
  limit = 50,
  offset = 0,
): Promise<AdminUserModelConfigListResponse> {
  const qs = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return requestAuthedJson<AdminUserModelConfigListResponse>(
    `/api/v1/tenant/user-model-configs?${qs.toString()}`,
  );
}

export function fetchAdminUserModelConfig(userId: string): Promise<UserModelConfigResponse> {
  return requestAuthedJson<UserModelConfigResponse>(
    `/api/v1/tenant/user-model-configs/${encodeURIComponent(userId)}`,
  );
}

export function updateAdminUserModelConfig(
  userId: string,
  payload: TenantModelConfigUpdateRequest,
): Promise<UserModelConfigResponse> {
  return requestAuthedJson<UserModelConfigResponse>(
    `/api/v1/tenant/user-model-configs/${encodeURIComponent(userId)}`,
    {
      method: 'PUT',
      body: JSON.stringify(payload),
    },
  );
}

export function deleteAdminUserModelConfig(userId: string): Promise<UserModelConfigResponse> {
  return requestAuthedJson<UserModelConfigResponse>(
    `/api/v1/tenant/user-model-configs/${encodeURIComponent(userId)}`,
    {
      method: 'DELETE',
    },
  );
}

// ---------- W13 批量队列、停靠快照重放与导出 API ----------

export function fetchBatchProfiles(): Promise<AllowlistProfile[]> {
  return requestAuthedJson<AllowlistProfile[]>('/api/v1/allowlist/profiles');
}

export function fetchBatchCredentials(profileId?: string): Promise<CredentialOption[]> {
  const query = profileId ? `?profile_id=${encodeURIComponent(profileId)}` : '';
  return requestAuthedJson<CredentialOption[]>(`/api/v1/tasks/credential-options${query}`);
}

export function fetchBatchScripts(profileId?: string): Promise<DistilledScriptSummary[]> {
  const query = profileId ? `?profile_id=${encodeURIComponent(profileId)}` : '';
  return requestAuthedJson<DistilledScriptSummary[]>(`/api/v1/scripts${query}`);
}

export function previewBatchUpload(formData: FormData): Promise<BatchPreviewResponse> {
  return requestAuthedJson<BatchPreviewResponse>('/api/v1/batches/preview', {
    method: 'POST',
    body: formData,
  });
}

export function createBatchJob(formData: FormData): Promise<BatchJobDetail> {
  return requestAuthedJson<BatchJobDetail>('/api/v1/batches', {
    method: 'POST',
    body: formData,
  });
}

/** W13.4：ADMIN 可传 scope=all 查看全租户批次；缺省为本人 own */
export function fetchBatches(
  limit = 50,
  offset = 0,
  scope?: QueryScope,
  params?: BatchListQuery,
): Promise<BatchListResponse> {
  const qs = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (scope) {
    qs.set('scope', scope);
  }
  if (params?.q) {
    qs.set('q', params.q);
  }
  if (params?.status) {
    qs.set('status', params.status);
  }
  if (params?.sort_by) {
    qs.set('sort_by', params.sort_by);
  }
  if (params?.sort_order) {
    qs.set('sort_order', params.sort_order);
  }
  return requestAuthedJson<BatchListResponse>(`/api/v1/batches?${qs.toString()}`);
}

export function fetchBatchDetail(batchId: string, limit = 100, offset = 0): Promise<BatchJobDetail> {
  return requestAuthedJson<BatchJobDetail>(
    `/api/v1/batches/${encodeURIComponent(batchId)}?limit=${limit}&offset=${offset}`,
  );
}

export function resumeBatchJob(batchId: string, payload: BatchResumeRequest = {}): Promise<BatchJobDetail> {
  return requestAuthedJson<BatchJobDetail>(`/api/v1/batches/${encodeURIComponent(batchId)}/resume`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function cancelBatchJob(batchId: string): Promise<BatchJobDetail> {
  return requestAuthedJson<BatchJobDetail>(`/api/v1/batches/${encodeURIComponent(batchId)}/cancel`, {
    method: 'POST',
  });
}

export function replayBatchItem(batchId: string, rowIndex: number): Promise<BatchItem> {
  return requestAuthedJson<BatchItem>(
    `/api/v1/batches/${encodeURIComponent(batchId)}/items/${rowIndex}/replay?wait_for_completion=false`,
    { method: 'POST' },
  );
}

export function fetchParkedSnapshot(batchId: string, rowIndex: number): Promise<ParkedSnapshotResponse> {
  return requestAuthedJson<ParkedSnapshotResponse>(
    `/api/v1/batches/${encodeURIComponent(batchId)}/items/${rowIndex}/parked-snapshot`,
  );
}

export function fetchPendingApprovalsForBatch(): Promise<ApprovalSummary[]> {
  return requestAuthedJson<ApprovalSummary[]>('/api/v1/approvals/pending');
}

export function fetchApprovalDetailForBatch(approvalId: string): Promise<ApprovalDetail> {
  return requestAuthedJson<ApprovalDetail>(`/api/v1/approvals/${encodeURIComponent(approvalId)}`);
}

export function decideApprovalForBatch(
  approvalId: string,
  decision: 'APPROVE' | 'REJECT',
  comment: string,
  waitForCompletion = false,
): Promise<ApprovalDecisionResponse> {
  return requestAuthedJson<ApprovalDecisionResponse>(
    `/api/v1/approvals/${encodeURIComponent(approvalId)}/decision?wait_for_completion=${waitForCompletion ? 'true' : 'false'}`,
    {
      method: 'POST',
      body: JSON.stringify({ decision, comment }),
    },
  );
}

export async function downloadTaskAuditReport(
  taskId: string,
  format: ExportFormat,
): Promise<{ blob: Blob; filename: string }> {
  return fetchAuthedBlob(
    `/api/v1/audit/tasks/${encodeURIComponent(taskId)}/export?format=${encodeURIComponent(format)}`,
    `audit_${taskId}.${format}`,
  );
}

export async function downloadBatchAuditReport(
  batchId: string,
  format: ExportFormat,
): Promise<{ blob: Blob; filename: string }> {
  return fetchAuthedBlob(
    `/api/v1/batches/${encodeURIComponent(batchId)}/export?format=${encodeURIComponent(format)}`,
    `audit_${batchId}.${format}`,
  );
}
