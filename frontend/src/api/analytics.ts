import { useAuthStore } from '../stores/auth';
import { ApiError } from './client';
import type {
  AllowlistHostRule,
  AllowlistProfile,
  AnalyticsSummary,
  AuditTimelineResponse,
  CostSeriesResponse,
  DistilledScriptSummary,
  DistilledScriptVersionDetail,
  HttpTrafficLogListResponse,
  QueryScope,
  TenantCostStatus,
  TenantVaultCredentialCreatePayload,
  TenantVaultCredentialRotatePayload,
  TenantVaultCredentialSummary,
  TierPolicyResponse,
  VaultSummaryResponse,
} from '../types/api';

export interface AnalyticsRangeParams {
  from?: string;
  to?: string;
  /** W13.4：ADMIN 可传 'all' 查看全租户；缺省为本人 own */
  scope?: QueryScope;
}

export interface AuditTimelineQueryParams {
  limit?: number;
  before_seq?: number | null;
  from?: string;
  to?: string;
  task_id?: string;
  event_kind?: string;
  q?: string;
  scope?: QueryScope;
}

/**
 * 金额字符串格式化：严禁通过 Number/parseFloat 转成二进制浮点再格式化。
 */
export function formatRmb(raw: string | null | undefined): string {
  const clean = String(raw ?? '').trim();
  if (!clean) {
    return '¥0.0000';
  }
  return `¥${clean}`;
}

/**
 * 租户估算成本三态单元格格式化：MEASURED 给 ¥金额，UNMETERED 给“未计量”，UNKNOWN 给“—”，绝不用 0 代替未知。
 */
export function formatTenantCostCell(
  cost: string | null | undefined,
  status: TenantCostStatus | undefined,
): string {
  const clean = String(cost ?? '').trim();
  if (status === 'MEASURED' && clean) {
    return formatRmb(clean);
  }
  if (status === 'UNMETERED') {
    return '未计量';
  }
  return '—';
}

/**
 * 租户明细表与部分已计量小计格式化：全量 MEASURED 给 ¥金额；部分已计量给 ¥金额（部分）；否则沿用三态兜底。
 */
export function formatTenantCostDisplay(
  cost: string | null | undefined,
  status: TenantCostStatus | undefined,
  measuredCost?: string | null,
  measuredCount?: number,
): string {
  const clean = String(cost ?? '').trim();
  if (status === 'MEASURED' && clean) {
    return formatRmb(clean);
  }
  const measuredClean = String(measuredCost ?? '').trim();
  if ((measuredCount ?? 0) > 0 && measuredClean) {
    return `${formatRmb(measuredClean)}（部分）`;
  }
  return formatTenantCostCell(cost, status);
}

/**
 * 纯整数字符串解析 4 位小数人民币为万分之一元 BigInt 单位，仅供柱状图高度比例计算。
 */
export function decimalCostToTenThousandths(raw: string | null | undefined): bigint {
  const clean = String(raw ?? '').trim();
  if (!clean || !/^-?\d+(?:\.\d+)?$/.test(clean)) {
    return 0n;
  }
  const neg = clean.startsWith('-');
  const unsigned = neg ? clean.slice(1) : clean;
  const [intPartRaw, fracPartRaw = ''] = unsigned.split('.', 2);
  const fracPadded = `${fracPartRaw}0000`.slice(0, 4);
  const units = BigInt(intPartRaw || '0') * 10000n + BigInt(fracPadded);
  return neg ? -units : units;
}

/**
 * 仅使用整数计数计算百分比字符串（不触碰金额浮点）。
 */
export function formatIntegerPercent(part: number, total: number): string {
  if (!Number.isFinite(total) || total <= 0 || !Number.isFinite(part) || part <= 0) {
    return '0.0%';
  }
  const tenths = Math.round((part * 1000) / total);
  const whole = Math.floor(tenths / 10);
  const rem = tenths % 10;
  return `${whole}.${rem}%`;
}

function formatFastApiErrorDetail(rawDetail: unknown, fallback: string): string {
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
  if (rawDetail && typeof rawDetail === 'object') {
    const rec = rawDetail as Record<string, unknown>;
    if (typeof rec.detail === 'string' && rec.detail.trim()) {
      return rec.detail;
    }
    if (typeof rec.message === 'string' && rec.message.trim()) {
      return rec.message;
    }
  }
  return fallback;
}

async function requestAnalyticsJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  const auth = useAuthStore();
  const headers = new Headers(init.headers);
  if (auth.token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${auth.token}`);
  }
  if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const resp = await fetch(path, { ...init, headers });
  // 网站规则与托管账号写操作的口令再验证失败返回 401，但不应清除当前管理员会话（仅提示再验证失败）。
  if (
    resp.status === 401 &&
    !path.startsWith('/api/v1/tenant/allowlist/') &&
    !path.startsWith('/api/v1/tenant/vault/')
  ) {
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
    const detail = formatFastApiErrorDetail(parsed.detail, `请求失败 (${resp.status})`);
    throw new ApiError(resp.status, detail, errorCode, parsed);
  }
  return parsed as T;
}

function buildRangeQuery(params?: AnalyticsRangeParams, extra?: Record<string, string>): string {
  const qs = new URLSearchParams();
  if (params?.from) {
    qs.set('from', params.from);
  }
  if (params?.to) {
    qs.set('to', params.to);
  }
  if (params?.scope) {
    qs.set('scope', params.scope);
  }
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      if (v) {
        qs.set(k, v);
      }
    }
  }
  const encoded = qs.toString();
  return encoded ? `?${encoded}` : '';
}

export function distillScriptFromTask(payload: {
  task_id: string;
  script_id: string;
  name?: string;
  allow_business_vault_fields?: boolean;
}): Promise<DistilledScriptVersionDetail> {
  return requestAnalyticsJson<DistilledScriptVersionDetail>('/api/v1/scripts/distill', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function fetchScripts(profileId?: string, scope?: QueryScope): Promise<DistilledScriptSummary[]> {
  const qs = new URLSearchParams();
  if (profileId) {
    qs.set('profile_id', profileId);
  }
  if (scope) {
    qs.set('scope', scope);
  }
  const encoded = qs.toString();
  return requestAnalyticsJson<DistilledScriptSummary[]>(`/api/v1/scripts${encoded ? `?${encoded}` : ''}`);
}

export function fetchScriptVersions(scriptId: string): Promise<DistilledScriptVersionDetail[]> {
  return requestAnalyticsJson<DistilledScriptVersionDetail[]>(
    `/api/v1/scripts/${encodeURIComponent(scriptId)}`,
  );
}

export function fetchScriptVersionDetail(
  scriptId: string,
  version: number,
): Promise<DistilledScriptVersionDetail> {
  return requestAnalyticsJson<DistilledScriptVersionDetail>(
    `/api/v1/scripts/${encodeURIComponent(scriptId)}/versions/${encodeURIComponent(String(version))}`,
  );
}

export function approveScriptVersion(
  scriptId: string,
  version: number,
  comment = '',
): Promise<DistilledScriptVersionDetail> {
  return requestAnalyticsJson<DistilledScriptVersionDetail>(
    `/api/v1/scripts/${encodeURIComponent(scriptId)}/versions/${encodeURIComponent(String(version))}/approve`,
    {
      method: 'POST',
      body: JSON.stringify({ comment }),
    },
  );
}

export function rejectScriptVersion(
  scriptId: string,
  version: number,
  comment = '',
): Promise<DistilledScriptVersionDetail> {
  return requestAnalyticsJson<DistilledScriptVersionDetail>(
    `/api/v1/scripts/${encodeURIComponent(scriptId)}/versions/${encodeURIComponent(String(version))}/reject`,
    {
      method: 'POST',
      body: JSON.stringify({ comment }),
    },
  );
}

export function rollbackScriptVersion(
  scriptId: string,
  toVersion: number,
  reason = '',
): Promise<DistilledScriptVersionDetail> {
  return requestAnalyticsJson<DistilledScriptVersionDetail>(
    `/api/v1/scripts/${encodeURIComponent(scriptId)}/rollback`,
    {
      method: 'POST',
      body: JSON.stringify({ to_version: toVersion, reason }),
    },
  );
}

export function renameScript(
  scriptId: string,
  name: string,
): Promise<DistilledScriptSummary> {
  return requestAnalyticsJson<DistilledScriptSummary>(
    `/api/v1/scripts/${encodeURIComponent(scriptId)}`,
    {
      method: 'PATCH',
      body: JSON.stringify({ name }),
    },
  );
}

export function archiveScript(
  scriptId: string,
): Promise<{ status: string; script_id: string }> {
  return requestAnalyticsJson<{ status: string; script_id: string }>(
    `/api/v1/scripts/${encodeURIComponent(scriptId)}`,
    {
      method: 'DELETE',
    },
  );
}

export function fetchAnalyticsSummary(params?: AnalyticsRangeParams): Promise<AnalyticsSummary> {
  return requestAnalyticsJson<AnalyticsSummary>(`/api/v1/analytics/summary${buildRangeQuery(params)}`);
}

export function fetchCostSeries(params?: AnalyticsRangeParams): Promise<CostSeriesResponse> {
  return requestAnalyticsJson<CostSeriesResponse>(
    `/api/v1/analytics/cost-series${buildRangeQuery(params, { granularity: 'day' })}`,
  );
}

export function fetchTierPolicy(): Promise<TierPolicyResponse> {
  return requestAnalyticsJson<TierPolicyResponse>('/api/v1/analytics/tier-policy');
}

export function fetchAuditTimeline(params?: AuditTimelineQueryParams): Promise<AuditTimelineResponse> {
  const qs = new URLSearchParams();
  if (params?.limit !== undefined) {
    qs.set('limit', String(params.limit));
  }
  if (params?.before_seq !== undefined && params.before_seq !== null) {
    qs.set('before_seq', String(params.before_seq));
  }
  if (params?.from) {
    qs.set('from', params.from);
  }
  if (params?.to) {
    qs.set('to', params.to);
  }
  if (params?.task_id) {
    qs.set('task_id', params.task_id);
  }
  if (params?.event_kind) {
    qs.set('event_kind', params.event_kind);
  }
  if (params?.q) {
    qs.set('q', params.q);
  }
  if (params?.scope) {
    qs.set('scope', params.scope);
  }
  const encoded = qs.toString();
  return requestAnalyticsJson<AuditTimelineResponse>(
    `/api/v1/audit/timeline${encoded ? `?${encoded}` : ''}`,
  );
}

export function fetchVaultSummary(profileId?: string): Promise<VaultSummaryResponse> {
  const qs = profileId ? `?profile_id=${encodeURIComponent(profileId)}` : '';
  return requestAnalyticsJson<VaultSummaryResponse>(`/api/v1/vault/summary${qs}`);
}

export function fetchAllowlistProfiles(): Promise<AllowlistProfile[]> {
  return requestAnalyticsJson<AllowlistProfile[]>('/api/v1/allowlist/profiles');
}

export interface TenantAllowlistProfileWritePayload {
  current_password: string;
  profile_id: string;
  name: string;
  track: 'live_demo' | 'customer_prod';
  valid_days: number;
  allowed_hosts: AllowlistHostRule[];
  auth_redirect_hosts: AllowlistHostRule[];
  path_prefixes: string[];
  default_start_url?: string;
  authorization_id?: string | null;
  grantee_role?: 'USER' | 'ADMIN';
}

export function createTenantAllowlistProfile(
  payload: TenantAllowlistProfileWritePayload,
): Promise<AllowlistProfile> {
  return requestAnalyticsJson<AllowlistProfile>('/api/v1/tenant/allowlist/profiles', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function updateTenantAllowlistProfile(
  profileId: string,
  payload: TenantAllowlistProfileWritePayload,
): Promise<AllowlistProfile> {
  return requestAnalyticsJson<AllowlistProfile>(
    `/api/v1/tenant/allowlist/profiles/${encodeURIComponent(profileId)}`,
    { method: 'PUT', body: JSON.stringify(payload) },
  );
}

export function disableTenantAllowlistProfile(
  profileId: string,
  currentPassword: string,
): Promise<AllowlistProfile> {
  return requestAnalyticsJson<AllowlistProfile>(
    `/api/v1/tenant/allowlist/profiles/${encodeURIComponent(profileId)}/disable`,
    { method: 'POST', body: JSON.stringify({ current_password: currentPassword }) },
  );
}

export function enableTenantAllowlistProfile(
  profileId: string,
  currentPassword: string,
): Promise<AllowlistProfile> {
  return requestAnalyticsJson<AllowlistProfile>(
    `/api/v1/tenant/allowlist/profiles/${encodeURIComponent(profileId)}/enable`,
    { method: 'POST', body: JSON.stringify({ current_password: currentPassword }) },
  );
}

export interface AllowlistCheckResult {
  allowed: boolean;
  profile_id: string;
  matched_scope: string;
  reason: string;
}

export function checkAllowlistUrl(
  profileId: string,
  url: string,
  context: 'navigation' | 'auth_redirect' | 'api_call' = 'navigation',
): Promise<AllowlistCheckResult> {
  return requestAnalyticsJson<AllowlistCheckResult>('/api/v1/allowlist/check', {
    method: 'POST',
    body: JSON.stringify({ profile_id: profileId, url, context }),
  });
}

export function createTenantVaultCredential(
  payload: TenantVaultCredentialCreatePayload,
): Promise<TenantVaultCredentialSummary> {
  return requestAnalyticsJson<TenantVaultCredentialSummary>('/api/v1/tenant/vault/credentials', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function rotateTenantVaultCredential(
  credentialId: string,
  payload: TenantVaultCredentialRotatePayload,
): Promise<TenantVaultCredentialSummary> {
  return requestAnalyticsJson<TenantVaultCredentialSummary>(
    `/api/v1/tenant/vault/credentials/${encodeURIComponent(credentialId)}/rotate`,
    { method: 'POST', body: JSON.stringify(payload) },
  );
}

export function revokeTenantVaultCredential(
  credentialId: string,
  currentPassword: string,
): Promise<{ credential_id: string; revoked: boolean }> {
  return requestAnalyticsJson<{ credential_id: string; revoked: boolean }>(
    `/api/v1/tenant/vault/credentials/${encodeURIComponent(credentialId)}/revoke`,
    { method: 'POST', body: JSON.stringify({ current_password: currentPassword }) },
  );
}

export async function fetchAuditFrameBlobUrl(taskId: string, frameId: string): Promise<string> {
  const auth = useAuthStore();
  const headers = new Headers();
  if (auth.token) {
    headers.set('Authorization', `Bearer ${auth.token}`);
  }
  const resp = await fetch(
    `/api/v1/audit/tasks/${encodeURIComponent(taskId)}/frames/${encodeURIComponent(frameId)}`,
    { headers },
  );
  if (resp.status === 401) {
    auth.clearSession();
  }
  if (!resp.ok) {
    let detail = `加载脱敏画面失败 (${resp.status})`;
    let errorCode = '';
    try {
      const parsed = (await resp.json()) as Record<string, unknown>;
      const nested = parsed.detail as Record<string, unknown> | string | undefined;
      if (typeof nested === 'string') {
        detail = nested;
      } else if (nested && typeof nested === 'object') {
        detail = typeof nested.detail === 'string' ? nested.detail : detail;
        errorCode = typeof nested.error_code === 'string' ? nested.error_code : '';
      }
    } catch {
      // ignore non-json body
    }
    throw new ApiError(resp.status, detail, errorCode);
  }
  const blob = await resp.blob();
  return URL.createObjectURL(blob);
}

export interface TrafficLogQueryParams {
  path_prefix?: string;
  method?: string;
  status_code?: number;
  from?: string;
  to?: string;
  limit?: number;
  offset?: number;
}

export function fetchTrafficLogs(params?: TrafficLogQueryParams): Promise<HttpTrafficLogListResponse> {
  const qs = new URLSearchParams();
  if (params?.path_prefix) {
    qs.set('path_prefix', params.path_prefix);
  }
  if (params?.method) {
    qs.set('method', params.method);
  }
  if (params?.status_code !== undefined) {
    qs.set('status_code', String(params.status_code));
  }
  if (params?.from) {
    qs.set('from', params.from);
  }
  if (params?.to) {
    qs.set('to', params.to);
  }
  if (params?.limit !== undefined) {
    qs.set('limit', String(params.limit));
  }
  if (params?.offset !== undefined) {
    qs.set('offset', String(params.offset));
  }
  const encoded = qs.toString();
  return requestAnalyticsJson<HttpTrafficLogListResponse>(
    `/api/v1/audit/traffic-logs${encoded ? `?${encoded}` : ''}`,
  );
}
