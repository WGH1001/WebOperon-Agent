import type {
  AllowlistProfile,
  ApprovalDecisionResponse,
  ApprovalDetail,
  ApprovalSummary,
  CaptchaResponse,
  ChangePasswordRequest,
  ChangePasswordResponse,
  CreateUserRequest,
  CredentialOption,
  DictionaryType,
  DistilledScriptSummary,
  ExecutionStrategy,
  LoginOptionsResponse,
  NotificationCategory,
  NotificationItem,
  NotificationListResponse,
  ParentOrchestrationDetail,
  QueryScope,
  StreamTicketResponse,
  TaskListQuery,
  TaskSummary,
  TenantBranding,
  TenantBrandingUpdateRequest,
  TenantDictionaryCreateRequest,
  TenantDictionaryItem,
  TenantDictionaryUpdateRequest,
  TenantPolicy,
  TenantPolicyUpdateRequest,
  TenantUserListQuery,
  TaskAuditBundleResponse,
  TaskDownloadsResponse,
  TierMode,
  TokenResponse,
  UpdateUserRequest,
  UserProfile,
} from '../types/api';

function buildQuery(params: Record<string, string | undefined>): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v) {
      qs.set(k, v);
    }
  }
  const text = qs.toString();
  return text ? `?${text}` : '';
}

export class ApiError extends Error {
  status: number;
  errorCode: string;
  newApprovalId?: string;
  rawBody: Record<string, unknown>;

  constructor(
    status: number,
    message: string,
    errorCode = '',
    rawBody: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.errorCode = errorCode;
    this.rawBody = rawBody;
    if (typeof rawBody.new_approval_id === 'string' && rawBody.new_approval_id) {
      this.newApprovalId = rawBody.new_approval_id;
    }
  }
}

export interface CreateTaskFormPayload {
  instruction: string;
  profile_id: string;
  start_url: string;
  credential_id: string;
  tier: TierMode;
  category_code?: string;
  files: File[];
  script_id?: string;
  script_params?: Record<string, string>;
  execution_strategy?: ExecutionStrategy;
  wait_for_initial_pause?: boolean;
  download_subdir?: string;
  unlimited_budget?: boolean;
}

export class ApiClient {
  private getToken: () => string | null;
  private onUnauthorized: () => void;

  constructor(getToken: () => string | null, onUnauthorized: () => void) {
    this.getToken = getToken;
    this.onUnauthorized = onUnauthorized;
  }

  private async requestJson<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers);
    const token = this.getToken();
    if (token && !headers.has('Authorization')) {
      headers.set('Authorization', `Bearer ${token}`);
    }
    if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }

    const resp = await fetch(path, {
      ...init,
      headers,
    });

    if (
      resp.status === 401 &&
      path !== '/api/v1/auth/login' &&
      path !== '/api/v1/auth/demo-login' &&
      path !== '/api/v1/auth/change-password'
    ) {
      this.onUnauthorized();
    }

    const text = await resp.text();
    let parsed: Record<string, unknown> = {};
    if (text) {
      try {
        parsed = JSON.parse(text) as Record<string, unknown>;
      } catch {
        parsed = { detail: text };
      }
    }

    if (!resp.ok) {
      const errorCode = typeof parsed.error_code === 'string' ? parsed.error_code : '';
      const detail =
        typeof parsed.detail === 'string'
          ? parsed.detail
          : `请求失败 (${resp.status})`;
      throw new ApiError(resp.status, detail, errorCode, parsed);
    }

    return parsed as T;
  }

  login(
    tenantId: string,
    username: string,
    password: string,
    options?: {
      captcha_id?: string;
      captcha_code?: string;
      agreement_accepted?: boolean;
    },
  ): Promise<TokenResponse> {
    const body: Record<string, unknown> = {
      tenant_id: tenantId,
      username,
      password,
    };
    if (options?.captcha_id !== undefined) {
      body.captcha_id = options.captcha_id;
    }
    if (options?.captcha_code !== undefined) {
      body.captcha_code = options.captcha_code;
    }
    if (options?.agreement_accepted !== undefined) {
      body.agreement_accepted = options.agreement_accepted;
    }
    return this.requestJson<TokenResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  getLoginOptions(tenantId?: string): Promise<LoginOptionsResponse> {
    const cleanTid = String(tenantId ?? '').trim();
    const qs = cleanTid ? `?tenant_id=${encodeURIComponent(cleanTid)}` : '';
    return this.requestJson<LoginOptionsResponse>(`/api/v1/auth/login-options${qs}`);
  }

  getCaptcha(): Promise<CaptchaResponse> {
    return this.requestJson<CaptchaResponse>('/api/v1/auth/captcha');
  }

  changePassword(payload: ChangePasswordRequest): Promise<ChangePasswordResponse> {
    return this.requestJson<ChangePasswordResponse>('/api/v1/auth/change-password', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  demoLogin(username: string): Promise<TokenResponse> {
    return this.requestJson<TokenResponse>('/api/v1/auth/demo-login', {
      method: 'POST',
      body: JSON.stringify({
        username,
      }),
    });
  }

  getMe(): Promise<UserProfile> {
    return this.requestJson<UserProfile>('/api/v1/auth/me');
  }

  issueStreamTicket(taskId: string, channel: 'sse' | 'ws'): Promise<StreamTicketResponse> {
    return this.requestJson<StreamTicketResponse>('/api/v1/auth/stream-ticket', {
      method: 'POST',
      body: JSON.stringify({
        task_id: taskId,
        channel,
      }),
    });
  }

  listAllowlistProfiles(): Promise<AllowlistProfile[]> {
    return this.requestJson<AllowlistProfile[]>('/api/v1/allowlist/profiles');
  }

  listCredentialOptions(profileId?: string): Promise<CredentialOption[]> {
    const query = profileId ? `?profile_id=${encodeURIComponent(profileId)}` : '';
    return this.requestJson<CredentialOption[]>(`/api/v1/tasks/credential-options${query}`);
  }

  listTasks(statusFilter?: string, scope?: QueryScope, params?: TaskListQuery): Promise<TaskSummary[]> {
    const query = buildQuery({
      status_filter: statusFilter || params?.status_filter,
      scope: scope || params?.scope,
      q: params?.q,
      category_code: params?.category_code,
      sort_by: params?.sort_by,
      sort_order: params?.sort_order,
    });
    return this.requestJson<TaskSummary[]>(`/api/v1/tasks${query}`);
  }

  listScripts(profileId?: string, scope?: QueryScope): Promise<DistilledScriptSummary[]> {
    const query = buildQuery({ profile_id: profileId, scope });
    return this.requestJson<DistilledScriptSummary[]>(`/api/v1/scripts${query}`);
  }

  getTenantPolicy(): Promise<TenantPolicy> {
    return this.requestJson<TenantPolicy>('/api/v1/tenant/policy');
  }

  updateTenantPolicy(payload: TenantPolicyUpdateRequest): Promise<TenantPolicy> {
    return this.requestJson<TenantPolicy>('/api/v1/tenant/policy', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  }

  listTenantUsers(params?: TenantUserListQuery): Promise<UserProfile[]> {
    const query = buildQuery({
      q: params?.q,
      role: params?.role || undefined,
      active:
        params?.active === null || params?.active === undefined ? undefined : String(params.active),
      department_code: params?.department_code,
      sort_by: params?.sort_by,
      sort_order: params?.sort_order,
    });
    return this.requestJson<UserProfile[]>(`/api/v1/tenant/users${query}`);
  }

  createTenantUser(payload: CreateUserRequest): Promise<UserProfile> {
    return this.requestJson<UserProfile>('/api/v1/tenant/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  updateTenantUser(userId: string, payload: UpdateUserRequest): Promise<UserProfile> {
    return this.requestJson<UserProfile>(`/api/v1/tenant/users/${encodeURIComponent(userId)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  }

  resetTenantUserPassword(userId: string, newPassword: string): Promise<UserProfile> {
    return this.requestJson<UserProfile>(
      `/api/v1/tenant/users/${encodeURIComponent(userId)}/reset-password`,
      {
        method: 'POST',
        body: JSON.stringify({ new_password: newPassword }),
      },
    );
  }

  getTask(taskId: string): Promise<TaskSummary> {
    return this.requestJson<TaskSummary>(`/api/v1/tasks/${encodeURIComponent(taskId)}`);
  }

  getTaskSubtasks(parentId: string): Promise<ParentOrchestrationDetail> {
    return this.requestJson<ParentOrchestrationDetail>(
      `/api/v1/tasks/${encodeURIComponent(parentId)}/subtasks`,
    );
  }

  listTaskDownloads(taskId: string): Promise<TaskDownloadsResponse> {
    return this.requestJson<TaskDownloadsResponse>(
      `/api/v1/tasks/${encodeURIComponent(taskId)}/downloads`,
    );
  }

  private async requestBlob(path: string): Promise<Blob> {
    const headers = new Headers();
    const token = this.getToken();
    if (token) {
      headers.set('Authorization', `Bearer ${token}`);
    }
    const resp = await fetch(path, { method: 'GET', headers });
    if (resp.status === 401) {
      this.onUnauthorized();
      throw new ApiError('登录已失效，请重新登录', 401, 'UNAUTHORIZED');
    }
    if (!resp.ok) {
      let detail = `下载失败（HTTP ${resp.status}）`;
      try {
        const body = (await resp.json()) as Record<string, unknown>;
        if (typeof body.detail === 'string' && body.detail) {
          detail = body.detail;
        }
      } catch {
        // 非 JSON 错误体忽略
      }
      throw new ApiError(detail, resp.status, 'DOWNLOAD_FAILED');
    }
    return resp.blob();
  }

  fetchTaskDownloadBlob(taskId: string, fileId: string): Promise<Blob> {
    return this.requestBlob(
      `/api/v1/tasks/${encodeURIComponent(taskId)}/downloads/${encodeURIComponent(fileId)}`,
    );
  }

  fetchTaskDownloadsZipBlob(taskId: string): Promise<Blob> {
    return this.requestBlob(
      `/api/v1/tasks/${encodeURIComponent(taskId)}/downloads/archive.zip`,
    );
  }

  getTaskAuditBundle(taskId: string): Promise<TaskAuditBundleResponse> {
    return this.requestJson<TaskAuditBundleResponse>(
      `/api/v1/audit/tasks/${encodeURIComponent(taskId)}`,
    );
  }

  async createTask(payload: CreateTaskFormPayload): Promise<TaskSummary> {
    const fd = new FormData();
    fd.append('instruction', payload.instruction);
    fd.append('profile_id', payload.profile_id);
    fd.append('start_url', payload.start_url);
    fd.append('credential_id', payload.credential_id);
    fd.append('tier', payload.tier);
    if (payload.category_code) {
      fd.append('category_code', payload.category_code);
    }
    fd.append('wait_for_initial_pause', payload.wait_for_initial_pause === true ? 'true' : 'false');
    if (payload.script_id) {
      fd.append('script_id', payload.script_id);
    }
    if (payload.script_params && Object.keys(payload.script_params).length > 0) {
      fd.append('script_params', JSON.stringify(payload.script_params));
    }
    if (payload.execution_strategy) {
      fd.append('execution_strategy', payload.execution_strategy);
    }
    if (payload.download_subdir && payload.download_subdir.trim()) {
      fd.append('download_subdir', payload.download_subdir.trim());
    }
    if (payload.unlimited_budget) {
      fd.append('unlimited_budget', 'true');
    }
    for (const file of payload.files) {
      fd.append('files', file, file.name);
    }
    const res = await this.requestJson<{ task: TaskSummary }>('/api/v1/tasks', {
      method: 'POST',
      body: fd,
    });
    return res.task;
  }

  async clarifyTask(
    taskId: string,
    answers: Record<string, string> | string,
    files: File[] = [],
    waitForCompletion = false,
  ): Promise<TaskSummary> {
    const waitQuery = `wait_for_completion=${waitForCompletion ? 'true' : 'false'}`;
    if (files.length === 0) {
      const res = await this.requestJson<{ task: TaskSummary }>(
        `/api/v1/tasks/${encodeURIComponent(taskId)}/clarify?${waitQuery}`,
        {
          method: 'POST',
          body: JSON.stringify({ answers }),
        },
      );
      return res.task;
    }

    const fd = new FormData();
    fd.append('answers', typeof answers === 'string' ? answers : JSON.stringify(answers));
    for (const file of files) {
      fd.append('files', file, file.name);
    }
    const res = await this.requestJson<{ task: TaskSummary }>(
      `/api/v1/tasks/${encodeURIComponent(taskId)}/clarify?${waitQuery}`,
      {
        method: 'POST',
        body: fd,
      },
    );
    return res.task;
  }

  async requestTakeover(taskId: string): Promise<TaskSummary> {
    const res = await this.requestJson<{ task: TaskSummary }>(
      `/api/v1/tasks/${encodeURIComponent(taskId)}/takeover/request`,
      {
        method: 'POST',
      },
    );
    return res.task;
  }

  async completeTakeover(
    taskId: string,
    note = '人工完成验证码并交回执行',
    waitForCompletion = false,
  ): Promise<TaskSummary> {
    const waitQuery = `wait_for_completion=${waitForCompletion ? 'true' : 'false'}`;
    const res = await this.requestJson<{ task: TaskSummary }>(
      `/api/v1/tasks/${encodeURIComponent(taskId)}/takeover/complete?${waitQuery}`,
      {
        method: 'POST',
        body: JSON.stringify({ note }),
      },
    );
    return res.task;
  }

  async cancelTask(taskId: string, reason = '用户主动取消任务'): Promise<TaskSummary> {
    const res = await this.requestJson<{ task: TaskSummary }>(
      `/api/v1/tasks/${encodeURIComponent(taskId)}/cancel`,
      {
        method: 'POST',
        body: JSON.stringify({ reason }),
      },
    );
    return res.task;
  }

  listPendingApprovals(): Promise<ApprovalSummary[]> {
    return this.requestJson<ApprovalSummary[]>('/api/v1/approvals/pending');
  }

  getApprovalDetail(approvalId: string): Promise<ApprovalDetail> {
    return this.requestJson<ApprovalDetail>(
      `/api/v1/approvals/${encodeURIComponent(approvalId)}`,
    );
  }

  decideApproval(
    approvalId: string,
    decision: 'APPROVE' | 'REJECT',
    comment: string,
    waitForCompletion = false,
  ): Promise<ApprovalDecisionResponse> {
    return this.requestJson<ApprovalDecisionResponse>(
      `/api/v1/approvals/${encodeURIComponent(approvalId)}/decision?wait_for_completion=${waitForCompletion ? 'true' : 'false'}`,
      {
        method: 'POST',
        body: JSON.stringify({ decision, comment }),
      },
    );
  }

  getTenantBranding(): Promise<TenantBranding> {
    return this.requestJson<TenantBranding>('/api/v1/tenant/branding');
  }

  updateTenantBranding(payload: TenantBrandingUpdateRequest): Promise<TenantBranding> {
    return this.requestJson<TenantBranding>('/api/v1/tenant/branding', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  }

  uploadTenantBrandingLogo(file: File): Promise<TenantBranding> {
    const fd = new FormData();
    fd.append('file', file, file.name);
    return this.requestJson<TenantBranding>('/api/v1/tenant/branding/logo', {
      method: 'POST',
      body: fd,
    });
  }

  listNotifications(params?: {
    category?: NotificationCategory;
    unread_only?: boolean;
    limit?: number;
    offset?: number;
  }): Promise<NotificationListResponse> {
    const query = buildQuery({
      category: params?.category,
      unread_only: params?.unread_only ? 'true' : undefined,
      limit: params?.limit !== undefined ? String(params.limit) : undefined,
      offset: params?.offset !== undefined ? String(params.offset) : undefined,
    });
    return this.requestJson<NotificationListResponse>(`/api/v1/notifications${query}`);
  }

  markNotificationRead(notificationId: string): Promise<NotificationItem> {
    return this.requestJson<NotificationItem>(
      `/api/v1/notifications/${encodeURIComponent(notificationId)}/read`,
      { method: 'POST' },
    );
  }

  markAllNotificationsRead(category?: NotificationCategory): Promise<{ status: string; updated: number }> {
    return this.requestJson<{ status: string; updated: number }>('/api/v1/notifications/read-all', {
      method: 'POST',
      body: JSON.stringify(category ? { category } : {}),
    });
  }

  listTenantDictionaries(
    dictType?: DictionaryType,
    includeDisabled = false,
  ): Promise<TenantDictionaryItem[]> {
    const query = buildQuery({
      dict_type: dictType,
      include_disabled: includeDisabled ? 'true' : undefined,
    });
    return this.requestJson<TenantDictionaryItem[]>(`/api/v1/tenant/dictionaries${query}`);
  }

  createTenantDictionary(payload: TenantDictionaryCreateRequest): Promise<TenantDictionaryItem> {
    return this.requestJson<TenantDictionaryItem>('/api/v1/tenant/dictionaries', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  updateTenantDictionary(
    dictId: string,
    payload: TenantDictionaryUpdateRequest,
  ): Promise<TenantDictionaryItem> {
    return this.requestJson<TenantDictionaryItem>(
      `/api/v1/tenant/dictionaries/${encodeURIComponent(dictId)}`,
      {
        method: 'PUT',
        body: JSON.stringify(payload),
      },
    );
  }

  toggleTenantDictionary(dictId: string, enabled?: boolean): Promise<TenantDictionaryItem> {
    return this.requestJson<TenantDictionaryItem>(
      `/api/v1/tenant/dictionaries/${encodeURIComponent(dictId)}/toggle`,
      {
        method: 'POST',
        body: JSON.stringify(enabled === undefined ? {} : { enabled }),
      },
    );
  }
}
