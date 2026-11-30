import type {
  AllowlistProfile,
  ApprovalDecisionResponse,
  ApprovalDetail,
  ApprovalSummary,
  CredentialOption,
  DistilledScriptSummary,
  LoginOptionsResponse,
  StreamTicketResponse,
  TaskSummary,
  TierMode,
  TokenResponse,
  UserProfile,
} from '../types/api';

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
  files: File[];
  script_id?: string;
  script_params?: Record<string, string>;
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

    if (resp.status === 401 && path !== '/api/v1/auth/login' && path !== '/api/v1/auth/demo-login') {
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

  login(tenantId: string, username: string, password: string): Promise<TokenResponse> {
    return this.requestJson<TokenResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        tenant_id: tenantId,
        username,
        password,
      }),
    });
  }

  getLoginOptions(): Promise<LoginOptionsResponse> {
    return this.requestJson<LoginOptionsResponse>('/api/v1/auth/login-options');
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

  listTasks(statusFilter?: string): Promise<TaskSummary[]> {
    const query = statusFilter ? `?status_filter=${encodeURIComponent(statusFilter)}` : '';
    return this.requestJson<TaskSummary[]>(`/api/v1/tasks${query}`);
  }

  listScripts(profileId?: string): Promise<DistilledScriptSummary[]> {
    const query = profileId ? `?profile_id=${encodeURIComponent(profileId)}` : '';
    return this.requestJson<DistilledScriptSummary[]>(`/api/v1/scripts${query}`);
  }

  getTask(taskId: string): Promise<TaskSummary> {
    return this.requestJson<TaskSummary>(`/api/v1/tasks/${encodeURIComponent(taskId)}`);
  }

  async createTask(payload: CreateTaskFormPayload): Promise<TaskSummary> {
    const fd = new FormData();
    fd.append('instruction', payload.instruction);
    fd.append('profile_id', payload.profile_id);
    fd.append('start_url', payload.start_url);
    fd.append('credential_id', payload.credential_id);
    fd.append('tier', payload.tier);
    fd.append('wait_for_initial_pause', 'true');
    if (payload.script_id) {
      fd.append('script_id', payload.script_id);
    }
    if (payload.script_params && Object.keys(payload.script_params).length > 0) {
      fd.append('script_params', JSON.stringify(payload.script_params));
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

  async clarifyTask(taskId: string, answers: Record<string, string> | string): Promise<TaskSummary> {
    const res = await this.requestJson<{ task: TaskSummary }>(
      `/api/v1/tasks/${encodeURIComponent(taskId)}/clarify`,
      {
        method: 'POST',
        body: JSON.stringify({ answers }),
      },
    );
    return res.task;
  }

  async completeTakeover(taskId: string, note = '人工完成验证码并交回执行'): Promise<TaskSummary> {
    const res = await this.requestJson<{ task: TaskSummary }>(
      `/api/v1/tasks/${encodeURIComponent(taskId)}/takeover/complete`,
      {
        method: 'POST',
        body: JSON.stringify({ note }),
      },
    );
    return res.task;
  }

  async cancelTask(taskId: string, reason = '操作员主动取消任务'): Promise<TaskSummary> {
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
  ): Promise<ApprovalDecisionResponse> {
    return this.requestJson<ApprovalDecisionResponse>(
      `/api/v1/approvals/${encodeURIComponent(approvalId)}/decision`,
      {
        method: 'POST',
        body: JSON.stringify({ decision, comment }),
      },
    );
  }
}
