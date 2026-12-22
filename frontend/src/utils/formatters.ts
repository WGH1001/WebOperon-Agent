import type { AllowlistProfile, BackendTaskStatus } from '../types/api';

function pad2(num: number): string {
  return String(num).padStart(2, '0');
}

export function parseUtcAwareDate(raw: string | null | undefined): Date | null {
  const clean = String(raw ?? '').trim();
  if (!clean) {
    return null;
  }
  const hasTzSuffix = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(clean);
  const hasTimePart = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(clean);
  const normalized = hasTimePart && !hasTzSuffix ? `${clean.replace(' ', 'T')}Z` : clean;
  const dt = new Date(normalized);
  if (Number.isNaN(dt.getTime())) {
    return null;
  }
  return dt;
}

export function formatLocalDateTime(raw: string | null | undefined): string {
  const clean = String(raw ?? '').trim();
  if (!clean) {
    return '—';
  }
  const dt = parseUtcAwareDate(clean);
  if (!dt) {
    return clean;
  }
  const y = dt.getFullYear();
  const m = pad2(dt.getMonth() + 1);
  const d = pad2(dt.getDate());
  const hh = pad2(dt.getHours());
  const mm = pad2(dt.getMinutes());
  const ss = pad2(dt.getSeconds());
  return `${y}-${m}-${d} ${hh}:${mm}:${ss}`;
}

export function formatLocalDate(raw: string | null | undefined): string {
  const clean = String(raw ?? '').trim();
  if (!clean) {
    return '—';
  }
  if (/^\d{4}-\d{2}-\d{2}$/.test(clean)) {
    return clean;
  }
  const dt = parseUtcAwareDate(clean);
  if (!dt) {
    return clean;
  }
  return `${dt.getFullYear()}-${pad2(dt.getMonth() + 1)}-${pad2(dt.getDate())}`;
}

const TASK_STATUS_LABELS: Record<string, string> = {
  QUEUED: '排队等待执行',
  PENDING: '等待执行',
  RUNNING: '执行中',
  NEEDS_CLARIFICATION: '待补充信息',
  WAITING_HUMAN_TAKEOVER: '等待人工接管',
  PENDING_HUMAN_APPROVAL: '待提交前人工确认',
  TERMINATED_SECURITY: '安全规则终止',
  COMPLETED: '已完成',
  FAILED: '执行失败',
  CIRCUIT_BROKEN: '保护性中止',
  CANCELLED: '已取消',
  NEEDS_RERUN: '需重新发起',
  ESCALATED_TO_HUMAN: '已转交人工处理',
};

const TERMINAL_TASK_STATUSES = new Set<string>([
  'COMPLETED',
  'FAILED',
  'CIRCUIT_BROKEN',
  'TERMINATED_SECURITY',
  'CANCELLED',
  'NEEDS_RERUN',
  'ESCALATED_TO_HUMAN',
]);

export function formatTaskStatus(status: string | null | undefined): string {
  const key = String(status ?? '').trim();
  return TASK_STATUS_LABELS[key] || key || '未知状态';
}

export function isTerminalTaskStatus(status: BackendTaskStatus | string | null | undefined): boolean {
  return TERMINAL_TASK_STATUSES.has(String(status ?? '').trim());
}

const TIER_MODE_LABELS: Record<string, string> = {
  fast: '极速省费',
  balanced: '均衡模式',
  precision: '高精度看图',
};

export function formatTierMode(tier: string | null | undefined): string {
  const key = String(tier ?? '').trim().toLowerCase();
  return TIER_MODE_LABELS[key] || (tier ? String(tier) : '默认');
}

const VISION_MODE_LABELS: Record<string, string> = {
  roi_only: '仅异常局部看图',
  roi_first: '按需局部看图',
  full_and_roi: '全屏与局部联合看图',
};

export function formatVisionMode(mode: string | null | undefined): string {
  const key = String(mode ?? '').trim();
  return VISION_MODE_LABELS[key] || key || '—';
}

const ROLE_LABELS: Record<string, string> = {
  ADMIN: '系统管理员',
  USER: '普通用户',
  SYSTEM: '系统',
};

export function formatRoleLabel(role: string | null | undefined): string {
  const key = String(role ?? '').trim().toUpperCase();
  return ROLE_LABELS[key] || key || '—';
}

const SSE_EVENT_LABELS: Record<string, string> = {
  task_status: '状态变更',
  llm_thinking: '模型分析中',
  plan_ready: '步骤规划完成',
  clarification_required: '需补充信息',
  step_trace: '操作步骤',
  heal_feedback: '出错重试',
  takeover_required: '需人工接管',
  takeover_resumed: '人工接管已恢复',
  takeover_completed: '人工接管已完成',
  l3_approval_required: '待提交前人工确认',
  l3_approval_progressed: '二次复核进度',
  l3_approval_resolved: '提交前确认结果',
  security_alert: '安全拦截告警',
  circuit_broken: '保护性中止',
  task_completed: '任务完成',
  task_failed: '任务失败',
  task_cancelled: '任务已取消',
  subtask_updated: '子任务进度更新',
  file_downloaded: '文件已下载',
  frame_captured: '画面已留存',
  heartbeat: '连接保活',
};

export function formatSSEEventKind(kind: string | null | undefined): string {
  const key = String(kind ?? '').trim();
  return SSE_EVENT_LABELS[key] || key || '状态事件';
}

export function formatFileSize(bytes: number | null | undefined): string {
  const n = Number(bytes ?? 0);
  if (!Number.isFinite(n) || n <= 0) {
    return '0 B';
  }
  if (n < 1024) {
    return `${Math.round(n)} B`;
  }
  if (n < 1024 * 1024) {
    return `${(n / 1024).toFixed(1)} KB`;
  }
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

const ACTION_NAME_LABELS: Record<string, string> = {
  click: '点击',
  fill: '填写',
  select: '选择',
  select_option: '选择选项',
  upload_file: '上传文件',
  navigate: '打开页面',
  scroll: '滚动页面',
  wait: '等待',
  press_key: '按键',
  complete: '完成',
};

export function formatActionName(action: string | null | undefined): string {
  const key = String(action ?? '').trim().toLowerCase();
  return ACTION_NAME_LABELS[key] || (action ? String(action) : '操作');
}

const EXEC_STATUS_LABELS: Record<string, string> = {
  SUCCESS: '成功',
  FAILED: '失败',
  SKIPPED: '已跳过',
  PENDING_APPROVAL: '待确认',
  TAKEOVER_REQUIRED: '待接管',
};

export function formatExecutionStatus(st: string | null | undefined): string {
  const key = String(st ?? '').trim().toUpperCase();
  return EXEC_STATUS_LABELS[key] || key || '';
}

export function formatDecision(decision: string | null | undefined): string {
  const key = String(decision ?? '').trim().toUpperCase();
  if (key === 'APPROVE') return '已同意';
  if (key === 'REJECT') return '已拒绝';
  return key || '已处理';
}

const APPROVAL_STATUS_LABELS: Record<string, string> = {
  PENDING: '待确认',
  AWAITING_SECOND_APPROVER: '待二次复核',
  APPROVED: '已同意',
  REJECTED: '已拒绝',
  EXPIRED_OR_STALE: '已过期作废',
};

export function formatApprovalStatus(status: string | null | undefined): string {
  const key = String(status ?? '').trim().toUpperCase();
  return APPROVAL_STATUS_LABELS[key] || key || '—';
}

const APPROVAL_STAGE_LABELS: Record<string, string> = {
  AWAITING_FIRST: '待首次确认',
  AWAITING_SECOND_APPROVER: '待二次复核',
  AWAITING_SECOND: '待二次复核',
  RESOLVED: '已处理完成',
};

export function formatApprovalStage(stage: string | null | undefined): string {
  const key = String(stage ?? '').trim().toUpperCase();
  return APPROVAL_STAGE_LABELS[key] || key || '—';
}

const CIRCUIT_REASON_LABELS: Record<string, string> = {
  STEP_LIMIT: '达到最大步数限制',
  VISION_LIMIT: '达到看图次数上限',
  HEAL_LIMIT: '达到连续出错重试上限',
  TOKEN_LIMIT: '达到用量上限',
  COST_LIMIT: '达到单任务费用上限',
};

export function formatCircuitReason(reason: string | null | undefined): string {
  const key = String(reason ?? '').trim().toUpperCase();
  return CIRCUIT_REASON_LABELS[key] || key || '触发执行保护上限';
}

const ERROR_SOURCE_LABELS: Record<string, string> = {
  DECIMAL_MISMATCH: '金额核对不一致',
  VALIDATION_ERROR: '页面校验未通过',
  SCHEMA_ERROR: '结构化格式校验失败',
  STAGNATION: '页面连续多步无变化',
  DOM_ERROR: '页面元素定位异常',
};

export function formatErrorSource(source: string | null | undefined): string {
  const key = String(source ?? '').trim().toUpperCase();
  return ERROR_SOURCE_LABELS[key] || key || '';
}

const AUDIT_EVENT_LABELS: Record<string, string> = {
  TASK_STARTED: '任务启动',
  ACTION_PLANNED: '生成执行动作',
  ACTION_EXECUTED: '执行页面动作',
  FRAME_CAPTURED: '留存脱敏画面',
  L3_APPROVAL_REQUESTED: '发起提交前人工确认',
  L3_APPROVAL_DECISION: '提交前人工确认结果',
  L3_CHALLENGE_ISSUED: '发起提交前人工确认',
  L3_APPROVED: '提交前人工确认通过',
  L3_REJECTED: '提交前人工确认拒绝',
  SELF_APPROVAL: '本人自批提交前确认',
  HUMAN_TAKEOVER: '人工接管操作',
  HUMAN_TAKEOVER_START: '开始人工接管',
  HUMAN_TAKEOVER_END: '结束人工接管',
  SECURITY_ALERT: '安全规则拦截',
  FRAME_RECLAIMED: '脱敏画面按期清理',
  TASK_COMPLETED: '任务完成',
  TASK_FAILED: '任务失败',
  SCRIPT_DISTILLED: '从成功操作生成模板',
  SCRIPT_PUBLISHED: '发布操作模板',
  SCRIPT_PROPOSED: '生成模板修复建议',
  SCRIPT_APPROVED: '通过模板修复建议',
  SCRIPT_REJECTED: '驳回模板修复建议',
  SCRIPT_ROLLED_BACK: '回滚操作模板版本',
  MODEL_CONFIG_UPDATED: '更新模型配置',
  MODEL_CONFIG_DELETED: '重置模型配置',
  MODEL_CONFIG_PROBED: '测试模型连通性',
  BATCH_CREATED: '创建批量任务',
  BATCH_RESUMED: '继续执行批量任务',
  BATCH_CANCELLED: '取消批量任务',
  BATCH_ITEM_REPLAYED: '重放批量单行任务',
  ALLOWLIST_PROFILE_CREATED: '新建允许访问的网站',
  ALLOWLIST_PROFILE_UPDATED: '更新允许访问的网站',
  ALLOWLIST_PROFILE_DISABLED: '停用允许访问的网站',
  ALLOWLIST_PROFILE_ENABLED: '启用允许访问的网站',
  ALLOWLIST_PROFILE_REAUTH_FAILED: '修改允许访问网站时口令校验失败',
  VAULT_CREDENTIAL_CREATED: '新建托管登录账号',
  VAULT_CREDENTIAL_ROTATED: '更新托管登录账号密码',
  VAULT_CREDENTIAL_REVOKED: '停用托管登录账号',
  VAULT_CREDENTIAL_REAUTH_FAILED: '维护托管登录账号时口令校验失败',
  USER_CREATED: '新增账号',
  USER_UPDATED: '更新账号权限',
  USER_PASSWORD_RESET: '管理员重置密码',
  USER_PASSWORD_CHANGED: '自助修改密码',
  TENANT_POLICY_UPDATED: '更新租户安全策略',
};

export function formatAuditEventKind(kind: string | null | undefined): string {
  const key = String(kind ?? '').trim().toUpperCase();
  return AUDIT_EVENT_LABELS[key] || key || '操作事件';
}

const VAULT_AUTH_STATUS_LABELS: Record<string, string> = {
  ACTIVE: '有效',
  EXPIRED: '已过期',
  REVOKED: '已吊销',
  NOT_YET_VALID: '未生效',
  MISSING: '未授权',
};

export function formatVaultAuthStatus(status: string | null | undefined): string {
  const key = String(status ?? '').trim().toUpperCase();
  return VAULT_AUTH_STATUS_LABELS[key] || key || '—';
}

const ALLOWLIST_TRACK_LABELS: Record<string, string> = {
  automated_range: '内置测试网站',
  live_demo: '演示与联调网站',
  customer_prod: '正式业务网站',
};

export function formatAllowlistTrack(track: string | null | undefined): string {
  const key = String(track ?? '').trim();
  return ALLOWLIST_TRACK_LABELS[key] || key || '业务网站';
}

const SCRIPT_STATUS_LABELS: Record<string, string> = {
  DRAFT: '草稿',
  PUBLISHED: '已发布',
  PROPOSAL_PENDING: '待审核修复建议',
  REJECTED: '已驳回',
  SUPERSEDED: '已被新版本替代',
  ROLLED_BACK: '已回滚',
  ARCHIVED: '已归档',
};

export function formatScriptStatus(status: string | null | undefined): string {
  const key = String(status ?? '').trim().toUpperCase();
  return SCRIPT_STATUS_LABELS[key] || key || '—';
}

const BATCH_STATUS_LABELS: Record<string, string> = {
  PENDING: '等待调度',
  WAITING_OFFPEAK: '等待夜间低谷执行',
  RUNNING: '批量执行中',
  PENDING_BUDGET: '超出预算已暂停',
  COMPLETED: '全部完成',
  PARTIAL_FAILED: '部分失败',
  FAILED: '执行失败',
  CANCELLED: '已取消',
};

export function formatBatchStatus(status: string | null | undefined): string {
  const key = String(status ?? '').trim().toUpperCase();
  return BATCH_STATUS_LABELS[key] || key || '—';
}

const BATCH_ITEM_STATUS_LABELS: Record<string, string> = {
  PENDING: '待执行',
  RUNNING: '执行中',
  SUSPENDED: '已暂停',
  COMPLETED: '已完成',
  FAILED: '失败',
  CANCELLED: '已取消',
  EXPIRED: '已过期',
};

export function formatBatchItemStatus(status: string | null | undefined): string {
  const key = String(status ?? '').trim().toUpperCase();
  return BATCH_ITEM_STATUS_LABELS[key] || key || '—';
}

export function formatBatchMode(mode: string | null | undefined): string {
  const key = String(mode ?? '').trim().toLowerCase();
  if (key === 'script') return '按操作模板回放';
  if (key === 'instruction') return '按自然语言智能执行';
  return key || '—';
}

export function formatBatchSchedule(schedule: string | null | undefined): string {
  const key = String(schedule ?? '').trim().toLowerCase();
  if (key === 'immediate') return '立即执行';
  if (key === 'offpeak') return '仅夜间低谷执行';
  return key || '—';
}

export function formatSuspendedKind(kind: string | null | undefined): string {
  const key = String(kind ?? '').trim().toUpperCase();
  if (key === 'L3_PARKED') return '待提交前确认暂存';
  if (key === 'TAKEOVER_HOLD') return '人工接管挂起';
  return key || '';
}

const COST_STATUS_LABELS: Record<string, string> = {
  MEASURED: '已估算',
  UNMETERED: '未计量',
  UNKNOWN: '未知',
};

export function formatCostStatus(status: string | null | undefined): string {
  const key = String(status ?? '').trim().toUpperCase();
  return COST_STATUS_LABELS[key] || key || '未知';
}

export function formatCostSource(source: string | null | undefined): string {
  const key = String(source ?? '').trim().toUpperCase();
  if (key === 'SELF_REPORTED') return '自填单价估算';
  return key || '—';
}

export function formatTokenCount(tokens: number | null | undefined): string {
  const num = Number(tokens ?? 0);
  if (!Number.isFinite(num) || num <= 0) {
    return '0';
  }
  return Math.trunc(num).toLocaleString('en-US');
}

export function formatTokenBudgetLimit(tokens: number | null | undefined): string {
  if (tokens === 0) {
    return '不限';
  }
  if (tokens == null) {
    return '—';
  }
  return `${formatTokenCount(tokens)} Tokens`;
}

export function formatCostBudgetLimit(rmb: string | number | null | undefined): string {
  if (rmb == null || String(rmb).trim() === '') {
    return '—';
  }
  const clean = String(rmb).trim();
  const parsed = Number(clean);
  if (Number.isFinite(parsed) && parsed === 0) {
    return '不限';
  }
  return `¥${clean}`;
}

export function formatStepBudgetLimit(steps: number | null | undefined): string {
  if (steps == null || !Number.isFinite(steps)) {
    return '—';
  }
  if (steps <= 0) {
    return '不限';
  }
  return `${Math.trunc(steps)} 步`;
}

export function formatVisionBudgetLimit(calls: number | null | undefined): string {
  if (calls == null || !Number.isFinite(calls)) {
    return '—';
  }
  if (calls <= 0) {
    return '不限';
  }
  return `${Math.trunc(calls)} 次`;
}

const FIELD_SOURCE_LABELS: Record<string, string> = {
  GLOBAL_LOCK: '内网强制锁定',
  TASK_OVERRIDE: '任务指定',
  USER_CUSTOM: '个人覆盖',
  TENANT_CUSTOM: '租户全局',
  DEFAULT_FALLBACK: '系统默认',
};

export function formatFieldSource(src: string | null | undefined): string {
  const key = String(src ?? '').trim().toUpperCase();
  if (!key) return '';
  return FIELD_SOURCE_LABELS[key] || key;
}

export function formatModelSource(src: string | null | undefined): string {
  const key = String(src ?? '').trim().toUpperCase();
  if (key === 'BYOK') return '自定义接口';
  if (key === 'CATALOG') return '平台内置';
  return key || '平台内置';
}

export function formatVisionRouteSource(src: string | null | undefined): string {
  const key = String(src ?? '').trim().toUpperCase();
  if (key === 'BYOK') return '自备视觉接口';
  if (key === 'CATALOG') return '平台内置视觉';
  if (key === 'NONE') return '未启用视觉';
  return key || '—';
}

export function formatChannelEnv(env: string | null | undefined): string {
  const key = String(env ?? '').trim().toLowerCase();
  if (key === 'prod') return '企业内网';
  if (key === 'demo') return '平台外网默认';
  return env ? String(env) : '系统默认';
}

export function extractHostFromUrl(rawUrl: string | null | undefined): string {
  const clean = String(rawUrl ?? '').trim();
  if (!clean) return '';
  try {
    const parsed = new URL(clean);
    return parsed.host || parsed.hostname || '';
  } catch {
    const m = clean.match(/^[a-zA-Z]+:\/\/([^/?#]+)/);
    return m ? m[1] : clean;
  }
}

const CONN_STATE_LABELS: Record<string, string> = {
  open: '已连接',
  connecting: '连接中',
  reconnecting: '重连中',
  closed: '已断开',
  idle: '待机',
};

export function formatConnState(state: string | null | undefined): string {
  const key = String(state ?? '').trim().toLowerCase();
  return CONN_STATE_LABELS[key] || key || '待机';
}

export function suggestStartUrlFromProfile(profile: AllowlistProfile | null | undefined): string {
  if (!profile) {
    return '';
  }
  const configured = String(profile.default_start_url ?? '').trim();
  if (configured) {
    return configured;
  }
  if (!profile.allowed_hosts || profile.allowed_hosts.length === 0) {
    return '';
  }
  const first = profile.allowed_hosts[0];
  const pattern = String(first?.pattern ?? '').trim();
  if (!pattern || pattern.includes('*')) {
    return '';
  }
  const ports = Array.isArray(first.ports) ? first.ports : [];
  if (first.allow_any_port && ports.length === 0) {
    return '';
  }
  const scheme = String(first.schemes?.[0] ?? 'http').trim().toLowerCase() === 'https' ? 'https' : 'http';
  const port = ports[0];
  const needPort =
    typeof port === 'number' &&
    port > 0 &&
    !((scheme === 'http' && port === 80) || (scheme === 'https' && port === 443));
  const rawPrefix = String(profile.path_prefixes?.[0] ?? '/').trim() || '/';
  const pathPrefix = rawPrefix.startsWith('/') ? rawPrefix : `/${rawPrefix}`;
  return `${scheme}://${pattern}${needPort ? `:${port}` : ''}${pathPrefix}`;
}

export interface ParsedAllowlistUrlResult {
  scheme: 'http' | 'https';
  pattern: string;
  portsText: string;
  allowAnyPort: boolean;
  pathPrefix: string;
  normalizedUrl: string;
  suggestedProfileId: string;
  suggestedName: string;
}

export function parseTargetUrlToAllowlistRule(rawInput: string): ParsedAllowlistUrlResult {
  const trimmed = String(rawInput ?? '').trim();
  if (!trimmed) {
    throw new Error('请先粘贴或输入目标网页地址');
  }
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `http://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error('无法解析该网址格式，请确认包含完整域名或 IP');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('仅支持 http:// 或 https:// 协议的网页地址');
  }
  const scheme = parsed.protocol === 'https:' ? 'https' : 'http';
  const pattern = parsed.hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!pattern) {
    throw new Error('网址中缺少有效域名或 IP');
  }
  const slug = pattern.replace(/[^a-z0-9]+/gi, '_').replace(/^_+|_+$/g, '').toLowerCase() || 'target';
  let suggestedProfileId = `site_${slug}`;
  if (suggestedProfileId.length < 3) {
    suggestedProfileId = `${suggestedProfileId}_app`;
  }
  if (suggestedProfileId.length > 32) {
    suggestedProfileId = suggestedProfileId.slice(0, 32).replace(/_+$/g, '');
  }
  return {
    scheme,
    pattern,
    portsText: parsed.port || '',
    allowAnyPort: false,
    pathPrefix: '/',
    normalizedUrl: parsed.href,
    suggestedProfileId,
    suggestedName: `${pattern} 业务系统`,
  };
}

const NOTIFICATION_CATEGORY_LABELS: Record<string, string> = {
  task: '任务进度',
  approval: '人工确认',
  permission: '权限与账号',
  system: '系统通知',
};

export function formatNotificationCategoryLabel(category: string | null | undefined): string {
  const key = String(category ?? '').trim().toLowerCase();
  return NOTIFICATION_CATEGORY_LABELS[key] || (category ? String(category) : '通知');
}

const DICTIONARY_TYPE_LABELS: Record<string, string> = {
  task_category: '任务分类',
  department: '所属部门',
  position: '岗位职位',
};

export function formatDictionaryTypeLabel(dictType: string | null | undefined): string {
  const key = String(dictType ?? '').trim().toLowerCase();
  return DICTIONARY_TYPE_LABELS[key] || (dictType ? String(dictType) : '字典');
}

const BRAND_THEME_LABELS: Record<string, string> = {
  light: '浅色企业风',
  dark: '深色专业风',
  slate: '商务蓝绿',
};

export function formatThemeLabel(theme: string | null | undefined): string {
  const key = String(theme ?? '').trim().toLowerCase();
  return BRAND_THEME_LABELS[key] || '浅色企业风';
}
