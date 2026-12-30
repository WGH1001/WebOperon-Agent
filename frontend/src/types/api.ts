export type RoleKind = 'USER' | 'ADMIN';

export type QueryScope = 'own' | 'all';

export interface TenantPolicy {
  tenant_id: string;
  name: string;
  dual_review_enabled: boolean;
  dual_review_amount_threshold_yuan: string | null;
  strict_admin_approval: boolean;
  strict_allowlist_mode?: boolean;
  allow_user_byok: boolean;
  free_browse_allow_private_ip?: boolean | null;
  effective_free_browse_allow_private_ip?: boolean;
  login_captcha_required?: boolean | null;
  login_agreement_required?: boolean | null;
  effective_login_captcha_required?: boolean;
  effective_login_agreement_required?: boolean;
  password_min_length?: number;
  password_require_upper?: boolean;
  password_require_lower?: boolean;
  password_require_digit?: boolean;
  password_require_special?: boolean;
  updated_at_iso: string;
}

export interface TenantPolicyUpdateRequest {
  dual_review_enabled?: boolean;
  dual_review_amount_threshold_yuan?: string | null;
  strict_admin_approval?: boolean;
  strict_allowlist_mode?: boolean;
  allow_user_byok?: boolean;
  free_browse_allow_private_ip?: boolean | null;
  login_captcha_required?: boolean | null;
  login_agreement_required?: boolean | null;
  password_min_length?: number;
  password_require_upper?: boolean;
  password_require_lower?: boolean;
  password_require_digit?: boolean;
  password_require_special?: boolean;
}

export interface CreateUserRequest {
  username: string;
  password: string;
  role: RoleKind;
  display_name?: string;
  department_code?: string | null;
  position_code?: string | null;
}

export interface UpdateUserRequest {
  active?: boolean;
  role?: RoleKind;
  display_name?: string;
  department_code?: string | null;
  position_code?: string | null;
}

export type BrandTheme = 'light' | 'dark' | 'slate';

export interface TenantBrandingPublic {
  brand_title: string;
  brand_subtitle: string;
  brand_logo_data_url: string | null;
  brand_theme: BrandTheme;
}

export interface TenantBranding extends TenantBrandingPublic {
  tenant_id: string;
  updated_at_iso: string;
}

export interface TenantBrandingUpdateRequest {
  brand_title?: string;
  brand_subtitle?: string;
  brand_theme?: BrandTheme;
  clear_logo?: boolean;
}

export type NotificationCategory = 'task' | 'approval' | 'permission' | 'system';

export interface NotificationItem {
  notification_id: string;
  tenant_id: string;
  user_id: string;
  category: NotificationCategory;
  title: string;
  content: string;
  related_type: string;
  related_id: string | null;
  is_read: boolean;
  read_at_iso: string | null;
  created_at_iso: string;
}

export interface NotificationListResponse {
  unread_count: number;
  total: number;
  items: NotificationItem[];
}

export type DictionaryType = 'task_category' | 'department' | 'position';

export interface TenantDictionaryItem {
  dict_id: string;
  tenant_id: string;
  dict_type: DictionaryType;
  code: string;
  label: string;
  sort_order: number;
  enabled: boolean;
  created_by: string;
  created_at_iso: string;
  updated_at_iso: string;
}

export interface TenantDictionaryCreateRequest {
  dict_type: DictionaryType;
  code: string;
  label: string;
  sort_order?: number;
  enabled?: boolean;
}

export interface TenantDictionaryUpdateRequest {
  label?: string;
  sort_order?: number;
  enabled?: boolean;
}

export interface TaskListQuery {
  status_filter?: string;
  q?: string;
  category_code?: string;
  sort_by?: 'created_at' | 'updated_at' | 'steps_used' | 'total_cost_rmb' | 'total_tokens';
  sort_order?: 'asc' | 'desc';
  scope?: QueryScope;
}

export interface TenantUserListQuery {
  q?: string;
  role?: RoleKind | '';
  active?: boolean | null;
  department_code?: string;
  sort_by?: 'created_at' | 'username' | 'role';
  sort_order?: 'asc' | 'desc';
}

export interface BatchListQuery {
  q?: string;
  status?: string;
  sort_by?: 'created_at' | 'status' | 'total_rows';
  sort_order?: 'asc' | 'desc';
}

export type TierMode = 'fast' | 'balanced' | 'precision';

export type LiveViewMode = 'clean' | 'som' | 'axtree';

export type BackendTaskStatus =
  | 'QUEUED'
  | 'PENDING'
  | 'RUNNING'
  | 'NEEDS_CLARIFICATION'
  | 'WAITING_HUMAN_TAKEOVER'
  | 'PENDING_HUMAN_APPROVAL'
  | 'TERMINATED_SECURITY'
  | 'COMPLETED'
  | 'CIRCUIT_BROKEN'
  | 'FAILED'
  | 'CANCELLED'
  | 'NEEDS_RERUN'
  | 'ESCALATED_TO_HUMAN';

export interface UserProfile {
  user_id: string;
  username: string;
  tenant_id: string;
  role: RoleKind;
  display_name: string;
  active: boolean;
  department_code?: string | null;
  position_code?: string | null;
}

export interface TokenResponse {
  access_token: string;
  token_type: 'bearer';
  expires_at_iso: string;
  user: UserProfile;
}

export interface DemoAccountOption {
  username: string;
  role: RoleKind;
  label: string;
}

export interface LoginOptionsResponse {
  demo_login_enabled: boolean;
  tenant_id: string;
  accounts: DemoAccountOption[];
  captcha_required?: boolean;
  agreement_required?: boolean;
  agreement_version?: string;
  branding?: TenantBrandingPublic | null;
}

export interface LoginRequest {
  tenant_id: string;
  username: string;
  password: string;
  captcha_id?: string;
  captcha_code?: string;
  agreement_accepted?: boolean;
}

export interface CaptchaResponse {
  captcha_id: string;
  image_base64: string;
  expires_in_sec: number;
}

export interface ChangePasswordRequest {
  current_password: string;
  new_password: string;
}

export interface ChangePasswordResponse {
  status: string;
  user_id: string;
  username: string;
}

export interface StreamTicketResponse {
  ticket: string;
  task_id: string;
  channel: 'sse' | 'ws';
  ttl_sec: number;
  expires_at_iso: string;
}

export interface CredentialOption {
  credential_id: string;
  display_name: string;
  allowlist_profile_id: string;
  status: 'active';
}

export interface AllowlistHostRule {
  pattern: string;
  ports?: number[];
  allow_any_port?: boolean;
  schemes?: string[];
}

export interface AllowlistProfile {
  profile_id: string;
  name: string;
  track: string;
  enabled: boolean;
  authorization_id: string;
  valid_until: string;
  path_prefixes: string[];
  source?: 'builtin' | 'tenant' | 'free';
  editable?: boolean;
  tenant_id?: string | null;
  default_start_url?: string;
  allowed_hosts?: AllowlistHostRule[];
  auth_redirect_hosts?: AllowlistHostRule[];
}

export type OrchestrationMode = 'SINGLE' | 'PARENT_DAG' | 'CHILD_SUBTASK';

export type ExecutionStrategy = 'single' | 'parallel_auto';

export interface TaskSummary {
  task_id: string;
  tenant_id: string;
  initiator_id: string;
  initiator_role: string;
  profile_id: string;
  credential_id: string | null;
  tier: TierMode;
  instruction: string;
  category_code?: string | null;
  status: BackendTaskStatus;
  circuit_break_reason: string;
  steps_used: number;
  vision_calls_used: number;
  total_tokens?: number;
  total_cost_rmb: string;
  receipt_summary: Record<string, unknown>;
  error_message: string;
  security_reason: string;
  pending_approval_id: string | null;
  clarification_questions: string[];
  created_at_iso: string;
  updated_at_iso: string;
  model_source?: 'CATALOG' | 'BYOK' | 'MIXED' | null;
  tenant_cost_rmb?: string | null;
  tenant_cost_status?: 'MEASURED' | 'UNMETERED' | 'UNKNOWN' | null;
  orchestration_mode?: OrchestrationMode;
  parent_task_id?: string | null;
  subtask_key?: string | null;
  depends_on?: string[];
}

export interface DownloadedFileItem {
  file_id: string;
  filename: string;
  rel_path: string;
  size_bytes: number;
  sha256: string;
  source_url?: string;
  captured_at_iso?: string;
}

export interface TaskDownloadsResponse {
  task_id: string;
  download_dir: string;
  files: DownloadedFileItem[];
}

export interface ParentOrchestrationDetail {
  parent: TaskSummary;
  subtasks: TaskSummary[];
  running_count: number;
  waiting_approval_count: number;
  waiting_takeover_count: number;
  completed_count: number;
  failed_count: number;
}

export interface ApprovalSummary {
  approval_id: string;
  task_id: string;
  tenant_id: string;
  profile_id: string;
  initiator_id: string;
  status: 'PENDING' | 'AWAITING_SECOND_APPROVER' | 'APPROVED' | 'REJECTED' | 'EXPIRED_OR_STALE';
  dual_review_required: boolean;
  approval_stage: 'AWAITING_FIRST' | 'AWAITING_SECOND_APPROVER' | 'RESOLVED';
  first_approver_id: string | null;
  second_approver_id: string | null;
  target_label: string;
  page_url: string;
  reissued_from: string | null;
  created_at_iso: string;
  expires_at_iso: string;
}

export interface ReconciliationComparison {
  field_key: string;
  label: string;
  kind: string;
  expected_value: string;
  actual_value: string;
  matched: boolean;
  diff_yuan: string | null;
  error?: string | null;
}

export interface ReconciliationReport {
  checked_at_iso?: string;
  all_matched?: boolean;
  mismatched_fields?: string[];
  total_diff_yuan?: string;
  readback_digest?: string;
  comparisons?: ReconciliationComparison[];
}

export interface ApprovalDetail extends ApprovalSummary {
  reconciliation: ReconciliationReport;
  roi_image_base64: string;
  pending_action: Record<string, unknown>;
  challenge: Record<string, unknown>;
}

export interface ApprovalDecisionResponse {
  approval: ApprovalSummary;
  task: TaskSummary;
}

export interface LiveFramePayload {
  type: 'live_frame';
  task_id: string;
  view_mode: LiveViewMode;
  url: string;
  dom_hash: string;
  width: number;
  height: number;
  masked_regions_count: number;
  image_mime: string;
  image_base64: string;
  axtree_compact?: string;
}

export type SSEEventName =
  | 'task_status'
  | 'llm_thinking'
  | 'plan_ready'
  | 'clarification_required'
  | 'step_trace'
  | 'heal_feedback'
  | 'takeover_required'
  | 'takeover_resumed'
  | 'l3_approval_required'
  | 'l3_approval_progressed'
  | 'l3_approval_resolved'
  | 'security_alert'
  | 'circuit_broken'
  | 'task_completed'
  | 'task_failed'
  | 'subtask_updated'
  | 'file_downloaded'
  | 'frame_captured'
  | 'heartbeat';

export interface SSEEventItem {
  event_id: number;
  event: SSEEventName;
  task_id: string;
  timestamp_iso: string;
  payload: Record<string, unknown>;
}

export interface TaskAuditBundleEntry {
  seq: number;
  event_id: string;
  task_id: string;
  step_index: number;
  actor_role: string;
  actor_id: string;
  event_kind: string;
  target_url: string;
  payload_json: string;
  frame_id?: string | null;
  frame_rel_path?: string | null;
  frame_sha256?: string | null;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface TaskAuditBundleResponse {
  task_id: string;
  chain_verification: {
    valid: boolean;
    first_broken_seq?: number | null;
    reason?: string;
  };
  entries: TaskAuditBundleEntry[];
  frame_statuses?: Array<{
    frame_id: string;
    frame_rel_path: string;
    recorded_sha256: string;
    actual_sha256?: string | null;
    status: string;
    reclaim_reason?: string | null;
    reclaimed_at?: string | null;
  }>;
}

export interface DragSamplePoint {
  x: number;
  y: number;
  dt_ms: number;
}

export type WSIncomingEvent =
  | LiveFramePayload
  | { type: 'control_rejected'; reason: string; detail: string }
  | { type: 'session_released'; reason: string; detail?: string }
  | { type: 'view_mode_changed'; view_mode: LiveViewMode }
  | { type: 'view_mode_updated'; view_mode: LiveViewMode }
  | { type: 'pong' };

export interface DistilledScriptRequiredParam {
  field_key: string;
  label: string;
  sample_value: string;
  required: boolean;
  action: string;
}

export interface DistilledScriptSummary {
  script_id: string;
  tenant_id: string;
  name: string;
  profile_id: string;
  published_version: number | null;
  latest_version: number;
  pending_proposal_version: number | null;
  pending_occurrence_count?: number;
  required_params: DistilledScriptRequiredParam[];
  amount_columns?: string[];
  quantity_columns?: string[];
  created_by_user_id?: string | null;
  archived?: boolean;
  updated_at_iso: string;
}

export interface ScriptArchiveResponse {
  status: string;
  script_id: string;
}

export type ScriptVersionStatus =
  | 'DRAFT'
  | 'PUBLISHED'
  | 'PROPOSAL_PENDING'
  | 'REJECTED'
  | 'SUPERSEDED'
  | 'ROLLED_BACK';

export interface ScriptDiffItem {
  change_kind: 'ADDED' | 'REMOVED' | 'MODIFIED';
  step_index: number;
  detail: string;
  before_summary: string;
  after_summary: string;
}

export interface ScriptDiffSummary {
  parent_version: number | null;
  items: ScriptDiffItem[];
}

export interface DistilledScriptVersionDetail {
  script_id: string;
  tenant_id: string;
  version: number;
  status: ScriptVersionStatus;
  name: string;
  profile_id: string;
  source_task_id: string;
  last_seen_task_id: string;
  parent_version: number | null;
  occurrence_count: number;
  amount_columns: string[];
  quantity_columns: string[];
  allow_business_vault_fields: boolean;
  content_sha256: string;
  required_params: DistilledScriptRequiredParam[];
  steps: Record<string, unknown>[];
  diff_summary: ScriptDiffSummary | Record<string, unknown> | null;
  created_at_iso: string;
  updated_at_iso: string;
}

export type TenantCostStatus = 'MEASURED' | 'UNMETERED' | 'UNKNOWN';
export type TenantCostSource = 'SELF_REPORTED';

export interface AnalyticsSummary {
  from: string;
  to: string;
  timezone: 'UTC';
  total_tasks: number;
  status_counts: Record<string, number>;
  tier_counts: Record<string, number>;
  total_cost_rmb: string;
  platform_cost_rmb?: string;
  tenant_cost_rmb?: string | null;
  tenant_cost_status?: TenantCostStatus;
  tenant_cost_unmetered_count?: number;
  tenant_cost_unknown_count?: number;
  tenant_cost_source?: TenantCostSource | null;
  tenant_cost_measured_rmb?: string | null;
  tenant_cost_measured_count?: number;
  steps_total: number;
  ax_tree_steps: number;
  vision_calls: number;
  total_tokens?: number;
  replay_task_count: number;
  script_count: number;
  proposal_count: number;
}

export interface CostSeriesPoint {
  bucket_start: string;
  task_count: number;
  cost_rmb: string;
  platform_cost_rmb?: string;
  tenant_cost_rmb?: string | null;
  tenant_cost_status?: TenantCostStatus;
  tenant_cost_unmetered_count?: number;
  tenant_cost_unknown_count?: number;
  tenant_cost_source?: TenantCostSource | null;
  tenant_cost_measured_rmb?: string | null;
  tenant_cost_measured_count?: number;
}

export interface CostSeriesResponse {
  from: string;
  to: string;
  granularity: 'day';
  timezone: 'UTC';
  points: CostSeriesPoint[];
}

export type VisionMode = 'roi_only' | 'roi_first' | 'full_and_roi';

export interface TierPolicyItem {
  tier: TierMode;
  description: string;
  max_steps: number;
  max_vision_calls: number;
  max_consecutive_heals: number;
  max_total_tokens: number;
  max_cost_rmb: string;
  step_timeout_sec: number;
  stagnation_threshold: number;
  allow_proactive_vision: boolean;
  vision_mode: VisionMode;
}

export interface TierPolicyResponse {
  default_tier: TierMode;
  tiers: TierPolicyItem[];
}

export interface AuditTimelineEntry {
  seq: number;
  event_id: string;
  task_id: string;
  step_index: number;
  event_kind: string;
  actor_role: string;
  actor_id: string;
  target_url: string;
  created_at: string;
  created_at_ts: string | null;
  entry_hash: string;
  prev_hash: string;
  frame_id: string | null;
}

export interface AuditChainValidOnly {
  valid: boolean;
}

export interface AuditTimelineResponse {
  from: string | null;
  to: string | null;
  timezone: 'UTC';
  entries: AuditTimelineEntry[];
  next_before_seq: number | null;
  chain_verification: AuditChainValidOnly;
}

export type VaultAuthorizationStatus = 'ACTIVE' | 'REVOKED' | 'EXPIRED' | 'NOT_YET_VALID';

export interface VaultCredentialSummaryItem {
  credential_id: string;
  display_name: string;
  allowlist_profile_id: string;
  authorization_id: string;
  login_url_pattern: string;
  allowed_roles: string[];
  authorization_status: VaultAuthorizationStatus;
}

export interface VaultSummaryResponse {
  tenant_id: string;
  total_count: number;
  credentials: VaultCredentialSummaryItem[];
}

export interface TenantVaultCredentialSummary {
  credential_id: string;
  tenant_id: string;
  display_name: string;
  allowlist_profile_id: string;
  authorization_id: string;
  login_url_pattern: string;
  allowed_roles: string[];
  field_names: string[];
  placeholders: Record<string, string>;
  created_at: string;
  updated_at: string;
}

export interface TenantVaultCredentialCreatePayload {
  current_password: string;
  credential_id: string;
  display_name: string;
  allowlist_profile_id: string;
  authorization_id?: string | null;
  login_url_pattern?: string;
  username: string;
  password: string;
  allowed_roles?: RoleKind[];
  valid_days?: number;
}

export interface TenantVaultCredentialRotatePayload {
  current_password: string;
  username?: string | null;
  password?: string | null;
}

export interface CatalogModelItem {
  channel_env: string;
  channel_kind: string;
  model_key: string;
  model_name: string;
  default_base_url: string;
  is_default: boolean;
  supports_vision: boolean;
  timeout_sec: number;
  temperature: number;
  price_in_per_1m?: string;
  price_out_per_1m?: string;
  price_in_per_1k: string;
  price_out_per_1k: string;
}

export interface TenantCustomModelItem {
  model_name: string;
  channel_kind: 'text' | 'vision';
  model_source: 'BYOK';
  base_url_host: string;
}

export interface TenantModelCatalogResponse {
  strict_inner_model_only: boolean;
  pricing_unit?: 'per_1m_tokens' | 'per_1k_tokens';
  platform_models: CatalogModelItem[];
  tenant_custom_models: TenantCustomModelItem[];
  default_tier: TierMode;
  tier_defaults: TierPolicyItem[];
}

export interface TenantModelConfigStored {
  tenant_id: string;
  configured: boolean;
  enabled: boolean;
  preferred_channel_env: 'prod' | 'demo' | null;
  text_model: string | null;
  vision_model: string | null;
  model_source: 'CATALOG' | 'BYOK' | null;
  require_byok_vision: boolean;
  custom_base_url: string | null;
  has_custom_api_key: boolean;
  api_key_masked: string | null;
  default_tier: TierMode | null;
  default_max_steps: number | null;
  default_max_vision_calls: number | null;
  default_max_total_tokens?: number | null;
  default_max_cost_rmb: string | null;
  tenant_price_in_per_1m?: string | null;
  tenant_price_out_per_1m?: string | null;
  tenant_price_in_per_1k: string | null;
  tenant_price_out_per_1k: string | null;
  updated_by: string;
  updated_at_iso: string | null;
}

export interface TenantModelConfigEffective {
  channel_env: string;
  text_model: string;
  vision_model: string;
  model_source: 'CATALOG' | 'BYOK';
  custom_base_url: string | null;
  require_byok_vision: boolean;
  vision_route_source: 'CATALOG' | 'BYOK' | 'NONE';
  vision_fallback_channel: string;
  vision_fallback_endpoint_host: string;
  byok_vision_ready: boolean;
  default_tier: TierMode;
  default_max_steps: number;
  default_max_vision_calls: number;
  default_max_total_tokens?: number;
  default_max_cost_rmb: string;
  strict_inner_model_only: boolean;
  field_sources: Record<string, string>;
}

export interface TenantModelConfigResponse {
  stored: TenantModelConfigStored;
  effective: TenantModelConfigEffective;
}

export interface TenantModelConfigUpdateRequest {
  enabled: boolean;
  preferred_channel_env: 'prod' | 'demo' | null;
  text_model: string | null;
  vision_model: string | null;
  model_source: 'CATALOG' | 'BYOK' | null;
  require_byok_vision: boolean;
  custom_base_url: string | null;
  api_key?: string | null;
  default_tier: TierMode | null;
  default_max_steps: number | null;
  default_max_vision_calls: number | null;
  default_max_total_tokens?: number | null;
  default_max_cost_rmb: string | null;
  tenant_price_in_per_1m?: string | null;
  tenant_price_out_per_1m?: string | null;
  tenant_price_in_per_1k?: string | null;
  tenant_price_out_per_1k?: string | null;
}

export interface TenantModelProbeRequest {
  preferred_channel_env?: 'prod' | 'demo' | null;
  text_model?: string | null;
  vision_model?: string | null;
  channel_kind: 'text' | 'vision';
  model_source?: 'CATALOG' | 'BYOK' | null;
  custom_base_url?: string | null;
  api_key?: string | null;
}

export interface TenantModelProbeResponse {
  ok: boolean;
  model_present: boolean | null;
  models: string[];
  latency_ms: number;
  effective_channel: string;
  effective_model: string;
  target_endpoint: string;
  message: string;
}

export interface UserModelConfigStored extends TenantModelConfigStored {
  user_id: string;
}

export interface UserModelConfigResponse {
  tenant_id: string;
  user_id: string;
  allow_user_byok: boolean;
  user_byok_blocked: boolean;
  inheriting_tenant_default: boolean;
  stored: UserModelConfigStored;
  tenant_default: TenantModelConfigEffective;
  effective: TenantModelConfigEffective;
}

export interface UserModelConfigUpdateRequest {
  enabled: boolean;
  preferred_channel_env: 'prod' | 'demo' | null;
  text_model: string | null;
  vision_model: string | null;
  model_source: 'CATALOG' | 'BYOK' | null;
  require_byok_vision: boolean;
  custom_base_url: string | null;
  api_key?: string | null;
  default_tier: TierMode | null;
  default_max_steps: number | null;
  default_max_vision_calls: number | null;
  default_max_total_tokens?: number | null;
  default_max_cost_rmb: string | null;
}

export interface AdminUserModelConfigItem {
  user_id: string;
  username: string;
  display_name: string;
  role: RoleKind;
  active: boolean;
  allow_user_byok: boolean;
  user_byok_blocked: boolean;
  inheriting_tenant_default: boolean;
  stored: UserModelConfigStored;
  effective: TenantModelConfigEffective;
}

export interface AdminUserModelConfigListResponse {
  tenant_id: string;
  allow_user_byok: boolean;
  total: number;
  limit: number;
  offset: number;
  items: AdminUserModelConfigItem[];
}

export type BatchExecutionMode = 'script' | 'instruction';
export type BatchScheduleMode = 'immediate' | 'offpeak';
export type BatchJobStatus =
  | 'PENDING'
  | 'WAITING_OFFPEAK'
  | 'RUNNING'
  | 'PENDING_BUDGET'
  | 'COMPLETED'
  | 'PARTIAL_FAILED'
  | 'FAILED'
  | 'CANCELLED';
export type BatchItemStatus =
  | 'PENDING'
  | 'RUNNING'
  | 'SUSPENDED'
  | 'COMPLETED'
  | 'FAILED'
  | 'CANCELLED'
  | 'EXPIRED';
export type BatchSuspendedKind = '' | 'L3_PARKED' | 'TAKEOVER_HOLD';
export type ExportFormat = 'html' | 'pdf' | 'zip';

export interface BatchPreviewResponse {
  valid: boolean;
  execution_mode: BatchExecutionMode;
  source_filename: string;
  file_format: 'csv' | 'xlsx';
  detected_encoding: string;
  row_count: number;
  headers: string[];
  sample_rows: Record<string, string>[];
  required_params: string[];
  suggested_mapping: Record<string, string>;
  unused_headers: string[];
  duplicate_headers: string[];
  missing_params: string[];
  invalid_row_numbers: number[];
  errors: string[];
}

export interface BatchItem {
  item_id: string;
  batch_id: string;
  row_index: number;
  status: BatchItemStatus;
  suspended_kind: BatchSuspendedKind;
  task_id: string | null;
  parked_approval_id: string | null;
  attempts: number;
  max_retries: number;
  error_retryable: boolean;
  error_code: string;
  error_message: string;
  receipt_summary: Record<string, unknown>;
  platform_cost_rmb: string;
  tenant_cost_rmb: string | null;
  tenant_cost_status: TenantCostStatus;
  is_offpeak_routed: boolean;
  created_at_iso: string;
  updated_at_iso: string;
}

export interface BatchJobSummary {
  batch_id: string;
  tenant_id: string;
  created_by: string;
  created_by_role: string;
  title: string;
  execution_mode: BatchExecutionMode;
  schedule_mode: BatchScheduleMode;
  status: BatchJobStatus;
  profile_id: string;
  credential_id: string | null;
  script_id: string | null;
  script_version: number | null;
  tier: TierMode;
  source_filename: string;
  source_file_format: 'csv' | 'xlsx';
  source_encoding: string;
  total_rows: number;
  pending_rows: number;
  running_rows: number;
  suspended_rows: number;
  completed_rows: number;
  failed_rows: number;
  cancelled_rows: number;
  expired_rows: number;
  cancel_requested: boolean;
  max_cost_rmb: string;
  platform_cost_rmb: string;
  tenant_cost_rmb: string | null;
  tenant_cost_status: TenantCostStatus;
  tenant_cost_source: TenantCostSource | null;
  started_at_iso: string | null;
  finished_at_iso: string | null;
  created_at_iso: string;
  updated_at_iso: string;
}

export interface BatchJobDetail extends BatchJobSummary {
  start_url: string;
  column_mapping: Record<string, string>;
  instruction_template: string;
  instruction_column: string;
  amount_columns: string[];
  quantity_columns: string[];
  items: BatchItem[];
  items_total: number;
}

export interface BatchListResponse {
  total: number;
  items: BatchJobSummary[];
}

export interface BatchResumeRequest {
  retry_failed?: boolean;
  max_cost_rmb?: string | null;
}

export interface ParkedSnapshotComparisonItem {
  field_key: string;
  label: string;
  kind: string;
  expected_value: string;
  actual_value: string;
  matched: boolean;
  diff_yuan: string | null;
  error: string | null;
}

export interface ParkedSnapshotResponse {
  batch_id: string;
  row_index: number;
  item_id: string;
  task_id: string | null;
  parked_approval_id: string;
  original_approval_status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED_OR_STALE';
  status_note: string;
  target_label: string;
  page_url: string;
  all_matched: boolean;
  total_diff_yuan: string;
  comparisons: ParkedSnapshotComparisonItem[];
  roi_image_base64: string;
  created_at_iso: string;
  expires_at_iso: string;
}

export interface HttpTrafficLogItem {
  log_id: string;
  tenant_id: string;
  user_id: string | null;
  actor_role: string | null;
  method: string;
  path: string;
  query_redacted: string;
  status_code: number;
  latency_ms: number;
  client_ip: string;
  request_bytes: number;
  response_bytes: number;
  created_at_iso: string;
}

export interface HttpTrafficLogSummary {
  total_requests: number;
  error_requests: number;
  avg_latency_ms: number;
  total_response_bytes: number;
}

export interface HttpTrafficLogListResponse {
  total: number;
  items: HttpTrafficLogItem[];
  summary: HttpTrafficLogSummary;
}


// ---------- W35 批量直采 ----------

export interface BulkCollectReportSpec {
  report_key: string;
  name: string;
  system: string;
  system_label: string;
  period: 'current' | 'prior';
  area_policy: 'region' | 'all';
  date_mode: 'range' | 'natural_month';
}

export interface BulkCollectCatalog {
  target_month_default: string;
  area_code_default: string;
  total: number;
  systems: { key: string; label: string }[];
  reports: BulkCollectReportSpec[];
}

export interface BulkCollectItem {
  report_key: string;
  name: string;
  system: string;
  system_label: string;
  period: 'current' | 'prior';
  area_code: string;
  area_filter: string;
  filename: string | null;
  size_bytes: number;
  sha256: string | null;
  row_count: number | null;
  status: 'pending' | 'running' | 'success' | 'failed' | 'cancelled';
  attempts: number;
  duration_ms: number;
  error: string | null;
  note: string | null;
  data_warning?: string | null;
  started_at: string | null;
  finished_at: string | null;
  target_month: string;
}

export interface BulkCollectPeriodWindow {
  current_start: string;
  current_end: string;
  prior_start: string;
  prior_end: string;
  natural_month_end: string;
}

export interface BulkCollectSummary {
  total: number;
  success: number;
  failed: number;
  pending: number;
  cancelled?: number;
}

export interface BulkCollectJob {
  job_id: string;
  tenant_id: string;
  owner_user_id: string;
  target_month: string;
  area_code: string;
  subdir: string;
  download_dir: string;
  status: 'queued' | 'running' | 'completed' | 'partial_failed' | 'failed' | 'cancelled';
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  total_duration_ms?: number;
  error: string | null;
  summary: BulkCollectSummary;
  reports: BulkCollectItem[];
  total: number;
  success_count: number;
  failed_count: number;
  cancelled_count?: number;
  auto_retry_count?: number;
  auto_retry_max?: number;
  auto_retry_scheduled_at?: string | null;
  period_anchor_at?: string | null;
  period_window?: BulkCollectPeriodWindow | null;
  missing_catalog_keys?: string[];
  empty_data_count?: number;
  empty_data_reports?: string[];
  archive_ready: boolean;
  manifest_url: string;
  archive_url: string;
}

export type BulkCollectRetryMode = 'failed_only' | 'all' | 'missing_catalog';

export interface BulkCollectBackfillAllItem {
  job_id: string;
  target_month: string;
  area_code: string;
  missing_keys: string[];
  status: 'pending' | 'running' | 'completed' | 'failed' | 'cancelled';
  error: string | null;
  started_at: string | null;
  finished_at: string | null;
}

export interface BulkCollectBackfillAllStatus {
  batch_id: string | null;
  tenant_id: string;
  owner_user_id: string;
  running: boolean;
  cancel_requested: boolean;
  total: number;
  completed_count: number;
  failed_count: number;
  cancelled_count: number;
  pending_count: number;
  current_month: string | null;
  current_job_id: string | null;
  started_at: string | null;
  finished_at: string | null;
  items: BulkCollectBackfillAllItem[];
}

export interface BulkCollectDeleteResult {
  deleted: boolean;
  job_id: string;
  files_deleted: boolean;
  warning?: string;
}

export interface BulkCollectCleanupCandidate {
  job_id: string;
  target_month: string;
  area_code?: string;
  status: string;
  created_at?: string;
  finished_at?: string | null;
  size_bytes: number;
  reason: string;
}

export interface BulkCollectCleanupPolicy {
  keep_current_month: number;
  keep_history_month: number;
  incomplete_ttl_days: number;
}

export interface BulkCollectCleanupResult {
  dry_run: boolean;
  current_month?: string;
  policy?: BulkCollectCleanupPolicy;
  candidates: BulkCollectCleanupCandidate[];
  kept_count: number;
  reclaimable_bytes: number;
  deleted_count: number;
  deleted_job_ids?: string[];
  freed_bytes?: number;
}

export interface BulkCollectCreatePayload {
  target_month: string;
  area_code: string;
  subdir: string;
  credentials: {
    bi: string;
    pos: string;
    ec: string;
  };
}

export type BulkCollectScheduleMonthStrategy = 'auto_t_minus_1';

export interface BulkCollectScheduleCredentials {
  bi: string;
  pos: string;
  ec: string;
}

export interface BulkCollectSchedule {
  tenant_id: string;
  enabled: boolean;
  run_times: string[];
  area_code: string;
  credentials: BulkCollectScheduleCredentials;
  month_strategy: BulkCollectScheduleMonthStrategy;
  last_triggered_at: string | null;
  last_slot_key: string | null;
  last_status: string | null;
  last_job_id: string | null;
  last_message: string | null;
  next_run_at: string | null;
  updated_at: string | null;
  updated_by_user_id: string | null;
  scheduler_enabled: boolean;
}

export interface BulkCollectScheduleUpdatePayload {
  enabled: boolean;
  run_times: string[];
  area_code: string;
  credentials: BulkCollectScheduleCredentials;
  month_strategy: BulkCollectScheduleMonthStrategy;
}

export interface BulkCollectScheduleRunNowResponse {
  target_month: string;
  job: BulkCollectJob;
  schedule: BulkCollectSchedule;
}
