export type RoleKind = 'OPERATOR' | 'APPROVER' | 'SCRIPT_ADMIN' | 'AUDITOR';

export type TierMode = 'fast' | 'balanced' | 'precision';

export type LiveViewMode = 'clean' | 'som' | 'axtree';

export type BackendTaskStatus =
  | 'PENDING'
  | 'RUNNING'
  | 'NEEDS_CLARIFICATION'
  | 'WAITING_HUMAN_TAKEOVER'
  | 'PENDING_HUMAN_APPROVAL'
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
}

export interface TokenResponse {
  access_token: string;
  token_type: 'bearer';
  expires_at_iso: string;
  user: UserProfile;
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

export interface AllowlistProfile {
  profile_id: string;
  name: string;
  track: string;
  enabled: boolean;
  authorization_id: string;
  valid_until: string;
  path_prefixes: string[];
}

export interface TaskSummary {
  task_id: string;
  tenant_id: string;
  initiator_id: string;
  initiator_role: string;
  profile_id: string;
  credential_id: string | null;
  tier: TierMode;
  instruction: string;
  status: BackendTaskStatus;
  circuit_break_reason: string;
  steps_used: number;
  vision_calls_used: number;
  total_cost_rmb: string;
  receipt_summary: Record<string, string>;
  error_message: string;
  security_reason: string;
  pending_approval_id: string | null;
  clarification_questions: string[];
  created_at_iso: string;
  updated_at_iso: string;
}

export interface ApprovalSummary {
  approval_id: string;
  task_id: string;
  tenant_id: string;
  profile_id: string;
  initiator_id: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED_OR_STALE';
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
  | 'heartbeat';

export interface SSEEventItem {
  event_id: number;
  event: SSEEventName;
  task_id: string;
  timestamp_iso: string;
  payload: Record<string, unknown>;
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
  updated_at_iso: string;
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
  steps_total: number;
  ax_tree_steps: number;
  vision_calls: number;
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

