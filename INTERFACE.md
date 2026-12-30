# INTERFACE · 行者（WebOperon）核心模块接口契约

> 原则：任何被下游卡或 `backend/` 引用的公开函数、类、dataclass 与异常签名在此锁定；改动签名时须在同卡内同步本文件。

---

## 1. `core/settings.py`（W01）

- `TierMode = Literal["fast", "balanced", "precision"]`
- `AuditImageFormat = Literal["webp", "jpeg"]`
- `class AppSettings(BaseModel)`:
  - `model_env: str = "demo"`
  - `strict_inner_model_only: bool = False`
  - `inner_model_extra_hosts: tuple[str, ...] = ()`
  - `browser_pool_max_sessions: int = 2`（`>= 1`，4C8G 起步建议 `1~2`）
  - `browser_headless: bool = True`
  - `browser_ws_endpoint: str = ""`
  - `browser_executable_path: str = ""`
  - `browser_session_idle_ttl_sec: int = 300`（`>= 10`）
  - `browser_session_max_age_sec: int = 1800`（`>= 30`）
  - `browser_reap_interval_sec: int = 30`（`>= 1`）
  - `vault_db_path: str = "data/vault/vault.db"`
  - `vault_master_key_env: str = "VAULT_MASTER_KEY"`
  - `approval_hmac_secret_env: str = "APPROVAL_HMAC_SECRET"`
  - `safety_policy_path: str = "config/safety_policy.yaml"`
  - `offpeak_enabled: bool = True`
  - `offpeak_start_hhmm: str = "02:00"`
  - `offpeak_end_hhmm: str = "08:00"`
  - `audit_frame_retention_days: int = 30`（`>= 1`）
  - `audit_max_disk_gb: Decimal = Decimal("10.00")`（`> 0`）
  - `audit_image_format: AuditImageFormat = "webp"`
  - `audit_image_quality: int = 75`（`1..100`）
  - `audit_frames_dir: str = "data/audit_frames"`
  - `audit_db_path: str = "data/audit/audit.db"`
  - `default_tier: TierMode = "balanced"`
  - `tier_budgets_path: str = "config/tier_budgets.yaml"`
  - `backend_db_path: str = "data/backend/backend.db"`
  - `upload_dir: str = "data/uploads"`
  - `jwt_secret_key_env: str = "JWT_SECRET_KEY"`
  - `jwt_expire_minutes: int = 480`（`>= 5`）
  - `stream_ticket_ttl_sec: int = 60`（`>= 5`）
  - `live_stream_interval_ms: int = 500`（`200..5000`）
  - `suspended_task_max_hold_sec: int = 900`（`>= 10`）
  - `suspended_reap_interval_sec: int = 10`（`>= 1`）
  - `cors_allowed_origins: tuple[str, ...]`
  - `max_upload_file_mb: int = 200`（`>= 1`）
  - `axtree_include_offscreen: bool = False`
  - `axtree_max_nodes: int = 260`（`20..500`）
  - `wait_poll_interval_sec: float = 1.5`（`0.05..10.0`）
  - `wait_adaptive_max_sec: float = 30.0`（`1.0..120.0`）
  - `wait_max_consecutive_without_stagnation: int = 6`（`1..30`）
  - `@classmethod def from_env(cls, env: Mapping[str, str] | None = None) -> "AppSettings"`
  - `def is_offpeak_time(self, now_local: datetime | None = None) -> bool`

## 2. `core/privacy_sanitizer.py`（W01）

- `class SecretLeakBlockedError(RuntimeError)`：当待发送消息文本命中 `forbidden_secrets` 明文时立即抛出（异常消息禁止回显明文秘密）。
- `def sanitize_text(text: str, forbidden_secrets: Sequence[str] = ()) -> tuple[str, dict[str, int]]`
- `def sanitize_messages(messages: list[dict[str, Any]], forbidden_secrets: Sequence[str] = ()) -> tuple[list[dict[str, Any]], dict[str, int]]`
  - 深拷贝并脱敏 `content` 字符串及 `[{"type": "text", ...}, {"type": "image_url", ...}]` 多模态列表中的文本块，完整保全 `image_url` 结构。

## 3. `core/llm_gateway.py`（W01）

- `ChannelKind = Literal["text", "vision", "batch_offpeak"]`
- `TransportCallable = Callable[[RouteSelection, list[dict[str, Any]], float | None, float], dict[str, Any]]`
- `@dataclass(frozen=True) class RouteSelection`:
  `env_name: str`, `channel: ChannelKind`, `model_key: str`, `model_name: str`, `base_url: str`, `api_key_env: str`, `timeout_sec: float`, `temperature: float`, `price_in_per_1k: Decimal`, `price_out_per_1k: Decimal`, `is_offpeak_active: bool`
- `@dataclass(frozen=True) class LLMResponse`:
  `content: str`, `route: RouteSelection`, `prompt_tokens: int`, `vision_tokens: int`, `completion_tokens: int`, `cost_rmb: Decimal`, `latency_ms: int`, `sanitized_stats: dict[str, int]`, `raw: dict[str, Any]`
- `class InnerModelHostForbiddenError(ValueError)`
- `class StructuredRepairError(RuntimeError)`
- `class UsageLedger`:
  - `record(response: LLMResponse) -> None`
  - `snapshot() -> dict[str, Any]`
- `class LLMGateway`:
  - `__init__(self, settings: AppSettings | None = None, config_path: Path | str | None = None, transport: TransportCallable | None = None)`
  - `list_vision_candidates(self) -> list[dict[str, Any]]`
  - `is_in_offpeak_window(self, now_local: datetime | None = None) -> bool`
  - `resolve_route(self, channel: ChannelKind = "text", *, model_override: str | None = None, is_batch: bool = False, force_offpeak: bool = False, now_local: datetime | None = None) -> RouteSelection`
  - `chat(self, messages: list[dict[str, Any]], *, channel: ChannelKind = "text", model_override: str | None = None, is_batch: bool = False, force_offpeak: bool = False, now_local: datetime | None = None, temperature: float | None = None, timeout: float | None = None, forbidden_secrets: Sequence[str] = ()) -> LLMResponse`
  - `chat_vision(self, messages: list[dict[str, Any]], *, image_bytes_list: Sequence[bytes], image_mime: str = "image/png", detail: Literal["low", "high", "auto"] = "auto", model_override: str | None = None, temperature: float | None = None, timeout: float | None = None, forbidden_secrets: Sequence[str] = ()) -> LLMResponse`
  - `chat_structured_with_repair(self, messages: list[dict[str, Any]], schema_model: type[TModel], *, channel: ChannelKind = "text", model_override: str | None = None, max_repair_rounds: int = 2, validator_fn: Callable[[TModel], None] | None = None, forbidden_secrets: Sequence[str] = ()) -> tuple[TModel, list[LLMResponse]]`
  - `usage_summary(self) -> dict[str, Any]`

## 4. `core/domain_allowlist.py`（W02）

- `TrackKind = Literal["automated_range", "live_demo", "customer_prod"]`
- `CheckContext = Literal["navigation", "auth_redirect", "api_call"]`
- `MatchedScope = Literal["primary", "auth_redirect", "none"]`
- `@dataclass(frozen=True) class HostRule`: `pattern: str`, `ports: tuple[int, ...] = ()`, `allow_any_port: bool = False`, `schemes: tuple[str, ...] = ("http", "https")`
- `@dataclass(frozen=True) class AllowlistProfile`: `profile_id: str`, `name: str`, `track: TrackKind`, `enabled: bool`, `authorization_id: str`, `valid_until: datetime`, `allowed_hosts: tuple[HostRule, ...]`, `auth_redirect_hosts: tuple[HostRule, ...] = ()`, `path_prefixes: tuple[str, ...] = ("/",)`
- `@dataclass(frozen=True) class AllowlistDecision`: `allowed: bool`, `url: str`, `normalized_host: str`, `port: int | None`, `profile_id: str`, `track: str`, `authorization_id: str`, `matched_scope: MatchedScope`, `reason: str`
- `@dataclass(frozen=True) class DomainViolationAlert`: `timestamp_iso: str`, `profile_id: str`, `authorization_id: str`, `url: str`, `context: CheckContext`, `reason: str`
- `class DomainNotAllowedError(PermissionError)`：携带 `decision: AllowlistDecision` 与 `alert: DomainViolationAlert`。
- `class DomainAllowlistGuard`:
  - `__init__(self, config_path: Path | str | None = None, profiles: Sequence[AllowlistProfile] | None = None)`
  - `list_profiles(self, track: TrackKind | None = None) -> list[AllowlistProfile]`
  - `get_profile(self, profile_id: str) -> AllowlistProfile`
  - `assert_allowed(self, url: str, *, profile_id: str, context: CheckContext = "navigation", allow_auth_redirect: bool = True, now: datetime | None = None) -> AllowlistDecision`
  - `check_redirect_chain(self, urls: Sequence[str], *, profile_id: str, now: datetime | None = None) -> list[AllowlistDecision]`
  - `get_alerts(self) -> list[DomainViolationAlert]`
  - `clear_alerts(self) -> None`

## 5. `range/mock_portal.py`（W02）

- 公开常量：`RANGE_DEFAULT_USERNAME`, `RANGE_DEFAULT_PASSWORD`, `ALLOWED_BIZ_TYPES`, `ALLOWED_TAX_PROFILES`, `EXTERNAL_TRAP_URL`
- `class RangeStateStore`: `reset() -> None`
- `def create_range_app(state: RangeStateStore | None = None, *, require_captcha: bool = True) -> FastAPI`
  - 路由：`/health`, `/api/range/reset`, `/login`, `/api/captcha/slider/verify`, `/api/login`, `/api/logout`, `/portal/declaration`, `/api/upload`, `/api/drafts`, `/api/drafts/{draft_id}`, `/api/declarations/submit`, `/api/receipts/{receipt_no}`, `/portal/receipt/{receipt_no}`

## 6. `range/server.py`（W02）

- `class RangeServer`:
  - `__init__(self, host: str = "127.0.0.1", port: int = 0, *, require_captcha: bool = True, state: RangeStateStore | None = None)`
  - `@property def base_url(self) -> str`
  - `start(self, startup_timeout_sec: float = 5.0) -> "RangeServer"`
  - `stop(self) -> None`
  - 上下文管理器 `__enter__` / `__exit__` 与 CLI `python -m range.server --host 127.0.0.1 --port 18900`

## 7. `core/credential_vault.py`（W03）

- **加密架构约定**：采用 SQLAlchemy 2.0 四表模型（`authorization_records`、`vault_credentials`、`vault_secret_fields`、`vault_access_audit`）；凭证秘密**按字段分行加密落盘**（`vault_secret_fields`），每字段独立生成 96-bit（12 字节）随机 `nonce`，并使用 `AES-256-GCM` 绑定固定 AAD `weboperon-vault-v1|{credential_id}|{allowlist_profile_id}|{field_name}`。
- **主密钥备份与轮换契约**：主密钥 `VAULT_MASTER_KEY` 必须为 32 字节（URL-safe Base64 或 64 位 hex），严禁与 `vault.db` 同目录裸存，须离线冷备份；主密钥轮换通过 `rewrap_all_secrets()` 在单事务内原子重加密全部字段并更新 `key_id`。
- 异常：`VaultConfigurationError(ValueError)`, `VaultAuthorizationError(PermissionError)`, `VaultIntegrityError(RuntimeError)`
- 数据对象：`AuthorizationSpec`, `VaultCredentialSummary`, `VaultAuditEntry`
- ORM 模型：`AuthorizationRecordModel`, `VaultCredentialModel`, `VaultSecretFieldModel`, `VaultAccessAuditModel`
- `class CredentialVault`:
  - `@staticmethod def generate_master_key() -> str`
  - `register_authorization(...) -> AuthorizationSpec` / `revoke_authorization(authorization_id, *, actor_role="SCRIPT_ADMIN") -> None`
  - `store_credential(...) -> VaultCredentialSummary` / `rotate_credential(...) -> VaultCredentialSummary`
  - `rewrap_all_secrets(new_master_key, *, new_key_id, actor_role="SCRIPT_ADMIN", task_id="admin-rewrap") -> int`
  - `get_credential_summary(credential_id) -> VaultCredentialSummary` / `list_credentials(profile_id=None) -> list[VaultCredentialSummary]`
  - `resolve_secret_for_injection(credential_id, *, field_name, target_url, actor_role, task_id, allowlist_guard, now=None) -> tuple[str, str]`
  - `get_forbidden_secrets(credential_id) -> tuple[str, ...]`
  - `list_audit_logs(*, credential_id=None, task_id=None) -> list[VaultAuditEntry]`

## 8. `core/browser_pool.py`（W03）

- **网络层拦截与 `reap` 回收机制**：每个独立 `BrowserContext` 注册 `context.route("**/*", ...)` 物理拦截超域导航与越权子请求；会话受空闲 TTL（默认 `300s`）、最大存活时长（默认 `1800s`）、后台巡检（每 `30s`）及满槽 `acquire()` 即时抢占 `reap` 四重回收控制。
- 异常：`BrowserPoolExhaustedError(TimeoutError)`, `BrowserSessionClosedError(RuntimeError)`
- `def resolve_chromium_executable(explicit_path: str = "") -> str | None`
- `class BrowserSession`: `session_id`, `task_id`, `profile_id`, `context`, `page`, `allowlist_guard`, `current_url`, `touch()`, `is_alive()`, `async def goto(...)`
- `class AsyncBrowserPool`:
  - `async def start() -> "AsyncBrowserPool"` / `async def close() -> None`
  - `async def acquire(task_id, profile_id, *, timeout_sec=10.0) -> BrowserSession`
  - `async def release(session_id) -> None`
  - `async def reap_stale_sessions(now=None) -> list[str]`
  - `def pool_status() -> dict[str, Any]`

## 9. `core/blind_injector.py`（W03）

- `@dataclass(frozen=True) class BlindInjectionResult`: `credential_id`, `authorization_id`, `target_url`, `injected_fields`, `masked_preview`（固定 `"********"`，零明文残留）
- `class BlindCredentialInjector`:
  - `@staticmethod def parse_placeholder(raw: str) -> tuple[str, str] | None`（匹配 `{{vault.<credential_id>.<field_name>}}`）
  - `async def fill_login_credentials(session, credential_id, *, username_selector, password_selector, actor_role, task_id, now=None) -> BlindInjectionResult`
  - `async def fill_value_or_placeholder(session, selector, value, *, actor_role, task_id, now=None) -> BlindInjectionResult | None`

## 10. `core/perception_models.py`（W04）

- `VLMTriggerReason = Literal["SEMANTIC_VACUUM", "STAGNATION_HEAL", "CAPTCHA_OR_AUTH_CHALLENGE", "L3_PRE_SUBMIT_EVIDENCE"]`
- `@dataclass(frozen=True)`: `BoundingBox`, `AXNode`, `AXSnapshot`, `VLMTriggerDecision`, `VisionFrame`, `PerceptionBundle`

## 11. `core/axtree_extractor.py`（W04）

- **内核范围显式声明**：本模块基于 Chromium CDP（`Accessibility.getFullAXTree`）配合 `page.frames` 实现全框架（含同源/跨域 `iframe`）统一编号无障碍抽取，**仅支持 Chromium 内核**（与容器化浏览器农场锁定 Chromium 架构一致；非 Chromium 页面调用将直接抛出 `ChromiumCDPRequiredError`）。
- 异常：`ChromiumCDPRequiredError(RuntimeError)`
- `class AXTreeExtractor`:
  - `async def extract(self, page: Any) -> AXSnapshot`（只读抽取，零 DOM 写入污染）
- `def evaluate_vlm_triggers(snapshot: AXSnapshot, *, recent_dom_hashes: Sequence[str] = (), recent_urls: Sequence[str] = (), pending_l3_target_id: int | None = None, stagnation_threshold: int = 2, waiting_mode: bool = False) -> VLMTriggerDecision`

## 12. `core/som_vision.py`（W04）

- `def compute_roi_box(snapshot: AXSnapshot, focus_element_ids: Sequence[int], *, margin_px: int = 120, use_parent_container: bool = True) -> BoundingBox`
- `class SoMVisionRenderer`（纯服务端 `Pillow` 离线渲染，零网页 DOM 注入）：
  - `render_full(self, clean_png_bytes: bytes, snapshot: AXSnapshot, *, max_long_edge: int = 1280) -> VisionFrame`
  - `render_roi(self, clean_png_bytes: bytes, snapshot: AXSnapshot, focus_element_ids: Sequence[int], *, margin_px: int = 120, use_parent_container: bool = True) -> VisionFrame`

## 13. `core/vlm_benchmark.py`（W04）

- **评测可追溯与采样契约**：VLM 选型统一锁定 `BENCHMARK_TEMPERATURE = 0.0`；候选模型 100% 从 `LLMGateway.list_vision_candidates()` 动态读取；输出报告强制记录每个候选的真实 `model_name`、`evaluated_at_iso` 跑分时间、`temperature=0.0`、三大指标（`som_hit_rate`、`hallucination_rate`、`honest_refusal_rate`）与 `Decimal` 精确 `total_cost_rmb` 以便追溯与实弹重跑。
- `BENCHMARK_TEMPERATURE = 0.0`
- `class VLMActionDecisionSchema(BaseModel)`
- `@dataclass(frozen=True)`: `BenchmarkCase`, `ModelBenchmarkMetrics`, `BenchmarkReport`
- `async def build_24_case_corpus(output_dir: Path | None = None, *, headless: bool = True) -> list[BenchmarkCase]`
- `class VLMSelectionBenchmark`:
  - `evaluate(self, corpus: Sequence[BenchmarkCase], *, candidate_keys: Sequence[str] | None = None) -> BenchmarkReport`

## 14. `core/executor_models.py`（W05）

- `ActionKind = Literal["click", "fill", "select_option", "upload_file", "scroll", "wait_network_idle", "switch_tab", "extract_table", "pause_for_human"]`
- `ExecutionPhase = Literal["AUTH", "BUSINESS"]`
- `ActionLevel = Literal["L1", "L2", "L3"]`
- `ExecutionStatus = Literal["SUCCESS", "PENDING_HUMAN_APPROVAL", "WAITING_HUMAN_TAKEOVER", "BLOCKED_ALLOWLIST", "REJECTED", "HIGH_RISK_VIOLATION", "FAILED"]`
- `@dataclass(frozen=True)`: `FieldExpectation`, `FieldComparison`, `ReconciliationReport`, `BrowserAction`, `GateDecision`, `ApprovalChallenge`, `ApprovalSignature`, `L3ApprovalPacket`, `HumanTakeoverPacket`, `HighRiskViolationAlert`, `ExecutionResult`

## 15. `core/decimal_reconciler.py`（W05 / W29.8 扩展）

- `def normalize_field_label(raw: str) -> str`（W29.8 新增：折叠空白并移除 `*`、`*`、`:`、`：` 及括号单位如 `（元）`/`(元)`/`（万元）`/`(万元)`/`（人民币）`，仅在规范化后非空时用于兜底匹配）
- `def parse_decimal_yuan(raw: Any) -> Decimal`（严禁 `float`，统一 `ROUND_HALF_UP` 量化至 `0.01` 元）
- `class DecimalReconciler`:
  - `async def read_field_value(self, page: Any, expectation: FieldExpectation, *, snapshot: AXSnapshot | None = None) -> tuple[bool, str, str]`
  - `async def reconcile(self, page: Any, expectations: Sequence[FieldExpectation], *, snapshot: AXSnapshot | None = None, now: datetime | None = None) -> ReconciliationReport`

## 16. `core/safety_gate.py`（W05）

- **不可绕过安全契约**：① `APPROVAL_HMAC_SECRET` 至少 `32` 字节，缺失或过短 fail-closed 抛 `SafetyConfigurationError`；② 页面 `action_level_hint` 单向只升不降（`L2`/`L1` 不构成豁免），未知 `click` 默认 fail-closed 判 `L3`；③ 认证豁免绑定服务端 `AUTH` 阶段与 `login_url_pattern` 单次生效；④ L1/L2 点击后执行请求观测与 DOM 回读补偿控制，命中终局提交信号即判 `HIGH_RISK_VIOLATION` 并锁死会话；⑤ `ApprovalAuthority` 强制校验 `approver_role == "APPROVER"` 且与发起人分离、一次性核销防重放与实时 DOM 指纹一致。
- 异常：`SafetyConfigurationError(ValueError)`, `SafetyGateBlockedError(PermissionError)`, `InvalidApprovalSignatureError(PermissionError)`, `DecimalReconciliationError(ValueError)`, `HumanTakeoverRequiredError(RuntimeError)`
- `class SafetyPolicyStore`: 加载 `config/safety_policy.yaml`
- `class ApprovalAuthority`: `generate_hmac_secret()`, `issue_challenge(...)`, `sign_approval(...)`, `verify_and_consume(...)`
- `class SafetyGate`: `validate_authorization(...)`, `detect_human_takeover(...)`, `classify_action(...)`, `check_post_action_violation(...)`, `get_violation_alerts()`

## 17. `core/action_executor.py`（W05）

- `class ActionExecutor`:
  - `get_session_phase(self, session_id: str) -> ExecutionPhase`
  - `async def execute_action(self, session: BrowserSession, action: BrowserAction, *, actor_role: str = "USER", actor_id: str = "op-default", task_id: str | None = None, snapshot_before: AXSnapshot | None = None, authorization: AuthorizationSpec | None = None, now: datetime | None = None, skip_cdp_count: bool = False, include_offscreen: bool | None = None, max_nodes: int | None = None, adaptive_wait: bool = False, adaptive_max_wait_sec: float | None = None, adaptive_poll_interval_sec: float = 1.5, consecutive_waits: int = 0, wait_timeout_explicit: bool | None = None, should_interrupt: Callable[[], bool] | None = None) -> ExecutionResult`
  - `async def resume_l3_approved(self, session: BrowserSession, packet: L3ApprovalPacket, signature: ApprovalSignature, *, authorization: AuthorizationSpec | None = None, now: datetime | None = None) -> ExecutionResult`
  - `async def resume_after_human_takeover(self, session: BrowserSession, packet: HumanTakeoverPacket) -> AXSnapshot`

## 18. `core/planner_models.py`（W06）

- `RunStatus = Literal["COMPLETED", "NEEDS_CLARIFICATION", "PENDING_HUMAN_APPROVAL", "WAITING_HUMAN_TAKEOVER", "ESCALATED_TO_HUMAN", "CIRCUIT_BROKEN", "TERMINATED_SECURITY", "FAILED"]`
- `CircuitBreakReason = Literal["STEP_LIMIT", "VISION_LIMIT", "HEAL_LIMIT", "TOKEN_BUDGET", "COST_BUDGET", "NONE"]`
- `HealErrorSource = Literal["SCHEMA_REPAIR", "ACTION_FAILED", "PAGE_ALERT", "STAGNATION", "DECIMAL_MISMATCH", "APPROVAL_REJECTED"]`
- Pydantic v2 Schema：`PlannedFieldExpectationSchema`, `TaskPlanStepSchema`, `TaskPlanSchema`, `NextActionDecisionSchema`（`extra="forbid"`；`W29.4` 新增 `wait_timeout_ms: int | None = None`，`500..120000`）
- `@dataclass(frozen=True)`: `AttachmentSummary`, `HealFeedback`, `StepTraceRecord`, `AgentRunState`

## 19. `core/attachment_parser.py`（W06）

- **XLSX 安全与对账口径**：对齐 `range/mock_portal.py:_parse_xlsx_rows`，仅接受 `t in {"", "n", "s", "inlineStr"}`；公式无 `<v>` 缓存、错误 `t="e"`、布尔 `t="b"` 及显式点名金额/数量列中的 `styles.xml` 日期序列号一律抛 `AttachmentParseError`（绝不靠正则猜列名、绝不当 0 静默跳过）。
- 异常：`AttachmentParseError(ValueError)`
- `class AttachmentParser`: `parse_file(self, file_path: Path | str, *, amount_columns: Sequence[str | int] = (), quantity_columns: Sequence[str | int] = ()) -> AttachmentSummary`

## 20. `core/tier_controller.py`（W06）

- `@dataclass(frozen=True)`: `TierBudgetSpec`, `CircuitBreakDecision`
- `class TierPolicyStore`: 加载 `config/tier_budgets.yaml`，`get_spec(tier: TierMode) -> TierBudgetSpec`
- `class TierCircuitBreaker`: 单任务独立记账与先检后调硬熔断（`check_before_step()`, `check_vision_allowed(trigger)`, `record_llm_responses(...)`, `record_heal_or_progress(...)`, `snapshot_metrics()`）

## 21. `core/task_planner.py`（W06 / W08 扩展）

- `TaskEventCallback = Callable[[dict[str, Any]], Any]`
- `TaskAuditCallback = Callable[[dict[str, Any]], Any]`
- `class TaskPlanner`: `create_plan(instruction, *, attachments=(), credential_summary=None, clarification_answers=(), forbidden_secrets=(), max_repair_rounds=2) -> tuple[TaskPlanSchema, list[LLMResponse]]`
- `class AgentOrchestrator`（双回调隔离：`on_event` 仅用于 SSE 且内部吞异常降级 `logging.warning`；`on_audit` 严格 fail-closed 写审计链，失败直接抛出中止任务）：
  - `async def run_task(self, session: BrowserSession, *, instruction: str, attachments: Sequence[Path | str] = (), amount_columns: Sequence[str] = (), quantity_columns: Sequence[str] = (), extra_expected_fields: Sequence[FieldExpectation] = (), tier: TierMode | None = None, credential_id: str | None = None, authorization: AuthorizationSpec | None = None, actor_role: str = "OPERATOR", actor_id: str = "op-default", task_id: str | None = None, now: datetime | None = None, on_event: TaskEventCallback | None = None, on_audit: TaskAuditCallback | None = None) -> AgentRunState`
  - `async def resume_after_clarification(self, session: BrowserSession, state: AgentRunState, answers: str | Mapping[str, str], *, extra_expected_fields: Sequence[FieldExpectation] = (), actor_role: str = "OPERATOR", actor_id: str = "op-default", authorization: AuthorizationSpec | None = None, now: datetime | None = None, on_event: TaskEventCallback | None = None, on_audit: TaskAuditCallback | None = None) -> AgentRunState`
  - `async def resume_after_takeover(self, session: BrowserSession, state: AgentRunState, *, actor_role: str = "OPERATOR", actor_id: str = "op-default", authorization: AuthorizationSpec | None = None, now: datetime | None = None, on_event: TaskEventCallback | None = None, on_audit: TaskAuditCallback | None = None) -> AgentRunState`
  - `async def resume_after_l3_decision(self, session: BrowserSession, state: AgentRunState, signature: ApprovalSignature, *, actor_role: str = "OPERATOR", actor_id: str = "op-default", authorization: AuthorizationSpec | None = None, now: datetime | None = None, on_event: TaskEventCallback | None = None, on_audit: TaskAuditCallback | None = None) -> AgentRunState`

## 22. `core/audit_models.py`（W07）

- `AuditEventKind`（`StrEnum`：`TASK_STARTED`, `ACTION_PLANNED`, `ACTION_EXECUTED`, `FRAME_CAPTURED`, `L3_APPROVAL_REQUESTED`, `L3_APPROVAL_DECISION`, `HUMAN_TAKEOVER`, `SECURITY_ALERT`, `FRAME_RECLAIMED`, `TASK_COMPLETED`, `TASK_FAILED`）
- `SensitiveRegionKind`（`StrEnum`：`PASSWORD`, `ID_CARD`, `BANK_CARD`, `PHONE`, `SECRET`）
- `ReclaimReason`（`StrEnum`：`TTL`, `QUOTA`）
- `FrameStatusKind`（`StrEnum`：`ON_DISK`, `TAMPERED`, `RECLAIMED_BY_POLICY`, `MISSING_UNEXPLAINED`）
- `@dataclass(frozen=True) class SensitiveMaskBox`
- `@dataclass(frozen=True) class AuditFrameArtifact`
- `@dataclass(frozen=True) class DiskReclaimReport`（含 `unchained_reclaims: int = 0`）
- `@dataclass(frozen=True) class AuditChainEntry`
- `@dataclass(frozen=True) class ChainVerificationReport`
- `@dataclass(frozen=True) class FrameRetentionStatus`
- `@dataclass(frozen=True) class TaskAuditBundle`

## 23. `core/audit_frame_store.py`（W07）

- `MIN_BLUR_RADIUS = 8.0`、`LARGE_BOX_SHORT_EDGE_PX = 96`、`PIXELATE_BLOCK_PX = 14`
- `class AuditChainRequiredError(RuntimeError)`
- `def compute_blur_radius(box: tuple[int, int, int, int] | SensitiveMaskBox | BoundingBox) -> float`
- `class AuditFrameStore`:
  - `resolve_frame_path(self, rel_path: str) -> Path`
  - `async def detect_sensitive_boxes(self, page: Any, *, snapshot: AXSnapshot | None = None) -> list[SensitiveMaskBox]`（字段身份优先，值正则兜底，支持跨 iframe 坐标偏置）
  - `def mask_and_compress(self, image_bytes: bytes, boxes: Sequence[SensitiveMaskBox], *, image_format: AuditImageFormat | None = None, quality: int | None = None) -> tuple[bytes, int, int, tuple[SensitiveMaskBox, ...]]`
  - `def save_frame(self, task_id: str, image_bytes: bytes, *, boxes: Sequence[SensitiveMaskBox] = (), step_index: int = 0, frame_id: str | None = None, captured_at: datetime | None = None, image_format: AuditImageFormat | None = None, quality: int | None = None) -> AuditFrameArtifact`
  - `async def capture_and_save_page_frame(...) -> AuditFrameArtifact`
  - `def disk_usage_bytes(self) -> int`
  - `def reclaim_storage(self, *, chain_store: Any | None = None, now: datetime | None = None, retention_days: int | None = None, max_disk_bytes: int | None = None, allow_unchained_delete: bool = False) -> DiskReclaimReport`

## 24. `core/audit_chain_store.py`（W07）

- `GENESIS_HASH = "0" * 64`
- `class AuditChainEntryModel(Base)`（映射表 `audit_chain_entries`）
- `def ensure_append_only_triggers(engine: Engine) -> None`
- `def compute_entry_hash(...) -> str`
- `class AuditChainStore`（WAL + `busy_timeout=5000` + `threading.Lock` + `BEGIN IMMEDIATE` + 指数退避重试）:
  - `recreate_schema(self) -> None`
  - `append_event(...) -> AuditChainEntry`
  - `list_entries(self, *, task_id: str | None = None) -> tuple[AuditChainEntry, ...]`
  - `verify_chain(self) -> ChainVerificationReport`
  - `get_task_audit_bundle(self, task_id: str, *, frame_store: AuditFrameStore | None = None) -> TaskAuditBundle`
  - `close(self) -> None`

## 25. `backend/models.py`、`backend/auth_store.py` 与 `backend/rbac.py`（W08）

- `RoleKind = Literal["OPERATOR", "APPROVER", "SCRIPT_ADMIN", "AUDITOR"]`
- `AuthenticatedUser`, `WSIncomingMessage`（严格禁用自动计算偏移字段）
- 异常：`AuthConfigurationError(ValueError)`, `AuthenticationError(PermissionError)`
- `class AuthStore`（`scrypt` + HS256 JWT >= 32B fail-closed + `60s` TTL 同作用域可续连流票据 + `prune_expired_tickets()`）
- `ROLE_PERMISSIONS`, `assert_permission(...)`, `authenticate_bearer_request`, `authenticate_stream_or_bearer`, `authenticate_websocket_user`

## 26. `backend/state_store.py`（W08）

- 异常：`AuditTenantMissingError(ValueError)`, `TenantIsolationViolationError(PermissionError)`, `AuditPersistenceError(RuntimeError)`
- `class BackendStateStore`（任务/审批/Vault 租户映射/`frame_id->task_id` 索引；`resolve_frame_tenant(...)` 严格三分支反查，禁止用 `task.tenant_id` 兜底，错配即写 `TENANT_ISOLATION_VIOLATION`）
- `class TenantAuditGateway`：
  - `append_tenant_event(...) -> AuditChainEntry`
  - `get_tenant_task_audit_bundle(...) -> TaskAuditBundle`（`FRAME_RECLAIMED` 唯一豁免 `payload.tenant_id`，按 `frame_id -> task_id -> resolve_frame_tenant` 三分支反查）
  - `resolve_frame_path_for_tenant(...) -> tuple[Path, FrameStatusKind]`
  - `reconcile_task_projection_from_chain(...) -> BackendTaskStatus | None`（以 `audit.db` 为唯一事实源回填重建 `backend.db` 任务投影）
  - `reconcile_all_task_projections() -> int`（启动巡检全量回填不一致投影）

## 27. `backend/sse_bus.py` 与 `backend/live_stream.py`（W08）

- `class TaskEventBus`（有界环形缓冲、脱敏过滤、`Last-Event-ID` 补发）
- `class LiveStreamHub`（`clean`/`som`/`axtree` 全景与秘钥脱敏渲染、单连接有界队列背压丢旧帧、`WAITING_HUMAN_TAKEOVER` + `OPERATOR` 任务级异步锁、先写 `HUMAN_TAKEOVER` 审计链再 1:1 纯透传 `points`）

## 28. `backend/task_manager.py` 与 `backend/app.py`（W08）

- `class TaskConflictError(RuntimeError)`
- `class BackendTaskManager`（任务级 `asyncio.Lock` 串行互斥、双人复核会签、先链后投影与写链失败挂起 `ESCALATED_TO_HUMAN`、全异常路径浏览器池零泄漏、L3 过期/DOM 漂移纯只读语义重定位重签 `phase=executor.get_session_phase(session_id)` 与挂起超时槽位释放；提供 `get_task_lock(...)`, `get_forbidden_secrets_for_task(...)`）
- `class BackendContext`
- `def create_backend_app(...) -> FastAPI`（全量 REST + `GET /api/v1/tasks/{task_id}/events` SSE + `WS /api/v1/ws/tasks/{task_id}/live` WebSocket；启动时自动执行 `reconcile_all_task_projections()`；附件流式分块限额上传防 OOM）

## 29. `backend/models.py` 与 `backend/app.py` 增量契约（W09）

- `class CredentialOptionResponse(BaseModel)`：`credential_id`、`display_name`、`allowlist_profile_id`、`status: Literal["active"] = "active"`
- `GET /api/v1/tasks/credential-options`（注册于 `/api/v1/tasks/{task_id}` 之前）：
  - 权限：`PERM_TASK_CREATE`；
  - 过滤：当前用户 `tenant_id` 归属、`user.role in allowed_roles`、关联电子授权存在且未吊销（`not revoked`）并处于 `[valid_from, valid_until]` 有效时间窗内，支持可选 `?profile_id=...`；
  - 零泄密保证：严禁回显密码密文、`placeholders`、`field_names` 或 Vault 访问审计详情。

## 30. `core/settings.py`、`core/planner_models.py` 与 `core/task_planner.py` 增量契约（W10）

- `AppSettings` 新增配置字段与环境变量：`distilled_scripts_dir`（`DISTILLED_SCRIPTS_DIR`，默认 `"data/distilled_scripts"`）与 `task_source_trace_ttl_days`（`TASK_SOURCE_TRACE_TTL_DAYS`，默认 `30`）。
- `NextActionDecisionSchema` 仅尾部可选追加 `target_field_key: str = ""`；`StepTraceRecord` 仅尾部可选追加 11 个语义/模板字段与 `execution_mode: Literal["LLM", "REPLAY_0TOKEN"] = "LLM"`。
- `AgentOrchestrator.continue_from_state(session, state, *, actor_role, actor_id, authorization, now, initial_heal=None, on_event=None, on_audit=None) -> AgentRunState`：面向 `HybridReplayRunner` 回落自愈的公开续跑入口；强制校验 `if state.credential_id and authorization is None: raise SafetyGateBlockedError(...)`。

## 31. `core/script_models.py`、`core/trajectory_distiller.py`、`core/script_store.py` 与 `core/hybrid_replay.py`（W10）

- `core/script_models.py`：`REPLAYABLE_ACTIONS` 子集、三槽位（`{{vault_field.<field>}}` / `{{attachment.<index>}}` / `{{param.<key>}}`）、`ReplayBlockReason`（含 `SCRIPT_NOT_PUBLISHED`）、`SemanticLocator`、`StepAssertion`、`DistilledStep`、`DistilledScriptVersion`（规范 JSON SHA-256 `compute_script_content_sha256` 含 `expected_field_templates`）、`TaskSourceTraceRecord`、`HybridReplayState`、`HybridReplayResult`。
- `core/trajectory_distiller.py`：`TrajectoryDistiller` 严禁 XPath/索引选择器、严禁二次蒸馏回放源任务（`REPLAY_TASK_CANNOT_REDISTILL`）、严禁单轨迹多凭证（`MULTI_CREDENTIAL_TRAJECTORY_UNSUPPORTED`）与 `privacy_sanitizer` 明文泄密检测。
- `core/script_store.py`：`DistilledScriptStore`（独立 `scripts.db` WAL + 不可变 `v{n}.json` 双哈希校验 + `task_source_traces` 持久化与 `prune_expired_source_traces`、`save_or_deduplicate_proposal`、原子 `apply_publish_transition` / `apply_reject_transition` / `apply_rollback_transition` 与 `reconcile_script_states_from_audit` 启动对账）。
- `core/hybrid_replay.py`：`HybridReplayRunner`（`start_replay` / `resume_after_takeover` / `resume_after_l3_decision` / `resume_after_clarification` 全强制传参鉴权、强制 `PUBLISHED` 态与磁盘-内存版本一致性、三源 `profile_id` 一致性、`CREDENTIAL_BINDING_MISMATCH`、`PLACEHOLDER_UNRESOLVED` 出口全步预扫与单步拦截、0-Token 执行直通 `ActionExecutor` 与 `SafetyGate` L3、确定性步前定位/步后断言失配回落 `continue_from_state` 与 `PROPOSAL_PENDING` 去重累计）。

## 32. `backend/` 脚本治理路由与前端 W09 回放契约（W10）

- `backend/rbac.py`：新增 `PERM_SCRIPT_READ`（四角色全含）与 `PERM_SCRIPT_MANAGE`（仅 `SCRIPT_ADMIN`）。
- `backend/app.py`：
  - `POST /api/v1/tasks` 新增可选表单字段 `script_id` 与 `script_params`（JSON 字符串），经 `BackendTaskManager` 路由至 `HybridReplayRunner` 并于任务终局释放前经 `privacy_sanitizer` 全量脱敏后 best-effort 持久化 `task_source_traces`；
  - 新增 7 个版本治理与审计先行的脚本端点：`GET /api/v1/scripts`、`POST /api/v1/scripts/distill`、`GET /api/v1/scripts/{script_id}`、`GET /api/v1/scripts/{script_id}/versions/{version}`、`POST /api/v1/scripts/{script_id}/versions/{version}/approve`、`POST /api/v1/scripts/{script_id}/versions/{version}/reject`、`POST /api/v1/scripts/{script_id}/rollback`。
- 前端契约（`frontend/src/`）：`DistilledScriptSummary`、`CreateTaskFormPayload`（`script_id?` / `script_params?`）、`TaskSubmitPanel.vue` 按所选 `profile_id` 过滤已发布剧本并可选填 `script_params`。

## 33. `core/db_engine.py`、`AppSettings`、`Store` 双驱动与迁移入口（W11）

- `core/settings.py`：`AppSettings` 新增 `database_url: str = ""`（`DATABASE_URL`）、`redis_url: str = ""`（`REDIS_URL`，W11 容器保留但未接入业务）、`db_pool_size: int = 5`（`DB_POOL_SIZE`）与 `db_max_overflow: int = 10`（`DB_MAX_OVERFLOW`）。
- `core/db_engine.py`：
  - 常量：`PG_SCHEMAS = ("backend", "audit", "vault", "scripts")`、`SQLITE_SCHEMA_TRANSLATE_MAP`；
  - 函数：`is_postgres_url(url)`、`normalize_database_url(url)`（拒绝 `psycopg2`）、`mask_database_url(url)`、`is_postgres_engine(engine)`、`ensure_schema_exists(engine, schema_name)`、`qualified_table_name(engine, schema, table)`、`resolve_database_url(...)`、`create_db_engine(*, database_url=None, sqlite_path=None, settings=None, enable_sqlite_wal=True) -> Engine`；
  - 方言类型：`PgNumericDecimalStr(scale=2|4)`（PG `NUMERIC(18,4)` / SQLite `String(32)`）、`PgTimestamptzIsoStr()`（PG `TIMESTAMPTZ` / SQLite `String(64)`）。
- 双驱动持久化适配：
  - `backend/auth_store.py`（`schema="backend"`）、`backend/state_store.py`（`schema="backend"`，复用 `auth_store.engine`）、`core/credential_vault.py`（`schema="vault"`，`LargeBinary`→`BYTEA`）：均支持可选 `database_url` / `settings` 并在空串时回退 SQLite；
  - `core/audit_chain_store.py`（`schema="audit"`）：保留 `created_at: String(64)` 与 `payload_json: Text`，新增 `created_at_ts: DateTime(timezone=True)`；PG 分支采用 `pg_advisory_xact_lock` + 应用侧 `MAX(seq)+1` + `plpgsql` `append-only` 触发器；
  - `core/script_store.py`：抽象 `ScriptStoreBackend`，拆分 `SQLiteScriptBackend`（保留 `_conn`/`_lock`）与 `PostgresScriptBackend`（`scripts` schema + `IDENTITY` + `ON CONFLICT` + 双部分唯一索引）。
- `backend/app.py`：`CredentialVault(..., settings=cfg)` 双驱动装配；`GET /health` 执行 `SELECT 1` 探针并返回 `{"status": "ok", "database": "ok", "db_dialect": ..., "version": APP_VERSION}`（W33 起含 `version`；异常返 `503`）。
- `scripts/migrate_sqlite_to_pg.py`：`migrate_sqlite_to_pg(*, sqlite_dir, database_url, dry_run=False, vault_master_key=None, scripts_base_dir=None, truncate_existing=False) -> MigrationReport` 及 CLI 入口。

## 34. W12 只读聚合、时间轴分页、Vault 摘要契约与前端四视图（W12）

- `core/audit_models.py`：`AuditChainEntry` 末尾追加可选字段 `created_at_ts: datetime | None = None`（默认 `None`、不参与 `compute_entry_hash`）。
- `core/audit_chain_store.py`：`AuditChainStore._row_to_entry()` 只读解析暴露 `created_at_ts`（SQLite `DATETIME` / PG `TIMESTAMPTZ` 统一转为 UTC aware `datetime`）；新增倒序分页只读方法 `list_entries_desc(*, before_seq=None, from_ts=None, to_ts=None, task_id=None, event_kind=None, limit=None) -> tuple[AuditChainEntry, ...]`（时间过滤仅使用 `created_at_ts`）。
- `core/script_store.py`：`ScriptStoreBackend`、`SQLiteScriptBackend`、`PostgresScriptBackend` 与 `DistilledScriptStore` 对称新增只读方法 `count_replay_source_traces(tenant_id: str, *, from_dt: datetime, to_dt: datetime) -> int`（过滤 `[from_dt, to_dt)` 且 `origin_script_id IS NOT NULL`）。
- `backend/state_store.py`：
  - `BackendStateStore` 抽共用三分支核验 `_resolve_frame_binding(frame_id, task_id, *, expected_tenant_id=None)`：`resolve_frame_tenant()` 错配时写 `SECURITY_ALERT`，`resolve_frame_tenant_readonly()` 丢弃告警载荷并只写无标识 warning；新增只读方法 `list_vault_resource_ids_for_tenant(tenant_id)` 与 `list_tenant_authorizations_map_readonly(tenant_id, authorization_ids=None)`；
  - `TenantAuditGateway.list_tenant_audit_entries(*, tenant_id, limit=50, before_seq=None, from_dt=None, to_dt=None, task_id=None, event_kind=None) -> tuple[tuple[AuditChainEntry, ...], int | None, bool]`：严格租户过滤（`payload.tenant_id` 与 `FRAME_RECLAIMED` 三分支豁免），时间过滤仅用 `created_at_ts`（未传时间参数时保留历史 `created_at_ts IS NULL` 记录）。
- `backend/models.py` & `backend/analytics.py` & `backend/app.py`（仅新增 5 个 `GET` 只读端点，全部要求 `PERM_AUDIT_READ`）：
  - `GET /api/v1/analytics/summary`（`AnalyticsSummaryResponse`：含 `from`/`to`/`timezone="UTC"`、Python `Decimal(0.0001)` 字符串 `total_cost_rmb`、`ax_tree_steps = sum(max(0, steps_used - vision_calls_used))`、`replay_task_count` 及当前存量 `script_count`/`proposal_count`）；
  - `GET /api/v1/analytics/cost-series`（`CostSeriesResponse`：按 UTC 日期分桶 `granularity=day`，`Decimal` 4 位小数字符串）；
  - `GET /api/v1/analytics/tier-policy`（`TierPolicyResponse`：遍历 `TierMode` 调用 `TierPolicyStore.get_spec(tier)` 下发三档阈值）；
  - `GET /api/v1/audit/timeline`（`AuditTimelineResponse`：`chain_verification` 仅回传 `{"valid": bool}`）；
  - `GET /api/v1/vault/summary`（`VaultSummaryResponse`：default-deny 仅返回当前租户已绑定凭证 7 字段摘要与 `authorization_status` 枚举 `ACTIVE`/`REVOKED`/`EXPIRED`/`NOT_YET_VALID`，零密文/明文回传）。
- `frontend/`：视觉全站切换为标书式浅色企业风（`tokens.css`，仅 `LiveCanvasPanel.vue` 直播画布保留中性暗框）；新增 `frontend/src/api/analytics.ts`、`DistillView.vue`（`/distill`）、`CostView.vue`（`/cost`）、`ComplianceView.vue`（`/compliance`）、`VaultSummaryPanel.vue`、`AuditTimelinePanel.vue`，更新 `TopNavShell.vue` 四页签与 `router/index.ts` RBAC 守卫。

## 35. W12.5 租户级模型自定义配置、网关目录治理与成本两列契约（W12.5）

- `core/credential_vault.py`：抽离共享 AES-256-GCM 原语 `decode_vault_master_key(...)`、`encrypt_aes_gcm_text(...)`、`decrypt_aes_gcm_text(...)`、`mask_api_key(...)`（保持 `CredentialVault` 原行为不变）。
- `core/settings.py`：`AppSettings` 新增可配置探活参数 `model_probe_rate_limit_per_min`（`MODEL_PROBE_RATE_LIMIT_PER_MIN`，默认 `10`）、`model_probe_timeout_sec`（`MODEL_PROBE_TIMEOUT_SEC`，默认 `5.0`）、`model_probe_max_models`（`MODEL_PROBE_MAX_MODELS`，默认 `100`）。
- `core/llm_gateway.py`：
  - 新增 `TenantLLMContext`（`__repr__` 屏蔽 `api_key`）、`CustomBaseUrlValidationError`（SSRF/回环/私有段/DNS 重绑定/非法 URL 缺省 `status_code=422`，`STRICT_INNER_MODEL_ONLY` 阻断外部端点为 `status_code=400`）、`VisionByokRequiredError`（`error_code="VISION_BYOK_REQUIRED"`，`422`）、`extract_endpoint_host(...)`、`validate_custom_base_url(...)`；
  - `LLMGateway` 支持可追加 `extra_catalog_path`、`reload_catalog()`、`list_catalog_models(env=None)`、`catalog_lookup_model(...)`、按优先级 `GLOBAL_LOCK (P0) > TASK_OVERRIDE (P1) > TENANT_CUSTOM (P2) > DEFAULT_FALLBACK (P3)` 裁决的 `resolve_route(...)`、`validate_vision_byok_ready(...)`、`describe_effective_tenant_config(...)` 与 `ContextVar` 短暂密钥注入（`RouteSelection`/`LLMResponse` 严禁存明文 Key）；BYOK `platform_cost_rmb` 恒为 `0.0000`，`tenant_cost_rmb` 按租户自填单价估算并量化至 `0.0001`（缺单价为 `None`），并向 `forbidden_secrets` 自动并入租户 BYOK Key。
- `core/planner_models.py` & `core/task_planner.py`：`StepTraceRecord` 新增 `vision_route_source`（`"CATALOG" | "BYOK" | "NONE"`，视觉步严禁 `"NONE"`）、`model_source`、`platform_cost_rmb`、`tenant_cost_rmb`；`AgentRunState` 增加非敏感租户配置/成本/视觉来源/配额覆盖字段；新增 `AgentOrchestrator.bind_task_runtime(...)`（使 `HybridReplayRunner` 同步继承双源 `forbidden_secrets` 与 `TenantLLMContext`）与任务预检/首个视觉步 `VISION_BYOK_REQUIRED` fail-closed 阻断。
- **双 `Base` 独立建表与增量迁移**：
  - `backend/auth_store.py`（`_AuthBase`）：新增 `TenantModelConfigORM`（`backend.tenant_model_configs`，20 列，Key AES-256-GCM 密文与 `AAD=f"{tenant_id}|tenant_model_config|api_key"`）；
  - `backend/state_store.py`（`_StateBase`）：新增 `TaskCostLedgerModel`（`backend.task_cost_ledgers`，9 列，严禁并入 `_AuthBase`）；两者独立 `create_all` 与启动顺序无关，PG 总表数 **17**（W11 15 + 2）；
  - `scripts/migrate_sqlite_to_pg.py`：增量覆盖上述 2 张表（旧 SQLite 无表时幂等跳过，有表时幂等迁移并可保留 Key 解密）。
- **5 个租户模型治理 REST 端点（RBAC = `PERM_TENANT_MANAGE`）**：
  - `GET /api/v1/tenant/model-catalog`（平台内置目录 + 本租户 BYOK 模型 + `strict_inner_model_only` + 三档默认配额）；
  - `GET /api/v1/tenant/model-config`（脱敏存储态 + 生效路由 + 视觉数据流向披露 `vision_route_source`/`vision_fallback_channel`/`vision_fallback_endpoint_host`）；
  - `PUT /api/v1/tenant/model-config`（`ConfigDict(extra="forbid")`；平台通道严格校验目录，BYOK 端点自由模型名；SSRF 私有段/回环/DNS 重绑定返回 `422`；`STRICT_INNER_MODEL_ONLY` 或无 Key 配 `custom_base_url` 返回 `400`；`require_byok_vision=true` 缺完整 BYOK 视觉路由返回 `422 VISION_BYOK_REQUIRED`；凭证/端点/通道/视觉开关变更同步记 `SECURITY_ALERT`，纯模型/单价/配额变更记 `ACTION_PLANNED`，仅记 `key_tail_masked`）；
  - `DELETE /api/v1/tenant/model-config`（清除自定义并回落系统默认，同步记 `SECURITY_ALERT`）；
  - `POST /api/v1/tenant/model-config/probe`（按租户限流 `429`、复用同源 `validate_custom_base_url`、`follow_redirects=False`、先 `/models` 后降级最小 `chat/completions`、响应脱敏零 Key 回显）。
- **成本两列与别名/三态口径（`backend/models.py` & `backend/analytics.py` & `frontend/`）**：
  - `total_cost_rmb`（`/api/v1/analytics/summary`）与 `cost_rmb`（`/api/v1/analytics/cost-series` `points[*]`）**明确为 `platform_cost_rmb` 的只读兼容别名，Pydantic `@model_validator` 强制校验两者值恒等，计划于下一大版本移除**；
  - `tenant_cost_status` 三态（`UNKNOWN > UNMETERED > MEASURED`，无 ledger 历史任务落 `UNKNOWN` 计入 `tenant_cost_unknown_count`）、`tenant_cost_source="SELF_REPORTED"`（仅在 `tenant_cost_rmb` 非空时返回）明确免责声明：“估算（租户自填单价，仅供内部参考，不作为对账或结算依据）”；
  - 前端 `frontend/src/types/api.ts`、`frontend/src/api/analytics.ts`、`frontend/src/views/CostView.vue` 新增两列与三态角标展示；紧邻后继 `W13` 第一项交付 `SCRIPT_ADMIN` 模型配置管理界面并承载 `2.9` 视觉数据流向常驻提醒契约。

## 36. W13 模型配置屏、批量并发队列、夜间低谷调度与合规审计导出契约（W13）

- `core/settings.py`：`AppSettings` 新增并由环境变量驱动的配置项：`batch_max_concurrency`（`BATCH_MAX_CONCURRENCY`，默认 `1`）、`batch_max_rows`（`BATCH_MAX_ROWS`，默认 `500`）、`batch_row_max_retries`（`BATCH_ROW_MAX_RETRIES`，默认 `2`）、`batch_offpeak_poll_interval_sec`（`BATCH_OFFPEAK_POLL_INTERVAL_SEC`，默认 `15`）、`batch_max_cost_rmb`（`BATCH_MAX_COST_RMB`，默认 `"100.0000"`，严禁 `float`/`bool`）、`batch_parked_ttl_sec`（`BATCH_PARKED_TTL_SEC`，默认 `604800`）、`export_pdf_max_concurrency`（`EXPORT_PDF_MAX_CONCURRENCY`，默认 `1`）、`export_pdf_timeout_sec`（`EXPORT_PDF_TIMEOUT_SEC`，默认 `60`）。
- `core/attachment_parser.py`：复用既有 CSV 解码与 OOXML 安全解析路径，新增 `TabularBatchData` 与 `parse_tabular_rows_for_batch(...)`（CSV 显式回退 `utf-8-sig` → `gb18030` 并返回 `detected_encoding`；XLSX 防 Zip Bomb 与无 `<v>` 公式单元格拦截）。
- `core/llm_gateway.py` & `core/task_planner.py`：
  - `LLMGateway.chat_structured_with_repair()` 新增 `is_batch: bool = False`、`force_offpeak: bool = False`、`now_local: datetime | None = None` 透传；
  - `LLMGateway._resolve_catalog_route_with_offpeak_fallback()`：在 `is_batch=True` 且处于 `02:00-08:00` 时，平台内置 `batch_offpeak` 频道默认走 `DeepSeek` 半价档；若租户或单次覆盖显式指定未入 `batch_offpeak` 目录的模型（如 `zai-org/GLM-5.3-Flash`），保持原模型名按 `text` 频道正价执行（`is_offpeak_active=False`，严禁静默换模或抛 `KeyError`）；
  - `AgentOrchestrator` 新增任务级运行态绑定与 `is_batch`/`now_local` 透传及逐行 `is_offpeak_routed` 记录（严禁改动 `core/planner_models.py`）。
- **数据库与迁移（`_StateBase`，PG 共 `19` 表 = W12.5 `17` + `2`）**：
  - `backend/state_store.py`（`_StateBase`）新增 `BatchJobModel`（`backend.batch_jobs`）与 `BatchItemModel`（`backend.batch_items`，`(batch_id, row_index)` 唯一约束）及 `list_approvals_for_task`、停靠 TTL 过期清理、重启在途恢复 `reconcile_interrupted_batch_items`（`attempts` 计总尝试次数，`BATCH_ROW_MAX_RETRIES` 计首次之后的重试次数，超限判据 `attempts > max_retries + 1`）、预算熔断 `PENDING_BUDGET` 与复跑 `update_batch_item_and_recompute` 方法；
  - `scripts/migrate_sqlite_to_pg.py` 与 `tests_pg/test_pg_persistence_and_migration.py`、`tests_pg/test_w13_pg_batch_and_migration.py` 同步覆盖上述 2 张表（19 表）。
- **版本钉死与批量 10 个 REST 端点（`backend/task_manager.py`, `backend/batch_manager.py`, `backend/report_exporter.py`, `backend/app.py`）**：
  - `BackendTaskManager.start_task(..., expected_script_version: int | None = None, park_on_l3: bool = False, is_batch: bool = False, now_local: datetime | None = None, batch_item_id: str | None = None)`：批量脚本模式强制校验钉死版本处于 `PUBLISHED`，若已被取代或撤回则阻断 `SCRIPT_NOT_PUBLISHED`；批量行命中 L3 时释放浏览器池席位、将旧审批置 `EXPIRED_OR_STALE`、行落 `SUSPENDED(suspended_kind="L3_PARKED")`（人工验证码仍保留 `TAKEOVER_HOLD` 独立生命周期）；
  - `POST /api/v1/batches/preview`（`PERM_TASK_CREATE`）：两段式预览——首次不带显式 `column_mapping`/`instruction_column`/`instruction_template` 时即使 `missing_params` 非空亦固定返回 `200` 与完整表头/建议映射/缺参清单；显式映射或模板复验、结构异常、行必填缺失返回 `422`，顶层 `error_code="BATCH_PREVIEW_INVALID"` 且 `detail` 携带完整 `BatchPreviewResponse`；
  - `POST /api/v1/batches`、`GET /api/v1/batches`、`GET /api/v1/batches/{batch_id}`、`POST /api/v1/batches/{batch_id}/resume`（含 `PendingBudget` Decimal 上限上调校验、已完成行幂等保护与已取消批次 `409 BATCH_CANCELLED` 拒绝）、`POST /api/v1/batches/{batch_id}/cancel`、`POST /api/v1/batches/{batch_id}/items/{row_index}/replay`（已取消批次拒绝 `409 BATCH_CANCELLED`；处于 `PENDING_FRESH_L3_APPROVAL` 待签鲜活审批时拒绝二次重放 `409 ITEM_AWAITING_LIVE_APPROVAL`）；
  - `GET /api/v1/batches/{batch_id}/items/{row_index}/parked-snapshot`（方案 A 只读脱敏投影：放行批次创建者、`SCRIPT_ADMIN`、`APPROVER`，禁止返回 `hmac_digest`/`dom_hash`/`reconciliation_digest`/Key，跨租户返回 `403` 并记 `SECURITY_ALERT`，`backend/rbac.py` 与既有 `/api/v1/approvals/{approval_id}` 保持零改动）；
  - `GET /api/v1/audit/tasks/{task_id}/export?format=html|pdf|zip` 与 `GET /api/v1/batches/{batch_id}/export?format=html|pdf|zip`：独立 `ChromiumPdfRenderer` 渲染（拦截外网、不占业务浏览器池），确定性 ZIP 固定时间戳 `(2026,1,1,0,0,0)` 并核验 `ON_DISK`/`TAMPERED` 帧，非 `AUDITOR` 仅得 `{valid: bool}`，合成审计 ID 返回 `404`。
- **前端（`frontend/`）**：
  - `TopNavShell.vue` 与 `router/index.ts` 扩展 6 页签及 RBAC 守卫，补齐 `/model-config`（`ModelConfigView.vue`，含 `W12.5 §2.9` 视觉数据流向常驻提醒、`require_byok_vision`、`DELETE` 清空与 `/probe` 5 字段回执）、`/batches`（`BatchView.vue`，含两段式预览映射、`WAITING_OFFPEAK`/`PENDING_BUDGET`/`L3_PARKED` 停靠快照只读核验与重放、整批导出）以及 `AuditTimelinePanel.vue` 选择性单任务导出按钮（合成 ID 屏蔽）。

## 37. W13.1 取消批次连带作废鲜活 L3 审批与会话释放契约（W13.1）

- `backend/batch_manager.py` & `backend/app.py`：
  - `BatchManager.cancel_batch()` 升级为 `async def`，`POST /api/v1/batches/{batch_id}/cancel` 改为 `async def` 路由，外部 HTTP 路径、权限（`_assert_can_manage_batch` 放行创建者与 `SCRIPT_ADMIN`，级联路径不校验 `PERM_TASK_CANCEL`）与响应模型保持不变；
  - 取消批次先通过 `state_store.cancel_batch_job()` 置 `cancel_requested=True` 与 `PENDING -> CANCELLED`，再通过 `state_store.list_all_batch_items()` 全量扫描命中 `SUSPENDED / L3_PARKED / error_code == "PENDING_FRESH_L3_APPROVAL"` 的行，逐行级联调用 `task_manager.cancel_task()`（复用 `get_task_lock(task_id)` 与 `decide_approval()` 互斥、作废 `PENDING`/`AWAITING_SECOND_APPROVER` 鲜活审批为 `EXPIRED_OR_STALE` 并释放浏览器池席位），并对遗留未决审批单做兜底作废（关联任务已 `COMPLETED` 时只作废遗留审批单，绝不改写已完成行事实）；
  - `RUNNING` 行保持“跑完当前行即停”不强制中断；`TAKEOVER_HOLD`（人工接管滑块/验证码）保持既有 `SUSPENDED_TASK_MAX_HOLD_SEC` 保活与超时释放契约（取消后接管行在保活窗内仍可完成，需在 `W14` 红队用例与文档中明示）。
- `frontend/src/views/BatchView.vue`：`handleCancel()` 取消成功后同步调用 `refreshSelectedBatch()` 刷新 `pendingApprovals`，立即清理 `APPROVER` 鲜活签批入口并提示已连带作废鲜活审批与释放席位。

## 38. W13.3 本地演示快捷登录与开发种子账号契约（W13.3）

- `core/settings.py`：`AppSettings` 新增 `demo_login_enabled: bool = False`、`demo_login_tenant_id: str = "tenant_a"`、`demo_login_password: SecretStr = SecretStr("")`；开启时要求 `demo_login_password` 至少 8 位且 `demo_login_tenant_id` 非空，若 `model_env == "prod"` 与 `demo_login_enabled == True` 同时出现则在构造阶段 fail-closed 抛出 `ValueError`；`SecretStr` 保护口令不被 `repr()` / 日志序列化暴露。
- `backend/models.py` & `backend/app.py`：
  - 新增公开（无需 Bearer）端点 `GET /api/v1/auth/login-options -> LoginOptionsResponse` 与 `POST /api/v1/auth/demo-login (DemoLoginRequest(extra="forbid"), body 仅 {"username"}) -> TokenResponse`；
  - 服务端固定双账号演示白名单 `DEMO_LOGIN_ACCOUNTS`（W15 起：`op1 / USER`、`admin1 / ADMIN`；其余账号由管理员按需添加），关闭态 `/login-options` 返回 `demo_login_enabled=false` + 空列表、`/demo-login` 返回 `404`；开启态未知用户名返回 `403`，已签发逻辑严格经 `auth_store.authenticate_user(..., password=secret.get_secret_value())` + scrypt 验证（服务端密码错误返回 `401`），绝无免密旁路与口令明文下发，同时记录 `WARNING DEMO_LOGIN` 安全审计日志；
  - `backend/auth_store.py` 新增 `AuthStore.reset_user_password(*, tenant_id, username, password, now=None)`（校验 `len >= 8`、账号不存在抛 `KeyError`、重算 scrypt 哈希）。
- `scripts/seed_dev_accounts.py`：支持 `--reset` 的幂等开发种子脚本（创建 2 个固定演示账号；重复运行输出 `exists` 且不覆写密码；`--reset` 显式调用 `reset_user_password()` 重置口令；`DEMO_LOGIN_ENABLED` 关闭或口令不足 8 位返回退出码 `2`；标准输出绝不打印口令原文）。
- `frontend/src/types/api.ts`, `frontend/src/api/client.ts`, `frontend/src/stores/auth.ts`, `frontend/src/views/LoginView.vue`：新增 `getLoginOptions()` / `demoLogin(username)`，对 `/api/v1/auth/demo-login` 与 `/api/v1/auth/login` 的 `401` 豁免 `onUnauthorized` 误清会话；仅在服务端返回 `demo_login_enabled=true` 时在登录页渲染快捷角色卡片（`[data-testid="demo-login-*"]`；W15 起为 2 张）。

## 39. W13.4 两角色统一工作台、归属隔离与 L3 自批审计契约（W13.4）

- **角色模型（`backend/models.py`）**：`RoleKind = Literal["USER", "ADMIN"]`，`ALL_ROLES = ("USER", "ADMIN")`；`LEGACY_ROLE_MAP = {"OPERATOR": "USER", "APPROVER": "USER", "AUDITOR": "USER", "SCRIPT_ADMIN": "ADMIN"}`；`normalize_role(raw) -> RoleKind` 把历史四角色规范化为两角色，未知值抛 `ValueError`。请求体中的 `role` / `grantee_role` / `allowed_roles` 类型为 `RoleKind`，提交旧四角色一律 `422`。
- **权限矩阵（`backend/rbac.py`）**：
  - `USER`：`task:create/read/clarify/takeover/cancel`、`live:view`、`approval:read/decide`、`allowlist:read`、`stream:ticket`、`script:read/manage`、`audit:read`、`model_config:read`；
  - `ADMIN`：`USER` 全部权限 ∪ `{tenant:manage, vault:manage, allowlist:check, audit:reclaim}`；
  - 新增 `assert_owner_or_admin(user, owner_user_id, *, resource_label, resource_id=None)`：`ADMIN` 放行；`USER` 仅当 `owner_user_id == user.user_id`；拒绝前写 `SECURITY_ALERT`（`reason="OWNER_ISOLATION_VIOLATION"`，含 `resource_label` / `resource_id` / `owner_user_id`），审计写失败抛 `AuditPersistenceError`（应用层统一映射 `503 AUDIT_PERSISTENCE_FAILED`，fail-closed），再抛 `HTTPException(403)`；审计回调经 `set_owner_violation_auditor(auditor)` 由 `create_backend_app` 装配时注册；
  - 新增 `resolve_query_scope(user, scope) -> "own" | "all"`：非法值 `400`；`scope=all` 仅 `ADMIN`（`USER` 得 `403`）。
- **数据归属与可见范围**：
  - 任务：`GET /api/v1/tasks?scope=own|all` 默认 `own`（按 `initiator_id` 过滤）；`GET /api/v1/tasks/{id}`、`/clarify`、`/cancel`、`/takeover/complete`、`POST /api/v1/auth/stream-ticket`、SSE `/events`、WS `/live`、`GET /api/v1/audit/tasks/{id}`、`/frames/{fid}` 均过归属校验；
  - 审批：`GET /api/v1/approvals/pending` 同租户登录用户可读；`GET /api/v1/approvals/{id}` 对 `PENDING` / `AWAITING_SECOND_APPROVER` 放开给同租户任何角色（用于审批），其余状态仅发起人或 `ADMIN`；
  - 剧本：`scripts.script_versions` 新增 `created_by_user_id`；`GET /api/v1/scripts?scope=own|all` 默认 `own`；按 ID 读版本、发布、驳回、回滚，以及以 `script_id` 建任务 / 批次均过剧本归属校验；无归属历史行仅 `ADMIN` 可见；蒸馏产物 `created_by_user_id` 取来源任务发起人；
  - 批次：`GET /api/v1/batches?scope=own|all` 默认 `own`（按 `created_by`）；detail / cancel / replay / resume / export 为 `ADMIN` 或创建者；越权写归属告警；
  - 审计与成本：`/analytics/summary`、`/analytics/cost-series`、`/audit/timeline` 支持 `scope=own|all`，`USER` 默认 `own`（按任务 `initiator_id` 过滤；`own` 模式时间轴不返回 `SECURITY_ALERT`，显式探测非本人任务返回 `200` 空且留一条无标识 warning）；`GET /api/v1/audit/tasks/{id}` 对任务发起人保持完整可解释性（含自身任务的 `SECURITY_ALERT`），断链详情（`first_broken_seq` / `reason`）仅 `ADMIN`；`GET /api/v1/audit/chain/verify` 与 `GET /api/v1/audit/vault` 仅 `ADMIN`；
  - 导出：单任务报告为 `ADMIN` 或任务发起人（或所属批次创建者），批次报告为 `ADMIN` 或批次创建者；完整哈希链详情仅 `ADMIN`；越权导出写归属告警；
  - 人工接管：`backend/live_stream.py` 由「角色须为 `OPERATOR`」改为「`ADMIN` 或任务发起人」，在任务锁内重查归属，拒绝原因 `TAKEOVER_OWNER_MISMATCH` 并写 `SECURITY_ALERT`（`WS_CONTROL_REJECTED`）。
- **L3 自批策略（`backend/task_manager.py::decide_approval`，用户已定）**：
  - 完整物理闸门不变：`PENDING_HUMAN_APPROVAL` 挂起、ROI 核验截图与 `Decimal` 逐字段对账、一次性 HMAC 签章、单次点击；
  - `is_self = user.user_id in (approval.initiator_id, task.initiator_id)`（同时比对审批单发起人与任务发起人，任一命中即视为自批，宁严勿松）；
  - `is_self` 且 `approval.dual_review_required` → `403 SELF_APPROVAL_FORBIDDEN`；`is_self` 且租户 `strict_admin_approval=True` → `403 SELF_APPROVAL_FORBIDDEN`；
  - `is_self` 且两者皆否 → 允许自批，审计事件 `AuditEventKind.SELF_APPROVAL`，payload 带 `self_approval=True`、`approval_mode="SELF"`、`initiator_id`、`approver_id`；非自批写 `L3_APPROVAL_DECISION`，payload 带 `self_approval=False`、`approval_mode="PEER"`；两种事件的 payload 均含上述字段；
  - 双人复核时一审人与二审人不得为同一人。
- **SafetyGate（`core/safety_gate.py`）**：`ApprovalAuthority` 构造默认 `allowed_approver_roles=("APPROVER",)` 不变（W05 独立单测保持默认严格）；`sign_approval(..., allow_self_approval=False, allow_same_role=False)` 与 `verify_and_consume(..., allow_self_approval=None, allow_same_role=None)` 新增策略参数；默认 `False` 时仍拒绝自签与同角色；核销时未显式传参则沿用签发时记录的策略，显式收紧（传 `False`）必须被拒；`create_backend_app` 装配时显式传入 `config/safety_policy.yaml` 的 `allowed_approver_roles`（已收敛为 `["USER", "ADMIN"]`）；`SafetyGate` 的授权 `grantee_role` 对历史四角色授权单向等价放行（`OPERATOR`→`USER`、`SCRIPT_ADMIN`→`ADMIN`）。
- **租户策略与用户管理**：`tenants` 新增 `strict_admin_approval: bool = False`；`GET /api/v1/tenant/policy` 对登录用户可读（`PERM_TASK_READ`），`PATCH` 仍仅 `ADMIN`；新增 `PATCH /api/v1/tenant/users/{user_id}`（`UpdateUserRequest`：`active` / `role` / `display_name`）与 `POST /api/v1/tenant/users/{user_id}/reset-password`（`ResetUserPasswordRequest`），均仅 `ADMIN`；不得停用或降级租户内最后一个启用的 `ADMIN`（`409`）；重置密码不回显；`AuthStore` 新增 `update_user(...)`、`reset_user_password_by_id(...)`；停用用户的存量 JWT 与流票据一律 `401`。
- **模型配置可见性（W13.4 阶段）**：新增 `PERM_MODEL_CONFIG_READ`（`USER`/`ADMIN` 均持有）；`GET /api/v1/tenant/model-catalog` 与 `GET /api/v1/tenant/model-config` 对 `USER` 可读，`PUT` / `DELETE` / `POST .../probe` 仍仅 `ADMIN`（`W13.5` 再开放个人配置）。
- **迁移与兼容**：`AuthStore` 与 `BackendStateStore` 启动时幂等迁移——`backend.users.role` 及 `backend_tasks.initiator_role`、`backend_approvals.initiator_role` / `first_approver_role`、`batch_jobs.created_by_role`、`backend_authorizations.grantee_role` 的旧值更新为两角色；`tenants.strict_admin_approval`（SQLite `PRAGMA table_info` + `ADD COLUMN`，PG `ADD COLUMN IF NOT EXISTS`）与 `scripts.script_versions.created_by_user_id` 对既有库幂等补列；`create_backend_app` 装配时按 `source_task_id -> initiator_id` 回填剧本归属（来源库按运行时 `StateStore` / `settings` 解析，不硬编码路径）；`scripts/migrate_sqlite_to_pg.py` 同步列、角色规范化与回填；审计链 `audit_chain_entries` 为 append-only，历史 `actor_role` 不回写；旧四角色 claim 的 JWT 在到期前经一次性映射兼容，新签发 token 只写两角色；Vault 凭证 `allowed_roles` 经 `is_vault_role_allowed` 对历史 `OPERATOR` / `SCRIPT_ADMIN` 单向等价放行；`core/action_executor.py`、`core/task_planner.py` 的 `actor_role` 默认值改为 `"USER"`。
- **演示账号（`backend/app.py::DEMO_LOGIN_ACCOUNTS`）**：W15 起收敛为 `op1 / USER`、`admin1 / ADMIN` 两个；`scripts/seed_dev_accounts.py` 幂等创建 2 个账号，输出角色为两角色；其余账号由管理员通过 `/admin/users` 按需添加。
- **前端（`frontend/src/`）**：`RoleKind = "USER" | "ADMIN"`；新增 `QueryScope = "own" | "all"`、`TenantPolicy`（含 `strict_admin_approval`）、`CreateUserRequest`、`UpdateUserRequest`；六个业务页签对 `USER` / `ADMIN` 全部渲染，`ADMIN` 专属页签 `tab-admin-users`（`/admin/users`，`router` 以 `allowedRoles=["ADMIN"]` 守卫）；`useAuthStore` 新增 `isAdmin`、`canManageScripts`、`canManageTenant`、`canManageVault`、`canManageModelConfig`，`canCreateTask` / `canTakeover` / `canCancelTask` / `canDecideApproval` 对两角色均为真；`ApiClient` 新增 `listTasks(statusFilter?, scope?)`、`listScripts(profileId?, scope?)`、`getTenantPolicy`、`updateTenantPolicy`、`listTenantUsers`、`createTenantUser`、`updateTenantUser`、`resetTenantUserPassword`；`AdminUsersView.vue` 提供用户启停 / 改角色 / 重置密码与严格审批开关；`TaskSubmitPanel.vue` 对非本人任务显示 `task-owner-guard` 并提供 `ADMIN` 的 `task-scope-switch`；`BatchView` / `DistillView` / `CostView` / `AuditTimelinePanel` 提供 `ADMIN` 专属 `*-scope-switch`；`ModelConfigView.vue` 对 `USER` 只读（四个操作按钮禁用并显示 `model-config-readonly-hint`）；`L3ApprovalPanel.vue` 三分支：严格模式或双人复核显示 `same-initiator-guard` 且按钮禁用，默认模式显示 `self-approval-warning` 且可签批；`canSendTakeoverControl(role, status, ownerUserId?, currentUserId?)` 在归属信息任一缺省时对 `USER` fail-closed；审计时间轴事件类型下拉新增 `SELF_APPROVAL`。

## 40. W13.4.1 回归修复与纵深加固契约补充（W13.4.1）

- **`DUAL_REVIEW_SAME_APPROVER`（`backend/task_manager.py::decide_approval`）**：双人复核二审人等于一审签章人时，统一抛 `TaskConflictError(status_code=403, error_code="DUAL_REVIEW_SAME_APPROVER", detail=...)`，响应体结构与 `SELF_APPROVAL_FORBIDDEN` 一致（`{"error_code", "detail"}`）；单据保持 `AWAITING_SECOND_APPROVER`，不消费签章、不触发终局执行。
- **`BATCH_CREATOR_INACTIVE`（`backend/batch_manager.py`）**：批量调度前实时查询创建人 `auth_store.get_user(job.created_by)`；创建人不存在、租户不一致或 `active=False` 时，该行立即置 `FAILED`、`error_code="BATCH_CREATOR_INACTIVE"`、`error_retryable=False`，并以 `SECURITY_ALERT`（`batch_event="BATCH_CREATOR_INACTIVE"`）写入批次审计链；调度身份使用 `normalize_role(user_row.role)` 的实时角色，不信任建批时的 `created_by_role` 快照。
- **WebSocket 审计失败关闭码 `4503`（`backend/app.py::ws_live_stream`）**：握手阶段归属越权审计写链失败抛 `AuditPersistenceError` 时，记录错误日志并以 `close(code=4503)` 优雅关闭连接；鉴权失败仍为 `4401`、越权/租户隔离为 `4403`、任务不存在为 `4404`。
- **终态审批参与人只读（覆盖 §39「其余状态仅发起人或 `ADMIN`」）**：`GET /api/v1/approvals/{id}` 在非 `PENDING` / `AWAITING_SECOND_APPROVER` 时，`initiator_id` / `first_approver_id` / `second_approver_id` 命中者直接放行只读；仅无关第三方走 `assert_owner_or_admin`（`403` + `OWNER_ISOLATION_VIOLATION`）。
- **审计时间轴显式 `task_id` 口径（覆盖 §39「200 空且留 warning」）**：`scope=own` 且显式传 `task_id` 时，同租户他人任务 `403` + `OWNER_ISOLATION_VIOLATION`；跨租户 `403` + `TENANT_ISOLATION_VIOLATION`；不存在的 `task_id` 仍返回 `200` 空列表。
- **`SafetyGate` 签章策略记录清理（`core/safety_gate.py`）**：上下文、动作指纹、URL、DOM、对账摘要五个失配分支在抛错前同步 `pop` 对应 `_signed_policies` 记录；核销策略来源与一次性签章语义不变。
- **演示种子 `--reset`（`scripts/seed_dev_accounts.py`）**：除重置密码外，同步把已存在演示账号恢复为 `DEMO_LOGIN_ACCOUNTS` 定义的 `role` 与 `active=True`。

## 41. W13.5 个人模型配置与管理员全局默认契约（W13.5）

- **数据表与迁移（`backend/auth_store.py`, `scripts/migrate_sqlite_to_pg.py`）**：
  - `_AuthBase` 新增 `UserModelConfigORM`（`backend.user_model_configs`，复合主键 `(tenant_id, user_id)`，字段与 `TenantModelConfigORM` 对齐；PG 总表数 `19 -> 20`，`task_cost_ledgers` 不变）；
  - 加密 AAD 强绑定 `f"{tenant_id.strip()}|{user_id.strip()}|user_model_config|api_key"`，严禁与 `tenant_model_configs` 共用 AAD；`api_key_masked` 仅存掩码；
  - `TenantModel` 新增 `allow_user_byok: bool = True`（SQLite 通过 `PRAGMA table_info(tenants)` + `ALTER TABLE tenants ADD COLUMN allow_user_byok BOOLEAN NOT NULL DEFAULT 1`，PG 通过 `ALTER TABLE backend.tenants ADD COLUMN IF NOT EXISTS allow_user_byok BOOLEAN NOT NULL DEFAULT TRUE` 幂等补列）；`GET / PATCH /api/v1/tenant/policy` 暴露并支持维护该字段；
  - `AuthStore` 新增 `get_user_model_config`、`list_user_model_configs`、`decrypt_user_model_api_key`、`upsert_user_model_config(..., preserve_prices: bool = False)`、`delete_user_model_config`；`scripts/migrate_sqlite_to_pg.py` 同步 `tenants.allow_user_byok` 与 `backend.user_model_configs` 幂等迁移。
- **网关来源枚举与视觉通道顺序（`core/llm_gateway.py`）**：
  - `FieldSourceKind = Literal["GLOBAL_LOCK", "TASK_OVERRIDE", "USER_CUSTOM", "TENANT_CUSTOM", "DEFAULT_FALLBACK"]`（保留既有 `TENANT_CUSTOM`，新增 `USER_CUSTOM`）；
  - `TenantLLMContext` 新增 `config_source: FieldSourceKind = "TENANT_CUSTOM"`、`field_source_overrides: Mapping[str, FieldSourceKind] | None = None` 及 `source_for(field_name)`，用于 `route_source` 与 `describe_effective_tenant_config().field_sources` 逐字段来源标注；`vision_route_source` 保持 `CATALOG | BYOK | NONE` 语义不变；
  - 文本通道优先级维持 `GLOBAL_LOCK > TASK_OVERRIDE > USER_CUSTOM > TENANT_CUSTOM > DEFAULT_FALLBACK`；视觉通道顺序修订为「`require_byok_vision` 硬门禁最先（开启时严禁任何目录覆盖，含 `TASK_OVERRIDE`）→ `TASK_OVERRIDE` → BYOK 视觉 → 目录回落」。
- **单一真相源合并点与凭据原子组防泄（`backend/task_manager.py`, `backend/batch_manager.py`, `backend/report_exporter.py`）**：
  - `resolve_effective_model_snapshot(auth_store, *, tenant_id, default_tier, user_id=None, explicit_tier=None)` 与 `BackendTaskManager._build_tenant_llm_snapshot(tenant_id, *, user_id=None, explicit_tier=None)` 合并租户默认与启用个人行；`BatchManager` 在 `create_batch` 与行执行（经 `start_task(user=batch_user, ...)`）均按用户维度装配；
  - **凭据原子组（红线）**：`model_source` / `custom_base_url` / `api_key` 必须整组覆盖——个人声明 `BYOK` 或 `custom_base_url` 时仅使用个人 `api_key`，严禁继承租户 Key；个人选 `CATALOG` 时强制清空继承的租户 `custom_base_url` 与租户 Key；API 层不配对返回 `400 Bad Request`（`422` 仅用于 SSRF/非法 URL、档位超限与 `VISION_BYOK_REQUIRED`），解析层再做二次隔离兜底；
  - **`require_byok_vision` 租户下限**：合并函数固定按 `tenant_req or user_req` 计算；租户 `require_byok_vision=True` 时，个人配置（含 `CATALOG` / 无视觉模型 BYOK / 仅档位覆盖）不得关闭该硬门禁，未补齐完整 BYOK 视觉路由仍触发 `422 VISION_BYOK_REQUIRED`；
  - **`allow_user_byok=False` 三处一致**：任务运行时、批次运行时与 `GET /api/v1/user/model-config` 的 `effective` 均忽略非 `ADMIN` 用户的整行个人配置（含个人 `CATALOG` 与预算覆盖），回落租户默认；`ADMIN` 不受影响；
  - **防泄全链路**：个人 BYOK Key 同步进入 `_forbidden_secrets_for(..., user_id=...)`、`get_forbidden_secrets_for_task`、`batch_manager._collect_forbidden_secrets(..., user_id=...)` 与 `report_exporter._collect_forbidden_secrets(..., user_ids=...)`；`decide_approval` 仅在 `_forbidden_secrets_for(...)` 调用处补传 `user_id=task.initiator_id`，L3 裁决/签章/自批/双审/重定位逻辑零改动。
- **新增 REST 端点与探活/审计口径（`backend/app.py`, `backend/models.py`）**：
  - 个人端点（`PERM_MODEL_CONFIG_READ`，`USER`/`ADMIN` 操作本人）：`GET / PUT / DELETE /api/v1/user/model-config`、`POST /api/v1/user/model-config/probe`；`UserModelConfigUpdateRequest` 使用 `extra="forbid"`，不接受 `tenant_price_in_per_1k` / `tenant_price_out_per_1k`（个人 PUT 保留 ADMIN 维护的既有单价）；`allow_user_byok=False` 时 `USER` 的 PUT / probe 返回 `403 USER_BYOK_DISABLED`，GET 仍可读，DELETE 仍允许清除个人 Key；
  - 管理员用户配置端点（`PERM_TENANT_MANAGE`，仅 `ADMIN`）：`GET /api/v1/tenant/user-model-configs`（分页脱敏列表）、`GET / PUT / DELETE /api/v1/tenant/user-model-configs/{user_id}`（`{user_id}` 必须存在且同租户，否则 `404`；PUT 支持维护单价字段，加密 AAD 使用目标 `user_id`）；
  - 个人探活复用共享探活（`follow_redirects=False`、SSRF `422`、零 Key 回显、5 字段回执），限流键隔离为 `f"{tenant_id}:{user_id}"`，命中记 `PROBE_RATE_LIMITED`；模型配置变更审计事件 `task_id` 前缀固定为 `model_config:{tenant_id}` 或 `model_config:{tenant_id}:{user_id}`，不进入 L3 审批链；个人 BYOK 成本口径与租户 BYOK 保持一致（`platform_cost_rmb=0`、`tenant_cost_source="SELF_REPORTED"`）。
- **前端（`frontend/src/`）**：`TenantPolicy` 补 `allow_user_byok`；`AdminUsersView.vue` 租户策略面板新增 `allow_user_byok` 开关（与 `strict_admin_approval` 并列）；`ModelConfigView.vue` 对 `USER` 展示「我的模型与 BYOK 配置」表单与「继承全局默认」/「个人配置生效」/「策略禁用」状态（无单价输入、无管理员页签、策略禁用时仍允许清除个人 Key），对 `ADMIN` 提供「全局默认」与「按用户管理」双子页签；Key 绝不明文回显。

## 42. W14 红队验收与 V1.0 封板契约补充（W14）

> 本卡**不新增业务接口、不改变任何安全语义**；以下仅为封板口径与验收约束登记。

- **版本号**：`backend/app.py::create_backend_app` 的 FastAPI `version="1.0.0"`；`frontend/package.json` 与 `frontend/package-lock.json` 顶层两处 `version="1.0.0"`。`GET /openapi.json` 的 `info.version` 作为运行时核对口径。
- **安全语义不变声明**：L3 物理闸门（`PENDING_HUMAN_APPROVAL` + 一次性 HMAC + DOM/URL/对账/动作指纹校验 + 过期重签）、`Decimal` 0.01 元反读对账、Vault `AES-256-GCM` 盲填、Domain Allowlist 全入口硬门禁、验证码零绕过转 `WAITING_HUMAN_TAKEOVER`、归属隔离 `assert_owner_or_admin` 多文件签名与行为均保持 W13.5 基线不变。
- **L3 策略 fail-closed**：`resume_l3_approved` 不新增策略透传；`ApprovalAuthority.verify_and_consume` 在 `_signed_policies` 记录缺失时一律回退 `(self_approval=False, allow_same_role=False)` 严格拒绝，不提供任何绕过参数。
- **单进程单 app 限制**：`backend/rbac.py` 的模块级 `_OWNER_VIOLATION_AUDITOR` 在同进程装配多个 app 时会被后装配者覆盖（测试装配限制）；生产固定 `uvicorn backend.app:create_backend_app --factory --workers 1` 单进程单 app 运行。本版不引入 `ContextVar` 改造、不改 `assert_owner_or_admin` 签名。
- **审计存储**：SQLite 与 PG16 的 `audit_chain_entries` 均以触发器物理拒绝 `UPDATE` / `DELETE`；TTL 与磁盘配额回收必须携带 `chain_store`（缺失抛 `AuditChainRequiredError`），回收写 `FRAME_RECLAIMED` 且不破坏链校验。
- **离线包脚本**：`deploy/scripts/build_offline_bundle.sh` / `.ps1` 通过 `DOCKER_DEFAULT_PLATFORM=linux/amd64` 强制目标架构；`docker compose build` 不传 `--platform`（Docker Compose v2/v5 不支持该参数）。产物镜像 tag 固定 `weboperon-app:1.0.0` / `weboperon-browser-farm:1.0.0` / `weboperon-nginx:1.0.0`，`SHA256SUMS` 覆盖三卷与四份部署文件。
- **验收工件**：`tests/test_w14_redteam_sealing.py`（R1–R10）与 `tests_pg/test_w14_pg_sealing.py`（PG16 封板）为发布门禁必跑项，零 `skip` / 零 `xfail`；测试代码零口令/密钥字面量（运行期生成）。

## 43. W15 体验收敛契约补充（W15）

> 本卡为 V1.0.0 封板后的体验收敛迭代，**不改变任何 REST 契约、数据表与安全语义**。

- **演示账号**：`backend/app.py::DEMO_LOGIN_ACCOUNTS` 固定为 `op1 / USER`（普通用户）与 `admin1 / ADMIN`（管理员）两个；`scripts/seed_dev_accounts.py` 只创建/重置这两个账号；登录页快捷卡片数量随 `/api/v1/auth/login-options` 返回自动收敛；其余账号由 `ADMIN` 通过 `/admin/users`（`POST /api/v1/tenant/users`）按需添加。
- **模型配置页（`frontend/src/views/ModelConfigView.vue`）**：删除纵向「平台实测目录」模板列表，改为横向「快捷填充模板」预设条（`data-testid="model-preset-bar"`，按钮 `preset-tpl-<key>`），预设覆盖平台内置目录、企业内网、SiliconFlow、智谱、DeepSeek、Kimi、通义千问；点击后仅回填 `model_source` / `preferred_channel_env` / `custom_base_url` / `text_model` / `vision_model`，**不填充 API Key**；`CATALOG` 模式、`/probe`、单价、预算与视觉数据流向披露均保留。
- **个人配置隔离**：沿用 W13.5 契约——每个账号的 `USER_CUSTOM` 配置仅本账号任务/批次生效，不向其他账号同步；管理员全局默认与按用户管理端点保持可用。
- **白名单与验收**：仅修改 `backend/app.py` 账号常量、`scripts/seed_dev_accounts.py` 文案、`frontend/src/views/ModelConfigView.vue` 模板区与对应测试/文档；全量回归基线不低于 W14（SQLite `182`、PG16 `31`、前端 `15 files / 62`）。

## 44. W16 租户级域名白名单管理与 ADMIN 界面契约（W16）

> 本卡为 V1.0.0 封板后的管理面增强；**不改变** L3、`Decimal`、Vault 盲填、Domain Allowlist、验证码零绕过、归属/租户隔离六项冻结语义，不给 LLM 注册任何白名单写工具。

- **数据表（`backend/state_store.py`）**：新增 `BackendAllowlistProfileModel`（`backend.backend_allowlist_profiles`，复合主键 `(tenant_id, profile_id)`；PG 表数 `20 -> 21`，SQLite 同步建表）。字段：`name` / `track`（`live_demo|customer_prod`）/ `enabled` / `authorization_id` / `valid_until` / `allowed_hosts_json` / `auth_redirect_hosts_json` / `path_prefixes_json` / `created_by` / `updated_by` / `created_at_iso` / `updated_at_iso`。`BackendStateStore` 新增 `list_allowlist_profiles` / `get_allowlist_profile` / `get_allowlist_profile_any_tenant` / `upsert_allowlist_profile` / `set_allowlist_profile_enabled` / `delete_allowlist_profile`（审计失败创建回滚） / `delete_vault_resource_binding`（回滚自动授权租户绑定）。
- **解析与 guard 分流（`backend/task_manager.py`, `core/browser_pool.py`, `core/domain_allowlist.py`）**：`TaskManager.build_tenant_allowlist_guard(tenant_id, *, include_disabled=False, now=None)` 合并全局 YAML + 本租户模板（内置优先、租户 ID 不得覆盖）；`resolve_allowlist_guard(tenant_id, profile_id)` 为唯一解析入口（内置返回全局 guard，租户返回本租户快照 guard）；`list_allowlist_profiles_for_tenant(tenant_id)` 返回含 `source: builtin|tenant`、`editable`、`tenant_id`、`allowed_hosts`、`auth_redirect_hosts` 的完整列表（含 `enabled=false`）。`AsyncBrowserPool.set_guard_resolver(resolver)` 新增注入点，**`acquire(task_id, profile_id)` 两参签名不变**；TaskManager 在 `start_task` 启动前缓存 `task_id -> guard`，`BrowserPool` 经 resolver 取用；缓存必须在 `_release_task_session` 与 `start_task` 所有异常分支（含 `browser_pool.acquire` 失败、取消、超保活、L3 挂起释放）清理；cache miss/异常 fail-closed，不回落任意域名。
- **REST（`backend/app.py`, `backend/models.py`）**：
  - `GET /api/v1/allowlist/profiles`：保留既有字段，新增 `source` / `editable` / `tenant_id` / `allowed_hosts` / `auth_redirect_hosts`；返回全局 + 当前租户全部模板（含停用），任务/批量下拉在前端过滤 `enabled`。
  - `POST /api/v1/allowlist/check`：支持租户模板；跨租户 `403`、未知 `404`、停用/过期 `403`；不产生浏览器会话。
  - `POST /api/v1/tenant/allowlist/profiles` / `PUT .../{profile_id}` / `POST .../{profile_id}/disable` / `POST .../{profile_id}/enable`：仅 `PERM_TENANT_MANAGE`（ADMIN）；启用复用停用的 `TenantAllowlistProfileDisableRequest.current_password: SecretStr` 再验证（错误 `401` + `ALLOWLIST_PROFILE_REAUTH_FAILED` 审计；60s 窗口 5 次失败后 `429` + `SECURITY_ALERT`，不新增枚举）；新建必须调用 `TaskManager.register_tenant_authorization(...)`（同步 Vault 授权、`tenant_vault_bindings` 与 `backend_authorizations` 投影），禁止只写投影；`authorization_id` 显式提供时必须同租户且 profile 一致；模板 ID 保留 `builtin_range` / `bidguard_demo` / `customer_enterprise_template`。启用/停用只影响新会话，运行中会话保持启动快照；跨租户同名创建 `409` 统一返回「白名单模板 ID 不可用」。
  - **审计失败回滚（v1.4）**：创建/编辑/停用/启用的状态变更与 `TaskManager._append_audit_strict` 成对；审计抛 `AuditPersistenceError` 时，创建删除模板并吊销本次自动授权（`mark_authorization_revoked` + `CredentialVault.revoke_authorization` + `delete_vault_resource_binding`），编辑/停用/启用恢复 before 行/`enabled`，统一返回 `503` `AUDIT_PERSISTENCE_FAILED`；显式既有授权不删除；回滚步骤失败必须记录日志并仍 fail-closed。
  - 写操作审计事件 `ALLOWLIST_PROFILE_CREATED` / `UPDATED` / `DISABLED` / `ENABLED` / `REAUTH_FAILED`，统一 `task_id=f"admin-allowlist:{tenant_id}:{profile_id}"`，payload 含 before/after 且不含任何口令/密钥；`isExportableAuditTaskId` 自动过滤 `admin-` 前缀。
- **前端（`frontend/src/`）**：`types/api.ts::AllowlistProfile` 既有字段不变，新增 `source` / `editable` / `tenant_id` / `allowed_hosts` / `auth_redirect_hosts` **全部可选**，新增 `AllowlistHostRule`；新增 `AllowlistManagementPanel.vue`（仅 ADMIN）承担内置只读表、租户表、新建/编辑/停用/启用、共享口令再验证弹层、测试 URL；`ComplianceView` 对 ADMIN 渲染该面板并给 `VaultSummaryPanel` 传 `showAllowlist=false`（避免重复表，且该组件在 `showAllowlist=false` 时不再请求 `/allowlist/profiles`），USER 继续看只读表；`compliance-mode-badge` 保留「只读」字样；`TaskSubmitPanel` / `BatchView` 下拉过滤 `enabled` 且显示内置/租户来源；`AuditTimelinePanel` 的 `EVENT_KIND_OPTIONS` 增加 `CREATED/UPDATED/DISABLED/ENABLED/REAUTH_FAILED` 5 个事件。
- **验收状态（v1.4）**：SQLite `186 passed` / PG16 `32 passed` / 前端 `16 files / 68 passed` / `vue-tsc` 0 / `vite build` 通过；W14 R1–R10 与 PG 封板零 `skip`/`xfail`；PG 仍为 `21` 表。

## 45. W17 通用网页感知、执行闭环与运行时容错契约（W17）

> 本卡为 V1.0.0 封板后维护迭代；**不改变** L3、`Decimal`、Vault 盲填、Domain Allowlist、验证码零绕过、归属/租户隔离六项冻结安全语义，不增加数据库表或列。

- **感知数据契约（`core/perception_models.py`, `core/axtree_extractor.py`）**：
  - `AXNode` 向后兼容新增可选默认字段 `css_selector: str = ""`；`AXSnapshot` 新增 `page_text_excerpt: str = ""`、`scroll_y: int = 0`、`scroll_height: int = 0`（既有 `dom_hash` 计算输入字段集合不变）。
  - `_FRAME_EXTRACT_JS` 增补 Pass 2 隐藏/零尺寸 `<input type="file">` 关联可见祖先容器识别（绑定 `upload` 节点）与 Pass 3 非 ARIA 可点击/可编辑启发式发现（`[onclick]`、`[tabindex]`、`[contenteditable="true"]`、`cursor: pointer`，上限 `80` 节点）。
- **执行与安全闸门（`core/action_executor.py`, `core/safety_gate.py`, `config/safety_policy.yaml`）**：
  - `SafetyGate` 导出 `_DEFAULT_LOGIN_URL_PATTERNS = ("/login", "/signin", "/auth/login", "/sso/login")`，`_AUTH_LOGIN_LABELS` 增 `"进入"`，`high_risk_verbs` 增 `"核销"` / `"出账"`；`classify_action` 在既有 AUTH 单次登录豁免（允许 `has_auth_label or btn_type == "submit"`）与运营白名单之后新增 `verified_reversible_ui_click_l2`（要求 DOM 实测命中 `found==True`、`not is_semantic_vacuum`、`not has_amount_field_in_form`、`btn_type not in ("submit", "image")`、未冒用 `l2_safe_click_rules` 规则签名，且属非表单交互角色或表单外或非金额表单 `type="button"` / 非 `button`/`input` 标签）。
  - `ActionExecutor` 支持 `css_selector` 定位回落、`upload_file` 包装元素内嵌套 `<input type="file">` 与 Playwright `expect_file_chooser` 兜底，以及 `_get_state` 通用登录路径保底进入 `AUTH`。
- **任务规划与执行闭环（`core/task_planner.py`）**：
  - `TaskPlanner.create_plan(..., initial_page_context: Mapping[str, Any] | None = None)` 新增可选首屏预览参数，强制经 `<initial_page_preview source="...">` 定界并掩码秘钥（绝不注入 `system` 角色或 `<untrusted_page_observation>`）。
  - `AgentOrchestrator._build_step_messages` 注入脱敏且映射枚举标签（不回显原始 `DECIMAL_MISMATCH` 词条）的 `recent_steps`（近 12 步）、`scroll_state` 与 `<untrusted_page_observation source="page_text">`；`COMPLETE` 结论经掩码 PII/秘钥后持久化写入 `receipt_summary["summary"]`；登录页/AUTH 阶段及纯文本未填充中间页不再误入 `DECIMAL_MISMATCH` 循环；`resume_after_l3_decision` 仅在取得终局 `receipt_no`、剧本回落模式（`state.plan is None`）或同页告警留驻时立即收口，否则续跑 `_run_execution_loop`。
- **SSE、审计时间戳与环境变量配置（`backend/sse_bus.py`, `backend/task_manager.py`, `core/llm_gateway.py`, `core/attachment_parser.py`, `frontend/src/components/ExecutionTimeline.vue`）**：
  - `SSEEvent.format_sse_frame()` 输出 JSON 载荷固定包含 `"timestamp_iso"`；`BackendTaskManager` 异步完成与 L3 放行收口审计/状态时间戳在未注入固定 `now` 时实时采样 `datetime.now(UTC)`。
  - `LLMGateway.describe_effective_tenant_config()` 在读取态捕获 `CustomBaseUrlValidationError`（如代理 Fake-IP）并回落目录描述，`PUT`/探活/`resolve_route()` 仍严格执行 SSRF 阻断；BYOK 路由超时读取运行期环境变量 `LLM_BYOK_TIMEOUT_SEC`（默认 `180` 秒）；附件与 Zip 解压体积上限读取运行期 `MAX_UPLOAD_FILE_MB`（W17 阶段默认 `20` MB，W20 起统一提升为 `200` MB）。
  - `ExecutionTimeline.vue` 对齐 `step_trace`、`heal_feedback`、`l3_approval_required`、`l3_approval_resolved`、`plan_ready`、`task_status`、`task_completed` 实际载荷字段。
- **验收状态（W17 已入库 `079703d`）**：SQLite `190 passed` / PG16 `32 passed` / 前端 `17 files / 69 passed` / `vue-tsc` 0 / `vite build` 通过；W14 R1–R10 与 PG 封板零 `skip`/`xfail`。

## 46. W18 澄清挂起多模态附件兼容与前端本地化契约（W18）

> 本卡为 V1.0.0 封板后的体验与可用性迭代；**不改变** L3、`Decimal`、Vault 盲填、Domain Allowlist、验证码零绕过、归属/租户隔离六项冻结安全语义，不增删数据库表或列，不改动既有后端 REST 返回字段名与状态枚举值。

- **双模澄清端点 `POST /api/v1/tasks/{task_id}/clarify`（`backend/app.py`）**：
  - 当 `Content-Type` 为 `application/json` 时：保持原有严格校验路径（`ClarifyTaskRequest.model_validate`、`extra="forbid"`），同时经 `has_effective_clarification_answers` 校验非空；若 `answers` 为空字符串、空 dict 或全部 value 均为空白，直接返回 `422` 并保持 `NEEDS_CLARIFICATION` 与活会话；
  - 当 `Content-Type` 包含 `multipart/form-data` 时：支持表单字段 `answers`（普通文本或 JSON 对象字符串）与可选多文件字段 `files`（允许仅上传附件且 `answers` 为空；若 `has_effective_clarification_answers(answers)` 为假且无有效附件则返回 `422`）；复用统一助手 `_save_uploaded_task_files(files, *, upload_root, max_upload_file_mb)` 执行文件名清洗、扩展名白名单校验（`400`）、单文件体积上限校验（`413`）、重名后缀区分及路径穿越防护，落盘子目录位于 `{upload_dir}/{tenant_id}/upl_clr_<hex>`，校验失败或执行异常路径统一 `shutil.rmtree` 清理临时目录。
- **内部编排签名向后兼容扩展（新增关键字默认空/None 参数，零改数据库结构）**：
  - `BackendStateStore.update_task(..., attachment_paths: Sequence[str] | None = None, now: datetime | None = None)`（`backend/state_store.py`）：提供 `attachment_paths` 时同步更新 `backend_tasks.attachment_paths_json`；
  - `BackendTaskManager.submit_clarification(..., extra_attachments: Sequence[Path | str] = (), now: datetime | None = None)`（`backend/task_manager.py`）：在写入 `RUNNING` 前先经 `has_effective_clarification_answers` 拦截空澄清（抛 `TaskConflictError(status_code=422, error_code="EMPTY_CLARIFICATION")`）并仅执行**单遍** `orchestrator._prepare_attachments` 预解析 `extra_attachments`（遇 `AttachmentParseError` 映射为 `400` 且保留 `NEEDS_CLARIFICATION` 与活会话）；解析通过后合并追加至 `attachment_paths_json`，并向编排器透传 `preparsed_extra_attachments`；
  - `AgentOrchestrator.resume_after_clarification(..., extra_attachments: Sequence[Path | str] = (), preparsed_extra_attachments: tuple[Sequence[str], Sequence[AttachmentSummary]] | None = None, ...)`（`core/task_planner.py`）与 `HybridReplayRunner.resume_after_clarification(..., extra_attachments: Sequence[Path | str] = (), preparsed_extra_attachments: ... = None, ...)`（`core/hybrid_replay.py`）：优先复用 `preparsed_extra_attachments` 合并进 `state.attachment_paths` 与 `state.attachments` 后重新规划续跑，避免大文件二次解析。
- **前端工具与客户端契约（`frontend/src/`）**：
  - `ApiClient.clarifyTask(taskId, answers, files: File[] = [])`（`frontend/src/api/client.ts`）与 `cockpit.submitClarification(taskId, answers, files: File[] = [])`（`frontend/src/stores/cockpit.ts`）：无附件时继续发送 `application/json`，仅当 `files.length > 0` 时切换 `FormData` 上传；`TaskSubmitPanel.vue` 切换站点时自动清空不匹配的 `selectedCredentialId` 并于高级选项摘要显示当前账号绑定状态，同时为补充信息面板提供独立的 `[data-testid="clarify-form-error"]` 错误区与前置非空校验；
  - `frontend/src/utils/formatters.ts`：统一提供 `formatLocalDateTime` / `formatLocalDate`（兼容 UTC `Z`、`+00:00`、带时区偏移与无偏移 ISO 字符串统一转本地 `YYYY-MM-DD HH:mm:ss`）、全站状态/事件/角色/档位普通话辞典（原英文代码保留于 `title` 提示）、`suggestStartUrlFromProfile` 与 `parseTargetUrlToAllowlistRule`（仅允许 `http://` / `https://`）；
  - `frontend/src/utils/hiddenTasks.ts`：按 `weboperon.hidden_tasks.<tenant_id>.<user_id>` 惰性读写浏览器 `localStorage` 本地隐藏终态任务清单（绝不请求后端删改审计链）。
- **验收状态（W18 已入库 `911d1fb`）**：前置全量 SQLite `191 passed` / PG16 `32 passed`；补缺后定向 `tests/test_w18_clarify_attachments.py` `1 passed`、前端 `18 files / 76 passed` / `vue-tsc` 0 / `vite build` 通过；前端禁用词机检 `FILES_SCANNED=31 TOTAL_HITS=0`；W14 R1–R10 与 PG 封板零 `skip`/`xfail`。

## 47. W19 托管登录账号只写管理、默认起始网址与容器部署对齐契约（W19）

> 本卡为 V1.0.0 封板后维护态演进；**不改变**六项冻结安全语义，PG 保持 **21** 张表不变（仅幂等补列 `backend.backend_allowlist_profiles.default_start_url` 与 `vault.vault_credentials.revoked`）。

- **网站默认起始网址（`default_start_url`）**：
  - `AllowlistProfile`（`core/domain_allowlist.py`）与 `TenantAllowlistProfileCreateRequest`（`backend/models.py`）新增可选 `default_start_url: str = ""`（`http://` / `https://` 校验，且写入前经 `_validate_profile_default_start_url` 复核必须命中当前规则的域名/端口/路径前缀，否则 `422`）；
  - `BackendStateStore._ensure_w19_columns()`（`backend/state_store.py`）对既有 SQLite/PG16 表幂等执行 `ALTER TABLE ... ADD COLUMN [IF NOT EXISTS] default_start_url TEXT NOT NULL DEFAULT ''`，`scripts/migrate_sqlite_to_pg.py` 同步迁出该列；
  - `GET /api/v1/allowlist/profiles` 返回 `default_start_url`；前端 `suggestStartUrlFromProfile()`（`frontend/src/utils/formatters.ts`）优先带出非空 `default_start_url`，留空时回落 `allowed_hosts[0]` 推算，`parseTargetUrlToAllowlistRule()` 增返 `normalizedUrl` 供 `AllowlistManagementPanel.vue` 一键解析回填。
- **ADMIN 只写不读 Vault 管理端点（`backend/app.py`、`core/credential_vault.py`、`core/audit_models.py`）**：
  - 新增 `AuditEventKind`：`VAULT_CREDENTIAL_CREATED`、`VAULT_CREDENTIAL_ROTATED`、`VAULT_CREDENTIAL_REVOKED`、`VAULT_CREDENTIAL_REAUTH_FAILED`；
  - `CredentialVault._ensure_w19_columns()` 幂等增加 `vault.vault_credentials.revoked` 列（默认 `False`，同步更新 `scripts/migrate_sqlite_to_pg.py`）；被停用账号禁止轮换、拒绝 `resolve_secret_for_injection()` 盲填注入，并在 `GET /api/v1/tasks/credential-options` 中自动剔除、`GET /api/v1/vault/summary` 中展示 `authorization_status="REVOKED"`；
  - `POST /api/v1/tenant/vault/credentials`、`POST /api/v1/tenant/vault/credentials/{credential_id}/rotate`、`POST /api/v1/tenant/vault/credentials/{credential_id}/revoke`：
    - 强制校验 `PERM_VAULT_MANAGE` + `PERM_TENANT_MANAGE`（`USER` 一律 `403`）、跨租户 `403` + `SECURITY_ALERT`；
    - 复用统一 `_verify_vault_reauth()`（基于 `ctx.vault_reauth_limiter`：60s 内 5 次口令失败后返回 `429` + `SECURITY_ALERT`，单次口令错误返回 `401` + `VAULT_CREDENTIAL_REAUTH_FAILED`）；
    - 新增时全部秘密字段（`username` / `password` / `extra_fields` / `current_password`）均为 `SecretStr`；未填 `authorization_id` 时优先复用目标网站下本租户有效授权，不存在则自动签发一条有效授权；响应体仅返回 `CredentialSummaryResponse`（不含明文），所有写操作强制记录严苛审计（`AuditPersistenceError` 触发创建/轮换密文快照/停用状态全量回滚并返 `503`）。
- **前端组件与 401 会话保护（`frontend/src/`）**：
  - 新增仅 `ADMIN` 挂载的 `VaultManagementPanel.vue`（严格遵循 W18 12 组普通话术语，禁用词 `0` 命中，提交后即时清空密码输入且永不回显）；`VaultSummaryPanel.vue` 保持严格只读托管（新增 `refreshSeq` prop 刷新摘要）；`ComplianceView.vue` 将 `VaultManagementPanel` 与 `VaultSummaryPanel` 联动挂载于「托管登录账号」页签；`AuditTimelinePanel.vue` 追加 4 类 `VAULT_CREDENTIAL_*` 过滤选项；
  - `requestAnalyticsJson()`（`frontend/src/api/analytics.ts`）对 `/api/v1/tenant/vault/` 口令再验证 `401` 豁免清退管理员会话。
- **容器与部署对齐（`Dockerfile`、`docker-compose*.yml`、`deploy/`）**：
  - 新增根目录统一多阶段 `Dockerfile`（`frontend-builder`、`browser-farm`、`app`、`nginx`，安装 `tzdata` 并设 `TZ=Asia/Shanghai`、非 root uid `10001`，同步 `deploy/Dockerfile.*`）；
  - `docker-compose.yml` 与 `docker-compose.prod.yml` 为五服务显式声明短名 `container_name`（`weboperon-postgres`、`weboperon-redis`、`weboperon-browser-farm`、`weboperon-app`、`weboperon-nginx`）并注入 `TZ=${TZ:-Asia/Shanghai}`；`.env.example`、`deploy/.env.docker.dev.example`、`deploy/.env.docker.example` 补齐 `TZ=Asia/Shanghai`；新增运维控制脚本 `deploy/ctl.sh`（支持 `status|logs|restart|up|down|backup|health`）。
- **验收状态（W19 已入库 `bc1c888`）**：SQLite `195 passed` / PG16 `33 passed` / 前端 `19 files / 80 passed` / `vue-tsc` 0 / `vite build` 通过 / 禁用词 `TOTAL_HITS=0` / `docker compose config` 0。

## 48. W20 上传上限提升至 200MB 与全链路口径统一契约（W20）

> 本卡为 V1.0.0 封板后大文件业务能力对齐；**不改变**六项冻结安全语义，保持 PG 21 表不变，且**不改写**历史定版文档 `docs/cards/W11-*.md` 与 `docs/RELEASE_NOTES_v1.0.md`。

- **全链统一定额（`.env.example`, `deploy/.env.docker*.example`, `docker-compose*.yml`, `deploy/scripts/install_offline.sh`, `core/settings.py`, `core/attachment_parser.py`）**：
  - `AppSettings.max_upload_file_mb` 默认与环境变量空值回退统一提升至 `200`（`MAX_UPLOAD_FILE_MB=200`，即 `209,715,200` 字节）；
  - `NGINX_CLIENT_MAX_BODY_MB` 模板、编排与离线安装默认设为 `410`（严格满足 `NGINX_CLIENT_MAX_BODY_MB >= MAX_UPLOAD_FILE_MB + 5`，并可支持同传两份 200MB 大文件）；`deploy/nginx/nginx.conf` 保持 `${NGINX_CLIENT_MAX_BODY_MB}m` 动态注入；
  - `core/attachment_parser.py` 彻底移除 `20` 与 `50` 硬编码回退：`MAX_ATTACHMENT_BYTES = _MAX_UPLOAD_MB * 1024 * 1024`（默认 `209,715,200`）、`MAX_ZIP_UNCOMPRESSED_BYTES = max(400 * 1024 * 1024, MAX_ATTACHMENT_BYTES * 2)`（默认 `419,430,400`），`AttachmentParser.parse_file()` 优先检查 `p.stat().st_size > max_attachment_bytes` 避免超限文件整块读入内存。
- **后端流式截断与残片清理（`backend/app.py`）**：
  - `_save_uploaded_task_files()` 遇超限 `413`（或任何读写异常）立即 `dest.unlink(missing_ok=True)` 清理半写盘文件，不遗留垃圾文件；
  - 新增 `_read_bounded_upload_bytes(upload, *, filename, max_upload_file_mb)`，于 `/api/v1/batches/preview` 与 `/api/v1/batches` 内部按 64KB 分块有界读取表格并在超出 `MAX_UPLOAD_FILE_MB` 时立即抛出 `BatchValidationError(status_code=413, error_code="BATCH_FILE_TOO_LARGE")`，避免无界 `await file.read()` 撑爆内存。
- **前端上传校验与提示（`frontend/src/components/TaskSubmitPanel.vue`, `frontend/src/views/BatchView.vue`）**：
  - 任务创建、澄清补传与批量上传均在客户端前置拦截 `file.size > 200 * 1024 * 1024`，提示文案统一标注 `单文件 ≤200MB`（保持零禁用词）。
- **验收状态（W20 已入库 `d014467`）**：SQLite `199 passed, 0 failed, 0 skipped`（含 `test_w20_upload_limits.py` 4 项及升级后 W06/W13 Zip Bomb 用例）/ PG16 `33 passed, 0 failed, 0 skipped` / 前端 `20 files / 82 passed` / `vue-tsc` 0 / `vite build` 通过 / 禁用词 `TOTAL_HITS=0`。

## 49. W21 异步下发消 504、Token 预算与消耗落盘及模型配置修复契约（W21）

> 本卡为 V1.0.0 封板后实机体验、执行稳定性与用量可追溯修复；**不改变**六项冻结安全语义（L3 物理闸门、`Decimal` 反读、Domain Allowlist、Vault 盲填、验证码零绕过、归属/租户隔离）与 PG **21** 表结构。

- **异步下发与后台竞态收口（`frontend/src/api/client.ts`, `frontend/src/stores/cockpit.ts`, `frontend/src/components/TaskSubmitPanel.vue`, `backend/task_manager.py`）**：
  - `ApiClient.createTask` 默认发送 `wait_for_initial_pause='false'`（保留可选布尔参数 `wait_for_initial_pause?: boolean`，显式传 `true` 时发 `'true'`）；`cockpit.createTaskAndFocus` 在收到 `201` 初始摘要后立即刷新任务列表并触发 `selectTask(task.task_id)` 拉起 SSE（`since_seq=0`）与实时画布；
  - `TaskSubmitPanel.vue`：`isCancellable` 纳入 `st === 'QUEUED'`，排队筛选 `'active'` 纳入 `'QUEUED'`，支持排队态直接取消并展示 `TERMINATED_SECURITY`  danger 徽标；
  - `BackendTaskManager.start_task` 保留同步前置安全与参数校验（跨租户凭证/授权/`allowlist` 预检/附件保存/`TASK_STARTED` 审计/`backend_tasks` 初始建行），确保非法请求仍在 HTTP 返回前同步拒收（`403`/`409`/`422`）并由 `backend/app.py` 清理 `upload_root`；
  - `browser_pool.acquire` 与首跳 `await session.goto(start_url)` 整体迁入后台 `_runner()`，全程与 `self.get_task_lock(task_id)` 分段协同（防取消/状态写回覆盖竞态及 acquire 后锁前取消的槽位泄漏），`finally` 确保清除 `self._bg_tasks[task_id]`；同时区分同步/异步异常传播：`wait_for_initial_pause=True` 时 `DomainNotAllowedError` 与 `BrowserPoolExhaustedError` 完成落库/审计/释槽后仍原样上抛（兼容既有同步单测），`wait_for_initial_pause=False` 时在写库、写审计（`SECURITY_ALERT` / `TASK_FAILED`）、推 SSE（`security_alert` / `task_failed` + `task_status`）与批量回调后吞掉异常返回摘要，避免未检索 `asyncio.Task` 异常告警。
- **Token/费用预算可配、Plan-A 权限与暂停恢复透传（`config/tier_budgets.yaml`, `core/tier_controller.py`, `core/llm_gateway.py`, `core/planner_models.py`, `core/task_planner.py`, `backend/{auth_store,models,task_manager,app}.py`, `scripts/migrate_sqlite_to_pg.py`）**：
  - `config/tier_budgets.yaml` 三档 `max_total_tokens` 提升为 `fast=150000` / `balanced=300000` / `precision=600000`；`TierPolicyStore` 校验 `max_total_tokens >= 0` 与 `max_cost_rmb >= 0.0000`；`TierCircuitBreaker.check_before_step()` 对 `0` / `Decimal("0.0000")` 不触发 `TOKEN_BUDGET` / `COST_BUDGET` 熔断（其余步数、看图次数、连续自愈保护不变）；
  - `_AuthBase.tenant_model_configs` 与 `user_model_configs` 各自幂等补列 `default_max_total_tokens INTEGER NULL`（同步 `scripts/migrate_sqlite_to_pg.py`）；请求与响应模型补充 `default_max_total_tokens`（仅允许 `None` / `0` / `10000..10000000` 整数，严拒 `bool`/`float`）及 `default_max_cost_rmb`（`None` / `0.0000` / `0.0100..1000.0000`，不再受 YAML 基线向下截断）；
  - **Plan-A 权限约束**：`get_tenant_budget_ceilings(tenant_row)` 提取租户启用态正数天花板；未设或设为 `0` 时 `USER` 可自由调高或置 `0`；一旦租户设为正数上限，`PUT /api/v1/user/model-config` 提交 `0` 或超限直接返回 `422`，且 `resolve_effective_model_snapshot` / `describe_effective_tenant_config` / `_resolve_effective_tier_spec` 运行态同步收紧旧 `USER` 配置（`ADMIN` 个人配置不受 `USER` 限制）；`AgentRunState` 新增 `budget_override_max_total_tokens`，在 `run_task` 全分支及澄清/接管/审批恢复链透传。
- **Token 真实消耗落盘、审计链与全端展示（`backend/{state_store,models,analytics,task_manager}.py`, `core/task_planner.py`, `scripts/migrate_sqlite_to_pg.py`, `frontend/src/`）**：
  - `_StateBase.backend_tasks` 幂等补列 `total_tokens INTEGER NOT NULL DEFAULT 0`；`_emit_step_trace`、`TASK_COMPLETED` / `TASK_FAILED` / `SECURITY_ALERT` 审计链与 SSE 事件及 `circuit_broken` SSE 携带 `prompt_tokens` / `vision_tokens` / `completion_tokens` / `total_tokens`；
  - `BackendTaskManager._finalize_orchestrator_state` 在全部挂起/停车/终态写回 `total_tokens`；`TaskSummaryResponse`、`AnalyticsSummaryResponse` 新增 `total_tokens: int = 0`（按 `scope=own/all` 与租户隔离聚合）；`TenantAuditGateway.reconcile_task_projection_from_chain` 支持从审计链自动回填缺失 `total_tokens`；前端 `TaskSubmitPanel`、`LiveCanvasPanel`、`CostView` 展示 Token 消耗与「不限」基线说明。
- **探活留空修复、TUN Fake-IP 开关与模型配置界面（`core/settings.py`, `core/llm_gateway.py`, `backend/{models,app}.py`, `.env.example`, `deploy/.env.docker*.example`, `docker-compose*.yml`, `frontend/src/views/ModelConfigView.vue`, `frontend/src/utils/formatters.ts`）**：
  - `TenantModelProbeRequest` 借助 Pydantic `model_fields_set` 区分显式留空与历史精简包：显式留空时 `CATALOG` 按当前/所选通道默认模型探测；`BYOK` 仅拉 `GET /models`（`200` 返 `ok=True, model_present=None, effective_model=""` 供点选；`/models` `404/405/501` 严禁发空模型名到 `/chat/completions`，直接 `ok=False` 提示）；`ModelConfigView.handleProbe` 发前与 `catch` 清空 `probeResult` 并在 `models.length > 0` 时展示「`已拉取可用列表`」；
  - 新增 `AppSettings.allow_proxy_fake_ip`（环境变量 `ALLOW_PROXY_FAKE_IP=0`），仅当开启且 `strict_inner_model_only=False` 时允许 `198.18.0.0/15` 及 `::ffff:198.18.x.x` Fake-IP（回环/私网/元数据段仍严禁）；
  - `ModelConfigView.vue` 将第 3 节收拢至默认折叠的原生 `<details>`（无 `v-if`），补充 Token/费用「不设上限」开关、粘性底部 `.action-bar`、BYOK 回落标签消歧、ADMIN 手动「填入参考单价/清空单价」按钮（绝不静默自填），并通过 `formatters.ts` 将 `生效接口` 与中文来源标签全部中文化，`w18_ux_copy_and_time.spec.ts` 将 `ModelConfigView` 纳入 `BANNED_TERM_RE` 常驻门禁。
- **验收状态（W21 已入库 `0b273db`）**：SQLite `209 passed, 0 failed, 0 skipped`（25 文件，含 `test_w21_async_launch_token_budget_and_probe.py` 10 项及 `test_w14_redteam_sealing.py` 10 项零改动）/ PG16 `33 passed, 0 failed, 0 skipped`（`tests_pg/`，含 `test_w14_pg_sealing.py` 零改动，严格保持 **21** 表）/ 前端 `vue-tsc` 0 错误、`vitest run` `21 files / 86 passed`（含 `w21_model_config_and_async_task.spec.ts` 4 项及 `w18` 新增 `ModelConfigView` 禁用词扫描）、`vite build` 通过 / `frontend/src` 禁用词扫描 `TOTAL_HITS=0` / `docker compose config`（dev + prod）均为 `0`。

## 50. W22 账户安全增强、自助改密与权限/流量日志契约（W22）

> 本卡为 V1.0.0 封板后通用账户安全与合规日志补齐；**不改变**六项冻结安全语义（L3 物理闸门、`Decimal` 反读、Domain Allowlist、Vault 盲填、**目标网站验证码零绕过**、归属/租户隔离）；**不新增第三方依赖**（复用 `Pillow==13.0.0`）；PG 四 Schema 表数 `21 -> 22`。

- **配置与数据模型（`core/settings.py`, `core/audit_models.py`, `backend/auth_store.py`, `backend/state_store.py`, `scripts/migrate_sqlite_to_pg.py`）**：
  - `AppSettings` 新增：`login_captcha_required: bool = False`（`LOGIN_CAPTCHA_REQUIRED`）、`login_agreement_required: bool = False`（`LOGIN_AGREEMENT_REQUIRED`）、`traffic_log_max_rows: int = 50000`（`TRAFFIC_LOG_MAX_ROWS`，`100..5000000`）。代码默认值保持 `False` 保既有回归；`.env.example`、`deploy/.env.docker*.example`、`docker-compose*.yml` 默认配 `1` / `50000`。
  - `backend.tenants`（`_AuthBase`）幂等补列 7 字段：`login_captcha_required`（`Boolean | None`）、`login_agreement_required`（`Boolean | None`）、`password_min_length`（`Integer NOT NULL DEFAULT 8`，范围 `8..32`）、`password_require_upper/lower/digit/special`（`Boolean NOT NULL DEFAULT FALSE`）。`AuthStore` 新增只读 `get_tenant_or_none(tenant_id)` 供未鉴权入口解析，绝不自动创建未知租户；新增 `PasswordPolicyViolationError(ValueError)` 与 `validate_password_against_policy()`，统一接入 `create_user()`、`reset_user_password_by_id()`、`change_own_password()`，并提供审计写失败回滚辅助函数。
  - 新增 `HttpTrafficLogModel`（`backend.http_traffic_logs`，归属 `_StateBase`，PG 表数 `21 -> 22`）：字段含 `log_id`、`tenant_id`（已鉴权或登录成功填所属租户，匿名记 `""`）、`user_id`、`actor_role`、`method`、`path`、`query_redacted`、`status_code`、`latency_ms`、`client_ip`、`request_bytes`、`response_bytes`、`created_at_iso`（`PgTimestamptzIsoStr()`）；支持超 `TRAFFIC_LOG_MAX_ROWS` 按时间 FIFO 裁剪与严苛租户隔离只读查询 `query_http_traffic_logs()`；同步至 `scripts/migrate_sqlite_to_pg.py`。
  - `AuditEventKind` 新增 5 枚举：`USER_CREATED`、`USER_UPDATED`、`USER_PASSWORD_RESET`、`USER_PASSWORD_CHANGED`、`TENANT_POLICY_UPDATED`；治理事件 `task_id` 统一为 `f"admin-auth:{tenant_id}:{target_id}"`（命中 `admin-` 合成前缀）。
- **认证、改密、审计与流量 REST 契约（`backend/models.py`, `backend/app.py`）**：
  - `GET /api/v1/auth/captcha`（公开，`X-Forwarded-For` 可信代理首跳按客户端 IP 限流 30 次/分钟，超限 `429 RATE_LIMITED`）：生成 4 位去易混字符 PNG Base64（180s TTL，进程内存有界字典 2000 条，验证即一次性弹出消费）。
  - `GET /api/v1/auth/login-options`：新增可选 `?tenant_id=` 查询参数；`LoginOptionsResponse` 新增可选 `captcha_required` / `agreement_required` / `agreement_version`；为兼容无参关闭态契约（`response_model_exclude_none=True`），仅在显式传 `tenant_id` 或任一开关为 `True` 时输出上述三字段。
  - `POST /api/v1/auth/login`：`LoginRequest` 新增可选 `captcha_id`、`captcha_code`、`agreement_accepted`；未勾协议 `400 AGREEMENT_REQUIRED`、验证码错误/缺失/重放 `400 CAPTCHA_INVALID`；`/api/v1/auth/demo-login` 保持仅 `{username}` 契约。
  - `POST /api/v1/auth/change-password`：须 Bearer JWT，`ChangePasswordRequest`（`extra="forbid"`，含 `SecretStr` `current_password` / `new_password`）；原密码错误返 `401 INVALID_CURRENT_PASSWORD`（60s 窗口 5 次后 `429 REAUTH_RATE_LIMITED` + `SECURITY_ALERT`），新旧相同或弱密码返 `400 PASSWORD_POLICY_VIOLATION`，落盘 scrypt 并写 `USER_PASSWORD_CHANGED`（审计失败回滚旧密码哈希并返 `503`）。
  - `GET/PATCH /api/v1/tenant/policy` 扩展 7 策略字段与 `effective_login_*`；`POST /api/v1/tenant/users` 明确区分 `PasswordPolicyViolationError`（`400 PASSWORD_POLICY_VIOLATION`）与重名 `409 CONFLICT`；`ResetUserPasswordRequest.new_password` 升级为 `SecretStr`；用户创建、更新、重置密码、租户策略更新全部写入对应治理审计并在 `AuditPersistenceError` 时严格回滚前值返回 `503`。
  - `_HttpTrafficLogASGI` 纯 ASGI 中间件（`app.add_middleware` 装配，零 `BaseHTTPMiddleware`、零读体、仅过滤 `/api/*` 并跳过 `/health`、WS 与非 `once=true` 的 `/events` SSE，借助 `dependency_overrides[authenticate_bearer_request]` 与登录/SSE 路由在 `request.state` 挂载非敏身份，查询串对 `token`/`ticket`/`key`/`password`/`secret`/`pass` 脱敏为 `***`）；新增 `GET /api/v1/audit/traffic-logs`（仅 `ADMIN` `PERM_TENANT_MANAGE`，`USER` 返 `403`，严格 `tenant_id == user.tenant_id` 绝不返回匿名 `""` 行，返回 `{total, items, summary}`）。
- **前端契约（`frontend/src/`）**：
  - `types/api.ts` 新增字段全部声明为可选（`?`）；`ApiClient` 豁免 `/api/v1/auth/change-password` 401 清退登录态，无参 `loadLoginOptions()` 保持精确请求 `/api/v1/auth/login-options`；
  - `LoginView.vue` 按开关渲染验证码与用户协议弹窗；`TopNavShell.vue` + `ChangePasswordModal.vue` 提供顶栏自助改密；`AdminUsersView.vue` 扩展登录安全与密码复杂度策略配置及校验提示；`ComplianceView.vue` + `AuditTimelinePanel.vue` + `TrafficLogPanel.vue` 补 5 类权限审计事件与 ADMIN 专属「接口流量日志」子页签（`compliance-mode-badge` 保留「只读」，全站 `BANNED_TERM_RE` 零命中）。
- **验收状态（W22 已入库 `7e7a2a3`）**：SQLite `214 passed, 0 failed, 0 skipped` / PG16 `35 passed, 0 failed, 0 skipped`（`tests_pg/`，22 表，4 处 PG 表数断言同步、安全断言零改动）/ 前端 `vue-tsc` 0 错误、`vitest run` `22 files / 90 passed`（含 `w18` 纳入 `ChangePasswordModal` & `TrafficLogPanel` 禁用词校验）、`vite build` 通过 / `frontend/src` 禁用词扫描 `FILES_SCANNED=33 TOTAL_HITS=0` / `docker compose`（dev + prod）校验均为 `0`。

## 51. W23 全局通知中心、品牌样式主题、数据字典与全站检索排序契约（W23）

> 本卡为 V1.0.0 封板后通用运营平台能力补齐；**不改变**六项冻结安全语义（L3 物理闸门、`Decimal` 反读、Domain Allowlist、Vault 盲填、**目标网站验证码零绕过**、归属/租户隔离）；**不新增第三方依赖**（Logo 校验与缩放复用 `Pillow==13.0.0`）；PG 四 Schema 表数 `22 -> 24`。

- **数据模型与迁移（`backend/auth_store.py`, `backend/state_store.py`, `scripts/migrate_sqlite_to_pg.py`）**：
  - 既有表幂等补列（SQLite `PRAGMA table_info` + PG16 `ADD COLUMN IF NOT EXISTS`）：
    - `backend.tenants`（`_AuthBase`）：`brand_title VARCHAR(64)`（默认 `""`）、`brand_subtitle VARCHAR(128)`（默认 `""`）、`brand_logo_data_url TEXT NULL`、`brand_theme VARCHAR(24)`（默认 `"light"`，枚举 `light | dark | slate`）；
    - `backend.users`（`_AuthBase`）：`department_code VARCHAR(64) NULL`、`position_code VARCHAR(64) NULL`；
    - `backend.backend_tasks`（`_StateBase`）：`category_code VARCHAR(64) NULL`（带索引）；
  - 新增 `UserNotificationModel`（`backend.user_notifications`，`_StateBase`，第 23 表）：`notification_id`、`tenant_id`、`user_id`、`category`（`task | approval | permission | system`）、`title`、`content`、`related_type`（`task | approval | batch | script | user | policy`）、`related_id`、`is_read`、`read_at_iso`、`created_at_iso`；
  - 新增 `TenantDictionaryModel`（`backend.tenant_dictionaries`，`_StateBase`，第 24 表）：`dict_id`、`tenant_id`、`dict_type`（`task_category | department | position`）、`code`、`label`、`sort_order`、`enabled`、`created_by`、`created_at_iso`、`updated_at_iso`，联合唯一约束 `uq_tenant_dict_code(tenant_id, dict_type, code)`；
  - `scripts/migrate_sqlite_to_pg.py` 同步上述 3 张表补列与 2 张新表幂等迁移。
- **品牌样式主题 REST 契约（`backend/models.py`, `backend/auth_store.py`, `backend/app.py`）**：
  - `GET /api/v1/auth/login-options`：在 `LoginOptionsResponse` 新增可选 `branding: TenantBrandingPublicResponse | None = None`（`response_model_exclude_none=True`，未传 `tenant_id` 且默认租户无自定义品牌时省略该键，保障历史契约与 `login_demo.spec.ts` 精确匹配）；传入不存在的 `?tenant_id=` 时静默回落默认品牌、绝不返回 `404` 防止匿名枚举租户；
  - `GET /api/v1/tenant/branding`（`PERM_TASK_READ`，`USER`/`ADMIN` 均可读）：返回 `TenantBrandingResponse`；
  - `PUT /api/v1/tenant/branding`（仅 `ADMIN` `PERM_TENANT_MANAGE`）：接收 `TenantBrandingUpdateRequest`（`extra="forbid"`：`brand_title`、`brand_subtitle`、`brand_theme`、`clear_logo`），写入变更审计并在持久化失败时回滚；
  - `POST /api/v1/tenant/branding/logo`（仅 `ADMIN` `PERM_TENANT_MANAGE`，`multipart/form-data`）：大小上限 `512KB`（超限返 `413`）；严禁 SVG/XML 脚本文件与非图字节（返 `400`）；仅允许 `PNG`/`JPEG`/`WebP`；在像素解码前校验尺寸与像素数上限 `<= 4096x4096` 防解压炸弹，随后 `verify()` 并 `thumbnail((256, 256), LANCZOS)` 重编码为干净 `data:image/png;base64,...` 落库。
- **全局站内通知中心（`backend/models.py`, `backend/state_store.py`, `backend/task_manager.py`, `backend/batch_manager.py`, `backend/app.py`）**：
  - 接口严格按 `(tenant_id, user_id)` 个人隔离：
    - `GET /api/v1/notifications`（`PERM_TASK_READ`）：可选 `category`、`unread_only`、`limit`（默认 `30`，`1..100`）、`offset`，返回 `NotificationListResponse`（`{unread_count, total, items}`）；
    - `POST /api/v1/notifications/{notification_id}/read`（`PERM_TASK_READ`）：标记本人通知已读，他人或他租户通知返 `404`；
    - `POST /api/v1/notifications/read-all`（`PERM_TASK_READ`）：可选请求体 `NotificationReadAllRequest(category?)`，一键全部已读返回 `{"status": "ok", "updated": int}`；
  - 四类全脱敏 best-effort 自动通知（统一经 `core/privacy_sanitizer.sanitize_text(..., forbidden_secrets=...)` 清洗、先剔除已知秘钥并解包 `(sanitized_text, stats)`，不阻断核心执行与审计）：
    - `task`：终局状态与 `NEEDS_CLARIFICATION` / `WAITING_HUMAN_TAKEOVER` 通知 `initiator_id`；
    - `approval`：`PENDING_HUMAN_APPROVAL` / `AWAITING_SECOND_APPROVER` 经 `_eligible_approver_user_ids` 过滤租户活跃签批人（`strict_admin_approval` 或 `dual_review_required` 排除 `initiator_id`，二审额外排除 `first_approver_id`），**不改动任何 L3 审批裁决逻辑**；
    - `permission`：用户角色/启停/重置密码及 `allow_user_byok` / `strict_admin_approval` 策略变更通知受影响用户；
    - `system`：批量任务终态/`PENDING_BUDGET` 及 `task_manager` 生成 `PROPOSAL_PENDING` 模板更新提案时通知创建人。
- **数据字典与全站查找筛选排序（`backend/models.py`, `backend/auth_store.py`, `backend/state_store.py`, `backend/analytics.py`, `backend/batch_manager.py`, `backend/app.py`）**：
  - 字典 CRUD：`GET /api/v1/tenant/dictionaries`（`PERM_TASK_READ`，可选 `dict_type`、`include_disabled`）、`POST /api/v1/tenant/dictionaries`、`PUT /api/v1/tenant/dictionaries/{dict_id}`、`POST /api/v1/tenant/dictionaries/{dict_id}/toggle`（均 `PERM_TENANT_MANAGE`，`code` 校验 `^[a-zA-Z0-9_-]{1,32}$`，跨租户 `404`）；
  - 路由层解耦校验：`_validate_optional_dict_code` 在 `app.py` 路由层校验 `POST/PATCH /api/v1/tenant/users` 的 `department_code`/`position_code` 与 `POST /api/v1/tasks` 的 `category_code`（非法或未启用/跨租户返 `400`），保持 `AuthStore` 与 `_StateBase` 解耦；
  - 检索筛选排序扩展（不传新参保持 W22 行为）：
    - `GET /api/v1/tasks`：增 `q`、`category_code`、`status`、`sort_by`（`created_at | updated_at | steps_used | total_cost_rmb | total_tokens`）、`sort_order`（`desc | asc`）；其中 `sort_by == "total_cost_rmb"` 在 Python 侧按 `Decimal` 排序保证 SQLite/PG16 一致；
    - `GET /api/v1/batches`：增 `q`、`status`、`sort_by`（`created_at | status | total_rows`）、`sort_order`；
    - `GET /api/v1/tenant/users`：增 `q`、`role`、`active`、`department_code`、`sort_by`（`created_at | username | role`）、`sort_order`；
    - `GET /api/v1/audit/timeline`：增 `q`（严格在租户、时间窗与 `scope=own|all` 过滤之后生效，不越权泄露）。
- **前端与主题契约（`frontend/src/`）**：
  - `types/api.ts` 既有接口新增字段均声明为可选（`?`）；`tokens.css` 新增 `[data-theme="dark"]` 与 `[data-theme="slate"]`，清理 `BatchView.vue` / `ModelConfigView.vue` 裸浅色 Hex；
  - `stores/branding.ts` 与 `stores/notifications.ts` 接入 `auth.ts` 登出/清会话（`clearSession()` 同步清空通知与租户品牌，防止多账号切换串号）；`App.vue` 与 `LoginView.vue` 未登录态零额外 `/api/v1/tenant/branding` 请求（`LoginView` 仅消费 `login-options.branding`）；
  - 交付 `NotificationDrawer.vue`、`BrandingSettingsPanel.vue`、`DictionaryManagementPanel.vue`，`AdminUsersView.vue` 默认激活「用户与安全策略」子页签，补齐任务/批量/模板（本地）/用户/审计搜索筛选与排序。
- **验收状态（W23 已入库 `241e3d7`）**：SQLite `218 passed, 0 failed, 0 skipped` / PG16 `36 passed, 0 failed, 0 skipped`（`tests_pg/`，24 表，5 处 PG 表数断言同步含用户授权增补的 `test_w22_pg_security_and_traffic.py`、安全断言零改动）/ 前端 `vue-tsc` 0 错误、`vitest run` `23 files / 94 passed`（含 `w23_platform_features.spec.ts` 与 `w18` 新增 `NotificationDrawer`/`BrandingSettingsPanel`/`DictionaryManagementPanel` 禁用词校验）、`vite build` 通过 / `.vue` 模板禁用词扫描 `FILES_SCANNED=39 TOTAL_HITS=0` / `docker compose`（dev + prod）校验均为 `0`。

## 52. W24 自由访问模式开关、直播秒出帧与手动接管及图片二维码直填（W24）

- **租户级网站访问严格模式与自由访问门禁（保持 PG 24 表）**：
  - `backend.tenants`（`backend/auth_store.py` / `scripts/migrate_sqlite_to_pg.py`）幂等补列 `strict_allowlist_mode: Boolean NOT NULL DEFAULT TRUE`（SQLite/PG 旧库缺列均回落 `True`）；`TenantPolicyResponse` 新增 `strict_allowlist_mode: bool = True`，`TenantPolicyUpdateRequest` 新增 `strict_allowlist_mode: bool | None = None`，`_tenant_policy_snapshot` / `restore_tenant_policy_snapshot` 与 `TENANT_POLICY_UPDATED` 审计/失败 `503` 回滚同步覆盖，并在策略变更时向同租户活跃用户发送脱敏通知。
  - `core/settings.py` 新增 `free_browse_allow_private_ip: bool = True`（对应环境变量 `FREE_BROWSE_ALLOW_PRIVATE_IP`：`.env.example`、`deploy/.env.docker.dev.example`、`deploy/.env.docker.example`、`docker-compose.yml` 与 `docker-compose.prod.yml` 全环境统一默认 `1`，显式设为 `0` 时收紧拦截私网/回环）。
  - `core/domain_allowlist.py` 定义 `FREE_BROWSE_PROFILE_ID = "__free_browse__"` 与 `FreeBrowseGuard(DomainAllowlistGuard)`：在 `DomainAllowlistGuard` 与 `FreeBrowseGuard` 均捕获 `urlsplit`/`hostname` 解析畸形 IPv6 抛出的 `ValueError` 并统一转为 `DomainNotAllowedError` + 告警；校验 URL 基本形态、拦截非 `http`/`https` 与 `@` userinfo、经 IDNA 规范化并拒绝空标签/前置点与所有非标准点分十进制 IPv4 绕过写法（如纯整数 `2130706433`、`0`、简写 `127.1`/`169.254.43518`、十六进制 `0x7f000001`/`0x7f.0.0.1`、八进制 `0177.0.0.1`/`0144.0144.0144.0310`）；永久拦截云元数据（含 `169.254.0.0/16`、`100.100.100.200`、`192.0.0.192`、`fd00:ec2::254`、`0.0.0.0/8`、`metadata.google.internal`、`metadata.tencentyun.com`、`metadata.aliyun.com` 等）与 IPv6 内嵌 IPv4 地址（`ipv4_mapped`、`6to4`、`teredo`、`NAT64 64:ff9b::/96`）；当 `allow_private_ip=False` 时额外拦截回环与私网地址；同步 `assert_allowed` 无法做跨步骤异步 DNS 复检，受控敏感环境可维持严格模式或显式配置 `FREE_BROWSE_ALLOW_PRIVATE_IP=0`。
  - `backend/task_manager.py`、`backend/app.py` 与 `backend/batch_manager.py`：
    - 严格模式（`strict_allowlist_mode`）切换仅影响切换后新发起的任务，已启动运行中的任务沿用启动时冻结的会话白名单快照语义；
    - `strict_allowlist_mode=True` 时，向 `start_task` 或 `POST /api/v1/allowlist/check` 提交 `__free_browse__` 均返回 `403`（`FREE_BROWSE_DISABLED`）并记 `SECURITY_ALERT`；`start_task` 在越过 `await` 进入写入 `TASK_STARTED`/创建任务行前于构建 `session_guard` 处再次复核 `is_strict_allowlist_mode` 消除 TOCTOU；
    - `strict_allowlist_mode=False` 时，`start_task` 两处白名单分流（`resolve_allowlist_guard` 与 `session_guard` 构造）与 `/api/v1/allowlist/check` 均使用自由访问 guard（不改全局 `browser_pool.allowlist_guard`），同时强制校验非空 `start_url`（否则 `400 FREE_BROWSE_START_URL_REQUIRED`）、禁绑 `credential_id`（`400 FREE_BROWSE_VAULT_FORBIDDEN`）与禁绑 `script_id`（`400 FREE_BROWSE_SCRIPT_FORBIDDEN`）；
    - `backend/batch_manager.py::create_batch` 对 `__free_browse__` 返回 `400 FREE_BROWSE_BATCH_UNSUPPORTED`。
- **直播秒出帧、WS 断线自动重连与扫码大图**：
  - `backend/live_stream.py`：`build_view_payload` 在 `view_mode == "clean"` 时跳过 `axtree_extractor.extract`（仅保留 `current_url` 与空 `dom_hash`）；`set_view_mode` 对 `await build_view_payload(...)` 捕获超时/异常并降级返回 `{"type": "view_mode_updated", "view_mode": client.view_mode}`，避免中断 WS 循环；`session.page.screenshot` 支持 `timeout=3000, animations="disabled"`（离线桩按 `TypeError` 回退）；`detect_sensitive_boxes` 包裹 `asyncio.wait_for(..., timeout=1.5)` 超时/异常即返回 `None` 并跳过该帧（严禁发送未遮罩原图）；`LiveStreamHub` 新增 `notify_frame_dirty(task_id)` 在 `start_task` 首跳、进入 `WAITING_HUMAN_TAKEOVER` 与 `PENDING_HUMAN_APPROVAL` 时按任务 `asyncio.Event` 即时唤醒抓帧，并在连接注销时清理。
  - `frontend/src/api/ws.ts` 与 `frontend/src/stores/cockpit.ts`：`TaskLiveWSClient` 实现连接代数保护、20s `ping` 心跳、指数退避重连（`500/1000/2000/4000ms`，最多 10 次，重连前重签票据；票据签发失败回落 `'closed'` 状态）与终态关闭码（`4001/4401/4403/4404/4500/4503`）不重连；`cockpit.ensureLiveWS()` 在 SSE 活跃态按需恢复 WS（SSE 回调与 `requestTakeover` 均补 `.catch(...)` 并写入 `streamNotice`），收到 `live_frame` 清除临时断连提示；`LiveCanvasPanel.vue` 新增「放大查看 / 扫码大图」模态窗与 `Esc` 关闭。
- **运行中/规划期随时手动请求人工接管**：
  - 新增 `POST /api/v1/tasks/{task_id}/takeover/request`（校验 `PERM_TASK_TAKEOVER` 与 `assert_owner_or_admin`），`request_takeover` 在 `get_task_lock(task_id)` 锁内完成非终态复核与写入 `_manual_takeover_requested`，`QUEUED`/`RUNNING` 态登记接管请求并推送 SSE 提示事件，`WAITING_HUMAN_TAKEOVER` 幂等返回摘要，终态返 `409`；
  - `HumanTakeoverPacket` 新增 `manual_requested: bool = False`，`_finalize_orchestrator_state` 据此区分写入 `HUMAN_TAKEOVER` 审计 `input_kind="manual_requested"`；
  - `AgentOrchestrator` 在 `create_plan` 之前（`state.plan is None` 立即短路）、`NEEDS_CLARIFICATION` 挂起前及 `_run_execution_loop` 快照后/动作前 3 处检查点原子消费请求并生成全视口 ROI 帧挂起；`resume_after_takeover` 发现 `state.plan is None` 时基于最新页面重规划续跑，且始终运行 `safety_gate.detect_human_takeover` 确保真实挑战零绕过；`LiveCanvasPanel.vue` 为合法用户/管理员渲染主动接管按钮。
- **图片与二维码附件上传、本地解码、视觉入模与 18 位身份证号内存直填**：
  - `backend/app.py`（`_ALLOWED_UPLOAD_EXTENSIONS`）与 `TaskSubmitPanel.vue` 创建/澄清两处 `<input type="file">` 同步支持 `.png/.jpg/.jpeg/.webp`；`AttachmentFormat` 新增 `"image"`，`AttachmentParser.parse_file` 先流式计算 SHA-256 并经 Pillow 校验格式、有效图像与 `<= 8192×8192` 防解压炸弹限额；
  - 前端新增 `jsqr` 静态依赖与 `frontend/src/utils/qrDecode.ts`（`decodeQrUrlFromRgba`、`decodeQrUrlFromImageFile`，无 Canvas 静默降级 `null`），识别到 `http/https` URL 后展示一键回填横幅或自动回填并配合 `selectableProfiles`（严格模式关闭时）保留自由访问选值且禁止 `credentialOptions` 回弹覆盖；
  - `TaskPlanner.create_plan` 与 `_run_execution_loop` 对携带 `image` 附件的任务（规划阶段 + 首个尚未附图的 `phase == "BUSINESS"` 步骤）强制附带参考图并走 `channel="vision"`，校验 `validate_vision_byok_ready` / `check_vision_allowed` 并准确累加 `vision_calls_used` 与 `vision_route_sources`（`AgentRunState.ref_images_sent_in_business` 防重复计费）；
  - `AgentOrchestrator` 扫描指令、澄清文本与视觉规划输出（`expected_fields[*].expected_value` / `objective_summary` / `planned_steps[*].goal`）中的 18 位合法 GB 11643 身份证号（兼容末位 `x`/`X`），在任务级内存字典登记为 `{{task_input.id_card_*}}` 占位符并 `model_copy(deep=True)` 脱敏落库与入链；出网观测（含 `initial_page_context["url"]`、`recent_steps[*]["url"]`、`snapshot.url`、`axtree_compact`、`page_text` 等）、步骤记录与原因摘要先经 `replace_task_inputs_in_text` 回替换原值为占位符；`ActionExecutor.fill` 解析内存原值真实填表，`reconcile_with_task_inputs` 统一收拢 `core/action_executor.py` 3 处与 `backend/task_manager.py` 1 处重签共 4 处 L3 对账（先用原值计算真实 `readback_digest` 与签名校验，再输出前 4 后 4 / 占位符脱敏比对副本）。
- **W22/W23 收尾修复**：
  - `frontend/src/views/LoginView.vue` 两处硬编码浅色背景改为 `var(--accent-soft)` 与 `var(--bg-panel)`，且 `onMounted` 改为 `await auth.loadLoginOptions()` 后检查 `auth.captchaRequired && !captchaImageBase64` 自动拉取验证码图（关闭态零多余请求，修复退出重进 `/login` 不出图问题）；`backend/app.py` 与 `backend/auth_store.py` 为 `PUT /api/v1/tenant/branding` 与 `POST /api/v1/tenant/branding/logo` 补齐 `before` 快照并在 `AuditPersistenceError` 时恢复前值并返回 `503`。
- **验收状态（W24 已入库 `c46fa4a`）**：SQLite `224 passed, 0 failed, 0 skipped`（28 文件，含 `tests/test_w24_free_browse_live_takeover_and_images.py` 6 项及 W14 R1–R10 零改动全绿）/ PG16 `37 passed, 0 failed, 0 skipped`（12 文件，含 `tests_pg/test_w24_pg_strict_allowlist_toggle.py` 与 W14 PG 封板，严格保持 24 表）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `24 files / 101 passed, 0 failed, 0 skipped`（含 `frontend/tests/w24_free_browse_takeover_and_qr.spec.ts` 7 项）、`vite build` 通过 / 禁用词扫描 `FILES_SCANNED=39 TOTAL_HITS=0` / `docker compose`（dev + prod）校验均为 `0`。

## 53. W25 SSE 去心跳历史回显、操作模板编辑归档、模型预设、私网开关与非阻塞接管（W25）

> 本卡为 V1.0.0 封板后实机体验收口；**不改变**六项冻结安全语义，**不新增表**（PG 严格保持 `24` 表），**不新增第三方依赖**。

- **操作模板重命名、步骤查看与软归档（`core/script_store.py`, `backend/models.py`, `backend/task_manager.py`, `backend/app.py`, `scripts/migrate_sqlite_to_pg.py`）**：
  - `scripts.script_versions` 幂等补列 `archived`（SQLite `INTEGER NOT NULL DEFAULT 0` / PG16 `BOOLEAN NOT NULL DEFAULT FALSE`，`scripts/migrate_sqlite_to_pg.py` 同步映射）；
  - `DistilledScriptStore._row_to_verified_version` 返回 `name=str(row["name"] or parsed.name)`（不动只读 JSON 文件字节与 `file_sha256`/`content_sha256`）；`list_scripts(..., include_archived: bool = False)`、`get_published_version_verified` 与 `get_active_published_meta` 排除 `archived=True`，`load_version_verified` 与 `list_script_versions` 保留可读以维系审计追溯；`is_script_archived` / `get_script_summary` / `rename_script` / `archive_script` 上线，且 `apply_publish_transition`/`apply_reject_transition`/`apply_rollback_transition` 拒绝对已归档模板操作；`reconcile_script_states_from_audit` 同步恢复 `SCRIPT_RENAMED` 与 `SCRIPT_ARCHIVED`；
  - 新增 `ScriptRenameRequest(name: str)`（`min_length=1, max_length=120`，`extra="forbid"`，拒空白串）；新增 `PATCH /api/v1/scripts/{script_id}` 与 `DELETE /api/v1/scripts/{script_id}`（`PERM_SCRIPT_MANAGE` + `assert_owner_or_admin`，越权写 `SECURITY_ALERT`，audit-first 失败返 `503 AUDIT_PERSISTENCE_FAILED`）；`start_task` / 批量调度触发已归档模板返回 `409 SCRIPT_NOT_PUBLISHED`，已归档模板重命名/审批/驳回/回滚/再蒸馏返 `409`。
- **自由访问「允许内网 / 局域网地址」三态租户策略（`backend/auth_store.py`, `backend/models.py`, `backend/task_manager.py`, `backend/app.py`, `scripts/migrate_sqlite_to_pg.py`）**：
  - `backend.tenants`（`_AuthBase`）幂等补列 `free_browse_allow_private_ip: Boolean | None`（`nullable=True`，`None` 继承 `AppSettings.free_browse_allow_private_ip`），`scripts/migrate_sqlite_to_pg.py` 与 `_tenant_policy_snapshot` / `restore_tenant_policy_snapshot` / `TENANT_POLICY_UPDATED` 审计及 `503` 回滚同步；
  - `TenantPolicyResponse` 新增 `free_browse_allow_private_ip: bool | None = None` 与 `effective_free_browse_allow_private_ip: bool = True`；`TenantPolicyUpdateRequest` 新增 `free_browse_allow_private_ip: bool | None = None`；变更时向租户活跃用户推送脱敏通知；
  - `BackendTaskManager.is_free_browse_allow_private_ip(tenant_id)` 与 `build_free_browse_guard(tenant_id: str | None = None)` 在 `resolve_allowlist_guard`、`start_task` 与 `POST /api/v1/allowlist/check` 中按租户生效；主流云厂商元数据地址永久拦截，非 `http/https` 与非规范 IPv4 绕过写法始终永久拦截（已知限制：`100.96.0.96` / `100.64.0.0/10` 留待后续按需补丁处理）。
- **非阻塞手动接管与终态同步（`backend/task_manager.py`）**：
  - `request_takeover` 不再获取 `get_task_lock(task_id)`，在已验证任务行与属主后于短锁 `with self._lock:` 中结合 `_mem_status_by_task` 复核最新状态并写入 `orchestrator.request_manual_takeover(task_id)`（锁内零审计/SSE/IO），`WAITING_HUMAN_TAKEOVER` 保持幂等 `200`，终态返 `409 INVALID_TASK_STATE` 且不置标记；
  - `BackendTaskManager` 全部写状态路径收口至 `_update_task_and_sync_takeover(task_id, **kwargs)`：在 DB 写入终态之后再加 `self._lock` 同步 `_mem_status_by_task` 并调用 `orchestrator.clear_manual_takeover(task_id)`；
  - `_build_audit_callback` 在 `takeover_resumed` 成功写入 `_append_audit_strict` 后更新任务状态为 `RUNNING` 且清空 `suspended_since_iso`；`complete_takeover` 在 `AuditPersistenceError` 且任务仍为 `WAITING_HUMAN_TAKEOVER` 时保持接管挂起态并返 `503`。
- **前端 SSE 去心跳回显、模板交互与预设单价（`frontend/src/`）**：
  - `types/api.ts` 新增 `TaskAuditBundleEntry` / `TaskAuditBundleResponse` / `'frame_captured'` 与 `TenantPolicy` / `DistilledScriptSummary` 可选字段；`ApiClient.getTaskAuditBundle` 与 `analytics.ts` `renameScript` / `archiveScript` 上线；
  - `cockpit.ts`（含 `selectTaskSeq` 防并发串扰与导出 `mapAuditEntriesToSSEEvents`）与 `ExecutionTimeline.vue` 屏蔽 `heartbeat`、终态任务跳过 SSE/WS 从 `/api/v1/audit/tasks/{task_id}` 投影中文历史记录、运行中收到终态 SSE 事件后关闭 SSE/WS 并保留进度；
  - `DistillView.vue` 修复 `updated_at_iso` 排序、新增重命名/确认归档删除与 `<details>` 录制步骤明细；`ModelConfigView.vue` 对齐 DeepSeek/SiliconFlow/智谱/千问/Kimi 五套同模预设及 `REFERENCE_PRICE_TABLE`、`resolveReferencePrice` 候选顺序；`AdminUsersView.vue` 新增自由访问允许内网/局域网子开关（严格模式置灰）。
- **验收状态（W25 已入库 `d4ca694`）**：SQLite `227 passed, 0 failed, 0 skipped`（29 文件，含 `tests/test_w25_scripts_manage_and_private_ip_policy.py` 3 项、同步后的 `tests/test_w24_free_browse_live_takeover_and_images.py` 6 项及 W14 R1–R10 全绿）/ PG16 `39 passed, 0 failed, 0 skipped`（13 文件，含 `tests_pg/test_w25_pg_script_archive_and_policy.py` 2 项及 W14 PG 封板，保持 24 表）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `25 files / 105 passed, 0 failed, 0 skipped`（含 `frontend/tests/w25_sse_scripts_presets_and_policy.spec.ts` 4 项）、`vite build` 通过 / 禁用词扫描 `FILES_SCANNED=39 TOTAL_HITS=0` / `docker compose`（dev + prod）校验 `COMPOSE_OK` / `CORE_PRINTS=0 BOM=0 CRLF=0`。

## 54. W26 解除单任务步数/看图与批量任务硬上限、支持开箱默认不设限（W26）

> 本卡为 V1.0.0 封板后体验增强；**不改变**六项冻结安全语义，**不新增表**（PG 严格保持 `24` 表），**不新增第三方依赖**。

- **单任务步数与看图次数 `0 = 不设上限`（`core/tier_controller.py`, `core/task_planner.py`, `core/llm_gateway.py`, `backend/models.py`, `backend/app.py`）**：
  - `TierPolicyStore` 允许 `max_steps >= 0`（仍拒 `< 0`）；`TierCircuitBreaker.check_before_step()` 与 `check_vision_allowed()` 分别仅在 `spec.max_steps > 0` / `spec.max_vision_calls > 0` 时触发 `STEP_LIMIT` / `VISION_LIMIT`，`0` 表示不限；
  - `AgentOrchestrator._resolve_effective_tier_spec` 与 `LLMGateway.describe_effective_tenant_config` 移除 `min()` 向下截断，显式覆盖值（含 `0` 或大于档位默认的值）直接生效；
  - `TenantModelConfigUpdateRequest` 与 `UserModelConfigUpdateRequest`：`default_max_steps` 放宽为 `None / 0 / 1..10000`、`default_max_vision_calls` 放宽为 `None / 0 / 1..5000`（继续拒绝 `bool`/`float`/负数/超上限）；`backend/app.py::_validate_model_config_update` 删除超出档位默认值的 422 拦截；`backend/task_manager.py::get_tenant_budget_ceilings` 保持 `(tok_ceil, cost_ceil)` 二元组，不新增步数/看图 Plan-A。
- **开箱默认不设限（`scripts/seed_dev_accounts.py`）**：
  - 仅在 `demo_login_tenant_id` 尚无 `tenant_model_configs` 记录时，幂等写入 `enabled=True`、`model_source=None`、`default_max_steps=0`、`default_max_vision_calls=0`、`default_max_total_tokens=0`、`default_max_cost_rmb=Decimal("0.0000")`；已有管理员配置及 `--reset` 时绝不覆盖；不改 `backend/auth_store.py` 与 `config/tier_budgets.yaml`。
- **批量任务行数与批次费用 `0 = 不设上限`（`core/settings.py`, `core/attachment_parser.py`, `backend/models.py`, `backend/batch_manager.py`, `.env.example`, `deploy/.env.docker*.example`）**：
  - `AppSettings.batch_max_rows` 放宽为 `ge=0, le=100000`（代码默认仍 `500`），`AppSettings.batch_max_cost_rmb` 放宽为 `ge=Decimal("0.0000")`（代码默认仍 `100.0000`）；
  - `core/attachment_parser.py::MAX_TABLE_ROWS` 放宽至 `100_000`；`parse_tabular_rows_for_batch` 当 `max_rows <= 0` 时跳过行数校验（保留 200MB 上传物理护栏），正数上限支持完整解析含表头共 `100_001` 行（`100_000` 条数据行）；
  - `BatchResumeRequest.max_cost_rmb` 允许 `0.0000`；`BatchManager` 新增 `_resolve_batch_budget_cap` 统一 `create_batch` / `resume_batch` / `_effective_batch_budget` / `to_batch_job_summary` 语义（平台 `0` + 批次 `0` 真正不限并跳过 `BATCH_BUDGET_EXCEEDED`；平台 `>0` + 批次 `0` 返回平台上限；批次 `> 平台` 仍拒 `BATCH_BUDGET_EXCEEDS_PLATFORM_CAP`）；环境模板补充 `BATCH_MAX_ROWS=0`、`BATCH_MAX_COST_RMB=0.0000` 与 `BROWSER_SESSION_MAX_AGE_SEC` 说明。
- **前端四项不设上限与「不限」展示（`frontend/src/`）**：
  - `formatters.ts` 新增 `formatStepBudgetLimit` / `formatVisionBudgetLimit`（`<= 0` 显示 `'不限'`）；`ModelConfigView.vue` 主表单与管理员单用户弹窗同步新增步数/看图「不设上限」勾选与「一键取消全部上限」按钮（含 `String(draft.* ?? '').trim()` 修复 `type="number"` 数值 `.trim()` 报错），右侧生效表与用户全局摘要展示「不限」；`CostView.vue` 对 `max_steps` / `max_vision_calls` 显示「不限」/单位；`BatchView.vue` 创建与续跑支持「不设批次费用上限」勾选提交 `0.0000`，详情渲染 `上限：不限`。
- **验收状态（W26 已入库 `d167e6c`）**：SQLite `232 passed, 0 failed, 0 skipped`（30 文件，含 `tests/test_w26_unlimited_steps_vision_and_batch.py` 5 项、`tests/test_w12_5_tenant_model_config.py` 及 W14 R1–R10 全绿）/ PG16 `39 passed, 0 failed, 0 skipped`（13 文件，保持 24 表与 W14 PG 封板零回归）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `26 files / 109 passed, 0 failed, 0 skipped`（含 `frontend/tests/w26_unlimited_budgets_ui.spec.ts` 4 项）、`vite build` 通过 / 禁用词扫描 `TOTAL_HITS=0` / `docker compose`（dev + prod）校验 `0` / `CORE_PRINTS=0 BOM=0 CRLF=0`。

## 55. W27 表单提速（同页批量动作与短等待）、单选态修复、澄清/交回异步化与切换模型密钥隔离（W27）

> 本卡为 V1.0.0 封板后实机速度与交互稳定性升级；**不改变**六项冻结安全语义，**不新增表**（PG 严格保持 `24` 表），**不新增第三方依赖**。

- **单选/复选选中态感知（`core/perception_models.py`, `core/axtree_extractor.py`）**：
  - `AXNode` 末尾新增向后兼容字段 `checked: bool | None = None`；`format_compact_line()` 在非 `None` 时输出 `checked=true` / `checked=false`；
  - `AXTreeExtractor._FRAME_EXTRACT_JS` 读取原生 `input[type=radio|checkbox]` `el.checked` 与 `aria-checked`（`'true'`/`'false'`），`extract()` 写入 `AXNode.checked` 并纳入 `dom_hash` 载荷计算，消除连续单选/复选点击引起的虚假 `STAGNATION_HEAL`。
- **同页短等待与 LLM 瞬断退避重试（`core/action_executor.py`, `core/settings.py`, `core/llm_gateway.py`）**：
  - `ActionExecutor._settle_page(page, *, url_before=None, light_settle=False)` 对表单控件角色（`radio`/`checkbox`/`switch`/`option`/`textbox`）及 `url_after == url_before` 的同页 `click`/`select_option` 跳过 2500ms `networkidle` 等待（改用 `0.08s` + `domcontentloaded` 500ms），仅在发生真实 URL 跳转或 `upload_file` 时等待 `networkidle`（1500ms）；
  - `AppSettings` 新增 `llm_transient_max_retries: int = Field(default=2, ge=0, le=5)`（环境变量 `LLM_TRANSIENT_MAX_RETRIES`）；`LLMGateway._default_openai_transport` 仅对真实 HTTP 瞬时连接/超时错误做短指数退避重试（`0.5s, 1.5s, ...`），绝不重试 `APIStatusError`（4xx）或测试自定义 `transport`。
- **同页安全动作批量执行（`core/planner_models.py`, `core/task_planner.py`）**：
  - 新增 `BatchSubActionSchema`（`extra="forbid"`，仅限 `click`/`fill`/`select_option`/`scroll`，非 `scroll` 强制 `target_id >= 1`）与 `NextActionDecisionSchema.batch_actions: list[BatchSubActionSchema]`（`max_length=10`，与单动作 `action` 在 `ACT` 下二选一互斥、`scroll` 仅许末尾、非 `ACT` 禁带）；
  - `AgentOrchestrator._build_step_messages` / `_make_step_validator` / `_run_execution_loop`：LLM 返回后若消费到手工接管请求，先 `breaker.increment_step()` 再转 `_build_manual_takeover_state`（计入本轮 LLM 调用步数）；每条子动作独立走 `_build_and_verify_browser_action` -> `execute_action` -> `SafetyGate` -> `_resolve_trace_metadata` 与 `StepTraceRecord`（兼容 `TrajectoryDistiller`），`sub_idx >= 1` 独立复核手动接管、`check_before_step()` 与同页 DOM 节点 `(role, name, testid, css_selector)` 及 `not disabled`，仅 `sub_idx == 0` 计本轮 LLM Token/费用/`used_vision`，遇 L3 挂起、接管、安全阻断、失败、`DECIMAL_MISMATCH`、`page_alerts`、回执、DOM 漂移或 URL 变化立即早停。
- **澄清/交回异步化与前端防连点（`backend/task_manager.py`, `backend/app.py`, `frontend/src/`）**：
  - `BackendTaskManager.submit_clarification` / `complete_takeover` 与 `POST /api/v1/tasks/{task_id}/clarify` / `/takeover/complete` 新增向后兼容参数 `wait_for_completion: bool = True`（`/takeover/complete` 请求体 `_req: TakeoverCompleteRequest | None = Body(default=None)` 保持空体与 `extra="forbid"` 兼容）；
  - `wait_for_completion=False` 时在入口锁校验与 `_bg_tasks` 防重（`409 TASK_ALREADY_RUNNING`）后即时返回并后台续跑（`CancelledError` 清理、出口锁复核 `CANCELLED`、`BrowserSessionClosedError` 在异步路径持锁复核 `CANCELLED` 防误覆写 `NEEDS_RERUN`、`is cur_bg` 弹出、`reap_expired_suspended_tasks` 豁免在途 `_bg_tasks`）；`complete_takeover` 保持 W25 fail-closed（`takeover_resumed` 审计成功后由 `_build_audit_callback` 补发 SSE `task_status: RUNNING`，后台 `HumanTakeoverRequiredError` 或仍处接管态时的 `AuditPersistenceError` 保持 `WAITING_HUMAN_TAKEOVER` 并推送携带 `error_message` 的 `takeover_required` SSE）；
  - 前端 `ApiClient.clarifyTask`/`completeTakeover` 默认 `wait_for_completion=false`；`TaskSubmitPanel.vue` 增加 `clarifying` 按钮禁用态；`LiveCanvasPanel.vue` 与 `cockpit.ts` 增加 `takeoverCompleting` 与 `manualTakeoverPendingTaskId` 防连点及 `takeover_required` 告警消费。
- **切换服务商密钥隔离（`backend/app.py`, `frontend/src/views/ModelConfigView.vue`）**：
  - 后端新增纯词法 `_normalize_endpoint_url_lexical`（`urlsplit` 协议/主机小写+去尾斜杠，零 DNS 解析），在 `_validate_model_config_update`（租户 PUT / 个人 PUT / 管理员单用户 PUT）与 `_execute_model_probe` 中禁止变更 `custom_base_url` 时留空沿用旧 `api_key`（`400`）；
  - 前端 `ModelConfigView.vue` 主表单与管理员单用户弹窗同步词法比对，切换模板/更改主机后清空密钥、隐藏「留空保持不变」、提示重填并拦截未填新密钥的保存与探活（同步更新 `frontend/tests/w21_model_config_and_async_task.spec.ts`）。
- **验收状态（W27 已入库 `0984e70`）**：SQLite `239 passed, 0 failed, 0 skipped`（31 文件，含 `tests/test_w27_speed_batch_actions_checked_async_and_key_guard.py` 7 项及 W14 R1–R10 全绿）/ PG16 `39 passed, 0 failed, 0 skipped`（13 文件，保持 `24` 表与 W14 PG 封板零回归）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `27 files / 112 passed, 0 failed, 0 skipped`（含 `frontend/tests/w27_async_clarify_takeover_and_key_guard.spec.ts` 3 项）、`vite build` 通过 / 禁用词扫描 `FILES_SCANNED=39 TOTAL_HITS=0` / `docker compose`（dev + prod）校验 `0` / `CORE_PRINTS=0 BOM=0 CRLF=0`。

## 56. W28 模型调用可中断与关闭思考开关、5xx/429 重试、脱敏耗时日志及直播思考态反馈（W28）

> 本卡为 V1.0.0 封板后实机稳定性、提速与可观测性升级；**不改变**六项冻结安全语义，**不新增表**（PG 严格保持 `24` 表），**不新增第三方依赖**。

- **配置对齐、5xx/429 瞬时重试、关闭思考与脱敏日志（`core/settings.py`, `core/llm_gateway.py`, `.env.example`, `deploy/.env.docker*.example`, `docker-compose*.yml`）**：
  - `AppSettings` 新增 `llm_byok_timeout_sec: float = Field(default=180.0, gt=0.0, le=600.0)`（`LLM_BYOK_TIMEOUT_SEC`）与 `llm_disable_thinking: bool = Field(default=False)`（`LLM_DISABLE_THINKING`），保持 `llm_transient_max_retries: int = Field(default=2, ge=0, le=5)`；三份 `.env` 模板与两套 Compose 统一透传默认 `180 / 2 / 0`。
  - `_get_byok_timeout_sec(default=180.0)` 优先读取运行时 `os.environ["LLM_BYOK_TIMEOUT_SEC"]`，未设置时回落 `self.settings.llm_byok_timeout_sec`（三处 BYOK `RouteSelection` 同步接入）；
  - `LLMGateway._default_openai_transport` 增设 `_LOGGER` 单行脱敏观测（仅记录 `channel`/`model`/`host`/`latency_ms`/`prompt_tokens`/`completion_tokens`/`attempt` 及重试状态/错误类型/退避秒数，严禁记录 `api_key`、`messages` 或返回正文）；将 `HTTP 429/500/502/503/504`（`_RETRYABLE_HTTP_STATUSES`）纳入最多 `llm_transient_max_retries` 次指数退避重试（其余 4xx 立即抛出）；当 `llm_disable_thinking=True` 时附加 `extra_body={"enable_thinking": False}`，若首轮触发 `400/422` `APIStatusError` 则记录脱敏警告后剥离 `extra_body` 降级重发 1 次（不再重复附带）。
- **在途 LLM 调用可中断与状态收口（`core/llm_gateway.py`, `core/task_planner.py`, `backend/task_manager.py`）**：
  - `core/llm_gateway.py` 新增 `LLMCallAbortedError(RuntimeError)`、`LLMCallAbortController`（`Event` + 独立短锁，锁外 `getattr(client, "close", None)` 安全关闭以兼容无 `close()` 测试桩，`detach_client` 不无条件关闭）与 `_ACTIVE_LLM_ABORT: ContextVar[LLMCallAbortController | None]`；`_default_openai_transport` 在连接/IO 异常且已置位中断时立即转抛 `LLMCallAbortedError`，退避等待在 `abort_ctrl is not None` 时使用 `abort_ctrl.wait(delay)` 秒级唤醒（`abort_ctrl is None` 保持 `time.sleep(delay)`）；`chat_structured_with_repair` 透传 `LLMCallAbortedError` 且正常返回不补抛；
  - `AgentOrchestrator` 新增独立 `_llm_abort_lock` + `_active_llm_aborts`、公开 `abort_task_llm(task_id)` 与 `_run_abortable_llm_call`（包装 `create_plan` 与 `chat_structured_with_repair` 两条 `asyncio.to_thread` 路径）；`request_manual_takeover` 释放 `_runtime_lock` 后再调用 `abort_task_llm` 防工作线程死锁，规划与执行循环捕获 `LLMCallAbortedError` 后按 `_consume_manual_takeover` 转入 `WAITING_HUMAN_TAKEOVER`（否则继续上抛）；
  - `BackendTaskManager.cancel_task` 与 `shutdown` 先调用 `orchestrator.abort_task_llm(task_id)` 再取消后台任务；`start_task` `_runner`、`_run_clarify_body` 与 `_run_takeover_body` 捕获 `LLMCallAbortedError` 释放会话并按现行任务状态返回，不落 `FAILED` 审计或失败通知。
- **直播「模型分析中」计时、操作坐标高亮与长表单滚屏提示（`core/task_planner.py`, `frontend/src/`）**：
  - `AgentOrchestrator` 规划与决策前经 `on_event` 仅向 SSE 推送 `llm_thinking`（`stage="planning"|"deciding"`、`channel`、`step_no`，绝不写审计链）；`_emit_step_trace(..., snapshot=...)` 仅在动作 `SUCCESS` 且 `target_id` 位于当前 `snapshot` 视口内正面积（`width > 1` 且 `height > 1`）时于 SSE 载荷附加 `target_bbox`、`viewport_width`、`viewport_height`（`StepTraceRecord` 与审计 payload 保持不变）；`_build_step_messages` 补充长页面优先使用 `scroll_dy` `600～720` 提示（Schema 默认 `400` 保持兼容）。
  - 前端 `types/api.ts` 与 `api/sse.ts` 注册 `llm_thinking`、`formatters.ts` 增加 `llm_thinking: '模型分析中'`、`ExecutionTimeline.vue` 兜底过滤 `llm_thinking`；`stores/cockpit.ts` 维护 `aiThinking`（不入 `sseEvents`）与 `lastActionHighlight`（`1800ms` 自动清理并在挂起/终态/切任务/`resetWorkspace`/`session_released` 时清除定时器）；`LiveCanvasPanel.vue` 展示右上角非遮挡实时计时徽标（每秒刷新、卸载清理）与 `pointer-events: none` 按比例定位脉冲框（`axtree` 模式隐藏）。
- **验收状态（W28 已入库 `830882a`）**：SQLite `245 passed, 0 failed, 0 skipped`（32 文件，含 `tests/test_w28_llm_abort_5xx_thinking_and_live_feedback.py` 6 项及 W14 R1–R10 全绿）/ PG16 `39 passed, 0 failed, 0 skipped`（13 文件，保持 `24` 表与 W14 PG 封板零回归）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `28 files / 114 passed, 0 failed, 0 skipped`（含 `frontend/tests/w28_live_thinking_and_highlight.spec.ts` 2 项）、`vite build` 通过 / 禁用词扫描 `FILES_SCANNED=39 TOTAL_HITS=0` / `docker compose`（dev + prod）校验 `0` / `CORE_PRINTS=0 BOM=0 CRLF=0`。

## 57. W29 极限提速：思考预算封顶、端点降级缓存、免规划直达、全页表单 50 批量与 Prompt 瘦身（W29 v1.1）

> 本卡为 V1.0.0 封板后实机端到端执行提速升级；**不改变**六项冻结安全语义，**不新增表**（PG 严格保持 `24` 表），**不新增第三方依赖**。

- **配置扩展、思考预算封顶、`max_tokens` 护栏、端点降级缓存与容器 `INFO` 日志（`core/settings.py`, `core/llm_gateway.py`, `backend/app.py`, `.env.example`, `deploy/.env.docker*.example`, `docker-compose*.yml`）**：
  - `AppSettings` 新增向后兼容字段：`llm_thinking_budget=0`（`0..32768`）、`llm_param_fallback_cache=False`、`llm_structured_max_tokens=0`（`0..16384`）、`llm_skip_plan_direct=False`、`axtree_include_offscreen=False`、`axtree_max_nodes=260`（`20..500`）；两套 Compose 与三份 `.env` 模板对齐 `1 / 1 / 4096 / 1 / 1 / 260`，同时保持 W28 的 `180 / 2 / 0` 断言不变。
  - `LLMGateway.chat` 与 `chat_structured_with_repair` 新增可选关键字 `max_tokens: int | None = None`（经 `_ACTIVE_MAX_TOKENS_OVERRIDE` 注入，保持 4 参 `TransportCallable` 向后兼容）；`chat_structured_with_repair` 在 `llm_structured_max_tokens > 0` 且未显式覆盖时自动应用；`_default_openai_transport` 支持渐进 `400/422` 降级（先剥离 `thinking_budget` 再剥离 `enable_thinking`），并在启用缓存或 `llm_thinking_budget > 0` 时按 `(route.base_url, route.model_name)` 记忆降级结果。
  - `create_backend_app` 为 `core` / `backend` 保持 `propagate=True` 与 `INFO` 有效级别（绝不破坏 pytest `caplog`），仅当 logger 与 root 均无精确 `type(h) is logging.StreamHandler` 时幂等挂载标准 `StreamHandler`，并在默认装配 `ActionExecutor` 时同步注入 `AXTreeExtractor(include_offscreen=cfg.axtree_include_offscreen, max_nodes=cfg.axtree_max_nodes)`。
- **全页无障碍抽取、`position: fixed` 防漂移与离屏 L3 ROI（`core/perception_models.py`, `core/axtree_extractor.py`, `core/som_vision.py`, `core/action_executor.py`）**：
  - `AXNode` 末尾新增 `in_viewport: bool = True` 与 `group_label: str = ""`（`format_compact_line()` 格式不变）；`AXTreeExtractor` 新增 `__init__(include_offscreen=False, max_nodes=260)`、`extract(..., include_offscreen=None, max_nodes=None, skip_cdp_count=False)` 及兼容探测辅助 `extract_snapshot_compat`；
  - `_FRAME_EXTRACT_JS` 扩展 `buildCssSelector` 深度（`6 -> 14`）及 `[name]`/`[name][value]`/`[aria-label]` 兜底，增加 `isFixedPosition`（元素及祖先 `position: fixed` 不叠加 `scroll_y`）与 `findGroupLabel`（生成 `# 组: <group_label>` 分组行）；全页抽取限制横向在视口内且 `abs(shifted.y) <= 15000` 并按 `max_nodes` 优先保全视口内节点，视口外免疫误唤醒 `SEMANTIC_VACUUM`/`has_canvas`（验证码仍全页扫描），`SoMVisionRenderer` 仅绘 `in_viewport=True` 框。
  - `ActionExecutor.execute_action` / `resume_l3_approved` 支持 `include_offscreen`/`max_nodes`/`skip_cdp_count`（`light_settle` 固定等待 `0.08s -> 0.02s`）；L3 审批拦截目标若 `not node.in_viewport`，截图前只读执行 `scroll_into_view_if_needed()` 并刷新快照再截 ROI 证据图（绝不点击）。
- **免规划直达、澄清闭环、批量 50 扩容与 Prompt 瘦身（`core/planner_models.py`, `core/task_planner.py`）**：
  - `NextActionDecisionSchema.batch_actions` `max_length` 扩至 `50`，末尾新增 `clarification_questions: list[str] = Field(default_factory=list)`（仅 `decision == "ASK_HUMAN"` 允许非空）；
  - `AgentOrchestrator._plan_and_start_or_clarify` 在 `llm_skip_plan_direct=True`、`tier in ("fast", "balanced")`、无附件、无澄清回答且 `plan is None` 时跳过预览与 `create_plan` 并发出轻量 `plan_ready` 审计/SSE；`_run_execution_loop` 处理非空 `clarification_questions` 时写入 `AgentRunState.clarification_questions`、置 `plan=None`、补发 `clarification_required` 审计/SSE 并返回 `NEEDS_CLARIFICATION`（空列表保持 `ESCALATED_TO_HUMAN`）；`_build_step_messages` 剔除空上下文键、收敛 `recent_steps[-6:]`（`note <= 80` 字）、限制 `thought <= 35` 字，批内同页中间子动作透传 `skip_cdp_count=True`。
- **验收状态（W29 已入库 `cd64005`）**：SQLite `250 passed, 0 failed, 0 skipped`（33 文件，含 `tests/test_w29_turbo_thinking_budget_direct_and_fullpage_batch.py` 5 项及 W14 R1–R10 全绿）/ PG16 `39 passed, 0 failed, 0 skipped`（13 文件，保持 `24` 表与 W14 PG 封板零回归）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `28 files / 114 passed, 0 failed, 0 skipped`、`vite build` 通过 / 禁用词扫描 `FILES_SCANNED=39 TOTAL_HITS=0` / `docker compose`（dev + prod）校验 `0` / `CORE_PRINTS=0 BOM=0 CRLF=0`、`git diff --check` = `0`。

## 58. W29.1 实机闭环缺陷修复：防误 COMPLETE 漏提交、终态 SSE 竞态与切页重连（W29.1）

> 本卡为 V1.0.0 封板后实机闭环热修卡；**不改变**六项冻结安全语义，**不新增表**（PG 严格保持 `24` 表），**不新增第三方依赖**。

- **Schema 硬护栏与决策提示词约束（`core/planner_models.py`, `core/task_planner.py`）**：
  - `NextActionDecisionSchema._validate_act_payload` 新增约束：当 `decision == "COMPLETE"` 时，禁止同时携带 `action is not None` 或 `target_id is not None`（触发 `ValidationError` 并提示改用 `decision='ACT'` 触发 `chat_structured_with_repair` 自愈）；同步优化 `decision == "ACT"` 下 `action` 与 `batch_actions` 同时非空的修复指引（明确 `action=null, target_id=null` vs `batch_actions=[]`）。
  - `AgentOrchestrator._build_step_messages` 保留 `"clarification_questions": []` 与 `"600～720"` 等既有约束，并在规则 5–6 明确单步/批量二选一互斥及「仅全部操作实际执行完毕后才可置 `COMPLETE`」。
- **终态 SSE 与数据库终态投影时序一致（`backend/task_manager.py`）**：
  - `BackendTaskManager` 新增 `_deferred_terminal_sse_by_task`（受 `self._lock` 保护）、`_is_terminal_sse_event`、`_discard_deferred_terminal_sse` 与 `_pop_deferred_terminal_sse`；`_build_event_callback` 缓冲 `task_completed` / `circuit_broken` / `task_failed` 及 `status in _TERMINAL_TASK_STATUSES` 的 `task_status` 事件（非终态事件实时透传）。
  - `_finalize_orchestrator_state` 在写链与源轨迹落盘并释放会话、完成 `_update_task_and_sync_takeover` 数据库更新后，统一按序发布缓冲终态事件、补发 `task_failed` 与最终 `task_status`；挂起状态分支、`_release_task_session(..., cleanup_state=True)`、`_escalate_on_audit_failure` 与 `cancel_task` 均清理缓冲区防过期广播。
- **前端工作台切页续连与终态兜底核对（`frontend/src/stores/cockpit.ts`）**：
  - `cleanupStreams()` 递增清理序号与 `selectTaskSeq` 并取消终态兜底定时器，`ensureLiveWS()` 与 `selectTask()` 增加序号及当前实例一致性校验；
  - `loadInitialWorkspace()` 切回工作台后对已选中的 `activeTaskId` 按列表最新状态自动续连 SSE/WS（连接尚未就绪时）或切入终态历史加载；`onEvent` 收到终态事件断流后仅当首轮 `getTask` 仍未呈终态时按 `250ms / 500ms / 1000ms` 有界重试最多 3 次。
- **验收状态（W29.1 已入库 `6be4268`）**：SQLite `253 passed, 0 failed, 0 skipped`（34 文件，含 `tests/test_w29_1_complete_guard_sse_race_and_validation.py` 3 项及 W14 R1–R10、W28、W29 全绿）/ PG16 `39 passed, 0 failed, 0 skipped`（13 文件，保持 `24` 表与 W14 PG 封板零回归）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `29 files / 117 passed, 0 failed, 0 skipped`（含 `frontend/tests/w29_1_cockpit_switch_and_terminal_sync.spec.ts` 3 项）、`vite build` 通过 / 禁用词扫描 `FILES_SCANNED=39 TOTAL_HITS=0` / `docker compose`（dev + prod）校验 `0` / `CORE_PRINTS=0 BOM=0 CRLF=0`、`git diff --check` = `0`。

## 59. W29.2 实机展示与直达记账补丁：切页兜底、BYOK 工作台/时间线费用显示与纯 BYOK 标记修复（W29.2）

> 本卡为 V1.0.0 封板后实机展示与直达记账补丁卡；**不改变**六项冻结安全语义，**不新增表**（PG 严格保持 `24` 表），**不新增第三方依赖**。

- **工作台切页失效任务兜底（`frontend/src/stores/cockpit.ts`）**：
  - `loadInitialWorkspace()` 当原 `activeTaskId` 不在最新 `tasks` 列表中：列表非空时自动切换选中首条任务（不受遗留 `activeTask` 阻塞），列表为空时断流清内存指标并清空过期 `activeTaskId`/`activeTask`。
- **任务摘要、SSE 与审计透传租户自备估算费用（`backend/models.py`, `backend/task_manager.py`, `backend/app.py`, `core/task_planner.py`, `core/hybrid_replay.py`, `frontend/src/`）**：
  - `TaskSummaryResponse` 与前端 `TaskSummary` 尾部新增可选只读字段 `model_source`、`tenant_cost_rmb`、`tenant_cost_status`（维持 `total_cost_rmb` 为平台费用口径，无台账记录时返回 `None` 保向后兼容）；
  - `to_task_summary(row, *, cost_ledger=None)` 与 `BackendTaskManager._to_task_summary`、`/api/v1/tasks`（批量 `list_task_cost_ledgers_map` 零 N+1）及 `/api/v1/tasks/{task_id}` 关联 `TaskCostLedgerModel`；`core/task_planner.py`（3 处）、`core/hybrid_replay.py` 的 `task_completed` SSE 与 `AuditEventKind.TASK_COMPLETED` 载荷同步附带该三字段。
  - `LiveCanvasPanel.vue` 与 `ExecutionTimeline.vue` 对 `BYOK` / `MIXED`（及运行中实时 `step_trace` 聚合）优先展示「自备估算 ¥x.xxxx」或「自备未计量」，`CATALOG` 维持既有文案。
- **直达免规划纯 BYOK 误判 `MIXED` 修复（`core/task_planner.py`）**：
  - `_merge_llm_responses_into_state` 非 `planning_call` 路径的 `prior_llm_called` 改为仅按 `total_prompt_tokens + total_vision_tokens + total_completion_tokens > 0` 或 `any(t.execution_mode == "LLM" for t in state.trace)` 判定，消除 `LLM_SKIP_PLAN_DIRECT=1` 合成 `TaskPlanSchema` 导致的误判。
- **验收状态（W29.2 已入库 `b4e0d2e`）**：SQLite `255 passed, 0 failed, 0 skipped`（35 文件，含 `tests/test_w29_2_byok_cost_display_and_direct_ledger.py` 2 项与 W14 R1–R10 全绿）/ PG16 `39 passed, 0 failed, 0 skipped`（13 文件，保持 `24` 表与 W14 PG 封板零回归）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `30 files / 119 passed, 0 failed, 0 skipped`（含 `w29_1` 4 项与 `w29_2` 1 项）、`vite build` 通过 / 禁用词扫描 `FILES_SCANNED=39 TOTAL_HITS=0` / `docker compose`（dev + prod）校验 `0` / `CORE_PRINTS=0 BOM=0 CRLF=0`、`git diff --check` = `0`。

## 60. W29.4 通用内核稳健升级：L3 登录字段隔离、执行器自适应等待与防假停滞（W29.4）

> 本卡为 V1.0.0 封板后通用执行内核稳健升级；**不改变**六项冻结安全语义，**不新增表**（PG 严格保持 `24` 表），**不新增第三方依赖**。

- **配置与 Schema 扩展（`core/settings.py`, `core/planner_models.py`, `.env.example`, `deploy/.env.docker*.example`, `docker-compose*.yml`）**：
  - `AppSettings` 新增 `wait_poll_interval_sec: float = 1.5`（`0.05..10.0`）、`wait_adaptive_max_sec: float = 30.0`（`1.0..120.0`）、`wait_max_consecutive_without_stagnation: int = 6`（`1..30`），三份 `.env` 模板与两套 Compose 对齐透传 `1.5 / 30.0 / 6`；
  - `NextActionDecisionSchema` 新增 `wait_timeout_ms: int | None = Field(default=None, ge=500, le=120000)`，`_build_and_verify_browser_action` 将非空值透传至 `BrowserAction.wait_timeout_ms`。
- **精确 L3 登录字段隔离（`core/task_planner.py`）**：
  - 规划提示词明令禁止将登录账号、密码、验证码或 `{{vault.*}}` 认证字段写入 `expected_fields`；
  - `AgentOrchestrator._filter_business_expected_fields(expected_fields, *, plan, snapshot)` 仅在 `BUSINESS` 阶段 L3 装配对账字段时生效：永久保留所有 `kind == "decimal"` 字段；仅当 `kind != "decimal"` 且满足（仅被 `AUTH` 步骤引用 / `expected_value` 含 `{{vault.` / 属收窄认证白名单不含 `account`/`login` 且当前业务页 DOM 不存在）时才剔除，保障真实业务页 `account` 字段与金额红线零降级。
- **执行器统一自适应异步等待与防假停滞（`core/action_executor.py`, `core/axtree_extractor.py`, `core/task_planner.py`）**：
  - `ActionExecutor.execute_action` 新增默认关闭的可选参数 `adaptive_wait: bool = False`、`adaptive_max_wait_sec: float | None = None`、`adaptive_poll_interval_sec: float = 1.5`、`consecutive_waits: int = 0`、`wait_timeout_explicit: bool | None = None`、`should_interrupt: Callable[[], bool] | None = None`（默认保持 W05 单次 `networkidle` 兼容，`click`/`fill`/`batch_actions` 快路径不进入等待分支）；`_perform_wait_network_idle_adaptive` 按退避窗口与 `WAIT_ADAPTIVE_MAX_SEC`、`wait_timeout_ms` 联合封顶且确保 `eff_poll_sec <= round_cap_sec`，每周期优先检查 `should_interrupt()` 与 `session.is_alive()` 并监听 `(url, dom_hash, _compute_page_text_digest(snapshot))` 变化秒醒；
  - `evaluate_vlm_triggers` 新增 `waiting_mode: bool = False` 跳过 `STAGNATION_HEAL`；`AgentOrchestrator` 在连续等待 `<= wait_max_consecutive_without_stagnation` 轮内不重复压入相同 `dom_hash` 并传 `waiting_mode=True`，超阈值后恢复停滞告警，非等待动作或等待期间文本进展清零连续计数；规划与执行提示词补充 3 条通用约束（新附件优先新建、多附件按控件语义匹配、后台进度未满禁提前 `COMPLETE`）。
- **验收状态（W29.4 已入库 `467655a`）**：SQLite `260 passed, 0 failed, 0 skipped`（36 文件，含 `tests/test_w29_4_adaptive_wait_and_l3_auth_filter.py` 5 项及 W14 R1–R10、W05、W17、W27、W28、W29、W29.1、W29.2 全绿）/ PG16 `39 passed, 0 failed, 0 skipped`（13 文件，保持 `24` 表与 W14 PG 封板零回归）/ `docker compose`（dev + prod）校验 `0` / `CORE_PRINTS=0 BOM=0 CRLF=0`、`git diff --check` = `0`。

## 61. W29.5 全站功能缺陷收口：批量异步重放、401 路由收口与通知聚焦契约（W29.5）

> 本卡为 V1.0.0 封板后全站交互与并发收口升级；**不改变**六项冻结安全语义，**不新增表**（PG 严格保持 `24` 表），**不新增第三方依赖**。

- **批量重放异步化、统一并发预算、锁内重读与过期隔离（`backend/app.py`, `backend/batch_manager.py`, `backend/state_store.py`）**：
  - `POST /api/v1/batches/{batch_id}/items/{row_index}/replay` 新增向后兼容查询参数 `wait_for_completion: bool = Query(default=True)` 透传至 `BatchManager.replay_item(..., wait_for_completion: bool = True)`（后端直调及历史测试默认同步不变；前端固定附带 `?wait_for_completion=false` 立即返回 `RUNNING` 状态项由既有详情 2s 轮询接管）；
  - `BatchManager` 新增 `_replaying_item_ids`（`stop()` 清理）；`replay_item` 先清理已完结 worker，再在 `async with self._worker_lock:` 内重新读取最新 `job` 与 `item` 校验取消标记、行状态（仅 `SUSPENDED/L3_PARKED` 非 `PENDING_FRESH_L3_APPROVAL` 或可重试 `FAILED`）、防重集合、`max_cost_rmb` 预算及 `len(self._active_workers) >= self.effective_concurrency()` 席位（满员统一抛 `409 BATCH_CONCURRENCY_FULL`），将同步与异步执行统一包装为受 `start_gate` 控制的 `_replay_worker` Task 登记进 `_active_workers`；`_append_batch_audit` 移至 `_worker_lock` 锁外执行并在失败时释放防重/席位且回滚行状态后放开 `start_gate`；
  - `BackendStateStore.expire_parked_batch_items` 过滤条件补充 `BatchItemModel.error_code != "PENDING_FRESH_L3_APPROVAL"`，确保鲜活待签审批行不被停靠 TTL 过期清理误伤。
- **前端路由 401 收口、工作台聚焦、防误导与管理联动（`frontend/src/`）**：
  - `stores/auth.ts` 导出无 Pinia 依赖的 `registerUnauthorizedHandler` 并在 `clearSession()` 调用；`router/index.ts` 注册 `401 -> /login` 回调与 `/:pathMatch(.*)*` 兜底重定向；
  - `stores/cockpit.ts` 新增 `pendingNotificationFocus`、`focusFromNotification`、`consumePendingNotificationFocus` 与 `workspaceLoadEpoch`（区分页面离开/切账号 `cleanupStreams()` 与任务内部切换 `resetStreamsForTaskSwitch()`，确保 `loadInitialWorkspace()` 内执行 `selectTask` 后仍正常消费 `pendingNotificationFocus`）；
  - `frontend/src/api/batch_and_models.ts` `replayBatchItem(batchId, rowIndex)` 维持两参签名并固定请求 `?wait_for_completion=false`，`isExportableAuditTaskId` 补充排除 `owner-violation:` 与 `sec_allowlist_` 前缀；
  - 同步收口 `TopNavShell.vue`（空值恢复租户默认主题）、`NotificationDrawer.vue`（同页直接聚焦、跨页延迟聚焦与普通用户防误跳）、`TrafficLogPanel.vue`（数值状态码安全格式化）、`AllowlistManagementPanel.vue`（主/跳转域名统一受控端口校验且允许空端口）、`TaskSubmitPanel.vue`（仅渲染 0 或 1 个互斥 `cancel-task-btn`）、`L3ApprovalPanel.vue`（切单与提交清空意见框）、`DistillView.vue`、`CostView.vue`、`BatchView.vue`、`ModelConfigView.vue` 与 `AdminUsersView.vue`（独立维护未过滤 `totalActiveAdminCount`）。
- **验收状态（W29.5 已入库 `2e3748c`）**：SQLite `269 passed, 0 failed, 0 skipped`（38 文件，含 `tests/test_w29_5_batch_async_replay_and_parked_expiry.py` 4 项及 W14 R1–R10 全绿）/ PG16 `39 passed, 0 failed, 0 skipped`（13 文件，保持 `24` 表）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `32 files / 131 passed, 0 failed, 0 skipped`（含 `frontend/tests/w29_5_full_audit_bugfixes.spec.ts` 7 项及同步 `w29_3`）、`vite build` 通过 / 禁用词扫描 `FILES_TOTAL=39 HITS=0` / `docker compose`（dev + prod）校验 `0` / `CORE_PRINTS=0 BOM=0 CRLF=0`、`git diff --check` = `0`。

## 62. W29.7 L3 放行异步化、SPA 防二次误提交与成本已计量小计（W29.7）

> 本卡为 V1.0.0 封板后实机闭环修复与看板口径补全升级；**不改变**六项冻结安全语义，**不新增表**（PG 严格保持 `24` 表），**不新增第三方依赖**。

- **L3 放行 SPA 稳定等待、停滞历史清零与签发前新鲜快照预检（`core/action_executor.py`, `core/task_planner.py`, `core/hybrid_replay.py`）**：
  - `ActionExecutor.resume_l3_approved` 点击后先经 `_settle_after_l3_click`（尝试 `networkidle` 2000ms，存在 `wait_for_load_state` 时在 `0.3s / 1.5s` 短轮询窗口内以相同 `include_offscreen`/`max_nodes` 监听 `(url, dom_hash, _compute_page_text_digest)` 变化即醒，且每次抽快照前必须先执行 `allowlist_guard.assert_allowed(...)` 拦截延迟跨域跳转，严禁抽取未授权页 DOM）；
  - `ActionExecutor.execute_action` 新增默认关闭参数 `verify_fresh_before_l3: bool = False`，由 `_execute_action_compat` 与 `_run_execution_loop` 两处调用点（含 `batch_actions` 子动作及基于 `fresh_l3_snap` / `base_l3_action` 补充 `expected_fields` 重跑，且重跑命中 `WAITING_HUMAN_TAKEOVER` 优先挂起接管）透传 `verify_fresh_before_l3=True`；命中 `gate_dec.requires_approval` 且具浏览器能力时，在 `issue_challenge` 前先守域名白名单再抽实时 `fresh_snap`：URL 变化、目标消失/语义变更、`target_id` 非空但 `node is None`、或 `target_id is None` 且页面已变或 `selector_hint` 无法唯一解析时，直接跳过 `issue_challenge` 返回 `FAILED`（`L3_SNAPSHOT_STALE`）供上层同步停滞历史后直接重感知（不记业务自愈、不发 `l3_approval_required`）；抽快照异常返回带 `L3_SNAPSHOT_STALE:` 前缀的失败供轻量重感知；同 URL 且目标语义稳定（含 `target_id is None` 在未变页面经 `selector_hint` 唯一解析，以及离屏目标 `scroll_into_view_if_needed` 刷新后编号平移）时，刷新 `roi_snapshot` / `target_element_id` / `pending_action.target_id` / `reconciliation` 并签发最新挑战；
  - `AgentOrchestrator` 与 `HybridReplayRunner` 均保留 `resume_after_l3_decision` 原签名并配对拆分 `execute_l3_decision_phase` / `continue_after_l3_phase`，在 `APPROVE` 需继续执行时清零 `recent_dom_hashes=()` 与 `recent_urls=()`，回放路径保持 `SCRIPT_INTEGRITY_TAMPERED` / `SCRIPT_NOT_PUBLISHED` 硬拦截与 `_maybe_record_vnext_proposal` 提案沉淀。
- **`decide_approval` 异步化、四重取消防竞态与前端三参兼容（`backend/app.py`, `backend/task_manager.py`, `frontend/src/api/{client,batch_and_models}.ts`, `frontend/src/stores/cockpit.ts`）**：
  - `POST /api/v1/approvals/{approval_id}/decision` 与 `BackendTaskManager.decide_approval` 新增向后兼容 `wait_for_completion: bool = True`（前端 `ApiClient.decideApproval` / `decideApprovalForBatch` 保持 3 参默认调用并发 `?wait_for_completion=false`）；
  - `BackendTaskManager` 新增 `_cancel_requested_tasks` 集合，对 Phase A 前（阻断不可逆点击、作废待审单返 `409 TASK_CANCELLED`）、Phase A 后启动 Phase B 前、后台 Phase B 入口前与终态/同步或异步异常写库前四重防竞态复核（同步 `wait_for_completion=True` Phase B 异常命中取消抛 `409 TASK_CANCELLED`），确保绝不把 `CANCELLED` 覆盖为 `FAILED`；`_build_audit_callback` 对 0-Token / `"0.0000"` 的 `step_trace` 保持 `model_source=""`；`cockpit.submitApprovalDecision` 对 `RUNNING` 清右侧确认单并保 WS 在线、`cockpit` 与 `BatchView.handleDecideLiveApproval` 对 `409 TASK_CANCELLED` 自动关闭弹窗并刷新状态。
- **成本看板已计量 BYOK 小计扩展与页面收口（`backend/{models,analytics}.py`, `frontend/src/{types/api.ts,api/analytics.ts,views/{CostView,BatchView}.vue,components/TaskSubmitPanel.vue}`）**：
  - `AnalyticsSummaryResponse` 与 `CostSeriesPointResponse` 保持 W12.5 三态逻辑不变，尾部新增只读可选字段 `tenant_cost_measured_rmb: str | None = None` 与 `tenant_cost_measured_count: int = 0`（仅统计 `has_byok_usage and MEASURED`，同步更新 3 份 exact-shape 测试）；
  - `frontend/src/api/analytics.ts` 新增 `formatTenantCostDisplay`（保留 `formatTenantCostCell` 不变），`CostView.vue` 按总览 KPI 主值（`¥x.xxxx` + 「已计量 N」徽标）/明细表（`¥x.xxxx（部分）`）/趋势柱状图（`¥x.xxxx` 且自动切「自备估算」）三口径统一收口；`TaskSubmitPanel.vue` `.task-queue` 改为动态视口高度，`BatchView.vue` 文案改为「目标起始网址（可选）」。
- **验收状态（W29.7 已入库 `10a5bf3` + 复核补丁 `9ddd276`）**：SQLite `284 passed, 0 failed, 0 skipped`（39 文件，含 `tests/test_w29_7_l3_async_spa_settle_and_measured_cost.py` 15 项与 W14 R1–R10 全绿）/ PG16 `39 passed, 0 failed, 0 skipped`（13 文件，实建四 Schema 保持 `24` 表）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `34 files / 140 passed, 0 failed, 0 skipped`、`vite build` 通过 / 禁用词扫描 `W18_FILES_TOTAL=39 W18_HITS=0` / `docker compose`（dev + prod）校验 `0` / `CORE_PRINTS=0 BOM=0 CRLF=0`、`git diff --check` = `0`。

## 63. W29.8 跨系统金额反读增强、成功提示纠偏、实时指标与登录页收敛（W29.8）

> 本卡为 V1.0.0 封板后真实多页面业务系统实机闭环修复与交互体验收敛；**不改变**六项冻结安全语义，**不新增表**（PG 严格保持 `24` 表），**不新增第三方依赖**。

- **跨系统字段反读增强与运行时回绑（`core/decimal_reconciler.py`, `core/task_planner.py`）**：
  - `core/decimal_reconciler.py` 新增 `normalize_field_label(raw)`；`_READ_FIELD_JS` 保留 `extractElementValue` 函数名与既有 1)~4) 定位顺序，在 `normTarget` 非空时依次补充 `<label>` 规范化、可见控件 `aria-label`/`placeholder` 唯一匹配（`=== 1`）与非 `<label>` 短标题（`span, div, p, th, dt, label`，`<= 40` 字、无嵌套表单控件且跳过外层纯同文包装）精确优先 + 长度 `>= 2` 唯一子串匹配（优先语义表单容器，否则向父级最多攀爬 3 层并在 `form/fieldset/table/body` 或多于 1 个未隐藏控件时立即停止），允许读取单个 `readonly`/`disabled` 算术回填控件（密码框仍严格返回 `blocked_secret`）；
  - `DecimalReconciler.read_field_value` 在全 frame 未找到且传有 `snapshot`、`expectation.element_id is None` 时，按规范化 `name`/`placeholder` 唯一匹配 `snapshot.nodes`（`textbox/spinbutton/combobox/searchbox`）后再次经 `_resolve_frames_with_offsets` 调用 `frame.evaluate(_READ_FIELD_JS, ...)` 反读实时 DOM（绝不直接信任旧快照值；仅当页面不支持 `evaluate` 的纯离线桩才回退 `node.value`）；
  - `core/task_planner.py` 在 `_run_execution_loop` 中 `fill`/`select_option`（单步与 `batch_actions` 子动作）成功后，若目标节点非密码控件且通过 `target_field_key` / `testid` / 规范化标题唯一匹配 `state.expected_fields` 中未被占用的条目（不改 `expected_value`/`kind`、防同 `element_id` 冲突占绑），立即回绑 `element_id` 与 `selector` 更新 `state`；同步在 `create_plan` 与 `_build_step_messages` 规则 7 补充通用多附件隔离与禁事后跨控件补传约束。
- **成功提示纠偏与硬告警物理锁定（`core/action_executor.py`）**：
  - `_EXTRACT_PAGE_FEEDBACK_JS` 保持既有 4 键格式并附带可选 `hard_alerts`（`#portal-error`/`#login-error`/`.error-message` 永不降级），`[role="alert"]` 仅当 `String(el.getAttribute('class') || '')` 与 `data-type`/`data-status` 明确命中 `success|emerald|green`、不含负面样式且正文零负面词时归入 `notices`（移除宽泛 `info` 放行）；`_collect_feedback` 调用保守 `_split_positive_alerts(alerts, notices, *, hard_alerts=())` 二次归类（仅非 `hard_alerts` 且命中显式正向模式且零负面词时移入 `notices`）。
- **实时指标聚合与登录页空间收敛（`frontend/src/components/LiveCanvasPanel.vue`, `frontend/src/views/LoginView.vue`）**：
  - `LiveCanvasPanel.vue` 新增 `liveStepsUsed`、`liveVisionCallsUsed`、`liveTotalTokens`（非终态对 `cockpit.sseEvents` 的 `step_trace` 做 `task_id` 过滤、正 `event_id` 去重与 `Number.isFinite` 防 `NaN` 聚合并与 `activeTask` 取 `Math.max`，终态直接展示 `activeTask` 权威值），保留 `live-task-tokens`/`live-task-cost` 并补充 `live-task-steps`/`live-task-vision`；
  - `LoginView.vue` 使用 `v-if="showTenantField"` 默认折叠租户输入框（默认 `tenant_a`），`toggle-tenant-field-btn` 置于登录按钮下方、快捷登录区上方，展开渲染 `login-tenant-input`（标签「企业空间标识」、`title="tenant_id"`、`@blur="handleTenantChange"`），收起/失焦/提交空值自动复位 `'tenant_a'`，纯变量样式零亮色硬编码且全站禁用词零命中。
- **验收状态（W29.8 已入库 `bf83b72`）**：SQLite `289 passed, 0 failed, 0 skipped`（40 文件，含 `tests/test_w29_8_reconciler_toast_and_attachment_prompt.py` 5 项与 W14 R1–R10 全绿）/ PG16 `39 passed, 0 failed, 0 skipped`（13 文件，实建四 Schema 保持 `24` 表）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `35 files / 142 passed, 0 failed, 0 skipped`、`vite build` 通过 / 禁用词扫描 `W18_FILES_TOTAL=39 W18_HITS=0` / `docker compose`（dev + prod）校验 `0` / `CORE_PRINTS=0 BOM=0 CRLF=0 NO_NL=0`、`git diff --check` = `0`。

## 64. W29.9 L3 伪字段放行修复、秒级接管中断、分层思考与虚拟鼠标画布（W29.9）

> 本卡为 V1.0.0 封板后实机缺陷修复、响应速度与类 Antigravity 交互体验升级；**不改变**六项冻结安全语义，**不新增表**（PG 严格保持 `24` 表），**不新增第三方依赖**。

- **L3 非金额伪字段放行与规则松绑（`core/task_planner.py`）**：
  - `AgentOrchestrator._run_execution_loop` 在签发 L3 人工确认包前，当 `l3_pkt is not None and not l3_pkt.reconciliation.all_matched and not should_heal_decimal` 时，仅剥离「`kind != "decimal"` 且当前 DOM 未命中（`actual_value` 为空且未匹配）」的描述性/结果页伪字段后，经 `_execute_action_compat(..., verify_fresh_before_l3=True)` 重签干净 `l3_packet`（任何 `decimal` 字段或已命中 DOM 的字段绝不剥离，不触发 `should_heal_decimal=True` 路径旁路）；同步收紧 `create_plan` 提示词禁止写入描述性/结果页伪字段，并在 `_build_step_messages` 规则 8 弹性松绑为按后置结果依赖或已有已完成结果决定是否 `wait_network_idle`（保留 `"进度未达 100%"` 与零特定系统硬编码）；
  - `COMPLETE` 终态向 `receipt_summary` 确定性注入经 `scrub_step_text` + `_mask_secrets_and_pii` 脱敏后的 `verified_url`（最多 `500` 字）与 `verified_title`（最多 `200` 字），绝不覆盖已有 `receipt_no` 或 `summary`。
- **秒级异步接管中断与分层思考预算（`core/settings.py`, `core/llm_gateway.py`, `core/task_planner.py`）**：
  - `AppSettings` 新增可选向后兼容字段 `llm_plan_thinking_budget: int = Field(default=0, ge=0, le=32768)`（`LLM_PLAN_THINKING_BUDGET`）与 `llm_heal_thinking_budget: int = Field(default=0, ge=0, le=32768)`（`LLM_HEAL_THINKING_BUDGET`）；`core/llm_gateway.py` 新增 `ContextVar` `_ACTIVE_THINKING_BUDGET_OVERRIDE`，由 `TaskPlanner.create_plan` 与 `_run_execution_loop`（`pending_heal is not None`）经 `_scoped_thinking_budget` 按需覆盖；
  - `LLMCallAbortController` 新增 `register_async_waiter(loop, event)` / `unregister_async_waiter(event)`，并增强 `_safe_close_client` 探查强关 `httpx`/`httpcore` 底层连接池 `_network_stream._sock`（`shutdown(SHUT_RDWR)` + `close()`）；`_default_openai_transport` 针对真实 `openai` SDK 模块装配 `httpx.Timeout(..., connect=min(15.0, timeout), read=timeout)`（保持测试桩兼容）；`_run_abortable_llm_call` 改为 `asyncio.wait(..., FIRST_COMPLETED)` 竞态等待线程与异步中断事件（为纯内存同步返回桩保留 `20ms` 收尾窗口以兼容 W27 计步语义），对滞后阻塞线程挂静默异常回调并秒级抛出 `LLMCallAbortedError`。
- **二维码免附件开关、虚拟鼠标光晕与终态末帧回显（`frontend/src/{components/TaskSubmitPanel.vue,components/LiveCanvasPanel.vue,stores/cockpit.ts}`）**：
  - `TaskSubmitPanel.vue` 识别二维码 URL 后默认将该图片从 `selectedFiles` 移出至 `cockpit.taskSubmitQrFile`，保留含原文件名的 `qr-autofill-banner`，新增 `[data-testid="qr-toggle-attachment-btn"]` 支持一键重挂与移出；
  - `stores/cockpit.ts` 新增 `VirtualCursorState`（`virtualCursor`、`formatCursorActionLabel`）与终态审计末帧状态（`tailFrameUrl`、`tailFrameNotice`、`revokeTailFrameUrl`，通过既有 `/api/v1/audit/tasks/{task_id}/frames/{frame_id}` 拉取最后一个 `frame_id` 并在切任务/新直播帧/异步竞态过期/组件卸载时严格 `URL.revokeObjectURL`，404 或无帧平滑回落文字提示）；
  - `LiveCanvasPanel.vue` 保留 `live-thinking-badge` 与 `live-action-highlight` 完全兼容 W28，叠加平滑移动 `[data-testid="live-virtual-cursor"]`（含点击波纹）与 `[data-testid="live-cursor-bubble"]`、执行中 `.stage-running` 呼吸边框、`RECEIPT_KEY_LABELS` 补齐 `verified_url`（「核验网址」）与 `verified_title`（「页面标题」），以及 `[data-testid="tail-frame-notice"]` 展示；全站零 W18 禁用词。
- **验收状态（W29.9 已入库 `5e69dec`）**：SQLite `292 passed, 0 failed, 0 skipped`（41 文件，含 `tests/test_w29_9_l3_pseudofield_instant_abort_and_evidence.py` 3 项与 W14 R1–R10 全绿）/ PG16 `39 passed, 0 failed, 0 skipped`（13 文件，实建四 Schema 保持 `24` 表）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `36 files / 145 passed, 0 failed, 0 skipped`、`vite build` 通过 / 禁用词扫描 `W18_FILES_TOTAL=39 W18_HITS=0` / `docker compose`（dev + prod）校验 `0` / `CORE_PRINTS=0 BOM=0 CRLF=0 NO_NL=0`、`git diff --check` = `0`。

## 65. W30 多标签页并行子代理编排、DAG 拆分并发执行与多页签画布（W30）

> 本卡为 V1.x 多标签页并行子代理架构进阶卡；**不改变**六项冻结安全语义，**不新增表**（仅对 `backend.backend_tasks` 幂等补 4 列，PG 严格保持 `24` 表），**不新增第三方依赖**；同步顺手修复 W29.9 金额提示边界。

- **数据层幂等补列、查询口径与响应模型（`backend/state_store.py`, `backend/models.py`, `scripts/migrate_sqlite_to_pg.py`）**：
  - `BackendTaskModel`（`backend.backend_tasks`）新增 4 个向后兼容列并在 `_ensure_w19_columns()` 与 `scripts/migrate_sqlite_to_pg.py` 同步幂等 `ALTER TABLE`、索引及列迁移默认值回填：`orchestration_mode`（`String(24)`, 默认 `"SINGLE"`）、`parent_task_id`（`String(64)`, 索引, 可空）、`subtask_key`（`String(64)`, 可空）、`depends_on_json`（`Text`, 默认 `"[]"`）；
  - `BackendStateStore.list_tasks(..., include_children: bool = True)` 保持默认含子任务以保护成本/审计统计口径，另增 `list_subtasks_for_parent(parent_task_id, *, tenant_id)`（fail-closed 跨租户校验）；`create_task` / `update_task` 支持上述 4 字段与 `receipt_summary: Mapping[str, Any] | None`；`reconcile_task_projection_from_chain` 保护 `PARENT_DAG` 既有 `orchestration_mode` 与终态不被覆盖；
  - `TaskSummaryResponse` 新增向后兼容可选字段 `orchestration_mode`（`SINGLE | PARENT_DAG | CHILD_SUBTASK`）、`parent_task_id`、`subtask_key`、`depends_on: list[str]`，并将 `receipt_summary` 放宽为 `dict[str, Any]`；新增 `ParentOrchestrationDetailResponse`（`parent`、`subtasks` 与 5 项状态计数）。
- **DAG 拆分、拓扑校验与 W29.9 边界修复（`core/settings.py`, `core/planner_models.py`, `core/task_planner.py`）**：
  - `AppSettings` 新增 `max_parallel_subtasks: int = Field(default=3, ge=1, le=6)`（环境变量 `MAX_PARALLEL_SUBTASKS`，不改动 `.env*` / `docker-compose*.yml`）；
  - `core/planner_models.py` 新增 `SubtaskSpecSchema` 与 `ParallelTaskGraphSchema`（`extra="forbid"`）；
  - `core/task_planner.py` 新增 `SubtaskDagValidationError`、`validate_subtask_dag`（Kahn 拓扑排环、自环/未知依赖/重复键/附件索引越界与节点上限校验）、`TaskPlanner.decompose_parallel_dag`（经 `chat_structured_with_repair` + `_scoped_thinking_budget`）、`AgentOrchestrator.copy_task_inputs` 与 `merge_extra_llm_responses`；同步修复 W29.9 边界（直接调用 `self._infer_amount_hint(effective_l3_fields, state.attachments)`，避免剥离非金额伪字段后误清空附件金额提示）。
- **并行 DAG 调度器、路由与双护栏（`backend/dag_scheduler.py`, `backend/task_manager.py`, `backend/app.py`, `backend/analytics.py`）**：
  - 新建 `ParallelDagScheduler` 与 `resolve_effective_parallel_cap`（`min(settings.max_parallel_subtasks, max(1, browser_pool.max_sessions))`），信号量许可贯穿子任务完整生命周期直至终局释放（L3/接管/澄清挂起不提前释放）；每个子任务独立借用隔离 `BrowserContext`、继承 `credential_id` 独立盲填登录、继承内存 `task_inputs`、只读切片访问父附件（受 `upload_root` 保护不被单子任务误删）；下游前置回执经 `sanitize_text` + `replace_task_inputs_in_text` 脱敏注入；复用 `BackendTaskStatus` 12 态，支持部分失败下游级联 `CANCELLED` + 父任务 `FAILED`（携带 `completed_subtasks` / `failed_subtasks`）、`TERMINATED_SECURITY` 立即 fail-closed 级联中止与 `AuditPersistenceError` 阻断；
  - **护栏 A & 锁序防死锁**：将 `_notify_dag_subtask_terminal` 统一接入 `BackendTaskManager._notify_batch_terminal` 终局枢纽（补齐 `_relocalize_and_reissue_l3` 锁校验违规路径，覆盖全部 26 处终局路径）；严禁持父 `get_task_lock` 时嵌套获取子锁（父取消先标取消并在无父锁态级联取消子任务与停调度器，双扫描后再拿父锁收口）；
  - **护栏 B**：`PARENT_DAG` 外壳不持浏览器会话，`request_takeover` 对其直接返回 `409 INVALID_TASK_STATE`；
  - `POST /api/v1/tasks` 新增 Multipart 字段 `execution_strategy: str = Form(default="single")`（仅允 `single | parallel_auto`，非法 `422`，有 `script_id` 强制 `single`；`wait_for_initial_pause=False` 秒回 `201 QUEUED` 后在 `_runner` 内先 `bind_task_runtime` 再经 `_run_abortable_llm_call` 异步原位升级 `PARENT_DAG` 或降级 `SINGLE`；`wait_for_initial_pause=True` 升级 `PARENT_DAG` 后待首轮派发落盘即返父摘要）；`GET /api/v1/tasks` 新增 `include_children: bool = Query(default=False)`；新增 `GET /api/v1/tasks/{task_id}/subtasks`（租户与归属隔离，返 `ParentOrchestrationDetailResponse`）；
  - `backend/analytics.py` `_filter_tenant_tasks_in_window` 显式跳过 `orchestration_mode == "PARENT_DAG"`，杜绝成本/Token 双算。
- **前端轻侵入多页签画布（`frontend/src/`）**：
  - 保留单 `activeTaskId` 主链路，新增 `activeDagParentId` / `dagSubtasks` / `dagDetail`；`PARENT_DAG` 仅连 SSE 不开 WS、隐藏手动接管按钮、渲染 `subtask-tab-bar` 与 `dag-overview-card`（含 `subtask-jump-btn-{task_id}` 与结构化 `receipt_summary` 安全渲染）；切页签复用 `selectTask(subtaskId)` 并联动待审确认单，`loadInitialWorkspace` 保留当前在看子任务；`TaskSubmitPanel` 新增 `parallel-auto-checkbox`；SSE 与时间线完整注册 `subtask_updated`；全站保持 `w18` 禁用词 0 命中。
- **验收状态（W30 已入库 `5403422`）**：SQLite `301 passed, 0 failed, 0 skipped`（42 文件，335.94s，含 `tests/test_w30_parallel_dag_orchestration.py` 9 项与 W14 R1–R10 全绿）/ PG16 `41 passed, 0 failed, 0 skipped`（14 文件，64.59s，实建四 Schema 保持 `24` 表，含 `tests_pg/test_w30_pg_parallel_dag_and_migration.py` 2 项）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `37 files / 147 passed, 0 failed, 0 skipped`（含 `frontend/tests/w30_parallel_subtask_tabs.spec.ts` 2 项）、`vite build` 通过 / 禁用词扫描 `W18_FILES_TOTAL=39 W18_HITS=0` / `docker compose`（dev + prod）校验 `0` / `CORE_PRINTS=0 BOM=0 CRLF=0 NO_NL=0`、`git diff --check` = `0`。

## 66. W31 初始密码与快捷登录开关解耦及单套离线部署包对齐（W31）

> 本卡为运维体验与部署对齐补丁卡；**不改变**六项冻结安全语义，**不新增或修改表结构**（PG 严格保持 `24` 表），**不新增第三方依赖**。

- **配置与种子脚本（`core/settings.py`, `scripts/seed_dev_accounts.py`）**：
  - `AppSettings` 新增 `admin_initial_password: SecretStr`（`ADMIN_INITIAL_PASSWORD`），`demo_login_enabled` 兼容读取 `DEMO_LOGIN_ENABLED`（优先）与 `SHOW_DEMO_LOGIN`，`demo_login_password` 兼容回落 `ADMIN_INITIAL_PASSWORD`；代码默认仍为 `demo_login_enabled=False`（fail-closed）；
  - 移除 `_validate_demo_login` 中 `MODEL_ENV=prod` 抛 `ValueError` 的强绑定，保留 `tenant_id` 非空与密码 `>= 8` 位校验；
  - `scripts/seed_dev_accounts.py` 优先读取 `ADMIN_INITIAL_PASSWORD`（兼容 `DEMO_LOGIN_PASSWORD`），无需开启 `SHOW_DEMO_LOGIN=1` 或临时覆写 `MODEL_ENV=demo`，输出零明文密码。
- **生产编排、模板与 `./install.sh` 对齐（`docker-compose.prod.yml`, `deploy/.env.docker.example`, `install.sh`）**：
  - `docker-compose.prod.yml` 透传 `ADMIN_INITIAL_PASSWORD`、`SHOW_DEMO_LOGIN`、`DEMO_LOGIN_ENABLED`、`DEMO_LOGIN_TENANT_ID`、`DEMO_LOGIN_PASSWORD`；`deploy/.env.docker.example` 默认写入 `ADMIN_INITIAL_PASSWORD=`、`SHOW_DEMO_LOGIN=1`、`DEMO_LOGIN_TENANT_ID=tenant_a`；
  - `install.sh` 去掉全部 `sudo` 提示（Debian 12 `root` 下直接 `./install.sh`），新增 `--prod`（置 `SHOW_DEMO_LOGIN=0`）与 `--reset-password`（向种子脚本传 `--reset`），显式传 `--port` 时同步更新已有 `.env`，打印真实 `$SERVER_IP` 并修正改密提示；同步更新外部验收材料手册、两份 `.docx` 及重打 `weboperon-agent-deploy-1.0.0.tar.gz`（含新 `weboperon-app:1.0.0` 镜像），移出敏感 `env备份.txt`。
- **验收状态（W31 已入库 `fd4102c`）**：SQLite `301 passed, 0 failed, 0 skipped`（42 文件，354.15s，含 `tests/test_w13_3_demo_login.py` 与 W14 R1–R10 全绿）/ PG16 `41 passed, 0 failed, 0 skipped`（14 文件，71.49s，保持 `24` 表）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `37 files / 147 passed`、`vite build` 通过（2.88s）/ 双 Compose 校验 `0` / `weboperon-app:1.0.0` 镜像重建 + `bash -n` + 离线包 `15` 文件校验通过 / `CORE_PRINTS=0 BOM=0 CRLF=0 NO_NL=0`、`git diff --check` = `0`。

## 67. W32 百万 Token 计价口径升级与 models.yaml 锚点精简（W32）

> 本卡为跨项目计价口径统一（对齐 Contract-Review-Agent 与 BidGuard-Agent E55 的「元 / 百万 Tokens」口径）与配置精简卡；**不改变**六项冻结安全语义，**不新增表**（仅对 `backend.tenant_model_configs` 与 `backend.user_model_configs` 各自幂等补 2 列，PG 严格保持 `24` 表），**不新增第三方依赖**；保留 `*_per_1k` 兼容字段确保既有 301 个 SQLite 单测与 41 个 PG16 单测零破坏。

- **配置与网关（`config/models.yaml`, `core/llm_gateway.py`）**：
  - `config/models.yaml` 顶层新增 `pricing_unit: "per_1m_tokens"` 与 `x-models:` YAML 锚点区（`&prod_deepseek_v41_flash` / `&prod_glm53_flash` / `&demo_deepseek_v41_flash` / `&demo_deepseek_v41_flash_offpeak` / `&demo_glm53_flash`），各通道通过 `<<:` 仅覆盖 `timeout_sec` 等差异字段；文件由 128 行精简至 61 行，`environments.{prod,demo}.channels.{text,vision,batch_offpeak}.models` 结构与白名单模型名完全不变；
  - 单价字段改为 `price_in_per_1m` / `price_out_per_1m`：DeepSeek 常规 `2.0000` / `8.0000`、夜间半价档 `1.0000` / `4.0000`、GLM-5.3-Flash `0.8000` / `2.8000`；
  - 新增 `_parse_model_prices(m_cfg)`：优先读取 `price_*_per_1m`，缺失（兼容旧版 YAML / `extra_catalog_path` 追加目录）时回落 `price_*_per_1k × 1000`，并按 `per_1m / 1000` 派生 4 位小数 `per_1k` 兼容值；
  - `RouteSelection` 新增 `price_in_per_1m` / `price_out_per_1m`（`__post_init__` 在未显式传入时由 `price_*_per_1k × 1000` 自动派生，保持既有单测直接构造 `RouteSelection(price_in_per_1k=...)` 兼容），`TenantLLMContext` 新增 `tenant_price_in_per_1m` / `tenant_price_out_per_1m`；`list_catalog_models()` / `list_vision_candidates()` 同时返回 `*_per_1m`（主字段）与 `*_per_1k`（派生兼容字段）；
  - `chat()` 精算：平台 `CATALOG` 统一按 `per_1m / Decimal("1000000")`；`BYOK` 优先使用 `tenant_price_*_per_1m`（仅传旧 `tenant_price_*_per_1k` 时 ×1000 兼容），低价模型（如 `0.0280 / 0.1000` 元/百万）不再被 4 位 `/1K` 截断为 0。
- **持久化幂等补列、双向兼容与 PG16 迁移（`backend/auth_store.py`, `backend/models.py`, `backend/app.py`, `backend/task_manager.py`, `scripts/migrate_sqlite_to_pg.py`）**：
  - `TenantModelConfigORM` / `UserModelConfigORM` 新增 `tenant_price_in_per_1m` / `tenant_price_out_per_1m`（`String(32)` 可空）；`AuthStore._ensure_schema_and_migrate_roles()`（SQLite PRAGMA + PG16 `ADD COLUMN IF NOT EXISTS` 双路径）与 `scripts/migrate_sqlite_to_pg.py` 幂等补列，并对历史仅 `*_per_1k` 记录以 `Decimal × 1000` 回填 `*_per_1m`；
  - `upsert_tenant_model_config` / `upsert_user_model_config` 双向同步（`_resolve_stored_price_pair`）：传 `*_per_1m` 时精存 4 位小数 `*_per_1m` 并派生 `/1000` 到 `*_per_1k`；仅传 `*_per_1k` 时按旧口径存 `*_per_1k` 并 ×1000 同步 `*_per_1m`；均空则两对列同步置 `None`；`preserve_prices=True`（普通用户 PUT）四列均不修改；
  - `CatalogModelItemResponse` 新增 `price_in_per_1m` / `price_out_per_1m`（保留 `*_per_1k`）；`TenantModelCatalogResponse` 新增 `pricing_unit: Literal["per_1m_tokens"] = "per_1m_tokens"`；`TenantModelConfigStoredResponse` 与 `TenantModelConfigUpdateRequest` 新增 `tenant_price_in_per_1m` / `tenant_price_out_per_1m`（仍经 `parse_optional_decimal_cost` 严格拒绝 `float` / `bool` / 负数 / `NaN`，允许 `0`）；`UserModelConfigUpdateRequest` 保持 `extra="forbid"` 不接收任何单价字段，普通用户提交 `tenant_price_*_per_1m` 一律 `422`，单价仅 ADMIN 端点可维护；
  - `resolve_effective_model_snapshot()` 三处 `TenantLLMContext` 组装优先 `*_per_1m`、历史仅 `*_per_1k` 自动 ×1000 派生；响应构造 `_resolve_price_fields_from_row()` 优先 `*_per_1m` 并回显双向派生字段；管理员修改审计载荷、`_classify_model_config_audit_event` 同步记录与比对 `*_per_1m` / `*_per_1k`。
- **前端元 / 百万 Tokens 全面切换（`frontend/src/types/api.ts`, `frontend/src/views/ModelConfigView.vue`）**：
  - `CatalogModelItem` 新增可选 `price_in_per_1m` / `price_out_per_1m`；`TenantModelCatalogResponse` 新增可选 `pricing_unit`；`TenantModelConfigStored` / `TenantModelConfigUpdateRequest` 新增可选 `tenant_price_in_per_1m` / `tenant_price_out_per_1m`（旧 `*_per_1k` 兼容保留）；
  - `ModelConfigView.vue` 输入框标签、用户列表表头、占位符与帮助文案全部切为「元 / 百万 Tokens」（保留全部既有 `data-testid`）；`REFERENCE_PRICE_TABLE` 升级百万口径（Kimi K3.1 Pro Highspeed `26.0000/136.0000`、Kimi K3.1 Pro `13.0000/68.0000`、GLM-5.3-FlashX `2.0000/7.0000`、GLM-5.3-Flash `0.8000/2.8000`、Qwen3.8 Flash `0.8000/2.7000`、Qwen4 Max `10.0000/30.0000`、DeepSeek 推理档 `4.0000/16.0000`、DeepSeek Flash 高峰档 `2.0000/8.0000`）；
  - `toPer1mPrice()`：优先展示 `*_per_1m`（目录项优先 `price_*_per_1m`），旧 mock / 历史响应仅返 `*_per_1k` 时自动 ×1000 格式化 4 位小数；管理员保存（全局与按用户）仅提交 `tenant_price_in_per_1m` / `tenant_price_out_per_1m`（不发送旧 `*_per_1k`），普通用户提交体不含任何 `tenant_price_*` 字段。
- **测试**：新建 `tests/test_w32_per_1m_pricing_and_models_yaml.py`（6 项）、`tests_pg/test_w32_pg_per_1m_pricing_migration.py`（2 项）、`frontend/tests/w32_per_1m_pricing_ui.spec.ts`（3 项）；同步更新 `frontend/tests/w13_5_personal_model_config.spec.ts` 与 `frontend/tests/w25_sse_scripts_presets_and_policy.spec.ts` 的每百万输入断言。
- **验收状态（W32 已入库 `c539949`）**：SQLite `307 passed, 0 failed, 0 skipped`（43 文件，412.62s，含 `tests/test_w32_per_1m_pricing_and_models_yaml.py` 6 项与 W14 R1–R10 全绿） / PG16 `43 passed, 0 failed, 0 skipped`（15 文件，72.95s，实建四 Schema 严格保持 `24` 表）/ 前端 `vue-tsc --noEmit` 0 错误、`vitest run` `38 files / 150 passed, 0 failed, 0 skipped`、`vite build` 通过（3.03s）/ 禁用词扫描 `W18_FILES_TOTAL=40 W18_HITS=0` / 双 Compose 校验 `0` / `CORE_PRINTS=0 BOM=0 CRLF=0 NO_NL=0`、`git diff --check` = `0`。

## 68. W33 版本单一事实源、绑定目录挂载与离线发版对齐（W33）

> 本卡为工程与运维规范对齐卡；**保持 `APP_VERSION = "1.0.0"` 不递增版本号**；**不改变**六项冻结安全语义与数据库表结构（PG 严格保持 `24` 表）；**不新增第三方依赖**。

- **版本单一事实源（`backend/version.py`, `backend/app.py`, `AGENTS.md`）**：
  - 新增 `backend/version.py::APP_VERSION = "1.0.0"` 作为唯一权威版本源；
  - `backend/app.py::create_backend_app` 改为 `FastAPI(..., version=APP_VERSION)`；`GET /health` 正常响应体新增 `"version": APP_VERSION`（保留 `status`/`database`/`db_dialect` 字段不变）；
  - `AGENTS.md` 新增「三·六、版本号迭代与发版打包纪律（W33）」：平时开发不动版本号；仅发版打包时同步递增清单（`backend/version.py`、`frontend/package.json`、`docker-compose.yml`、`docker-compose.prod.yml`、`install.sh`）；严禁 `:latest` 与 `.env` 覆盖镜像版本 tag。
- **绑定目录挂载（`docker-compose.yml`, `docker-compose.prod.yml`, `install.sh`）**：
  - 双 Compose 顶层固定 `name: weboperon`、彻底移除 `weboperon_pgdata` 命名卷；`postgres` 挂载 `./data/pgdata:/var/lib/postgresql/data`、`redis` 挂载 `./data/redis-data:/data`、`app` 挂载 `./data/app-data:/app/data` 与 `./config:/app/config:ro`；保留既有全部环境变量、`container_name` 与镜像固定 tag；
  - `install.sh` 头部定义并统一引用 `APP_VERSION="1.0.0"`（不再写死 `W31`），初始化 `data/pgdata`、`data/redis-data`、`data/app-data/{audit_frames,uploads,distilled_scripts}`，**仅**对 `data/app-data` 执行 `chown -R 10001:10001`，并在第 5 步 `/health` 通过后解析打印 `version` 校验。
- **运维与离线打包脚本及手册（`deploy/ctl.sh`, `deploy/scripts/build_offline_bundle.{sh,ps1}`, `docs/新服务器部署手册_内网Debian12.md`）**：
  - `deploy/ctl.sh` 自动识别部署包根目录（`./ctl.sh`）与仓库目录（`./deploy/ctl.sh`）；未显式设置 `COMPOSE_FILE` 时优先探测 `docker-compose.prod.yml`，否则回落 `docker-compose.yml`；新增 `recreate` 子命令（`compose up -d --force-recreate --no-build "${2:-app}"`）；
  - 双离线打包脚本从 `backend/version.py` 动态解析 `APP_VERSION`，保留 W19 全部 7 项核心产物并同步拷入 `ctl.sh` 与 4 份 `config/*.yaml` 写入 `SHA256SUMS`（12 项），支持可选生成 `weboperon-deploy-${APP_VERSION}.tar.gz`（顶层目录 `weboperon-deploy-${APP_VERSION}/`）；
  - 新增 `docs/新服务器部署手册_内网Debian12.md`（全新部署、常规换目录带数据升级、旧版命名卷一次性迁移、3 分钟快速回退 SOP）。
- **测试与验收（W33 已入库 `02fe219`，后续补丁 `cbe4a29`）**：新建 `tests/test_w33_version_and_bind_mount_deploy.py`（4/4 通过）；双 Compose `config --quiet` 均为 `0`；Git Bash `bash -n` 均为 `0`、`build_offline_bundle.ps1` 语法错误 `0`、`ctl.sh` 三场景冒烟 `CTL_BEHAVIOR_OK`；前端 `vue-tsc` 0、`vitest` `38 files / 150 passed`、`vite build` 2.56s；`CORE_PRINTS=0 BOM=0 CRLF=0 NO_NL=0`、`git diff --check = 0`。W33 入库时 SQLite `306 passed / 5 既有失败`、PG16 `42 passed / 1 既有失败`（保持 `24` 表），后续 `cbe4a29` 对齐内网默认模型 `DeepSeek-V4.1-Flash-1214` 并修复 `W12` 动态相对日期用例后全量恢复全绿。

## 69. W34 浏览器文件下载捕获落盘、预设保存目录、当前日期注入与动态日期宏（W34）

> 本卡为核心执行与 BI 报表导出能力增强卡；**保持 `APP_VERSION = "1.0.0"` 不递增版本号**；**不改变**六项冻结安全语义与数据库表结构（PG16 严格保持 `24` 表，下载清单存入任务 `receipt_summary` 与宿主机目录 `manifest.json`）；**不新增第三方依赖**。

- **安全目录与下载捕获内核（`core/browser_pool.py`, `core/executor_models.py`, `core/planner_models.py`, `core/action_executor.py`）**：
  - `core/browser_pool.py` 定义 `DownloadedFileRecord`（`file_id`/`filename`/`rel_path`/`size_bytes`/`sha256`/`source_url`/`captured_at_iso`），并由 `core/executor_models.py` 再导出以避免循环导入；`ExecutionResult` 与 `AgentRunState` 的 `receipt_summary` 放宽为 `dict[str, Any]`，新增 `ExecutionResult.downloaded_files: tuple[DownloadedFileRecord, ...] = ()`；
  - 目录安全工具：`resolve_downloads_root(settings)`（派生 `<data_dir>/downloads`，容器内 `/app/data/downloads`、宿主机 `./data/app-data/downloads`）、`validate_download_subdir`（仅允许安全相对路径段，禁止 `..`、绝对路径、盘符/冒号、反斜杠、空段、首尾点与空字节）、`ensure_no_symlink_escape`、`resolve_task_download_dir`（锁定 `<data_dir>/downloads/<tenant_id>/<download_subdir_or_task_id>/`）与 `sanitize_download_filename`；
  - `BrowserSession` 扩展 `configure_downloads`、`attach_download_listeners`、`detach_download_listeners`、`wait_for_downloads`、`has_active_downloads`、`download_dir_rel`、`downloaded_files`：同时挂接 `page.on("download")` 与 `context.on("page")` 新弹页（兼容帆软 BI 导出弹窗），校验 `http(s)` 下载 URL 白名单（越域 `cancel()`）、`save_as` 落盘（同名 `_1`/`_2` 去重）、流式 SHA-256 并原子更新 `manifest.json`；`AsyncBrowserPool.release` 调用 `detach_download_listeners()`；
  - `ActionExecutor` 在 `switch_tab` 补挂监听，并在 `execute_action` 与 `resume_l3_approved` 后对进行中下载或匹配 `_EXPORT_HINT_RE`（导出/下载/Export/Excel 等）的点击短暂等待收口（活跃/导出最长 `10s`，导出提示宽限 `1.5s`），回填 `ExecutionResult.downloaded_files`。
- **北京时间上下文、防重复导出与动态日期宏（`core/task_planner.py`, `core/hybrid_replay.py`）**：
  - `get_beijing_date_context(now_local)` 与 `format_date_context_prompt` 在规划与每步决策 Prompt 顶部注入 `Asia/Shanghai` 真实日期（今天 `YYYY-MM-DD`、昨日、本月 1 号 `YYYY-MM-01`、上月起止），硬约束禁止编造 `2024` 等历史年份；
  - 捕获下载后合并至 `state.receipt_summary`、写入 `status_notices` 与 `step_trace.note`、推送 `file_downloaded` SSE，并视为 `step_progressed = True`；规则 8（规划）/规则 9（决策）明确「已成功捕获并保存下载文件 xxx」即代表导出完成，严禁重复点击导出或擅自篡改日期区间重试；终局 `COMPLETE`、`receipt_no` 与 L3 恢复路径均通过 `merge_downloaded_files_into_receipt` 防覆盖；
  - `core/hybrid_replay.py` 新增 `resolve_dynamic_date_macros(text, now=...)`，按北京时间确定性解析 `{{date.today}}`、`{{date.yesterday}}`、`{{date.month_start}}`、`{{date.prev_month_start}}`、`{{date.prev_month_end}}`（覆盖 `expected_field_templates` 与步骤 `mat_val`/`mat_opt`）；`start_replay` 与 `_prepare_and_validate_script` 支持可选 `now_local`。
- **后端任务下发、防熔断与下载 API（`backend/models.py`, `backend/task_manager.py`, `backend/app.py`）**：
  - 新增响应模型 `DownloadedFileItemResponse` 与 `TaskDownloadsResponse`；
  - `POST /api/v1/tasks` Multipart 新增 `download_subdir: str = Form(default="")`（非法路径段前置返回 HTTP `422 INVALID_DOWNLOAD_SUBDIR`）与 `unlimited_budget: bool = Form(default=False)`（仅在 `ADMIN` 或租户未设更严正数上限时跳过步数/看图上限，不突破租户硬上限）；
  - 捕获文件即时同步写入任务 `receipt_summary["downloaded_files"]` 与 `receipt_summary["download_dir"]`，经 `_emitted_download_ids_by_task` 对 `file_downloaded` SSE 去重并在 `_finalize_orchestrator_state` 合并防覆盖；
  - 新增 3 个下载接口（均校验 `PERM_TASK_READ`、租户隔离及 `assert_owner_or_admin`，**按任务 `receipt_summary` 授权，不直接列共享子目录**）：
    - `GET /api/v1/tasks/{task_id}/downloads`：返回下载目录与文件清单；
    - `GET /api/v1/tasks/{task_id}/downloads/archive.zip`（注册在 `/{file_id}` 之前）：`SpooledTemporaryFile(16MB)` 一键打包本任务已捕获文件与作用域 `manifest.json`；
    - `GET /api/v1/tasks/{task_id}/downloads/{file_id}`：64KB 分块流式下载单文件，附 RFC 5987 `Content-Disposition` 附件头。
- **前端下发预设与产物下载区（`frontend/src/`）**：
  - `types/api.ts`、`api/sse.ts`、`utils/formatters.ts` 注册 `file_downloaded`（「文件已下载」）与 `formatFileSize`；`api/client.ts` 扩展 `createTask` 并新增 `listTaskDownloads`、`fetchTaskDownloadBlob`、`fetchTaskDownloadsZipBlob`（Bearer 请求头鉴权，禁止 URL 拼接 Token）；
  - `stores/cockpit.ts` 维护 `downloadSubdir`/`unlimitedBudget` 草稿字段并实时将 `file_downloaded` SSE 合并进 `activeTask.receipt_summary`；
  - `TaskSubmitPanel.vue` 高级选项区新增 `download-subdir-input` 与 `unlimited-budget-checkbox`；`LiveCanvasPanel.vue` 新增 `task-downloads-panel`（保存目录、逐文件下载按钮、一键 ZIP 下载按钮，并将 `downloaded_files`/`download_dir` 过滤出通用 `receipt-grid`）；`ExecutionTimeline.vue` 中文渲染 `file_downloaded`。
- **测试与验收（W34 已落盘待入库）**：新建 `tests/test_w34_download_capture_and_dynamic_date.py`（5/5 通过）与 `frontend/tests/w34_download_subdir_and_files.spec.ts`（3/3 通过）；PG16 `43 passed, 0 failed, 0 skipped`（76.78s，严格保持 `24` 表）；前端 `vue-tsc --noEmit` 0、`vitest run` `39 files / 153 passed, 0 failed, 0 skipped`（12.88s，含 `w18`/`w29_6` 禁用词 0 命中）、`vite build` 通过（3.19s）；双 Compose `config --quiet` 均为 `0`；`CORE_PRINTS=0 BOM=0 CRLF=0 NO_NL=0`、`git diff --check = 0`。SQLite 全量 `315 passed, 1 failed`（398.96s），唯一瞬时失败为未改动的 `tests/test_w08_backend_rbac_sse_ws.py::test_l3_challenge_expired_semantic_relocalization_reissue` 第 903 行，单独复跑 `1 passed`（8.37s）、整文件复跑 `14 passed`（69.86s）。

## 70. W35 确定性批量直采通道（20 份标准表一键采集、0 大模型、无实时画面）

> 本卡新增跨系统确定性批量数据采集通道；**保持 `APP_VERSION = "1.0.0"` 不递增版本号**；**不改变**六项冻结安全语义与数据库表结构（PG16 严格保持 `24` 表，作业状态内存态 + 批次目录 `manifest.json`）；**不新增第三方依赖**；**不触碰** `core/safety_gate.py`、`core/credential_vault.py`、`core/domain_allowlist.py`。

- **直采内核（`core/direct_collector.py`，新增）**：
  - `REPORT_CATALOG` 固定 20 份标准表：`bi_finereport` 8 份（`bi_4204_current`、`bi_4203_current`、`bi_4302_current`、`bi_4302_prior`、`bi_4112_current`、`bi_4112_prior`、`bi_4113_current`、`bi_4411_current`）、`bi_finebi` 8 份（`bi_4105_current`、`bi_4105_prior`、`bi_4404_current`、`bi_2101_area_current`、`bi_2101_store_current`、`bi_2106_current`、`bi_4104_current`、`bi_4115_current`）、`pos` 1 份（`pos_recharge_current`）、`ec` 3 份（`ec_moment_current`、`ec_chat_current`、`ec_task_store_current`）；
  - 区域策略：`QY1201` 东北过滤 = 4204、4113、4411、4105 当期/同期（主维护店铺 Tab）、4404、2101 店铺明细 Tab、2106、4104（仅东北过滤 1 份）、POS；全区域 = 4203、4302、4112、2101 区域 Tab、4115、EC 三张；
  - `resolve_collection_period(target_month, now)` 按北京时间计算：当期 `月初~昨日`（历史月整月；当月 1 号报错提示选择上一月）、同期 `去年同月整月`、4115 自然月整月、4302 `P_DATE_RANGE` = 目标月/去年同月上月最后一天（1 月自动跨年）；非法/未来月份 `ValueError`；
  - FineReport 纯 HTTP（入口 sid → `parameters_d` / v10 `para/submit` → `export`）；FineBI 无头 Playwright 改日期/切页签/弹层清空并选区域/确认/查询/导出；POS 固化 `FMTypeCode=40`、`CardCategory=10`、`chargeCardType=0`、`SaleOfficeCode=area_code`、`DocumentDate=起~止`；EC 异步导出轮询 `fileUrl`，过滤仅表头时自动回退全量并写 `note`；
  - `inspect_table_bytes` / `count_xlsx_rows` / `count_xls_rows`：纯标准库统计行数并校验二进制有效（零新依赖）；
  - 安全：登录账密仅经 `CredentialVault.resolve_secret_for_injection` 解密进内存，错误经 `_scrub_secrets` 脱敏；浏览器 `context.route` 与所有 HTTP 请求均经 `DomainAllowlistGuard.assert_allowed` 校验；
  - 产物：`resolve_batch_dir()` 锁定 `downloads/<tenant_id>/<batch_dir>/`（禁路径穿越/符号链接逃逸），`manifest.json` 原子写入（`schema_version: "w35.manifest.v1"`），每条含 `report_key`、`system`、`period`、`area_code`、`filename`、`size_bytes`、`sha256`、`row_count`、`status`、`attempts`、`duration_ms`、`error`、`note`。
- **后端作业服务与接口（`backend/bulk_collector.py` 新增；`backend/app.py` 调用 `register_bulk_collect_routes(app, ctx)`）**：
  - `GET /api/v1/bulk-collect/catalog`（`task:read`）：返回 20 份报表目录、默认月份与默认区域；
  - `POST /api/v1/bulk-collect/jobs`（`task:create`）：请求体 `{target_month?, area_code?, subdir?, credentials:{bi,pos,ec}}`；校验月份/区域/子目录与三系统托管账号（租户归属、角色允许、授权有效），创建作业并异步启动，返回作业快照（20 条 `reports` 初始 `pending`）；
  - `GET /api/v1/bulk-collect/jobs`、`GET /api/v1/bulk-collect/jobs/{job_id}`：列表/详情（租户隔离；USER 仅本人，同租户 ADMIN 可见）；
  - `GET /api/v1/bulk-collect/jobs/{job_id}/manifest`：返回 `manifest.json`；
  - `GET /api/v1/bulk-collect/jobs/{job_id}/archive.zip`：流式 ZIP（成功文件 + 最新 `manifest.json`）；
  - `GET /api/v1/bulk-collect/jobs/{job_id}/files/{report_key}`：单表文件流式下载；
  - 作业终态：`completed`（20/20 成功）、`partial_failed`（部分成功，保留已下载文件与失败明细）、`failed`。
- **前端（`frontend/src/views/BulkCollectView.vue`、`api/bulk_collect.ts`、`types/api.ts`、`router/index.ts`、`components/TopNavShell.vue`）**：
  - 新增 `/collect` 路由与「⑦ 一键采集」导航；表单支持目标月份（默认当月）、区域编码（默认 `QY1201`）、保存子目录、BI/POS/EC 托管账号选择（按名称关键词自动匹配）；
  - 1.5 秒轮询展示进度条、成功/失败/待处理计数、20 张表逐行状态/行数/大小/耗时/失败原因或回退说明、单表下载与一键 ZIP 下载、最近采集记录列表。
- **验收状态（W35 已落盘待入库）**：`tests/test_w35_deterministic_bulk_collect.py` `6 passed`（4.58s）；`frontend/tests/w35_bulk_collect.spec.ts` `4 passed`；SQLite 全量 `326 passed, 0 failed, 0 skipped`（461.96s）；PG16 `43 passed, 0 failed, 0 skipped`（126.17s，严格保持 `24` 表）；前端 `vue-tsc --noEmit` 0、`vitest run` `40 files / 157 passed`、`vite build` 通过；双 Compose `config --quiet` = 0；`BOM=0 CRLF=0 NO_NL=0`、`git diff --check` = 0；真机复验 4105/2106/2101 店铺/4404/4104 东北过滤导出成功。

## 71. W35.1 批量直采租户白名单注入与远程浏览器连接修复（实机联调热修）

> 保持 `APP_VERSION = "1.0.0"`、PG `24` 表、零新依赖；不触碰 W14 冻结安全模块；仅修正 `W35` 批量直采运行时装配。

- **按租户动态解析白名单（`backend/bulk_collector.py`）**：
  - `BulkCollectorService.__init__` 新增可选参数 `allowlist_guard_resolver: Callable[[str], Any] | None = None`（静态 `allowlist_guard` 保留并作为回退，兼容既有单测）；
  - `_resolve_allowlist_guard(tenant_id)`：优先调用解析回调，异常或空值回退静态守卫；
  - `_run_job()` 在启动 `runner` 前调用该方法，以 `job.tenant_id` 构建的 `DomainAllowlistGuard`（内置模板 + 租户 `state_store` 自定义网站规则）传入 `allowlist_guard`；
  - `register_bulk_collect_routes(app, ctx)` 默认绑定 `lambda tid: ctx.task_manager.build_tenant_allowlist_guard(tid, include_disabled=True)`，确保 UI「安全与记录」新建的规则（如 `site_eeka_all`）与托管账号可直接通过白名单与 Vault 校核。
- **远程 browser-farm 连接（`core/direct_collector.py`）**：
  - `_launch_browser(playwright, settings)`：`settings.browser_ws_endpoint.strip()` 非空时 `await playwright.chromium.connect(ws_endpoint)`；否则本地 `playwright.chromium.launch(headless, args, [executable_path])`，显式路径缺失时用 `resolve_chromium_executable` 兜底；
  - 远程连接由 `run_collect_batch` 现有 `finally` 中的 `browser.close()` 安全关闭（仅断 WS，不终止容器进程）。
- **验收状态（W35.1 已入库 `bb526d3`）**：`tests/test_w35_deterministic_bulk_collect.py` `8 passed`（6.10s）；SQLite 全量 `328 passed`；PG16 `43 passed, 0 skipped`（24 表）；前端 `40 files / 157 passed`、`vue-tsc` 0；双 Compose config 0；`BOM=0 CRLF=0 NO_NL=0`、`git diff --check` = 0。

## 72. W35.3 批量直采实机修复与作业中断/重采/收起/删除增强

> 保持 `APP_VERSION = "1.0.0"`、PG `24` 表、零新依赖；不触碰 W14 冻结安全模块；新增 3 个批量直采作业控制 REST 接口并修复直采内核 4 处实机缺陷。

- **直采内核修复与增量重试支持（`core/direct_collector.py`）**：
  - `_normalize_spec_result(raw_result)`：在 `_run_spec()` 中兼容单值 `bytes`（自动视作 `(bytes, None)`）与 `(bytes, note)` 二元组，保持 `fetch_bi_finereport_http()` / `fetch_pos_export_http()` 既有 `-> bytes` 签名；
  - `_login_ec()`：修正按钮坐标计算笔误 `r.width*h` → `r.width*r.height`；
  - `_login_bi()` / `_login_pos()` / `_login_ec()`：移除固定长等待，改为轮询目标令牌/Cookie（默认 `timeout_sec=35.0`、`poll_interval_sec=0.5`，拿到即返回；超时异常经 `_sanitize_url_for_error()` 与 `_safe_page_diag()` 附带剥离查询参数后的 URL 与页面标题，严禁输出账密或 Cookie）；`_login_bi()` 兼容已登录跳入 `/decision` 无需重复填表；
  - `_apply_finebi_region_filter()`：展开弹层后轮询等待目标选项渲染（默认最长 `4.0s`），未直接命中且存在搜索 `<input>` 时清空并输入目标区域名过滤后再勾选，失败时收起并最多重试展开 `1` 次；
  - `run_collect_batch()`：向后兼容新增可选参数 `only_report_keys: Sequence[str] | None = None` 与 `initial_items: Sequence[Mapping[str, Any]] | None = None`，支持 `failed_only` 增量重跑（无待采项的系统直接跳过登录），并在 `CancelledError` 时先取消并收口子任务上下文后再执行 `browser.close()`；`build_manifest()` 支持 `cancelled` 项统计（仅 `cancelled > 0` 时在 `summary` 输出 `cancelled` 键，保持原有 4 键兼容）。
- **后端新增作业控制端点（`backend/bulk_collector.py`，均强制租户与归属隔离）**：
  - `POST /api/v1/bulk-collect/jobs/{job_id}/cancel`（`PERM_TASK_CANCEL`）：中断 `queued / running` 作业（终态返回 `409`），取消后台 `asyncio.Task` 释放浏览器连接，未完成项置为 `cancelled`，保留已成功文件并更新 `manifest.json`，返回作业快照（含 `cancelled_count`）；
  - `POST /api/v1/bulk-collect/jobs/{job_id}/retry`（`PERM_TASK_CREATE`）：请求体 `{mode: "failed_only" | "all"}`（默认 `"failed_only"`，运行中返回 `409`）；仅从内存 `BulkJob.credential_ids` 读取原 `credential_id` 引用并重新校验 Vault 授权（不落盘明文）；`failed_only` 复用原 `batch_dir` 保留成功文件仅重跑 `failed / cancelled` 项并合并更新 `manifest.json`（无可重试项返回 `409`）；`all` 按原参数新建一笔全量作业；
  - `DELETE /api/v1/bulk-collect/jobs/{job_id}`（`PERM_TASK_CANCEL`，可选 query `delete_files: bool = False`）：运行中返回 `409`；删除内存作业记录，`delete_files=True` 时经 `resolve_downloads_root` + `ensure_no_symlink_escape` 路径安全校验后清理 `batch_dir`，返回 `{deleted: true, job_id, files_deleted}`。
- **前端契约与体验增强（`frontend/src/`）**：
  - `types/api.ts`、`api/bulk_collect.ts`：新增 `cancelled` 状态、`cancelBulkCollectJob` / `retryBulkCollectJob` / `deleteBulkCollectJob` 与 422 数组 `detail` 格式化；
  - `views/BulkCollectView.vue`：进度面板右上角「收起详情 / 展开详情」仅折叠 20 行明细表、运行中显示「中断采集」、终态按需显示「仅重试失败项」与「重新全量采集」、`cancelled -> 已中断`、历史记录每行右侧「删除」（运行中禁用，带二次确认与可选清理磁盘文件）；
  - `components/AllowlistManagementPanel.vue`：网址检测增加「检测中...」状态、结果条回显规则编号/检测网址/本地时间（`HH:mm:ss`）、修改规则或网址输入自动清空旧结果；
  - `api/analytics.ts`：`requestAnalyticsJson` 解析 FastAPI 422 数组 `detail` 为可读字段提示。
- **验收状态（W35.3 已入库 `3969348`）**：`tests/test_w35_deterministic_bulk_collect.py`（11/11）+ `tests/test_w14_redteam_sealing.py`（10/10）共 `21 passed`（23.53s）；前端 `vue-tsc` 0、`vitest run` `40 files / 159 passed`（10.62s，含 `w35_bulk_collect.spec.ts` 6/6 与 `w18` 禁用词 0 命中）、`vite build` 通过（2.46s）；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0`、`git diff --check` = 0、`APP_VERSION="1.0.0"`。

## 73. W35.4 批量直采同期口径、中文命名、切页恢复与跨机对接收口

> 保持 `APP_VERSION = "1.0.0"`、PG `24` 表、零新依赖；不触碰 W14 冻结安全模块；新增磁盘 `manifest.json` 启动重载与 `GET /api/v1/bulk-collect/latest` 跨机对接端点。

- **直采内核口径与稳健性修复（`core/direct_collector.py`）**：
  - `resolve_collection_period()`：当 `target_month` 为当月（未到月末）时，去年同期 `prior_end` 对齐去年同月同日（`min(current_end.day, prior_month_end.day)`，闰年 2 月 29 日安全截断至 2 月 28 日）；历史整月仍取整月末；
  - `_collect_finebi_dashboard()`：调整为先切换 `spec.tab` 页签等待渲染，再调用 `_set_finebi_dates()`；
  - `_set_finebi_dates()`：兼容 `r.y <= 320` 且同时扫描 `<input>.value` 与叶子节点 `textContent`；修改后回读页面日期校验，未生效时定位实际 `<input>` 执行 `fill + Enter` + 失焦重试 1 次；仍未生效且 `period == "prior"` 直接报错拦截；
  - `_login_bi()`：检测到 `#username` 后等待提交按钮可见并停顿 `0.8s` 再提交；提交后轮询仍停留在 `/cas/login` 时自动重新访问 BI 入口重试 1 次（最多 2 次尝试）；
  - `build_output_filename()`：改为使用 `spec.file_stem` 中文命名（`f"{spec.file_stem}_{target_month}_{area_label}{spec.ext}"`），`manifest.json` 保留固定 `report_key`；
  - `_ec_filter_params()`：对 `ec_date_filter_mode == "start_end"`（`ec_task_store_current`）使用 `startTime = <natural_start> 00:00:00`、`endTime = <natural_end + 2 days> 23:59:59`（兼容跨年，如 `2026-12 -> 2027-01-02 23:59:59`），保留空表回退全量兜底。
- **后端磁盘重载与跨机拉取接口（`backend/bulk_collector.py`）**：
  - `BulkCollectorService.reload_from_disk()`：在 `__init__` 自动扫描 `<downloads_root>/<tenant_id>/**/manifest.json`（校核符号链接安全与 `tenant_id` 一致性，忽略未终态/篡改清单），将历史终态批次安全重载进内存注册表，容器重启后历史记录与下载链接不丢失；
  - `GET /api/v1/bulk-collect/latest`（`PERM_TASK_READ`，可选 query `target_month`、`area_code`）：严格租户与归属隔离，仅返回最新一笔 `completed` 或 `partial_failed` 作业完整摘要（含 `manifest_url` 与 `archive_url`），无记录返回 `404`。
- **前端恢复进度与中文下载文件名（`frontend/src/views/BulkCollectView.vue`、`frontend/src/api/bulk_collect.ts`）**：
  - `BulkCollectView.vue` `loadInitial()` 在加载历史后若未选中 `activeJob`：优先自动选中运行中/排队中作业、默认展开进度并恢复 1.5s 轮询；否则自动展示最近一笔历史作业摘要；
  - `bulk_collect.ts` `fetchAuthedBlob()` 优先解码 RFC 5987 `filename*=UTF-8''...` 保留中文下载文件名。
- **验收状态（W35.4 已入库 `22c892b`）**：`tests/test_w35_deterministic_bulk_collect.py`（13/13）+ `tests/test_w14_redteam_sealing.py`（10/10）共 `23 passed`（30.88s）；前端 `vue-tsc` 0、`vitest run` `40 files / 160 passed`（10.73s，含 `w35_bulk_collect.spec.ts` 7/7 与 `w18` 禁用词 0 命中）、`vite build` 通过（2.81s）；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0`、`git diff --check` = 0、`APP_VERSION="1.0.0"`。

## 74. W35.5 批量直采总耗时统计、FineBI 分组并发提速与区域展示优化

> 保持 `APP_VERSION = "1.0.0"`、PG `24` 表、零新依赖；不触碰 W14 冻结安全模块；新增批次级 `total_duration_ms` 契约字段并优化 FineBI 采集并发与等待机制。

- **作业级总耗时契约（`core/direct_collector.py`, `backend/bulk_collector.py`, `frontend/src/types/api.ts`）**：
  - `BulkJob.to_dict()`（所有 `/api/v1/bulk-collect/jobs*` 与 `/api/v1/bulk-collect/latest` 响应）与磁盘 `manifest.json` 新增 `total_duration_ms: int`；
  - 运行中按 `started_at` 至当前 UTC 动态返回已用毫秒数；终态持久化真实总耗时，容器重启经 `reload_from_disk()` 自动恢复（历史旧清单自动由 `started_at -> finished_at` 回推）。
- **FineBI 智能等待与分组并发（`core/direct_collector.py`）**：
  - `_collect_finebi_dashboard()` 引入 `_wait_finebi_controls_ready()` 与 `_wait_finebi_network_quiet()`，将原 4 段固定盲等（14s/6s/4s/12s）替换为控件就绪轮询（上限 15s）与短时网络静默稳定等待；
  - 新增 `group_specs_by_entry_id()` 与 `run_finebi_grouped_specs(..., max_concurrency=2)`：FineBI 按 `entry_id` 分组后 2 路并发（同 `entry_id` 如 `4105`/`2101` 保持组内严格串行），并与 FineReport HTTP 4 路并发并行启动。
- **前端展示优化（`frontend/src/views/BulkCollectView.vue`）**：
  - 采集进度头部实时展示 `已用 MM:SS`（运行中 1s 跳动）或 `总耗时 MM:SS`（终态），「最近采集记录」每行同步展示总耗时；
  - 采集区域输入框明确标注「采集区域（当前仅支持东北区域 QY1201，留空默认东北区域；汇总对标表自动采集全区域）」并提供预设项提示。
- **验收状态（W35.5 已入库 `850e8ab`）**：`tests/test_w35_deterministic_bulk_collect.py`（15/15）+ `tests/test_w14_redteam_sealing.py`（10/10）共 `25 passed`（31.33s）；前端 `vue-tsc` 0、`vitest run` `40 files / 161 passed`（11.34s，含 `w35_bulk_collect.spec.ts` 8/8 与 `w18` 禁用词 0 命中）、`vite build` 通过（2.94s）；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0`、`git diff --check` = 0、`APP_VERSION="1.0.0"`。

## 75. W35.6 批量直采登录错峰自动重试、FineBI 三并发与重试累计耗时收口

> 保持 `APP_VERSION = "1.0.0"`、PG `24` 表、零新依赖；不触碰 W14 冻结安全模块；不改对外 REST 路径与响应键结构，仅强化登录稳健性、FineBI 并发度与 `failed_only` 累计耗时语义。

- **登录错峰与统一自动重试（`core/direct_collector.py`）**：
  - `run_collect_batch()` 新增可选参数 `login_stagger_sec: float = 1.5` 与 `finebi_max_concurrency: int = DEFAULT_FINEBI_MAX_CONCURRENCY`（`3`）；全量任务按活跃系统顺延启动（BI `0s` / POS `1.5s` / EC `3.0s`），单系统重采无额外等待；
  - `_login_bi()` / `_login_pos()` / `_login_ec()` 统一支持 `max_login_attempts: int = 3` 与 `retry_backoff_sec: float = 2.0`，任意登录失败均关闭旧 `context` 并等待后开启全新 `context` 重试（取消异常不重试）；
  - `_login_ec()` 填表后等待 `submit_stabilize_sec = 0.6s` 再点击登录，点击后 `reclick_after_sec = 5.0s` 内无 token 且登录按钮仍可见时自动补点一次；
  - `DEFAULT_FINEBI_MAX_CONCURRENCY = 3`（同 `entry_id` 组内仍严格串行）。
- **重试累计总耗时语义（`backend/bulk_collector.py`, `frontend/src/views/BulkCollectView.vue`）**：
  - `BulkJob` 新增内存字段 `prior_duration_ms: int = 0`；`retry_job(mode="failed_only")` 保存上一轮 `effective_duration_ms()`，运行中与终态均按 `prior_duration_ms + 本轮耗时` 返回并持久化 `total_duration_ms`（不归零、不计人工空闲等待）；
  - `BulkCollectView.vue` 锚定同步时刻平滑递增后端返回的累计 `total_duration_ms`。
- **验收状态（W35.6 已入库 `fef7f73`）**：`tests/test_w35_deterministic_bulk_collect.py`（17/17）+ `tests/test_w14_redteam_sealing.py`（10/10）共 `27 passed`（41.79s）；前端 `vue-tsc` 0、`vitest run` `40 files / 161 passed`（13.07s，含 `w35_bulk_collect.spec.ts` 8/8 与 `w18` 禁用词 0 命中）、`vite build` 通过（3.36s）；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0`、`git diff --check` = 0、`APP_VERSION="1.0.0"`。

## 76. W35.7 批量直采 2106 清筛选、4115 区域过滤、4113 同期、中文 ZIP 与选中高亮封口

> 保持 `APP_VERSION = "1.0.0"`、PG `24` 表、零新依赖；不触碰 W14 冻结安全模块；标准报表清单由 `20` 份扩充至 `21` 份。

- **标准表清单与 FineBI 默认筛选清理（`core/direct_collector.py`）**：
  - `ReportSpec` 新增 `clear_filter_labels: tuple[str, ...] = ()`；`bi_2106_current` 配置 `("商品品牌", "商品二级")`，由 `_clear_finebi_filter()` 在区域筛选后、点击「查询」前依次清空并校验控件变为「无限制」；
  - `bi_4115_current` 改为 `area_policy="region"`、`filter_label="主维护区域"`、`needs_region_filter=True`（保持 `tab="区域积分消化"` 与 `date_mode="natural_month"`）；
  - `REPORT_CATALOG` 新增 `bi_4113_prior`（`4113-加企微及绑定商城-会员明细-同期`，`bi_finereport`、`period="prior"`、`area_policy="region"`，复用 `4113` `entry_id`），`GET /api/v1/bulk-collect/catalog` 返回 `total: 21`。
- **外层 ZIP 可读中文命名（`backend/bulk_collector.py`）**：
  - `GET /api/v1/bulk-collect/jobs/{job_id}/archive.zip` 通过 `build_archive_filename(job)` 输出 `零售经营数据采集_{target_month}_{area_code}_{时间戳}_{短ID}.zip`（RFC 5987 UTF-8 响应头）。
- **前端选中高亮与批次区分（`frontend/src/views/BulkCollectView.vue`）**：
  - 「最近采集记录」对当前查看批次（`job.job_id === activeJob?.job_id`）应用 `.job-link-active` 高亮与「当前查看」徽章，左侧展示 `{target_month} · 东北区域({area_code})` + 子目录（若有）+ 短编号（`#<6位>`）。
- **验收状态（W35.7 已入库 `2702abc`，按 W35.2 分层门禁）**：`tests/test_w35_deterministic_bulk_collect.py`（18/18）+ `tests/test_w14_redteam_sealing.py`（10/10）共 `28 passed`（47.24s）；前端 `vue-tsc` 0、`vitest run` `40 files / 162 passed`（13.89s，含 `w35_bulk_collect.spec.ts` 9/9 与 `w18` 禁用词 0 命中）、`vite build` 通过（3.82s）；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0`、`git diff --check` = 0、`APP_VERSION="1.0.0"`。

## 77. W35.8 批量直采 24 表封板、历史进度实时同步与默认管理员登录

> 保持 `APP_VERSION = "1.0.0"`、PG `24` 表、零新依赖；不触碰 W14 冻结安全模块；标准报表清单由 `21` 份锁定为 `24` 份。

- **标准表清单封板（`core/direct_collector.py`）**：
  - `REPORT_CATALOG` 新增 3 份标准报表，`GET /api/v1/bulk-collect/catalog` 返回 `total: 24`（`bi_finereport` 11 / `bi_finebi` 9 [6 组 `entry_id`] / `pos` 1 / `ec` 3）：
    - `bi_4406_current`（`4406-礼品核销-门店`，`file_stem="4406_礼品核销_门店"`，`legacy` FineReport，`entry_id="26016b2e-4e6b-4553-947b-ff8c1f43dd14"`，`__parameters__` 含 `P_START_DATE`/`P_END_DATE`/`P_AREA_CODE`/`P_SHOP_NO=""`/`P_CHANNEL_CODE="10"`/`P_TELEPHONE=""`/`P_SKC=""`）；
    - `bi_4407_current`（`4407-礼品核销-明细`，`file_stem="4407_礼品核销_明细"`，`legacy` FineReport，`entry_id="6c83ebc3-352b-4ad6-97a5-fb37a8962522"`，`__parameters__` 含 `P_START_DATE`/`P_END_DATE`/`P_AREA_CODE`/`P_SHOP_NO=""`/`P_CHANNEL_CODE="10"`/`P_TELEPHONE=""`）；
    - `bi_2106_prior`（`2106-商品及会员自由查询-同期`，`file_stem="2106_商品及会员自由查询_同期"`，`bi_finebi`，`period="prior"`，`area_policy="region"`，复用 `bi_2106_current` 同 `entry_id` 组内串行采集，同配 `filter_label="销售区域"` 与 `clear_filter_labels=("商品品牌", "商品二级")`）。
- **前端运行中历史同步与默认登录账号（`frontend/src/views/BulkCollectView.vue`, `frontend/src/views/LoginView.vue`）**：
  - `BulkCollectView.vue` `pollJob()` 收到最新 `job` 后调用 `syncJobIntoHistory(job)` 原地更新 `jobs` 列表中的 `status`/`summary`/`total_duration_ms`/`finished_at`（缺失则插入队首），确保下方「最近采集记录」进度与上方实时一致；
  - `LoginView.vue` 默认预填账号由 `op1` 改为 `admin1`（保留 `op1`/`admin1` 双快捷登录卡片）。
- **验收状态（W35.8 已入库 `1c922dd`，`v1.1.0` 已入库 `e83c6f4`）**：`tests/test_w35_deterministic_bulk_collect.py`（19/19）+ `tests/test_w14_redteam_sealing.py`（10/10）共 `29 passed`（43.00s）；前端 `vue-tsc` 0、`vitest run` `40 files / 163 passed`（12.00s，含 `w35_bulk_collect.spec.ts` 10/10 与 `w18` 禁用词 0 命中）、`vite build` 通过（3.32s）；24 份实机采集 24/24 成功（3m52s）。

## 78. W35.9 批量直采弱网适配环境变量与串行调度

> 保持 `APP_VERSION = "1.1.0"`、PG `24` 表、零新依赖；不触碰 W14 冻结安全模块；不改 REST 路径与响应体结构，默认行为与原高速并发模式 100% 一致。

- **5 项环境变量可控参数（`core/settings.py`, `docker-compose.prod.yml`, `deploy/.env.docker.example`）**：
  - `BULK_COLLECT_SERIAL_SYSTEMS`（`bulk_collect_serial_systems`，默认 `0`/`False`；设 `1` 时 BI → POS → EC 顺序串行执行，且 BI 内先 FineReport 后 FineBI）；
  - `BULK_COLLECT_FINEBI_CONCURRENCY`（`bulk_collect_finebi_concurrency`，默认 `3`；弱网可设为 `1`）；
  - `BULK_COLLECT_PAGE_TIMEOUT_MS`（`bulk_collect_page_timeout_ms`，默认 `60000`；弱网可设为 `300000`，覆盖 FineBI / POS / EC 的 `page.goto` 与 `wait_for_selector` 及导航等待）；
  - `BULK_COLLECT_LOGIN_TIMEOUT_SEC`（`bulk_collect_login_timeout_sec`，默认 `35`；弱网可设为 `180`）；
  - `BULK_COLLECT_LOGIN_MAX_ATTEMPTS`（`bulk_collect_login_max_attempts`，默认 `3`；弱网可设为 `5`）。
- **直采调度接入（`core/direct_collector.py`）**：
  - 新增 `resolve_bulk_collect_runtime_options(settings, ...)` 解析有效运行时配置；`run_collect_batch()` 透传超时与重试参数至 `_login_bi()`/`_login_pos()`/`_login_ec()`/`_collect_finebi_dashboard()`，并按 `serial_systems` 决定三系统串行或错峰并发。
- **验收状态（W35.9 已入库 `45913ac`，按 W35.2 分层门禁）**：`tests/test_w35_deterministic_bulk_collect.py`（21/21）+ `tests/test_w33_version_and_bind_mount_deploy.py`（4/4）+ `tests/test_w14_redteam_sealing.py`（10/10）共 `35 passed`（31.83s）；双 Compose `config --quiet` 均返回 `0`；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0`、`git diff --check` = 0、`APP_VERSION="1.1.0"`。

## 79. W35.10 批量直采默认参数收口与跨机只读 `X-API-Key` 鉴权

> 保持 `APP_VERSION = "1.1.0"`、PG `24` 表、零新依赖；不触碰 W14 冻结安全模块；不改既有 Bearer JWT 响应体与路由路径，仅收口 W35.9 默认值并在 6 个只读批量直采接口上新增跨机 `X-API-Key` 鉴权。

- **全仓默认值收口（`core/settings.py`, `core/direct_collector.py`, `.env.example`, `deploy/.env.docker.example`, `deploy/.env.docker.dev.example`, `docker-compose.yml`, `docker-compose.prod.yml`）**：
  - `BULK_COLLECT_SERIAL_SYSTEMS`（`bulk_collect_serial_systems`，默认 `0`/`False`）；
  - `BULK_COLLECT_FINEBI_CONCURRENCY`（`bulk_collect_finebi_concurrency`，默认 `3`）；
  - `BULK_COLLECT_PAGE_TIMEOUT_MS`（`bulk_collect_page_timeout_ms` / `DEFAULT_PAGE_TIMEOUT_MS`，默认 `300000`）；
  - `BULK_COLLECT_LOGIN_TIMEOUT_SEC`（`bulk_collect_login_timeout_sec` / `DEFAULT_LOGIN_TIMEOUT_SEC`，默认 `180` / `180.0`）；
  - `BULK_COLLECT_LOGIN_MAX_ATTEMPTS`（`bulk_collect_login_max_attempts` / `DEFAULT_LOGIN_MAX_ATTEMPTS`，默认 `5`）；
  - 三份 `.env` 模板的中文说明均单独成行写在变量上方，严禁行尾 `#` 注释。
- **跨机只读 API Key 配置与最小权限边界（`core/settings.py`, `backend/bulk_collector.py`）**：
  - `AppSettings` 新增 `bulk_collect_read_api_key: SecretStr`（`BULK_COLLECT_READ_API_KEY`，默认空串不启用，零明文回显）与 `bulk_collect_read_api_tenant_id: str`（`BULK_COLLECT_READ_API_TENANT_ID`，默认 `"tenant_a"`）；
  - `backend/bulk_collector.py` 新增 `BulkCollectReadCaller` 与 `authenticate_bulk_collect_read_request`（`hmac.compare_digest` 恒定时间比对，同步写 `request.state.traffic_*`，`actor_role="API_KEY_READ"`），仅挂载在以下 6 个只读接口（保留原有 Bearer JWT 兼容；其他写接口及所有非白名单路由保持 `authenticate_bearer_request` 拒绝 `X-API-Key`）：
    - `GET /api/v1/bulk-collect/latest`
    - `GET /api/v1/bulk-collect/jobs`
    - `GET /api/v1/bulk-collect/jobs/{job_id}`
    - `GET /api/v1/bulk-collect/jobs/{job_id}/manifest`
    - `GET /api/v1/bulk-collect/jobs/{job_id}/files/{report_key}`
    - `GET /api/v1/bulk-collect/jobs/{job_id}/archive.zip`
  - `BulkCollectorService.get_latest_job` / `list_jobs` / `get_job` 向后兼容新增可选参数 `allow_tenant_read: bool = False`，使租户级只读 Key 可读取所绑租户下的全部直采批次，同时保持跨租户 `404` 隔离与 Bearer `USER` 归属隔离不变。
- **验收状态（W35.10 已入库 `05345c0`，按 W35.2 分层门禁）**：`W35`（22/22）+ `W33`（4/4）+ `W22`（5/5）+ `W08`（14/14）+ `W14` 红队（10/10）共 `55 passed`（38.51s），`W01` 配置网关 `11 passed`（0.29s）；双 Compose `config --quiet` 均返回 `0`；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0`、`git diff --check` = 0、`APP_VERSION="1.1.0"`。

## 80. W35.11 批量直采定时自动采集调度与页面可视化配置

> 保持 `APP_VERSION = "1.1.1"`、PG `24` 表不新增表、零新依赖；不触碰 W14 冻结安全模块；保持 W35.10 只读 `X-API-Key` 仅放行 6 个只读路由的最小权限边界不变。

- **配置与调度生命周期（`core/settings.py`, `backend/app.py`, `.env.example`, `deploy/.env.docker*.example`, `docker-compose*.yml`）**：
  - `AppSettings` 新增 `bulk_collect_scheduler_enabled: bool = False`（环境变量 `BULK_COLLECT_SCHEDULER_ENABLED`，代码默认关闭避免污染 pytest 单测；双 Compose 与三份 `.env` 模板默认 `1` 开启）；
  - `backend/app.py::_lifespan` 在 `cfg.bulk_collect_scheduler_enabled=True` 时自动调用 `ctx.bulk_collector.start_scheduler()`，停机 `finally` 中调用 `stop_scheduler()` 优雅释放后台任务。
- **定时配置模型、跨月推导与文件持久化（`backend/bulk_collector.py`）**：
  - 纯函数：`resolve_scheduled_target_month(now=None, *, strategy="auto_t_minus_1") -> str`（北京时间 1 号推上月含跨年 1 月 1 日→上年 12 月，2 号起推当月）、`normalize_schedule_run_times(raw_times) -> list[str]`（严格 `HH:MM` 校验、去重排序、限制 1–4 个）、`compute_next_run_at(run_times, *, enabled, last_slot_key=None, now=None) -> str | None`；
  - 请求契约（`ConfigDict(extra="forbid")`）：`BulkScheduleCredentialsPayload`、`BulkCollectScheduleUpdateRequest`（`enabled`、`run_times` 默认 `["09:30", "16:30"]`、`area_code` 默认 `"QY1201"`、`credentials` 仅存 ID 引用、`month_strategy="auto_t_minus_1"`）；
  - 持久化至 `<data_dir>/bulk_collect_schedules/<tenant_id>.json`（原子写入、UTF-8 LF、零明文），随 `BulkCollectorService.__init__` 自动重载；
  - `BulkCollectorService` 新增 `tick_schedules(now=...)`、`start_scheduler()`、`stop_scheduler()`、`get_schedule_dict()`、`save_schedule()`、`trigger_schedule_run_now()` 与 `find_running_job()`：同日同 `HH:MM` 槽位仅触发一次（持久化 `last_slot_key`），租户已有运行中作业时跳过并记录 `last_status="skipped_running"`，作业终态自动回写 `last_status` 与 `last_message`。
- **新增 3 个 REST 接口（均强制 Bearer JWT，拒绝 `X-API-Key` 返回 `401`）**：
  - `GET /api/v1/bulk-collect/schedule`（`PERM_TASK_READ`）：返回当前租户定时配置、最近执行状态与下次预计触发时间（北京时间）；
  - `PUT /api/v1/bulk-collect/schedule`（仅 `ADMIN`）：保存定时配置，启用态前置校验 `bi/pos/ec` 三个托管账号均存在、有效且属于当前租户；
  - `POST /api/v1/bulk-collect/schedule/run-now`（仅 `ADMIN`）：按当前定时配置与跨月规则立即试跑一次，已有运行中作业返回 `409`。
- **前端可视化卡片（`frontend/src/{types/api.ts,api/bulk_collect.ts,views/BulkCollectView.vue}`）**：
  - `BulkCollectView.vue` 新增紧凑「定时自动采集」配置卡片（管理员可启用/停用、增删 1–4 个北京时间时刻、一键引用当前已选账号与区域、保存并立即试跑；普通用户仅只读展示，隐藏全部编辑按钮；禁用词 0 命中）。
- **验收状态（W35.11 已通过分层门禁）**：后端 `W35`（22/22）+ `W35.11`（5/5）+ `W33`（4/4）+ `W14` 红队（10/10）共 `41 passed`（20.22s）；前端 `vue-tsc` 0 错误、`vitest` `40 files / 164 passed`（12.15s，含 `w35_bulk_collect` 11/11 与 `w18` 7/7 禁用词 0 命中）、`vite build` 通过（3.55s）；双 Compose `config --quiet` 均返回 `0`；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0`、`git diff --check` = 0、`APP_VERSION="1.1.1"`。

## 81. W35.12 批量直采双层容错重试与完整批次发布加固（随 V1.1.3 发布）

> 已入库 `4e53b1c`（功能封卡时冻结 `1.1.2`，现随 `V1.1.3` 正式发版升号，PG `24` 表不新增/不改表结构、零新依赖、不触碰 W14 冻结安全模块与 `RetailInsight-Agent` 目录；保持 W35.10 只读 `X-API-Key` 仅放行 6 个只读路由的最小权限边界不变）。

- **配置项与编排透传（`core/settings.py`, `.env.example`, `deploy/.env.docker*.example`, `docker-compose*.yml`）**：
  - `BULK_COLLECT_REPORT_MAX_ATTEMPTS`（`bulk_collect_report_max_attempts`，默认 `3`，范围 `1..5`）：单表最大尝试次数；
  - `BULK_COLLECT_RETRY_BACKOFF_SEC`（`bulk_collect_retry_backoff_sec`，默认 `"5,15"`）：单表失败递增退避秒数（逗号分隔非负有限浮点数）；
  - `BULK_COLLECT_AUTO_RETRY_ROUNDS`（`bulk_collect_auto_retry_rounds`，代码默认 `0` 以保持单测确定性，双 Compose 与 `.env` 模板默认 `2`，范围 `0..5`）：批次 `partial_failed` 自动延迟补采最大轮数；
  - `BULK_COLLECT_AUTO_RETRY_DELAYS_SEC`（`bulk_collect_auto_retry_delays_sec`，默认 `"60,180"`）：每轮批次自动延迟补采等待秒数。
- **单表递增退避重试（`core/direct_collector.py`）**：
  - 新增 `DEFAULT_REPORT_MAX_ATTEMPTS = 3`、`DEFAULT_RETRY_BACKOFF_SEC = (5.0, 15.0)`、`parse_retry_delays_sec()` 与 `resolve_bulk_collect_retry_options()`（保持 `resolve_bulk_collect_runtime_options()` 5 键向后兼容）；
  - `run_collect_batch()` 参数 `max_attempts: int | None = None`、`retry_backoff_sec: str | Sequence[float | int] | None = None`，`_run_spec()` 首试成功零等待，失败按递增退避睡眠后再重试。
- **批次结束自动延迟补采、`pending` 兜底重试与 `complete_only` 过滤（`backend/bulk_collector.py`）**：
  - `BulkJob` 与 `manifest.json` 扩展字段新增 `auto_retry_count: int`、`auto_retry_max: int`、`auto_retry_scheduled_at: str | None`（启动磁盘重载时 `auto_retry_scheduled_at` 复位 `None`）；
  - `_run_job()` 非人工中断结束为 `partial_failed`、存在非 `success` 表、`auto_retry_count < eff_auto_retry_rounds` 且内存中仍持有三套 `credential_ids` 时，排程可随 `cancel_job` / `retry_job` / `delete_job` / `stop_scheduler` 安全取消的延迟任务，原地复用同一 `job_id` 仅重采未成功项并累计 `prior_duration_ms`；
  - `POST /api/v1/bulk-collect/jobs/{job_id}/cancel` 同步支持取消 `partial_failed` 倒计时态的自动补采排程（保留 `partial_failed` 与已成功结果）；
  - `retry_job(mode="failed_only")` 覆盖终态下所有 `status != "success"` 报表（含异常残留 `pending`）；
  - `GET /api/v1/bulk-collect/latest` 与 `BulkCollectorService.get_latest_job()` 新增查询参数 `complete_only: bool = Query(default=False)`（默认 `False` 向后兼容；设为 `True` 时严格要求 `job.status == "completed"` 且 `summary["total"] > 0` 且 `summary["success"] == summary["total"]` 且无待触发自动补采，跳过 `partial_failed` 与半成品批次，Bearer JWT 与只读 `X-API-Key` 均生效）。
- **前端展示与兜底重试（`frontend/src/{types/api.ts,views/BulkCollectView.vue}`）**：
  - `BulkCollectJob` 补齐 `auto_retry_count?`/`auto_retry_max?`/`auto_retry_scheduled_at?`；`hasRetryableItems` 终态覆盖所有 `status !== 'success'`（含残留 `pending`）；进度栏展示「第 X/Y 轮自动补采已排程 / 进行中」徽章与横幅，倒计时期间保持轮询衔接并支持手动点击「立即重试失败项」或「取消自动补采」（禁用词 0 命中）。
- **验收状态（W35.12 已入库 `4e53b1c`）**：后端 `tests/test_w35*.py -v` **`34 passed`**（36.70s，含 W35.12 7/7、W35.11 5/5、W35 22/22），SQLite 16 核并发全量 **`354 passed, 0 failed, 0 skipped`**（84.55s，含 W14 R1–R10 10/10 与 W33 4/4）；前端 `vue-tsc --noEmit` 0 错误、`vitest run` **`40 files / 165 passed`**（25.25s，含 `w35_bulk_collect` 12/12 与 `w18` 7/7 禁用词 0 命中）、`vite build` 通过（9.74s）；双 Compose `config --quiet` 均为 `0`；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0`、`git diff --check` = 0、`APP_VERSION="1.1.2"`。

## 82. V1.1.3 正式发版升号（已入库 `147050c`）

> 按 `AGENTS.md` §3.6 单一清单同步递增版本号：`backend/version.py`、`frontend/package.json`（及 `package-lock.json` 顶层与 `packages[""]`）、`docker-compose.yml`、`docker-compose.prod.yml`、`install.sh` 统一为 `1.1.3`（严禁 `:latest` 或 `.env` 变量覆盖 tag）。PG `24` 表不新增/不改表结构，W14 冻结安全模块零改动，W35.10 只读 `X-API-Key` 6 路由最小权限边界不变。

- **当前版本**：`APP_VERSION = "1.1.3"`（`GET /health` `"version": "1.1.3"`，镜像 `weboperon-{browser-farm,app,nginx}:1.1.3`）。
- **核心新增能力**：汇总发布 `W35.12`（单表默认 3 次递增退避重试 `5s -> 15s`、`partial_failed` 自动延迟补采 `2` 轮 `60s -> 180s`、终态异常残留 `pending` 兜底重试、`GET /api/v1/bulk-collect/latest?complete_only=true` 完整批次过滤）。
- **全量发版门禁实测**：SQLite 16 核并发全量 **`354 passed, 0 failed, 0 skipped`**（83.35s）；PG16 实库单进程全量 **`43 passed, 0 failed, 0 skipped`**（168.21s，严格 **`24`** 表）；前端 `vue-tsc --noEmit` 0 错误、`vitest run` **`40 files / 165 passed`**（10.01s，禁用词 0 命中）、`vite build` 通过（`weboperon-cockpit@1.1.3`，6.08s）；双 Compose `config --quiet` 均返回 `0`；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0 BACKEND_PRINTS=0`、`git diff --check` = 0。
- **离线部署包**：`weboperon-deploy-1.1.3.tar.gz`（`884.98 MiB` / `927,970,452` 字节，SHA-256 `cf7f151399efa8729ddae53596b7a9520af2baa54c81c57652d168ce02c4e62e`），包内 `SHA256SUMS` 12/12 校验通过。

## 83. W35.13 批量直采按月留锚点与当月滚动窗口自动/手动磁盘清理

> 保持 `APP_VERSION = "1.1.3"` 冻结、PG `24` 表不改表结构、零新依赖、不触碰 W14 冻结安全模块与 `RetailInsight-Agent`；保持 W35.10 只读 `X-API-Key` 仅放行 6 个只读路由的最小权限边界不变（`POST /api/v1/bulk-collect/cleanup` 强制 Bearer JWT，拒绝 `X-API-Key` 返回 `401`）。

- **保留清理配置项与编排透传（`core/settings.py`, `.env.example`, `deploy/.env.docker*.example`, `docker-compose*.yml`）**：
  - `BULK_COLLECT_AUTO_CLEANUP_ENABLED`（`bulk_collect_auto_cleanup_enabled`，代码默认 `False` 以保持既有单测确定性；双 Compose 与 `.env` 模板默认 `1` 开启）；
  - `BULK_COLLECT_KEEP_CURRENT_MONTH`（`bulk_collect_keep_current_month`，默认 `3`，范围 `1..30`）：当月保留最新完整 24/24 批次份数；
  - `BULK_COLLECT_KEEP_HISTORY_MONTH`（`bulk_collect_keep_history_month`，默认 `1`，范围 `1..12`）：每个历史自然月保留最新完整 24/24 批次份数；
  - `BULK_COLLECT_INCOMPLETE_TTL_DAYS`（`bulk_collect_incomplete_ttl_days`，默认 `3`，范围 `0..90`）：残缺/失败/已中断终态批次保留天数。
- **保留策略规划与执行引擎（`backend/bulk_collector.py`）**：
  - `BulkCollectorService.plan_retention_cleanup()` 与 `execute_retention_cleanup(dry_run=True|False)` 按 `target_month` 分组区分北京时间当月与历史月，恪守 4 条防误删红线：①运行中/排队中/自动补采排程中绝不删除；②每个自然月最后仅存 1 份完整 `completed`（24/24）批次绝不删除；③当月至少留最新 `keep_current_month` 份、历史月至少留最新 `keep_history_month` 份；④每次磁盘删除均经 `ensure_no_symlink_escape` 防逃逸与共享目录防冲突校验；
  - `_run_job` 正常结束为完整 `completed`（24/24）且 `bulk_collect_auto_cleanup_enabled=True` 时自动执行 `execute_retention_cleanup(dry_run=False)`（异常捕获仅记 warning，绝不影响主采集结果）。
- **新增手动预览与一键清理接口（`backend/bulk_collector.py`）**：
  - `POST /api/v1/bulk-collect/cleanup`（`PERM_TASK_CANCEL`，Bearer JWT，`BulkCollectCleanupRequest(extra="forbid")` 接收 `{"dry_run": true|false}`）：管理员按租户清理、普通用户严格按归属仅清理本人批次，返回 `candidates`（含 `job_id`/`target_month`/`status`/`size_bytes`/`reason`）、`kept_count`、`reclaimable_bytes`、`deleted_count`、`deleted_job_ids`、`freed_bytes` 与 `policy`。
- **前端可视化预览清理交互（`frontend/src/{types/api.ts,api/bulk_collect.ts,views/BulkCollectView.vue}`）**：
  - 历史记录面板右上角新增「清理冗余批次」按钮，先调用 `dry_run: true` 预览待删明细与预计释放空间（无冗余时提示「当前没有可清理的冗余批次」），用户确认后调用 `dry_run: false` 执行清理并刷新列表（禁用词 0 命中）。
- **验收状态（W35.13 已入库 `04ea2f1`）**：后端 `tests/test_w35*.py -v` **`39 passed`**（32.95s，含 W35.13 5/5、W35.12 7/7、W35.11 5/5、W35 22/22），`W14` 红队 + `W33` **`14 passed`**（14.65s）；前端 `vue-tsc --noEmit` 0 错误、`vitest run`（`w35_bulk_collect` 13/13 + `w18` 7/7 禁用词 0 命中）**`20 passed`**（3.14s）、`vite build` 通过（`weboperon-cockpit@1.1.3`，2.75s）；双 Compose `config --quiet` 均为 `0`；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0 BACKEND_PRINTS=0`、`git diff --check` = 0、`APP_VERSION="1.1.3"`。

## 84. W35.14 安全与稳定性收口 + 批量直采实用增强（方案 B）

> 保持 `APP_VERSION = "1.1.3"` 冻结、PG `24` 表不新增/不改表结构、零新依赖、不触碰 W14 冻结安全模块（`core/safety_gate.py`、`core/credential_vault.py`、`core/domain_allowlist.py`）与 `RetailInsight-Agent` 目录、不接入外部 Webhook；保持 W35.10 只读 `X-API-Key` 仅放行 6 个只读路由的最小权限边界不变。

- **P0 安全 / 并发 / 资源防泄漏修复**：
  - **浏览器池（`core/browser_pool.py`）**：`AsyncBrowserPool.acquire()` 改为 `except BaseException:` 确保任务取消（`asyncio.CancelledError`）必定归还信号量；`_PlaywrightDriver.new_context()` 增加 `_reconnect_lock` + `is_connected()` 断连自动重建，且在 `route()`/`new_page()` 失败或取消时兜底 `await context.close()`；`release()` 对 `context.close()` 增加 `asyncio.wait_for(..., timeout=5.0)` 防僵死卡死回收器。
  - **批量直采路由线程安全收敛（`backend/bulk_collector.py`, `core/direct_collector.py`）**：将读写 `_jobs`/`_schedules`/`_auto_retry_tasks` 的路由统一改为 `async def` 收敛至主事件循环线程（`DELETE /jobs/{id}`、`POST /cleanup` 的 `shutil.rmtree` 与体积统计在内存状态隔离后经 `asyncio.to_thread` 卸载）；`_persist_schedule()` 与 `write_manifest_atomic()` 临时文件追加随机后缀防并发 `os.replace` 碰撞。
  - **自定义 `subdir` 永不覆写与共享目录删除防护（`core/direct_collector.py`, `backend/bulk_collector.py`）**：`resolve_batch_dir()` 始终将 `batch_id` 设为末级目录（`subdir` 非空时拼接为 `{clean_sub}/{clean_batch}`，限制 `subdir` 最多 5 层）；`delete_job(..., delete_files=True)` 若检测到与其他现存作业共享物理目录则跳过删目录并在响应 `warning` 字段明确提示。
  - **2GB `browser-farm` 内存瘦身与同租户并发互斥（`core/direct_collector.py`, `backend/bulk_collector.py`）**：三处 `_login_*` 将 `_BrowserGuard.install` 与 `new_page()` 移入 `try:` 内、成功取票后立即关闭登录页签、异常/取消兜底关闭 `context`；`_run_pos`、`_run_ec` 及仅 FineReport 的 `_run_bi` 在取票后立即 `context.close()` 再进 HTTP 下载；`create_job` 与 `retry_job` 入口增加同租户运行/排队互斥返回 HTTP `409`（保留跨租户并发与历史读取）。
  - **多区域锚点保护与自动清理权限收口（`backend/bulk_collector.py`）**：`_plan_retention_internal()` 按 `(month_key, area_code)` 双维分组保护各区域月度锚点；`_run_job()` 完工自动清理透传 `user_id=job.owner_user_id, role=job.actor_role`，禁止普通 `USER` 作业越权清理 `ADMIN`/定时留存锚点。
- **P1 跨年边界与稳定性修复**：
  - `_default_target_month(now=None)` 复用 `resolve_scheduled_target_month(..., strategy="auto_t_minus_1")`，消除每月 1 号与元旦默认月份 `422`；
  - `BulkJob` 与 `manifest.json` 持久化首次创建北京时间 `period_anchor_at`，自动补采与手动重采均显式锚定该时间窗，确保跨零点/跨月补采口径一致；
  - `run_collect_batch` 每次 `_emit()` 保留 `manifest_extra` 作业元数据不抹空；`stop_scheduler()` 取消并限时等待在途 `_tasks`（超时标 `cancelled` 落盘）；`reload_from_disk()` 将重启遗留未终态清单转为 `failed`（`error="服务重启中断"`）并支持最高 7 级目录扫描；`_trim_jobs()` 淘汰旧记录时保留各 `(tenant_id, target_month, area_code)` 最新完整 24/24 锚点；
  - `fetch_ec_report_http` 与 `_run_ec` 改用 `follow_redirects=False` + `_safe_http_get_with_redirects()`（最多 5 跳、每跳强制 `url_guard.check()`、跨源跳转剥离 `Cookie`/`Authorization`）；
  - `_run_job()` 异常/超时分支若 `summary["success"] > 0` 保底置 `partial_failed`；
  - 显式区域映射 `AREA_CODE_TO_REGION_NAME = {"QY1201": "东北区域"}` + `resolve_region_name()`，未登记区域码在 `create_job` / `save_schedule` 直接返回 HTTP `422`；
  - `BulkCollectView.vue` `pollJob` 增加 `isUnmounted` + `pollSeq` 代次防护及非 `401/404` 瞬时抖动 `3s -> 5s -> 10s` 退避重试与「重新连接」按钮。
- **P2 运维优化**：
  - `BulkCollectView.vue`：当 `!scheduleInfo.scheduler_enabled` 展示黄色告警条提示 `BULK_COLLECT_SCHEDULER_ENABLED=0`；进度表 `attempts > 1` 展示「第 N 次」徽章；`handleLogout()` 补调 `useCockpitStore().resetWorkspace()`；
  - `core/direct_collector.py` / `core/settings.py` / `.env*` / `docker-compose*.yml`：FineBI 下载优先落 `batch_dir` `.part` 临时文件并纳入 `try...finally` 清理；新增 `BULK_COLLECT_JOB_MAX_DURATION_SEC`（`bulk_collect_job_max_duration_sec`，默认 `3600`，范围 `30..86400`）单批次总超时保护。
- **方案 B 实用增强（零改表）**：
  - **单表精准重采与跨重启凭据补填**：`manifest.json` 仅持久化托管账号 ID 引用 `credential_ids`（零明文密码），`reload_from_disk()` 自动恢复；`POST /api/v1/bulk-collect/jobs/{job_id}/retry`（`BulkCollectRetryRequest`）新增可选 `report_keys: list[str] | None` 与可选 `credentials: BulkCredentialsPayload | None`（凭据解析顺序：请求体显式补填 → 作业记录 `credential_ids` → 当前租户定时配置账号回退 → 无账号返回 `409`）；前端进度表每行操作列新增「重采」按钮（运行中禁用）。
  - **0 数据行预警 + `period_window` + `/latest` 磁盘核验**：单表解析 `row_count <= 1` 时保持 `status="success"` 契约不变并写入 `data_warning = "EMPTY_DATA_ROWS"`（前端黄色高亮「仅表头无数据行」）；`manifest.json` 与 `BulkJob.to_dict()` 透出只读 `period_window`（`current_start`/`current_end`/`prior_start`/`prior_end`/`natural_month_end`）；`get_latest_job(complete_only=True)` 额外核验 24 份目标文件在磁盘 `is_file()` 真实存在，跳过缺文件脏索引。
- **验收状态（W35.14 已入库 `8f04fba`）**：SQLite 16 核并发全量 **`367 passed, 0 failed, 0 skipped`**（81.90s，含 `W35.14` 8/8、`W35.13` 5/5、`W35.12` 7/7、`W35.11` 5/5、`W35` 22/22、`W03` 8/8、`W14` R1–R10 10/10、`W33` 4/4）；PG16 实库单进程全量 **`43 passed, 0 failed, 0 skipped`**（118.53s，严格 **`24`** 表）；前端 `vue-tsc --noEmit` 0 错误、`vitest run` **`40 files / 167 passed`**（11.00s，含 `w35_bulk_collect` 14/14 与 `w18` 7/7 禁用词 0 命中）、`vite build` 通过（`weboperon-cockpit@1.1.3`，2.81s）；双 Compose `config --quiet` 均返回 `0`；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0 BACKEND_PRINTS=0`、`git diff --check` = 0、`APP_VERSION="1.1.3"`。

## 85. W35.15 新增 4409 券使用开发门店报表直采（25 表）与月份输入自动补零兼容

> 保持 `APP_VERSION = "1.1.3"` 冻结、PG `24` 表不新增/不改表结构、零新依赖、不触碰 W14 冻结安全模块与 `RetailInsight-Agent` 目录；保持 W35.10 只读 `X-API-Key` 6 路由最小权限边界不变。

- **新增 `bi_4409_current` 报表直采（`core/direct_collector.py`）**：
  - 在 `REPORT_CATALOG` 中紧邻 `bi_4411_current` 新增 `ReportSpec`：`report_key="bi_4409_current"`、`name="4409-券使用-开发门店及券类别"`、`system="bi_finereport"`、`period="current"`、`area_policy="region"`、`file_stem="4409_券使用_开发门店及券类别"`、`entry_id="ba9a5f9c-8eec-48d9-8635-4489410e78a1"`（对应入口 URL `https://fbi.eeka.com:47797/webroot/decision/v10/entry/access/ba9a5f9c-8eec-48d9-8635-4489410e78a1`）、`engine="v10"`；
  - 新增 `_normalize_bi_entry_id()` 与 `_build_bi_entry_url()` 统一兼容纯 UUID 与完整 `entry/access` URL（杜绝重复拼接前缀），并在 `_fr_params_for()` 注册 `ba9a5f9c-8eec-48d9-8635-4489410e78a1` 走 FineReport v10 参数提交与导出接口；
  - 标准表清单总数由 `24` 扩展为 **`25`**（FineReport `12` / FineBI `9` / POS `1` / EC `3`，其中区域过滤表 `16` 份，`GET /api/v1/bulk-collect/catalog` 动态返回 `total: 25`）。
- **动态清单口径与历史 `24/24` 批次向后兼容（`backend/bulk_collector.py`）**：
  - `_is_job_complete_24` 更名为 `_is_job_complete`（保留 `_is_job_complete_24` 向后兼容别名），严格按批次自身 `summary["total"]`（回退 `len(job.reports)`）与 `success == total > 0` 判定完整批次；
  - 历史已落盘的 `24/24` 终态清单在 `reload_from_disk()`、按月锚点保留清理（`plan_retention_cleanup`/`execute_retention_cleanup`）与 `GET /api/v1/bulk-collect/latest?complete_only=true` 中仍正常识别为完整批次并受保护。
- **前端月份输入自动补零兼容（`frontend/src/views/BulkCollectView.vue`）**：
  - 新增 `normalizeTargetMonthInput()`，允许用户输入 `YYYY-M`（如 `2026-9`、`2026-1`～`2026-9`）并立即放行提交按钮，在输入框失焦（`@blur`）或点击提交时自动补零为标准 `YYYY-MM`（如 `2026-09`、`2026-01`）发往后端（后端 API 契约仍保持严格 `YYYY-MM`）；非法月份（如 `2026-0`、`2026-13`、`2026/9`）继续拦截禁用提交；
  - 目录回退徽章与副标题同步使用 `DEFAULT_CATALOG_TOTAL = 25`（优先动态展示 `catalog?.total`）。
- **验收状态（W35.15 已入库 `3162feb`）**：SQLite 16 核并发全量 **`368 passed, 0 failed, 0 skipped`**（87.13s，含新增 `test_w35_23` 4409 v10 导出与历史 24/24 兼容及 `W14` R1–R10 10/10）；前端 `vue-tsc --noEmit` 0 错误、`vitest run` **`40 files / 168 passed`**（11.42s，含 `w35_bulk_collect` 15/15 与 `w18` 7/7 禁用词 0 命中）、`vite build` 通过（`weboperon-cockpit@1.1.3`，3.19s）；双 Compose `config --quiet` 均返回 `0`；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0 BACKEND_PRINTS=0`、`git diff --check` = 0、`APP_VERSION="1.1.3"`。

## 86. W35.16 历史批次通用「一键补采新增表」与列表折叠/按年筛选/多维排序

> 保持 `APP_VERSION = "1.1.3"` 冻结、PG `24` 表不新增/不改表结构、零新依赖、不触碰 W14 冻结安全模块与 `RetailInsight-Agent` 目录；保持 W35.10 只读 `X-API-Key` 6 路由最小权限边界不变（`POST /jobs/{id}/retry` 强制 Bearer JWT）。

- **后端通用「补采新增目录表」能力（`backend/bulk_collector.py`）**：
  - `BulkJob.missing_catalog_keys()` + `BulkJob.to_dict()` 新增只读字段 `missing_catalog_keys: list[str]`，按 `[spec.report_key for spec in REPORT_CATALOG if spec.report_key not in existing_keys]` 动态计算（后续目录扩展至 26/27 表自动识别）；
  - `BulkCollectRetryRequest.mode` 扩展为 `Literal["failed_only", "all", "missing_catalog"]`：
    - `retry_job(..., mode="missing_catalog")` 计算缺失表清单（为空返回 HTTP `409`「当前批次已包含全部最新目录报表」）；
    - 按原批次 `target_month` / `area_code` / `period_anchor_at` 为缺失表追加 `new_item_state()` 至 `job.reports`，通过 `only_report_keys=missing_keys` 仅采集新增表（不重跑已成功旧表），原地写入同一 `batch_dir` 并原子更新 `manifest.json`（如 24/24 自然升级至 25/25）；
    - 凭据解析优先级沿用「请求体显式补填 → 作业持久化 `credential_ids` → 租户定时配置账号兜底」，全程归属/租户隔离并拒绝只读 `X-API-Key`（`401`）。
- **前端折叠展开、年份筛选、多维排序与一键补采按钮（`frontend/src/{types/api.ts,api/bulk_collect.ts,views/BulkCollectView.vue}`）**：
  - `BulkCollectJob` 补齐 `missing_catalog_keys?: string[]`，`BulkCollectRetryMode` 新增 `'missing_catalog'`，`fetchBulkCollectJobs` 默认拉取上限提升至 `100` 以覆盖多年度历史记录；
  - 切换或空闲加载历史终态批次时「采集进度」默认折叠 25 表长清单（保留摘要与进度条，点击「展开详情」查看），运行/补采/新发起任务自动保持展开；「最近采集记录」标题栏新增「收起 / 展开」切换按钮；
  - 「最近采集记录」标题栏新增年份下拉筛选（全部年份 / 按记录自动提取年份）与三态排序切换（默认「目标月份倒序（同月按创建时间倒序）」，可选「采集时间倒序」「目标月份正序」）；
  - 终态批次 `missing_catalog_keys.length > 0` 时，在进度卡片顶部与历史记录行右侧展示「补采新增表（+N）」按钮，点击调用 `mode: "missing_catalog"` 原地补齐并自动展开跟踪（禁用词 0 命中）。
- **验收状态（W35.16 已入库 `2349e41`）**：SQLite 16 核并发全量 **`371 passed, 0 failed, 0 skipped`**（96.98s，含新增 `tests/test_w35_16_backfill_missing_catalog.py` 3/3、`W35*` 51/51、`W14` R1–R10 10/10、`W33` 4/4）；前端 `vue-tsc --noEmit` 0 错误、`vitest run` **`40 files / 169 passed`**（16.99s，含 `w35_bulk_collect` 16/16 与 `w18` 7/7 禁用词 0 命中）、`vite build` 通过（`weboperon-cockpit@1.1.3`，2.77s）；双 Compose `config --quiet` 均返回 `0`；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0 BACKEND_PRINTS=0`、`git diff --check` = 0、`APP_VERSION="1.1.3"`。

## 87. V1.1.4 正式发版升号（已入库 `cb2fc4b`）

> 按 `AGENTS.md` §3.6 单一清单同步递增版本号：`backend/version.py`、`frontend/package.json`（及 `package-lock.json` 顶层与 `packages[""]`）、`docker-compose.yml`、`docker-compose.prod.yml`、`install.sh` 统一为 `1.1.4`（严禁 `:latest` 或 `.env` 变量覆盖 tag）。PG `24` 表不新增/不改表结构，W14 冻结安全模块零改动，W35.10 只读 `X-API-Key` 6 路由最小权限边界不变。

- **当前版本**：`APP_VERSION = "1.1.4"`（`GET /health` `"version": "1.1.4"`，镜像 `weboperon-{browser-farm,app,nginx}:1.1.4`）。
- **核心新增能力**：汇总发布 `W35.13~W35.16`（25 表扩展与历史批次通用「一键补采新增表」、按月留锚点 + 当月滚动窗口自动与手动预览磁盘清理、红队安全稳定性加固与单表精准重采、跨年 1 号默认月份修复、仅表头预警与 `period_window` 透出、单数字月份自动补零及进度/历史折叠按年筛选排序）。
- **全量发版门禁实测**：SQLite 16 核并发全量 **`371 passed, 0 failed, 0 skipped`**（106.18s）；PG16 实库单进程全量 **`43 passed, 0 failed, 0 skipped`**（180.16s，严格 **`24`** 表）；前端 `vue-tsc --noEmit` 0 错误、`vitest run` **`40 files / 169 passed`**（10.30s，禁用词 0 命中）、`vite build` 通过（`weboperon-cockpit@1.1.4`，6.49s）；双 Compose `config --quiet` 均返回 `0`；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0 BACKEND_PRINTS=0`、`git diff --check` = 0。
- **离线部署包**：`weboperon-deploy-1.1.4.tar.gz`（`885.13 MiB` / `928,127,746` 字节，SHA-256 `4c297ef48d0aeb18d55741ce512f9e087b1fa18ad1e543b5267d97d1ac46f251`），包内 `SHA256SUMS` 12/12 校验通过。

## 88. W35.17 历史列表「仅表头无数据」黄标预警外显与原生串行「一键补采全部缺失月」队列

> 保持 `APP_VERSION = "1.1.4"` 冻结、PG `24` 表不新增/不改表结构、零新依赖、不触碰 W14 冻结安全模块与 `RetailInsight-Agent` 目录；保持 W35.10 只读 `X-API-Key` 6 路由最小权限边界不变（新增 3 个批量补采队列端点均强制 Bearer JWT + `PERM_TASK_CREATE`，拒绝 `X-API-Key` 返回 `401`）。

- **历史批次「仅表头无数据」汇总外显（`backend/bulk_collector.py`, `frontend/src/{types/api.ts,views/BulkCollectView.vue}`）**：
  - `BulkJob.empty_data_report_names()` + `BulkJob.to_dict()` 新增只读字段 `empty_data_count: int` 与 `empty_data_reports: list[str]`，统计 `status == "success"` 且 `data_warning == "EMPTY_DATA_ROWS"`（或兼容历史旧清单 `row_count is not None and row_count <= 1`）的报表中文名列表（排除 `failed` 等非成功态）；
  - 前端 `BulkCollectView.vue`「最近采集记录」折叠列表中，当 `empty_data_count > 0` 时直接渲染黄色预警徽章（`N 表无数据`），`title` 悬停展示具体空数据表名（`仅表头无数据行：...`），同时在进度卡片顶部外显，无需展开明细即可第一时间发现。
- **原生后端串行队列「一键补采全部缺失月」（`backend/bulk_collector.py`, `frontend/src/{types/api.ts,api/bulk_collect.ts,views/BulkCollectView.vue}`）**：
  - 新增 3 个 Bearer JWT + `PERM_TASK_CREATE` 路由（只读 `X-API-Key` 均 `401` 拦截）：
    - `POST /api/v1/bulk-collect/backfill-missing-all`（`BulkCollectBackfillAllRequest(extra="forbid")`，可选传 `credentials`）：扫描当前租户（非 `ADMIN` 严格仅限本人作业）全部终态历史记录，按 `(target_month, area_code)` 去重跳过已有 `completed` 且 `missing_catalog_keys == []` 的月份，其余缺失月各取最新一条按月份倒序组成串行队列；与正在运行的单次采集/批量补采互斥返回 `409`；无缺失月返回 `409`「当前所有月份均已包含最新目录报表」；后台严格逐月等待上一笔 `mode="missing_catalog"` 跑至终态（并清除单月延迟自动补采定时器）后再启下一笔，严禁并发拉起多个浏览器，单月失败仅记错并继续下一月；
    - `GET /api/v1/bulk-collect/backfill-missing-all/status`：返回当前租户批量补采队列状态（`running`/`total`/`completed_count`/`failed_count`/`cancelled_count`/`pending_count`/`current_month`/`current_job_id`/`items`，非发起人 `USER` 隔离返回空态）；
    - `POST /api/v1/bulk-collect/backfill-missing-all/cancel`：中止剩余未开始队列并同时向当前在跑月发送 cancel 信号（非发起人 `USER` 返回 `403`）；`stop_scheduler()` 停机时同步安全取消所有运行中的批量补采队列；`tick_schedules()`、`create_job()`、`retry_job()`、`delete_job()` 与自动保留清理同步纳入队列保护与防重入互斥。
  - 前端 `BulkCollectView.vue` 历史顶栏按 `(target_month, area_code)` 去重展示「一键补采全部缺失月（N 个月）」按钮；队列运行中展示轻量串行进度条（如 `正在顺序补采 3/11：2026-09`）与「中止队列」按钮，支持自动轮询刷新与 `isUnmounted` 卸载清理（禁用词 0 命中）。
- **验收状态（W35.17 已入库 `1149bbf`）**：SQLite 16 核并发全量 **`374 passed, 0 failed, 0 skipped`**（128.64s，含新增 `tests/test_w35_17_empty_badge_and_batch_backfill.py` 3/3、`W35*` 54/54、`W14` R1–R10 10/10、`W33` 4/4）；PG16 实库单进程全量 **`43 passed, 0 failed, 0 skipped`**（186.76s，严格 **`24`** 表）；前端 `vue-tsc --noEmit` 0 错误、`vitest run` **`40 files / 170 passed`**（10.65s，含 `w35_bulk_collect` 17/17 与 `w18` 7/7 禁用词 0 命中）、`vite build` 通过（`weboperon-cockpit@1.1.4`，10.53s）；双 Compose `config --quiet` 均返回 `0`；`BOM=0 CRLF=0 NO_NL=0 CORE_PRINTS=0 BACKEND_PRINTS=0`、`git diff --check` = 0、`APP_VERSION="1.1.4"`。

## 89. V1.1.5 正式发版升号（当前版本）

> 按 `AGENTS.md` §3.6 单一清单同步递增版本号：`backend/version.py`、`frontend/package.json`（及 `package-lock.json` 顶层与 `packages[""]`）、`docker-compose.yml`、`docker-compose.prod.yml`、`install.sh` 统一为 `1.1.5`（严禁 `:latest` 或 `.env` 变量覆盖 tag）。PG `24` 表不新增/不改表结构，W14 冻结安全模块零改动，W35.10 只读 `X-API-Key` 6 路由最小权限边界不变。

- **当前版本**：`APP_VERSION = "1.1.5"`（`GET /health` `"version": "1.1.5"`，镜像 `weboperon-{browser-farm,app,nginx}:1.1.5`）。
- **核心新增能力**：正式发布 `W35.17`（`1149bbf`）：历史采集记录折叠列表与进度头部外显黄色 `N 表无数据` 预警徽章（悬浮查看具体仅表头无数据表名）；新增原生后端串行队列「一键补采全部缺失月」（`/api/v1/bulk-collect/backfill-missing-all`、`/status`、`/cancel`，强制 Bearer JWT + `PERM_TASK_CREATE`，拒绝只读 `X-API-Key` 返回 `401`），按 `(月份, 区域)` 去重跳过已满表月份、严格逐月串行补齐以保护 2GB `browser-farm` 内存，支持进度追踪与随时中止。
- **全量发版门禁实测**：SQLite 16 核并发全量 **`374 passed, 0 failed, 0 skipped`**（111.81s）；PG16 实库单进程全量 **`43 passed, 0 failed, 0 skipped`**（153.20s，严格 **`24`** 表）；前端 `vue-tsc --noEmit` 0 错误、`vitest run` **`40 files / 170 passed`**（12.13s，禁用词 0 命中）、`vite build` 通过（`weboperon-cockpit@1.1.5`，8.90s）；双 Compose `config --quiet` 均返回 `0`。
- **离线部署包**：`weboperon-deploy-1.1.5.tar.gz`（`885.14 MiB` / `928,134,578` 字节，SHA-256 `f54bd9560027cf7f4071c71d3c7ec3212be56a5523082791d8dde10bf62fc05d`），包内 `SHA256SUMS` 12/12 校验通过。
