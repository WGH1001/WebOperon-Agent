# INTERFACE · WebOperon-Agent 核心模块接口契约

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
  - `offpeak_enabled: bool = True`
  - `offpeak_start_hhmm: str = "02:00"`
  - `offpeak_end_hhmm: str = "08:00"`
  - `audit_frame_retention_days: int = 30`（`>= 1`）
  - `audit_max_disk_gb: Decimal = Decimal("10.00")`（`> 0`）
  - `audit_image_format: AuditImageFormat = "webp"`
  - `audit_image_quality: int = 75`（`1..100`）
  - `default_tier: TierMode = "balanced"`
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
