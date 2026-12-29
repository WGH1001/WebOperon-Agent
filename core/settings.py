# -*- coding: utf-8 -*-
"""W01 · 运行时配置与并发/审计存储参数化加载器（严禁写死硬件并发与路径）。"""
from __future__ import annotations

import math
import os
import re
from datetime import datetime, time, timedelta, timezone, tzinfo
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Literal, Mapping
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, Field, SecretStr, ValidationInfo, field_validator, model_validator

TierMode = Literal["fast", "balanced", "precision"]
AuditImageFormat = Literal["webp", "jpeg"]

_HHMM_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    val = raw.strip().lower()
    if val in {"1", "true", "yes", "on"}:
        return True
    if val in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean configuration value: {raw!r}")


def _parse_hhmm(raw: str) -> time:
    hh, mm = raw.split(":", 1)
    return time(hour=int(hh), minute=int(mm))


class AppSettings(BaseModel):
    """全局运行参数配置（并发席位、低谷调度窗与审计存储预算全参数化）。"""

    model_env: str = Field(default="demo")
    strict_inner_model_only: bool = Field(default=False)
    inner_model_extra_hosts: tuple[str, ...] = Field(default=())
    allow_proxy_fake_ip: bool = Field(default=False)
    llm_byok_timeout_sec: float = Field(default=180.0, gt=0.0, le=600.0)
    llm_transient_max_retries: int = Field(default=2, ge=0, le=5)
    llm_disable_thinking: bool = Field(default=False)
    llm_thinking_budget: int = Field(default=0, ge=0, le=32768)
    llm_plan_thinking_budget: int = Field(default=0, ge=0, le=32768)
    llm_heal_thinking_budget: int = Field(default=0, ge=0, le=32768)
    llm_param_fallback_cache: bool = Field(default=False)
    llm_structured_max_tokens: int = Field(default=0, ge=0, le=16384)
    llm_skip_plan_direct: bool = Field(default=False)
    axtree_include_offscreen: bool = Field(default=False)
    axtree_max_nodes: int = Field(default=260, ge=20, le=500)

    # W29.4 自适应异步等待与防假停滞配置
    wait_poll_interval_sec: float = Field(default=1.5, ge=0.05, le=10.0)
    wait_adaptive_max_sec: float = Field(default=30.0, ge=1.0, le=120.0)
    wait_max_consecutive_without_stagnation: int = Field(default=6, ge=1, le=30)

    # 服务器并发与 Chromium 实例池（4C8G 起步建议 1~2 并发，按服务器配置动态扩缩）
    browser_pool_max_sessions: int = Field(default=2, ge=1)
    max_parallel_subtasks: int = Field(default=3, ge=1, le=6)
    browser_headless: bool = Field(default=True)
    browser_ws_endpoint: str = Field(default="")
    browser_executable_path: str = Field(default="")
    browser_session_idle_ttl_sec: int = Field(default=300, ge=10)
    browser_session_max_age_sec: int = Field(default=1800, ge=30)
    browser_reap_interval_sec: int = Field(default=30, ge=1)

    # Credential Vault 凭证隔离保险柜与 L3 一次性审批签章配置
    vault_db_path: str = Field(default="data/vault/vault.db")
    vault_master_key_env: str = Field(default="VAULT_MASTER_KEY")
    approval_hmac_secret_env: str = Field(default="APPROVAL_HMAC_SECRET")
    safety_policy_path: str = Field(default="config/safety_policy.yaml")

    # 夜间低谷批量路由时段（北京时间 HH:MM）
    offpeak_enabled: bool = Field(default=True)
    offpeak_start_hhmm: str = Field(default="02:00")
    offpeak_end_hhmm: str = Field(default="08:00")
    timezone_name: str = Field(default="Asia/Shanghai")

    # 审计录像与截图帧存储治理
    audit_frame_retention_days: int = Field(default=30, ge=1)
    audit_max_disk_gb: Decimal = Field(default=Decimal("10.00"), gt=Decimal("0"))
    audit_image_format: AuditImageFormat = Field(default="webp")
    audit_image_quality: int = Field(default=75, ge=1, le=100)
    audit_frames_dir: str = Field(default="data/audit_frames")
    audit_db_path: str = Field(default="data/audit/audit.db")

    # 默认降级策略档位与预算配置
    default_tier: TierMode = Field(default="balanced")
    tier_budgets_path: str = Field(default="config/tier_budgets.yaml")

    # 后端多租户服务、流票据、直播画布与挂起超时释放配置（W08）
    backend_db_path: str = Field(default="data/backend/backend.db")
    upload_dir: str = Field(default="data/uploads")
    jwt_secret_key_env: str = Field(default="JWT_SECRET_KEY")
    jwt_expire_minutes: int = Field(default=480, ge=5)
    stream_ticket_ttl_sec: int = Field(default=60, ge=5)
    live_stream_interval_ms: int = Field(default=500, ge=200, le=5000)
    suspended_task_max_hold_sec: int = Field(default=900, ge=10)
    suspended_reap_interval_sec: int = Field(default=10, ge=1)
    cors_allowed_origins: tuple[str, ...] = Field(
        default=("http://127.0.0.1:5173", "http://localhost:5173")
    )
    max_upload_file_mb: int = Field(default=200, ge=1)

    # 轨迹蒸馏与 0-Token 混合回放独立存储配置（W10）
    distilled_scripts_dir: str = Field(default="data/distilled_scripts")
    task_source_trace_ttl_days: int = Field(default=30, ge=1)

    # PostgreSQL 16 生产持久化与连接池配置（W11；为空时回退本地/测试 SQLite；REDIS_URL 预留未接入）
    database_url: str = Field(default="")
    redis_url: str = Field(default="")
    db_pool_size: int = Field(default=5, ge=1)
    db_max_overflow: int = Field(default=10, ge=0)

    # 租户模型探活限流与超时参数（W12.5）
    model_probe_rate_limit_per_min: int = Field(default=10, ge=1)
    model_probe_timeout_sec: float = Field(default=5.0, ge=0.5, le=30.0)
    model_probe_max_models: int = Field(default=100, ge=1, le=500)

    # 批量队列调度、预算熔断与 PDF 导出独立并发配额（W13）
    batch_max_concurrency: int = Field(default=1, ge=1)
    batch_max_rows: int = Field(default=500, ge=0, le=100000)
    batch_row_max_retries: int = Field(default=2, ge=0, le=10)
    batch_offpeak_poll_interval_sec: int = Field(default=15, ge=1)
    batch_max_cost_rmb: Decimal = Field(default=Decimal("100.0000"), ge=Decimal("0.0000"))
    batch_parked_ttl_sec: int = Field(default=604800, ge=3600)
    export_pdf_max_concurrency: int = Field(default=1, ge=1, le=4)
    export_pdf_timeout_sec: int = Field(default=60, ge=10, le=300)

    # 初始管理员与演示快捷登录配置（W13.3 / W31：拆分 ADMIN_INITIAL_PASSWORD 与 SHOW_DEMO_LOGIN，
    # 与 MODEL_ENV 解耦，代码默认关闭快捷登录卡片，由部署环境 .env 自由开关）
    admin_initial_password: SecretStr = Field(default_factory=lambda: SecretStr(""))
    demo_login_enabled: bool = Field(default=False)
    demo_login_tenant_id: str = Field(default="tenant_a")
    demo_login_password: SecretStr = Field(default_factory=lambda: SecretStr(""))

    # W22 · 账户安全增强（代码默认 False 保既有回归，容器模板默认开启）与流量日志上限
    login_captcha_required: bool = Field(default=False)
    login_agreement_required: bool = Field(default=False)
    traffic_log_max_rows: int = Field(default=50000, ge=100, le=5000000)

    # W24 · 自由访问模式内网/回环开关（代码/开发默认 True，生产模板默认收紧为 0）
    free_browse_allow_private_ip: bool = Field(default=True)

    # W35.9 / W35.10 / W35.11 · 批量直采默认调度/超时参数、跨机只读 API Key 鉴权与定时调度器开关
    bulk_collect_serial_systems: bool = Field(default=False)
    bulk_collect_finebi_concurrency: int = Field(default=3, ge=1, le=6)
    bulk_collect_page_timeout_ms: int = Field(default=300000, ge=5000, le=600000)
    bulk_collect_login_timeout_sec: float = Field(default=180.0, ge=5.0, le=600.0)
    bulk_collect_login_max_attempts: int = Field(default=5, ge=1, le=10)
    bulk_collect_report_max_attempts: int = Field(default=3, ge=1, le=5)
    bulk_collect_retry_backoff_sec: str = Field(default="5,15")
    bulk_collect_auto_retry_rounds: int = Field(default=0, ge=0, le=5)
    bulk_collect_auto_retry_delays_sec: str = Field(default="60,180")
    bulk_collect_auto_cleanup_enabled: bool = Field(default=False)
    bulk_collect_keep_current_month: int = Field(default=3, ge=1, le=30)
    bulk_collect_keep_history_month: int = Field(default=1, ge=1, le=12)
    bulk_collect_incomplete_ttl_days: int = Field(default=3, ge=0, le=90)
    bulk_collect_job_max_duration_sec: int = Field(default=3600, ge=30, le=86400)
    bulk_collect_read_api_key: SecretStr = Field(default_factory=lambda: SecretStr(""))
    bulk_collect_read_api_tenant_id: str = Field(default="tenant_a")
    bulk_collect_scheduler_enabled: bool = Field(default=False)

    @model_validator(mode="after")
    def _validate_demo_login(self) -> "AppSettings":
        if self.demo_login_enabled:
            if not self.demo_login_tenant_id.strip():
                raise ValueError("DEMO_LOGIN_TENANT_ID must not be empty when DEMO_LOGIN_ENABLED=1")
            if len(self.demo_login_password.get_secret_value()) < 8:
                raise ValueError("DEMO_LOGIN_PASSWORD must be at least 8 characters when DEMO_LOGIN_ENABLED=1")
        return self

    @field_validator("batch_max_cost_rmb", mode="before")
    @classmethod
    def _validate_batch_max_cost(cls, value: object) -> Decimal:
        if isinstance(value, (bool, float)):
            raise ValueError("BATCH_MAX_COST_RMB 严禁使用 float/bool，请传入 Decimal 字符串")
        try:
            dec = value if isinstance(value, Decimal) else Decimal(str(value).strip())
        except (InvalidOperation, ValueError):
            raise ValueError(f"非法 BATCH_MAX_COST_RMB 配置: {value!r}") from None
        if not dec.is_finite() or dec < Decimal("0"):
            raise ValueError(f"BATCH_MAX_COST_RMB 必须为非负有限 Decimal，收到: {value!r}")
        return dec.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)

    @field_validator("bulk_collect_retry_backoff_sec", "bulk_collect_auto_retry_delays_sec", mode="before")
    @classmethod
    def _validate_retry_delays_csv(cls, value: object, info: ValidationInfo) -> str:
        default_val = "5,15" if info.field_name == "bulk_collect_retry_backoff_sec" else "60,180"
        raw = str(value if value is not None else "").strip()
        if not raw:
            return default_val
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        if not parts:
            return default_val
        normalized: list[str] = []
        for part in parts:
            try:
                sec = float(part)
            except ValueError:
                raise ValueError(f"{info.field_name} 必须为逗号分隔的非负秒数，收到: {value!r}") from None
            if not math.isfinite(sec) or sec < 0.0 or sec > 86400.0:
                raise ValueError(f"{info.field_name} 秒数须在 0..86400 范围内，收到: {value!r}")
            normalized.append(str(int(sec)) if sec.is_integer() else f"{sec:g}")
        return ",".join(normalized)

    @field_validator("bulk_collect_read_api_key", mode="before")
    @classmethod
    def _normalize_bulk_collect_read_api_key(cls, value: object) -> SecretStr:
        if isinstance(value, SecretStr):
            return SecretStr(value.get_secret_value().strip())
        if value is None:
            return SecretStr("")
        return SecretStr(str(value).strip())

    @field_validator("bulk_collect_read_api_tenant_id", mode="before")
    @classmethod
    def _normalize_bulk_collect_read_api_tenant_id(cls, value: object) -> str:
        clean = str(value or "").strip()
        return clean or "tenant_a"

    @field_validator("offpeak_start_hhmm", "offpeak_end_hhmm")
    @classmethod
    def _validate_hhmm(cls, value: str) -> str:
        clean = value.strip()
        if not _HHMM_RE.match(clean):
            raise ValueError(f"Expected HH:MM 24-hour clock format, got {value!r}")
        return clean

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "AppSettings":
        """从环境变量（或测试注入映射）加载配置。"""
        src = os.environ if env is None else env
        raw_hosts = (src.get("INNER_MODEL_EXTRA_HOSTS") or "").strip()
        extra_hosts = tuple(h.strip().lower() for h in raw_hosts.split(",") if h.strip())

        raw_disk = (src.get("AUDIT_MAX_DISK_GB") or "10.00").strip()
        raw_cors = (src.get("CORS_ALLOWED_ORIGINS") or "http://127.0.0.1:5173,http://localhost:5173").strip()
        cors_origins = tuple(o.strip() for o in raw_cors.split(",") if o.strip())
        raw_demo_enabled = src.get("DEMO_LOGIN_ENABLED")
        raw_show_demo = src.get("SHOW_DEMO_LOGIN")
        eff_demo_flag = (
            raw_demo_enabled
            if (raw_demo_enabled is not None and raw_demo_enabled.strip() != "")
            else raw_show_demo
        )
        raw_admin_init_pw = src.get("ADMIN_INITIAL_PASSWORD") or ""
        raw_demo_pw = src.get("DEMO_LOGIN_PASSWORD") or ""
        eff_demo_pw = raw_demo_pw if raw_demo_pw else raw_admin_init_pw
        return cls(
            model_env=(src.get("MODEL_ENV") or "demo").strip() or "demo",
            strict_inner_model_only=_parse_bool(src.get("STRICT_INNER_MODEL_ONLY"), False),
            inner_model_extra_hosts=extra_hosts,
            allow_proxy_fake_ip=_parse_bool(src.get("ALLOW_PROXY_FAKE_IP"), False),
            llm_byok_timeout_sec=float((src.get("LLM_BYOK_TIMEOUT_SEC") or "180.0").strip()),
            llm_transient_max_retries=int((src.get("LLM_TRANSIENT_MAX_RETRIES") or "2").strip()),
            llm_disable_thinking=_parse_bool(src.get("LLM_DISABLE_THINKING"), False),
            llm_thinking_budget=int((src.get("LLM_THINKING_BUDGET") or "0").strip()),
            llm_plan_thinking_budget=int(((src.get("LLM_PLAN_THINKING_BUDGET") or "").strip() or "0")),
            llm_heal_thinking_budget=int(((src.get("LLM_HEAL_THINKING_BUDGET") or "").strip() or "0")),
            llm_param_fallback_cache=_parse_bool(src.get("LLM_PARAM_FALLBACK_CACHE"), False),
            llm_structured_max_tokens=int((src.get("LLM_STRUCTURED_MAX_TOKENS") or "0").strip()),
            llm_skip_plan_direct=_parse_bool(src.get("LLM_SKIP_PLAN_DIRECT"), False),
            axtree_include_offscreen=_parse_bool(src.get("AXTREE_INCLUDE_OFFSCREEN"), False),
            axtree_max_nodes=int((src.get("AXTREE_MAX_NODES") or "260").strip()),
            wait_poll_interval_sec=float((src.get("WAIT_POLL_INTERVAL_SEC") or "1.5").strip()),
            wait_adaptive_max_sec=float((src.get("WAIT_ADAPTIVE_MAX_SEC") or "30.0").strip()),
            wait_max_consecutive_without_stagnation=int(
                (src.get("WAIT_MAX_CONSECUTIVE_WITHOUT_STAGNATION") or "6").strip()
            ),
            browser_pool_max_sessions=int((src.get("BROWSER_POOL_MAX_SESSIONS") or "2").strip()),
            max_parallel_subtasks=int((src.get("MAX_PARALLEL_SUBTASKS") or "3").strip()),
            browser_headless=_parse_bool(src.get("BROWSER_HEADLESS"), True),
            browser_ws_endpoint=(src.get("BROWSER_WS_ENDPOINT") or "").strip(),
            browser_executable_path=(src.get("BROWSER_EXECUTABLE_PATH") or "").strip(),
            browser_session_idle_ttl_sec=int((src.get("BROWSER_SESSION_IDLE_TTL_SEC") or "300").strip()),
            browser_session_max_age_sec=int((src.get("BROWSER_SESSION_MAX_AGE_SEC") or "1800").strip()),
            browser_reap_interval_sec=int((src.get("BROWSER_REAP_INTERVAL_SEC") or "30").strip()),
            vault_db_path=(src.get("VAULT_DB_PATH") or "data/vault/vault.db").strip() or "data/vault/vault.db",
            vault_master_key_env=(src.get("VAULT_MASTER_KEY_ENV") or "VAULT_MASTER_KEY").strip() or "VAULT_MASTER_KEY",
            approval_hmac_secret_env=(
                (src.get("APPROVAL_HMAC_SECRET_ENV") or "APPROVAL_HMAC_SECRET").strip() or "APPROVAL_HMAC_SECRET"
            ),
            safety_policy_path=(
                (src.get("SAFETY_POLICY_PATH") or "config/safety_policy.yaml").strip() or "config/safety_policy.yaml"
            ),
            offpeak_enabled=_parse_bool(src.get("OFFPEAK_ENABLED"), True),
            offpeak_start_hhmm=(src.get("OFFPEAK_START_HHMM") or "02:00").strip(),
            offpeak_end_hhmm=(src.get("OFFPEAK_END_HHMM") or "08:00").strip(),
            timezone_name=(src.get("TZ") or "Asia/Shanghai").strip() or "Asia/Shanghai",
            audit_frame_retention_days=int((src.get("AUDIT_FRAME_RETENTION_DAYS") or "30").strip()),
            audit_max_disk_gb=Decimal(raw_disk),
            audit_image_format=((src.get("AUDIT_IMAGE_FORMAT") or "webp").strip().lower()),  # type: ignore[arg-type]
            audit_image_quality=int((src.get("AUDIT_IMAGE_QUALITY") or "75").strip()),
            audit_frames_dir=(src.get("AUDIT_FRAMES_DIR") or "data/audit_frames").strip() or "data/audit_frames",
            audit_db_path=(src.get("AUDIT_DB_PATH") or "data/audit/audit.db").strip() or "data/audit/audit.db",
            default_tier=((src.get("DEFAULT_TIER") or "balanced").strip().lower()),  # type: ignore[arg-type]
            tier_budgets_path=(
                (src.get("TIER_BUDGETS_PATH") or "config/tier_budgets.yaml").strip() or "config/tier_budgets.yaml"
            ),
            backend_db_path=(src.get("BACKEND_DB_PATH") or "data/backend/backend.db").strip() or "data/backend/backend.db",
            upload_dir=(src.get("UPLOAD_DIR") or "data/uploads").strip() or "data/uploads",
            jwt_secret_key_env=(src.get("JWT_SECRET_KEY_ENV") or "JWT_SECRET_KEY").strip() or "JWT_SECRET_KEY",
            jwt_expire_minutes=int((src.get("JWT_EXPIRE_MINUTES") or "480").strip()),
            stream_ticket_ttl_sec=int((src.get("STREAM_TICKET_TTL_SEC") or "60").strip()),
            live_stream_interval_ms=int((src.get("LIVE_STREAM_INTERVAL_MS") or "500").strip()),
            suspended_task_max_hold_sec=int((src.get("SUSPENDED_TASK_MAX_HOLD_SEC") or "900").strip()),
            suspended_reap_interval_sec=int((src.get("SUSPENDED_REAP_INTERVAL_SEC") or "10").strip()),
            cors_allowed_origins=cors_origins,
            max_upload_file_mb=int((src.get("MAX_UPLOAD_FILE_MB") or "200").strip()),
            distilled_scripts_dir=(
                (src.get("DISTILLED_SCRIPTS_DIR") or "data/distilled_scripts").strip() or "data/distilled_scripts"
            ),
            task_source_trace_ttl_days=int((src.get("TASK_SOURCE_TRACE_TTL_DAYS") or "30").strip()),
            database_url=(src.get("DATABASE_URL") or "").strip(),
            redis_url=(src.get("REDIS_URL") or "").strip(),
            db_pool_size=int((src.get("DB_POOL_SIZE") or "5").strip()),
            db_max_overflow=int((src.get("DB_MAX_OVERFLOW") or "10").strip()),
            model_probe_rate_limit_per_min=int((src.get("MODEL_PROBE_RATE_LIMIT_PER_MIN") or "10").strip()),
            model_probe_timeout_sec=float((src.get("MODEL_PROBE_TIMEOUT_SEC") or "5.0").strip()),
            model_probe_max_models=int((src.get("MODEL_PROBE_MAX_MODELS") or "100").strip()),
            batch_max_concurrency=int((src.get("BATCH_MAX_CONCURRENCY") or "1").strip()),
            batch_max_rows=int((src.get("BATCH_MAX_ROWS") or "500").strip()),
            batch_row_max_retries=int((src.get("BATCH_ROW_MAX_RETRIES") or "2").strip()),
            batch_offpeak_poll_interval_sec=int((src.get("BATCH_OFFPEAK_POLL_INTERVAL_SEC") or "15").strip()),
            batch_max_cost_rmb=(src.get("BATCH_MAX_COST_RMB") or "100.0000").strip(),  # type: ignore[arg-type]
            batch_parked_ttl_sec=int((src.get("BATCH_PARKED_TTL_SEC") or "604800").strip()),
            export_pdf_max_concurrency=int((src.get("EXPORT_PDF_MAX_CONCURRENCY") or "1").strip()),
            export_pdf_timeout_sec=int((src.get("EXPORT_PDF_TIMEOUT_SEC") or "60").strip()),
            admin_initial_password=SecretStr(raw_admin_init_pw),
            demo_login_enabled=_parse_bool(eff_demo_flag, False),
            demo_login_tenant_id=(
                "tenant_a"
                if src.get("DEMO_LOGIN_TENANT_ID") is None
                else str(src.get("DEMO_LOGIN_TENANT_ID")).strip()
            ),
            demo_login_password=SecretStr(eff_demo_pw),
            login_captcha_required=_parse_bool(src.get("LOGIN_CAPTCHA_REQUIRED"), False),
            login_agreement_required=_parse_bool(src.get("LOGIN_AGREEMENT_REQUIRED"), False),
            traffic_log_max_rows=int((src.get("TRAFFIC_LOG_MAX_ROWS") or "50000").strip()),
            free_browse_allow_private_ip=_parse_bool(src.get("FREE_BROWSE_ALLOW_PRIVATE_IP"), True),
            bulk_collect_serial_systems=_parse_bool(src.get("BULK_COLLECT_SERIAL_SYSTEMS"), False),
            bulk_collect_finebi_concurrency=int((src.get("BULK_COLLECT_FINEBI_CONCURRENCY") or "3").strip()),
            bulk_collect_page_timeout_ms=int((src.get("BULK_COLLECT_PAGE_TIMEOUT_MS") or "300000").strip()),
            bulk_collect_login_timeout_sec=float((src.get("BULK_COLLECT_LOGIN_TIMEOUT_SEC") or "180").strip()),
            bulk_collect_login_max_attempts=int((src.get("BULK_COLLECT_LOGIN_MAX_ATTEMPTS") or "5").strip()),
            bulk_collect_report_max_attempts=int((src.get("BULK_COLLECT_REPORT_MAX_ATTEMPTS") or "3").strip()),
            bulk_collect_retry_backoff_sec=(
                (src.get("BULK_COLLECT_RETRY_BACKOFF_SEC") or "5,15").strip() or "5,15"
            ),
            bulk_collect_auto_retry_rounds=int((src.get("BULK_COLLECT_AUTO_RETRY_ROUNDS") or "0").strip()),
            bulk_collect_auto_retry_delays_sec=(
                (src.get("BULK_COLLECT_AUTO_RETRY_DELAYS_SEC") or "60,180").strip() or "60,180"
            ),
            bulk_collect_auto_cleanup_enabled=_parse_bool(
                src.get("BULK_COLLECT_AUTO_CLEANUP_ENABLED"), False
            ),
            bulk_collect_keep_current_month=int((src.get("BULK_COLLECT_KEEP_CURRENT_MONTH") or "3").strip()),
            bulk_collect_keep_history_month=int((src.get("BULK_COLLECT_KEEP_HISTORY_MONTH") or "1").strip()),
            bulk_collect_incomplete_ttl_days=int((src.get("BULK_COLLECT_INCOMPLETE_TTL_DAYS") or "3").strip()),
            bulk_collect_job_max_duration_sec=int(
                (src.get("BULK_COLLECT_JOB_MAX_DURATION_SEC") or "3600").strip()
            ),
            bulk_collect_read_api_key=SecretStr((src.get("BULK_COLLECT_READ_API_KEY") or "").strip()),
            bulk_collect_read_api_tenant_id=(
                (src.get("BULK_COLLECT_READ_API_TENANT_ID") or "tenant_a").strip() or "tenant_a"
            ),
            bulk_collect_scheduler_enabled=_parse_bool(src.get("BULK_COLLECT_SCHEDULER_ENABLED"), False),
        )

    @staticmethod
    def _resolve_tz(tz_name: str) -> tzinfo:
        try:
            return ZoneInfo(tz_name)
        except ZoneInfoNotFoundError:
            if tz_name in {"Asia/Shanghai", "Asia/Chongqing", "PRC"}:
                return timezone(timedelta(hours=8))
            raise

    def is_offpeak_time(self, now_local: datetime | None = None) -> bool:
        """判断给定（或当前北京）本地时间是否处于夜间低谷批量路由窗内。"""
        if not self.offpeak_enabled:
            return False
        tz = self._resolve_tz(self.timezone_name)
        current_dt = datetime.now(tz) if now_local is None else (
            now_local.replace(tzinfo=tz) if now_local.tzinfo is None else now_local.astimezone(tz)
        )
        cur_t = current_dt.timetz().replace(tzinfo=None)
        start_t = _parse_hhmm(self.offpeak_start_hhmm)
        end_t = _parse_hhmm(self.offpeak_end_hhmm)
        if start_t <= end_t:
            return start_t <= cur_t < end_t
        return cur_t >= start_t or cur_t < end_t
