# -*- coding: utf-8 -*-
"""W01 / W12.5 · 双通道路由 LLM 网关、租户 BYOK 隔离路由、SSRF 校核与 Decimal 账本。"""
from __future__ import annotations

import base64
from contextlib import suppress
from contextvars import ContextVar
import copy
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, ROUND_HALF_UP
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import socket
import threading
import time
from typing import Any, Callable, Literal, Mapping, Sequence, TypeVar
from urllib.parse import urlparse, urlsplit

from pydantic import BaseModel, ValidationError
import yaml

from core.privacy_sanitizer import sanitize_messages
from core.settings import AppSettings, TierMode

_LOGGER = logging.getLogger(__name__)

ChannelKind = Literal["text", "vision", "batch_offpeak"]
ModelSourceKind = Literal["CATALOG", "BYOK"]
VisionRouteSourceKind = Literal["CATALOG", "BYOK", "NONE"]
FieldSourceKind = Literal["GLOBAL_LOCK", "TASK_OVERRIDE", "USER_CUSTOM", "TENANT_CUSTOM", "DEFAULT_FALLBACK"]
TModel = TypeVar("TModel", bound=BaseModel)

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_MODELS_YAML = _PROJECT_ROOT / "config" / "models.yaml"
_ENV_EXPAND_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_COST_QUANT = Decimal("0.0001")
_PRICE_UNIT_1K = Decimal("1000")
_PRICE_UNIT_1M = Decimal("1000000")
_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)
_PROXY_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")
_RETRYABLE_HTTP_STATUSES = frozenset({429, 500, 502, 503, 504})


def _get_byok_timeout_sec(default: float = 180.0) -> float:
    raw = (os.environ.get("LLM_BYOK_TIMEOUT_SEC") or "").strip()
    if raw:
        try:
            val = float(raw)
            if val > 0:
                return val
        except (TypeError, ValueError):
            pass
    try:
        fallback = float(default)
        if fallback > 0:
            return fallback
    except (TypeError, ValueError):
        pass
    return 180.0


class LLMCallAbortedError(RuntimeError):
    """在途大模型 HTTP 请求或退避等待被主动中断（手动接管/任务取消）时抛出。"""


class LLMCallAbortController:
    """线程安全的在途 LLM 调用中断控制器（唤醒退避等待与异步等待器，并在锁外安全强关底层客户端）。"""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._clients: dict[int, Any] = {}
        self._async_waiters: dict[int, tuple[Any, Any]] = {}

    def is_aborted(self) -> bool:
        return self._event.is_set()

    def wait(self, timeout: float) -> bool:
        return self._event.wait(timeout)

    def register_async_waiter(self, loop: Any, event: Any) -> None:
        """注册异步事件循环等待器；若已触发中断则立即调度唤醒。"""
        aborted_now = False
        with self._lock:
            if self._event.is_set():
                aborted_now = True
            else:
                self._async_waiters[id(event)] = (loop, event)
        if aborted_now:
            self._wake_async_waiter(loop, event)

    def unregister_async_waiter(self, event: Any) -> None:
        with self._lock:
            self._async_waiters.pop(id(event), None)

    @staticmethod
    def _wake_async_waiter(loop: Any, event: Any) -> None:
        with suppress(Exception):
            if (
                loop is not None
                and hasattr(loop, "call_soon_threadsafe")
                and not getattr(loop, "is_closed", lambda: False)()
            ):
                loop.call_soon_threadsafe(event.set)
                return
        with suppress(Exception):
            event.set()

    def attach_client(self, client: Any) -> None:
        aborted_now = False
        with self._lock:
            if self._event.is_set():
                aborted_now = True
            else:
                self._clients[id(client)] = client
        if aborted_now:
            self._safe_close_client(client)
            raise LLMCallAbortedError("LLM call aborted before HTTP request")

    def detach_client(self, client: Any) -> None:
        with self._lock:
            self._clients.pop(id(client), None)

    def abort(self) -> None:
        with self._lock:
            self._event.set()
            clients = list(self._clients.values())
            waiters = list(self._async_waiters.values())
            self._clients.clear()
            self._async_waiters.clear()
        for loop, event in waiters:
            self._wake_async_waiter(loop, event)
        for client in clients:
            self._safe_close_client(client)

    @staticmethod
    def _close_underlying_pool_sockets(client: Any) -> None:
        candidates: list[Any] = []
        with suppress(Exception):
            candidates.append(client)
            inner = getattr(client, "_client", None)
            if inner is not None:
                candidates.append(inner)
        seen_pools: set[int] = set()
        pools: list[Any] = []
        for owner in candidates:
            with suppress(Exception):
                transport = getattr(owner, "_transport", None)
                pool = getattr(transport, "_pool", None)
                if pool is not None and id(pool) not in seen_pools:
                    seen_pools.add(id(pool))
                    pools.append(pool)
            with suppress(Exception):
                mounts = getattr(owner, "_mounts", None)
                if isinstance(mounts, Mapping):
                    for m_tr in mounts.values():
                        m_pool = getattr(m_tr, "_pool", None)
                        if m_pool is not None and id(m_pool) not in seen_pools:
                            seen_pools.add(id(m_pool))
                            pools.append(m_pool)
        for pool in pools:
            conns: list[Any] = []
            with suppress(Exception):
                raw_conns = getattr(pool, "_connections", None)
                if raw_conns is not None:
                    conns = list(raw_conns)
            for conn in conns:
                with suppress(Exception):
                    stream = getattr(conn, "_network_stream", None)
                    sock = getattr(stream, "_sock", None)
                    if sock is not None:
                        with suppress(Exception):
                            sock.shutdown(socket.SHUT_RDWR)
                        with suppress(Exception):
                            sock.close()
                    elif stream is not None and callable(getattr(stream, "close", None)):
                        with suppress(Exception):
                            stream.close()

    @classmethod
    def _safe_close_client(cls, client: Any) -> None:
        cls._close_underlying_pool_sockets(client)
        with suppress(Exception):
            close = getattr(client, "close", None)
            if callable(close):
                close()


# 仅在 chat() 调用 transport 期间短暂注入，严禁进入 RouteSelection / LLMResponse / 日志
_ACTIVE_API_KEY_OVERRIDE: ContextVar[str | None] = ContextVar(
    "weboperon_llm_api_key_override",
    default=None,
)
# 仅在单次可中断任务调用期间短暂绑定并 finally 复位
_ACTIVE_LLM_ABORT: ContextVar[LLMCallAbortController | None] = ContextVar(
    "weboperon_llm_call_abort",
    default=None,
)
# 仅在 chat() 调用 transport 期间短暂注入并 finally 复位，保持 4 参 TransportCallable 向后兼容
_ACTIVE_MAX_TOKENS_OVERRIDE: ContextVar[int | None] = ContextVar(
    "weboperon_llm_max_tokens_override",
    default=None,
)
# 仅在分层思考预算覆盖期间短暂注入并 finally 复位
_ACTIVE_THINKING_BUDGET_OVERRIDE: ContextVar[int | None] = ContextVar(
    "weboperon_llm_thinking_budget_override",
    default=None,
)


class InnerModelHostForbiddenError(ValueError):
    """启用 STRICT_INNER_MODEL_ONLY 后尝试请求非内网/非白名单域名时触发。"""


class CustomBaseUrlValidationError(ValueError):
    """自定义端点 URL 不符合 HTTPS/内网白名单/SSRF/DNS 重绑定防护校验时触发。"""

    def __init__(self, message: str, *, status_code: int = 422) -> None:
        super().__init__(message)
        self.status_code = status_code


class VisionByokRequiredError(RuntimeError):
    """开启 require_byok_vision 后缺少完整 BYOK 视觉路由时触发（禁止回落平台）。"""

    error_code = "VISION_BYOK_REQUIRED"


class StructuredRepairError(RuntimeError):
    """结构化输出经过有界报错回灌自愈后仍未收敛时触发。"""


@dataclass(frozen=True)
class TenantLLMContext:
    """单任务/单调用只读租户/个人模型与密钥上下文（绝不修改共享 LLMGateway.settings）。"""

    tenant_id: str
    enabled: bool = True
    preferred_channel_env: str | None = None
    text_model: str | None = None
    vision_model: str | None = None
    model_source: ModelSourceKind | None = None
    require_byok_vision: bool = False
    custom_base_url: str | None = None
    api_key: str | None = None
    tenant_price_in_per_1k: Decimal | None = None
    tenant_price_out_per_1k: Decimal | None = None
    tenant_price_in_per_1m: Decimal | None = None
    tenant_price_out_per_1m: Decimal | None = None
    config_source: FieldSourceKind = "TENANT_CUSTOM"
    field_source_overrides: Mapping[str, FieldSourceKind] | None = None

    def source_for(self, field_name: str) -> FieldSourceKind:
        if self.field_source_overrides and field_name in self.field_source_overrides:
            return self.field_source_overrides[field_name]
        return self.config_source

    def __repr__(self) -> str:
        key_flag = "***" if self.api_key else "None"
        return (
            f"TenantLLMContext(tenant_id={self.tenant_id!r}, enabled={self.enabled!r}, "
            f"config_source={self.config_source!r}, "
            f"preferred_channel_env={self.preferred_channel_env!r}, "
            f"text_model={self.text_model!r}, vision_model={self.vision_model!r}, "
            f"model_source={self.model_source!r}, require_byok_vision={self.require_byok_vision!r}, "
            f"custom_base_url={self.custom_base_url!r}, api_key={key_flag})"
        )


@dataclass(frozen=True)
class RouteSelection:
    env_name: str
    channel: ChannelKind
    model_key: str
    model_name: str
    base_url: str
    api_key_env: str
    timeout_sec: float
    temperature: float
    price_in_per_1k: Decimal
    price_out_per_1k: Decimal
    is_offpeak_active: bool
    model_source: ModelSourceKind = "CATALOG"
    route_source: FieldSourceKind = "DEFAULT_FALLBACK"
    vision_route_source: VisionRouteSourceKind = "NONE"
    uses_custom_api_key: bool = False
    price_in_per_1m: Decimal | None = None
    price_out_per_1m: Decimal | None = None

    def __post_init__(self) -> None:
        if self.price_in_per_1m is None:
            object.__setattr__(
                self,
                "price_in_per_1m",
                _quantize_cost(self.price_in_per_1k * _PRICE_UNIT_1K),
            )
        if self.price_out_per_1m is None:
            object.__setattr__(
                self,
                "price_out_per_1m",
                _quantize_cost(self.price_out_per_1k * _PRICE_UNIT_1K),
            )


@dataclass(frozen=True)
class LLMResponse:
    content: str
    route: RouteSelection
    prompt_tokens: int
    vision_tokens: int
    completion_tokens: int
    cost_rmb: Decimal
    latency_ms: int
    sanitized_stats: dict[str, int]
    raw: dict[str, Any] = field(default_factory=dict)
    platform_cost_rmb: Decimal | None = None
    tenant_cost_rmb: Decimal | None = None
    model_source: ModelSourceKind = "CATALOG"
    vision_route_source: VisionRouteSourceKind = "NONE"

    def __post_init__(self) -> None:
        if self.platform_cost_rmb is None:
            object.__setattr__(self, "platform_cost_rmb", self.cost_rmb)


TransportCallable = Callable[[RouteSelection, list[dict[str, Any]], float | None, float], dict[str, Any]]


def _expand_env_vars(value: str) -> str:
    def _sub(match: re.Match[str]) -> str:
        var_name = match.group(1)
        default_val = match.group(2) if match.group(2) is not None else ""
        return os.environ.get(var_name, "") or default_val

    return _ENV_EXPAND_RE.sub(_sub, value)


def _quantize_cost(value: Decimal) -> Decimal:
    return value.quantize(_COST_QUANT, rounding=ROUND_HALF_UP)


def _format_cost_str(value: Decimal) -> str:
    return f"{_quantize_cost(value):.4f}"


def _parse_model_prices(m_cfg: Mapping[str, Any]) -> tuple[Decimal, Decimal, Decimal, Decimal]:
    """解析模型单价（元 / 百万 Tokens 为主口径），返回 (in_1m, out_1m, in_1k, out_1k)。

    优先读取 price_*_per_1m；缺失（兼容旧版 YAML / 追加目录）时回落 price_*_per_1k × 1000，
    并按 per_1m / 1000 派生 4 位小数的 per_1k 兼容值。
    """
    raw_in_1m = m_cfg.get("price_in_per_1m")
    raw_out_1m = m_cfg.get("price_out_per_1m")
    if raw_in_1m is not None:
        p_in_1m = Decimal(str(raw_in_1m))
    else:
        p_in_1m = Decimal(str(m_cfg.get("price_in_per_1k", "0"))) * _PRICE_UNIT_1K
    if raw_out_1m is not None:
        p_out_1m = Decimal(str(raw_out_1m))
    else:
        p_out_1m = Decimal(str(m_cfg.get("price_out_per_1k", "0"))) * _PRICE_UNIT_1K
    p_in_1m = _quantize_cost(p_in_1m)
    p_out_1m = _quantize_cost(p_out_1m)
    p_in_1k = (p_in_1m / _PRICE_UNIT_1K).quantize(_COST_QUANT, rounding=ROUND_HALF_UP)
    p_out_1k = (p_out_1m / _PRICE_UNIT_1K).quantize(_COST_QUANT, rounding=ROUND_HALF_UP)
    return p_in_1m, p_out_1m, p_in_1k, p_out_1k


def _is_inner_host(base_url: str, extra_hosts: Sequence[str] = ()) -> bool:
    host = (urlparse(base_url).hostname or "").strip().lower()
    if not host:
        return False
    if host in {"localhost", "127.0.0.1", "::1"} or host in {h.strip().lower() for h in extra_hosts if h}:
        return True
    if host.endswith(".local") or host.endswith(".internal"):
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        return ip_obj.is_private or ip_obj.is_loopback
    except ValueError:
        return False


def extract_endpoint_host(base_url: str) -> str:
    """剥离 userinfo/query/fragment/path，仅保留纯净 host[:port] 用于前端展示。"""
    clean = str(base_url or "").strip()
    if not clean:
        return ""
    parsed = urlsplit(clean)
    host = (parsed.hostname or "").strip()
    if not host:
        return ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is not None:
        if ":" in host and not host.startswith("["):
            return f"[{host}]:{port}"
        return f"{host}:{port}"
    return host


def _is_blocked_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_proxy_fake_ip: bool = False,
) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_blocked_ip(ip_obj.ipv4_mapped, allow_proxy_fake_ip=allow_proxy_fake_ip)
    if allow_proxy_fake_ip and isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _PROXY_FAKE_IP_NET:
        return False
    return bool(
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_private
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    )


def validate_custom_base_url(
    raw_url: str,
    *,
    settings: AppSettings,
    allowed_inner_hosts: Sequence[str] = (),
    dns_resolver: Callable[..., Any] | None = None,
) -> str:
    """严格规范化并校验租户自定义端点 URL（PUT 与 /probe 必须共用此唯一入口）。"""
    clean = str(raw_url or "").strip()
    if not clean:
        raise CustomBaseUrlValidationError("custom_base_url 不能为空")
    parsed = urlsplit(clean)
    scheme = (parsed.scheme or "").strip().lower()
    if scheme not in {"https", "http"}:
        raise CustomBaseUrlValidationError("custom_base_url 仅支持 https://（内网白名单可放行 http://）")
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        raise CustomBaseUrlValidationError("custom_base_url 严禁携带 userinfo 凭据")
    if parsed.query or parsed.fragment:
        raise CustomBaseUrlValidationError("custom_base_url 严禁携带 query 参数或 fragment")

    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise CustomBaseUrlValidationError("custom_base_url 缺少有效主机名")

    try:
        port = parsed.port
    except ValueError:
        raise CustomBaseUrlValidationError("custom_base_url 端口格式非法") from None

    explicit_inner = {
        h.strip().lower()
        for h in (*settings.inner_model_extra_hosts, *allowed_inner_hosts)
        if h and h.strip()
    }
    is_explicit_inner = host in explicit_inner

    if settings.strict_inner_model_only and not is_explicit_inner:
        raise CustomBaseUrlValidationError(
            f"STRICT_INNER_MODEL_ONLY 已开启，拒绝外部自定义端点主机: {host}",
            status_code=400,
        )

    if scheme == "http" and not is_explicit_inner:
        raise CustomBaseUrlValidationError("非内网白名单主机严禁使用明文 http://，请改用 https://")

    allow_fake_ip = bool(settings.allow_proxy_fake_ip) and not bool(settings.strict_inner_model_only)

    if not is_explicit_inner:
        literal_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        try:
            literal_ip = ipaddress.ip_address(host)
        except ValueError:
            literal_ip = None

        if literal_ip is not None:
            if _is_blocked_ip(literal_ip, allow_proxy_fake_ip=allow_fake_ip):
                raise CustomBaseUrlValidationError(
                    f"custom_base_url 命中被禁用的回环/内网/元数据 IP 地址: {host}"
                )
        else:
            resolver = dns_resolver or socket.getaddrinfo
            eff_port = port or (443 if scheme == "https" else 80)
            try:
                addr_infos = resolver(host, eff_port, type=socket.SOCK_STREAM)
            except TypeError:
                try:
                    addr_infos = resolver(host, eff_port)
                except OSError:
                    raise CustomBaseUrlValidationError(
                        f"无法解析自定义端点主机名: {host}"
                    ) from None
            except OSError:
                raise CustomBaseUrlValidationError(f"无法解析自定义端点主机名: {host}") from None

            resolved_ips: list[str] = []
            for info in addr_infos or ():
                sockaddr = info[4] if isinstance(info, (tuple, list)) and len(info) >= 5 else None
                if isinstance(sockaddr, (tuple, list)) and sockaddr:
                    resolved_ips.append(str(sockaddr[0]).split("%", 1)[0])
                elif isinstance(info, str):
                    resolved_ips.append(info.split("%", 1)[0])

            if not resolved_ips:
                raise CustomBaseUrlValidationError(f"自定义端点主机 DNS 解析结果为空: {host}")
            for ip_text in resolved_ips:
                try:
                    ip_obj = ipaddress.ip_address(ip_text)
                except ValueError:
                    continue
                if _is_blocked_ip(ip_obj, allow_proxy_fake_ip=allow_fake_ip):
                    raise CustomBaseUrlValidationError(
                        f"custom_base_url DNS 解析命中禁止访问地址 ({host} -> {ip_text})"
                    )

    host_netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        host_netloc = f"{host_netloc}:{port}"
    norm_path = (parsed.path or "").rstrip("/")
    return f"{scheme}://{host_netloc}{norm_path}"


def _extract_json_text(raw_content: str) -> str:
    stripped = raw_content.strip()
    fence_match = _JSON_FENCE_RE.search(stripped)
    if fence_match:
        return fence_match.group(1).strip()
    return stripped


class UsageLedger:
    """线程安全的精确 Token 与 RMB 费用账本（全程 Decimal 核算，禁 float）。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._totals = {
            "calls": 0,
            "prompt_tokens": 0,
            "vision_tokens": 0,
            "completion_tokens": 0,
            "cost_rmb": Decimal("0.0000"),
        }
        self._by_channel: dict[str, dict[str, Any]] = {}

    def record(self, resp: LLMResponse) -> None:
        with self._lock:
            self._totals["calls"] += 1
            self._totals["prompt_tokens"] += resp.prompt_tokens
            self._totals["vision_tokens"] += resp.vision_tokens
            self._totals["completion_tokens"] += resp.completion_tokens
            self._totals["cost_rmb"] = _quantize_cost(self._totals["cost_rmb"] + resp.cost_rmb)

            ch = resp.route.channel
            bucket = self._by_channel.setdefault(
                ch,
                {
                    "calls": 0,
                    "prompt_tokens": 0,
                    "vision_tokens": 0,
                    "completion_tokens": 0,
                    "cost_rmb": Decimal("0.0000"),
                },
            )
            bucket["calls"] += 1
            bucket["prompt_tokens"] += resp.prompt_tokens
            bucket["vision_tokens"] += resp.vision_tokens
            bucket["completion_tokens"] += resp.completion_tokens
            bucket["cost_rmb"] = _quantize_cost(bucket["cost_rmb"] + resp.cost_rmb)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "calls": self._totals["calls"],
                "prompt_tokens": self._totals["prompt_tokens"],
                "vision_tokens": self._totals["vision_tokens"],
                "completion_tokens": self._totals["completion_tokens"],
                "cost_rmb": str(self._totals["cost_rmb"]),
                "by_channel": {
                    k: {**v, "cost_rmb": str(v["cost_rmb"])}
                    for k, v in self._by_channel.items()
                },
            }


class LLMGateway:
    """双通道路由、可追加目录解析、租户 BYOK 隔离与结构化自愈大模型网关。"""

    def __init__(
        self,
        settings: AppSettings | None = None,
        config_path: Path | str | None = None,
        transport: TransportCallable | None = None,
        extra_catalog_path: Path | str | None = None,
    ) -> None:
        self.settings = settings or AppSettings.from_env()
        self.config_path = Path(config_path) if config_path else _DEFAULT_MODELS_YAML
        self.extra_catalog_path = Path(extra_catalog_path) if extra_catalog_path else None
        self._config_lock = threading.Lock()
        self._config = self._load_config()
        self._transport = transport or self._default_openai_transport
        self._ledger = UsageLedger()
        self._downgrade_cache_lock = threading.Lock()
        self._endpoint_downgrade_cache: dict[tuple[str, str], set[str]] = {}

    @staticmethod
    def _merge_catalog_data(base_data: dict[str, Any], extra_data: Mapping[str, Any]) -> dict[str, Any]:
        merged = copy.deepcopy(base_data)
        envs_target = merged.setdefault("environments", {})
        extra_envs = extra_data.get("environments") or {}
        if not isinstance(extra_envs, Mapping):
            raise ValueError("Invalid extra catalog environments mapping")
        for env_name, env_cfg in extra_envs.items():
            if not isinstance(env_cfg, Mapping):
                continue
            dst_env = envs_target.setdefault(env_name, {"channels": {}})
            dst_channels = dst_env.setdefault("channels", {})
            for ch_name, ch_cfg in (env_cfg.get("channels") or {}).items():
                if not isinstance(ch_cfg, Mapping):
                    continue
                dst_ch = dst_channels.setdefault(ch_name, {"models": {}})
                if "default_model" in ch_cfg and ch_cfg["default_model"]:
                    dst_ch.setdefault("default_model", ch_cfg["default_model"])
                dst_models = dst_ch.setdefault("models", {})
                for mkey, mval in (ch_cfg.get("models") or {}).items():
                    if isinstance(mval, Mapping):
                        dst_models[str(mkey)] = dict(mval)
        return merged

    def _load_config(self) -> dict[str, Any]:
        raw_text = self.config_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text) or {}
        if not isinstance(data, dict) or "environments" not in data:
            raise ValueError(f"Invalid models.yaml structure in {self.config_path}")
        if self.extra_catalog_path is not None and self.extra_catalog_path.is_file():
            extra_text = self.extra_catalog_path.read_text(encoding="utf-8")
            extra_data = yaml.safe_load(extra_text) or {}
            if not isinstance(extra_data, Mapping):
                raise ValueError(f"Invalid extra catalog YAML in {self.extra_catalog_path}")
            data = self._merge_catalog_data(data, extra_data)
        return data

    def reload_catalog(self) -> None:
        with self._config_lock:
            self._config = self._load_config()

    def _get_config(self) -> dict[str, Any]:
        with self._config_lock:
            return self._config

    def _resolve_env_name(self) -> str:
        if self.settings.model_env:
            return self.settings.model_env
        raw_def = str(self._get_config().get("default_env") or "demo")
        return _expand_env_vars(raw_def) or "demo"

    def is_in_offpeak_window(self, now_local: datetime | None = None) -> bool:
        return self.settings.is_offpeak_time(now_local=now_local)

    def get_allowed_inner_hosts(self) -> frozenset[str]:
        """返回内网白名单主机集合（INNER_MODEL_EXTRA_HOSTS + prod 内置网关主机）。"""
        hosts = {h.strip().lower() for h in self.settings.inner_model_extra_hosts if h and h.strip()}
        cfg = self._get_config()
        prod_cfg = (cfg.get("environments") or {}).get("prod") or {}
        for ch_cfg in (prod_cfg.get("channels") or {}).values():
            for mdata in (ch_cfg.get("models") or {}).values():
                burl = _expand_env_vars(str(mdata.get("base_url") or ""))
                host = (urlparse(burl).hostname or "").strip().lower()
                if host:
                    hosts.add(host)
        return frozenset(hosts)

    def list_catalog_models(self, env: str | None = None) -> list[dict[str, Any]]:
        """动态遍历平台内置实测目录（严禁硬编码模型名）。"""
        cfg = self._get_config()
        envs_map: dict[str, Any] = cfg.get("environments") or {}
        if env is not None:
            clean_env = env.strip()
            if clean_env not in envs_map:
                raise KeyError(f"Unknown MODEL_ENV={clean_env!r} in {self.config_path}")
            target_envs = [(clean_env, envs_map[clean_env])]
        else:
            target_envs = list(envs_map.items())

        out: list[dict[str, Any]] = []
        for env_name, env_cfg in target_envs:
            for ch_kind, ch_cfg in (env_cfg.get("channels") or {}).items():
                default_key = ch_cfg.get("default_model")
                for mkey, mdata in (ch_cfg.get("models") or {}).items():
                    base_url = _expand_env_vars(str(mdata.get("base_url") or ""))
                    p_in_1m, p_out_1m, p_in_1k, p_out_1k = _parse_model_prices(mdata)
                    out.append(
                        {
                            "channel_env": str(env_name),
                            "channel_kind": str(ch_kind),
                            "model_key": str(mkey),
                            "model_name": str(mdata["model_name"]),
                            "default_base_url": base_url,
                            "is_default": mkey == default_key,
                            "supports_vision": bool(mdata.get("supports_vision", ch_kind == "vision")),
                            "timeout_sec": float(mdata.get("timeout_sec", 60)),
                            "temperature": float(mdata.get("temperature", 0.1)),
                            "price_in_per_1m": _format_cost_str(p_in_1m),
                            "price_out_per_1m": _format_cost_str(p_out_1m),
                            "price_in_per_1k": _format_cost_str(p_in_1k),
                            "price_out_per_1k": _format_cost_str(p_out_1k),
                        }
                    )
        return out

    def catalog_lookup_model(
        self,
        model_ref: str,
        *,
        env: str,
        channel: ChannelKind,
    ) -> tuple[str, dict[str, Any]] | None:
        """在指定 (env, channel) 内精确匹配 model_key 或 model_name（禁止模糊匹配）。"""
        clean_ref = str(model_ref or "").strip()
        if not clean_ref:
            return None
        cfg = self._get_config()
        env_cfg = (cfg.get("environments") or {}).get(env)
        if not env_cfg:
            return None
        ch_cfg = (env_cfg.get("channels") or {}).get(channel)
        if not ch_cfg:
            return None
        models_map: dict[str, Any] = ch_cfg.get("models") or {}
        if clean_ref in models_map:
            return clean_ref, dict(models_map[clean_ref])
        for mkey, mdata in models_map.items():
            if str(mdata.get("model_name") or "").strip() == clean_ref:
                return str(mkey), dict(mdata)
        return None

    def list_vision_candidates(self) -> list[dict[str, Any]]:
        """列出当前环境下视觉通道全部候选模型（供 W04 20~30 图选型评测）。"""
        env_name = self._resolve_env_name()
        env_cfg = self._get_config()["environments"][env_name]
        vis_cfg = env_cfg["channels"]["vision"]
        default_key = vis_cfg.get("default_model")
        out: list[dict[str, Any]] = []
        for mkey, mdata in (vis_cfg.get("models") or {}).items():
            p_in_1m, p_out_1m, p_in_1k, p_out_1k = _parse_model_prices(mdata)
            out.append({
                "model_key": mkey,
                "model_name": mdata["model_name"],
                "base_url": _expand_env_vars(str(mdata["base_url"])),
                "is_default": mkey == default_key,
                "price_in_per_1m": _format_cost_str(p_in_1m),
                "price_out_per_1m": _format_cost_str(p_out_1m),
                "price_in_per_1k": _format_cost_str(p_in_1k),
                "price_out_per_1k": _format_cost_str(p_out_1k),
            })
        return out

    def _has_complete_byok_vision(
        self,
        ctx: TenantLLMContext | None,
        *,
        dns_resolver: Callable[..., Any] | None = None,
    ) -> tuple[bool, str | None, str | None]:
        if ctx is None or not ctx.enabled:
            return False, None, "租户配置未启用或不存在"
        if ctx.model_source != "BYOK":
            return False, None, "当前 model_source 非 BYOK"
        vis_model = str(ctx.vision_model or "").strip()
        if not vis_model:
            return False, None, "未配置 BYOK vision_model"
        raw_url = str(ctx.custom_base_url or "").strip()
        if not raw_url:
            return False, None, "未配置 BYOK custom_base_url"
        raw_key = str(ctx.api_key or "").strip()
        if not raw_key:
            return False, None, "未配置租户 BYOK API Key"
        try:
            norm_url = validate_custom_base_url(
                raw_url,
                settings=self.settings,
                allowed_inner_hosts=self.get_allowed_inner_hosts(),
                dns_resolver=dns_resolver,
            )
        except CustomBaseUrlValidationError as exc:
            return False, None, str(exc)
        return True, norm_url, None

    def validate_vision_byok_ready(
        self,
        tenant_llm_context: TenantLLMContext | None,
        *,
        dns_resolver: Callable[..., Any] | None = None,
    ) -> None:
        """开启 require_byok_vision 时 fail-closed 校验完整 BYOK 视觉路由。"""
        if tenant_llm_context is None or not tenant_llm_context.require_byok_vision:
            return
        ready, _, reason = self._has_complete_byok_vision(
            tenant_llm_context,
            dns_resolver=dns_resolver,
        )
        if not ready:
            raise VisionByokRequiredError(
                f"VISION_BYOK_REQUIRED: 已开启强制 BYOK 视觉路由，但视觉路由不完整 ({reason})"
            )

    def _resolve_catalog_route(
        self,
        *,
        env_name: str,
        effective_channel: ChannelKind,
        model_ref: str | None,
        route_source: FieldSourceKind,
    ) -> RouteSelection:
        cfg = self._get_config()
        env_cfg = cfg["environments"].get(env_name)
        if not env_cfg:
            raise KeyError(f"Unknown MODEL_ENV={env_name!r} in {self.config_path}")
        channels = env_cfg["channels"]
        ch_cfg = channels[effective_channel]
        models_map: dict[str, Any] = ch_cfg["models"]

        chosen_key = ch_cfg["default_model"]
        if model_ref:
            if model_ref in models_map:
                chosen_key = model_ref
            else:
                matched = [k for k, v in models_map.items() if v.get("model_name") == model_ref]
                if not matched:
                    raise KeyError(
                        f"Model override {model_ref!r} not found in channel={effective_channel!r}"
                    )
                chosen_key = matched[0]

        m_cfg = models_map[chosen_key]
        base_url = _expand_env_vars(str(m_cfg["base_url"]))
        p_in_1m, p_out_1m, p_in_1k, p_out_1k = _parse_model_prices(m_cfg)

        if self.settings.strict_inner_model_only and not _is_inner_host(
            base_url, self.settings.inner_model_extra_hosts
        ):
            raise InnerModelHostForbiddenError(
                f"STRICT_INNER_MODEL_ONLY blocks external model host: {base_url}"
            )

        return RouteSelection(
            env_name=env_name,
            channel=effective_channel,
            model_key=chosen_key,
            model_name=str(m_cfg["model_name"]),
            base_url=base_url,
            api_key_env=str(m_cfg["api_key_env"]),
            timeout_sec=float(m_cfg.get("timeout_sec", 60)),
            temperature=float(m_cfg.get("temperature", 0.1)),
            price_in_per_1k=p_in_1k,
            price_out_per_1k=p_out_1k,
            is_offpeak_active=(effective_channel == "batch_offpeak"),
            model_source="CATALOG",
            route_source=route_source,
            vision_route_source=("CATALOG" if effective_channel == "vision" else "NONE"),
            uses_custom_api_key=False,
            price_in_per_1m=p_in_1m,
            price_out_per_1m=p_out_1m,
        )

    def _resolve_catalog_route_with_offpeak_fallback(
        self,
        *,
        env_name: str,
        effective_channel: ChannelKind,
        model_ref: str | None,
        route_source: FieldSourceKind,
    ) -> RouteSelection:
        """显式选定模型未登记在 batch_offpeak 目录时回落 text 频道执行同一模型（不换模型、不享半价）。"""
        if effective_channel == "batch_offpeak" and model_ref:
            cfg = self._get_config()
            env_cfg = cfg["environments"].get(env_name)
            if not env_cfg:
                raise KeyError(f"Unknown MODEL_ENV={env_name!r} in {self.config_path}")
            ch_cfg = env_cfg["channels"]["batch_offpeak"]
            _ = ch_cfg["default_model"]
            models_map: dict[str, Any] = ch_cfg["models"]
            in_offpeak = (model_ref in models_map) or any(
                v.get("model_name") == model_ref for v in models_map.values()
            )
            if not in_offpeak:
                return self._resolve_catalog_route(
                    env_name=env_name,
                    effective_channel="text",
                    model_ref=model_ref,
                    route_source=route_source,
                )
        return self._resolve_catalog_route(
            env_name=env_name,
            effective_channel=effective_channel,
            model_ref=model_ref,
            route_source=route_source,
        )

    def resolve_route(
        self,
        channel: ChannelKind = "text",
        *,
        model_override: str | None = None,
        is_batch: bool = False,
        force_offpeak: bool = False,
        now_local: datetime | None = None,
        tenant_llm_context: TenantLLMContext | None = None,
    ) -> RouteSelection:
        cfg = self._get_config()
        default_env = self._resolve_env_name()
        offpeak_now = force_offpeak or self.is_in_offpeak_window(now_local=now_local)

        if tenant_llm_context is None:
            env_cfg = cfg["environments"].get(default_env)
            if not env_cfg:
                raise KeyError(f"Unknown MODEL_ENV={default_env!r} in {self.config_path}")
            channels = env_cfg["channels"]
            effective_channel: ChannelKind = channel
            if channel == "batch_offpeak":
                effective_channel = "batch_offpeak" if offpeak_now else "text"
            elif channel == "text" and is_batch and offpeak_now and "batch_offpeak" in channels:
                effective_channel = "batch_offpeak"
            return self._resolve_catalog_route_with_offpeak_fallback(
                env_name=default_env,
                effective_channel=effective_channel,
                model_ref=model_override,
                route_source=("TASK_OVERRIDE" if model_override else "DEFAULT_FALLBACK"),
            )

        # P0 · 全局安全硬锁（STRICT_INNER_MODEL_ONLY=1 压制租户/个人 demo / 外部 URL）
        if self.settings.strict_inner_model_only:
            fallback_env = "prod"
            env_source: FieldSourceKind = "GLOBAL_LOCK"
        elif tenant_llm_context.enabled and tenant_llm_context.preferred_channel_env:
            fallback_env = tenant_llm_context.preferred_channel_env
            env_source = tenant_llm_context.source_for("channel_env")
        else:
            fallback_env = default_env
            env_source = "DEFAULT_FALLBACK"

        env_cfg = cfg["environments"].get(fallback_env)
        if not env_cfg:
            raise KeyError(f"Unknown MODEL_ENV={fallback_env!r} in {self.config_path}")
        channels = env_cfg["channels"]

        effective_channel = channel
        if channel == "batch_offpeak":
            effective_channel = "batch_offpeak" if offpeak_now else "text"
        elif channel == "text" and is_batch and offpeak_now and "batch_offpeak" in channels:
            effective_channel = "batch_offpeak"

        # 计算自定义 BYOK 端点状态（不把平台 Key 发往自定义端点；P0 开启时压制外部 URL；CATALOG 模式解析层兜底阻断）
        byok_norm_url: str | None = None
        byok_endpoint_active = False
        if (
            tenant_llm_context.enabled
            and (tenant_llm_context.custom_base_url or "").strip()
            and tenant_llm_context.model_source != "CATALOG"
        ):
            raw_url = str(tenant_llm_context.custom_base_url).strip()
            if self.settings.strict_inner_model_only:
                try:
                    byok_norm_url = validate_custom_base_url(
                        raw_url,
                        settings=self.settings,
                        allowed_inner_hosts=self.get_allowed_inner_hosts(),
                    )
                    byok_endpoint_active = bool((tenant_llm_context.api_key or "").strip())
                except CustomBaseUrlValidationError:
                    byok_norm_url = None
                    byok_endpoint_active = False
            else:
                byok_norm_url = validate_custom_base_url(
                    raw_url,
                    settings=self.settings,
                    allowed_inner_hosts=self.get_allowed_inner_hosts(),
                )
                if not (tenant_llm_context.api_key or "").strip():
                    raise ValueError("BYOK custom_base_url 必须同时提供自备 api_key，严禁下发平台或他层密钥")
                byok_endpoint_active = True

        # 视觉路由：require_byok_vision 硬门禁最先 -> TASK_OVERRIDE -> BYOK 视觉 -> 目录回落
        if effective_channel == "vision":
            vis_model = str(tenant_llm_context.vision_model or "").strip() if tenant_llm_context.enabled else ""
            byok_vis_ready = (
                byok_endpoint_active
                and byok_norm_url is not None
                and bool(vis_model)
                and (tenant_llm_context.model_source or "BYOK") == "BYOK"
            )
            if tenant_llm_context.require_byok_vision:
                if byok_vis_ready and byok_norm_url is not None:
                    return RouteSelection(
                        env_name=fallback_env,
                        channel="vision",
                        model_key=vis_model,
                        model_name=vis_model,
                        base_url=byok_norm_url,
                        api_key_env="",
                        timeout_sec=_get_byok_timeout_sec(getattr(self.settings, "llm_byok_timeout_sec", 180.0)),
                        temperature=0.1,
                        price_in_per_1k=Decimal("0.0000"),
                        price_out_per_1k=Decimal("0.0000"),
                        is_offpeak_active=False,
                        model_source="BYOK",
                        route_source=tenant_llm_context.source_for("vision_model"),
                        vision_route_source="BYOK",
                        uses_custom_api_key=True,
                    )
                self.validate_vision_byok_ready(tenant_llm_context)
                raise VisionByokRequiredError("VISION_BYOK_REQUIRED: 缺少完整 BYOK 视觉路由")

            if model_override:
                return self._resolve_catalog_route(
                    env_name=fallback_env,
                    effective_channel="vision",
                    model_ref=model_override,
                    route_source="TASK_OVERRIDE",
                )
            if byok_vis_ready and byok_norm_url is not None:
                return RouteSelection(
                    env_name=fallback_env,
                    channel="vision",
                    model_key=vis_model,
                    model_name=vis_model,
                    base_url=byok_norm_url,
                    api_key_env="",
                    timeout_sec=_get_byok_timeout_sec(getattr(self.settings, "llm_byok_timeout_sec", 180.0)),
                    temperature=0.1,
                    price_in_per_1k=Decimal("0.0000"),
                    price_out_per_1k=Decimal("0.0000"),
                    is_offpeak_active=False,
                    model_source="BYOK",
                    route_source=tenant_llm_context.source_for("vision_model"),
                    vision_route_source="BYOK",
                    uses_custom_api_key=True,
                )
            if (
                tenant_llm_context.enabled
                and vis_model
                and not byok_endpoint_active
                and (tenant_llm_context.model_source or "CATALOG") == "CATALOG"
            ):
                return self._resolve_catalog_route(
                    env_name=fallback_env,
                    effective_channel="vision",
                    model_ref=vis_model,
                    route_source=(
                        "GLOBAL_LOCK"
                        if env_source == "GLOBAL_LOCK"
                        else tenant_llm_context.source_for("vision_model")
                    ),
                )
            return self._resolve_catalog_route(
                env_name=fallback_env,
                effective_channel="vision",
                model_ref=None,
                route_source=env_source,
            )

        # P1 · 单任务显式内部覆盖（仅接受平台目录模型）
        if model_override:
            return self._resolve_catalog_route_with_offpeak_fallback(
                env_name=fallback_env,
                effective_channel=effective_channel,
                model_ref=model_override,
                route_source="TASK_OVERRIDE",
            )

        # P2 · 自定义 BYOK 文本/批量路由
        txt_model = str(tenant_llm_context.text_model or "").strip() if tenant_llm_context.enabled else ""
        if (
            byok_endpoint_active
            and byok_norm_url is not None
            and txt_model
            and (tenant_llm_context.model_source or "BYOK") == "BYOK"
        ):
            return RouteSelection(
                env_name=fallback_env,
                channel=effective_channel,
                model_key=txt_model,
                model_name=txt_model,
                base_url=byok_norm_url,
                api_key_env="",
                timeout_sec=_get_byok_timeout_sec(getattr(self.settings, "llm_byok_timeout_sec", 180.0)),
                temperature=0.1,
                price_in_per_1k=Decimal("0.0000"),
                price_out_per_1k=Decimal("0.0000"),
                is_offpeak_active=False,
                model_source="BYOK",
                route_source=tenant_llm_context.source_for("text_model"),
                vision_route_source="NONE",
                uses_custom_api_key=True,
            )

        if (
            tenant_llm_context.enabled
            and txt_model
            and not byok_endpoint_active
            and (tenant_llm_context.model_source or "CATALOG") == "CATALOG"
        ):
            return self._resolve_catalog_route_with_offpeak_fallback(
                env_name=fallback_env,
                effective_channel=effective_channel,
                model_ref=txt_model,
                route_source=(
                    "GLOBAL_LOCK"
                    if env_source == "GLOBAL_LOCK"
                    else tenant_llm_context.source_for("text_model")
                ),
            )

        return self._resolve_catalog_route(
            env_name=fallback_env,
            effective_channel=effective_channel,
            model_ref=None,
            route_source=env_source,
        )

    def describe_effective_tenant_config(
        self,
        tenant_llm_context: TenantLLMContext | None,
        *,
        tier_policy_store: Any,
        default_tier_override: TierMode | None = None,
        budget_overrides: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """计算经全局覆盖与默认回落后的生效配置及每字段来源标记（零密钥输出）。"""
        default_env = self._resolve_env_name()
        if self.settings.strict_inner_model_only:
            eff_env = "prod"
            env_src: FieldSourceKind = "GLOBAL_LOCK"
        elif tenant_llm_context and tenant_llm_context.enabled and tenant_llm_context.preferred_channel_env:
            eff_env = tenant_llm_context.preferred_channel_env
            env_src = tenant_llm_context.source_for("channel_env")
        else:
            eff_env = default_env
            env_src = "DEFAULT_FALLBACK"

        try:
            txt_route = self.resolve_route("text", tenant_llm_context=tenant_llm_context)
            text_src: FieldSourceKind = txt_route.route_source
            if self.settings.strict_inner_model_only and txt_route.model_source == "CATALOG":
                text_src = "GLOBAL_LOCK"
        except CustomBaseUrlValidationError:
            txt_route = self._resolve_catalog_route(
                env_name=eff_env,
                effective_channel="text",
                model_ref=None,
                route_source="DEFAULT_FALLBACK",
            )
            text_src = "GLOBAL_LOCK" if self.settings.strict_inner_model_only else "DEFAULT_FALLBACK"

        # 视觉平台回落通道信息始终来自当前平台通道目录（纯 host，零 Key）
        fallback_vis_route = self._resolve_catalog_route(
            env_name=eff_env,
            effective_channel="vision",
            model_ref=None,
            route_source=env_src,
        )
        vision_fallback_channel = f"{fallback_vis_route.env_name}/vision"
        vision_fallback_endpoint_host = extract_endpoint_host(fallback_vis_route.base_url)

        req_byok_vis = bool(tenant_llm_context.require_byok_vision) if tenant_llm_context else False
        byok_vis_ready, _, _ = self._has_complete_byok_vision(tenant_llm_context)
        if byok_vis_ready:
            try:
                eff_vis_route = self.resolve_route("vision", tenant_llm_context=tenant_llm_context)
                vis_model_val = eff_vis_route.model_name
                vis_route_source: VisionRouteSourceKind = "BYOK"
                vis_field_src: FieldSourceKind = (
                    tenant_llm_context.source_for("vision_model") if tenant_llm_context else "TENANT_CUSTOM"
                )
                eff_model_source: ModelSourceKind = "BYOK" if txt_route.model_source == "BYOK" else "BYOK"
                eff_base_url: str | None = eff_vis_route.base_url
            except CustomBaseUrlValidationError:
                vis_model_val = fallback_vis_route.model_name
                vis_route_source = "CATALOG"
                vis_field_src = "GLOBAL_LOCK" if self.settings.strict_inner_model_only else "DEFAULT_FALLBACK"
                eff_model_source = txt_route.model_source
                eff_base_url = txt_route.base_url if txt_route.model_source == "BYOK" else None
        elif req_byok_vis:
            vis_model_val = (tenant_llm_context.vision_model or "").strip() if tenant_llm_context else ""
            vis_route_source = "NONE"
            vis_field_src = (
                tenant_llm_context.source_for("vision_model")
                if (vis_model_val and tenant_llm_context)
                else "DEFAULT_FALLBACK"
            )
            eff_model_source = txt_route.model_source
            eff_base_url = txt_route.base_url if txt_route.model_source == "BYOK" else None
        else:
            try:
                eff_vis_route = self.resolve_route("vision", tenant_llm_context=tenant_llm_context)
                vis_model_val = eff_vis_route.model_name
                vis_route_source = "CATALOG"
                vis_field_src = "GLOBAL_LOCK" if self.settings.strict_inner_model_only else eff_vis_route.route_source
                eff_model_source = txt_route.model_source
                eff_base_url = txt_route.base_url if txt_route.model_source == "BYOK" else None
            except CustomBaseUrlValidationError:
                vis_model_val = fallback_vis_route.model_name
                vis_route_source = "CATALOG"
                vis_field_src = "GLOBAL_LOCK" if self.settings.strict_inner_model_only else "DEFAULT_FALLBACK"
                eff_model_source = txt_route.model_source
                eff_base_url = txt_route.base_url if txt_route.model_source == "BYOK" else None

        if tenant_llm_context and tenant_llm_context.enabled and default_tier_override is not None:
            eff_tier: TierMode = default_tier_override
            tier_src: FieldSourceKind = tenant_llm_context.source_for("default_tier")
        else:
            eff_tier = self.settings.default_tier
            tier_src = "DEFAULT_FALLBACK"

        spec = tier_policy_store.get_spec(eff_tier)
        ov = dict(budget_overrides or {})
        eff_steps = spec.max_steps
        steps_src: FieldSourceKind = "DEFAULT_FALLBACK"
        if ov.get("default_max_steps") is not None:
            eff_steps = int(ov["default_max_steps"])
            steps_src = (
                tenant_llm_context.source_for("default_max_steps") if tenant_llm_context else "TENANT_CUSTOM"
            )

        eff_vis_calls = spec.max_vision_calls
        vis_calls_src: FieldSourceKind = "DEFAULT_FALLBACK"
        if ov.get("default_max_vision_calls") is not None:
            eff_vis_calls = int(ov["default_max_vision_calls"])
            vis_calls_src = (
                tenant_llm_context.source_for("default_max_vision_calls")
                if tenant_llm_context
                else "TENANT_CUSTOM"
            )

        eff_max_tokens = spec.max_total_tokens
        tokens_src: FieldSourceKind = "DEFAULT_FALLBACK"
        if ov.get("default_max_total_tokens") is not None:
            eff_max_tokens = int(ov["default_max_total_tokens"])
            tokens_src = (
                tenant_llm_context.source_for("default_max_total_tokens")
                if tenant_llm_context
                else "TENANT_CUSTOM"
            )

        eff_max_cost = spec.max_cost_rmb
        cost_src: FieldSourceKind = "DEFAULT_FALLBACK"
        if ov.get("default_max_cost_rmb") is not None:
            eff_max_cost = _quantize_cost(Decimal(str(ov["default_max_cost_rmb"])))
            cost_src = (
                tenant_llm_context.source_for("default_max_cost_rmb")
                if tenant_llm_context
                else "TENANT_CUSTOM"
            )

        if eff_base_url is None:
            base_url_src: FieldSourceKind = "GLOBAL_LOCK" if self.settings.strict_inner_model_only else "DEFAULT_FALLBACK"
        else:
            base_url_src = (
                tenant_llm_context.source_for("custom_base_url") if tenant_llm_context else "TENANT_CUSTOM"
            )

        return {
            "channel_env": eff_env,
            "text_model": txt_route.model_name,
            "vision_model": vis_model_val,
            "model_source": eff_model_source,
            "custom_base_url": eff_base_url,
            "require_byok_vision": req_byok_vis,
            "vision_route_source": vis_route_source,
            "vision_fallback_channel": vision_fallback_channel,
            "vision_fallback_endpoint_host": vision_fallback_endpoint_host,
            "byok_vision_ready": byok_vis_ready,
            "default_tier": eff_tier,
            "default_max_steps": eff_steps,
            "default_max_vision_calls": eff_vis_calls,
            "default_max_total_tokens": eff_max_tokens,
            "default_max_cost_rmb": _format_cost_str(eff_max_cost),
            "strict_inner_model_only": bool(self.settings.strict_inner_model_only),
            "field_sources": {
                "channel_env": env_src,
                "text_model": text_src,
                "vision_model": vis_field_src,
                "custom_base_url": base_url_src,
                "default_tier": tier_src,
                "default_max_steps": steps_src,
                "default_max_vision_calls": vis_calls_src,
                "default_max_total_tokens": tokens_src,
                "default_max_cost_rmb": cost_src,
            },
        }

    def _default_openai_transport(
        self,
        route: RouteSelection,
        messages: list[dict[str, Any]],
        temperature: float | None,
        timeout: float,
    ) -> dict[str, Any]:
        import httpx
        from openai import APIConnectionError, APIStatusError, APITimeoutError, OpenAI

        abort_ctrl = _ACTIVE_LLM_ABORT.get()
        if abort_ctrl is not None and abort_ctrl.is_aborted():
            raise LLMCallAbortedError("LLM call aborted before HTTP client creation")

        if route.uses_custom_api_key:
            api_key = (_ACTIVE_API_KEY_OVERRIDE.get() or "").strip()
            if not api_key:
                raise ValueError("Missing BYOK API key for custom endpoint")
        else:
            api_key = os.environ.get(route.api_key_env, "").strip() or "EMPTY"
        client_timeout: Any = timeout
        if getattr(OpenAI, "__module__", "").startswith("openai"):
            import httpx

            eff_t = float(timeout)
            client_timeout = httpx.Timeout(
                eff_t,
                connect=min(15.0, eff_t),
                read=eff_t,
                write=min(30.0, eff_t),
            )
        client = OpenAI(base_url=route.base_url, api_key=api_key, timeout=client_timeout, max_retries=0)
        if abort_ctrl is not None:
            abort_ctrl.attach_client(client)

        eff_temp = route.temperature if temperature is None else float(temperature)
        max_retries = max(0, int(getattr(self.settings, "llm_transient_max_retries", 2)))
        eff_max_tokens_raw = _ACTIVE_MAX_TOKENS_OVERRIDE.get()
        eff_max_tokens = int(eff_max_tokens_raw) if (eff_max_tokens_raw is not None and int(eff_max_tokens_raw) > 0) else 0
        cfg_disable_thinking = bool(getattr(self.settings, "llm_disable_thinking", False))
        cfg_thinking_budget = max(0, int(getattr(self.settings, "llm_thinking_budget", 0) or 0))
        tb_override = _ACTIVE_THINKING_BUDGET_OVERRIDE.get()
        if tb_override is not None:
            cfg_thinking_budget = max(0, int(tb_override))
        cache_enabled = bool(
            getattr(self.settings, "llm_param_fallback_cache", False) or cfg_thinking_budget > 0
        )
        cache_key = (route.base_url, route.model_name)
        cached_skips: set[str] = set()
        if cache_enabled:
            with self._downgrade_cache_lock:
                cached_skips = set(self._endpoint_downgrade_cache.get(cache_key) or ())
        send_disable_thinking = cfg_disable_thinking and ("enable_thinking" not in cached_skips)
        eff_thinking_budget = 0 if ("thinking_budget" in cached_skips) else cfg_thinking_budget
        newly_downgraded: set[str] = set()
        transient_errors = (
            APIConnectionError,
            APITimeoutError,
            ConnectionError,
            TimeoutError,
            httpx.ConnectError,
            httpx.ReadTimeout,
            httpx.RemoteProtocolError,
            httpx.ReadError,
            httpx.WriteError,
        )
        abort_io_errors = (
            *transient_errors,
            httpx.HTTPError,
            OSError,
            RuntimeError,
        )
        backoff_delays = (0.5, 1.5, 3.0, 5.0, 8.0)
        host = extract_endpoint_host(route.base_url) or "unknown"
        attempt = 0
        transient_retry_idx = 0
        completion = None
        t_start = time.perf_counter()
        try:
            while True:
                if abort_ctrl is not None and abort_ctrl.is_aborted():
                    raise LLMCallAbortedError("LLM call aborted before attempt")
                attempt += 1
                create_kwargs: dict[str, Any] = {
                    "model": route.model_name,
                    "messages": messages,  # type: ignore[arg-type]
                    "temperature": eff_temp,
                }
                if eff_max_tokens > 0:
                    create_kwargs["max_tokens"] = eff_max_tokens
                extra_body: dict[str, Any] = {}
                if send_disable_thinking:
                    extra_body["enable_thinking"] = False
                if eff_thinking_budget > 0:
                    extra_body["thinking_budget"] = eff_thinking_budget
                if extra_body:
                    create_kwargs["extra_body"] = extra_body
                try:
                    completion = client.chat.completions.create(**create_kwargs)
                    break
                except APIStatusError as exc:
                    status_code = getattr(exc, "status_code", None)
                    if status_code in (400, 422):
                        if eff_thinking_budget > 0:
                            eff_thinking_budget = 0
                            newly_downgraded.add("thinking_budget")
                            _LOGGER.warning(
                                "LLM thinking_budget fallback: channel=%s model=%s host=%s status=%s attempt=%d",
                                route.channel,
                                route.model_name,
                                host,
                                status_code,
                                attempt,
                            )
                            continue
                        if send_disable_thinking:
                            send_disable_thinking = False
                            newly_downgraded.add("enable_thinking")
                            _LOGGER.warning(
                                "LLM disable_thinking fallback: channel=%s model=%s host=%s status=%s attempt=%d",
                                route.channel,
                                route.model_name,
                                host,
                                status_code,
                                attempt,
                            )
                            continue
                    if status_code in _RETRYABLE_HTTP_STATUSES:
                        if abort_ctrl is not None and abort_ctrl.is_aborted():
                            raise LLMCallAbortedError("LLM call aborted during retryable status") from exc
                        if transient_retry_idx >= max_retries:
                            elapsed_ms = int((time.perf_counter() - t_start) * 1000)
                            _LOGGER.warning(
                                "LLM call failed after retries: channel=%s model=%s host=%s status=%s attempt=%d latency_ms=%d",
                                route.channel,
                                route.model_name,
                                host,
                                status_code,
                                attempt,
                                elapsed_ms,
                            )
                            raise
                        delay = (
                            backoff_delays[transient_retry_idx]
                            if transient_retry_idx < len(backoff_delays)
                            else backoff_delays[-1]
                        )
                        transient_retry_idx += 1
                        _LOGGER.warning(
                            "LLM transient retry: channel=%s model=%s host=%s status=%s attempt=%d backoff_sec=%.1f",
                            route.channel,
                            route.model_name,
                            host,
                            status_code,
                            attempt,
                            delay,
                        )
                        if abort_ctrl is None:
                            time.sleep(delay)
                        else:
                            abort_ctrl.wait(delay)
                            if abort_ctrl.is_aborted():
                                raise LLMCallAbortedError("LLM call aborted during backoff wait") from exc
                        continue
                    elapsed_ms = int((time.perf_counter() - t_start) * 1000)
                    _LOGGER.warning(
                        "LLM non-retryable status: channel=%s model=%s host=%s status=%s attempt=%d latency_ms=%d",
                        route.channel,
                        route.model_name,
                        host,
                        status_code,
                        attempt,
                        elapsed_ms,
                    )
                    raise
                except transient_errors as exc:
                    if abort_ctrl is not None and abort_ctrl.is_aborted():
                        raise LLMCallAbortedError("LLM call aborted during HTTP request") from exc
                    if transient_retry_idx >= max_retries:
                        elapsed_ms = int((time.perf_counter() - t_start) * 1000)
                        _LOGGER.warning(
                            "LLM call failed after retries: channel=%s model=%s host=%s error=%s attempt=%d latency_ms=%d",
                            route.channel,
                            route.model_name,
                            host,
                            type(exc).__name__,
                            attempt,
                            elapsed_ms,
                        )
                        raise
                    delay = (
                        backoff_delays[transient_retry_idx]
                        if transient_retry_idx < len(backoff_delays)
                        else backoff_delays[-1]
                    )
                    transient_retry_idx += 1
                    _LOGGER.warning(
                        "LLM transient retry: channel=%s model=%s host=%s error=%s attempt=%d backoff_sec=%.1f",
                        route.channel,
                        route.model_name,
                        host,
                        type(exc).__name__,
                        attempt,
                        delay,
                    )
                    if abort_ctrl is None:
                        time.sleep(delay)
                    else:
                        abort_ctrl.wait(delay)
                        if abort_ctrl.is_aborted():
                            raise LLMCallAbortedError("LLM call aborted during backoff wait") from exc
                except abort_io_errors as exc:
                    if abort_ctrl is not None and abort_ctrl.is_aborted():
                        raise LLMCallAbortedError("LLM call aborted during HTTP IO") from exc
                    elapsed_ms = int((time.perf_counter() - t_start) * 1000)
                    _LOGGER.warning(
                        "LLM transport error: channel=%s model=%s host=%s error=%s attempt=%d latency_ms=%d",
                        route.channel,
                        route.model_name,
                        host,
                        type(exc).__name__,
                        attempt,
                        elapsed_ms,
                    )
                    raise
        finally:
            if abort_ctrl is not None:
                abort_ctrl.detach_client(client)

        assert completion is not None
        if cache_enabled and newly_downgraded:
            with self._downgrade_cache_lock:
                self._endpoint_downgrade_cache.setdefault(cache_key, set()).update(newly_downgraded)
        elapsed_ms = int((time.perf_counter() - t_start) * 1000)
        text = completion.choices[0].message.content or ""
        usage = completion.usage
        p_tok = int(getattr(usage, "prompt_tokens", 0) or 0)
        v_tok = int(getattr(usage, "vision_tokens", 0) or 0)
        c_tok = int(getattr(usage, "completion_tokens", 0) or 0)
        _LOGGER.info(
            "LLM call completed: channel=%s model=%s host=%s latency_ms=%d prompt_tokens=%d completion_tokens=%d attempt=%d",
            route.channel,
            route.model_name,
            host,
            elapsed_ms,
            p_tok,
            c_tok,
            attempt,
        )
        return {
            "content": text,
            "prompt_tokens": p_tok,
            "vision_tokens": v_tok,
            "completion_tokens": c_tok,
        }

    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        channel: ChannelKind = "text",
        model_override: str | None = None,
        is_batch: bool = False,
        force_offpeak: bool = False,
        now_local: datetime | None = None,
        temperature: float | None = None,
        timeout: float | None = None,
        forbidden_secrets: Sequence[str] = (),
        tenant_llm_context: TenantLLMContext | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        route = self.resolve_route(
            channel,
            model_override=model_override,
            is_batch=is_batch,
            force_offpeak=force_offpeak,
            now_local=now_local,
            tenant_llm_context=tenant_llm_context,
        )
        merged_secrets = list(forbidden_secrets)
        if tenant_llm_context and tenant_llm_context.api_key:
            merged_secrets.append(tenant_llm_context.api_key)
        clean_msgs, san_stats = sanitize_messages(messages, forbidden_secrets=merged_secrets)
        eff_timeout = route.timeout_sec if timeout is None else float(timeout)

        key_override = (
            tenant_llm_context.api_key
            if (route.uses_custom_api_key and tenant_llm_context is not None)
            else None
        )
        max_tok_override = int(max_tokens) if (max_tokens is not None and int(max_tokens) > 0) else None
        token = _ACTIVE_API_KEY_OVERRIDE.set(key_override)
        max_tok_token = _ACTIVE_MAX_TOKENS_OVERRIDE.set(max_tok_override)
        try:
            abort_ctrl = _ACTIVE_LLM_ABORT.get()
            if abort_ctrl is not None and abort_ctrl.is_aborted():
                raise LLMCallAbortedError("LLM call aborted before transport")
            t0 = time.perf_counter()
            raw = self._transport(route, clean_msgs, temperature, eff_timeout)
            elapsed_ms = int((time.perf_counter() - t0) * 1000)
        finally:
            _ACTIVE_MAX_TOKENS_OVERRIDE.reset(max_tok_token)
            _ACTIVE_API_KEY_OVERRIDE.reset(token)

        p_tok = int(raw.get("prompt_tokens", 0))
        v_tok = int(raw.get("vision_tokens", 0))
        c_tok = int(raw.get("completion_tokens", 0))

        if route.model_source == "BYOK":
            platform_cost = Decimal("0.0000")
            tenant_cost: Decimal | None = None
            if tenant_llm_context is not None:
                t_in_1m = tenant_llm_context.tenant_price_in_per_1m
                t_out_1m = tenant_llm_context.tenant_price_out_per_1m
                if t_in_1m is None and tenant_llm_context.tenant_price_in_per_1k is not None:
                    t_in_1m = tenant_llm_context.tenant_price_in_per_1k * _PRICE_UNIT_1K
                if t_out_1m is None and tenant_llm_context.tenant_price_out_per_1k is not None:
                    t_out_1m = tenant_llm_context.tenant_price_out_per_1k * _PRICE_UNIT_1K
                if t_in_1m is not None and t_out_1m is not None:
                    t_in = (Decimal(p_tok + v_tok) / _PRICE_UNIT_1M) * t_in_1m
                    t_out = (Decimal(c_tok) / _PRICE_UNIT_1M) * t_out_1m
                    tenant_cost = _quantize_cost(t_in + t_out)
        else:
            p_in_1m = route.price_in_per_1m
            p_out_1m = route.price_out_per_1m
            if p_in_1m is None:
                p_in_1m = route.price_in_per_1k * _PRICE_UNIT_1K
            if p_out_1m is None:
                p_out_1m = route.price_out_per_1k * _PRICE_UNIT_1K
            cost_in = (Decimal(p_tok + v_tok) / _PRICE_UNIT_1M) * p_in_1m
            cost_out = (Decimal(c_tok) / _PRICE_UNIT_1M) * p_out_1m
            platform_cost = _quantize_cost(cost_in + cost_out)
            tenant_cost = None

        resp = LLMResponse(
            content=str(raw.get("content", "")),
            route=route,
            prompt_tokens=p_tok,
            vision_tokens=v_tok,
            completion_tokens=c_tok,
            cost_rmb=platform_cost,
            latency_ms=elapsed_ms,
            sanitized_stats=san_stats,
            raw=raw,
            platform_cost_rmb=platform_cost,
            tenant_cost_rmb=tenant_cost,
            model_source=route.model_source,
            vision_route_source=route.vision_route_source,
        )
        self._ledger.record(resp)
        return resp

    def chat_vision(
        self,
        messages: list[dict[str, Any]],
        *,
        image_bytes_list: Sequence[bytes],
        image_mime: str = "image/png",
        detail: Literal["low", "high", "auto"] = "auto",
        model_override: str | None = None,
        temperature: float | None = None,
        timeout: float | None = None,
        forbidden_secrets: Sequence[str] = (),
        tenant_llm_context: TenantLLMContext | None = None,
    ) -> LLMResponse:
        """封装本地/ROI 裁剪截图并经 vision 通道发送多模态感知请求。"""
        if not image_bytes_list:
            raise ValueError("image_bytes_list must not be empty for chat_vision")

        augmented = [dict(m) for m in messages]
        image_parts = []
        for raw_img in image_bytes_list:
            b64 = base64.b64encode(raw_img).decode("ascii")
            image_parts.append({
                "type": "image_url",
                "image_url": {"url": f"data:{image_mime};base64,{b64}", "detail": detail},
            })

        last_user_idx = next(
            (idx for idx in range(len(augmented) - 1, -1, -1) if augmented[idx].get("role") == "user"),
            None,
        )
        if last_user_idx is None:
            augmented.append({"role": "user", "content": image_parts})
        else:
            orig_content = augmented[last_user_idx].get("content")
            if isinstance(orig_content, str):
                augmented[last_user_idx]["content"] = [{"type": "text", "text": orig_content}, *image_parts]
            elif isinstance(orig_content, list):
                augmented[last_user_idx]["content"] = [*orig_content, *image_parts]
            else:
                augmented[last_user_idx]["content"] = image_parts

        return self.chat(
            augmented,
            channel="vision",
            model_override=model_override,
            temperature=temperature,
            timeout=timeout,
            forbidden_secrets=forbidden_secrets,
            tenant_llm_context=tenant_llm_context,
        )

    def chat_structured_with_repair(
        self,
        messages: list[dict[str, Any]],
        schema_model: type[TModel],
        *,
        channel: ChannelKind = "text",
        model_override: str | None = None,
        max_repair_rounds: int = 2,
        validator_fn: Callable[[TModel], None] | None = None,
        forbidden_secrets: Sequence[str] = (),
        tenant_llm_context: TenantLLMContext | None = None,
        is_batch: bool = False,
        force_offpeak: bool = False,
        now_local: datetime | None = None,
        max_tokens: int | None = None,
    ) -> tuple[TModel, list[LLMResponse]]:
        """结构化感知与报错回灌自愈循环：校验失败则把精确错误回灌模型重修。"""
        convo = [dict(m) for m in messages]
        history_resps: list[LLMResponse] = []
        last_err = ""
        cfg_max_tok = int(getattr(self.settings, "llm_structured_max_tokens", 0) or 0)
        eff_max_tokens = (
            int(max_tokens)
            if (max_tokens is not None and int(max_tokens) > 0)
            else (cfg_max_tok if cfg_max_tok > 0 else None)
        )

        for attempt in range(max_repair_rounds + 1):
            abort_ctrl = _ACTIVE_LLM_ABORT.get()
            if abort_ctrl is not None and abort_ctrl.is_aborted():
                raise LLMCallAbortedError("LLM structured call aborted before attempt")
            try:
                resp = self.chat(
                    convo,
                    channel=channel,
                    model_override=model_override,
                    forbidden_secrets=forbidden_secrets,
                    tenant_llm_context=tenant_llm_context,
                    is_batch=is_batch,
                    force_offpeak=force_offpeak,
                    now_local=now_local,
                    max_tokens=eff_max_tokens,
                )
            except LLMCallAbortedError:
                raise
            history_resps.append(resp)
            json_candidate = _extract_json_text(resp.content)
            try:
                payload = json.loads(json_candidate)
                parsed = schema_model.model_validate(payload)
                if validator_fn is not None:
                    validator_fn(parsed)
                return parsed, history_resps
            except (json.JSONDecodeError, ValidationError, ValueError) as exc:
                last_err = str(exc)
                if attempt >= max_repair_rounds:
                    break
                convo.append({"role": "assistant", "content": resp.content})
                convo.append({
                    "role": "user",
                    "content": (
                        f"上轮输出未通过确定性结构/规则校验，报错明细如下：\n{last_err}\n"
                        "请仅基于真实上下文修正并只输出合法 JSON 对象，严禁编造缺失值。"
                    ),
                })

        raise StructuredRepairError(
            f"Structured output failed after {max_repair_rounds + 1} attempts: {last_err}"
        )

    def usage_summary(self) -> dict[str, Any]:
        return self._ledger.snapshot()
