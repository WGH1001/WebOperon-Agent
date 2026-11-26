# -*- coding: utf-8 -*-
"""W01 · 双通道路由 LLM 网关、确定性报错回灌自愈与 Decimal 账本。"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, ROUND_HALF_UP
import ipaddress
import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Literal, Sequence, TypeVar
from urllib.parse import urlparse

from pydantic import BaseModel, ValidationError
import yaml

from core.privacy_sanitizer import sanitize_messages
from core.settings import AppSettings

ChannelKind = Literal["text", "vision", "batch_offpeak"]
TModel = TypeVar("TModel", bound=BaseModel)

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_MODELS_YAML = _PROJECT_ROOT / "config" / "models.yaml"
_ENV_EXPAND_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_COST_QUANT = Decimal("0.0001")
_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)


class InnerModelHostForbiddenError(ValueError):
    """启用 STRICT_INNER_MODEL_ONLY 后尝试请求非内网/非白名单域名时触发。"""


class StructuredRepairError(RuntimeError):
    """结构化输出经过有界报错回灌自愈后仍未收敛时触发。"""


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


TransportCallable = Callable[[RouteSelection, list[dict[str, Any]], float | None, float], dict[str, Any]]


def _expand_env_vars(value: str) -> str:
    def _sub(match: re.Match[str]) -> str:
        var_name = match.group(1)
        default_val = match.group(2) if match.group(2) is not None else ""
        return os.environ.get(var_name, "") or default_val

    return _ENV_EXPAND_RE.sub(_sub, value)


def _quantize_cost(value: Decimal) -> Decimal:
    return value.quantize(_COST_QUANT, rounding=ROUND_HALF_UP)


def _is_inner_host(base_url: str, extra_hosts: Sequence[str] = ()) -> bool:
    host = (urlparse(base_url).hostname or "").strip().lower()
    if not host:
        return False
    if host in {"localhost", "127.0.0.1", "::1"} or host in set(extra_hosts):
        return True
    if host.endswith(".local") or host.endswith(".internal"):
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        return ip_obj.is_private or ip_obj.is_loopback
    except ValueError:
        return False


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
    """双通道路由、隐私脱敏与结构化自愈重试大模型网关。"""

    def __init__(
        self,
        settings: AppSettings | None = None,
        config_path: Path | str | None = None,
        transport: TransportCallable | None = None,
    ) -> None:
        self.settings = settings or AppSettings.from_env()
        self.config_path = Path(config_path) if config_path else _DEFAULT_MODELS_YAML
        self._config = self._load_config()
        self._transport = transport or self._default_openai_transport
        self._ledger = UsageLedger()

    def _load_config(self) -> dict[str, Any]:
        raw_text = self.config_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text) or {}
        if not isinstance(data, dict) or "environments" not in data:
            raise ValueError(f"Invalid models.yaml structure in {self.config_path}")
        return data

    def _resolve_env_name(self) -> str:
        if self.settings.model_env:
            return self.settings.model_env
        raw_def = str(self._config.get("default_env") or "demo")
        return _expand_env_vars(raw_def) or "demo"

    def is_in_offpeak_window(self, now_local: datetime | None = None) -> bool:
        return self.settings.is_offpeak_time(now_local=now_local)

    def list_vision_candidates(self) -> list[dict[str, Any]]:
        """列出当前环境下视觉通道全部候选模型（供 W04 20~30 图选型评测）。"""
        env_name = self._resolve_env_name()
        env_cfg = self._config["environments"][env_name]
        vis_cfg = env_cfg["channels"]["vision"]
        default_key = vis_cfg.get("default_model")
        out: list[dict[str, Any]] = []
        for mkey, mdata in (vis_cfg.get("models") or {}).items():
            out.append({
                "model_key": mkey,
                "model_name": mdata["model_name"],
                "base_url": _expand_env_vars(str(mdata["base_url"])),
                "is_default": mkey == default_key,
                "price_in_per_1k": str(mdata.get("price_in_per_1k", "0")),
                "price_out_per_1k": str(mdata.get("price_out_per_1k", "0")),
            })
        return out

    def resolve_route(
        self,
        channel: ChannelKind = "text",
        *,
        model_override: str | None = None,
        is_batch: bool = False,
        force_offpeak: bool = False,
        now_local: datetime | None = None,
    ) -> RouteSelection:
        env_name = self._resolve_env_name()
        env_cfg = self._config["environments"].get(env_name)
        if not env_cfg:
            raise KeyError(f"Unknown MODEL_ENV={env_name!r} in {self.config_path}")

        channels = env_cfg["channels"]
        offpeak_now = force_offpeak or self.is_in_offpeak_window(now_local=now_local)

        effective_channel: ChannelKind = channel
        if channel == "batch_offpeak":
            effective_channel = "batch_offpeak" if offpeak_now else "text"
        elif channel == "text" and is_batch and offpeak_now and "batch_offpeak" in channels:
            effective_channel = "batch_offpeak"

        ch_cfg = channels[effective_channel]
        models_map: dict[str, Any] = ch_cfg["models"]

        chosen_key = ch_cfg["default_model"]
        if model_override:
            if model_override in models_map:
                chosen_key = model_override
            else:
                matched = [k for k, v in models_map.items() if v.get("model_name") == model_override]
                if not matched:
                    raise KeyError(
                        f"Model override {model_override!r} not found in channel={effective_channel!r}"
                    )
                chosen_key = matched[0]

        m_cfg = models_map[chosen_key]
        base_url = _expand_env_vars(str(m_cfg["base_url"]))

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
            price_in_per_1k=Decimal(str(m_cfg.get("price_in_per_1k", "0"))),
            price_out_per_1k=Decimal(str(m_cfg.get("price_out_per_1k", "0"))),
            is_offpeak_active=(effective_channel == "batch_offpeak"),
        )

    def _default_openai_transport(
        self,
        route: RouteSelection,
        messages: list[dict[str, Any]],
        temperature: float | None,
        timeout: float,
    ) -> dict[str, Any]:
        from openai import OpenAI

        api_key = os.environ.get(route.api_key_env, "").strip() or "EMPTY"
        client = OpenAI(base_url=route.base_url, api_key=api_key, timeout=timeout, max_retries=0)
        eff_temp = route.temperature if temperature is None else float(temperature)
        completion = client.chat.completions.create(
            model=route.model_name,
            messages=messages,  # type: ignore[arg-type]
            temperature=eff_temp,
        )
        text = completion.choices[0].message.content or ""
        usage = completion.usage
        return {
            "content": text,
            "prompt_tokens": int(getattr(usage, "prompt_tokens", 0) or 0),
            "vision_tokens": int(getattr(usage, "vision_tokens", 0) or 0),
            "completion_tokens": int(getattr(usage, "completion_tokens", 0) or 0),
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
    ) -> LLMResponse:
        route = self.resolve_route(
            channel,
            model_override=model_override,
            is_batch=is_batch,
            force_offpeak=force_offpeak,
            now_local=now_local,
        )
        clean_msgs, san_stats = sanitize_messages(messages, forbidden_secrets=forbidden_secrets)
        eff_timeout = route.timeout_sec if timeout is None else float(timeout)

        t0 = time.perf_counter()
        raw = self._transport(route, clean_msgs, temperature, eff_timeout)
        elapsed_ms = int((time.perf_counter() - t0) * 1000)

        p_tok = int(raw.get("prompt_tokens", 0))
        v_tok = int(raw.get("vision_tokens", 0))
        c_tok = int(raw.get("completion_tokens", 0))

        cost_in = (Decimal(p_tok + v_tok) / Decimal("1000")) * route.price_in_per_1k
        cost_out = (Decimal(c_tok) / Decimal("1000")) * route.price_out_per_1k
        total_cost = _quantize_cost(cost_in + cost_out)

        resp = LLMResponse(
            content=str(raw.get("content", "")),
            route=route,
            prompt_tokens=p_tok,
            vision_tokens=v_tok,
            completion_tokens=c_tok,
            cost_rmb=total_cost,
            latency_ms=elapsed_ms,
            sanitized_stats=san_stats,
            raw=raw,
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
    ) -> tuple[TModel, list[LLMResponse]]:
        """结构化感知与报错回灌自愈循环：校验失败则把精确错误回灌模型重修。"""
        convo = [dict(m) for m in messages]
        history_resps: list[LLMResponse] = []
        last_err = ""

        for attempt in range(max_repair_rounds + 1):
            resp = self.chat(
                convo,
                channel=channel,
                model_override=model_override,
                forbidden_secrets=forbidden_secrets,
            )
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
