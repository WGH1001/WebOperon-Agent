# -*- coding: utf-8 -*-
"""W06 · 三档降级策略加载器与单任务硬熔断器（独立单任务账本，禁写死阈值）。"""
from __future__ import annotations

from dataclasses import dataclass, replace
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Mapping, Sequence

import yaml

from core.llm_gateway import LLMResponse
from core.perception_models import VLMTriggerDecision
from core.planner_models import AgentRunState, CircuitBreakReason, VisionMode
from core.settings import TierMode

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_TIER_BUDGETS_YAML = _PROJECT_ROOT / "config" / "tier_budgets.yaml"
_COST_QUANT = Decimal("0.0001")
UNLIMITED_BUDGET_MAX_CONSECUTIVE_HEALS = 8


def _quant_cost(val: Decimal) -> Decimal:
    return val.quantize(_COST_QUANT, rounding=ROUND_HALF_UP)


@dataclass(frozen=True)
class TierBudgetSpec:
    """单个降级策略档位的资源与熔断预算规格。"""

    tier: TierMode
    description: str
    max_steps: int
    max_vision_calls: int
    max_consecutive_heals: int
    max_total_tokens: int
    max_cost_rmb: Decimal
    step_timeout_sec: int
    stagnation_threshold: int
    allow_proactive_vision: bool
    vision_mode: VisionMode


@dataclass(frozen=True)
class CircuitBreakDecision:
    """熔断检查结果。"""

    broken: bool
    reason: CircuitBreakReason
    message: str


class TierPolicyStore:
    """从 config/tier_budgets.yaml 加载并校验三档降级预算阈值。"""

    def __init__(
        self,
        policy_path: Path | str | None = None,
        raw_data: Mapping[str, Any] | None = None,
    ) -> None:
        self.policy_path = Path(policy_path) if policy_path else _DEFAULT_TIER_BUDGETS_YAML
        if raw_data is not None:
            data = dict(raw_data)
        else:
            if not self.policy_path.is_file():
                raise ValueError(f"Tier budgets config file not found: {self.policy_path}")
            data = yaml.safe_load(self.policy_path.read_text(encoding="utf-8")) or {}

        tiers_raw = data.get("tiers")
        if not isinstance(tiers_raw, Mapping):
            raise ValueError(f"Invalid tier_budgets.yaml structure in {self.policy_path}")

        parsed: dict[TierMode, TierBudgetSpec] = {}
        for key in ("fast", "balanced", "precision"):
            cfg = tiers_raw.get(key)
            if not isinstance(cfg, Mapping):
                raise ValueError(f"Missing tier {key!r} in {self.policy_path}")
            max_steps_v = int(cfg["max_steps"])
            max_vis_v = int(cfg["max_vision_calls"])
            max_heals_v = int(cfg["max_consecutive_heals"])
            max_tok_v = int(cfg["max_total_tokens"])
            max_cost_v = _quant_cost(Decimal(str(cfg["max_cost_rmb"])))
            if max_steps_v < 0 or max_heals_v <= 0 or max_vis_v < 0:
                raise ValueError(f"Invalid step/heal/vision threshold for tier {key!r}")
            if max_tok_v < 0:
                raise ValueError(f"max_total_tokens for tier {key!r} must be >= 0")
            if max_cost_v < Decimal("0.0000"):
                raise ValueError(f"max_cost_rmb for tier {key!r} must be >= 0.0000")
            parsed[key] = TierBudgetSpec(
                tier=key,  # type: ignore[arg-type]
                description=str(cfg.get("description") or ""),
                max_steps=max_steps_v,
                max_vision_calls=max_vis_v,
                max_consecutive_heals=max_heals_v,
                max_total_tokens=max_tok_v,
                max_cost_rmb=max_cost_v,
                step_timeout_sec=int(cfg["step_timeout_sec"]),
                stagnation_threshold=int(cfg["stagnation_threshold"]),
                allow_proactive_vision=bool(cfg.get("allow_proactive_vision", False)),
                vision_mode=str(cfg.get("vision_mode") or "roi_first"),  # type: ignore[arg-type]
            )
        self._specs = parsed

    def get_spec(self, tier: TierMode) -> TierBudgetSpec:
        if tier not in self._specs:
            raise KeyError(f"Unknown tier mode: {tier!r}")
        return self._specs[tier]


def apply_tier_budget_overrides(
    base: TierBudgetSpec,
    overrides: Mapping[str, Any] | None = None,
) -> TierBudgetSpec:
    """将运行期预算覆盖项应用至 TierBudgetSpec（保留正数连续自愈上限护栏）。"""
    if not overrides:
        return base
    eff_steps = (
        int(overrides["default_max_steps"])
        if overrides.get("default_max_steps") is not None
        else base.max_steps
    )
    eff_vis = (
        int(overrides["default_max_vision_calls"])
        if overrides.get("default_max_vision_calls") is not None
        else base.max_vision_calls
    )
    eff_tokens = (
        int(overrides["default_max_total_tokens"])
        if overrides.get("default_max_total_tokens") is not None
        else base.max_total_tokens
    )
    eff_cost = (
        _quant_cost(Decimal(str(overrides["default_max_cost_rmb"])))
        if overrides.get("default_max_cost_rmb") is not None
        else base.max_cost_rmb
    )
    eff_heals = (
        int(overrides["default_max_consecutive_heals"])
        if overrides.get("default_max_consecutive_heals") is not None
        else base.max_consecutive_heals
    )
    if eff_heals <= 0:
        raise ValueError("default_max_consecutive_heals must be > 0")
    return replace(
        base,
        max_steps=eff_steps,
        max_vision_calls=eff_vis,
        max_total_tokens=eff_tokens,
        max_cost_rmb=eff_cost,
        max_consecutive_heals=eff_heals,
    )


class TierCircuitBreaker:
    """单任务独立计账与先检后调硬熔断器（严禁混用全局跨任务账本）。"""

    def __init__(
        self,
        spec: TierBudgetSpec,
        initial_state: AgentRunState | None = None,
    ) -> None:
        self.spec = spec
        if initial_state is not None:
            self.steps_used = initial_state.steps_used
            self.vision_calls_used = initial_state.vision_calls_used
            self.consecutive_heals = initial_state.consecutive_heals
            self.total_prompt_tokens = initial_state.total_prompt_tokens
            self.total_vision_tokens = initial_state.total_vision_tokens
            self.total_completion_tokens = initial_state.total_completion_tokens
            self.total_cost_rmb = _quant_cost(initial_state.total_cost_rmb)
        else:
            self.steps_used = 0
            self.vision_calls_used = 0
            self.consecutive_heals = 0
            self.total_prompt_tokens = 0
            self.total_vision_tokens = 0
            self.total_completion_tokens = 0
            self.total_cost_rmb = Decimal("0.0000")

    @property
    def total_tokens(self) -> int:
        return self.total_prompt_tokens + self.total_vision_tokens + self.total_completion_tokens

    def check_before_step(self) -> CircuitBreakDecision:
        if self.spec.max_steps > 0 and self.steps_used >= self.spec.max_steps:
            return CircuitBreakDecision(
                broken=True,
                reason="STEP_LIMIT",
                message=f"单任务步数达到 {self.spec.tier} 档上限 ({self.steps_used}/{self.spec.max_steps})，已熔断挂起",
            )
        if self.consecutive_heals >= self.spec.max_consecutive_heals:
            return CircuitBreakDecision(
                broken=True,
                reason="HEAL_LIMIT",
                message=(
                    f"连续自愈次数达到 {self.spec.tier} 档上限 "
                    f"({self.consecutive_heals}/{self.spec.max_consecutive_heals})，已熔断升级人工"
                ),
            )
        if self.spec.max_total_tokens > 0 and self.total_tokens >= self.spec.max_total_tokens:
            return CircuitBreakDecision(
                broken=True,
                reason="TOKEN_BUDGET",
                message=(
                    f"单任务 Token 消耗达到 {self.spec.tier} 档上限 "
                    f"({self.total_tokens}/{self.spec.max_total_tokens})，已熔断保护"
                ),
            )
        if self.spec.max_cost_rmb > Decimal("0.0000") and self.total_cost_rmb >= self.spec.max_cost_rmb:
            return CircuitBreakDecision(
                broken=True,
                reason="COST_BUDGET",
                message=(
                    f"单任务费用达到 {self.spec.tier} 档上限 "
                    f"(¥{self.total_cost_rmb:.4f}/¥{self.spec.max_cost_rmb:.4f})，已熔断保护"
                ),
            )
        return CircuitBreakDecision(broken=False, reason="NONE", message="")

    def check_vision_allowed(
        self,
        trigger: VLMTriggerDecision,
    ) -> tuple[bool, CircuitBreakDecision]:
        """按档位判断是否唤醒 VLM 视觉通道；若需唤醒但超出次数上限则触发 VISION_LIMIT 熔断。"""
        non_captcha_reasons = [r for r in trigger.reasons if r != "CAPTCHA_OR_AUTH_CHALLENGE"]
        wants_vision = False

        if self.spec.tier == "fast":
            # 极速经济档：常规步 0 视觉 Token，仅连续停滞或语义真空/Canvas 允许 ROI 求助
            wants_vision = any(r in ("STAGNATION_HEAL", "SEMANTIC_VACUUM") for r in non_captcha_reasons)
        elif self.spec.tier == "balanced":
            wants_vision = bool(non_captcha_reasons)
        else:
            wants_vision = self.spec.allow_proactive_vision or bool(non_captcha_reasons)

        if not wants_vision:
            return False, CircuitBreakDecision(broken=False, reason="NONE", message="")

        if self.spec.max_vision_calls > 0 and self.vision_calls_used >= self.spec.max_vision_calls:
            return False, CircuitBreakDecision(
                broken=True,
                reason="VISION_LIMIT",
                message=(
                    f"视觉调用次数达到 {self.spec.tier} 档上限 "
                    f"({self.vision_calls_used}/{self.spec.max_vision_calls})，已熔断保护"
                ),
            )
        return True, CircuitBreakDecision(broken=False, reason="NONE", message="")

    def record_llm_responses(
        self,
        responses: Sequence[LLMResponse],
        *,
        used_vision: bool = False,
    ) -> tuple[int, int, int, Decimal]:
        p_sum = 0
        v_sum = 0
        c_sum = 0
        cost_sum = Decimal("0.0000")
        for r in responses:
            p_sum += r.prompt_tokens
            v_sum += r.vision_tokens
            c_sum += r.completion_tokens
            cost_sum = _quant_cost(cost_sum + r.cost_rmb)

        self.total_prompt_tokens += p_sum
        self.total_vision_tokens += v_sum
        self.total_completion_tokens += c_sum
        self.total_cost_rmb = _quant_cost(self.total_cost_rmb + cost_sum)
        if used_vision:
            self.vision_calls_used += 1
        return p_sum, v_sum, c_sum, cost_sum

    def record_heal_or_progress(self, *, progressed: bool, heal_triggered: bool) -> None:
        if heal_triggered:
            self.consecutive_heals += 1
        elif progressed:
            self.consecutive_heals = 0

    def increment_step(self) -> None:
        self.steps_used += 1

    def snapshot_metrics(self) -> dict[str, Any]:
        return {
            "tier": self.spec.tier,
            "steps_used": self.steps_used,
            "vision_calls_used": self.vision_calls_used,
            "consecutive_heals": self.consecutive_heals,
            "total_prompt_tokens": self.total_prompt_tokens,
            "total_vision_tokens": self.total_vision_tokens,
            "total_completion_tokens": self.total_completion_tokens,
            "total_tokens": self.total_tokens,
            "total_cost_rmb": f"{self.total_cost_rmb:.4f}",
        }
