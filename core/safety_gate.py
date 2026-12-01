# -*- coding: utf-8 -*-
"""W05 · 代码层不可绕过三级权限门控、CAPTCHA 三态挂起、阶段锚定与一次性 HMAC 审批签章。"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import threading
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

import yaml

from core.credential_vault import AuthorizationSpec
from core.executor_models import (
    ActionLevel,
    ApprovalChallenge,
    ApprovalDecisionKind,
    ApprovalSignature,
    BrowserAction,
    ExecutionPhase,
    GateDecision,
    HighRiskViolationAlert,
    ReconciliationReport,
)
from core.perception_models import AXNode, AXSnapshot

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_SAFETY_POLICY_YAML = _PROJECT_ROOT / "config" / "safety_policy.yaml"
_CENT = Decimal("0.01")
_INVALID_CAPTCHA_SENTINELS = frozenset({"", "disabled", "none", "null", "false", "0"})
_AUTH_LOGIN_LABELS = ("登录", "登入", "进入", "sign in", "log in", "login")
_DEFAULT_LOGIN_URL_PATTERNS = ("/login", "/signin", "/auth/login", "/sso/login")
_NON_SLIDER_CHALLENGE_KEYWORDS = (
    "图形验证",
    "图片验证",
    "短信验证",
    "验证码",
    "校验码",
    "扫码",
    "二维码",
    "人脸核验",
    "captcha",
    "qrcode",
    "otp",
)


def _is_genuine_captcha_node(node: AXNode) -> bool:
    """区分真正的验证码/滑块/扫码挑战控件与同表单内被波及的普通登录提交按钮。"""
    role = node.role.lower()
    if role in ("slider", "canvas", "img"):
        return True
    own_text = f"{node.name} {node.placeholder} {node.testid}".lower()
    if role == "button" and any(lbl in own_text for lbl in _AUTH_LOGIN_LABELS):
        if not any(k in own_text for k in ("验证码", "扫码", "二维码", "人脸", "captcha", "qrcode", "slider", "滑块")):
            return False
    return any(k in own_text for k in _NON_SLIDER_CHALLENGE_KEYWORDS) or "滑块" in own_text or "slider" in own_text

_CHECK_SLIDER_CLEARED_JS = r"""
() => {
  const sliders = Array.from(document.querySelectorAll('input[type="range"], [role="slider"]'));
  if (sliders.length === 0) {
    return { has_slider: false, all_high: false, has_token_input: false, token_val: '' };
  }
  const allHigh = sliders.every((s) => {
    const hasAria = s.hasAttribute && s.hasAttribute('aria-valuenow');
    const ariaVal = Number(s.getAttribute && s.getAttribute('aria-valuenow'));
    const propVal = Number(s.value);
    const val = (hasAria && Number.isFinite(ariaVal)) ? ariaVal : propVal;
    return Number.isFinite(val) && val >= 95;
  });
  const tokEl = document.getElementById('captcha-token')
    || document.querySelector('input[type="hidden"][id*="captcha" i]')
    || document.querySelector('input[name*="captcha" i]');
  const hasTokenInput = Boolean(tokEl);
  const tokenVal = tokEl ? String(tokEl.value || '').trim() : '';
  return {
    has_slider: true,
    all_high: allHigh,
    has_token_input: hasTokenInput,
    token_val: tokenVal
  };
}
"""

_INSPECT_CLICK_TARGET_JS = r"""
(arg) => {
  function cleanText(raw) {
    return String(raw || '').replace(/\s+/g, ' ').trim();
  }
  function isVisible(el) {
    if (!el) return false;
    const st = window.getComputedStyle(el);
    if (!st || st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity || '1') === 0) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return Boolean(r && r.width >= 6 && r.height >= 6);
  }

  let target = null;
  if (arg.selector) {
    try { target = document.querySelector(arg.selector); } catch (e) {}
  }
  if (!target && arg.css_selector) {
    try { target = document.querySelector(arg.css_selector); } catch (e) {}
  }
  if (!target && arg.testid) {
    try { target = document.querySelector(`[data-testid="${CSS.escape(arg.testid)}"]`); } catch (e) {}
  }
  if (!target && typeof arg.local_cx === 'number' && typeof arg.local_cy === 'number') {
    const hit = document.elementFromPoint(arg.local_cx, arg.local_cy);
    if (hit) {
      target = hit.closest('button,a,input,summary,[role="button"],[role="link"],[role="combobox"],[role="option"],[role="tab"],[data-testid],[onclick],[tabindex]') || hit;
    }
  }

  if (!target) {
    return {
      found: false,
      tag_name: '',
      button_type: '',
      href: '',
      in_form: false,
      form_id: '',
      form_action: '',
      has_visible_password_in_form: false,
      has_amount_field_in_form: false
    };
  }

  const tag = (target.tagName || '').toLowerCase();
  let buttonType = '';
  if (tag === 'button') {
    buttonType = cleanText(target.getAttribute('type') || 'submit').toLowerCase();
  } else if (tag === 'input') {
    buttonType = cleanText(target.getAttribute('type') || 'text').toLowerCase();
  }

  const href = tag === 'a' ? cleanText(target.getAttribute('href') || '') : '';
  const form = target.closest ? target.closest('form') : null;
  let hasVisiblePw = false;
  let hasAmountField = false;
  let formId = '';
  let formAction = '';

  if (form) {
    formId = cleanText(form.getAttribute('id') || form.getAttribute('name') || '');
    formAction = cleanText(form.getAttribute('action') || '');
    const pwInputs = Array.from(form.querySelectorAll('input[type="password"]'));
    hasVisiblePw = pwInputs.some((inp) => isVisible(inp));

    const allCtrls = Array.from(form.querySelectorAll('input:not([type="hidden"]),select,textarea'));
    hasAmountField = allCtrls.some((inp) => {
      const meta = [
        inp.getAttribute('id') || '',
        inp.getAttribute('name') || '',
        inp.getAttribute('placeholder') || '',
        inp.getAttribute('aria-label') || '',
        inp.getAttribute('data-testid') || ''
      ].join(' ').toLowerCase();
      return /(amount|total|yuan|money|price|金额|总额|费用|税率|打款|转账)/.test(meta);
    });
  }

  return {
    found: true,
    tag_name: tag,
    button_type: buttonType,
    href,
    in_form: Boolean(form),
    form_id: formId,
    form_action: formAction,
    has_visible_password_in_form: hasVisiblePw,
    has_amount_field_in_form: hasAmountField
  };
}
"""


class SafetyConfigurationError(ValueError):
    """HMAC 签章密钥缺失、长度不足或安全策略文件结构非法时触发（绝不回显密钥明文）。"""


class SafetyGateBlockedError(PermissionError):
    """违反授权书约束、会话已因高危违规锁死或被确定性门禁物理阻断时触发。"""


class InvalidApprovalSignatureError(PermissionError):
    """一次性放行签名伪造、自签越权、重放、过期或挂起期间页面被篡改时触发。"""


class DecimalReconciliationError(ValueError):
    """目标网页 DOM Decimal 反读对账不一致却尝试放行提交时触发。"""


class HumanTakeoverRequiredError(RuntimeError):
    """人机验证挑战尚未解除即试图恢复自动执行时触发。"""


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


_LEGACY_GRANTEE_ROLE_MAP: dict[str, str] = {
    "OPERATOR": "USER",
    "APPROVER": "USER",
    "AUDITOR": "USER",
    "SCRIPT_ADMIN": "ADMIN",
}


def _grantee_role_matches(grantee_role: str, actor_role: str) -> bool:
    """授权 grantee_role 与执行角色比对；仅允许历史四角色授权单向映射到 USER/ADMIN 两角色。"""
    if grantee_role == actor_role:
        return True
    if actor_role in ("USER", "ADMIN"):
        return _LEGACY_GRANTEE_ROLE_MAP.get(grantee_role) == actor_role
    return False


def _decode_hmac_secret(raw: str | bytes | None, env_name: str) -> bytes:
    if raw is None:
        env_val = os.environ.get(env_name, "").strip()
        if not env_val:
            raise SafetyConfigurationError(
                f"Approval HMAC secret missing in argument and env {env_name!r} (fail-closed)"
            )
        raw = env_val

    if isinstance(raw, bytes):
        key_bytes = raw
    else:
        text = raw.strip()
        if not text:
            raise SafetyConfigurationError(f"Approval HMAC secret is empty for env {env_name!r}")
        key_bytes = b""
        if len(text) >= 64:
            try:
                key_bytes = bytes.fromhex(text)
            except ValueError:
                key_bytes = b""
        if not key_bytes:
            padded = text + ("=" * ((4 - len(text) % 4) % 4))
            try:
                decoded_b64 = base64.urlsafe_b64decode(padded.encode("ascii"))
                if len(decoded_b64) >= 32:
                    key_bytes = decoded_b64
            except Exception:
                key_bytes = b""
        if not key_bytes:
            key_bytes = text.encode("utf-8")

    if len(key_bytes) < 32:
        raise SafetyConfigurationError(
            f"Approval HMAC secret must be at least 32 bytes, got {len(key_bytes)} bytes"
        )
    return key_bytes


@dataclass(frozen=True)
class L2SafeClickRule:
    rule_id: str
    profile_id: str
    origins: tuple[str, ...]
    url_path_prefixes: tuple[str, ...]
    form_id: str
    role: str
    accessible_name: str
    testid: str = ""
    allow_semantic_vacuum: bool = False


@dataclass(frozen=True)
class AuthLoginPolicyRule:
    profile_id: str
    login_url_patterns: tuple[str, ...]
    form_id: str = ""


class SafetyPolicyStore:
    """加载并固化运营侧可信安全策略（config/safety_policy.yaml）。"""

    def __init__(self, policy_path: Path | str | None = None, raw_data: Mapping[str, Any] | None = None) -> None:
        self.policy_path = Path(policy_path) if policy_path else _DEFAULT_SAFETY_POLICY_YAML
        if raw_data is not None:
            data = dict(raw_data)
        else:
            if not self.policy_path.is_file():
                raise SafetyConfigurationError(f"Safety policy file not found: {self.policy_path}")
            data = yaml.safe_load(self.policy_path.read_text(encoding="utf-8")) or {}
            if not isinstance(data, dict):
                raise SafetyConfigurationError(f"Invalid safety_policy.yaml format: {self.policy_path}")

        roles = tuple(str(r).strip() for r in (data.get("allowed_approver_roles") or ()) if str(r).strip())
        if not roles:
            raise SafetyConfigurationError("allowed_approver_roles in safety_policy.yaml cannot be empty")
        self.allowed_approver_roles: frozenset[str] = frozenset(roles)

        self.high_risk_verbs: tuple[str, ...] = tuple(
            str(v).strip().lower() for v in (data.get("high_risk_verbs") or ()) if str(v).strip()
        )
        if not self.high_risk_verbs:
            raise SafetyConfigurationError("high_risk_verbs in safety_policy.yaml cannot be empty")

        self.high_risk_endpoint_patterns: tuple[str, ...] = tuple(
            str(p).strip().lower() for p in (data.get("high_risk_endpoint_patterns") or ()) if str(p).strip()
        )
        self.high_risk_result_url_patterns: tuple[str, ...] = tuple(
            str(p).strip().lower() for p in (data.get("high_risk_result_url_patterns") or ()) if str(p).strip()
        )
        self.irreversible_dom_markers: tuple[str, ...] = tuple(
            str(m).strip() for m in (data.get("irreversible_dom_markers") or ()) if str(m).strip()
        )

        auth_map: dict[str, AuthLoginPolicyRule] = {}
        for pid, rcfg in (data.get("auth_login_rules") or {}).items():
            if not isinstance(rcfg, Mapping):
                continue
            pats = tuple(str(x).strip() for x in (rcfg.get("login_url_patterns") or ()) if str(x).strip())
            auth_map[str(pid).strip()] = AuthLoginPolicyRule(
                profile_id=str(pid).strip(),
                login_url_patterns=pats,
                form_id=str(rcfg.get("form_id") or "").strip(),
            )
        self.auth_login_rules = auth_map

        l2_rules: list[L2SafeClickRule] = []
        for item in data.get("l2_safe_click_rules") or ():
            if not isinstance(item, Mapping):
                continue
            acc_name = str(item.get("accessible_name") or "").strip()
            testid = str(item.get("testid") or "").strip()
            if not acc_name and not testid:
                raise SafetyConfigurationError("Each l2_safe_click_rule must specify accessible_name or testid")
            l2_rules.append(
                L2SafeClickRule(
                    rule_id=str(item["rule_id"]).strip(),
                    profile_id=str(item["profile_id"]).strip(),
                    origins=tuple(str(o).strip().lower().rstrip("/") for o in (item.get("origins") or ())),
                    url_path_prefixes=tuple(str(u).strip() for u in (item.get("url_path_prefixes") or ("/",))),
                    form_id=str(item.get("form_id") or "").strip(),
                    role=str(item.get("role") or "button").strip().lower(),
                    accessible_name=acc_name,
                    testid=testid,
                    allow_semantic_vacuum=bool(item.get("allow_semantic_vacuum", False)),
                )
            )
        self.l2_safe_click_rules: tuple[L2SafeClickRule, ...] = tuple(l2_rules)


def compute_action_fingerprint(action: BrowserAction) -> str:
    """生成不泄露输入明文的确定性动作指纹（用于绑定一次性审批挑战）。"""
    val_digest = hashlib.sha256(action.value.encode("utf-8")).hexdigest() if action.value else ""
    payload = {
        "action": action.action,
        "target_id": action.target_id,
        "value_sha256": val_digest,
        "option_label": action.option_label,
        "file_path": action.file_path,
        "selector_hint": action.selector_hint,
    }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ApprovalAuthority:
    """基于 HMAC-SHA256 的一次性不可篡改审批挑战签发、独立角色防自签与防重放核销器。"""

    def __init__(
        self,
        signing_key: str | bytes | None = None,
        *,
        env_name: str = "APPROVAL_HMAC_SECRET",
        allowed_approver_roles: Sequence[str] = ("APPROVER",),
    ) -> None:
        self._key = _decode_hmac_secret(signing_key, env_name)
        roles = frozenset(str(r).strip() for r in allowed_approver_roles if str(r).strip())
        if not roles:
            raise SafetyConfigurationError("allowed_approver_roles cannot be empty")
        self._allowed_approver_roles = roles
        self._lock = threading.Lock()
        self._challenges: dict[str, ApprovalChallenge] = {}
        self._consumed_ids: set[str] = set()
        self._signed_policies: dict[tuple[str, str], tuple[bool, bool]] = {}

    @staticmethod
    def generate_hmac_secret() -> str:
        """生成 32 字节（256-bit）高熵 URL-safe Base64 密钥。"""
        return secrets.token_urlsafe(32)

    def _compute_challenge_hmac(
        self,
        *,
        approval_id: str,
        task_id: str,
        profile_id: str,
        initiator_id: str,
        initiator_role: str,
        action_fingerprint: str,
        target_element_id: int | None,
        target_label: str,
        page_url: str,
        dom_hash: str,
        reconciliation_digest: str,
        issued_at_iso: str,
        expires_at_iso: str,
    ) -> str:
        canonical = json.dumps(
            {
                "v": "weboperon-l3-challenge-v1",
                "approval_id": approval_id,
                "task_id": task_id,
                "profile_id": profile_id,
                "initiator_id": initiator_id,
                "initiator_role": initiator_role,
                "action_fingerprint": action_fingerprint,
                "target_element_id": target_element_id,
                "target_label": target_label,
                "page_url": page_url,
                "dom_hash": dom_hash,
                "reconciliation_digest": reconciliation_digest,
                "issued_at_iso": issued_at_iso,
                "expires_at_iso": expires_at_iso,
            },
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
        return hmac.new(self._key, canonical, hashlib.sha256).hexdigest()

    def _compute_signature_hmac(
        self,
        *,
        approval_id: str,
        challenge_hmac: str,
        approver_id: str,
        approver_role: str,
        decision: ApprovalDecisionKind,
        comment: str,
        signed_at_iso: str,
    ) -> str:
        canonical = json.dumps(
            {
                "v": "weboperon-l3-sig-v1",
                "approval_id": approval_id,
                "challenge_hmac": challenge_hmac,
                "approver_id": approver_id,
                "approver_role": approver_role,
                "decision": decision,
                "comment": comment,
                "signed_at_iso": signed_at_iso,
            },
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
        return hmac.new(self._key, canonical, hashlib.sha256).hexdigest()

    def issue_challenge(
        self,
        *,
        task_id: str,
        profile_id: str,
        initiator_id: str,
        initiator_role: str,
        action: BrowserAction,
        target_element_id: int | None,
        target_label: str,
        page_url: str,
        dom_hash: str,
        reconciliation_digest: str,
        ttl_sec: int = 600,
        now: datetime | None = None,
    ) -> ApprovalChallenge:
        if ttl_sec < 5:
            raise ValueError("ttl_sec must be >= 5")
        clean_init_id = initiator_id.strip()
        clean_init_role = initiator_role.strip()
        if not clean_init_id or not clean_init_role:
            raise ValueError("initiator_id and initiator_role must be non-empty")

        issued_dt = _ensure_utc(now)
        expires_dt = issued_dt + timedelta(seconds=ttl_sec)
        approval_id = f"apr_{secrets.token_hex(12)}"
        fp = compute_action_fingerprint(action)
        issued_iso = issued_dt.isoformat()
        expires_iso = expires_dt.isoformat()

        digest = self._compute_challenge_hmac(
            approval_id=approval_id,
            task_id=task_id,
            profile_id=profile_id,
            initiator_id=clean_init_id,
            initiator_role=clean_init_role,
            action_fingerprint=fp,
            target_element_id=target_element_id,
            target_label=target_label,
            page_url=page_url,
            dom_hash=dom_hash,
            reconciliation_digest=reconciliation_digest,
            issued_at_iso=issued_iso,
            expires_at_iso=expires_iso,
        )
        challenge = ApprovalChallenge(
            approval_id=approval_id,
            task_id=task_id,
            profile_id=profile_id,
            initiator_id=clean_init_id,
            initiator_role=clean_init_role,
            action_fingerprint=fp,
            target_element_id=target_element_id,
            target_label=target_label,
            page_url=page_url,
            dom_hash=dom_hash,
            reconciliation_digest=reconciliation_digest,
            issued_at_iso=issued_iso,
            expires_at_iso=expires_iso,
            hmac_digest=digest,
        )
        with self._lock:
            self._challenges[approval_id] = challenge
        return challenge

    def _validate_approver_separation(
        self,
        challenge: ApprovalChallenge,
        *,
        approver_id: str,
        approver_role: str,
        allow_self_approval: bool = False,
        allow_same_role: bool = False,
    ) -> None:
        if approver_role not in self._allowed_approver_roles:
            raise InvalidApprovalSignatureError(
                f"Role {approver_role!r} is not authorized to sign L3 approval "
                f"(allowed: {sorted(self._allowed_approver_roles)})"
            )
        if approver_id == challenge.initiator_id:
            if not allow_self_approval:
                raise InvalidApprovalSignatureError(
                    f"Self-approval blocked: approver_id {approver_id!r} equals initiator_id"
                )
            return
        if not allow_same_role and approver_role == challenge.initiator_role:
            raise InvalidApprovalSignatureError(
                f"Approver role {approver_role!r} must be separated from initiator role {challenge.initiator_role!r}"
            )

    def sign_approval(
        self,
        challenge: ApprovalChallenge,
        *,
        approver_id: str,
        approver_role: str,
        decision: ApprovalDecisionKind = "APPROVE",
        comment: str = "",
        allow_self_approval: bool = False,
        allow_same_role: bool = False,
        now: datetime | None = None,
    ) -> ApprovalSignature:
        clean_id = approver_id.strip()
        clean_role = approver_role.strip()
        if not clean_id or not clean_role:
            raise InvalidApprovalSignatureError("approver_id and approver_role must be non-empty")
        if decision not in ("APPROVE", "REJECT"):
            raise InvalidApprovalSignatureError(f"Unsupported approval decision: {decision!r}")

        expected_ch_hmac = self._compute_challenge_hmac(
            approval_id=challenge.approval_id,
            task_id=challenge.task_id,
            profile_id=challenge.profile_id,
            initiator_id=challenge.initiator_id,
            initiator_role=challenge.initiator_role,
            action_fingerprint=challenge.action_fingerprint,
            target_element_id=challenge.target_element_id,
            target_label=challenge.target_label,
            page_url=challenge.page_url,
            dom_hash=challenge.dom_hash,
            reconciliation_digest=challenge.reconciliation_digest,
            issued_at_iso=challenge.issued_at_iso,
            expires_at_iso=challenge.expires_at_iso,
        )
        if not hmac.compare_digest(expected_ch_hmac, challenge.hmac_digest):
            raise InvalidApprovalSignatureError("ApprovalChallenge HMAC integrity check failed")

        self._validate_approver_separation(
            challenge,
            approver_id=clean_id,
            approver_role=clean_role,
            allow_self_approval=allow_self_approval,
            allow_same_role=allow_same_role,
        )
        signed_iso = _ensure_utc(now).isoformat()
        sig_hex = self._compute_signature_hmac(
            approval_id=challenge.approval_id,
            challenge_hmac=challenge.hmac_digest,
            approver_id=clean_id,
            approver_role=clean_role,
            decision=decision,
            comment=comment,
            signed_at_iso=signed_iso,
        )
        with self._lock:
            self._signed_policies[(challenge.approval_id, sig_hex)] = (
                bool(allow_self_approval),
                bool(allow_same_role),
            )
        return ApprovalSignature(
            approval_id=challenge.approval_id,
            approver_id=clean_id,
            approver_role=clean_role,
            decision=decision,
            comment=comment,
            signed_at_iso=signed_iso,
            signature_hex=sig_hex,
        )

    def verify_and_consume(
        self,
        challenge: ApprovalChallenge,
        signature: ApprovalSignature,
        *,
        current_task_id: str,
        current_profile_id: str,
        current_action: BrowserAction,
        current_url: str,
        current_dom_hash: str,
        current_reconciliation_digest: str,
        allow_self_approval: bool | None = None,
        allow_same_role: bool | None = None,
        now: datetime | None = None,
    ) -> ApprovalSignature:
        now_dt = _ensure_utc(now)
        with self._lock:
            if challenge.approval_id != signature.approval_id:
                raise InvalidApprovalSignatureError("Signature approval_id mismatch")
            if challenge.approval_id in self._consumed_ids:
                raise InvalidApprovalSignatureError(
                    f"Approval token {challenge.approval_id!r} already consumed (replay blocked)"
                )
            stored = self._challenges.get(challenge.approval_id)
            if stored is None:
                raise InvalidApprovalSignatureError(f"Unknown approval_id {challenge.approval_id!r}")

            expected_ch_hmac = self._compute_challenge_hmac(
                approval_id=challenge.approval_id,
                task_id=challenge.task_id,
                profile_id=challenge.profile_id,
                initiator_id=challenge.initiator_id,
                initiator_role=challenge.initiator_role,
                action_fingerprint=challenge.action_fingerprint,
                target_element_id=challenge.target_element_id,
                target_label=challenge.target_label,
                page_url=challenge.page_url,
                dom_hash=challenge.dom_hash,
                reconciliation_digest=challenge.reconciliation_digest,
                issued_at_iso=challenge.issued_at_iso,
                expires_at_iso=challenge.expires_at_iso,
            )
            if not hmac.compare_digest(expected_ch_hmac, challenge.hmac_digest) or not hmac.compare_digest(
                stored.hmac_digest, challenge.hmac_digest
            ):
                raise InvalidApprovalSignatureError("Challenge HMAC verification failed")

            expected_sig_hmac = self._compute_signature_hmac(
                approval_id=signature.approval_id,
                challenge_hmac=challenge.hmac_digest,
                approver_id=signature.approver_id,
                approver_role=signature.approver_role,
                decision=signature.decision,
                comment=signature.comment,
                signed_at_iso=signature.signed_at_iso,
            )
            if not hmac.compare_digest(expected_sig_hmac, signature.signature_hex):
                raise InvalidApprovalSignatureError("ApprovalSignature cryptographic verification failed")

            rec_self, rec_same = self._signed_policies.get(
                (challenge.approval_id, signature.signature_hex),
                (False, False),
            )
            eff_self = rec_self if allow_self_approval is None else bool(allow_self_approval)
            eff_same = rec_same if allow_same_role is None else bool(allow_same_role)
            self._validate_approver_separation(
                challenge,
                approver_id=signature.approver_id,
                approver_role=signature.approver_role,
                allow_self_approval=eff_self,
                allow_same_role=eff_same,
            )

            expires_dt = _ensure_utc(datetime.fromisoformat(challenge.expires_at_iso))
            if now_dt > expires_dt:
                self._consumed_ids.add(challenge.approval_id)
                self._signed_policies.pop((challenge.approval_id, signature.signature_hex), None)
                raise InvalidApprovalSignatureError(f"Approval token {challenge.approval_id!r} expired")

            if signature.decision == "REJECT":
                self._consumed_ids.add(challenge.approval_id)
                self._signed_policies.pop((challenge.approval_id, signature.signature_hex), None)
                return signature

            if current_task_id != challenge.task_id or current_profile_id != challenge.profile_id:
                self._signed_policies.pop((challenge.approval_id, signature.signature_hex), None)
                raise InvalidApprovalSignatureError("Task or profile context mismatch on L3 resume")

            cur_fp = compute_action_fingerprint(current_action)
            if not hmac.compare_digest(cur_fp, challenge.action_fingerprint):
                self._signed_policies.pop((challenge.approval_id, signature.signature_hex), None)
                raise InvalidApprovalSignatureError("Pending action fingerprint modified after approval")

            if current_url != challenge.page_url:
                self._signed_policies.pop((challenge.approval_id, signature.signature_hex), None)
                raise InvalidApprovalSignatureError(
                    f"Page URL changed while pending L3 approval: {challenge.page_url!r} -> {current_url!r}"
                )
            if current_dom_hash != challenge.dom_hash:
                self._signed_policies.pop((challenge.approval_id, signature.signature_hex), None)
                raise InvalidApprovalSignatureError(
                    "Page DOM hash changed while pending L3 approval (tamper blocked)"
                )
            if current_reconciliation_digest != challenge.reconciliation_digest:
                self._signed_policies.pop((challenge.approval_id, signature.signature_hex), None)
                raise InvalidApprovalSignatureError(
                    "Form Decimal reconciliation digest changed while pending L3 approval"
                )

            self._consumed_ids.add(challenge.approval_id)
            self._signed_policies.pop((challenge.approval_id, signature.signature_hex), None)
            return signature


def match_trusted_login_url(url: str, patterns: Sequence[str]) -> bool:
    """严格匹配可信登录 URL 规则（绝不允许通配符 '*' 触发登录点击豁免）。"""
    if not url:
        return False
    parsed = urlsplit(url)
    path = parsed.path or "/"
    for raw_pat in patterns:
        pat = (raw_pat or "").strip()
        if not pat or pat == "*" or pat == "/":
            continue
        if pat.startswith("/"):
            if path == pat or path.startswith(pat.rstrip("/") + "/"):
                return True
        elif url.startswith(pat):
            return True
    return False


def _origin_matches(url: str, allowed_origins: Sequence[str]) -> bool:
    if not allowed_origins:
        return False
    parsed = urlsplit(url)
    if not parsed.scheme or not parsed.hostname:
        return False
    host_only = f"{parsed.scheme.lower()}://{parsed.hostname.lower()}"
    with_port = f"{host_only}:{parsed.port}" if parsed.port else host_only
    for rule_origin in allowed_origins:
        clean = rule_origin.strip().lower().rstrip("/")
        if clean == with_port or clean == host_only:
            return True
    return False


class SafetyGate:
    """底层确定性安全闸门（L1/L2/L3 单向判定 + AuthorizationSpec 全字段校验 + CAPTCHA 三态 + 点击后补偿）。"""

    def __init__(self, policy_store: SafetyPolicyStore | None = None) -> None:
        self.policy = policy_store or SafetyPolicyStore()
        self._lock = threading.Lock()
        self._violation_alerts: list[HighRiskViolationAlert] = []

    def get_violation_alerts(self) -> list[HighRiskViolationAlert]:
        with self._lock:
            return list(self._violation_alerts)

    def validate_authorization(
        self,
        authorization: AuthorizationSpec,
        *,
        profile_id: str,
        actor_role: str,
        action_domain: str,
        amount_yuan: Decimal | None = None,
        now: datetime | None = None,
    ) -> None:
        """强制核验 AuthorizationSpec 全部 6 项安全字段（任一违例立即 fail-closed 阻断）。"""
        now_dt = _ensure_utc(now)
        if authorization.revoked:
            raise SafetyGateBlockedError(
                f"Authorization {authorization.authorization_id!r} has been revoked"
            )
        vf = _ensure_utc(authorization.valid_from)
        vu = _ensure_utc(authorization.valid_until)
        if now_dt < vf or now_dt > vu:
            raise SafetyGateBlockedError(
                f"Authorization {authorization.authorization_id!r} outside validity window"
            )
        if authorization.allowlist_profile_id != profile_id:
            raise SafetyGateBlockedError(
                f"Authorization profile {authorization.allowlist_profile_id!r} != session profile {profile_id!r}"
            )
        if not _grantee_role_matches(authorization.grantee_role, actor_role):
            raise SafetyGateBlockedError(
                f"Actor role {actor_role!r} not permitted by authorization grantee_role {authorization.grantee_role!r}"
            )

        allowed_acts = set(authorization.allowed_actions)
        if action_domain != "read_only":
            if "*" not in allowed_acts and action_domain not in allowed_acts:
                raise SafetyGateBlockedError(
                    f"Action domain {action_domain!r} not in authorization allowed_actions {authorization.allowed_actions!r}"
                )

        if amount_yuan is not None and authorization.max_single_amount_yuan is not None:
            quant_amt = amount_yuan.quantize(_CENT, rounding=ROUND_HALF_UP)
            if quant_amt > authorization.max_single_amount_yuan:
                raise SafetyGateBlockedError(
                    f"Amount {quant_amt:.2f} exceeds authorization max_single_amount_yuan "
                    f"{authorization.max_single_amount_yuan:.2f}"
                )

    async def detect_human_takeover(
        self,
        page: Any,
        snapshot: AXSnapshot,
        action: BrowserAction | None = None,
    ) -> tuple[bool, tuple[int, ...], str]:
        """严格三态检测 CAPTCHA / 滑块挑战（排除 'DISABLED' 哨兵，严禁任何自动绕过）。"""
        if action is not None and action.action == "pause_for_human":
            return True, snapshot.captcha_element_ids, action.reason or "调用方显式请求转入人工接管"

        if action is not None and action.target_id is not None and action.target_id in snapshot.captcha_element_ids:
            target_node = snapshot.get_node(action.target_id)
            if target_node is None or _is_genuine_captcha_node(target_node):
                return (
                    True,
                    snapshot.captcha_element_ids,
                    f"严禁自动操作验证码/滑块控件 [{action.target_id}]，已物理挂起转人工接管",
                )

        if not snapshot.has_captcha_challenge:
            return False, (), ""

        slider_ids: list[int] = []
        non_slider_ids: list[int] = []
        for cid in snapshot.captcha_element_ids:
            node = snapshot.get_node(cid)
            if node is None:
                continue
            if node.role == "slider":
                slider_ids.append(cid)
            elif _is_genuine_captcha_node(node):
                non_slider_ids.append(cid)

        if not slider_ids and not non_slider_ids:
            return False, (), ""

        # 三态之三：存在非滑块类挑战（图形 canvas / 验证码输入框 / 扫码 / 短信），须待节点消失才解除
        if non_slider_ids:
            return (
                True,
                snapshot.captcha_element_ids,
                "检测到图形验证码/扫码/二次核验挑战，强制转入 WAITING_HUMAN_TAKEOVER",
            )

        # 三态之二：滑块类挑战（常驻 DOM），必须 valuenow >= 95 且有效真 token（排除空与 DISABLED 哨兵）
        frames = getattr(page, "frames", None) or [page]
        slider_verified = False
        for frame in frames:
            try:
                info = await frame.evaluate(_CHECK_SLIDER_CLEARED_JS)
            except Exception:
                continue
            if not isinstance(info, dict) or not info.get("has_slider"):
                continue
            all_high = bool(info.get("all_high"))
            has_tok = bool(info.get("has_token_input"))
            tok_val = str(info.get("token_val") or "").strip()
            if all_high and has_tok and tok_val.lower() not in _INVALID_CAPTCHA_SENTINELS:
                slider_verified = True
                break
            slider_verified = False
            break

        if slider_verified:
            return False, (), ""

        return (
            True,
            tuple(slider_ids) or snapshot.captcha_element_ids,
            "滑块人机验证尚未完成（或令牌无效），严禁自动拖动破解，强制转入 WAITING_HUMAN_TAKEOVER",
        )

    def _contains_high_risk_verb(self, *, visible_text: str, testid: str = "") -> str | None:
        vis_lower = (visible_text or "").lower()
        vis_tokens = set(re.findall(r"[a-z0-9]+", vis_lower))
        tid_lower = (testid or "").lower()
        tid_tokens = set(re.findall(r"[a-z0-9]+", tid_lower))
        is_auth_tid = bool(tid_tokens & {"login", "signin", "auth"})

        for verb in self.policy.high_risk_verbs:
            if verb.isascii():
                if verb in vis_tokens:
                    return verb
                if verb in tid_tokens and not (verb == "submit" and is_auth_tid):
                    return verb
            else:
                if verb in vis_lower or verb in tid_lower:
                    return verb
        return None

    def _matches_high_risk_endpoint(self, url_or_action: str) -> str | None:
        lower = (url_or_action or "").strip().lower()
        if not lower:
            return None
        for pat in self.policy.high_risk_endpoint_patterns:
            if pat in lower:
                return pat
        return None

    async def _inspect_click_dom(
        self,
        page: Any,
        node: AXNode | None,
        selector_hint: str,
    ) -> dict[str, Any]:
        default_meta = {
            "found": False,
            "tag_name": "",
            "button_type": "",
            "href": "",
            "in_form": False,
            "form_id": "",
            "form_action": "",
            "has_visible_password_in_form": False,
            "has_amount_field_in_form": False,
        }
        frames = getattr(page, "frames", None)
        if not frames:
            return default_meta

        target_frames: list[tuple[Any, int, int]] = []
        for idx, frame in enumerate(frames):
            try:
                if frame == page.main_frame:
                    fid = "main"
                    fx, fy = 0, 0
                else:
                    frame_el = await frame.frame_element()
                    fbox = await frame_el.bounding_box()
                    if not fbox:
                        continue
                    fx = int(round(fbox.get("x", 0)))
                    fy = int(round(fbox.get("y", 0)))
                    raw_name = (getattr(frame, "name", "") or "").strip()
                    fid = raw_name if raw_name else f"iframe_{idx}"
                if node is None or fid == node.frame_id:
                    target_frames.insert(0, (frame, fx, fy))
                else:
                    target_frames.append((frame, fx, fy))
            except Exception:
                continue

        for frame, fx, fy in target_frames:
            local_cx: int | None = None
            local_cy: int | None = None
            testid = ""
            css_selector = ""
            if node is not None:
                testid = node.testid
                css_selector = (getattr(node, "css_selector", "") or "").strip()
                cx, cy = node.bbox.center
                local_cx = cx - fx
                local_cy = cy - fy
            try:
                res = await frame.evaluate(
                    _INSPECT_CLICK_TARGET_JS,
                    {
                        "selector": selector_hint,
                        "css_selector": css_selector,
                        "testid": testid,
                        "local_cx": local_cx,
                        "local_cy": local_cy,
                    },
                )
            except Exception:
                continue
            if isinstance(res, dict) and res.get("found"):
                return res
        return default_meta

    async def classify_action(
        self,
        page: Any,
        snapshot: AXSnapshot,
        action: BrowserAction,
        *,
        profile_id: str,
        phase: ExecutionPhase,
        auth_submit_used: bool = False,
        trusted_login_patterns: Sequence[str] = (),
        reconciliation: ReconciliationReport | None = None,
        authorization: AuthorizationSpec | None = None,
    ) -> GateDecision:
        """执行单向只升不降的三级权限门控判定（未知/歧义 click 严格 fail-closed 判 L3）。"""
        node = snapshot.get_node(action.target_id) if action.target_id is not None else None
        target_label = node.name if node is not None else (action.selector_hint or action.action)

        if action.action == "pause_for_human":
            return GateDecision(
                level="L2",
                requires_approval=False,
                requires_takeover=True,
                matched_rules=("explicit_pause_for_human",),
                target_element_id=action.target_id,
                target_label=target_label,
                phase=phase,
                reason="调用方显式请求暂停并交人工接管",
            )

        if action.action in ("scroll", "wait_network_idle", "extract_table", "switch_tab"):
            return GateDecision(
                level="L1",
                requires_approval=False,
                requires_takeover=False,
                matched_rules=("readonly_atomic_action",),
                target_element_id=action.target_id,
                target_label=target_label,
                phase=phase,
                reason=f"只读原子操作 {action.action} 直通",
            )

        if action.action in ("fill", "select_option", "upload_file"):
            if node is not None and node.action_level_hint.strip().upper() == "L3":
                return GateDecision(
                    level="L3",
                    requires_approval=True,
                    requires_takeover=False,
                    matched_rules=("dom_hint_l3_escalated",),
                    target_element_id=action.target_id,
                    target_label=target_label,
                    phase=phase,
                    reason="目标输入控件标记为 L3 高危级别，强制挂起人工审批",
                )
            if node is not None and node.role in ("button", "link"):
                return GateDecision(
                    level="L3",
                    requires_approval=True,
                    requires_takeover=False,
                    matched_rules=("write_action_on_button_fail_closed",),
                    target_element_id=action.target_id,
                    target_label=target_label,
                    phase=phase,
                    reason="试图对按钮/链接执行填表类动作，按 fail-closed 升级 L3",
                )
            return GateDecision(
                level="L2",
                requires_approval=False,
                requires_takeover=False,
                matched_rules=("reversible_form_input_l2",),
                target_element_id=action.target_id,
                target_label=target_label,
                phase=phase,
                reason=f"可逆表单输入操作 {action.action} 放行",
            )

        # 其余情况（click 及任何未知动作）：先执行不可绕过 L3 升级条件检查（单向只升不降，忽略 hint=='L2'）
        if action.action != "click":
            return GateDecision(
                level="L3",
                requires_approval=True,
                requires_takeover=False,
                matched_rules=("unknown_action_fail_closed_l3",),
                target_element_id=action.target_id,
                target_label=target_label,
                phase=phase,
                reason=f"未知动作类型 {action.action!r} 默认 fail-closed 拦截为 L3",
            )

        if node is None:
            return GateDecision(
                level="L3",
                requires_approval=True,
                requires_takeover=False,
                matched_rules=("missing_target_node_fail_closed_l3",),
                target_element_id=action.target_id,
                target_label=target_label,
                phase=phase,
                reason="click 未定位到明确 AXNode，默认 fail-closed 拦截为 L3",
            )

        dom_meta = await self._inspect_click_dom(page, node, action.selector_hint)
        escalated_rules: list[str] = []

        # 单向单调：仅信任 hint == 'L3' 升级，绝不信任 hint == 'L2'/'L1' 降级
        if node.action_level_hint.strip().upper() == "L3":
            escalated_rules.append("dom_hint_l3_escalated")

        matched_verb = self._contains_high_risk_verb(
            visible_text=f"{node.name} {node.value}",
            testid=node.testid,
        )
        if matched_verb:
            escalated_rules.append(f"high_risk_verb:{matched_verb}")

        ep_hit = self._matches_high_risk_endpoint(str(dom_meta.get("form_action") or "")) or self._matches_high_risk_endpoint(
            str(dom_meta.get("href") or "")
        )
        if ep_hit:
            escalated_rules.append(f"high_risk_endpoint:{ep_hit}")

        if reconciliation is not None and not reconciliation.all_matched:
            escalated_rules.append(f"reconciliation_mismatch:{','.join(reconciliation.mismatched_fields)}")

        if (
            authorization is not None
            and authorization.max_single_amount_yuan is not None
            and action.amount_yuan_hint is not None
            and action.amount_yuan_hint.quantize(_CENT, rounding=ROUND_HALF_UP) > authorization.max_single_amount_yuan
        ):
            escalated_rules.append("amount_exceeds_authorization")

        if escalated_rules:
            return GateDecision(
                level="L3",
                requires_approval=True,
                requires_takeover=False,
                matched_rules=tuple(escalated_rules),
                target_element_id=node.element_id,
                target_label=target_label,
                phase=phase,
                reason=f"命中 L3 不可逆高危规则 ({', '.join(escalated_rules)})，已物理硬阻断",
            )

        # 豁免路径 1：服务端 AUTH 阶段锚定单次登录点击豁免（严格 AND 链）
        all_login_pats = list(trusted_login_patterns)
        for p in _DEFAULT_LOGIN_URL_PATTERNS:
            if p not in all_login_pats:
                all_login_pats.append(p)
        pol_auth = self.policy.auth_login_rules.get(profile_id)
        if pol_auth:
            for p in pol_auth.login_url_patterns:
                if p not in all_login_pats:
                    all_login_pats.append(p)

        label_lower = node.name.strip().lower()
        has_auth_label = any(k in label_lower for k in _AUTH_LOGIN_LABELS)
        btn_type = str(dom_meta.get("button_type") or "").lower()
        form_id_ok = True
        if pol_auth and pol_auth.form_id:
            form_id_ok = str(dom_meta.get("form_id") or "") == pol_auth.form_id

        if (
            phase == "AUTH"
            and not auth_submit_used
            and match_trusted_login_url(snapshot.url, all_login_pats)
            and bool(dom_meta.get("in_form"))
            and form_id_ok
            and bool(dom_meta.get("has_visible_password_in_form"))
            and not bool(dom_meta.get("has_amount_field_in_form"))
            and len(action.expected_fields) == 0
            and reconciliation is None
            and (has_auth_label or btn_type == "submit")
            and not node.is_semantic_vacuum
        ):
            return GateDecision(
                level="L2",
                requires_approval=False,
                requires_takeover=False,
                matched_rules=("auth_phase_single_login_exemption",),
                target_element_id=node.element_id,
                target_label=target_label,
                phase=phase,
                reason="命中服务端 AUTH 阶段可信登录表单单次提交豁免",
            )

        # 豁免路径 2：运营侧 config/safety_policy.yaml 可信 L2 点击白名单（强校验 origin + path + form_id + 非 submit）
        actual_form_id = str(dom_meta.get("form_id") or "")
        parsed_url = urlsplit(snapshot.url)
        url_path = parsed_url.path or "/"

        if btn_type != "submit":
            for rule in self.policy.l2_safe_click_rules:
                if rule.profile_id != profile_id:
                    continue
                if not _origin_matches(snapshot.url, rule.origins):
                    continue
                if not any(url_path.startswith(pref) for pref in rule.url_path_prefixes):
                    continue
                if rule.form_id and actual_form_id != rule.form_id:
                    continue
                if node.role.lower() != rule.role:
                    continue
                if node.is_semantic_vacuum and not rule.allow_semantic_vacuum:
                    continue
                if rule.accessible_name and node.name.strip() != rule.accessible_name:
                    continue
                if rule.testid and node.testid.strip() != rule.testid:
                    continue
                return GateDecision(
                    level="L2",
                    requires_approval=False,
                    requires_takeover=False,
                    matched_rules=(f"policy_l2_allowlist:{rule.rule_id}",),
                    target_element_id=node.element_id,
                    target_label=target_label,
                    phase=phase,
                    reason=f"命中运营侧可信 L2 点击白名单 ({rule.rule_id})",
                )

        # 豁免路径 3：已验证可逆通用 UI 交互点击（严格校验 DOM 实测命中、非空语义、非提交、非金额表单、未冒用 L2 规则签名）
        tag_name = str(dom_meta.get("tag_name") or "").lower()
        matches_configured_l2_sig = any(
            (r.accessible_name and node.name.strip() == r.accessible_name)
            or (r.testid and node.testid.strip() == r.testid)
            for r in self.policy.l2_safe_click_rules
        )
        non_form_interactive_roles = {
            "link",
            "tab",
            "menuitem",
            "option",
            "checkbox",
            "radio",
            "switch",
            "combobox",
            "listbox",
            "treeitem",
        }
        reversible_target = (
            node.role.lower() in non_form_interactive_roles
            or not bool(dom_meta.get("in_form"))
            or (
                bool(dom_meta.get("in_form"))
                and (btn_type == "button" or tag_name not in ("", "button", "input"))
            )
        )
        if (
            dom_meta.get("found") is True
            and not node.is_semantic_vacuum
            and not bool(dom_meta.get("has_amount_field_in_form"))
            and btn_type not in ("submit", "image")
            and not matches_configured_l2_sig
            and reversible_target
        ):
            return GateDecision(
                level="L2",
                requires_approval=False,
                requires_takeover=False,
                matched_rules=("verified_reversible_ui_click_l2",),
                target_element_id=node.element_id,
                target_label=target_label,
                phase=phase,
                reason="命中已验证可逆通用 UI 交互元素（非提交且非金额表单）L2 放行",
            )

        # Fail-closed 默认兜底：一切未命中可信白名单的未知/歧义/submit 点击强制拦截为 L3
        fallback_reason = (
            "非 AUTH 阶段 type=submit 按钮强制拦截为 L3"
            if btn_type == "submit"
            else "未命中运营侧可信 L2 白名单，按 fail-closed 默认拦截为 L3"
        )
        return GateDecision(
            level="L3",
            requires_approval=True,
            requires_takeover=False,
            matched_rules=("fail_closed_default_l3",),
            target_element_id=node.element_id,
            target_label=target_label,
            phase=phase,
            reason=fallback_reason,
        )

    def check_post_action_violation(
        self,
        *,
        task_id: str,
        session_id: str,
        profile_id: str,
        action: BrowserAction,
        target_label: str,
        observed_requests: Sequence[tuple[str, str]],
        url_after: str,
        dom_texts_after: Sequence[str],
        receipt_summary: Mapping[str, str],
        now: datetime | None = None,
    ) -> HighRiskViolationAlert | None:
        """L1/L2 点击后确定性补偿控制：检测同名伪装按钮通过 onclick 暗中触发高危提交或生成回执。"""
        triggered_eps: list[str] = []
        for method, req_url in observed_requests:
            m_up = method.upper()
            if m_up in ("POST", "PUT", "DELETE", "PATCH"):
                hit = self._matches_high_risk_endpoint(req_url)
                if hit:
                    triggered_eps.append(f"{m_up} {req_url}")

        matched_markers: list[str] = []
        lower_url_after = (url_after or "").lower()
        for res_pat in self.policy.high_risk_result_url_patterns:
            if res_pat in lower_url_after:
                matched_markers.append(f"result_url:{res_pat}")

        if receipt_summary.get("receipt_no"):
            matched_markers.append(f"receipt_no:{receipt_summary['receipt_no']}")

        joined_dom = " ".join(str(t or "") for t in dom_texts_after)
        for marker in self.policy.irreversible_dom_markers:
            if marker and marker in joined_dom:
                matched_markers.append(f"dom_marker:{marker}")

        if not triggered_eps and not matched_markers:
            return None

        ts_iso = _ensure_utc(now).isoformat()
        alert = HighRiskViolationAlert(
            alert_id=f"hrv_{secrets.token_hex(10)}",
            timestamp_iso=ts_iso,
            task_id=task_id,
            session_id=session_id,
            profile_id=profile_id,
            action=action.action,
            target_element_id=action.target_id,
            target_label=target_label,
            triggered_endpoints=tuple(triggered_eps),
            url_after=url_after,
            matched_markers=tuple(matched_markers),
            reason=(
                f"检测到未审批 L1/L2 动作 ({target_label!r}) 触发不可逆终局信号: "
                f"endpoints={triggered_eps}, markers={matched_markers}；已判定 HIGH_RISK_VIOLATION 并锁死会话"
            ),
        )
        with self._lock:
            self._violation_alerts.append(alert)
        return alert
