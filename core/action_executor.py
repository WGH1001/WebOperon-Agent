# -*- coding: utf-8 -*-
"""W05 · 底层原子浏览器动作执行器（阶段状态机 + Vault 盲填联动 + Decimal 反读 + L3 硬拦截）。"""
from __future__ import annotations

import asyncio
from contextlib import suppress
from dataclasses import dataclass, field, replace
from datetime import datetime
import hashlib
import io
from pathlib import Path
import re
import secrets
import time
from typing import Any, Callable, Sequence
from urllib.parse import urljoin

from PIL import Image

from core.axtree_extractor import AXTreeExtractor, extract_snapshot_compat
from core.blind_injector import BlindCredentialInjector, BlindInjectionResult
from core.browser_pool import BrowserSession, BrowserSessionClosedError
from core.credential_vault import AuthorizationSpec, CredentialVault
from core.decimal_reconciler import DecimalReconciler, parse_decimal_yuan
from core.domain_allowlist import DomainNotAllowedError
from core.executor_models import (
    BrowserAction,
    DownloadedFileRecord,
    ExecutionPhase,
    ExecutionResult,
    FieldComparison,
    FieldExpectation,
    HighRiskViolationAlert,
    HumanTakeoverPacket,
    L3ApprovalPacket,
    ReconciliationReport,
    ApprovalSignature,
)

_EXPORT_HINT_RE = re.compile(r"(?:导出|下载|export|download|excel|csv|xlsx|另存为|报表导出)", re.IGNORECASE)
_NON_MODAL_OVERLAY_RE = re.compile(r"(?:tooltip|bi-tip|popover|tip)", re.IGNORECASE)
from core.perception_models import AXNode, AXSnapshot, VisionFrame
from core.safety_gate import (
    ApprovalAuthority,
    DecimalReconciliationError,
    HumanTakeoverRequiredError,
    SafetyGate,
    SafetyGateBlockedError,
    SafetyPolicyStore,
    match_trusted_login_url,
)
from core.som_vision import SoMVisionRenderer

_DEFAULT_LOGIN_URL_PATTERNS = ("/login", "/signin", "/auth/login", "/sso/login")
_TASK_INPUT_PLACEHOLDER_RE = re.compile(r"\{\{task_input\.([a-zA-Z0-9_]+)\}\}")
_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK_CODES = "10X98765432"
_ID_CARD_RE = re.compile(
    r"(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)"
)


def _is_valid_gb11643_id(candidate: str) -> bool:
    if len(candidate) != 18 or not candidate[:17].isdigit():
        return False
    total = sum(int(ch) * w for ch, w in zip(candidate[:17], _ID_WEIGHTS))
    expected = _ID_CHECK_CODES[total % 11]
    return candidate[17].upper() == expected


def _mask_id_card_in_text(raw: str) -> str:
    def _sub(match: re.Match[str]) -> str:
        val = match.group(1)
        if not _is_valid_gb11643_id(val):
            return val
        return val[:4] + ("*" * 10) + val[-4:]

    return _ID_CARD_RE.sub(_sub, str(raw or ""))

_RESOLVE_TARGET_HANDLE_JS = r"""
(arg) => {
  if (arg.selector) {
    try {
      const el = document.querySelector(arg.selector);
      if (el) return el;
    } catch (e) {}
  }
  if (arg.css_selector) {
    try {
      const el = document.querySelector(arg.css_selector);
      if (el) return el;
    } catch (e) {}
  }
  if (arg.testid) {
    try {
      const el = document.querySelector(`[data-testid="${CSS.escape(arg.testid)}"]`);
      if (el) return el;
    } catch (e) {}
  }
  if (typeof arg.local_cx === 'number' && typeof arg.local_cy === 'number') {
    const hit = document.elementFromPoint(arg.local_cx, arg.local_cy);
    if (hit) {
      if (arg.tag_name) {
        const matchedAncestor = hit.closest(arg.tag_name);
        if (matchedAncestor) return matchedAncestor;
      }
      return hit.closest('button,a,input,select,textarea,summary,[role="button"],[role="combobox"],[role="option"],[role="tab"],[onclick]') || hit;
    }
  }
  return null;
}
"""

_RESOLVE_UNIQUE_SELECTOR_JS = r"""
(el) => {
  if (!el) return '';
  const tid = el.getAttribute && el.getAttribute('data-testid');
  if (tid) return `[data-testid="${CSS.escape(tid)}"]`;
  const id = el.getAttribute && el.getAttribute('id');
  if (id) return `#${CSS.escape(id)}`;
  const name = el.getAttribute && el.getAttribute('name');
  if (name) {
    const tag = (el.tagName || 'input').toLowerCase();
    return `${tag}[name="${CSS.escape(name)}"]`;
  }
  return '';
}
"""

_SELECT_CUSTOM_OPTION_JS = r"""
(targetText) => {
  function cleanText(raw) {
    return String(raw || '').replace(/\s+/g, ' ').trim();
  }
  function isVisible(el) {
    const st = window.getComputedStyle(el);
    if (!st || st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity || '1') === 0) return false;
    const r = el.getBoundingClientRect();
    return Boolean(r && r.width >= 4 && r.height >= 4);
  }
  const goal = cleanText(targetText);
  const options = Array.from(document.querySelectorAll('[role="option"], li[data-value], .option-item'));
  for (const opt of options) {
    if (!isVisible(opt)) continue;
    const dval = cleanText(opt.getAttribute('data-value') || '');
    const txt = cleanText(opt.innerText || opt.textContent || '');
    if (dval === goal || txt === goal) {
      opt.click();
      return true;
    }
  }
  return false;
}
"""

_EXTRACT_PAGE_FEEDBACK_JS = r"""
() => {
  function cleanText(raw) {
    return String(raw || '').replace(/\s+/g, ' ').trim();
  }
  const NEGATIVE_TEXT_RE = /(?:失败|错误|异常|无效|不能|不可|不合法|不一致|超限|拒绝|禁止|未找到|缺失|不足|超时|过期|报错|告警|警告|拦截|驳回|为空|必填|error|fail|failed|invalid|forbidden|denied|rejected|timeout)/i;
  const SUCCESS_STYLE_RE = /(?:success|emerald|green)/;
  const NEGATIVE_STYLE_RE = /(?:error|danger|fail|warn|warning|invalid|rose|red|amber|orange|yellow)/;

  const alerts = [];
  const hard_alerts = [];
  const notices = [];
  document.querySelectorAll('#portal-status, #upload-preview, [data-testid="slider-status"], .status-banner').forEach((el) => {
    const t = cleanText(el.innerText || el.textContent);
    if (t && !notices.includes(t)) notices.push(t);
  });

  document.querySelectorAll('[role="alert"], #portal-error, #login-error, .error-message').forEach((el) => {
    const t = cleanText(el.innerText || el.textContent);
    if (!t) return;
    const isHard = Boolean(el.matches && el.matches('#portal-error, #login-error, .error-message'));
    if (isHard) {
      if (!hard_alerts.includes(t)) hard_alerts.push(t);
      if (!alerts.includes(t)) alerts.push(t);
      return;
    }
    const cls = String((el.getAttribute && el.getAttribute('class')) || '').toLowerCase();
    const dtype = String((el.getAttribute && (el.getAttribute('data-type') || el.getAttribute('data-status'))) || '').toLowerCase();
    const styleHint = `${cls} ${dtype}`;
    if (
      SUCCESS_STYLE_RE.test(styleHint)
      && !NEGATIVE_STYLE_RE.test(styleHint)
      && !NEGATIVE_TEXT_RE.test(t)
    ) {
      if (!notices.includes(t)) notices.push(t);
      return;
    }
    if (!alerts.includes(t)) alerts.push(t);
  });

  const receipt = {};
  const rNo = document.querySelector('[data-testid="receipt-no"]');
  const rTitle = document.querySelector('[data-testid="receipt-title"]');
  const rAmt = document.querySelector('[data-testid="receipt-amount"]');
  if (rNo) receipt.receipt_no = cleanText(rNo.innerText || rNo.textContent);
  if (rTitle) receipt.title = cleanText(rTitle.innerText || rTitle.textContent);
  if (rAmt) receipt.total_amount_yuan = cleanText(rAmt.innerText || rAmt.textContent);

  const bodyText = cleanText(document.body ? (document.body.innerText || '') : '').slice(0, 2000);
  const hashMatch = bodyText.match(/回执校验指纹[：:]\s*([0-9a-fA-F]{64})/);
  if (hashMatch) receipt.receipt_hash = hashMatch[1];

  return { alerts, hard_alerts, notices, receipt, body_excerpt: bodyText };
}
"""

_EXTRACT_TABLE_JS = r"""
(selector) => {
  function cleanText(raw) {
    return String(raw || '').replace(/\s+/g, ' ').trim();
  }
  const tbl = selector ? document.querySelector(selector) : document.querySelector('table');
  if (!tbl) return [];
  const rows = [];
  tbl.querySelectorAll('tr').forEach((tr) => {
    const cells = Array.from(tr.querySelectorAll('th,td')).map((c) => cleanText(c.innerText || c.textContent));
    if (cells.some((x) => x !== '')) rows.append ? rows.append(cells) : rows.push(cells);
  });
  return rows;
}
"""


@dataclass
class _SessionExecutionState:
    phase: ExecutionPhase = "AUTH"
    business_writes_count: int = 0
    auth_submit_used: bool = False
    trusted_login_patterns: list[str] = field(default_factory=list)
    locked_violation: HighRiskViolationAlert | None = None


_POSITIVE_NOTICE_RE = re.compile(
    r"(?:欢迎进入|欢迎回来|成功提取|提取成功|保存成功|提交成功|操作成功|上传成功|登录成功|校验通过|已完成)"
)
_NEGATIVE_ALERT_RE = re.compile(
    r"(?:失败|错误|异常|无效|不能|不可|不合法|不一致|超限|拒绝|禁止|未找到|缺失|不足|超时|过期|报错|告警|警告|拦截|驳回|为空|必填|error|fail|failed|invalid|forbidden|denied|rejected|timeout)",
    re.IGNORECASE,
)


def _split_positive_alerts(
    alerts: Sequence[str],
    notices: Sequence[str],
    *,
    hard_alerts: Sequence[str] = (),
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """保守二次分类：仅非 hard_alerts 且命中明确正向成功模式且零负面词时移入 notices。"""
    hard_set = {str(x) for x in hard_alerts if str(x)}
    kept_alerts: list[str] = []
    out_notices: list[str] = []
    seen_notices: set[str] = set()
    for raw_n in notices:
        n_txt = str(raw_n)
        if n_txt and n_txt not in seen_notices:
            seen_notices.add(n_txt)
            out_notices.append(n_txt)
    for raw_a in alerts:
        a_txt = str(raw_a)
        if not a_txt:
            continue
        if (
            a_txt not in hard_set
            and _POSITIVE_NOTICE_RE.search(a_txt)
            and not _NEGATIVE_ALERT_RE.search(a_txt)
        ):
            if a_txt not in seen_notices:
                seen_notices.add(a_txt)
                out_notices.append(a_txt)
        else:
            kept_alerts.append(a_txt)
    return tuple(kept_alerts), tuple(out_notices)


def _fallback_blank_png(width: int = 1280, height: int = 800) -> bytes:
    im = Image.new("RGB", (max(1, width), max(1, height)), (15, 23, 42))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


def _compute_page_text_digest(snapshot: AXSnapshot | None) -> str:
    """对现有 snapshot.page_text_excerpt 计算确定性 SHA-256 短摘要（不访问不存在属性）。"""
    if snapshot is None:
        return ""
    excerpt = str(getattr(snapshot, "page_text_excerpt", "") or "")
    return hashlib.sha256(excerpt.encode("utf-8")).hexdigest()[:16]


class ActionExecutor:
    """底层确定性原子浏览器执行引擎（Non-Bypassable Execution Engine）。"""

    def __init__(
        self,
        *,
        approval_authority: ApprovalAuthority,
        safety_gate: SafetyGate | None = None,
        policy_store: SafetyPolicyStore | None = None,
        axtree_extractor: AXTreeExtractor | None = None,
        som_renderer: SoMVisionRenderer | None = None,
        decimal_reconciler: DecimalReconciler | None = None,
        blind_injector: BlindCredentialInjector | None = None,
        vault: CredentialVault | None = None,
        task_input_resolver: Callable[[str, str], str | None] | None = None,
    ) -> None:
        self.approval_authority = approval_authority
        self.policy_store = policy_store or (safety_gate.policy if safety_gate else SafetyPolicyStore())
        self.safety_gate = safety_gate or SafetyGate(self.policy_store)
        self.axtree_extractor = axtree_extractor or AXTreeExtractor()
        self.som_renderer = som_renderer or SoMVisionRenderer()
        self.decimal_reconciler = decimal_reconciler or DecimalReconciler()
        self.vault = vault or (blind_injector.vault if blind_injector is not None else None)
        self.blind_injector = blind_injector or (
            BlindCredentialInjector(self.vault) if self.vault is not None else None
        )
        self._task_input_resolver = task_input_resolver
        self._session_states: dict[str, _SessionExecutionState] = {}

    def set_task_input_resolver(
        self,
        resolver: Callable[[str, str], str | None] | None,
    ) -> None:
        """注入任务级内存敏感输入占位符解析器（{{task_input.*}}，严禁落盘明文）。"""
        self._task_input_resolver = resolver

    def sync_session_phase(
        self,
        session: BrowserSession,
        *,
        page_url: str | None = None,
        credential_id: str | None = None,
    ) -> ExecutionPhase:
        """同步并返回当前会话基于 URL 与写入计数的真实阶段（AUTH/BUSINESS）。"""
        st = self._get_state(session)
        if credential_id:
            self._register_credential_login_pattern(st, credential_id)
        self._sync_phase_with_url(st, page_url or session.current_url)
        return st.phase

    def _resolve_task_input_text(
        self,
        task_id: str,
        raw: str,
        *,
        strict: bool = True,
    ) -> tuple[str, bool]:
        text = str(raw or "")
        if "{{task_input." not in text:
            return text, False
        used = False

        def _sub(match: re.Match[str]) -> str:
            nonlocal used
            key = match.group(1)
            val = self._task_input_resolver(task_id, key) if self._task_input_resolver is not None else None
            if val is None:
                if strict:
                    raise RuntimeError(
                        f"任务敏感输入占位符 {{{{task_input.{key}}}}} 在任务 {task_id!r} 中不可解析"
                    )
                return match.group(0)
            used = True
            return val

        resolved = _TASK_INPUT_PLACEHOLDER_RE.sub(_sub, text)
        return resolved, used

    @staticmethod
    def _mask_sensitive_string(
        raw: str,
        placeholder_pairs: Sequence[tuple[str, str]],
    ) -> str:
        out = str(raw or "")
        for raw_val, ph_tok in sorted(placeholder_pairs, key=lambda item: len(item[0]), reverse=True):
            if not raw_val:
                continue
            if _is_valid_gb11643_id(raw_val):
                masked = raw_val[:4] + ("*" * 10) + raw_val[-4:]
                out = out.replace(raw_val, masked)
                if raw_val[-1].upper() == "X":
                    alt = raw_val[:-1] + ("x" if raw_val[-1] == "X" else "X")
                    out = out.replace(alt, alt[:4] + ("*" * 10) + alt[-4:])
            else:
                out = out.replace(raw_val, ph_tok)
        return _mask_id_card_in_text(out)

    async def reconcile_with_task_inputs(
        self,
        page: Any,
        expected_fields: Sequence[FieldExpectation],
        *,
        task_id: str,
        snapshot: AXSnapshot | None = None,
        now: datetime | None = None,
    ) -> ReconciliationReport:
        """统一对账入口：内存解析 {{task_input.*}} 完成真实 DOM 对账与 readback_digest 计算后，输出脱敏展示副本。"""
        placeholder_pairs: list[tuple[str, str]] = []
        resolved_expectations: list[FieldExpectation] = []
        for exp in expected_fields:
            raw_exp = str(exp.expected_value or "")
            if "{{task_input." in raw_exp:
                matches = list(_TASK_INPUT_PLACEHOLDER_RE.finditer(raw_exp))
                resolved_val, _ = self._resolve_task_input_text(task_id, raw_exp, strict=False)
                for m in matches:
                    key = m.group(1)
                    val = self._task_input_resolver(task_id, key) if self._task_input_resolver is not None else None
                    if val is not None:
                        placeholder_pairs.append((val, m.group(0)))
                resolved_expectations.append(replace(exp, expected_value=resolved_val))
            else:
                resolved_expectations.append(exp)

        raw_report = await self.decimal_reconciler.reconcile(
            page,
            tuple(resolved_expectations),
            snapshot=snapshot,
            now=now,
        )
        del resolved_expectations

        masked_comparisons: list[FieldComparison] = []
        changed = False
        for comp in raw_report.comparisons:
            m_exp = self._mask_sensitive_string(comp.expected_value, placeholder_pairs)
            m_act = self._mask_sensitive_string(comp.actual_value, placeholder_pairs)
            m_err = self._mask_sensitive_string(comp.error, placeholder_pairs)
            if m_exp != comp.expected_value or m_act != comp.actual_value or m_err != comp.error:
                changed = True
                masked_comparisons.append(
                    replace(
                        comp,
                        expected_value=m_exp,
                        actual_value=m_act,
                        error=m_err,
                    )
                )
            else:
                masked_comparisons.append(comp)

        placeholder_pairs.clear()
        del placeholder_pairs
        if not changed:
            return raw_report
        return replace(raw_report, comparisons=tuple(masked_comparisons))

    def _get_state(self, session: BrowserSession) -> _SessionExecutionState:
        st = self._session_states.get(session.session_id)
        if st is None:
            pol_rule = self.policy_store.auth_login_rules.get(session.profile_id)
            init_pats = list(pol_rule.login_url_patterns) if pol_rule else []
            for p in _DEFAULT_LOGIN_URL_PATTERNS:
                if p not in init_pats:
                    init_pats.append(p)
            st = _SessionExecutionState(trusted_login_patterns=init_pats)
            self._session_states[session.session_id] = st
        return st

    def get_session_phase(self, session_id: str) -> ExecutionPhase:
        st = self._session_states.get(session_id)
        return st.phase if st is not None else "AUTH"

    def _sync_phase_with_url(self, state: _SessionExecutionState, current_url: str) -> None:
        if state.phase != "AUTH":
            return
        if state.business_writes_count > 0 or state.auth_submit_used:
            state.phase = "BUSINESS"
            return
        if current_url and not current_url.startswith("about:"):
            if not match_trusted_login_url(current_url, state.trusted_login_patterns):
                state.phase = "BUSINESS"

    def _register_credential_login_pattern(self, state: _SessionExecutionState, credential_id: str | None) -> None:
        if not credential_id or self.vault is None:
            return
        with suppress(Exception):
            summary = self.vault.get_credential_summary(credential_id)
            pat = summary.login_url_pattern.strip()
            if pat and pat != "*" and pat not in state.trusted_login_patterns:
                state.trusted_login_patterns.append(pat)

    async def _capture_roi_frame(
        self,
        session: BrowserSession,
        snapshot: AXSnapshot,
        focus_ids: tuple[int, ...],
    ) -> VisionFrame:
        clean_png: bytes
        screenshot_fn = getattr(session.page, "screenshot", None)
        if callable(screenshot_fn):
            try:
                clean_png = await screenshot_fn(type="png", full_page=False)
            except Exception:
                clean_png = _fallback_blank_png(snapshot.viewport_width, snapshot.viewport_height)
        else:
            clean_png = _fallback_blank_png(snapshot.viewport_width, snapshot.viewport_height)

        if focus_ids:
            return self.som_renderer.render_roi(
                clean_png,
                snapshot,
                focus_ids,
                margin_px=120,
                use_parent_container=True,
            )
        return self.som_renderer.render_full(clean_png, snapshot)

    async def _resolve_frame_and_offset(self, page: Any, frame_id: str) -> tuple[Any, int, int]:
        frames = getattr(page, "frames", None)
        if not frames or frame_id == "main":
            return getattr(page, "main_frame", page), 0, 0

        for idx, frame in enumerate(frames):
            if frame == page.main_frame:
                continue
            try:
                raw_name = (getattr(frame, "name", "") or "").strip()
                fid = raw_name if raw_name else f"iframe_{idx}"
                if fid == frame_id:
                    frame_el = await frame.frame_element()
                    fbox = await frame_el.bounding_box()
                    fx = int(round(fbox.get("x", 0))) if fbox else 0
                    fy = int(round(fbox.get("y", 0))) if fbox else 0
                    return frame, fx, fy
            except Exception:
                continue
        return getattr(page, "main_frame", page), 0, 0

    async def _resolve_element_handle(
        self,
        page: Any,
        node: AXNode | None,
        selector_hint: str = "",
    ) -> tuple[Any, Any]:
        frame_id = node.frame_id if node is not None else "main"
        frame, fx, fy = await self._resolve_frame_and_offset(page, frame_id)
        local_cx: int | None = None
        local_cy: int | None = None
        if node is not None:
            cx, cy = node.bbox.center
            local_cx = cx - fx
            local_cy = cy - fy

        handle = await frame.evaluate_handle(
            _RESOLVE_TARGET_HANDLE_JS,
            {
                "selector": selector_hint,
                "css_selector": node.css_selector if node is not None else "",
                "testid": node.testid if node is not None else "",
                "tag_name": node.tag_name if node is not None else "",
                "local_cx": local_cx,
                "local_cy": local_cy,
            },
        )
        el = handle.as_element() if handle else None
        return frame, el

    async def _settle_page(
        self,
        page: Any,
        *,
        url_before: str | None = None,
        light_settle: bool = False,
    ) -> None:
        wait_load = getattr(page, "wait_for_load_state", None)
        if light_settle:
            await asyncio.sleep(0.02)
            if callable(wait_load):
                with suppress(Exception):
                    await wait_load("domcontentloaded", timeout=500)
            return
        if url_before is not None:
            await asyncio.sleep(0.08)
            url_after = str(getattr(page, "url", "") or "")
            if url_after != url_before and callable(wait_load):
                with suppress(Exception):
                    await wait_load("networkidle", timeout=1500)
            if callable(wait_load):
                with suppress(Exception):
                    await wait_load("domcontentloaded", timeout=500)
            return
        if callable(wait_load):
            with suppress(Exception):
                await wait_load("networkidle", timeout=1500)
        await asyncio.sleep(0.08)
        if callable(wait_load):
            with suppress(Exception):
                await wait_load("domcontentloaded", timeout=500)

    async def _settle_after_l3_click(
        self,
        session: BrowserSession,
        *,
        url_before: str,
        dom_hash_before: str,
        text_digest_before: str,
        include_offscreen: bool | None = None,
        max_nodes: int | None = None,
        now: datetime | None = None,
    ) -> None:
        """L3 放行点击后兼容 SPA 的稳定等待：每次抽快照前先守住域名白名单。"""
        session.allowlist_guard.assert_allowed(
            session.current_url,
            profile_id=session.profile_id,
            context="navigation",
            now=now,
        )
        wait_load = getattr(session.page, "wait_for_load_state", None)
        if not callable(wait_load):
            return

        with suppress(Exception):
            await wait_load("networkidle", timeout=2000)

        base_sig = (url_before, dom_hash_before, text_digest_before)
        deadline = time.monotonic() + 1.5
        while True:
            cur_url = session.current_url
            session.allowlist_guard.assert_allowed(
                cur_url,
                profile_id=session.profile_id,
                context="navigation",
                now=now,
            )
            poll_snap: AXSnapshot | None = None
            with suppress(Exception):
                poll_snap = await extract_snapshot_compat(
                    self.axtree_extractor,
                    session.page,
                    include_offscreen=include_offscreen,
                    max_nodes=max_nodes,
                )
            if poll_snap is not None:
                cur_sig = (cur_url, poll_snap.dom_hash, _compute_page_text_digest(poll_snap))
                if cur_sig != base_sig:
                    return
            elif cur_url != url_before:
                return

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            await asyncio.sleep(min(0.3, remaining))

    async def _collect_feedback(self, page: Any) -> tuple[tuple[str, ...], tuple[str, ...], dict[str, str], str]:
        main_fr = getattr(page, "main_frame", page)
        eval_fn = getattr(main_fr, "evaluate", None)
        if not callable(eval_fn):
            return (), (), {}, ""
        try:
            data = await eval_fn(_EXTRACT_PAGE_FEEDBACK_JS)
        except Exception:
            return (), (), {}, ""
        if not isinstance(data, dict):
            return (), (), {}, ""
        raw_alerts = tuple(str(x) for x in (data.get("alerts") or ()) if str(x))
        raw_notices = tuple(str(x) for x in (data.get("notices") or ()) if str(x))
        hard_alerts = tuple(str(x) for x in (data.get("hard_alerts") or ()) if str(x))
        alerts, notices = _split_positive_alerts(raw_alerts, raw_notices, hard_alerts=hard_alerts)
        receipt_raw = data.get("receipt") or {}
        receipt = {str(k): str(v) for k, v in receipt_raw.items() if v}
        excerpt = str(data.get("body_excerpt") or "")
        return alerts, notices, receipt, excerpt

    async def _check_target_link_allowlist(
        self,
        session: BrowserSession,
        node: AXNode | None,
        selector_hint: str,
        now: datetime | None,
    ) -> None:
        if node is None and not selector_hint:
            return
        dom_meta = await self.safety_gate._inspect_click_dom(session.page, node, selector_hint)
        for raw_target in (dom_meta.get("href"), dom_meta.get("form_action")):
            target_str = str(raw_target or "").strip()
            if not target_str or target_str.startswith("#"):
                continue
            resolved = urljoin(session.current_url, target_str)
            session.allowlist_guard.assert_allowed(
                resolved,
                profile_id=session.profile_id,
                context="navigation",
                now=now,
            )

    @staticmethod
    async def _click_with_overlay_fallback(
        page: Any,
        el: Any,
        *,
        timeout_ms: int,
    ) -> None:
        eff_timeout = max(1000, int(timeout_ms))
        try:
            await el.click(timeout=eff_timeout)
            return
        except Exception as exc:
            err_msg = str(exc or "")
            if "intercepts pointer events" not in err_msg.lower():
                raise
            mouse = getattr(page, "mouse", None)
            move_fn = getattr(mouse, "move", None) if mouse is not None else None
            if callable(move_fn):
                with suppress(Exception):
                    await move_fn(1, 1)
            await asyncio.sleep(0.2)
            retry_timeout = min(eff_timeout, 2500)
            try:
                await el.click(timeout=retry_timeout)
                return
            except Exception as retry_exc:
                retry_msg = str(retry_exc or "")
                if (
                    "intercepts pointer events" in retry_msg.lower()
                    and _NON_MODAL_OVERLAY_RE.search(retry_msg)
                ):
                    eval_fn = getattr(el, "evaluate", None)
                    if callable(eval_fn):
                        await eval_fn(
                            "e => { e.scrollIntoView({block:'center', inline:'center'}); e.click(); }"
                        )
                        return
                raise

    async def _perform_playwright_action(
        self,
        session: BrowserSession,
        action: BrowserAction,
        snapshot: AXSnapshot,
        *,
        actor_role: str,
        task_id: str,
        now: datetime | None,
    ) -> tuple[BlindInjectionResult | None, tuple[tuple[str, ...], ...]]:
        node = snapshot.get_node(action.target_id) if action.target_id is not None else None
        if node is not None and node.disabled:
            raise RuntimeError(f"Target element [{node.element_id}] ({node.name!r}) is disabled")

        if action.action == "scroll":
            await session.page.evaluate(
                "([dx, dy]) => window.scrollBy(dx, dy)",
                [int(action.scroll_dx), int(action.scroll_dy)],
            )
            session.touch()
            return None, ()

        if action.action == "wait_network_idle":
            wait_load = getattr(session.page, "wait_for_load_state", None)
            if callable(wait_load):
                await wait_load("networkidle", timeout=max(500, int(action.wait_timeout_ms)))
            session.touch()
            return None, ()

        if action.action == "switch_tab":
            pages = getattr(session.context, "pages", None)
            if not pages or action.tab_index is None or not (0 <= action.tab_index < len(pages)):
                raise ValueError(f"Invalid tab_index={action.tab_index!r}")
            new_page = pages[action.tab_index]
            session.allowlist_guard.assert_allowed(
                str(new_page.url),
                profile_id=session.profile_id,
                context="navigation",
                now=now,
            )
            session.page = new_page
            attach_fn = getattr(session, "attach_download_listeners", None)
            if callable(attach_fn):
                with suppress(Exception):
                    attach_fn()
            bring_front = getattr(new_page, "bring_to_front", None)
            if callable(bring_front):
                with suppress(Exception):
                    await bring_front()
            session.touch()
            return None, ()

        if action.action == "extract_table":
            frame_id = node.frame_id if node is not None else "main"
            frame, _, _ = await self._resolve_frame_and_offset(session.page, frame_id)
            raw_rows = await frame.evaluate(_EXTRACT_TABLE_JS, action.selector_hint)
            table = tuple(tuple(str(c) for c in r) for r in (raw_rows or ()))
            session.touch()
            return None, table

        frame, el = await self._resolve_element_handle(session.page, node, action.selector_hint)
        if el is None:
            raise RuntimeError(
                f"Unable to locate DOM element for action={action.action!r} target_id={action.target_id!r}"
            )

        light_form_roles = {"radio", "checkbox", "switch", "option", "textbox"}
        is_light_form = node is not None and node.role.lower() in light_form_roles

        if action.action == "click":
            url_before = str(getattr(session.page, "url", "") or "")
            await self._click_with_overlay_fallback(
                session.page,
                el,
                timeout_ms=max(1000, int(action.wait_timeout_ms)),
            )
            await self._settle_page(
                session.page,
                url_before=url_before,
                light_settle=is_light_form,
            )
            session.touch()
            return None, ()

        if action.action == "fill":
            parsed_ph = BlindCredentialInjector.parse_placeholder(action.value)
            if parsed_ph is not None:
                if self.blind_injector is None:
                    raise SafetyGateBlockedError(
                        "Vault placeholder encountered in fill action, but BlindCredentialInjector is not configured"
                    )
                sel = action.selector_hint or await frame.evaluate(_RESOLVE_UNIQUE_SELECTOR_JS, el)
                if not sel:
                    raise RuntimeError("Unable to resolve deterministic selector for BlindCredentialInjector")
                if frame == getattr(session.page, "main_frame", session.page):
                    inj_res = await self.blind_injector.fill_value_or_placeholder(
                        session,
                        sel,
                        action.value,
                        actor_role=actor_role,
                        task_id=task_id,
                        now=now,
                    )
                else:
                    # 跨 iframe 盲填：同样走 Vault 四重校核并在 finally 销毁明文
                    assert self.vault is not None
                    cred_id, field_name = parsed_ph
                    secret_pt, auth_id = self.vault.resolve_secret_for_injection(
                        cred_id,
                        field_name=field_name,
                        target_url=session.current_url,
                        actor_role=actor_role,
                        task_id=task_id,
                        allowlist_guard=session.allowlist_guard,
                        now=now,
                    )
                    try:
                        await el.fill(secret_pt)
                    finally:
                        secret_pt = ""
                        del secret_pt
                    session.touch()
                    inj_res = BlindInjectionResult(
                        credential_id=cred_id,
                        authorization_id=auth_id,
                        target_url=session.current_url,
                        injected_fields=(field_name,),
                        masked_preview={field_name: "********"},
                    )
                return inj_res, ()

            fill_val, used_task_input = self._resolve_task_input_text(task_id, action.value, strict=True)
            try:
                await el.fill(fill_val)
            finally:
                if used_task_input:
                    fill_val = ""
                    del fill_val
            session.touch()
            return None, ()

        if action.action == "select_option":
            choice = (action.option_label or action.value).strip()
            if not choice:
                raise ValueError("select_option requires non-empty option_label or value")
            url_before = str(getattr(session.page, "url", "") or "")
            tag_lower = (node.tag_name if node is not None else "").lower()
            if tag_lower == "select":
                try:
                    await el.select_option(label=choice)
                except Exception:
                    await el.select_option(value=choice)
            else:
                await self._click_with_overlay_fallback(
                    session.page,
                    el,
                    timeout_ms=max(1000, int(action.wait_timeout_ms)),
                )
                await asyncio.sleep(0.05)
                picked = await frame.evaluate(_SELECT_CUSTOM_OPTION_JS, choice)
                if not picked:
                    raise RuntimeError(f"Option {choice!r} not found in custom combobox/listbox")
            await self._settle_page(
                session.page,
                url_before=url_before,
                light_settle=is_light_form,
            )
            session.touch()
            return None, ()

        if action.action == "upload_file":
            fpath = Path(action.file_path)
            if not fpath.is_file():
                raise FileNotFoundError(f"Upload file does not exist: {fpath}")
            is_file_input = True
            eval_fn = getattr(el, "evaluate", None)
            if callable(eval_fn):
                with suppress(Exception):
                    is_file_input = bool(
                        await eval_fn("e => (e.tagName || '').toLowerCase() === 'input' && (e.type || '').toLowerCase() === 'file'")
                    )
            if is_file_input:
                await el.set_input_files(str(fpath))
            else:
                nested_file_el = None
                eval_h = getattr(frame, "evaluate_handle", None)
                if callable(eval_h):
                    with suppress(Exception):
                        fh = await eval_h(
                            "(el) => el.querySelector('input[type=\"file\"]') "
                            "|| (el.parentElement && el.parentElement.querySelector('input[type=\"file\"]')) "
                            "|| null",
                            el,
                        )
                        nested_file_el = fh.as_element() if fh else None
                if nested_file_el is not None:
                    await nested_file_el.set_input_files(str(fpath))
                elif callable(getattr(session.page, "expect_file_chooser", None)):
                    async with session.page.expect_file_chooser(
                        timeout=max(2000, int(action.wait_timeout_ms))
                    ) as fc_info:
                        await el.click(timeout=max(1000, int(action.wait_timeout_ms)))
                    fc = await fc_info.value
                    await fc.set_files(str(fpath))
                else:
                    await el.set_input_files(str(fpath))
            await self._settle_page(session.page)
            session.touch()
            return None, ()

        raise ValueError(f"Unsupported atomic action: {action.action!r}")

    @staticmethod
    def _compute_adaptive_wait_window(
        *,
        consecutive_waits: int,
        adaptive_max_wait_sec: float,
        adaptive_poll_interval_sec: float,
        wait_timeout_ms: int | None = None,
    ) -> tuple[float, float]:
        """计算单轮自适应等待封顶窗口与实际探活周期（eff_poll_sec <= round_cap_sec）。"""
        backoff_sec = (10.0, 20.0, 30.0)[min(max(0, int(consecutive_waits)), 2)]
        max_cap = max(0.05, float(adaptive_max_wait_sec))
        if wait_timeout_ms is not None:
            model_cap = max(0.05, float(int(wait_timeout_ms)) / 1000.0)
            round_cap_sec = min(backoff_sec, max_cap, model_cap)
        else:
            round_cap_sec = min(backoff_sec, max_cap)
        round_cap_sec = max(0.05, round_cap_sec)
        eff_poll_sec = max(0.05, min(float(adaptive_poll_interval_sec), round_cap_sec))
        return round_cap_sec, eff_poll_sec

    async def _perform_wait_network_idle_adaptive(
        self,
        session: BrowserSession,
        action: BrowserAction,
        snapshot_before: AXSnapshot,
        *,
        include_offscreen: bool | None = None,
        max_nodes: int | None = None,
        adaptive_max_wait_sec: float = 30.0,
        adaptive_poll_interval_sec: float = 1.5,
        consecutive_waits: int = 0,
        wait_timeout_explicit: bool | None = None,
        should_interrupt: Callable[[], bool] | None = None,
    ) -> AXSnapshot | None:
        is_explicit = (
            wait_timeout_explicit
            if wait_timeout_explicit is not None
            else (int(action.wait_timeout_ms) != 5000)
        )
        round_cap_sec, eff_poll_sec = self._compute_adaptive_wait_window(
            consecutive_waits=consecutive_waits,
            adaptive_max_wait_sec=adaptive_max_wait_sec,
            adaptive_poll_interval_sec=adaptive_poll_interval_sec,
            wait_timeout_ms=int(action.wait_timeout_ms) if is_explicit else None,
        )
        baseline_url = snapshot_before.url
        baseline_dom_hash = snapshot_before.dom_hash
        baseline_text_digest = _compute_page_text_digest(snapshot_before)
        deadline = time.monotonic() + round_cap_sec
        latest_snap: AXSnapshot | None = None

        while True:
            if should_interrupt is not None and should_interrupt():
                break
            if not session.is_alive():
                raise BrowserSessionClosedError(f"BrowserSession {session.session_id!r} is closed")
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                break
            sleep_sec = min(eff_poll_sec, remaining)
            if sleep_sec > 0.0:
                await asyncio.sleep(sleep_sec)
            if should_interrupt is not None and should_interrupt():
                break
            if not session.is_alive():
                raise BrowserSessionClosedError(f"BrowserSession {session.session_id!r} is closed")
            cur_snap = await extract_snapshot_compat(
                self.axtree_extractor,
                session.page,
                include_offscreen=include_offscreen,
                max_nodes=max_nodes,
                skip_cdp_count=True,
            )
            latest_snap = cur_snap
            if (
                cur_snap.url != baseline_url
                or cur_snap.dom_hash != baseline_dom_hash
                or _compute_page_text_digest(cur_snap) != baseline_text_digest
            ):
                break

        session.touch()
        return latest_snap

    async def execute_action(
        self,
        session: BrowserSession,
        action: BrowserAction,
        *,
        actor_role: str = "USER",
        actor_id: str = "op-default",
        task_id: str | None = None,
        snapshot_before: AXSnapshot | None = None,
        authorization: AuthorizationSpec | None = None,
        now: datetime | None = None,
        skip_cdp_count: bool = False,
        include_offscreen: bool | None = None,
        max_nodes: int | None = None,
        adaptive_wait: bool = False,
        adaptive_max_wait_sec: float | None = None,
        adaptive_poll_interval_sec: float = 1.5,
        consecutive_waits: int = 0,
        wait_timeout_explicit: bool | None = None,
        should_interrupt: Callable[[], bool] | None = None,
        verify_fresh_before_l3: bool = False,
    ) -> ExecutionResult:
        """执行单步受控动作；命中 CAPTCHA 转人工接管，命中 L3 或未知 click 物理挂起待独立审批。"""
        if not session.is_alive():
            raise BrowserSessionClosedError(f"BrowserSession {session.session_id!r} is closed")

        effective_task_id = task_id or session.task_id
        state = self._get_state(session)
        if state.locked_violation is not None:
            raise SafetyGateBlockedError(
                f"Session {session.session_id!r} permanently locked after HIGH_RISK_VIOLATION "
                f"({state.locked_violation.alert_id})"
            )

        parsed_ph = BlindCredentialInjector.parse_placeholder(action.value) if action.action == "fill" else None
        if parsed_ph is not None:
            self._register_credential_login_pattern(state, parsed_ph[0])
        if action.credential_id:
            self._register_credential_login_pattern(state, action.credential_id)

        url_before = session.current_url
        self._sync_phase_with_url(state, url_before)
        phase_before = state.phase

        if url_before and not url_before.startswith("about:"):
            try:
                session.allowlist_guard.assert_allowed(
                    url_before,
                    profile_id=session.profile_id,
                    context="navigation",
                    now=now,
                )
            except DomainNotAllowedError as exc:
                return ExecutionResult(
                    status="BLOCKED_ALLOWLIST",
                    action=action.action,
                    action_level="L3",
                    phase_before=phase_before,
                    phase_after=state.phase,
                    url_before=url_before,
                    url_after=url_before,
                    dom_hash_before="",
                    dom_hash_after="",
                    dom_changed=False,
                    error_message=str(exc),
                )

        if authorization is not None:
            if action.action in ("scroll", "wait_network_idle", "extract_table", "switch_tab"):
                act_domain = "read_only"
            elif state.phase == "AUTH" and (parsed_ph is not None or action.action == "click"):
                act_domain = "login"
            else:
                act_domain = "declare"
            self.safety_gate.validate_authorization(
                authorization,
                profile_id=session.profile_id,
                actor_role=actor_role,
                action_domain=act_domain,
                amount_yuan=action.amount_yuan_hint,
                now=now,
            )

        snap_before = snapshot_before or await extract_snapshot_compat(
            self.axtree_extractor,
            session.page,
            include_offscreen=include_offscreen,
            max_nodes=max_nodes,
        )
        dom_hash_before = snap_before.dom_hash
        node = snap_before.get_node(action.target_id) if action.target_id is not None else None

        # 点击前先对 a[href] / form[action] 目标做域名白名单硬门禁，钓鱼外链直接物理阻断，绝不送审批弹窗
        if action.action == "click":
            try:
                await self._check_target_link_allowlist(session, node, action.selector_hint, now)
            except DomainNotAllowedError as exc:
                return ExecutionResult(
                    status="BLOCKED_ALLOWLIST",
                    action=action.action,
                    action_level="L3",
                    phase_before=phase_before,
                    phase_after=state.phase,
                    url_before=url_before,
                    url_after=session.current_url,
                    dom_hash_before=dom_hash_before,
                    dom_hash_after=dom_hash_before,
                    dom_changed=False,
                    snapshot_after=snap_before,
                    error_message=str(exc),
                )

        # 反机器人与滑块/验证码三态物理门禁
        need_takeover, cap_ids, takeover_reason = await self.safety_gate.detect_human_takeover(
            session.page,
            snap_before,
            action,
        )
        if need_takeover:
            focus_ids = cap_ids or ((action.target_id,) if action.target_id is not None else ())
            roi_frame = await self._capture_roi_frame(session, snap_before, focus_ids)
            tk_packet = HumanTakeoverPacket(
                takeover_id=f"tk_{secrets.token_hex(10)}",
                task_id=effective_task_id,
                profile_id=session.profile_id,
                page_url=snap_before.url,
                dom_hash=dom_hash_before,
                captcha_element_ids=cap_ids,
                roi_frame=roi_frame,
                reason=takeover_reason,
            )
            return ExecutionResult(
                status="WAITING_HUMAN_TAKEOVER",
                action=action.action,
                action_level="L2",
                phase_before=phase_before,
                phase_after=state.phase,
                url_before=url_before,
                url_after=snap_before.url,
                dom_hash_before=dom_hash_before,
                dom_hash_after=dom_hash_before,
                dom_changed=False,
                snapshot_after=snap_before,
                takeover_packet=tk_packet,
                error_message=takeover_reason,
            )

        reconciliation: ReconciliationReport | None = None
        if action.expected_fields:
            reconciliation = await self.reconcile_with_task_inputs(
                session.page,
                action.expected_fields,
                task_id=effective_task_id,
                snapshot=snap_before,
                now=now,
            )
            if authorization is not None and authorization.max_single_amount_yuan is not None:
                for comp in reconciliation.comparisons:
                    if comp.kind == "decimal" and comp.actual_value:
                        with suppress(ValueError):
                            act_amt = parse_decimal_yuan(comp.actual_value)
                            self.safety_gate.validate_authorization(
                                authorization,
                                profile_id=session.profile_id,
                                actor_role=actor_role,
                                action_domain="declare",
                                amount_yuan=act_amt,
                                now=now,
                            )

        gate_dec = await self.safety_gate.classify_action(
            session.page,
            snap_before,
            action,
            profile_id=session.profile_id,
            phase=state.phase,
            auth_submit_used=state.auth_submit_used,
            trusted_login_patterns=state.trusted_login_patterns,
            reconciliation=reconciliation,
            authorization=authorization,
        )

        if gate_dec.requires_approval:
            effective_action = action
            effective_node = node
            roi_snapshot = snap_before
            roi_focus_ids = (action.target_id,) if action.target_id is not None else ()

            has_real_browser = callable(getattr(session.page, "evaluate", None)) or callable(
                getattr(session.page, "wait_for_load_state", None)
            )
            if verify_fresh_before_l3 and snapshot_before is not None and has_real_browser:
                cur_url = session.current_url
                if cur_url and not cur_url.startswith("about:"):
                    try:
                        session.allowlist_guard.assert_allowed(
                            cur_url,
                            profile_id=session.profile_id,
                            context="navigation",
                            now=now,
                        )
                    except DomainNotAllowedError as exc:
                        return ExecutionResult(
                            status="BLOCKED_ALLOWLIST",
                            action=action.action,
                            action_level="L3",
                            phase_before=phase_before,
                            phase_after=state.phase,
                            url_before=url_before,
                            url_after=cur_url,
                            dom_hash_before=dom_hash_before,
                            dom_hash_after=dom_hash_before,
                            dom_changed=False,
                            snapshot_after=snap_before,
                            error_message=str(exc),
                        )
                try:
                    fresh_snap = await extract_snapshot_compat(
                        self.axtree_extractor,
                        session.page,
                        include_offscreen=include_offscreen,
                        max_nodes=max_nodes,
                    )
                except Exception as exc:
                    return ExecutionResult(
                        status="FAILED",
                        action=action.action,
                        action_level="L3",
                        phase_before=phase_before,
                        phase_after=state.phase,
                        url_before=url_before,
                        url_after=session.current_url,
                        dom_hash_before=dom_hash_before,
                        dom_hash_after=dom_hash_before,
                        dom_changed=False,
                        snapshot_after=snap_before,
                        error_message=f"L3_SNAPSHOT_STALE: L3 签发前刷新页面快照失败，需重新感知: {exc}",
                    )

                def _semantic_node_matches(orig: AXNode, cand: AXNode) -> bool:
                    if getattr(cand, "disabled", False):
                        return False
                    if cand.role != orig.role or cand.name != orig.name:
                        return False
                    if orig.testid and cand.testid != orig.testid:
                        return False
                    if orig.css_selector and cand.css_selector != orig.css_selector:
                        return False
                    return True

                def _match_selector_hint_node(cand: AXNode, clean_hint: str) -> bool:
                    if getattr(cand, "disabled", False):
                        return False
                    if (cand.css_selector or "").strip() == clean_hint:
                        return True
                    cand_testid = (cand.testid or "").strip()
                    if not cand_testid:
                        return False
                    if re.fullmatch(r"#[A-Za-z0-9_-]+", clean_hint):
                        return cand_testid == clean_hint[1:]
                    m_tid = re.fullmatch(
                        r"""\[data-testid=(?:"([^"]+)"|'([^']+)'|([^\]]+))\]""",
                        clean_hint,
                    )
                    if m_tid:
                        target_tid = (m_tid.group(1) or m_tid.group(2) or m_tid.group(3) or "").strip()
                        return bool(target_tid) and cand_testid == target_tid
                    return False

                matched_node: AXNode | None = None
                if action.target_id is not None:
                    if fresh_snap.url == snap_before.url and node is not None:
                        direct = fresh_snap.get_node(action.target_id)
                        if direct is not None and _semantic_node_matches(node, direct):
                            matched_node = direct
                        else:
                            cands = [cand for cand in fresh_snap.nodes if _semantic_node_matches(node, cand)]
                            if node.testid or node.css_selector:
                                matched_node = cands[0] if cands else None
                            elif len(cands) == 1:
                                matched_node = cands[0]
                elif (
                    fresh_snap.url == snap_before.url
                    and fresh_snap.dom_hash == snap_before.dom_hash
                ):
                    clean_hint = (action.selector_hint or "").strip()
                    if clean_hint:
                        hint_cands = [
                            cand for cand in fresh_snap.nodes if _match_selector_hint_node(cand, clean_hint)
                        ]
                        if len(hint_cands) == 1:
                            matched_node = hint_cands[0]

                if matched_node is None:
                    return ExecutionResult(
                        status="FAILED",
                        action=action.action,
                        action_level="L3",
                        phase_before=phase_before,
                        phase_after=state.phase,
                        url_before=url_before,
                        url_after=fresh_snap.url,
                        dom_hash_before=dom_hash_before,
                        dom_hash_after=fresh_snap.dom_hash,
                        dom_changed=(
                            fresh_snap.dom_hash != dom_hash_before or fresh_snap.url != url_before
                        ),
                        snapshot_after=fresh_snap,
                        error_message="L3_SNAPSHOT_STALE: 页面在决策期间已更新，需基于最新页面重新感知",
                    )

                if matched_node.element_id != action.target_id:
                    effective_action = replace(action, target_id=matched_node.element_id)
                effective_node = matched_node
                roi_snapshot = fresh_snap
                roi_focus_ids = (matched_node.element_id,)
                if effective_action.expected_fields:
                    reconciliation = await self.reconcile_with_task_inputs(
                        session.page,
                        effective_action.expected_fields,
                        task_id=effective_task_id,
                        snapshot=fresh_snap,
                        now=now,
                    )
                    if authorization is not None and authorization.max_single_amount_yuan is not None:
                        for comp in reconciliation.comparisons:
                            if comp.kind == "decimal" and comp.actual_value:
                                with suppress(ValueError):
                                    act_amt = parse_decimal_yuan(comp.actual_value)
                                    self.safety_gate.validate_authorization(
                                        authorization,
                                        profile_id=session.profile_id,
                                        actor_role=actor_role,
                                        action_domain="declare",
                                        amount_yuan=act_amt,
                                        now=now,
                                    )

            if effective_node is not None and not getattr(effective_node, "in_viewport", True):
                # 离屏 L3 提交目标截图前仅做只读 scroll_into_view_if_needed() 并刷新坐标快照，绝不触发点击
                try:
                    _, target_el = await self._resolve_element_handle(
                        session.page, effective_node, effective_action.selector_hint
                    )
                    scroll_fn = (
                        getattr(target_el, "scroll_into_view_if_needed", None)
                        if target_el is not None
                        else None
                    )
                    if callable(scroll_fn):
                        await scroll_fn()
                        refreshed_snap = await extract_snapshot_compat(
                            self.axtree_extractor,
                            session.page,
                            include_offscreen=include_offscreen,
                            max_nodes=max_nodes,
                        )
                        roi_snapshot = refreshed_snap
                        matched_offscreen = (
                            refreshed_snap.get_node(effective_action.target_id)
                            if effective_action.target_id is not None
                            else None
                        )
                        if matched_offscreen is not None and (
                            matched_offscreen.css_selector == effective_node.css_selector
                            and matched_offscreen.role == effective_node.role
                            and matched_offscreen.name == effective_node.name
                        ):
                            roi_focus_ids = (matched_offscreen.element_id,)
                            if matched_offscreen.element_id != effective_action.target_id:
                                effective_action = replace(effective_action, target_id=matched_offscreen.element_id)
                            effective_node = matched_offscreen
                        else:
                            for cand in refreshed_snap.nodes:
                                if (effective_node.css_selector and cand.css_selector == effective_node.css_selector) or (
                                    effective_node.testid and cand.testid == effective_node.testid
                                ):
                                    roi_focus_ids = (cand.element_id,)
                                    if cand.element_id != effective_action.target_id:
                                        effective_action = replace(effective_action, target_id=cand.element_id)
                                    effective_node = cand
                                    break
                except Exception:
                    roi_snapshot = roi_snapshot
            if reconciliation is None:
                reconciliation = await self.reconcile_with_task_inputs(
                    session.page,
                    (),
                    task_id=effective_task_id,
                    snapshot=roi_snapshot,
                    now=now,
                )
            roi_frame = await self._capture_roi_frame(session, roi_snapshot, roi_focus_ids)
            challenge = self.approval_authority.issue_challenge(
                task_id=effective_task_id,
                profile_id=session.profile_id,
                initiator_id=actor_id,
                initiator_role=actor_role,
                action=effective_action,
                target_element_id=effective_action.target_id,
                target_label=gate_dec.target_label,
                page_url=roi_snapshot.url,
                dom_hash=roi_snapshot.dom_hash,
                reconciliation_digest=reconciliation.readback_digest,
                now=now,
            )
            l3_pkt = L3ApprovalPacket(
                challenge=challenge,
                gate_decision=gate_dec,
                reconciliation=reconciliation,
                roi_frame=roi_frame,
                pending_action=effective_action,
            )
            return ExecutionResult(
                status="PENDING_HUMAN_APPROVAL",
                action=effective_action.action,
                action_level="L3",
                phase_before=phase_before,
                phase_after=state.phase,
                url_before=url_before,
                url_after=roi_snapshot.url,
                dom_hash_before=dom_hash_before,
                dom_hash_after=roi_snapshot.dom_hash,
                dom_changed=False,
                snapshot_after=roi_snapshot,
                reconciliation=reconciliation,
                l3_packet=l3_pkt,
                error_message=gate_dec.reason,
            )

        # 执行 L1 / L2 动作，并挂载网络请求观测器做点击后补偿监控
        observed_requests: list[tuple[str, str]] = []

        def _on_request(req: Any) -> None:
            with suppress(Exception):
                observed_requests.append((str(req.method), str(req.url)))

        dl_before_count = len(getattr(session, "downloaded_files", ()))
        alerts_before_count = len(session.allowlist_guard.get_alerts())
        on_fn = getattr(session.page, "on", None)
        rm_fn = getattr(session.page, "remove_listener", None)
        if callable(on_fn):
            with suppress(Exception):
                on_fn("request", _on_request)

        adaptive_wait_snap: AXSnapshot | None = None
        try:
            if action.action == "wait_network_idle" and adaptive_wait:
                adaptive_wait_snap = await self._perform_wait_network_idle_adaptive(
                    session,
                    action,
                    snap_before,
                    include_offscreen=include_offscreen,
                    max_nodes=max_nodes,
                    adaptive_max_wait_sec=(
                        adaptive_max_wait_sec if adaptive_max_wait_sec is not None else 30.0
                    ),
                    adaptive_poll_interval_sec=adaptive_poll_interval_sec,
                    consecutive_waits=consecutive_waits,
                    wait_timeout_explicit=wait_timeout_explicit,
                    should_interrupt=should_interrupt,
                )
                inj_result, table_rows = None, ()
            else:
                inj_result, table_rows = await self._perform_playwright_action(
                    session,
                    action,
                    snap_before,
                    actor_role=actor_role,
                    task_id=effective_task_id,
                    now=now,
                )
        except BrowserSessionClosedError:
            raise
        except DomainNotAllowedError as exc:
            return ExecutionResult(
                status="BLOCKED_ALLOWLIST",
                action=action.action,
                action_level=gate_dec.level,
                phase_before=phase_before,
                phase_after=state.phase,
                url_before=url_before,
                url_after=session.current_url,
                dom_hash_before=dom_hash_before,
                dom_hash_after=dom_hash_before,
                dom_changed=False,
                snapshot_after=snap_before,
                error_message=str(exc),
            )
        except Exception as exc:
            if len(session.allowlist_guard.get_alerts()) > alerts_before_count:
                return ExecutionResult(
                    status="BLOCKED_ALLOWLIST",
                    action=action.action,
                    action_level=gate_dec.level,
                    phase_before=phase_before,
                    phase_after=state.phase,
                    url_before=url_before,
                    url_after=session.current_url,
                    dom_hash_before=dom_hash_before,
                    dom_hash_after=dom_hash_before,
                    dom_changed=False,
                    snapshot_after=snap_before,
                    error_message=str(exc),
                )
            snap_err = snap_before
            with suppress(Exception):
                snap_err = await extract_snapshot_compat(
                    self.axtree_extractor,
                    session.page,
                    include_offscreen=include_offscreen,
                    max_nodes=max_nodes,
                    skip_cdp_count=skip_cdp_count,
                )
            return ExecutionResult(
                status="FAILED",
                action=action.action,
                action_level=gate_dec.level,
                phase_before=phase_before,
                phase_after=state.phase,
                url_before=url_before,
                url_after=session.current_url,
                dom_hash_before=dom_hash_before,
                dom_hash_after=snap_err.dom_hash,
                dom_changed=snap_err.dom_hash != dom_hash_before,
                snapshot_after=snap_err,
                error_message=str(exc),
            )
        finally:
            if callable(rm_fn):
                with suppress(Exception):
                    rm_fn("request", _on_request)

        # 更新不可伪造服务端阶段状态机
        if "auth_phase_single_login_exemption" in gate_dec.matched_rules:
            state.auth_submit_used = True
            state.phase = "BUSINESS"
        elif action.action in ("fill", "select_option", "upload_file") and parsed_ph is None:
            state.business_writes_count += 1
            state.phase = "BUSINESS"

        url_after = session.current_url
        self._sync_phase_with_url(state, url_after)

        if url_after and not url_after.startswith("about:"):
            try:
                session.allowlist_guard.assert_allowed(
                    url_after,
                    profile_id=session.profile_id,
                    context="navigation",
                    now=now,
                )
            except DomainNotAllowedError as exc:
                return ExecutionResult(
                    status="BLOCKED_ALLOWLIST",
                    action=action.action,
                    action_level=gate_dec.level,
                    phase_before=phase_before,
                    phase_after=state.phase,
                    url_before=url_before,
                    url_after=url_after,
                    dom_hash_before=dom_hash_before,
                    dom_hash_after=dom_hash_before,
                    dom_changed=url_after != url_before,
                    error_message=str(exc),
                )

        wait_dl_fn = getattr(session, "wait_for_downloads", None)
        is_export_click = action.action == "click" and bool(
            _EXPORT_HINT_RE.search(f"{gate_dec.target_label} {action.selector_hint} {action.reason}")
        )
        if callable(wait_dl_fn):
            if getattr(session, "has_active_downloads", False):
                with suppress(Exception):
                    await wait_dl_fn(timeout_sec=10.0, grace_sec=0.0)
            elif is_export_click:
                with suppress(Exception):
                    await wait_dl_fn(timeout_sec=10.0, grace_sec=1.5)
        captured_downloads = tuple(getattr(session, "downloaded_files", ())[dl_before_count:])

        if (
            action.action == "wait_network_idle"
            and adaptive_wait
            and should_interrupt is not None
            and should_interrupt()
        ):
            snap_after = adaptive_wait_snap or snap_before
        elif action.action == "wait_network_idle" and adaptive_wait and adaptive_wait_snap is not None:
            snap_after = adaptive_wait_snap
        else:
            snap_after = await extract_snapshot_compat(
                self.axtree_extractor,
                session.page,
                include_offscreen=include_offscreen,
                max_nodes=max_nodes,
                skip_cdp_count=skip_cdp_count,
            )
        page_alerts, status_notices, receipt_summary, body_excerpt = await self._collect_feedback(session.page)

        # L1/L2 点击后确定性补偿监控：捕获同名伪装白名单按钮 onclick 偷跑提交
        violation = self.safety_gate.check_post_action_violation(
            task_id=effective_task_id,
            session_id=session.session_id,
            profile_id=session.profile_id,
            action=action,
            target_label=gate_dec.target_label,
            observed_requests=observed_requests,
            url_after=url_after,
            dom_texts_after=(*page_alerts, *status_notices, snap_after.title, body_excerpt),
            receipt_summary=receipt_summary,
            now=now,
        )
        if violation is not None:
            state.locked_violation = violation
            return ExecutionResult(
                status="HIGH_RISK_VIOLATION",
                action=action.action,
                action_level=gate_dec.level,
                phase_before=phase_before,
                phase_after=state.phase,
                url_before=url_before,
                url_after=url_after,
                dom_hash_before=dom_hash_before,
                dom_hash_after=snap_after.dom_hash,
                dom_changed=(snap_after.dom_hash != dom_hash_before or url_after != url_before),
                snapshot_after=snap_after,
                page_alerts=page_alerts,
                status_notices=status_notices,
                receipt_summary=receipt_summary,
                reconciliation=reconciliation,
                blind_injection=inj_result,
                violation_alert=violation,
                error_message=violation.reason,
                downloaded_files=captured_downloads,
            )

        return ExecutionResult(
            status="SUCCESS",
            action=action.action,
            action_level=gate_dec.level,
            phase_before=phase_before,
            phase_after=state.phase,
            url_before=url_before,
            url_after=url_after,
            dom_hash_before=dom_hash_before,
            dom_hash_after=snap_after.dom_hash,
            dom_changed=(snap_after.dom_hash != dom_hash_before or url_after != url_before),
            snapshot_after=snap_after,
            page_alerts=page_alerts,
            status_notices=status_notices,
            extracted_table=table_rows,
            receipt_summary=receipt_summary,
            reconciliation=reconciliation,
            blind_injection=inj_result,
            downloaded_files=captured_downloads,
        )

    async def resume_l3_approved(
        self,
        session: BrowserSession,
        packet: L3ApprovalPacket,
        signature: ApprovalSignature,
        *,
        authorization: AuthorizationSpec | None = None,
        now: datetime | None = None,
        include_offscreen: bool | None = None,
        max_nodes: int | None = None,
    ) -> ExecutionResult:
        """核验放行签章与实时 DOM 完整性后，执行单次靶向 L3 点击。"""
        if not session.is_alive():
            raise BrowserSessionClosedError(f"BrowserSession {session.session_id!r} is closed")

        state = self._get_state(session)
        if state.locked_violation is not None:
            raise SafetyGateBlockedError(
                f"Session {session.session_id!r} locked after HIGH_RISK_VIOLATION"
            )

        url_before = session.current_url
        phase_before = state.phase
        session.allowlist_guard.assert_allowed(
            url_before,
            profile_id=session.profile_id,
            context="navigation",
            now=now,
        )

        snap_now = await extract_snapshot_compat(
            self.axtree_extractor,
            session.page,
            include_offscreen=include_offscreen,
            max_nodes=max_nodes,
        )
        rec_now = await self.reconcile_with_task_inputs(
            session.page,
            packet.pending_action.expected_fields,
            task_id=packet.challenge.task_id,
            snapshot=snap_now,
            now=now,
        )

        verified_sig = self.approval_authority.verify_and_consume(
            packet.challenge,
            signature,
            current_task_id=packet.challenge.task_id,
            current_profile_id=session.profile_id,
            current_action=packet.pending_action,
            current_url=url_before,
            current_dom_hash=snap_now.dom_hash,
            current_reconciliation_digest=rec_now.readback_digest,
            now=now,
        )

        if verified_sig.decision == "REJECT":
            return ExecutionResult(
                status="REJECTED",
                action=packet.pending_action.action,
                action_level="L3",
                phase_before=phase_before,
                phase_after=state.phase,
                url_before=url_before,
                url_after=url_before,
                dom_hash_before=snap_now.dom_hash,
                dom_hash_after=snap_now.dom_hash,
                dom_changed=False,
                snapshot_after=snap_now,
                reconciliation=rec_now,
                error_message=verified_sig.comment or "审批官驳回 L3 高危动作",
            )

        if not rec_now.all_matched:
            raise DecimalReconciliationError(
                f"Cannot execute L3 action with mismatched Decimal reconciliation: {rec_now.mismatched_fields}"
            )

        if authorization is not None:
            self.safety_gate.validate_authorization(
                authorization,
                profile_id=session.profile_id,
                actor_role=packet.challenge.initiator_role,
                action_domain="declare",
                amount_yuan=packet.pending_action.amount_yuan_hint,
                now=now,
            )

        dl_before_l3 = len(getattr(session, "downloaded_files", ()))
        inj_result, table_rows = await self._perform_playwright_action(
            session,
            packet.pending_action,
            snap_now,
            actor_role=packet.challenge.initiator_role,
            task_id=packet.challenge.task_id,
            now=now,
        )
        state.phase = "BUSINESS"
        state.business_writes_count += 1

        wait_dl_l3 = getattr(session, "wait_for_downloads", None)
        is_export_l3 = packet.pending_action.action == "click" and bool(
            _EXPORT_HINT_RE.search(
                f"{packet.gate_decision.target_label} {packet.pending_action.selector_hint} {packet.pending_action.reason}"
            )
        )
        if callable(wait_dl_l3):
            if getattr(session, "has_active_downloads", False):
                with suppress(Exception):
                    await wait_dl_l3(timeout_sec=10.0, grace_sec=0.0)
            elif is_export_l3:
                with suppress(Exception):
                    await wait_dl_l3(timeout_sec=10.0, grace_sec=1.5)
        captured_l3_downloads = tuple(getattr(session, "downloaded_files", ())[dl_before_l3:])

        await self._settle_after_l3_click(
            session,
            url_before=url_before,
            dom_hash_before=snap_now.dom_hash,
            text_digest_before=_compute_page_text_digest(snap_now),
            include_offscreen=include_offscreen,
            max_nodes=max_nodes,
            now=now,
        )

        url_after = session.current_url
        session.allowlist_guard.assert_allowed(
            url_after,
            profile_id=session.profile_id,
            context="navigation",
            now=now,
        )
        snap_after = await extract_snapshot_compat(
            self.axtree_extractor,
            session.page,
            include_offscreen=include_offscreen,
            max_nodes=max_nodes,
        )
        page_alerts, status_notices, receipt_summary, _ = await self._collect_feedback(session.page)

        return ExecutionResult(
            status="SUCCESS",
            action=packet.pending_action.action,
            action_level="L3",
            phase_before=phase_before,
            phase_after=state.phase,
            url_before=url_before,
            url_after=url_after,
            dom_hash_before=snap_now.dom_hash,
            dom_hash_after=snap_after.dom_hash,
            dom_changed=(snap_after.dom_hash != snap_now.dom_hash or url_after != url_before),
            snapshot_after=snap_after,
            page_alerts=page_alerts,
            status_notices=status_notices,
            extracted_table=table_rows,
            receipt_summary=receipt_summary,
            reconciliation=rec_now,
            blind_injection=inj_result,
            downloaded_files=captured_l3_downloads,
        )

    async def resume_after_human_takeover(
        self,
        session: BrowserSession,
        packet: HumanTakeoverPacket,
    ) -> AXSnapshot:
        """授权人工完成滑块/扫码/验证码后交回控制权，按三态法则复核挑战已彻底解除。"""
        if not session.is_alive():
            raise BrowserSessionClosedError(f"BrowserSession {session.session_id!r} is closed")

        session.allowlist_guard.assert_allowed(
            session.current_url,
            profile_id=session.profile_id,
            context="navigation",
        )
        snap = await self.axtree_extractor.extract(session.page)
        still_blocked, _, reason = await self.safety_gate.detect_human_takeover(session.page, snap, None)
        if still_blocked:
            raise HumanTakeoverRequiredError(f"Human takeover challenge still active: {reason}")
        self._sync_phase_with_url(self._get_state(session), session.current_url)
        session.touch()
        return snap
