# -*- coding: utf-8 -*-
"""W05 · 目标网页真实 DOM 反读与 Decimal（0.01 元）零误差对账引擎。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import hashlib
import json
import re
from typing import Any, Sequence

from core.executor_models import (
    FieldComparison,
    FieldExpectation,
    ReconciliationReport,
)
from core.perception_models import AXNode, AXSnapshot

_SH_TZ = timezone(timedelta(hours=8))
_CENT = Decimal("0.01")

_READ_FIELD_JS = r"""
(arg) => {
  function cleanText(raw) {
    return String(raw || '').replace(/\s+/g, ' ').trim();
  }

  function normalizeLabel(raw) {
    return cleanText(raw)
      .replace(/[（(]\s*(?:万元|元|人民币)\s*[）)]/g, '')
      .replace(/[\s*＊:：]+/g, '')
      .toLowerCase()
      .trim();
  }

  const CONTROL_SELECTOR = 'input:not([type="hidden"]), textarea, select, [role="combobox"]';
  const SEMANTIC_ITEM_SELECTOR = '.el-form-item, .ant-form-item, .form-item, .form-group, .field, tr, li';
  const STOP_CONTAINER_TAGS = new Set(['form', 'fieldset', 'table', 'tbody', 'thead', 'tfoot', 'body', 'html']);

  function isControlVisible(el) {
    if (!el || el.nodeType !== 1) return false;
    let cur = el;
    while (cur && cur.nodeType === 1) {
      if (cur.hasAttribute && cur.hasAttribute('hidden')) return false;
      try {
        const st = window.getComputedStyle ? window.getComputedStyle(cur) : null;
        if (st && (st.display === 'none' || st.visibility === 'hidden')) {
          return false;
        }
      } catch (e) {}
      if (cur.style && (cur.style.display === 'none' || cur.style.visibility === 'hidden')) {
        return false;
      }
      cur = cur.parentElement;
    }
    return true;
  }

  function listVisibleControls(root) {
    if (!root || !root.querySelectorAll) return [];
    return Array.from(root.querySelectorAll(CONTROL_SELECTOR)).filter(isControlVisible);
  }

  function findControlNearTitle(el) {
    if (!el) return null;
    const tag0 = (el.tagName || '').toLowerCase();
    if (tag0 === 'label') {
      const forId = el.getAttribute && el.getAttribute('for');
      if (forId) {
        const ctrl = document.getElementById(forId);
        if (ctrl) return isControlVisible(ctrl) ? ctrl : null;
      }
      const innerCtrls = listVisibleControls(el);
      if (innerCtrls.length === 1) return innerCtrls[0];
      if (innerCtrls.length > 1) return null;
    }
    const sem = el.closest ? el.closest(SEMANTIC_ITEM_SELECTOR) : null;
    if (sem) {
      const ctrls = listVisibleControls(sem);
      return ctrls.length === 1 ? ctrls[0] : null;
    }
    let cur = el.parentElement;
    for (let depth = 0; depth < 3 && cur; depth += 1) {
      const ctag = (cur.tagName || '').toLowerCase();
      if (STOP_CONTAINER_TAGS.has(ctag)) break;
      const ctrls = listVisibleControls(cur);
      if (ctrls.length === 1) return ctrls[0];
      if (ctrls.length > 1) return null;
      cur = cur.parentElement;
    }
    return null;
  }

  function extractElementValue(el) {
    if (!el) return { found: false, value: '', blocked_secret: false };
    const tag = (el.tagName || '').toLowerCase();
    const role = cleanText(el.getAttribute && el.getAttribute('role')).toLowerCase();

    if (tag === 'input') {
      const itype = cleanText(el.getAttribute('type') || 'text').toLowerCase();
      if (itype === 'password') {
        return { found: true, value: '', blocked_secret: true };
      }
      return { found: true, value: cleanText(el.value), blocked_secret: false };
    }
    if (tag === 'textarea') {
      return { found: true, value: cleanText(el.value), blocked_secret: false };
    }
    if (tag === 'select') {
      const opt = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
      const val = opt ? cleanText(opt.textContent || opt.value) : cleanText(el.value);
      return { found: true, value: val, blocked_secret: false };
    }
    if (role === 'combobox') {
      const fieldBox = el.closest && el.closest('.field,form,fieldset,div');
      if (fieldBox) {
        const hidden = fieldBox.querySelector('input[type="hidden"]');
        if (hidden && cleanText(hidden.value)) {
          return { found: true, value: cleanText(hidden.value), blocked_secret: false };
        }
      }
      const txt = cleanText(el.innerText || el.textContent).replace(/[▾▼▴▲]/g, '').trim();
      return { found: true, value: txt, blocked_secret: false };
    }
    return { found: true, value: cleanText(el.innerText || el.textContent || el.value), blocked_secret: false };
  }

  // 1) 显式 CSS selector
  if (arg.selector) {
    try {
      const el = document.querySelector(arg.selector);
      if (el) return extractElementValue(el);
    } catch (e) {}
  }

  // 2) data-testid 精确匹配
  if (arg.testid) {
    try {
      const el = document.querySelector(`[data-testid="${CSS.escape(arg.testid)}"]`);
      if (el) return extractElementValue(el);
    } catch (e) {}
  }

  // 3) 按 field_key 匹配 id 或 name
  if (arg.field_key) {
    const byId = document.getElementById(arg.field_key);
    if (byId) return extractElementValue(byId);
    try {
      const byName = document.querySelector(`[name="${CSS.escape(arg.field_key)}"]`);
      if (byName) return extractElementValue(byName);
    } catch (e) {}
  }

  // 4) 按 label 或 aria-label 关联查找
  if (arg.label) {
    const targetLabel = cleanText(arg.label);
    try {
      const ariaEl = document.querySelector(`[aria-label="${CSS.escape(targetLabel)}"]`);
      if (ariaEl) return extractElementValue(ariaEl);
    } catch (e) {}

    const labels = Array.from(document.querySelectorAll('label'));
    for (const lbl of labels) {
      const ltxt = cleanText(lbl.innerText || lbl.textContent);
      if (ltxt === targetLabel || (targetLabel && ltxt.includes(targetLabel))) {
        const forId = lbl.getAttribute('for');
        if (forId) {
          const ctrl = document.getElementById(forId);
          if (ctrl) return extractElementValue(ctrl);
        }
        const parentField = lbl.parentElement;
        if (parentField) {
          const combo = parentField.querySelector('[role="combobox"],input:not([type="hidden"]),select,textarea');
          if (combo) return extractElementValue(combo);
        }
      }
    }

    // 4.1~4.3) 仅在 normTarget 非空时依次尝试规范化兜底匹配
    const normTarget = normalizeLabel(arg.label);
    if (normTarget) {
      // 4.1) <label> 规范化匹配（精确优先，其次长度 >= 2 唯一子串）
      const exactNormLabelCtrls = new Set();
      const subNormLabelCtrls = new Set();
      for (const lbl of labels) {
        if (!isControlVisible(lbl)) continue;
        const lnorm = normalizeLabel(lbl.innerText !== undefined ? lbl.innerText : lbl.textContent);
        if (!lnorm) continue;
        const isExact = lnorm === normTarget;
        const isSub = !isExact && normTarget.length >= 2 && lnorm.length >= 2
          && (lnorm.includes(normTarget) || normTarget.includes(lnorm));
        if (!isExact && !isSub) continue;
        const ctrl = findControlNearTitle(lbl);
        if (!ctrl) continue;
        if (isExact) exactNormLabelCtrls.add(ctrl);
        else subNormLabelCtrls.add(ctrl);
      }
      if (exactNormLabelCtrls.size === 1) {
        return extractElementValue(Array.from(exactNormLabelCtrls)[0]);
      }
      if (exactNormLabelCtrls.size === 0 && subNormLabelCtrls.size === 1) {
        return extractElementValue(Array.from(subNormLabelCtrls)[0]);
      }

      // 4.2) 控件 aria-label / placeholder 精确或规范化唯一匹配（=== 1）
      const allVisibleCtrls = listVisibleControls(document);
      const exactAttrCtrls = new Set();
      const subAttrCtrls = new Set();
      for (const ctrl of allVisibleCtrls) {
        const ariaNorm = normalizeLabel(ctrl.getAttribute && ctrl.getAttribute('aria-label'));
        const phNorm = normalizeLabel(ctrl.getAttribute && ctrl.getAttribute('placeholder'));
        const cands = [ariaNorm, phNorm].filter(Boolean);
        if (cands.length === 0) continue;
        if (cands.some((c) => c === normTarget)) {
          exactAttrCtrls.add(ctrl);
        } else if (
          normTarget.length >= 2
          && cands.some((c) => c.length >= 2 && (c.includes(normTarget) || normTarget.includes(c)))
        ) {
          subAttrCtrls.add(ctrl);
        }
      }
      if (exactAttrCtrls.size === 1) {
        return extractElementValue(Array.from(exactAttrCtrls)[0]);
      }
      if (exactAttrCtrls.size === 0 && subAttrCtrls.size === 1) {
        return extractElementValue(Array.from(subAttrCtrls)[0]);
      }

      // 4.3) 非 <label> 短标题节点（span, div, p, th, dt, label；<=40 字且无嵌套表单控件）
      const TITLE_NODE_SELECTOR = 'span, div, p, th, dt, label';
      const titleNodes = Array.from(document.querySelectorAll(TITLE_NODE_SELECTOR));
      const exactTitleCtrls = new Set();
      const subTitleCtrls = new Set();
      for (const tNode of titleNodes) {
        if (!isControlVisible(tNode)) continue;
        if (tNode.querySelector && tNode.querySelector('input, textarea, select, [role="combobox"]')) {
          continue;
        }
        const rawTxt = cleanText(tNode.innerText !== undefined ? tNode.innerText : tNode.textContent);
        if (!rawTxt || rawTxt.length > 40) continue;
        const tnorm = normalizeLabel(rawTxt);
        if (!tnorm) continue;
        const hasSameInnerTitle = tNode.querySelectorAll
          && Array.from(tNode.querySelectorAll(TITLE_NODE_SELECTOR)).some((child) => {
            if (!isControlVisible(child)) return false;
            const cRaw = cleanText(child.innerText !== undefined ? child.innerText : child.textContent);
            return cRaw && cRaw.length <= 40 && normalizeLabel(cRaw) === tnorm;
          });
        if (hasSameInnerTitle) continue;
        const isExact = tnorm === normTarget;
        const isSub = !isExact && normTarget.length >= 2 && tnorm.length >= 2
          && (tnorm.includes(normTarget) || normTarget.includes(tnorm));
        if (!isExact && !isSub) continue;
        const ctrl = findControlNearTitle(tNode);
        if (!ctrl) continue;
        if (isExact) exactTitleCtrls.add(ctrl);
        else subTitleCtrls.add(ctrl);
      }
      if (exactTitleCtrls.size === 1) {
        return extractElementValue(Array.from(exactTitleCtrls)[0]);
      }
      if (exactTitleCtrls.size === 0 && subTitleCtrls.size === 1) {
        return extractElementValue(Array.from(subTitleCtrls)[0]);
      }
    }
  }

  // 5) 局部帧内中心点命中的可交互控件回退
  if (typeof arg.local_cx === 'number' && typeof arg.local_cy === 'number') {
    const hit = document.elementFromPoint(arg.local_cx, arg.local_cy);
    if (hit) {
      const ctrl = hit.closest('input,textarea,select,[role="combobox"],button,a,[data-testid]') || hit;
      return extractElementValue(ctrl);
    }
  }

  return { found: false, value: '', blocked_secret: false };
}
"""


def parse_decimal_yuan(raw: Any) -> Decimal:
    """将输入或页面读回的金额文本规范化为 ROUND_HALF_UP 0.01 元精度 Decimal（严禁 float）。"""
    if isinstance(raw, float):
        raise ValueError("Float value is strictly forbidden in parse_decimal_yuan; use Decimal or str")
    if isinstance(raw, Decimal):
        if not raw.is_finite():
            raise ValueError(f"Non-finite Decimal value: {raw!r}")
        return raw.quantize(_CENT, rounding=ROUND_HALF_UP)

    text = (
        str(raw if raw is not None else "")
        .strip()
        .replace(",", "")
        .replace("¥", "")
        .replace("￥", "")
        .replace("元", "")
        .strip()
    )
    if not text:
        raise ValueError("Decimal amount text is empty")
    try:
        dec = Decimal(text)
    except InvalidOperation:
        raise ValueError(f"Invalid Decimal amount text: {raw!r}") from None
    if not dec.is_finite():
        raise ValueError(f"Non-finite Decimal amount text: {raw!r}")
    return dec.quantize(_CENT, rounding=ROUND_HALF_UP)


_UNIT_PAREN_RE = re.compile(r"[（(]\s*(?:万元|元|人民币)\s*[）)]")
_LABEL_STRIP_RE = re.compile(r"[\s*＊:：]+")
_SNAPSHOT_MATCH_ROLES = frozenset({"textbox", "spinbutton", "combobox", "searchbox"})


def normalize_field_label(raw: str) -> str:
    """规范化表单标题：折叠空白并移除星号、冒号与常见括号金额单位。"""
    cleaned = " ".join(str(raw or "").split())
    no_unit = _UNIT_PAREN_RE.sub("", cleaned)
    return _LABEL_STRIP_RE.sub("", no_unit).lower().strip()


def _find_unique_snapshot_node(
    snapshot: AXSnapshot,
    expectation: FieldExpectation,
) -> AXNode | None:
    norm_target = normalize_field_label(expectation.label)
    if not norm_target:
        return None
    candidates = [
        n
        for n in snapshot.nodes
        if (n.role or "").strip().lower() in _SNAPSHOT_MATCH_ROLES
    ]
    exact_matches: list[AXNode] = []
    sub_matches: list[AXNode] = []
    for n in candidates:
        texts = [
            t
            for t in (
                normalize_field_label(n.name),
                normalize_field_label(n.placeholder),
            )
            if t
        ]
        if not texts:
            continue
        if any(t == norm_target for t in texts):
            exact_matches.append(n)
        elif len(norm_target) >= 2 and any(
            len(t) >= 2 and (t in norm_target or norm_target in t) for t in texts
        ):
            sub_matches.append(n)
    if len(exact_matches) == 1:
        return exact_matches[0]
    if len(exact_matches) == 0 and len(sub_matches) == 1:
        return sub_matches[0]
    return None


def _normalize_text(raw: str) -> str:
    return " ".join(str(raw or "").split())


async def _resolve_frames_with_offsets(page: Any) -> list[tuple[str, Any, int, int]]:
    out: list[tuple[str, Any, int, int]] = []
    frames = getattr(page, "frames", None)
    if not frames:
        return [("main", page, 0, 0)]

    for idx, frame in enumerate(frames):
        try:
            if frame == page.main_frame:
                out.append(("main", frame, 0, 0))
            else:
                frame_el = await frame.frame_element()
                fbox = await frame_el.bounding_box()
                if not fbox:
                    continue
                fx = int(round(fbox.get("x", 0)))
                fy = int(round(fbox.get("y", 0)))
                raw_name = (getattr(frame, "name", "") or "").strip()
                fid = raw_name if raw_name else f"iframe_{idx}"
                out.append((fid, frame, fx, fy))
        except Exception:
            continue
    return out or [("main", page.main_frame, 0, 0)]


class DecimalReconciler:
    """从目标网页真实 DOM 反向读取回显值并执行逐字段确定性 Decimal 对账。"""

    async def read_field_value(
        self,
        page: Any,
        expectation: FieldExpectation,
        *,
        snapshot: AXSnapshot | None = None,
    ) -> tuple[bool, str, str]:
        """返回 `(found, actual_value, error)`；严禁反读密码框明文。"""
        node: AXNode | None = None
        if snapshot is not None and expectation.element_id is not None:
            node = snapshot.get_node(expectation.element_id)

        frames_info = await _resolve_frames_with_offsets(page)
        if node is not None:
            ordered = sorted(frames_info, key=lambda item: 0 if item[0] == node.frame_id else 1)
        else:
            ordered = frames_info

        has_callable_evaluate = any(callable(getattr(fr, "evaluate", None)) for _, fr, _, _ in ordered)
        for fid, frame, fx, fy in ordered:
            local_cx: int | None = None
            local_cy: int | None = None
            testid = ""
            if node is not None and fid == node.frame_id:
                testid = node.testid
                cx, cy = node.bbox.center
                local_cx = cx - fx
                local_cy = cy - fy

            payload = {
                "selector": expectation.selector,
                "testid": testid,
                "field_key": expectation.field_key,
                "label": expectation.label,
                "local_cx": local_cx,
                "local_cy": local_cy,
            }
            try:
                res = await frame.evaluate(_READ_FIELD_JS, payload)
            except Exception:
                continue

            if not isinstance(res, dict):
                continue
            if res.get("blocked_secret"):
                return False, "", "密码控件禁止明文反读"
            if res.get("found"):
                return True, str(res.get("value") or ""), ""

        # W29.8: 全 frame 未找到且 element_id 为空时，若快照可唯一匹配节点，按其 selector/testid/坐标再次遍历实时 DOM 反读
        if snapshot is not None and expectation.element_id is None:
            snap_node = _find_unique_snapshot_node(snapshot, expectation)
            if snap_node is not None:
                re_frames_info = await _resolve_frames_with_offsets(page)
                re_ordered = sorted(
                    re_frames_info,
                    key=lambda item: 0 if item[0] == snap_node.frame_id else 1,
                )
                for fid, frame, fx, fy in re_ordered:
                    local_cx2: int | None = None
                    local_cy2: int | None = None
                    testid2 = ""
                    if fid == snap_node.frame_id:
                        testid2 = snap_node.testid
                        cx2, cy2 = snap_node.bbox.center
                        local_cx2 = cx2 - fx
                        local_cy2 = cy2 - fy
                    payload2 = {
                        "selector": snap_node.css_selector or expectation.selector,
                        "testid": testid2,
                        "field_key": expectation.field_key,
                        "label": expectation.label,
                        "local_cx": local_cx2,
                        "local_cy": local_cy2,
                    }
                    try:
                        res2 = await frame.evaluate(_READ_FIELD_JS, payload2)
                    except Exception:
                        continue
                    if not isinstance(res2, dict):
                        continue
                    if res2.get("blocked_secret"):
                        return False, "", "密码控件禁止明文反读"
                    if res2.get("found"):
                        return True, str(res2.get("value") or ""), ""

        # 仅当页面对象不支持 evaluate（纯离线单测桩）且快照存在对应节点时，才只读回退节点快照值
        if node is not None and not has_callable_evaluate:
            return True, str(node.value or ""), ""

        return False, "", f"未在目标页面 DOM 中找到字段 {expectation.field_key!r} ({expectation.label!r})"

    async def reconcile(
        self,
        page: Any,
        expectations: Sequence[FieldExpectation],
        *,
        snapshot: AXSnapshot | None = None,
        now: datetime | None = None,
    ) -> ReconciliationReport:
        """执行逐字段 DOM 回读与 Decimal 0.01 元对账，生成绑定摘要的 ReconciliationReport。"""
        ts = (now.astimezone(_SH_TZ) if now and now.tzinfo else (now.replace(tzinfo=_SH_TZ) if now else datetime.now(_SH_TZ)))
        checked_at_iso = ts.isoformat()

        comparisons: list[FieldComparison] = []
        mismatched: list[str] = []
        total_abs_diff = Decimal("0.00")

        for exp in expectations:
            found, actual_raw, read_err = await self.read_field_value(page, exp, snapshot=snapshot)
            if not found:
                mismatched.append(exp.field_key)
                comparisons.append(
                    FieldComparison(
                        field_key=exp.field_key,
                        label=exp.label,
                        kind=exp.kind,
                        expected_value=exp.expected_value,
                        actual_value="",
                        matched=False,
                        diff_yuan=None,
                        error=read_err or "DOM 字段未找到",
                    )
                )
                continue

            if exp.kind == "decimal":
                try:
                    exp_dec = parse_decimal_yuan(exp.expected_value)
                except ValueError as exc:
                    mismatched.append(exp.field_key)
                    comparisons.append(
                        FieldComparison(
                            field_key=exp.field_key,
                            label=exp.label,
                            kind="decimal",
                            expected_value=exp.expected_value,
                            actual_value=actual_raw,
                            matched=False,
                            diff_yuan=None,
                            error=f"期望金额非法: {exc}",
                        )
                    )
                    continue

                try:
                    act_dec = parse_decimal_yuan(actual_raw)
                except ValueError as exc:
                    mismatched.append(exp.field_key)
                    comparisons.append(
                        FieldComparison(
                            field_key=exp.field_key,
                            label=exp.label,
                            kind="decimal",
                            expected_value=f"{exp_dec:.2f}",
                            actual_value=actual_raw,
                            matched=False,
                            diff_yuan=None,
                            error=f"DOM 反读金额非法: {exc}",
                        )
                    )
                    continue

                diff = (act_dec - exp_dec).quantize(_CENT, rounding=ROUND_HALF_UP)
                matched = diff == Decimal("0.00")
                if not matched:
                    mismatched.append(exp.field_key)
                    total_abs_diff = (total_abs_diff + abs(diff)).quantize(_CENT, rounding=ROUND_HALF_UP)
                comparisons.append(
                    FieldComparison(
                        field_key=exp.field_key,
                        label=exp.label,
                        kind="decimal",
                        expected_value=f"{exp_dec:.2f}",
                        actual_value=f"{act_dec:.2f}",
                        matched=matched,
                        diff_yuan=diff,
                        error="" if matched else f"金额差额 {diff:+.2f} 元",
                    )
                )
            elif exp.kind == "int":
                try:
                    exp_int = int(str(exp.expected_value).strip())
                    act_int = int(str(actual_raw).strip())
                    matched = exp_int == act_int
                    err = "" if matched else f"整数不一致: 期望 {exp_int}, 实际 {act_int}"
                    norm_exp = str(exp_int)
                    norm_act = str(act_int)
                except ValueError:
                    matched = False
                    err = f"整数解析失败: 期望={exp.expected_value!r}, 实际={actual_raw!r}"
                    norm_exp = str(exp.expected_value).strip()
                    norm_act = str(actual_raw).strip()
                if not matched:
                    mismatched.append(exp.field_key)
                comparisons.append(
                    FieldComparison(
                        field_key=exp.field_key,
                        label=exp.label,
                        kind="int",
                        expected_value=norm_exp,
                        actual_value=norm_act,
                        matched=matched,
                        diff_yuan=None,
                        error=err,
                    )
                )
            else:
                norm_exp = _normalize_text(exp.expected_value)
                norm_act = _normalize_text(actual_raw)
                matched = norm_exp == norm_act
                if not matched:
                    mismatched.append(exp.field_key)
                comparisons.append(
                    FieldComparison(
                        field_key=exp.field_key,
                        label=exp.label,
                        kind="text",
                        expected_value=norm_exp,
                        actual_value=norm_act,
                        matched=matched,
                        diff_yuan=None,
                        error="" if matched else f"文本不一致: 期望={norm_exp!r}, 实际={norm_act!r}",
                    )
                )

        all_matched = len(mismatched) == 0
        digest_payload = [
            {
                "field_key": c.field_key,
                "kind": c.kind,
                "expected": c.expected_value,
                "actual": c.actual_value,
                "matched": c.matched,
                "diff_yuan": f"{c.diff_yuan:.2f}" if c.diff_yuan is not None else None,
            }
            for c in comparisons
        ]
        canonical = json.dumps(digest_payload, sort_keys=True, ensure_ascii=False)
        readback_digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

        return ReconciliationReport(
            checked_at_iso=checked_at_iso,
            all_matched=all_matched,
            comparisons=tuple(comparisons),
            mismatched_fields=tuple(mismatched),
            total_diff_yuan=total_abs_diff,
            readback_digest=readback_digest,
        )
