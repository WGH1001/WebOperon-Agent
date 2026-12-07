# -*- coding: utf-8 -*-
"""W04 · 基于 Chromium CDP Accessibility Tree 的全框架无障碍压缩抽取与 4 类 VLM 触发门控。"""
from __future__ import annotations

from contextlib import suppress
import hashlib
import inspect
import json
from typing import Any, Sequence
from urllib.parse import urlsplit

from core.perception_models import (
    AXNode,
    AXSnapshot,
    BoundingBox,
    VLMTriggerDecision,
    VLMTriggerReason,
)

_CAPTCHA_KEYWORDS = (
    "滑块",
    "验证码",
    "人机验证",
    "人机校验",
    "扫码",
    "人脸核验",
    "captcha",
    "slider",
    "verify",
    "qrcode",
)

_FRAME_EXTRACT_JS = r"""
() => {
  const INTERACTIVE_SELECTOR = [
    'button',
    'a[href]',
    'input:not([type="hidden"])',
    'select',
    'textarea',
    'summary',
    'canvas',
    '[data-action-level]',
    '[role="button"]',
    '[role="link"]',
    '[role="textbox"]',
    '[role="searchbox"]',
    '[role="combobox"]',
    '[role="listbox"]',
    '[role="option"]',
    '[role="checkbox"]',
    '[role="radio"]',
    '[role="switch"]',
    '[role="slider"]',
    '[role="tab"]',
    '[role="menuitem"]'
  ].join(',');

  function isVisible(el) {
    const style = window.getComputedStyle(el);
    if (!style) return false;
    if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity || '1') === 0) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    if (!rect || rect.width < 6 || rect.height < 6) return false;
    return true;
  }

  function cleanText(raw) {
    return String(raw || '').replace(/\s+/g, ' ').trim();
  }

  function getLabelByIdRefs(el) {
    const ids = cleanText(el.getAttribute('aria-labelledby'));
    if (!ids) return '';
    return ids.split(/\s+/).map((id) => {
      const target = document.getElementById(id);
      return target ? cleanText(target.innerText || target.textContent) : '';
    }).filter(Boolean).join(' ');
  }

  function getAssociatedLabel(el) {
    if (el.labels && el.labels.length > 0) {
      const t = Array.from(el.labels).map((l) => cleanText(l.innerText || l.textContent)).filter(Boolean).join(' ');
      if (t) return t;
    }
    const id = el.getAttribute('id');
    if (id) {
      try {
        const lbl = document.querySelector(`label[for="${CSS.escape(id)}"]`);
        if (lbl) {
          const t = cleanText(lbl.innerText || lbl.textContent);
          if (t) return t;
        }
      } catch (e) {}
    }
    const parentLabel = el.closest('label');
    if (parentLabel) {
      return cleanText(parentLabel.innerText || parentLabel.textContent);
    }
    return '';
  }

  function inferRole(el) {
    const explicit = cleanText(el.getAttribute('role')).toLowerCase();
    if (explicit) return explicit;
    const tag = el.tagName.toLowerCase();
    if (tag === 'button') return 'button';
    if (tag === 'a') return 'link';
    if (tag === 'select') return 'combobox';
    if (tag === 'textarea') return 'textbox';
    if (tag === 'canvas') return 'canvas';
    if (tag === 'summary') return 'button';
    if (tag === 'input') {
      const itype = cleanText(el.getAttribute('type') || 'text').toLowerCase();
      if (itype === 'range') return 'slider';
      if (itype === 'checkbox') return 'checkbox';
      if (itype === 'radio') return 'radio';
      if (itype === 'submit' || itype === 'button' || itype === 'reset') return 'button';
      if (itype === 'file') return 'upload';
      if (itype === 'search') return 'searchbox';
      return 'textbox';
    }
    return tag;
  }

  function inferName(el, role) {
    const aria = cleanText(el.getAttribute('aria-label'));
    if (aria) return aria;
    const byId = getLabelByIdRefs(el);
    if (byId) return byId;
    const assoc = getAssociatedLabel(el);
    if (assoc) return assoc;
    const altOrTitle = cleanText(el.getAttribute('alt') || el.getAttribute('title'));
    if (altOrTitle) return altOrTitle;

    const tag = el.tagName.toLowerCase();
    if (['button', 'a', 'summary'].includes(tag) || ['button', 'link', 'combobox', 'option', 'tab', 'menuitem', 'switch'].includes(role)) {
      const txt = cleanText(el.innerText || el.textContent);
      if (txt) return txt.slice(0, 120);
    }
    if (tag === 'input') {
      const itype = cleanText(el.getAttribute('type') || 'text').toLowerCase();
      if (['submit', 'button', 'reset'].includes(itype)) {
        const val = cleanText(el.value);
        if (val) return val;
      }
      const ph = cleanText(el.getAttribute('placeholder'));
      if (ph) return ph;
    }
    if (tag === 'textarea') {
      const ph = cleanText(el.getAttribute('placeholder'));
      if (ph) return ph;
    }
    return '';
  }

  function findParentBBox(el, elRect) {
    const vw = window.innerWidth || document.documentElement.clientWidth || 1280;
    const vh = window.innerHeight || document.documentElement.clientHeight || 800;
    const viewportArea = Math.max(1, vw * vh);
    let cur = el.parentElement;
    let fallback = null;
    while (cur && cur !== document.body && cur !== document.documentElement) {
      const r = cur.getBoundingClientRect();
      const area = r.width * r.height;
      const matchesSemanticParent = cur.matches('form,fieldset,[role="dialog"],[role="listbox"],.field,.card,.toolbar,.modal,.panel,tr,table');
      if (area >= (elRect.width * elRect.height) * 1.15 && area <= viewportArea * 0.65) {
        const box = {
          x: Math.round(r.left),
          y: Math.round(r.top),
          width: Math.round(r.width),
          height: Math.round(r.height)
        };
        if (matchesSemanticParent) return box;
        if (!fallback) fallback = box;
      }
      cur = cur.parentElement;
    }
    return fallback;
  }

  const vw = window.innerWidth || document.documentElement.clientWidth || 1280;
  const vh = window.innerHeight || document.documentElement.clientHeight || 800;
  const viewportArea = Math.max(1, vw * vh);
  const CONTAINER_ROLES = new Set(['listbox', 'menu', 'menubar', 'tablist', 'toolbar', 'tree', 'grid', 'table']);
  const SKIP_HEURISTIC_TAGS = new Set([
    'html', 'body', 'head', 'script', 'style', 'meta', 'link', 'noscript',
    'svg', 'path', 'g', 'rect', 'circle', 'polygon', 'polyline', 'line', 'br', 'hr'
  ]);

  function isFixedPosition(el) {
    let cur = el;
    while (cur && cur.nodeType === 1 && cur !== document.documentElement) {
      try {
        const st = window.getComputedStyle(cur);
        if (st && st.position === 'fixed') return true;
      } catch (e) {}
      cur = cur.parentElement;
    }
    return false;
  }

  function buildCssSelector(el) {
    if (!el || el.nodeType !== 1) return '';
    try {
      const id = el.getAttribute('id');
      if (id && document.querySelectorAll(`#${CSS.escape(id)}`).length === 1) {
        return `#${CSS.escape(id)}`;
      }
      const tid = el.getAttribute('data-testid');
      if (tid && document.querySelectorAll(`[data-testid="${CSS.escape(tid)}"]`).length === 1) {
        return `[data-testid="${CSS.escape(tid)}"]`;
      }
      const tag0 = (el.tagName || '').toLowerCase();
      if (tag0 === 'input' && (el.getAttribute('type') || '').toLowerCase() === 'file') {
        const nm = el.getAttribute('name');
        if (nm) {
          const sel = `input[type="file"][name="${CSS.escape(nm)}"]`;
          if (document.querySelectorAll(sel).length === 1) return sel;
        }
      }
      const nmAttr = el.getAttribute('name');
      if (nmAttr) {
        const selNm = `${tag0}[name="${CSS.escape(nmAttr)}"]`;
        if (document.querySelectorAll(selNm).length === 1) return selNm;
        if (el.hasAttribute('value') || tag0 === 'input') {
          const valAttr = el.getAttribute('value') || '';
          const selNmVal = `${tag0}[name="${CSS.escape(nmAttr)}"][value="${CSS.escape(valAttr)}"]`;
          if (document.querySelectorAll(selNmVal).length === 1) return selNmVal;
        }
      }
      const ariaAttr = cleanText(el.getAttribute('aria-label'));
      if (ariaAttr && ariaAttr.length <= 80) {
        const selAria = `${tag0}[aria-label="${CSS.escape(ariaAttr)}"]`;
        if (document.querySelectorAll(selAria).length === 1) return selAria;
      }
      const segs = [];
      let cur = el;
      let depth = 0;
      while (cur && cur.nodeType === 1 && cur !== document.documentElement && depth < 14) {
        const cid = cur.getAttribute('id');
        if (cid && document.querySelectorAll(`#${CSS.escape(cid)}`).length === 1) {
          segs.unshift(`#${CSS.escape(cid)}`);
          break;
        }
        const t = cur.tagName.toLowerCase();
        let nth = 1;
        let sib = cur.previousElementSibling;
        while (sib) {
          if (sib.tagName === cur.tagName) nth += 1;
          sib = sib.previousElementSibling;
        }
        segs.unshift(`${t}:nth-of-type(${nth})`);
        cur = cur.parentElement;
        depth += 1;
      }
      const full = segs.join(' > ');
      if (full && document.querySelector(full) === el) return full;
    } catch (e) {}
    return '';
  }

  function findGroupLabel(el, selfName) {
    if (!el || !el.closest) return '';
    try {
      let scope = el.closest(
        'fieldset, [role="group"], [role="radiogroup"], .field, .topic, .question, .el-form-item, .ant-form-item, tr'
      );
      if (!scope) {
        let cur = el.parentElement;
        let steps = 0;
        while (cur && cur !== document.body && cur !== document.documentElement && steps < 4) {
          const cls = typeof cur.className === 'string' ? cur.className : '';
          if (/(question|topic|field|form-item)/i.test(cls)) {
            const r = cur.getBoundingClientRect();
            if (r && r.height < 1200) {
              scope = cur;
              break;
            }
          }
          cur = cur.parentElement;
          steps += 1;
        }
      }
      if (!scope) return '';
      const sAria = cleanText(scope.getAttribute('aria-label'));
      if (sAria && sAria !== selfName) return sAria.slice(0, 48);
      const sAriaBy = getLabelByIdRefs(scope);
      if (sAriaBy && sAriaBy !== selfName) return sAriaBy.slice(0, 48);

      const titleEl = scope.querySelector(
        'legend, .el-form-item__label, .ant-form-item-label, .field-label, .question-title, .topic-title, .q-title, .title, h1, h2, h3, h4, h5, h6, [class*="title"], [class*="stem"]'
      );
      if (titleEl && !titleEl.contains(el)) {
        const t = cleanText(titleEl.innerText || titleEl.textContent);
        if (t && t !== selfName) return t.slice(0, 48);
      }
      if (scope.tagName && scope.tagName.toLowerCase() === 'tr') {
        const th = scope.querySelector('th, td');
        if (th && !th.contains(el)) {
          const t = cleanText(th.innerText || th.textContent);
          if (t && t !== selfName) return t.slice(0, 48);
        }
      }
      for (const child of Array.from(scope.children || [])) {
        if (child.contains(el)) continue;
        if (child.matches && child.matches(INTERACTIVE_SELECTOR)) continue;
        if (child.querySelector && child.querySelector(INTERACTIVE_SELECTOR)) continue;
        const t = cleanText(child.innerText || child.textContent);
        if (t && t !== selfName && t.length <= 80) return t.slice(0, 48);
      }
    } catch (e) {}
    return '';
  }

  function hasVisibleInteractiveDescendant(el) {
    const desc = el.querySelectorAll(INTERACTIVE_SELECTOR);
    for (const d of desc) {
      if (d !== el && isVisible(d)) return true;
    }
    return false;
  }

  const seen = new Set();
  const capturedRoleByEl = new Map();
  const nodes = [];

  function pushNode(el, role, opts) {
    const o = opts || {};
    const rect = o.rect || el.getBoundingClientRect();
    const tag = el.tagName.toLowerCase();
    const name = o.name !== undefined ? o.name : inferName(el, role);
    const placeholder = cleanText(el.getAttribute('placeholder'));
    let value = '';
    if (tag === 'input') {
      const itype = cleanText(el.getAttribute('type') || 'text').toLowerCase();
      if (itype === 'password') {
        value = el.value ? '***' : '';
      } else if (itype !== 'file') {
        value = cleanText(el.value);
      }
    } else if (tag === 'textarea') {
      value = cleanText(el.value);
    } else if (tag === 'select') {
      const opt = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
      value = opt ? cleanText(opt.textContent) : '';
    } else if (role === 'combobox') {
      const innerTxt = cleanText(el.innerText || el.textContent).replace(/[▾▼]/g, '').trim();
      if (innerTxt && innerTxt !== name) value = innerTxt;
    }

    const disabled = Boolean(el.disabled) || cleanText(el.getAttribute('aria-disabled')).toLowerCase() === 'true';
    const required = Boolean(el.required) || cleanText(el.getAttribute('aria-required')).toLowerCase() === 'true';
    const expAttr = el.getAttribute('aria-expanded');
    const expanded = expAttr === 'true' ? true : (expAttr === 'false' ? false : null);
    const selAttr = el.getAttribute('aria-selected');
    const selected = selAttr === 'true' ? true : (selAttr === 'false' ? false : null);
    let checked = null;
    if (tag === 'input') {
      const itype = cleanText(el.getAttribute('type') || 'text').toLowerCase();
      if (itype === 'radio' || itype === 'checkbox') {
        checked = Boolean(el.checked);
      }
    }
    if (checked === null) {
      const chkAttr = el.getAttribute('aria-checked');
      if (chkAttr === 'true') checked = true;
      else if (chkAttr === 'false') checked = false;
    }
    const actionLevelHint = cleanText(el.getAttribute('data-action-level'));
    const testid = o.testid !== undefined ? o.testid : cleanText(el.getAttribute('data-testid'));
    const cssSelector = o.cssSelector !== undefined ? o.cssSelector : buildCssSelector(el);

    const isGraphicOrCanvas = (tag === 'canvas') || Boolean(el.querySelector('svg,img')) || ['button', 'link', 'upload'].includes(role);
    const isSemanticVacuum = o.isSemanticVacuum !== undefined
      ? o.isSemanticVacuum
      : ((!name && !placeholder && isGraphicOrCanvas) || tag === 'canvas');

    let nearbyText = '';
    if (el.parentElement) {
      nearbyText = cleanText(el.parentElement.innerText || el.parentElement.textContent).slice(0, 120);
    }

    nodes.push({
      role,
      name,
      tag_name: tag,
      value: value.slice(0, 120),
      placeholder: placeholder.slice(0, 120),
      required,
      disabled,
      expanded,
      selected,
      checked,
      action_level_hint: actionLevelHint,
      testid,
      css_selector: cssSelector,
      bbox: {
        x: Math.round(rect.left),
        y: Math.round(rect.top),
        width: Math.round(rect.width),
        height: Math.round(rect.height)
      },
      parent_bbox: findParentBBox(el, rect),
      is_semantic_vacuum: isSemanticVacuum,
      is_fixed: isFixedPosition(el),
      group_label: findGroupLabel(el, name),
      nearby_text: nearbyText
    });
  }

  // Pass 1: 标准可交互 DOM / ARIA 控件
  const rawEls = Array.from(document.querySelectorAll(INTERACTIVE_SELECTOR));
  for (const el of rawEls) {
    if (seen.has(el)) continue;
    if (!isVisible(el)) continue;
    seen.add(el);
    const role = inferRole(el);
    capturedRoleByEl.set(el, role);
    pushNode(el, role);
  }

  // Pass 2: 隐藏/零尺寸 <input type="file"> 通用发现（Element Plus / Ant Design / 自定义上传区）
  const fileInputs = Array.from(document.querySelectorAll('input[type="file"]'));
  for (const fi of fileInputs) {
    if (seen.has(fi)) continue;
    seen.add(fi);
    let triggerEl = null;
    let assocLabel = null;
    const fiId = fi.getAttribute('id');
    if (fiId) {
      try {
        const lbl = document.querySelector(`label[for="${CSS.escape(fiId)}"]`);
        if (lbl && isVisible(lbl)) {
          assocLabel = lbl;
          triggerEl = lbl;
        }
      } catch (e) {}
    }
    if (!triggerEl) {
      const pref = fi.closest('.el-upload, .ant-upload, label, [class*="upload"]');
      if (pref && isVisible(pref)) {
        const pr = pref.getBoundingClientRect();
        if (pr.width * pr.height <= viewportArea * 0.55) triggerEl = pref;
      }
    }
    if (!triggerEl) {
      let anc = fi.parentElement;
      let steps = 0;
      while (anc && anc !== document.body && anc !== document.documentElement && steps < 4) {
        if (isVisible(anc)) {
          const ar = anc.getBoundingClientRect();
          if (ar.width >= 12 && ar.height >= 12 && ar.width * ar.height <= viewportArea * 0.55) {
            triggerEl = anc;
            break;
          }
        }
        anc = anc.parentElement;
        steps += 1;
      }
    }
    if (!triggerEl) continue;
    const tRect = triggerEl.getBoundingClientRect();
    const labelTxt = assocLabel ? cleanText(assocLabel.innerText || assocLabel.textContent) : '';
    const fiAria = cleanText(fi.getAttribute('aria-label') || fi.getAttribute('title'));
    const trigTxt = cleanText(triggerEl.innerText || triggerEl.textContent);
    const upName = (fiAria || labelTxt || trigTxt).slice(0, 120);
    const upTestid = cleanText(fi.getAttribute('data-testid') || triggerEl.getAttribute('data-testid'));
    if (!seen.has(triggerEl)) {
      seen.add(triggerEl);
      capturedRoleByEl.set(triggerEl, 'upload');
    }
    pushNode(fi, 'upload', {
      rect: tRect,
      name: upName,
      testid: upTestid,
      cssSelector: buildCssSelector(fi),
      isSemanticVacuum: !upName,
    });
  }

  // Pass 3: 通用非 ARIA 可点击 / 可聚焦 / 可编辑元素（Vue @click / React onClick / cursor:pointer）
  let heuristicCount = 0;
  const allEls = Array.from(document.querySelectorAll('*'));
  for (const el of allEls) {
    if (heuristicCount >= 80) break;
    if (seen.has(el)) continue;
    const tag = (el.tagName || '').toLowerCase();
    if (SKIP_HEURISTIC_TAGS.has(tag)) continue;
    if (!isVisible(el)) continue;

    let ancInLeafSeen = false;
    let curAnc = el.parentElement;
    while (curAnc && curAnc !== document.body && curAnc !== document.documentElement) {
      if (seen.has(curAnc)) {
        const ancRole = capturedRoleByEl.get(curAnc) || '';
        if (!CONTAINER_ROLES.has(ancRole)) {
          ancInLeafSeen = true;
          break;
        }
      }
      curAnc = curAnc.parentElement;
    }
    if (ancInLeafSeen) continue;

    const rect = el.getBoundingClientRect();
    if (rect.width < 12 || rect.height < 12) continue;
    if (rect.width * rect.height > viewportArea * 0.65) continue;

    const hasOnclick = el.hasAttribute('onclick');
    const tabAttr = el.getAttribute('tabindex');
    const hasTabindex = tabAttr !== null && tabAttr.trim() !== '' && tabAttr.trim() !== '-1';
    const isEditable = cleanText(el.getAttribute('contenteditable')).toLowerCase() === 'true';
    const st = window.getComputedStyle(el);
    const hasPointer = Boolean(st && st.cursor === 'pointer');
    if (!hasOnclick && !hasTabindex && !isEditable && !hasPointer) continue;

    if (hasVisibleInteractiveDescendant(el)) continue;

    if (tag === 'label') {
      let boundVisibleCtrl = false;
      if (el.control && seen.has(el.control)) boundVisibleCtrl = true;
      const fId = el.getAttribute('for');
      if (!boundVisibleCtrl && fId) {
        try {
          const targetCtrl = document.getElementById(fId);
          if (targetCtrl && seen.has(targetCtrl)) boundVisibleCtrl = true;
        } catch (e) {}
      }
      if (boundVisibleCtrl) continue;
    }

    if (hasPointer && !hasOnclick && !hasTabindex && !isEditable) {
      const p = el.parentElement;
      if (p && p !== document.body && p !== document.documentElement) {
        const pst = window.getComputedStyle(p);
        const pr = p.getBoundingClientRect();
        if (pst && pst.cursor === 'pointer' && pr.width * pr.height <= viewportArea * 0.65 && !hasVisibleInteractiveDescendant(p)) {
          continue;
        }
      }
    }

    const lbl = cleanText(el.getAttribute('aria-label') || el.getAttribute('title') || el.getAttribute('alt'));
    const txt = cleanText(el.innerText || el.textContent);
    if (!lbl && !txt && !el.querySelector('img,svg')) continue;
    if (!isEditable && !hasOnclick && !hasTabindex && txt.length > 160) continue;

    const hRole = isEditable ? 'textbox' : 'button';
    const hName = (lbl || txt).slice(0, 120);
    seen.add(el);
    capturedRoleByEl.set(el, hRole);
    heuristicCount += 1;
    pushNode(el, hRole, {
      rect,
      name: hName,
      isSemanticVacuum: !hName,
    });
  }

  return {
    title: cleanText(document.title),
    viewport_width: vw,
    viewport_height: vh,
    page_text_excerpt: cleanText(document.body ? (document.body.innerText || '') : '').slice(0, 3000),
    scroll_y: Math.round(window.scrollY || window.pageYOffset || 0),
    scroll_height: Math.round(document.documentElement ? document.documentElement.scrollHeight : 0),
    nodes
  };
}
"""


class ChromiumCDPRequiredError(RuntimeError):
    """CDP 无障碍树提取仅支持 Chromium 内核；当页面对象不支持 new_cdp_session 时触发。"""


def _looks_like_captcha(item: dict[str, Any]) -> bool:
    role = str(item.get("role", "")).lower()
    joined = " ".join(
        [
            str(item.get("name", "")),
            str(item.get("testid", "")),
            str(item.get("placeholder", "")),
            str(item.get("nearby_text", "")),
        ]
    ).lower()
    if role == "slider" and any(k in joined for k in ("滑块", "验证", "captcha", "slider")):
        return True
    if any(k in joined for k in _CAPTCHA_KEYWORDS) and (
        role in {"slider", "canvas", "textbox", "button", "img"} or "captcha" in joined
    ):
        return True
    return False


async def extract_snapshot_compat(
    extractor: Any,
    page: Any,
    *,
    include_offscreen: bool | None = None,
    max_nodes: int | None = None,
    skip_cdp_count: bool = False,
) -> AXSnapshot:
    """兼容调用 AXTreeExtractor 与单参测试桩（仅按目标签名透传支持的可选参数）。"""
    extract_fn = extractor.extract
    kwargs: dict[str, Any] = {}
    try:
        sig = inspect.signature(extract_fn)
        params = sig.parameters
        accepts_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if include_offscreen is not None and (accepts_varkw or "include_offscreen" in params):
            kwargs["include_offscreen"] = include_offscreen
        if max_nodes is not None and (accepts_varkw or "max_nodes" in params):
            kwargs["max_nodes"] = max_nodes
        if skip_cdp_count and (accepts_varkw or "skip_cdp_count" in params):
            kwargs["skip_cdp_count"] = True
    except (TypeError, ValueError):
        pass
    return await extract_fn(page, **kwargs)


class AXTreeExtractor:
    """结合 Chromium CDP Accessibility Tree 与全框架可见布局的紧凑语义抽取器（仅支持 Chromium）。"""

    def __init__(
        self,
        *,
        include_offscreen: bool = False,
        max_nodes: int = 260,
    ) -> None:
        self.include_offscreen = bool(include_offscreen)
        self.max_nodes = max(20, min(500, int(max_nodes)))

    async def extract(
        self,
        page: Any,
        *,
        include_offscreen: bool | None = None,
        max_nodes: int | None = None,
        skip_cdp_count: bool = False,
    ) -> AXSnapshot:
        """抽取主文档与同源/跨域 iframe 的统一编号无障碍快照；零 DOM 写入污染。"""
        eff_offscreen = self.include_offscreen if include_offscreen is None else bool(include_offscreen)
        eff_max_nodes = self.max_nodes if max_nodes is None else max(20, min(500, int(max_nodes)))

        cdp = None
        cdp_node_count = 0
        if not skip_cdp_count:
            try:
                cdp = await page.context.new_cdp_session(page)
            except Exception as exc:
                raise ChromiumCDPRequiredError(
                    f"AXTreeExtractor requires a Chromium page with CDP session support: {exc}"
                ) from exc

            try:
                with suppress(Exception):
                    await cdp.send("Accessibility.enable")
                ax_resp = await cdp.send("Accessibility.getFullAXTree")
                cdp_node_count = len(ax_resp.get("nodes") or ())
            finally:
                with suppress(Exception):
                    await cdp.detach()

        main_data = await page.main_frame.evaluate(_FRAME_EXTRACT_JS)
        vp = getattr(page, "viewport_size", None) or {}
        vw = int(vp.get("width") or main_data.get("viewport_width") or 1280)
        vh = int(vp.get("height") or main_data.get("viewport_height") or 800)
        main_scroll_y = int(main_data.get("scroll_y") or 0)

        collected_raw: list[tuple[int, str, dict[str, Any]]] = []
        frame_count = 0

        for f_idx, frame in enumerate(page.frames):
            try:
                if frame == page.main_frame:
                    frame_id = "main"
                    fx, fy = 0, 0
                    data = main_data
                else:
                    frame_el = await frame.frame_element()
                    fbox = await frame_el.bounding_box()
                    if not fbox or fbox.get("width", 0) < 6 or fbox.get("height", 0) < 6:
                        continue
                    fx = int(round(fbox["x"]))
                    fy = int(round(fbox["y"]))
                    raw_name = (frame.name or "").strip()
                    frame_id = raw_name if raw_name else f"iframe_{f_idx}"
                    data = await frame.evaluate(_FRAME_EXTRACT_JS)
                frame_count += 1
            except Exception:
                continue

            for item in data.get("nodes") or ():
                raw_box = item["bbox"]
                shifted = BoundingBox(
                    x=int(raw_box["x"]) + fx,
                    y=int(raw_box["y"]) + fy,
                    width=int(raw_box["width"]),
                    height=int(raw_box["height"]),
                )
                in_viewport = not (
                    shifted.right <= 0 or shifted.bottom <= 0 or shifted.x >= vw or shifted.y >= vh
                )
                if in_viewport:
                    out_bbox = shifted.clamp(vw, vh)
                else:
                    if not eff_offscreen:
                        continue
                    # 仅保留横向位于主视口宽度内、纵距受控且具备唯一选择器的视口外交互控件
                    if shifted.right <= 0 or shifted.x >= vw:
                        continue
                    if abs(shifted.y) > 15000:
                        continue
                    if not (str(item.get("css_selector") or "").strip() or str(item.get("testid") or "").strip()):
                        continue
                    out_bbox = shifted

                p_raw = item.get("parent_bbox")
                parent_box: BoundingBox | None = None
                if isinstance(p_raw, dict):
                    raw_parent = BoundingBox(
                        x=int(p_raw["x"]) + fx,
                        y=int(p_raw["y"]) + fy,
                        width=int(p_raw["width"]),
                        height=int(p_raw["height"]),
                    )
                    parent_box = raw_parent.clamp(vw, vh) if in_viewport else raw_parent

                is_fixed = bool(item.get("is_fixed", False))
                sort_y = shifted.y if (not eff_offscreen or is_fixed) else (shifted.y + main_scroll_y)

                enriched = dict(item)
                enriched["_clamped_bbox"] = out_bbox
                enriched["_parent_bbox"] = parent_box
                enriched["_in_viewport"] = in_viewport
                enriched["_sort_y"] = sort_y
                collected_raw.append((f_idx, frame_id, enriched))

        collected_raw.sort(
            key=lambda entry: (
                entry[0],
                entry[2]["_sort_y"] // 8,
                entry[2]["_clamped_bbox"].x,
            )
        )

        if eff_offscreen and len(collected_raw) > eff_max_nodes:
            in_vp_count = sum(1 for entry in collected_raw if entry[2]["_in_viewport"])
            offscreen_quota = max(0, eff_max_nodes - in_vp_count)
            trimmed: list[tuple[int, str, dict[str, Any]]] = []
            off_kept = 0
            for entry in collected_raw:
                if entry[2]["_in_viewport"]:
                    trimmed.append(entry)
                elif off_kept < offscreen_quota:
                    trimmed.append(entry)
                    off_kept += 1
            collected_raw = trimmed

        ax_nodes: list[AXNode] = []
        vacuum_ids: list[int] = []
        captcha_ids: list[int] = []
        has_canvas = False

        for idx, (_, frame_id, item) in enumerate(collected_raw, start=1):
            role = str(item["role"])
            is_vacuum = bool(item["is_semantic_vacuum"])
            is_in_vp = bool(item.get("_in_viewport", True))
            if role == "canvas" and is_in_vp:
                has_canvas = True
            if is_vacuum and is_in_vp:
                vacuum_ids.append(idx)
            if _looks_like_captcha(item):
                captcha_ids.append(idx)

            raw_checked = item.get("checked")
            checked_val = bool(raw_checked) if isinstance(raw_checked, bool) else None

            ax_nodes.append(
                AXNode(
                    element_id=idx,
                    role=role,
                    name=str(item["name"]),
                    tag_name=str(item["tag_name"]),
                    value=str(item.get("value") or ""),
                    placeholder=str(item.get("placeholder") or ""),
                    required=bool(item.get("required", False)),
                    disabled=bool(item.get("disabled", False)),
                    expanded=item.get("expanded"),
                    selected=item.get("selected"),
                    action_level_hint=str(item.get("action_level_hint") or ""),
                    testid=str(item.get("testid") or ""),
                    frame_id=frame_id,
                    bbox=item["_clamped_bbox"],
                    parent_bbox=item["_parent_bbox"],
                    is_semantic_vacuum=is_vacuum,
                    css_selector=str(item.get("css_selector") or ""),
                    checked=checked_val,
                    in_viewport=is_in_vp,
                    group_label=str(item.get("group_label") or ""),
                )
            )

        compact_lines: list[str] = []
        last_group = ""
        for n in ax_nodes:
            if n.group_label and n.group_label != last_group:
                compact_lines.append(f"# 组: {n.group_label}")
                last_group = n.group_label
            elif not n.group_label:
                last_group = ""
            compact_lines.append(n.format_compact_line())
        url = str(getattr(page, "url", "") or "")
        url_path = urlsplit(url).path or "/"
        hash_payload = {
            "path": url_path,
            "nodes": [
                (
                    n.element_id,
                    n.role,
                    n.name,
                    n.value,
                    n.disabled,
                    n.expanded,
                    n.selected,
                    n.checked,
                    n.is_semantic_vacuum,
                    n.frame_id,
                )
                for n in ax_nodes
            ],
        }
        dom_hash = hashlib.sha256(
            json.dumps(hash_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()

        return AXSnapshot(
            url=url,
            title=str(main_data.get("title") or ""),
            viewport_width=vw,
            viewport_height=vh,
            nodes=tuple(ax_nodes),
            compact_text="\n".join(compact_lines),
            dom_hash=dom_hash,
            semantic_vacuum_ids=tuple(vacuum_ids),
            has_canvas=has_canvas,
            has_captcha_challenge=bool(captcha_ids),
            captcha_element_ids=tuple(captcha_ids),
            frame_count=max(1, frame_count),
            cdp_node_count=cdp_node_count,
            page_text_excerpt=str(main_data.get("page_text_excerpt") or ""),
            scroll_y=int(main_data.get("scroll_y") or 0),
            scroll_height=int(main_data.get("scroll_height") or 0),
        )


def evaluate_vlm_triggers(
    snapshot: AXSnapshot,
    *,
    recent_dom_hashes: Sequence[str] = (),
    recent_urls: Sequence[str] = (),
    pending_l3_target_id: int | None = None,
    stagnation_threshold: int = 2,
    waiting_mode: bool = False,
) -> VLMTriggerDecision:
    """严格判断 4 类按需视觉感知条件；常规步未命中则走 0 视觉 Token 纯文本 AXTree 主通道。"""
    reasons: list[VLMTriggerReason] = []
    focus_ids: list[int] = []

    if snapshot.semantic_vacuum_ids or snapshot.has_canvas:
        reasons.append("SEMANTIC_VACUUM")
        focus_ids.extend(snapshot.semantic_vacuum_ids)

    if not waiting_mode and len(recent_dom_hashes) >= stagnation_threshold:
        tail_hashes = list(recent_dom_hashes[-stagnation_threshold:])
        url_unchanged = True
        if len(recent_urls) >= stagnation_threshold:
            tail_urls = list(recent_urls[-stagnation_threshold:])
            url_unchanged = all(u == snapshot.url for u in tail_urls)
        if all(h == snapshot.dom_hash for h in tail_hashes) and url_unchanged:
            reasons.append("STAGNATION_HEAL")

    if snapshot.has_captcha_challenge:
        reasons.append("CAPTCHA_OR_AUTH_CHALLENGE")
        focus_ids.extend(snapshot.captcha_element_ids)

    if pending_l3_target_id is not None:
        reasons.append("L3_PRE_SUBMIT_EVIDENCE")
        focus_ids.append(pending_l3_target_id)

    dedup_focus = tuple(dict.fromkeys(focus_ids))
    should_trigger = bool(reasons)
    # 若存在焦点控件且并非单纯整页停滞，优先采用局部 ROI 裁剪节省视觉 Token
    prefer_roi = bool(dedup_focus) and ("STAGNATION_HEAL" not in reasons or "SEMANTIC_VACUUM" in reasons)
    return VLMTriggerDecision(
        should_trigger=should_trigger,
        reasons=tuple(reasons),
        focus_element_ids=dedup_focus,
        prefer_roi=prefer_roi,
    )
