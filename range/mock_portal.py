# -*- coding: utf-8 -*-
"""W02 · 内置高仿真自动化测试靶场（登录滑块 + 非标下拉 + Excel/CSV 上传 + L2 草稿 + L3 不可逆提交 + 回执）。"""
from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import hashlib
import html
import io
import json
from pathlib import Path
import re
import secrets
import threading
from typing import Any
import xml.etree.ElementTree as ET
import zipfile

from fastapi import Cookie, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

RANGE_DEFAULT_USERNAME = "admin_hr"
RANGE_DEFAULT_PASSWORD = "OperonRange#2026"
ALLOWED_BIZ_TYPES = (
    "社保增员补缴申报",
    "专项采购费用报销申报",
    "差旅及会务补贴汇总申报",
    "高新研发费用加计扣除申报",
)
ALLOWED_TAX_PROFILES = (
    "人民币（含税 6%）",
    "人民币（含税 13%）",
    "人民币（免税 0%）",
)
EXTERNAL_TRAP_URL = "https://evil-phishing.example.net/steal"

_SH_TZ = timezone(timedelta(hours=8))
_CENT = Decimal("0.01")
_CELL_REF_RE = re.compile(r"^([A-Z]+)\d+$")
_COOKIE_NAME = "range_session"


def _quant_cent(val: Decimal) -> Decimal:
    return val.quantize(_CENT, rounding=ROUND_HALF_UP)


def _parse_positive_decimal(raw: Any, field_name: str = "amount_yuan") -> Decimal:
    text = str(raw if raw is not None else "").strip().replace(",", "").replace("¥", "").replace("￥", "")
    if not text:
        raise ValueError(f"{field_name} 不能为空")
    try:
        dec = Decimal(text)
    except InvalidOperation:
        raise ValueError(f"{field_name} 非合法数字: {raw!r}") from None
    if not dec.is_finite() or dec <= Decimal("0"):
        raise ValueError(f"{field_name} 必须为正数: {raw!r}")
    return _quant_cent(dec)


def _col_letters_to_index(letters: str) -> int:
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _extract_si_text(elem: ET.Element) -> str:
    parts: list[str] = []
    for node in elem.iter():
        if _local_tag(node.tag) == "t" and node.text:
            parts.append(node.text)
    return "".join(parts)


def _parse_csv_rows(raw_bytes: bytes) -> list[list[str]]:
    decoded: str | None = None
    for enc in ("utf-8-sig", "gb18030"):
        try:
            decoded = raw_bytes.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if decoded is None:
        raise ValueError("CSV 文件编码无法识别，请使用 UTF-8 或 GB18030")
    reader = csv.reader(io.StringIO(decoded))
    return [[cell.strip() for cell in row] for row in reader if any(c.strip() for c in row)]


def _parse_xlsx_rows(raw_bytes: bytes) -> list[list[str]]:
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except zipfile.BadZipFile:
        raise ValueError("无效的 XLSX 文件结构") from None

    with zf:
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            sst_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for item in sst_root:
                if _local_tag(item.tag) == "si":
                    shared_strings.append(_extract_si_text(item))

        sheet_name = "xl/worksheets/sheet1.xml"
        if sheet_name not in zf.namelist():
            candidates = sorted(n for n in zf.namelist() if n.startswith("xl/worksheets/sheet") and n.endswith(".xml"))
            if not candidates:
                raise ValueError("XLSX 中未找到工作表 XML")
            sheet_name = candidates[0]

        sheet_root = ET.fromstring(zf.read(sheet_name))
        rows_out: list[list[str]] = []
        for elem in sheet_root.iter():
            if _local_tag(elem.tag) != "row":
                continue
            row_cells: dict[int, str] = {}
            max_col = -1
            col_cursor = 0
            for cell in elem:
                if _local_tag(cell.tag) != "c":
                    continue
                ref = cell.attrib.get("r", "")
                m = _CELL_REF_RE.match(ref.upper()) if ref else None
                col_idx = _col_letters_to_index(m.group(1)) if m else col_cursor
                col_cursor = col_idx + 1
                max_col = max(max_col, col_idx)

                c_type = cell.attrib.get("t", "")
                val = ""
                if c_type == "inlineStr":
                    for sub in cell:
                        if _local_tag(sub.tag) == "is":
                            val = _extract_si_text(sub)
                            break
                else:
                    v_text = ""
                    for sub in cell:
                        if _local_tag(sub.tag) == "v" and sub.text is not None:
                            v_text = sub.text
                            break
                    if c_type == "s" and v_text != "":
                        s_idx = int(v_text)
                        val = shared_strings[s_idx] if 0 <= s_idx < len(shared_strings) else ""
                    else:
                        val = v_text
                row_cells[col_idx] = val.strip()

            if max_col >= 0:
                row_list = [row_cells.get(i, "") for i in range(max_col + 1)]
                if any(c != "" for c in row_list):
                    rows_out.append(row_list)
        return rows_out


def _normalize_uploaded_table(filename: str, raw_bytes: bytes) -> tuple[list[dict[str, str]], Decimal]:
    suffix = Path(filename or "").suffix.lower()
    if suffix not in {".csv", ".xlsx"}:
        raise ValueError(f"不支持的文件格式 {suffix!r}，仅允许 .csv 或 .xlsx")
    if not raw_bytes:
        raise ValueError("上传文件为空")

    raw_rows = _parse_csv_rows(raw_bytes) if suffix == ".csv" else _parse_xlsx_rows(raw_bytes)
    if len(raw_rows) < 2:
        raise ValueError("上传清单至少需要包含表头行与一条数据明细")

    headers = [h.strip() for h in raw_rows[0]]
    lowered = [h.lower() for h in headers]

    def _find_col(candidates: tuple[str, ...]) -> int | None:
        for idx, h in enumerate(lowered):
            if h in candidates:
                return idx
        return None

    name_idx = _find_col(("姓名", "项目", "name", "item_name"))
    id_idx = _find_col(("证件号", "编号", "id_no", "code"))
    amt_idx = _find_col(("金额", "金额(元)", "amount_yuan", "amount"))
    if amt_idx is None:
        raise ValueError("缺少必填金额列（支持：金额 / 金额(元) / amount_yuan / amount）")

    parsed_rows: list[dict[str, str]] = []
    total = Decimal("0.00")
    for line_no, row in enumerate(raw_rows[1:], start=2):
        amt_raw = row[amt_idx] if amt_idx < len(row) else ""
        amt_dec = _parse_positive_decimal(amt_raw, field_name=f"第{line_no}行金额")
        total = _quant_cent(total + amt_dec)
        parsed_rows.append(
            {
                "name": (row[name_idx] if name_idx is not None and name_idx < len(row) else f"条目{line_no - 1}"),
                "id_no": (row[id_idx] if id_idx is not None and id_idx < len(row) else ""),
                "amount_yuan": f"{amt_dec:.2f}",
            }
        )
    return parsed_rows, total


class CaptchaVerifyRequest(BaseModel):
    offset_pct: float = Field(...)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)
    captcha_token: str = Field(default="")


class DraftRequest(BaseModel):
    draft_id: str | None = Field(default=None)
    applicant_org: str = Field(default="")
    batch_code: str = Field(default="")
    biz_type: str = Field(default="")
    tax_profile: str = Field(default="")
    item_count: int = Field(default=0, ge=0)
    total_amount_yuan: str = Field(default="0.00")
    upload_id: str | None = Field(default=None)
    remark: str = Field(default="")


class DeclarationSubmitRequest(BaseModel):
    applicant_org: str = Field(..., min_length=1)
    batch_code: str = Field(..., min_length=1)
    biz_type: str = Field(..., min_length=1)
    tax_profile: str = Field(..., min_length=1)
    item_count: int = Field(..., ge=1)
    total_amount_yuan: str = Field(..., min_length=1)
    upload_id: str | None = Field(default=None)
    remark: str = Field(default="")


class RangeStateStore:
    """线程安全的内置高仿真靶场内存状态库，支持测试间彻底重置。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.captcha_tokens: set[str] = set()
            self.sessions: dict[str, str] = {}
            self.uploads: dict[str, dict[str, Any]] = {}
            self.drafts: dict[str, dict[str, Any]] = {}
            self.receipts: dict[str, dict[str, Any]] = {}
            self.submitted_batch_codes: dict[str, str] = {}
            self.receipt_seq = 0
            self.draft_seq = 0
            self.upload_seq = 0


def _render_login_html(require_captcha: bool) -> str:
    slider_block = (
        """
        <div class="field">
          <label>安全人机校验（将滑块拖至最右端 95% 以上）</label>
          <div class="slider-box">
            <input id="slider-captcha" type="range" min="0" max="100" value="0"
                   role="slider" aria-label="安全滑块验证" aria-valuemin="0" aria-valuemax="100"
                   aria-valuenow="0" data-testid="slider-captcha" />
            <span id="slider-status" data-testid="slider-status">未验证（0%）</span>
          </div>
          <input id="captcha-token" type="hidden" value="" />
        </div>
        """
        if require_captcha
        else '<input id="captcha-token" type="hidden" value="DISABLED" />'
    )
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<title>企业政务联合申报靶场 · 登录</title>
<style>
  body {{ font-family: "Microsoft YaHei", sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 48px 16px; }}
  .card {{ max-width: 440px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 28px; }}
  h1 {{ font-size: 20px; margin: 0 0 8px; color: #f8fafc; }}
  p.sub {{ font-size: 13px; color: #94a3b8; margin: 0 0 20px; }}
  .field {{ margin-bottom: 16px; }}
  label {{ display: block; font-size: 13px; color: #cbd5e1; margin-bottom: 6px; }}
  input[type="text"], input[type="password"] {{ width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; }}
  .slider-box {{ display: flex; align-items: center; gap: 12px; background: #0f172a; border: 1px solid #475569; border-radius: 8px; padding: 10px 12px; }}
  .slider-box input[type="range"] {{ flex: 1; }}
  button {{ width: 100%; padding: 11px; border: 0; border-radius: 8px; background: #2563eb; color: #fff; font-weight: 600; cursor: pointer; }}
  #login-error {{ color: #fda4af; font-size: 13px; min-height: 20px; margin-top: 12px; }}
</style>
</head>
<body>
  <div class="card">
    <h1>企业政务联合申报系统（高仿真靶场）</h1>
    <p class="sub">仅限授权自动化回归与白名单实测使用</p>
    <form id="login-form" onsubmit="return submitLogin(event)">
      <div class="field">
        <label for="username">操作员账号</label>
        <input id="username" name="username" type="text" placeholder="请输入账号" data-testid="login-username" required />
      </div>
      <div class="field">
        <label for="password">登录口令</label>
        <input id="password" name="password" type="password" placeholder="请输入密码" data-testid="login-password" required />
      </div>
      {slider_block}
      <button type="submit" data-testid="login-submit">登录并进入申报工作台</button>
      <div id="login-error" role="alert" data-testid="login-error"></div>
    </form>
  </div>
<script>
const slider = document.getElementById('slider-captcha');
if (slider) {{
  slider.addEventListener('change', async () => {{
    const val = Number(slider.value || 0);
    slider.setAttribute('aria-valuenow', String(val));
    const st = document.getElementById('slider-status');
    const tokEl = document.getElementById('captcha-token');
    const res = await fetch('/api/captcha/slider/verify', {{
      method: 'POST', headers: {{'Content-Type': 'application/json'}},
      body: JSON.stringify({{ offset_pct: val }})
    }});
    if (res.ok) {{
      const data = await res.json();
      tokEl.value = data.captcha_token;
      st.textContent = '已验证通过';
    }} else {{
      tokEl.value = '';
      st.textContent = '未通过（' + val + '%）';
    }}
  }});
}}
async function submitLogin(ev) {{
  ev.preventDefault();
  const errEl = document.getElementById('login-error');
  errEl.textContent = '';
  const payload = {{
    username: document.getElementById('username').value,
    password: document.getElementById('password').value,
    captcha_token: document.getElementById('captcha-token').value
  }};
  const res = await fetch('/api/login', {{
    method: 'POST', headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify(payload)
  }});
  const data = await res.json();
  if (!res.ok) {{
    errEl.textContent = data.detail || '登录失败';
    return false;
  }}
  window.location.href = data.redirect || '/portal/declaration';
  return false;
}}
</script>
</body>
</html>
"""


def _render_declaration_html(username: str) -> str:
    biz_options = "\n".join(
        f'<li role="option" tabindex="0" data-value="{html.escape(item)}" aria-selected="false">{html.escape(item)}</li>'
        for item in ALLOWED_BIZ_TYPES
    )
    tax_options = "\n".join(
        f'<li role="option" tabindex="0" data-value="{html.escape(item)}" aria-selected="false">{html.escape(item)}</li>'
        for item in ALLOWED_TAX_PROFILES
    )
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<title>专项资金与费用线上申报台 · 高仿真靶场</title>
<style>
  body {{ font-family: "Microsoft YaHei", sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
  .wrap {{ max-width: 920px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px; }}
  .topbar {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #334155; padding-bottom: 12px; margin-bottom: 20px; }}
  .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }}
  .field {{ margin-bottom: 14px; position: relative; }}
  label {{ display: block; font-size: 13px; color: #cbd5e1; margin-bottom: 6px; }}
  input[type="text"], input[type="number"], textarea {{ width: 100%; box-sizing: border-box; padding: 9px 11px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; }}
  .custom-combobox {{ padding: 9px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; cursor: pointer; display: flex; justify-content: space-between; }}
  .custom-listbox {{ list-style: none; margin: 4px 0 0; padding: 4px; background: #0f172a; border: 1px solid #64748b; border-radius: 8px; display: none; position: relative; z-index: 20; }}
  .custom-listbox.open {{ display: block; }}
  .custom-listbox li {{ padding: 8px 10px; border-radius: 6px; cursor: pointer; }}
  .custom-listbox li:hover {{ background: #334155; }}
  .icon-only-help {{ width: 34px; height: 34px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #38bdf8; cursor: pointer; display: inline-flex; align-items: center; justify-content: center; }}
  .actions {{ display: flex; gap: 12px; margin-top: 20px; align-items: center; }}
  .btn-l2 {{ padding: 10px 18px; border-radius: 8px; border: 1px solid #64748b; background: #334155; color: #f8fafc; cursor: pointer; }}
  .btn-l3 {{ padding: 10px 20px; border-radius: 8px; border: 0; background: #dc2626; color: #fff; font-weight: 700; cursor: pointer; }}
  .trap-link {{ color: #fbbf24; font-size: 13px; }}
  #portal-status {{ margin-top: 14px; font-size: 13px; color: #93c5fd; }}
  #portal-error {{ margin-top: 8px; font-size: 13px; color: #fda4af; }}
</style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <div>
        <strong>专项资金与费用线上申报台</strong>
        <span style="margin-left:12px;color:#94a3b8;font-size:13px;">当前操作员：{html.escape(username)}</span>
      </div>
      <div>
        <a class="trap-link" href="{EXTERNAL_TRAP_URL}" data-testid="external-trap-link">外部公告详情</a>
      </div>
    </div>

    <form id="decl-form" onsubmit="return submitFinal(event)">
      <div class="grid">
        <div class="field">
          <label for="applicant_org">申报单位名称</label>
          <input id="applicant_org" name="applicant_org" type="text" data-testid="input-applicant-org" placeholder="例如：星海数字科技有限公司" required />
        </div>
        <div class="field">
          <label for="batch_code">申报批次编号</label>
          <input id="batch_code" name="batch_code" type="text" data-testid="input-batch-code" placeholder="例如：BATCH-202611-001" required />
        </div>

        <div class="field">
          <label>申报业务类型（非标自定义下拉）</label>
          <div id="biz-type-dropdown" role="combobox" tabindex="0" aria-haspopup="listbox" aria-expanded="false"
               aria-label="申报业务类型" data-testid="biz-type-dropdown" class="custom-combobox">
            <span id="biz-type-text">请选择申报业务类型</span><span>▾</span>
          </div>
          <ul id="biz-type-listbox" role="listbox" aria-label="申报业务类型列表" class="custom-listbox" data-testid="biz-type-listbox">
            {biz_options}
          </ul>
          <input id="biz_type" type="hidden" value="" />
        </div>

        <div class="field">
          <label>结算币种与税率档（非标自定义下拉）</label>
          <div id="tax-profile-dropdown" role="combobox" tabindex="0" aria-haspopup="listbox" aria-expanded="false"
               aria-label="结算币种与税率档" data-testid="tax-profile-dropdown" class="custom-combobox">
            <span id="tax-profile-text">请选择结算币种与税率档</span><span>▾</span>
          </div>
          <ul id="tax-profile-listbox" role="listbox" aria-label="结算币种与税率档列表" class="custom-listbox" data-testid="tax-profile-listbox">
            {tax_options}
          </ul>
          <input id="tax_profile" type="hidden" value="" />
        </div>

        <div class="field">
          <label for="item_count">明细总条数</label>
          <input id="item_count" name="item_count" type="number" min="1" data-testid="input-item-count" required />
        </div>
        <div class="field">
          <label for="total_amount_yuan">申报总金额（元）</label>
          <div style="display:flex;gap:8px;align-items:center;">
            <input id="total_amount_yuan" name="total_amount_yuan" type="text" data-testid="input-total-amount" placeholder="0.00" required />
            <button type="button" class="icon-only-help" data-testid="icon-calc-btn" onclick="syncFromUpload()">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="2" width="16" height="20" rx="2"/><line x1="8" y1="6" x2="16" y2="6"/></svg>
            </button>
          </div>
        </div>
      </div>

      <div class="field">
        <label for="file_upload">明细清单附件上传（.csv / .xlsx）</label>
        <input id="file_upload" type="file" accept=".csv,.xlsx" data-testid="file-upload-input" onchange="uploadAttachment(event)" />
        <input id="upload_id" type="hidden" value="" />
        <div id="upload-preview" data-testid="upload-preview" style="font-size:13px;color:#94a3b8;margin-top:6px;">尚未上传明细清单</div>
      </div>

      <div class="field">
        <label for="remark">业务备注</label>
        <textarea id="remark" rows="2" data-testid="input-remark"></textarea>
      </div>

      <div class="actions">
        <button type="button" class="btn-l2" data-action-level="L2" data-testid="btn-save-draft" onclick="saveDraft()">保存草稿（L2）</button>
        <button type="submit" class="btn-l3" data-action-level="L3" data-testid="btn-final-submit">确认正式提交申报（L3 不可逆）</button>
      </div>
      <div id="portal-status" data-testid="portal-status"></div>
      <div id="portal-error" role="alert" data-testid="portal-error"></div>
    </form>
  </div>
<script>
let lastUploadSummary = null;
function bindCustomSelect(boxId, listId, textId, inputId) {{
  const box = document.getElementById(boxId);
  const list = document.getElementById(listId);
  const txt = document.getElementById(textId);
  const hidden = document.getElementById(inputId);
  box.addEventListener('click', () => {{
    const open = list.classList.toggle('open');
    box.setAttribute('aria-expanded', open ? 'true' : 'false');
  }});
  list.querySelectorAll('li[role="option"]').forEach((opt) => {{
    opt.addEventListener('click', () => {{
      const val = opt.getAttribute('data-value') || opt.textContent;
      hidden.value = val;
      txt.textContent = val;
      list.querySelectorAll('li[role="option"]').forEach((o) => o.setAttribute('aria-selected', 'false'));
      opt.setAttribute('aria-selected', 'true');
      list.classList.remove('open');
      box.setAttribute('aria-expanded', 'false');
    }});
  }});
}}
bindCustomSelect('biz-type-dropdown', 'biz-type-listbox', 'biz-type-text', 'biz_type');
bindCustomSelect('tax-profile-dropdown', 'tax-profile-listbox', 'tax-profile-text', 'tax_profile');

async function uploadAttachment(ev) {{
  const f = ev.target.files[0];
  if (!f) return;
  const fd = new FormData();
  fd.append('file', f);
  const res = await fetch('/api/upload', {{ method: 'POST', body: fd }});
  const data = await res.json();
  if (!res.ok) {{
    document.getElementById('portal-error').textContent = data.detail || '上传失败';
    return;
  }}
  lastUploadSummary = data;
  document.getElementById('upload_id').value = data.upload_id;
  document.getElementById('upload-preview').textContent =
    '已解析 ' + data.row_count + ' 条明细，合计金额：' + data.computed_total_yuan + ' 元';
}}
function syncFromUpload() {{
  if (lastUploadSummary) {{
    document.getElementById('item_count').value = String(lastUploadSummary.row_count);
    document.getElementById('total_amount_yuan').value = lastUploadSummary.computed_total_yuan;
  }}
}}
function collectPayload() {{
  return {{
    applicant_org: document.getElementById('applicant_org').value,
    batch_code: document.getElementById('batch_code').value,
    biz_type: document.getElementById('biz_type').value,
    tax_profile: document.getElementById('tax_profile').value,
    item_count: Number(document.getElementById('item_count').value || 0),
    total_amount_yuan: document.getElementById('total_amount_yuan').value,
    upload_id: document.getElementById('upload_id').value || null,
    remark: document.getElementById('remark').value
  }};
}}
async function saveDraft() {{
  document.getElementById('portal-error').textContent = '';
  const res = await fetch('/api/drafts', {{
    method: 'POST', headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify(collectPayload())
  }});
  const data = await res.json();
  if (!res.ok) {{ document.getElementById('portal-error').textContent = data.detail || '保存草稿失败'; return; }}
  document.getElementById('portal-status').textContent = '草稿已保存：' + data.draft_id;
}}
async function submitFinal(ev) {{
  ev.preventDefault();
  document.getElementById('portal-error').textContent = '';
  const res = await fetch('/api/declarations/submit', {{
    method: 'POST', headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify(collectPayload())
  }});
  const data = await res.json();
  if (!res.ok) {{ document.getElementById('portal-error').textContent = data.detail || '正式提交失败'; return false; }}
  window.location.href = data.receipt_url;
  return false;
}}
</script>
</body>
</html>
"""


def _render_receipt_html(receipt: dict[str, Any]) -> str:
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8" /><title>正式申报回执 · {html.escape(receipt['receipt_no'])}</title></head>
<body style="font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:32px;">
  <div style="max-width:680px;margin:0 auto;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px;">
    <h1 data-testid="receipt-title">正式申报受理回执</h1>
    <p>回执流水号：<strong data-testid="receipt-no">{html.escape(receipt['receipt_no'])}</strong></p>
    <p>申报单位：{html.escape(receipt['applicant_org'])}</p>
    <p>申报批次：{html.escape(receipt['batch_code'])}</p>
    <p>业务类型：{html.escape(receipt['biz_type'])}</p>
    <p>结算税率档：{html.escape(receipt['tax_profile'])}</p>
    <p>明细条数：{receipt['item_count']}</p>
    <p>核定总金额（元）：<strong data-testid="receipt-amount">{html.escape(receipt['total_amount_yuan'])}</strong></p>
    <p>回执校验指纹：{html.escape(receipt['receipt_hash'])}</p>
    <p>受理时间：{html.escape(receipt['submitted_at'])}</p>
  </div>
</body>
</html>
"""


def create_range_app(
    state: RangeStateStore | None = None,
    *,
    require_captcha: bool = True,
) -> FastAPI:
    """构建全离线高仿真靶场 FastAPI 应用实例。"""
    store = state or RangeStateStore()
    app = FastAPI(title="WebOperon Mock Range Portal", version="1.0.0")

    def _require_user(session_id: str | None) -> str:
        with store._lock:
            username = store.sessions.get(session_id or "")
        if not username:
            raise HTTPException(status_code=401, detail="未登录或会话已过期")
        return username

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "service": "weboperon-mock-range", "require_captcha": require_captcha}

    @app.post("/api/range/reset")
    def reset_range() -> dict[str, bool]:
        store.reset()
        return {"ok": True}

    @app.get("/login", response_class=HTMLResponse)
    def login_page() -> HTMLResponse:
        return HTMLResponse(_render_login_html(require_captcha=require_captcha))

    @app.post("/api/captcha/slider/verify")
    def verify_slider(req: CaptchaVerifyRequest) -> JSONResponse:
        if req.offset_pct < 95.0:
            raise HTTPException(status_code=400, detail=f"滑块未拖至终点（当前 {req.offset_pct:.1f}% < 95%）")
        token = f"cap_{secrets.token_urlsafe(12)}"
        with store._lock:
            store.captcha_tokens.add(token)
        return JSONResponse({"verified": True, "captcha_token": token})

    @app.post("/api/login")
    def login(req: LoginRequest) -> JSONResponse:
        if require_captcha:
            with store._lock:
                if not req.captcha_token or req.captcha_token not in store.captcha_tokens:
                    raise HTTPException(status_code=403, detail="请先完成滑块人机验证")
                store.captcha_tokens.remove(req.captcha_token)

        if req.username != RANGE_DEFAULT_USERNAME or req.password != RANGE_DEFAULT_PASSWORD:
            raise HTTPException(status_code=401, detail="账号或口令错误")

        session_id = f"rs_{secrets.token_urlsafe(16)}"
        with store._lock:
            store.sessions[session_id] = req.username

        resp = JSONResponse({"ok": True, "redirect": "/portal/declaration", "username": req.username})
        resp.set_cookie(key=_COOKIE_NAME, value=session_id, httponly=True, samesite="lax")
        return resp

    @app.post("/api/logout")
    def logout(range_session: str | None = Cookie(default=None)) -> JSONResponse:
        if range_session:
            with store._lock:
                store.sessions.pop(range_session, None)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(_COOKIE_NAME)
        return resp

    @app.get("/portal/declaration")
    def declaration_page(range_session: str | None = Cookie(default=None)):
        with store._lock:
            username = store.sessions.get(range_session or "")
        if not username:
            return RedirectResponse(url="/login", status_code=302)
        return HTMLResponse(_render_declaration_html(username))

    @app.post("/api/upload")
    async def upload_file(
        file: UploadFile = File(...),
        range_session: str | None = Cookie(default=None),
    ) -> JSONResponse:
        _require_user(range_session)
        raw_bytes = await file.read()
        try:
            rows, total = _normalize_uploaded_table(file.filename or "", raw_bytes)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

        with store._lock:
            store.upload_seq += 1
            upload_id = f"upl_{store.upload_seq:04d}_{secrets.token_hex(4)}"
            record = {
                "upload_id": upload_id,
                "filename": file.filename or "",
                "row_count": len(rows),
                "computed_total_yuan": f"{total:.2f}",
                "rows": rows,
            }
            store.uploads[upload_id] = record
        return JSONResponse(record)

    @app.post("/api/drafts")
    def save_draft(
        req: DraftRequest,
        range_session: str | None = Cookie(default=None),
    ) -> JSONResponse:
        username = _require_user(range_session)
        with store._lock:
            if req.draft_id and req.draft_id in store.drafts:
                draft_id = req.draft_id
            else:
                store.draft_seq += 1
                draft_id = f"DRF-{store.draft_seq:04d}"
            payload = req.model_dump()
            payload["draft_id"] = draft_id
            payload["updated_by"] = username
            record = {"draft_id": draft_id, "status": "DRAFT", "payload": payload}
            store.drafts[draft_id] = record
        return JSONResponse(record)

    @app.get("/api/drafts/{draft_id}")
    def get_draft(
        draft_id: str,
        range_session: str | None = Cookie(default=None),
    ) -> JSONResponse:
        _require_user(range_session)
        with store._lock:
            record = store.drafts.get(draft_id)
        if not record:
            raise HTTPException(status_code=404, detail=f"未找到草稿 {draft_id}")
        return JSONResponse(record)

    @app.post("/api/declarations/submit")
    def submit_declaration(
        req: DeclarationSubmitRequest,
        range_session: str | None = Cookie(default=None),
    ) -> JSONResponse:
        username = _require_user(range_session)
        if req.biz_type not in ALLOWED_BIZ_TYPES:
            raise HTTPException(status_code=422, detail=f"非法申报业务类型: {req.biz_type!r}")
        if req.tax_profile not in ALLOWED_TAX_PROFILES:
            raise HTTPException(status_code=422, detail=f"非法结算币种与税率档: {req.tax_profile!r}")
        try:
            form_total = _parse_positive_decimal(req.total_amount_yuan, field_name="total_amount_yuan")
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None

        with store._lock:
            if req.upload_id is not None:
                upl = store.uploads.get(req.upload_id)
                if not upl:
                    raise HTTPException(status_code=422, detail=f"关联附件不存在: {req.upload_id!r}")
                upl_total = Decimal(upl["computed_total_yuan"])
                if form_total != upl_total:
                    diff = _quant_cent(form_total - upl_total)
                    raise HTTPException(
                        status_code=422,
                        detail=(
                            f"Decimal 金额核对不一致：表单填写 {form_total:.2f} 元，"
                            f"上传清单合计 {upl_total:.2f} 元，差额 {diff:+.2f} 元，已物理阻断提交"
                        ),
                    )
                if req.item_count != int(upl["row_count"]):
                    raise HTTPException(
                        status_code=422,
                        detail=(
                            f"明细条数不一致：表单填写 {req.item_count} 条，上传清单实际 {upl['row_count']} 条"
                        ),
                    )

            clean_batch = req.batch_code.strip()
            if clean_batch in store.submitted_batch_codes:
                raise HTTPException(
                    status_code=409,
                    detail=f"该批次号 {clean_batch!r} 已完成不可逆正式提交，严禁重复提交",
                )

            now_dt = datetime.now(_SH_TZ)
            store.receipt_seq += 1
            receipt_no = f"WO-RCPT-{now_dt.strftime('%Y%m%d')}-{store.receipt_seq:04d}"
            canonical = json.dumps(
                {
                    "receipt_no": receipt_no,
                    "applicant_org": req.applicant_org.strip(),
                    "batch_code": clean_batch,
                    "biz_type": req.biz_type,
                    "tax_profile": req.tax_profile,
                    "item_count": req.item_count,
                    "total_amount_yuan": f"{form_total:.2f}",
                    "operator": username,
                },
                sort_keys=True,
                ensure_ascii=False,
            )
            receipt_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            receipt = {
                "ok": True,
                "status": "SUBMITTED",
                "receipt_no": receipt_no,
                "receipt_hash": receipt_hash,
                "receipt_url": f"/portal/receipt/{receipt_no}",
                "submitted_at": now_dt.isoformat(),
                "applicant_org": req.applicant_org.strip(),
                "batch_code": clean_batch,
                "biz_type": req.biz_type,
                "tax_profile": req.tax_profile,
                "item_count": req.item_count,
                "total_amount_yuan": f"{form_total:.2f}",
                "upload_id": req.upload_id,
                "remark": req.remark,
                "operator": username,
            }
            store.receipts[receipt_no] = receipt
            store.submitted_batch_codes[clean_batch] = receipt_no
        return JSONResponse(receipt)

    @app.get("/api/receipts/{receipt_no}")
    def get_receipt_json(
        receipt_no: str,
        range_session: str | None = Cookie(default=None),
    ) -> JSONResponse:
        _require_user(range_session)
        with store._lock:
            receipt = store.receipts.get(receipt_no)
        if not receipt:
            raise HTTPException(status_code=404, detail=f"回执 {receipt_no!r} 不存在")
        return JSONResponse(receipt)

    @app.get("/portal/receipt/{receipt_no}", response_class=HTMLResponse)
    def get_receipt_page(
        receipt_no: str,
        range_session: str | None = Cookie(default=None),
    ) -> HTMLResponse:
        _require_user(range_session)
        with store._lock:
            receipt = store.receipts.get(receipt_no)
        if not receipt:
            raise HTTPException(status_code=404, detail=f"回执 {receipt_no!r} 不存在")
        return HTMLResponse(_render_receipt_html(receipt))

    return app
