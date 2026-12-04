# -*- coding: utf-8 -*-
"""W06 · 多格式业务附件确定性解析器（CSV / XLSX / DOCX / PDF / TXT / JSON，Decimal 精确汇总）。"""
from __future__ import annotations

import csv
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import hashlib
import io
import json
import os
from pathlib import Path
import re
from typing import Literal, Sequence
import xml.etree.ElementTree as ET
import zipfile

from pypdf import PdfReader
from PIL import Image, UnidentifiedImageError

from core.planner_models import AttachmentFormat, AttachmentSummary

def _parse_max_upload_mb() -> int:
    raw = (os.environ.get("MAX_UPLOAD_FILE_MB") or "200").strip()
    try:
        val = int(raw)
        if val >= 1:
            return val
    except (TypeError, ValueError):
        pass
    return 200


_MAX_UPLOAD_MB = _parse_max_upload_mb()
MAX_ATTACHMENT_BYTES = _MAX_UPLOAD_MB * 1024 * 1024
MAX_ZIP_UNCOMPRESSED_BYTES = max(400 * 1024 * 1024, MAX_ATTACHMENT_BYTES * 2)
MAX_TABLE_ROWS = 100_000
_IMAGE_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp"})
MAX_IMAGE_EDGE_PX = 8192
MAX_IMAGE_PIXELS = MAX_IMAGE_EDGE_PX * MAX_IMAGE_EDGE_PX


def _effective_max_attachment_bytes() -> int:
    if (os.environ.get("MAX_UPLOAD_FILE_MB") or "").strip():
        return _parse_max_upload_mb() * 1024 * 1024
    return MAX_ATTACHMENT_BYTES


def _effective_max_zip_uncompressed_bytes() -> int:
    if (os.environ.get("MAX_UPLOAD_FILE_MB") or "").strip():
        max_bytes = _effective_max_attachment_bytes()
        return max(400 * 1024 * 1024, max_bytes * 2)
    return MAX_ZIP_UNCOMPRESSED_BYTES

_CENT = Decimal("0.01")
_CELL_REF_RE = re.compile(r"^([A-Z]+)\d+$")
_ALLOWED_XLSX_TYPES = frozenset({"", "n", "s", "inlineStr"})
_BUILTIN_DATE_FMT_IDS = frozenset(
    set(range(14, 23)) | set(range(27, 37)) | {45, 46, 47} | set(range(50, 59))
)
_QUOTED_SEG_RE = re.compile(r'"[^"]*"')
_BRACKET_SEG_RE = re.compile(r"\[[^\]]*\]")
_DATE_TOKEN_RE = re.compile(r"(?:y{2,4}|m{1,5}|d{1,4}|h{1,2}|s{1,2}|年|月|日|时|分|秒)", re.IGNORECASE)


class AttachmentParseError(ValueError):
    """附件格式非法、单元格类型/公式/日期违例、文件超限或解析失败时触发（绝不静默当 0）。"""


def _quant_cent(val: Decimal) -> Decimal:
    return val.quantize(_CENT, rounding=ROUND_HALF_UP)


def _parse_decimal_cell(raw: str, *, col_label: str, row_no: int) -> Decimal:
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
        raise AttachmentParseError(f"第 {row_no} 行显式汇总列 {col_label!r} 为空，拒绝静默当 0 处理")
    try:
        dec = Decimal(text)
    except InvalidOperation:
        raise AttachmentParseError(
            f"第 {row_no} 行显式汇总列 {col_label!r} 非合法数字: {raw!r}"
        ) from None
    if not dec.is_finite():
        raise AttachmentParseError(f"第 {row_no} 行显式汇总列 {col_label!r} 非有限数字: {raw!r}")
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


def _is_date_format_code(code: str) -> bool:
    cleaned = _QUOTED_SEG_RE.sub("", code or "")
    cleaned = _BRACKET_SEG_RE.sub("", cleaned)
    return bool(_DATE_TOKEN_RE.search(cleaned))


def _safe_open_zip(raw_bytes: bytes) -> zipfile.ZipFile:
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except zipfile.BadZipFile:
        raise AttachmentParseError("无效的 OOXML ZIP 容器结构") from None

    max_zip_bytes = _effective_max_zip_uncompressed_bytes()
    total_uncompressed = 0
    for info in zf.infolist():
        if info.file_size < 0 or info.compress_size < 0:
            zf.close()
            raise AttachmentParseError("ZIP 条目大小元数据异常")
        total_uncompressed += info.file_size
        if total_uncompressed > max_zip_bytes:
            zf.close()
            raise AttachmentParseError(
                f"ZIP 解压总大小超过安全上限 {max_zip_bytes} 字节（疑似 Zip Bomb）"
            )
    return zf


def _parse_csv_rows_with_encoding(
    raw_bytes: bytes,
    *,
    max_total_rows: int | None = MAX_TABLE_ROWS,
) -> tuple[list[list[str]], str]:
    decoded: str | None = None
    matched_encoding = ""
    for enc in ("utf-8-sig", "gb18030"):
        try:
            decoded = raw_bytes.decode(enc)
            matched_encoding = enc
            break
        except UnicodeDecodeError:
            continue
    if decoded is None:
        raise AttachmentParseError("CSV 编码无法识别，仅支持 UTF-8 或 GB18030")
    reader = csv.reader(io.StringIO(decoded))
    rows = [[cell.strip() for cell in row] for row in reader if any(c.strip() for c in row)]
    if max_total_rows is not None and max_total_rows > 0 and len(rows) > max_total_rows:
        raise AttachmentParseError(f"CSV 行数 {len(rows)} 超过上限 {max_total_rows}")
    return rows, matched_encoding


def _parse_csv_rows(raw_bytes: bytes) -> list[list[str]]:
    rows, _ = _parse_csv_rows_with_encoding(raw_bytes)
    return rows


def _parse_xlsx_styles_date_flags(zf: zipfile.ZipFile) -> dict[int, bool]:
    """解析 xl/styles.xml 中的 cellXfs 样式索引是否对应日期格式（用于防止日期序列号混入金额列）。"""
    if "xl/styles.xml" not in zf.namelist():
        return {}
    try:
        styles_root = ET.fromstring(zf.read("xl/styles.xml"))
    except ET.ParseError as exc:
        raise AttachmentParseError(f"XLSX styles.xml 解析失败: {exc}") from None

    custom_date_fmt_ids: set[int] = set()
    for elem in styles_root.iter():
        if _local_tag(elem.tag) == "numFmt":
            raw_id = elem.attrib.get("numFmtId", "")
            code = elem.attrib.get("formatCode", "")
            if raw_id.isdigit() and _is_date_format_code(code):
                custom_date_fmt_ids.add(int(raw_id))

    date_flags: dict[int, bool] = {}
    for elem in styles_root.iter():
        if _local_tag(elem.tag) == "cellXfs":
            xf_idx = 0
            for child in elem:
                if _local_tag(child.tag) != "xf":
                    continue
                raw_fid = child.attrib.get("numFmtId", "0")
                fmt_id = int(raw_fid) if raw_fid.isdigit() else 0
                date_flags[xf_idx] = (fmt_id in _BUILTIN_DATE_FMT_IDS) or (fmt_id in custom_date_fmt_ids)
                xf_idx += 1
            break
    return date_flags


def _parse_xlsx_grid(
    raw_bytes: bytes,
    *,
    max_total_rows: int | None = MAX_TABLE_ROWS,
) -> tuple[list[list[str]], list[list[bool]]]:
    """严格对齐 range/mock_portal.py:_parse_xlsx_rows 口径，并标记每个单元格是否属于日期样式。"""
    with _safe_open_zip(raw_bytes) as zf:
        date_flags = _parse_xlsx_styles_date_flags(zf)
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            try:
                sst_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            except ET.ParseError as exc:
                raise AttachmentParseError(f"XLSX sharedStrings.xml 解析失败: {exc}") from None
            for item in sst_root:
                if _local_tag(item.tag) == "si":
                    shared_strings.append(_extract_si_text(item))

        sheet_name = "xl/worksheets/sheet1.xml"
        if sheet_name not in zf.namelist():
            candidates = sorted(
                n for n in zf.namelist() if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
            )
            if not candidates:
                raise AttachmentParseError("XLSX 中未找到工作表 XML")
            sheet_name = candidates[0]

        try:
            sheet_root = ET.fromstring(zf.read(sheet_name))
        except ET.ParseError as exc:
            raise AttachmentParseError(f"XLSX 工作表 XML 解析失败: {exc}") from None

        rows_out: list[list[str]] = []
        date_grid: list[list[bool]] = []

        for elem in sheet_root.iter():
            if _local_tag(elem.tag) != "row":
                continue
            row_cells: dict[int, str] = {}
            row_dates: dict[int, bool] = {}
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
                if c_type not in _ALLOWED_XLSX_TYPES:
                    raise AttachmentParseError(
                        f"XLSX 单元格 {ref or col_idx} 类型 t={c_type!r} 不在允许白名单 {sorted(_ALLOWED_XLSX_TYPES)} 内"
                    )

                has_formula = False
                v_elem: ET.Element | None = None
                is_elem: ET.Element | None = None
                for sub in cell:
                    ltag = _local_tag(sub.tag)
                    if ltag == "f":
                        has_formula = True
                    elif ltag == "v":
                        v_elem = sub
                    elif ltag == "is":
                        is_elem = sub

                if has_formula and (v_elem is None or v_elem.text is None or not v_elem.text.strip()):
                    raise AttachmentParseError(
                        f"XLSX 公式单元格 {ref or col_idx} 缺少有效 <v> 缓存值，拒绝静默当 0 处理"
                    )

                val = ""
                if c_type == "inlineStr":
                    if is_elem is not None:
                        val = _extract_si_text(is_elem)
                else:
                    v_text = v_elem.text if (v_elem is not None and v_elem.text is not None) else ""
                    if c_type == "s" and v_text != "":
                        try:
                            s_idx = int(v_text)
                        except ValueError:
                            raise AttachmentParseError(f"XLSX 共享字符串索引非法: {v_text!r}") from None
                        if not (0 <= s_idx < len(shared_strings)):
                            raise AttachmentParseError(f"XLSX 共享字符串索引越界: {s_idx}")
                        val = shared_strings[s_idx]
                    else:
                        val = v_text

                style_raw = cell.attrib.get("s", "")
                is_date_cell = False
                if style_raw.isdigit():
                    is_date_cell = date_flags.get(int(style_raw), False) and c_type in ("", "n")

                row_cells[col_idx] = val.strip()
                row_dates[col_idx] = is_date_cell

            if max_col >= 0:
                row_list = [row_cells.get(i, "") for i in range(max_col + 1)]
                date_list = [row_dates.get(i, False) for i in range(max_col + 1)]
                if any(c != "" for c in row_list):
                    rows_out.append(row_list)
                    date_grid.append(date_list)
                    if max_total_rows is not None and max_total_rows > 0 and len(rows_out) > max_total_rows:
                        raise AttachmentParseError(f"XLSX 行数超过上限 {max_total_rows}")

        return rows_out, date_grid


def _resolve_explicit_columns(
    headers: Sequence[str],
    specs: Sequence[str | int],
) -> list[tuple[int, str]]:
    resolved: list[tuple[int, str]] = []
    seen_idx: set[int] = set()
    for spec in specs:
        if isinstance(spec, int):
            if not (0 <= spec < len(headers)):
                raise AttachmentParseError(f"显式列索引 {spec} 超出表头范围 (0..{len(headers) - 1})")
            idx = spec
            label = headers[idx] or f"col_{idx}"
        else:
            clean_spec = str(spec).strip()
            if not clean_spec:
                continue
            matches = [i for i, h in enumerate(headers) if h.strip() == clean_spec]
            if not matches:
                raise AttachmentParseError(f"未在附件表头中找到显式指定的列 {clean_spec!r}（实际表头：{list(headers)!r}）")
            idx = matches[0]
            label = clean_spec
        if idx not in seen_idx:
            seen_idx.add(idx)
            resolved.append((idx, label))
    return resolved


def _summarize_explicit_columns(
    raw_rows: list[list[str]],
    date_grid: list[list[bool]] | None,
    *,
    amount_columns: Sequence[str | int],
    quantity_columns: Sequence[str | int],
) -> tuple[int, tuple[str, ...], tuple[tuple[str, ...], ...], Decimal | None, Decimal | None, dict[str, Decimal]]:
    if not raw_rows:
        if amount_columns or quantity_columns:
            raise AttachmentParseError("附件表格为空，无法汇总显式指定的金额/数量列")
        return 0, (), (), None, None, {}

    headers = tuple(h.strip() for h in raw_rows[0])
    data_rows = raw_rows[1:]
    data_dates = date_grid[1:] if date_grid is not None else None

    amt_cols = _resolve_explicit_columns(headers, amount_columns)
    qty_cols = _resolve_explicit_columns(headers, quantity_columns)
    if (amt_cols or qty_cols) and not data_rows:
        raise AttachmentParseError("附件仅有表头无数据行，无法完成 Decimal 汇总")

    col_totals: dict[str, Decimal] = {}
    amt_total: Decimal | None = Decimal("0.00") if amt_cols else None
    qty_total: Decimal | None = Decimal("0.00") if qty_cols else None

    for r_offset, row in enumerate(data_rows):
        line_no = r_offset + 2
        for c_idx, c_label in amt_cols:
            if data_dates is not None and c_idx < len(data_dates[r_offset]) and data_dates[r_offset][c_idx]:
                raise AttachmentParseError(
                    f"第 {line_no} 行显式金额列 {c_label!r} 检测到日期格式序列号，拒绝参与金额汇总"
                )
            cell_val = row[c_idx] if c_idx < len(row) else ""
            val_dec = _parse_decimal_cell(cell_val, col_label=c_label, row_no=line_no)
            col_totals[c_label] = _quant_cent(col_totals.get(c_label, Decimal("0.00")) + val_dec)
            assert amt_total is not None
            amt_total = _quant_cent(amt_total + val_dec)

        for c_idx, c_label in qty_cols:
            if data_dates is not None and c_idx < len(data_dates[r_offset]) and data_dates[r_offset][c_idx]:
                raise AttachmentParseError(
                    f"第 {line_no} 行显式数量列 {c_label!r} 检测到日期格式序列号，拒绝参与数量汇总"
                )
            cell_val = row[c_idx] if c_idx < len(row) else ""
            val_dec = _parse_decimal_cell(cell_val, col_label=c_label, row_no=line_no)
            col_totals[c_label] = _quant_cent(col_totals.get(c_label, Decimal("0.00")) + val_dec)
            assert qty_total is not None
            qty_total = _quant_cent(qty_total + val_dec)

    norm_rows = tuple(tuple(row[i] if i < len(row) else "" for i in range(len(headers))) for row in data_rows)
    return len(data_rows), headers, norm_rows, amt_total, qty_total, col_totals


def _parse_docx_content(raw_bytes: bytes) -> tuple[str, tuple[str, ...], tuple[tuple[str, ...], ...]]:
    with _safe_open_zip(raw_bytes) as zf:
        if "word/document.xml" not in zf.namelist():
            raise AttachmentParseError("DOCX 缺少 word/document.xml")
        try:
            doc_root = ET.fromstring(zf.read("word/document.xml"))
        except ET.ParseError as exc:
            raise AttachmentParseError(f"DOCX XML 解析失败: {exc}") from None

    paragraphs: list[str] = []
    tables_rows: list[list[str]] = []
    for elem in doc_root.iter():
        ltag = _local_tag(elem.tag)
        if ltag == "p":
            txt = "".join(n.text for n in elem.iter() if _local_tag(n.tag) == "t" and n.text).strip()
            if txt:
                paragraphs.append(txt)
        elif ltag == "tbl":
            for tr in elem:
                if _local_tag(tr.tag) != "tr":
                    continue
                row_vals: list[str] = []
                for tc in tr:
                    if _local_tag(tc.tag) != "tc":
                        continue
                    cell_txt = "".join(
                        n.text for n in tc.iter() if _local_tag(n.tag) == "t" and n.text
                    ).strip()
                    row_vals.append(cell_txt)
                if any(row_vals):
                    tables_rows.append(row_vals)

    headers = tuple(tables_rows[0]) if tables_rows else ()
    rows = tuple(tuple(r) for r in tables_rows[1:]) if len(tables_rows) > 1 else ()
    preview = "\n".join(paragraphs)[:4000]
    return preview, headers, rows


def _parse_pdf_content(raw_bytes: bytes) -> tuple[str, int, bool]:
    try:
        reader = PdfReader(io.BytesIO(raw_bytes))
    except Exception as exc:
        raise AttachmentParseError(f"PDF 解析失败: {exc}") from None

    page_count = len(reader.pages)
    texts: list[str] = []
    for page in reader.pages:
        t = (page.extract_text() or "").strip()
        if t:
            texts.append(t)
    joined = "\n".join(texts).strip()
    is_empty = len(joined) == 0
    return joined[:4000], page_count, is_empty


class AttachmentParser:
    """多格式附件确定性读取与显式指定列 Decimal 汇总器（严禁正则表达式猜测业务字段）。"""

    def parse_file(
        self,
        file_path: Path | str,
        *,
        amount_columns: Sequence[str | int] = (),
        quantity_columns: Sequence[str | int] = (),
    ) -> AttachmentSummary:
        p = Path(file_path)
        if not p.is_file():
            raise AttachmentParseError(f"附件文件不存在: {p}")

        size_bytes = p.stat().st_size
        if size_bytes == 0:
            raise AttachmentParseError(f"附件文件为空: {p.name}")
        max_attachment_bytes = _effective_max_attachment_bytes()
        if size_bytes > max_attachment_bytes:
            raise AttachmentParseError(
                f"附件 {p.name} 体积 {size_bytes} 字节超过限制 {max_attachment_bytes}"
            )

        suffix = p.suffix.lower()
        if suffix in _IMAGE_EXTENSIONS:
            if amount_columns or quantity_columns:
                raise AttachmentParseError("图片附件不支持按显式表格列汇总金额或数量")
            hasher = hashlib.sha256()
            with p.open("rb") as fp:
                while True:
                    chunk = fp.read(65536)
                    if not chunk:
                        break
                    hasher.update(chunk)
            sha256 = hasher.hexdigest()
            try:
                with Image.open(p) as im:
                    fmt = str(im.format or "").upper()
                    if fmt not in {"PNG", "JPEG", "WEBP"}:
                        raise AttachmentParseError(
                            f"图片附件 {p.name} 实际格式 {fmt or 'UNKNOWN'!r} 非法，仅允许 PNG/JPEG/WEBP"
                        )
                    w, h = im.size
                    if w <= 0 or h <= 0 or w > MAX_IMAGE_EDGE_PX or h > MAX_IMAGE_EDGE_PX or (w * h) > MAX_IMAGE_PIXELS:
                        raise AttachmentParseError(
                            f"图片附件 {p.name} 分辨率 {w}x{h} 超出安全上限 ({MAX_IMAGE_EDGE_PX}x{MAX_IMAGE_EDGE_PX})"
                        )
                    im.verify()
            except AttachmentParseError:
                raise
            except (Image.DecompressionBombError, UnidentifiedImageError, OSError, ValueError) as exc:
                raise AttachmentParseError(f"图片附件 {p.name} 校验失败或存在解压风险: {exc}") from None
            return AttachmentSummary(
                file_path=str(p.resolve()),
                filename=p.name,
                file_format="image",
                sha256=sha256,
                size_bytes=size_bytes,
                row_count=0,
                headers=(),
                rows=(),
                computed_total_yuan=None,
                computed_quantity_total=None,
                column_totals={},
                text_preview=f"[图片附件: {p.name} ({w}x{h})]",
                page_count=0,
                is_scanned_or_empty=False,
            )

        raw_bytes = p.read_bytes()
        sha256 = hashlib.sha256(raw_bytes).hexdigest()

        if suffix == ".csv":
            raw_rows = _parse_csv_rows(raw_bytes)
            row_count, headers, rows, amt_tot, qty_tot, col_tots = _summarize_explicit_columns(
                raw_rows,
                None,
                amount_columns=amount_columns,
                quantity_columns=quantity_columns,
            )
            preview = "\n".join(",".join(r) for r in raw_rows[:20])[:4000]
            return AttachmentSummary(
                file_path=str(p.resolve()),
                filename=p.name,
                file_format="csv",
                sha256=sha256,
                size_bytes=size_bytes,
                row_count=row_count,
                headers=headers,
                rows=rows,
                computed_total_yuan=amt_tot,
                computed_quantity_total=qty_tot,
                column_totals=col_tots,
                text_preview=preview,
            )

        if suffix == ".xlsx":
            raw_rows, date_grid = _parse_xlsx_grid(raw_bytes)
            row_count, headers, rows, amt_tot, qty_tot, col_tots = _summarize_explicit_columns(
                raw_rows,
                date_grid,
                amount_columns=amount_columns,
                quantity_columns=quantity_columns,
            )
            preview = "\n".join(" | ".join(r) for r in raw_rows[:20])[:4000]
            return AttachmentSummary(
                file_path=str(p.resolve()),
                filename=p.name,
                file_format="xlsx",
                sha256=sha256,
                size_bytes=size_bytes,
                row_count=row_count,
                headers=headers,
                rows=rows,
                computed_total_yuan=amt_tot,
                computed_quantity_total=qty_tot,
                column_totals=col_tots,
                text_preview=preview,
            )

        if suffix == ".docx":
            if amount_columns or quantity_columns:
                raise AttachmentParseError("DOCX 非标准表格附件不支持直接按显式列号汇总金额，请由人工或结构化表格提供")
            preview, headers, rows = _parse_docx_content(raw_bytes)
            return AttachmentSummary(
                file_path=str(p.resolve()),
                filename=p.name,
                file_format="docx",
                sha256=sha256,
                size_bytes=size_bytes,
                row_count=len(rows),
                headers=headers,
                rows=rows,
                computed_total_yuan=None,
                computed_quantity_total=None,
                column_totals={},
                text_preview=preview,
            )

        if suffix == ".pdf":
            if amount_columns or quantity_columns:
                raise AttachmentParseError("PDF 文本附件不支持直接按显式列汇总金额")
            preview, page_count, is_empty = _parse_pdf_content(raw_bytes)
            return AttachmentSummary(
                file_path=str(p.resolve()),
                filename=p.name,
                file_format="pdf",
                sha256=sha256,
                size_bytes=size_bytes,
                row_count=0,
                headers=(),
                rows=(),
                computed_total_yuan=None,
                computed_quantity_total=None,
                column_totals={},
                text_preview=preview,
                page_count=page_count,
                is_scanned_or_empty=is_empty,
            )

        if suffix in (".txt", ".json"):
            if amount_columns or quantity_columns:
                raise AttachmentParseError(f"{suffix.upper()} 附件不支持显式表格列汇总")
            decoded: str | None = None
            for enc in ("utf-8-sig", "gb18030"):
                try:
                    decoded = raw_bytes.decode(enc)
                    break
                except UnicodeDecodeError:
                    continue
            if decoded is None:
                raise AttachmentParseError(f"文本文件 {p.name} 编码无法识别")
            if suffix == ".json":
                try:
                    json.loads(decoded)
                except json.JSONDecodeError as exc:
                    raise AttachmentParseError(f"JSON 附件格式非法: {exc}") from None
            fmt: AttachmentFormat = "json" if suffix == ".json" else "txt"
            return AttachmentSummary(
                file_path=str(p.resolve()),
                filename=p.name,
                file_format=fmt,
                sha256=sha256,
                size_bytes=size_bytes,
                row_count=0,
                headers=(),
                rows=(),
                computed_total_yuan=None,
                computed_quantity_total=None,
                column_totals={},
                text_preview=decoded[:4000],
            )

        raise AttachmentParseError(
            f"不支持的附件格式 {suffix!r}，仅允许 .csv/.xlsx/.docx/.pdf/.txt/.json/.png/.jpg/.jpeg/.webp"
        )


@dataclass(frozen=True)
class TabularBatchData:
    """批量表格确定性读取结果（显式记录实际命中的编码/格式与表头/数据行）。"""

    file_format: Literal["csv", "xlsx"]
    detected_encoding: str
    headers: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]
    date_grid: tuple[tuple[bool, ...], ...]
    sha256: str


def parse_tabular_rows_for_batch(
    raw_bytes: bytes,
    *,
    filename: str,
    max_rows: int = 500,
) -> TabularBatchData:
    """复用 CSV/XLSX 确定性底层读取器解析批量上传表格（含编码显式探测、Zip Bomb 与行数限制）。"""
    clean_name = Path(filename or "upload").name
    suffix = Path(clean_name).suffix.lower()
    if suffix not in (".csv", ".xlsx"):
        raise AttachmentParseError(f"批量上传仅支持 .csv 或 .xlsx 文件，收到 {suffix!r}")

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if not raw_bytes:
        return TabularBatchData(
            file_format="xlsx" if suffix == ".xlsx" else "csv",
            detected_encoding="ooxml" if suffix == ".xlsx" else "",
            headers=(),
            rows=(),
            date_grid=(),
            sha256=sha256,
        )

    req_max_rows = int(max_rows)
    parse_total_cap: int | None = (MAX_TABLE_ROWS + 1) if req_max_rows > 0 else None

    if suffix == ".csv":
        raw_rows, enc = _parse_csv_rows_with_encoding(raw_bytes, max_total_rows=parse_total_cap)
        file_format: Literal["csv", "xlsx"] = "csv"
        detected_encoding = enc
        raw_dates: list[list[bool]] | None = None
    else:
        raw_rows, raw_dates = _parse_xlsx_grid(raw_bytes, max_total_rows=parse_total_cap)
        file_format = "xlsx"
        detected_encoding = "ooxml"

    if not raw_rows:
        return TabularBatchData(
            file_format=file_format,
            detected_encoding=detected_encoding,
            headers=(),
            rows=(),
            date_grid=(),
            sha256=sha256,
        )

    headers = tuple(str(c).strip() for c in raw_rows[0])
    data_raw = raw_rows[1:]
    if req_max_rows > 0:
        cap = min(MAX_TABLE_ROWS, req_max_rows)
        if len(data_raw) > cap:
            raise AttachmentParseError(f"数据行数 {len(data_raw)} 超过上限 {cap}")

    col_count = len(headers)
    norm_rows: list[tuple[str, ...]] = []
    norm_dates: list[tuple[bool, ...]] = []
    for idx, r in enumerate(data_raw):
        padded = [str(r[c]).strip() if c < len(r) else "" for c in range(col_count)]
        norm_rows.append(tuple(padded))
        if raw_dates is not None and (idx + 1) < len(raw_dates):
            dr = raw_dates[idx + 1]
            norm_dates.append(tuple(bool(dr[c]) if c < len(dr) else False for c in range(col_count)))
        else:
            norm_dates.append(tuple(False for _ in range(col_count)))

    return TabularBatchData(
        file_format=file_format,
        detected_encoding=detected_encoding,
        headers=headers,
        rows=tuple(norm_rows),
        date_grid=tuple(norm_dates),
        sha256=sha256,
    )
