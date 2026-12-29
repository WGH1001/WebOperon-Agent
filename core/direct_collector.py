# -*- coding: utf-8 -*-
"""W35 · 确定性批量直采通道（0 大模型、无实时画面）。

覆盖三个业务系统标准报表清单（`REPORT_CATALOG`，当前 25 份标准表）：
- BI 帆软 FineReport 普通报表（纯 HTTP，参数提交 + 导出）；
- BI 帆软 FineBI 仪表板（无头 Playwright 确定性操作：改日期 / 切页签 / 选区域 / 导出）；
- POS 充值消费记录（无头登录后表单接口直采）；
- EC 报表平台（无头登录后异步导出轮询下载）。

安全约束：
- 登录账密仅经 Credential Vault 受控解密进入内存，绝不落盘、绝不写日志/清单；
- 所有浏览器导航与 HTTP 请求均经 Domain Allowlist 守卫硬校验；
- 单表失败自动重试并在 manifest.json 中保留失败明细，不影响已成功文件。
"""
from __future__ import annotations

import asyncio
import calendar
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
import hashlib
import io
import json
import logging
import math
import os
from pathlib import Path
import re
import secrets
import struct
import time
from typing import Any, Awaitable, Callable, Iterable, Mapping, Sequence
from urllib.parse import quote, urljoin, urlsplit
import zipfile
from zoneinfo import ZoneInfo

import httpx

from core.browser_pool import (
    ensure_no_symlink_escape,
    resolve_chromium_executable,
    resolve_downloads_root,
    validate_download_subdir,
)
from core.credential_vault import CredentialVault, VaultAuthorizationError
from core.domain_allowlist import DomainAllowlistGuard, DomainNotAllowedError
from core.settings import AppSettings

_LOGGER = logging.getLogger(__name__)

BEIJING_TZ = ZoneInfo("Asia/Shanghai")
DEFAULT_AREA_CODE = "QY1201"
DEFAULT_REGION_NAME = "东北区域"
AREA_CODE_TO_REGION_NAME: dict[str, str] = {
    "QY1201": "东北区域",
}


def resolve_region_name(area_code: str) -> str:
    """将区域编码显式映射为业务区域名；未登记区域码直接报错，杜绝静默跨区混账。"""
    clean = str(area_code or "").strip()
    if clean in AREA_CODE_TO_REGION_NAME:
        return AREA_CODE_TO_REGION_NAME[clean]
    supported = "、".join(f"{code}({name})" for code, name in sorted(AREA_CODE_TO_REGION_NAME.items()))
    raise ValueError(f"暂不支持的区域编码 {clean!r}，当前仅支持：{supported}")
DEFAULT_BI_CREDENTIAL_ENTRY = "https://fbi.eeka.com:47797/webroot/decision"
DEFAULT_POS_CREDENTIAL_ENTRY = "https://pos.eeka.info:2022/Login/Index"
DEFAULT_EC_CREDENTIAL_ENTRY = "https://ec-console.eeka.com/workplace"

BI_BASE = "https://fbi.eeka.com:47797"
POS_BASE = "https://pos.eeka.info:2022"
EC_CONSOLE_BASE = "https://ec-console.eeka.com"
EC_API_BASE = "https://ec-api-b.eeka.com"
EC_ORIGIN = "https://ec-console.eeka.com"

_REPORT_MONTH_RE = re.compile(r"^(\d{4})-(0[1-9]|1[0-2])$")
_AREA_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{2,32}$")
_FR_SID_PATTERNS = (
    re.compile(r"FR\.SessionMgr\.register\('([^']+)'"),
    re.compile(r'var sid = "([^"]+)"'),
)

_EC_MOMENT_COLUMNS = (
    "moment_name",
    "task_time",
    "hr_code",
    "name",
    "store_code",
    "store_name",
    "publish_status",
    "publish_success_time",
    "territory",
    "region",
)
_EC_CHAT_COLUMNS = (
    "chat_name",
    "task_status_meaning",
    "task_time",
    "hr_code",
    "name",
    "store_code",
    "store_name",
    "publish_status",
    "publish_success_time",
    "territory",
    "region",
)
_EC_TASK_STORE_COLUMNS = (
    "areaMeaning",
    "officeMeaning",
    "storeName",
    "taskCode",
    "taskName",
    "taskStatusMeaning",
    "brandCode",
    "startTime",
    "endTime",
    "targetCount",
    "reachCount",
    "reachRateStr",
    "purchaseCount",
    "purchaseRateStr",
    "purchaseAmount",
    "taskProgressMeaning",
    "createdByName",
)


@dataclass(frozen=True)
class ReportSpec:
    """单张标准采集表的确定性规格。"""

    report_key: str
    name: str
    system: str  # bi_finereport | bi_finebi | pos | ec
    period: str  # current | prior
    area_policy: str  # region | all
    file_stem: str
    ext: str = ".xlsx"
    entry_id: str = ""
    engine: str = "legacy"  # legacy | v10 (FineReport)
    tab: str = ""
    filter_label: str = ""
    needs_region_filter: bool = False
    clear_filter_labels: tuple[str, ...] = ()
    date_mode: str = "range"  # range | natural_month
    requires_p_date_range: bool = False
    ec_uuid: str = ""
    ec_code: str = ""
    ec_columns: tuple[str, ...] = ()
    ec_date_filter_mode: str = "creation"  # creation | start_end | none
    notes: str = ""

    def effective_area(self, area_code: str) -> str:
        return area_code if self.area_policy == "region" else ""


REPORT_CATALOG: tuple[ReportSpec, ...] = (
    ReportSpec(
        report_key="bi_4204_current",
        name="4204-新老顾客消费行为分析-门店",
        system="bi_finereport",
        period="current",
        area_policy="region",
        file_stem="4204_新老顾客消费行为分析_门店",
        entry_id="4b5b9c2d-e5a2-4a2e-88d6-5e7957071fdc",
    ),
    ReportSpec(
        report_key="bi_4203_current",
        name="4203-新老顾客消费行为分析-区域",
        system="bi_finereport",
        period="current",
        area_policy="all",
        file_stem="4203_新老顾客消费行为分析_区域",
        entry_id="1132df65-c500-4292-874b-4d38993a5fd4",
    ),
    ReportSpec(
        report_key="bi_4302_current",
        name="4302-每日会员回购统计-主维护门店-当期",
        system="bi_finereport",
        period="current",
        area_policy="all",
        file_stem="4302_每日会员回购统计_主维护门店_当期",
        entry_id="3b9b11f6-cb6e-47ba-9197-69c842857430",
        requires_p_date_range=True,
    ),
    ReportSpec(
        report_key="bi_4302_prior",
        name="4302-每日会员回购统计-主维护门店-同期",
        system="bi_finereport",
        period="prior",
        area_policy="all",
        file_stem="4302_每日会员回购统计_主维护门店_同期",
        entry_id="3b9b11f6-cb6e-47ba-9197-69c842857430",
        requires_p_date_range=True,
    ),
    ReportSpec(
        report_key="bi_4112_current",
        name="4112-加企微及绑定商城-主维护店铺-当期",
        system="bi_finereport",
        period="current",
        area_policy="all",
        file_stem="4112_加企微及绑定商城_主维护店铺_当期",
        entry_id="95076a28-35e9-4ad4-9c09-07a783789d04",
    ),
    ReportSpec(
        report_key="bi_4112_prior",
        name="4112-加企微及绑定商城-主维护店铺-同期",
        system="bi_finereport",
        period="prior",
        area_policy="all",
        file_stem="4112_加企微及绑定商城_主维护店铺_同期",
        entry_id="95076a28-35e9-4ad4-9c09-07a783789d04",
    ),
    ReportSpec(
        report_key="bi_4113_current",
        name="4113-加企微及绑定商城-会员明细",
        system="bi_finereport",
        period="current",
        area_policy="region",
        file_stem="4113_加企微及绑定商城_会员明细",
        entry_id="dca8f5dc-0484-4cb1-802d-113be8668491",
    ),
    ReportSpec(
        report_key="bi_4113_prior",
        name="4113-加企微及绑定商城-会员明细-同期",
        system="bi_finereport",
        period="prior",
        area_policy="region",
        file_stem="4113_加企微及绑定商城_会员明细_同期",
        entry_id="dca8f5dc-0484-4cb1-802d-113be8668491",
    ),
    ReportSpec(
        report_key="bi_4411_current",
        name="4411-券使用-核销门店及券类别",
        system="bi_finereport",
        period="current",
        area_policy="region",
        file_stem="4411_券使用_核销门店及券类别",
        entry_id="c0b32fca-c361-49c5-a571-72146668f812",
        engine="v10",
    ),
    ReportSpec(
        report_key="bi_4409_current",
        name="4409-券使用-开发门店及券类别",
        system="bi_finereport",
        period="current",
        area_policy="region",
        file_stem="4409_券使用_开发门店及券类别",
        entry_id="ba9a5f9c-8eec-48d9-8635-4489410e78a1",
        engine="v10",
    ),
    ReportSpec(
        report_key="bi_4406_current",
        name="4406-礼品核销-门店",
        system="bi_finereport",
        period="current",
        area_policy="region",
        file_stem="4406_礼品核销_门店",
        entry_id="26016b2e-4e6b-4553-947b-ff8c1f43dd14",
        engine="legacy",
    ),
    ReportSpec(
        report_key="bi_4407_current",
        name="4407-礼品核销-明细",
        system="bi_finereport",
        period="current",
        area_policy="region",
        file_stem="4407_礼品核销_明细",
        entry_id="6c83ebc3-352b-4ad6-97a5-fb37a8962522",
        engine="legacy",
    ),
    ReportSpec(
        report_key="bi_4105_current",
        name="4105-新开发及消费-主维护店铺-当期",
        system="bi_finebi",
        period="current",
        area_policy="region",
        file_stem="4105_新开发及消费_主维护店铺_当期",
        entry_id="432e065e-d007-4106-8803-3460f11085f6",
        tab="新开发及消费-主维护店铺",
        filter_label="主维护区域",
        needs_region_filter=True,
    ),
    ReportSpec(
        report_key="bi_4105_prior",
        name="4105-新开发及消费-主维护店铺-同期",
        system="bi_finebi",
        period="prior",
        area_policy="region",
        file_stem="4105_新开发及消费_主维护店铺_同期",
        entry_id="432e065e-d007-4106-8803-3460f11085f6",
        tab="新开发及消费-主维护店铺",
        filter_label="主维护区域",
        needs_region_filter=True,
    ),
    ReportSpec(
        report_key="bi_4404_current",
        name="4404-充值数据仪表板",
        system="bi_finebi",
        period="current",
        area_policy="region",
        file_stem="4404_充值数据仪表板",
        entry_id="292ba593-692a-4c2f-bee7-bf0ee7a9e8df",
        filter_label="区域",
        needs_region_filter=True,
    ),
    ReportSpec(
        report_key="bi_2101_area_current",
        name="2101-销售计划达成-区域",
        system="bi_finebi",
        period="current",
        area_policy="all",
        file_stem="2101_销售计划达成_区域",
        entry_id="760500db-f0a1-4b9f-9a43-e504e39db355",
        tab="区域",
    ),
    ReportSpec(
        report_key="bi_2101_store_current",
        name="2101-销售计划达成-店铺明细",
        system="bi_finebi",
        period="current",
        area_policy="region",
        file_stem="2101_销售计划达成_店铺明细",
        entry_id="760500db-f0a1-4b9f-9a43-e504e39db355",
        tab="店铺明细",
        filter_label="渠道三级（区域）",
        needs_region_filter=True,
    ),
    ReportSpec(
        report_key="bi_2106_current",
        name="2106-商品及会员自由查询",
        system="bi_finebi",
        period="current",
        area_policy="region",
        file_stem="2106_商品及会员自由查询",
        entry_id="d5a755ec-f582-4d57-848f-e5f9bead2fce",
        filter_label="销售区域",
        needs_region_filter=True,
        clear_filter_labels=("商品品牌", "商品二级"),
    ),
    ReportSpec(
        report_key="bi_2106_prior",
        name="2106-商品及会员自由查询-同期",
        system="bi_finebi",
        period="prior",
        area_policy="region",
        file_stem="2106_商品及会员自由查询_同期",
        entry_id="d5a755ec-f582-4d57-848f-e5f9bead2fce",
        filter_label="销售区域",
        needs_region_filter=True,
        clear_filter_labels=("商品品牌", "商品二级"),
    ),
    ReportSpec(
        report_key="bi_4104_current",
        name="4104-会员资产-会员人数-消费品牌",
        system="bi_finebi",
        period="current",
        area_policy="region",
        file_stem="4104_会员资产_会员人数_消费品牌",
        entry_id="81081f3f-3bf0-469f-a52d-1c870b73a246",
        filter_label="主维护区域",
        needs_region_filter=True,
    ),
    ReportSpec(
        report_key="bi_4115_current",
        name="4115-区域积分消化",
        system="bi_finebi",
        period="current",
        area_policy="region",
        file_stem="4115_区域积分消化",
        entry_id="a0943cb6-5782-43ac-9a21-5cdc533b8445",
        tab="区域积分消化",
        filter_label="主维护区域",
        needs_region_filter=True,
        date_mode="natural_month",
    ),
    ReportSpec(
        report_key="pos_recharge_current",
        name="POS-充值消费记录查询",
        system="pos",
        period="current",
        area_policy="region",
        file_stem="POS_充值消费记录查询",
        ext=".xls",
    ),
    ReportSpec(
        report_key="ec_moment_current",
        name="EC-朋友圈执行明细",
        system="ec",
        period="current",
        area_policy="all",
        file_stem="EC_朋友圈执行明细",
        ec_uuid="3a52c8b23f8542cfb9c3cd4d688389ae",
        ec_code="O2EWCM_MOMENT_PUBLISH",
        ec_columns=_EC_MOMENT_COLUMNS,
        ec_date_filter_mode="creation",
    ),
    ReportSpec(
        report_key="ec_chat_current",
        name="EC-群发执行明细",
        system="ec",
        period="current",
        area_policy="all",
        file_stem="EC_群发执行明细",
        ec_uuid="1cd36b93eaa64b91bfe23297a18bace2",
        ec_code="O2EWCM_CHAT_PUBLISH",
        ec_columns=_EC_CHAT_COLUMNS,
        ec_date_filter_mode="creation",
    ),
    ReportSpec(
        report_key="ec_task_store_current",
        name="EC-邀约任务完成_店铺",
        system="ec",
        period="current",
        area_policy="all",
        file_stem="EC_邀约任务完成_店铺",
        ec_uuid="ea3f151e03614724b63328eb3c9bd2a0",
        ec_code="O2EWCM.TASK_STORE_REPORT",
        ec_columns=_EC_TASK_STORE_COLUMNS,
        ec_date_filter_mode="start_end",
    ),
)
CATALOG_BY_KEY: dict[str, ReportSpec] = {spec.report_key: spec for spec in REPORT_CATALOG}
SYSTEM_LABELS: dict[str, str] = {
    "bi_finereport": "BI FineReport",
    "bi_finebi": "BI FineBI",
    "pos": "POS",
    "ec": "EC",
}
CREDENTIAL_SYSTEM_MAP: dict[str, str] = {
    "bi_finereport": "bi",
    "bi_finebi": "bi",
    "pos": "pos",
    "ec": "ec",
}
EC_SYSTEMS = ("ec",)


@dataclass(frozen=True)
class CollectionPeriod:
    """目标月份推导出的确定性采集时间窗。"""

    target_month: str
    target_year: int
    target_month_num: int
    current_start: date
    current_end: date
    prior_start: date
    prior_end: date
    natural_start: date
    natural_end: date
    current_p_date_range: date
    prior_p_date_range: date

    def window_for(self, spec: ReportSpec) -> tuple[date, date]:
        if spec.date_mode == "natural_month":
            return self.natural_start, self.natural_end
        if spec.period == "prior":
            return self.prior_start, self.prior_end
        return self.current_start, self.current_end

    def p_date_range_for(self, spec: ReportSpec) -> date:
        return self.prior_p_date_range if spec.period == "prior" else self.current_p_date_range

    def to_window_dict(self) -> dict[str, str]:
        """导出供 manifest.json 与前端只读展示的精确时间窗元数据。"""
        return {
            "current_start": self.current_start.isoformat(),
            "current_end": self.current_end.isoformat(),
            "prior_start": self.prior_start.isoformat(),
            "prior_end": self.prior_end.isoformat(),
            "natural_month_end": self.natural_end.isoformat(),
        }


def _month_last_day(year: int, month: int) -> date:
    return date(year, month, calendar.monthrange(year, month)[1])


def resolve_collection_period(target_month: str, *, now: datetime | None = None) -> CollectionPeriod:
    """按北京时间计算目标月份（默认当月）的当期 / 同期 / 自然月时间窗。"""
    raw = str(target_month or "").strip()
    m = _REPORT_MONTH_RE.match(raw)
    if not m:
        raise ValueError("target_month 必须为 YYYY-MM 格式")
    year, month = int(m.group(1)), int(m.group(2))
    if year < 2000 or year > 2100:
        raise ValueError("target_month 年份超出允许范围（2000-2100）")
    if now is None:
        now_dt = datetime.now(BEIJING_TZ)
    else:
        now_dt = now if now.tzinfo is not None else now.replace(tzinfo=BEIJING_TZ)
        now_dt = now_dt.astimezone(BEIJING_TZ)
    now_ym = (now_dt.year, now_dt.month)
    target_ym = (year, month)
    if target_ym > now_ym:
        raise ValueError("target_month 不能晚于当前月份")
    month_start = date(year, month, 1)
    month_end = _month_last_day(year, month)
    if target_ym == now_ym:
        yesterday = now_dt.date() - timedelta(days=1)
        current_end = min(yesterday, month_end)
        if current_end < month_start:
            raise ValueError("当前月份尚无已结束日期可采集（今日为当月 1 号），请选择上一月")
    else:
        current_end = month_end
    prev_month_end = _month_last_day(year - 1, 12) if month == 1 else _month_last_day(year, month - 1)
    if year - 1 < 2000:
        raise ValueError("target_month 过早，无法推导去年同期")
    prior_year = year - 1
    prior_start = date(prior_year, month, 1)
    prior_month_end = _month_last_day(prior_year, month)
    if target_ym == now_ym:
        prior_end = date(prior_year, month, min(current_end.day, prior_month_end.day))
    else:
        prior_end = prior_month_end
    prior_prev_end = (
        _month_last_day(prior_year - 1, 12) if month == 1 else _month_last_day(prior_year, month - 1)
    )
    return CollectionPeriod(
        target_month=f"{year:04d}-{month:02d}",
        target_year=year,
        target_month_num=month,
        current_start=month_start,
        current_end=current_end,
        prior_start=prior_start,
        prior_end=prior_end,
        natural_start=month_start,
        natural_end=month_end,
        current_p_date_range=prev_month_end,
        prior_p_date_range=prior_prev_end,
    )


def build_output_filename(spec: ReportSpec, target_month: str, area_code: str) -> str:
    area_label = area_code if spec.area_policy == "region" else "ALL"
    return f"{spec.file_stem}_{target_month}_{area_label}{spec.ext}"


def resolve_batch_dir(
    settings: AppSettings,
    *,
    tenant_id: str,
    batch_id: str,
    subdir: str = "",
) -> tuple[Path, str]:
    """在受控下载根目录下解析 <tenant>/<[subdir/]batch_id>，始终以 batch_id 为末级防止目录覆写。"""
    clean_tenant = str(tenant_id or "").strip()
    if not re.match(r"^[A-Za-z0-9_-]+$", clean_tenant):
        raise ValueError(f"非法 tenant_id: {tenant_id!r}")
    clean_batch = str(batch_id or "").strip()
    if not re.match(r"^[A-Za-z0-9_-]+$", clean_batch):
        raise ValueError(f"非法 batch_id: {batch_id!r}")
    clean_sub = validate_download_subdir(subdir)
    if clean_sub and len(clean_sub.split("/")) > 5:
        raise ValueError("批量采集子目录层级不能超过 5 层")
    leaf = f"{clean_sub}/{clean_batch}" if clean_sub else clean_batch
    root = Path(os.path.abspath(str(resolve_downloads_root(settings))))
    tenant_dir = root / clean_tenant
    target_dir = tenant_dir / leaf
    ensure_no_symlink_escape(root, tenant_dir)
    resolved = ensure_no_symlink_escape(tenant_dir, target_dir)
    if resolved == tenant_dir.resolve():
        raise ValueError("批量采集目录不能直接指向租户根目录")
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved, f"downloads/{clean_tenant}/{leaf}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# 表格行数统计（纯标准库，零新依赖）
# ---------------------------------------------------------------------------


def _xlsx_first_sheet_path(zf: zipfile.ZipFile) -> str | None:
    names = set(zf.namelist())
    try:
        wb_xml = zf.read("xl/workbook.xml")
        rels_xml = zf.read("xl/_rels/workbook.xml.rels")
        wb_root = _xml_fromstring(wb_xml)
        sheets = [el for el in wb_root.iter() if el.tag.endswith("}sheet") or el.tag == "sheet"]
        if sheets:
            rid = None
            for k, v in sheets[0].attrib.items():
                if k.endswith("}id") or k == "r:id":
                    rid = v
                    break
            if rid:
                rels_root = _xml_fromstring(rels_xml)
                for rel in rels_root.iter():
                    if rel.attrib.get("Id") == rid:
                        target = rel.attrib.get("Target", "")
                        if target.startswith("/"):
                            cand = target.lstrip("/")
                        elif target.startswith("xl/"):
                            cand = target
                        else:
                            cand = f"xl/{target}"
                        if cand in names:
                            return cand
    except Exception:
        pass
    candidates = sorted(
        n for n in names if re.match(r"^xl/worksheets/sheet\d+\.xml$", n)
    )
    return candidates[0] if candidates else None


def _xml_fromstring(raw: bytes) -> Any:
    import xml.etree.ElementTree as ET

    return ET.fromstring(raw)


def count_xlsx_rows(data: bytes) -> int:
    """统计 .xlsx 首个工作表的数据行数（含表头行）。"""
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        sheet_path = _xlsx_first_sheet_path(zf)
        if not sheet_path:
            raise ValueError("xlsx 中未找到工作表")
        row_count = 0
        with zf.open(sheet_path) as fh:
            import xml.etree.ElementTree as ET

            for _event, elem in ET.iterparse(fh, events=("start",)):
                if elem.tag.endswith("}row") or elem.tag == "row":
                    row_count += 1
        return row_count


_CFB_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_FREESECT = 0xFFFFFFFF
_ENDOFCHAIN = 0xFFFFFFFE
_FATSECT = 0xFFFFFFFD
_DIFSECT = 0xFFFFFFFC


def _read_ole_stream(data: bytes, names: Sequence[str] = ("Workbook", "Book")) -> bytes | None:
    """最小 OLE/CFB 读取器：提取 .xls 的 Workbook 流（仅支持 v3/v4 常规结构）。"""
    if len(data) < 512 or data[:8] != _CFB_SIGNATURE:
        return None
    sector_shift = struct.unpack_from("<H", data, 0x1E)[0]
    mini_shift = struct.unpack_from("<H", data, 0x20)[0]
    if sector_shift not in (9, 12) or mini_shift not in (6, 9):
        return None
    sector_size = 1 << sector_shift
    mini_size = 1 << mini_shift
    first_dir_sector = struct.unpack_from("<I", data, 0x30)[0]
    mini_cutoff = struct.unpack_from("<I", data, 0x38)[0]
    first_minifat_sector = struct.unpack_from("<I", data, 0x3C)[0]
    first_difat_sector = struct.unpack_from("<I", data, 0x44)[0]
    num_difat_sectors = struct.unpack_from("<I", data, 0x48)[0]

    def sector_offset(sid: int) -> int:
        return 512 + sid * sector_size

    def read_sector(sid: int) -> bytes:
        off = sector_offset(sid)
        if off < 0 or off >= len(data):
            return b""
        return data[off : off + sector_size]

    difat: list[int] = list(struct.unpack_from("<109I", data, 0x4C))
    next_difat = first_difat_sector
    for _ in range(min(num_difat_sectors, 1000)):
        if next_difat in (_FREESECT, _ENDOFCHAIN):
            break
        sec = read_sector(next_difat)
        if len(sec) < sector_size:
            break
        entries = struct.unpack_from(f"<{sector_size // 4}I", sec, 0)
        difat.extend(entries[:-1])
        next_difat = entries[-1]

    fat: list[int] = []
    for fsid in difat:
        if fsid in (_FREESECT, _ENDOFCHAIN):
            continue
        sec = read_sector(fsid)
        if len(sec) < sector_size:
            continue
        fat.extend(struct.unpack_from(f"<{sector_size // 4}I", sec, 0))

    def chain_sectors(start: int, limit: int = 1_000_000) -> list[int]:
        out: list[int] = []
        cur = start
        seen: set[int] = set()
        while cur not in (_FREESECT, _ENDOFCHAIN) and cur < len(fat) and cur not in seen:
            seen.add(cur)
            out.append(cur)
            if len(out) >= limit:
                break
            cur = fat[cur]
        return out

    def read_chain(start: int) -> bytes:
        return b"".join(read_sector(s) for s in chain_sectors(start))

    dir_bytes = read_chain(first_dir_sector)
    entries: list[tuple[str, int, int, int]] = []
    for off in range(0, len(dir_bytes) - 127, 128):
        entry = dir_bytes[off : off + 128]
        name_len = struct.unpack_from("<H", entry, 64)[0]
        obj_type = entry[66]
        if obj_type == 0:
            continue
        name = entry[: max(0, name_len - 2)].decode("utf-16le", errors="ignore")
        start_sector = struct.unpack_from("<I", entry, 116)[0]
        size = struct.unpack_from("<I", entry, 120)[0]
        entries.append((name, obj_type, start_sector, size))

    root_entry = next((e for e in entries if e[1] == 5), None)
    target_entry = next((e for e in entries if e[1] == 2 and e[0] in names), None)
    if target_entry is None:
        return None
    name, _obj_type, start_sector, size = target_entry
    if size >= mini_cutoff:
        stream = read_chain(start_sector)
        return stream[:size]

    if root_entry is None:
        return None
    mini_stream = read_chain(root_entry[2])[: root_entry[3]]
    minifat_bytes = read_chain(first_minifat_sector)
    minifat = list(struct.unpack_from(f"<{len(minifat_bytes) // 4}I", minifat_bytes, 0)) if minifat_bytes else []
    out = bytearray()
    cur = start_sector
    seen: set[int] = set()
    while cur not in (_FREESECT, _ENDOFCHAIN) and cur < len(minifat) and cur not in seen:
        seen.add(cur)
        off = cur * mini_size
        out.extend(mini_stream[off : off + mini_size])
        cur = minifat[cur]
    return bytes(out[:size])


def count_biff_rows(workbook_stream: bytes) -> int:
    """统计 BIFF8 Workbook 流中所有工作表子流的 ROW 记录数。"""
    pos = 0
    total = 0
    in_worksheet = False
    length = len(workbook_stream)
    while pos + 4 <= length:
        rec_type, rec_len = struct.unpack_from("<HH", workbook_stream, pos)
        body_start = pos + 4
        body_end = body_start + rec_len
        if rec_type == 0x0809:  # BOF
            if body_end - body_start >= 4:
                dt = struct.unpack_from("<H", workbook_stream, body_start + 2)[0]
                in_worksheet = dt == 0x0010
            else:
                in_worksheet = False
        elif rec_type == 0x000A:  # EOF
            in_worksheet = False
        elif rec_type == 0x0208 and in_worksheet:  # ROW
            total += 1
        pos = body_end
    return total


def count_xls_rows(data: bytes) -> int:
    stream = _read_ole_stream(data)
    if stream is None:
        raise ValueError("无法解析 .xls 复合文档")
    return count_biff_rows(stream)


def inspect_table_bytes(data: bytes, ext: str) -> int:
    """校验导出二进制可被解析并返回数据行数（含表头行）。"""
    clean_ext = str(ext or "").lower()
    if not data:
        raise ValueError("导出文件为空")
    if clean_ext == ".xls":
        if data[:8] == _CFB_SIGNATURE:
            return count_xls_rows(data)
        if data[:4] == b"PK\x03\x04":
            return count_xlsx_rows(data)
        raise ValueError("无法识别的 .xls 文件头")
    if data[:4] != b"PK\x03\x04":
        raise ValueError("导出内容不是有效的 .xlsx 文件")
    return count_xlsx_rows(data)


# ---------------------------------------------------------------------------
# Manifest 组装与原子写入
# ---------------------------------------------------------------------------


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def compute_duration_ms(
    started_at: str | None,
    finished_at: str | None = None,
    *,
    now: datetime | None = None,
) -> int:
    """根据 ISO 时间戳计算耗时（毫秒），无法解析时返回 0。"""
    raw_start = str(started_at or "").strip()
    if not raw_start:
        return 0
    try:
        start_dt = datetime.fromisoformat(raw_start.replace("Z", "+00:00"))
        if start_dt.tzinfo is None:
            start_dt = start_dt.replace(tzinfo=timezone.utc)
    except Exception:
        return 0
    raw_end = str(finished_at or "").strip()
    if raw_end:
        try:
            end_dt = datetime.fromisoformat(raw_end.replace("Z", "+00:00"))
            if end_dt.tzinfo is None:
                end_dt = end_dt.replace(tzinfo=timezone.utc)
        except Exception:
            end_dt = now or datetime.now(timezone.utc)
    else:
        end_dt = now or datetime.now(timezone.utc)
    if end_dt.tzinfo is None:
        end_dt = end_dt.replace(tzinfo=timezone.utc)
    return max(0, int((end_dt - start_dt).total_seconds() * 1000))


def new_item_state(spec: ReportSpec, target_month: str, area_code: str) -> dict[str, Any]:
    eff_area = spec.effective_area(area_code)
    return {
        "report_key": spec.report_key,
        "name": spec.name,
        "system": spec.system,
        "system_label": SYSTEM_LABELS.get(spec.system, spec.system),
        "period": spec.period,
        "area_code": eff_area if eff_area else "ALL",
        "area_filter": eff_area,
        "filename": None,
        "size_bytes": 0,
        "sha256": None,
        "row_count": None,
        "status": "pending",
        "attempts": 0,
        "duration_ms": 0,
        "error": None,
        "note": None,
        "data_warning": None,
        "started_at": None,
        "finished_at": None,
        "target_month": target_month,
    }


def build_manifest(
    *,
    job_id: str,
    tenant_id: str,
    target_month: str,
    area_code: str,
    download_dir: str,
    items: Sequence[Mapping[str, Any]],
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    success = sum(1 for it in items if it.get("status") == "success")
    failed = sum(1 for it in items if it.get("status") == "failed")
    cancelled = sum(1 for it in items if it.get("status") == "cancelled")
    pending = sum(1 for it in items if it.get("status") not in ("success", "failed", "cancelled"))
    summary: dict[str, int] = {
        "total": len(items),
        "success": success,
        "failed": failed,
        "pending": pending,
    }
    if cancelled > 0:
        summary["cancelled"] = cancelled
    manifest: dict[str, Any] = {
        "schema_version": "w35.manifest.v1",
        "job_id": job_id,
        "tenant_id": tenant_id,
        "target_month": target_month,
        "area_code": area_code,
        "download_dir": download_dir,
        "generated_at": utc_now_iso(),
        "summary": summary,
        "reports": [dict(it) for it in items],
        "files": [dict(it) for it in items if it.get("status") == "success"],
    }
    if extra:
        manifest.update(dict(extra))
    return manifest


def write_manifest_atomic(batch_dir: Path, manifest: Mapping[str, Any]) -> Path:
    batch_dir.mkdir(parents=True, exist_ok=True)
    target = batch_dir / "manifest.json"
    tmp = batch_dir / f".manifest.{secrets.token_hex(6)}.tmp"
    payload = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    try:
        tmp.write_bytes(payload.encode("utf-8"))
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            with suppress(OSError):
                tmp.unlink()
    return target


# ---------------------------------------------------------------------------
# 安全工具
# ---------------------------------------------------------------------------


def _scrub_secrets(text: str, secrets: Iterable[str]) -> str:
    out = str(text or "")
    for sec in secrets:
        if sec and len(sec) >= 2:
            out = out.replace(sec, "***")
    out = re.sub(r"Bearer\s+[A-Za-z0-9._\-]+", "Bearer ***", out)
    out = re.sub(r"fine_auth_token=[^;\s]+", "fine_auth_token=***", out)
    out = re.sub(r"(password|passwd|token)=([^&\s]+)", r"\1=***", out, flags=re.IGNORECASE)
    if len(out) > 1200:
        out = out[:1200] + "…"
    return out


def _sanitize_url_for_error(url: str, secrets: Iterable[str] = ()) -> str:
    """脱敏页面 URL 供超时诊断使用：仅保留 scheme://host/path，剥离查询参数与凭据。"""
    raw = str(url or "").strip()
    if not raw:
        return "(empty)"
    try:
        parts = urlsplit(raw)
        if parts.scheme and parts.netloc:
            host = parts.hostname or ""
            port = f":{parts.port}" if parts.port is not None else ""
            cleaned = f"{parts.scheme}://{host}{port}{parts.path}"
        else:
            cleaned = raw.split("?", 1)[0].split("#", 1)[0]
    except Exception:
        cleaned = raw.split("?", 1)[0].split("#", 1)[0]
    return _scrub_secrets(cleaned, secrets)


async def _safe_page_diag(page: Any, secrets: Iterable[str] = ()) -> str:
    """采集脱敏后的当前 URL 与页面标题用于登录超时诊断，严禁输出账密或 Cookie。"""
    try:
        cur_url = _sanitize_url_for_error(getattr(page, "url", "") or "", secrets)
    except Exception:
        cur_url = "(unknown)"
    title = ""
    try:
        title_fn = getattr(page, "title", None)
        if callable(title_fn):
            title = str(await title_fn() or "")
    except Exception:
        title = ""
    clean_title = _scrub_secrets(title.strip()[:120], secrets)
    return f"url={cur_url}, title={clean_title!r}"


class _UrlGuard:
    """统一对浏览器导航与 HTTP 请求执行域名白名单硬校验。"""

    def __init__(self, guard: DomainAllowlistGuard, profile_id: str) -> None:
        self.guard = guard
        self.profile_id = profile_id

    def check(self, url: str, *, context: str = "api_call") -> None:
        self.guard.assert_allowed(
            url,
            profile_id=self.profile_id,
            context=context,  # type: ignore[arg-type]
            allow_auth_redirect=True,
        )


def _extract_sid(html: str) -> str | None:
    for pat in _FR_SID_PATTERNS:
        m = pat.search(html or "")
        if m:
            return m.group(1)
    return None


def _normalize_bi_entry_id(entry_id: str) -> str:
    """兼容纯 UUID 与完整 /webroot/decision/v10/entry/access/<uuid> 地址，统一归一化为 UUID。"""
    raw = str(entry_id or "").strip().rstrip("/")
    marker = "/webroot/decision/v10/entry/access/"
    if marker in raw:
        return raw.split(marker, 1)[1].split("?", 1)[0].strip("/")
    return raw


def _build_bi_entry_url(entry_id: str) -> str:
    """由 entry_id（UUID 或完整 URL）拼装 FineReport/FineBI 入口地址，避免重复拼接前缀。"""
    raw = str(entry_id or "").strip()
    if raw.startswith(("http://", "https://")):
        return raw
    return f"{BI_BASE}/webroot/decision/v10/entry/access/{raw.lstrip('/')}"


def _fr_params_for(spec: ReportSpec, period: CollectionPeriod, area_code: str) -> dict[str, Any]:
    start, end = period.window_for(spec)
    s, e = start.isoformat(), end.isoformat()
    eff_area = spec.effective_area(area_code)
    norm_entry_id = _normalize_bi_entry_id(spec.entry_id)
    if norm_entry_id == "4b5b9c2d-e5a2-4a2e-88d6-5e7957071fdc":
        return {
            "P_FORMAT_TYPE_CODE": "",
            "P_CHANNEL_CODE": "10",
            "P_AREA_CODE": eff_area,
            "P_START_DATE": s,
            "P_END_DATE": e,
            "P_TEAM_CODE": "",
            "P_SUPERVISOR_CODE": "",
            "P_SHOP_NO": "",
            "TP_CHANNEL_CODE_DEFAULT": "",
        }
    if norm_entry_id == "1132df65-c500-4292-874b-4d38993a5fd4":
        return {
            "P_FORMAT_TYPE_CODE": "",
            "P_CHANNEL_CODE": "10",
            "P_AREA_CODE": eff_area,
            "P_START_DATE": s,
            "P_END_DATE": e,
            "P_TEAM_CODE": "",
            "P_SUPERVISOR_CODE": "",
            "P_SHOP_NO": "",
            "TP_CHANNEL_CODE_DEFAULT": "",
        }
    if norm_entry_id == "3b9b11f6-cb6e-47ba-9197-69c842857430":
        return {
            "P_START_DATE": s,
            "P_END_DATE": e,
            "P_AREA_CODE": eff_area,
            "P_CHANNEL_CODE": "10",
            "P_FORMAT_TYPE_CODE": "",
            "P_TEAM_CODE": "",
            "P_SUPERVISOR_CODE": "",
            "P_SHOP_NO": "",
            "P_XF_MEMBER_BRAND_CODE": "",
            "P_DATE_RANGE": period.p_date_range_for(spec).isoformat(),
        }
    if norm_entry_id == "95076a28-35e9-4ad4-9c09-07a783789d04":
        return {
            "P_START_DATE": s,
            "P_END_DATE": e,
            "P_AREA_CODE": eff_area,
            "P_MAINTAIN_USER_CODE": "",
            "P_SHOP_NO": "",
            "P_OPERATION_STATUS_CODE": "",
        }
    if norm_entry_id == "dca8f5dc-0484-4cb1-802d-113be8668491":
        return {
            "P_START_DATE": s,
            "P_END_DATE": e,
            "P_AREA_CODE": eff_area,
            "P_MAINTAIN_USER_CODE": "",
            "P_SHOP_NO": "",
            "P_BIND_BRAND_MALL_FLAG": "",
            "P_ADD_GUIDE_WECHAT_FLAG": "",
        }
    if norm_entry_id in (
        "c0b32fca-c361-49c5-a571-72146668f812",  # 4411-券使用-核销门店及券类别
        "ba9a5f9c-8eec-48d9-8635-4489410e78a1",  # 4409-券使用-开发门店及券类别
    ):
        return {
            "P_START_DATE": s,
            "P_END_DATE": e,
            "P_AREA_CODE": eff_area,
            "P_CHANNEL_CODE": "10",
            "P_EXCHANGE_TYPE": "20",
            "P_COUPON_TEMPLET_NAME": "",
            "P_ISSUE_USER": "",
            "P_SHOP_NO": "",
            "P_ISSUE_SCENE": "",
            "P_COUPON_CATEGORY_ID": "",
        }
    if norm_entry_id == "26016b2e-4e6b-4553-947b-ff8c1f43dd14":
        return {
            "P_START_DATE": s,
            "P_END_DATE": e,
            "P_AREA_CODE": eff_area,
            "P_SHOP_NO": "",
            "P_CHANNEL_CODE": "10",
            "P_TELEPHONE": "",
            "P_SKC": "",
        }
    if norm_entry_id == "6c83ebc3-352b-4ad6-97a5-fb37a8962522":
        return {
            "P_START_DATE": s,
            "P_END_DATE": e,
            "P_AREA_CODE": eff_area,
            "P_SHOP_NO": "",
            "P_CHANNEL_CODE": "10",
            "P_TELEPHONE": "",
        }
    raise ValueError(f"未登记的 FineReport 入口: {spec.entry_id}")


async def fetch_bi_finereport_http(
    spec: ReportSpec,
    period: CollectionPeriod,
    *,
    area_code: str,
    cookies: Mapping[str, str],
    auth_token: str,
    url_guard: _UrlGuard,
    client: httpx.AsyncClient | None = None,
) -> bytes:
    """FineReport 普通报表纯 HTTP 直采：入口 sid → 参数提交 → 导出二进制。"""
    if not auth_token:
        raise ValueError("BI 会话缺少访问令牌")
    params = _fr_params_for(spec, period, area_code)
    entry_url = _build_bi_entry_url(spec.entry_id)
    url_guard.check(entry_url, context="navigation")
    url_guard.check(f"{BI_BASE}/webroot/decision/view/report", context="api_call")
    url_guard.check(f"{BI_BASE}/webroot/decision/url/report/v10/export", context="api_call")
    own_client = client is None
    cli = client or httpx.AsyncClient(verify=False, cookies=dict(cookies), timeout=180.0)
    try:
        if own_client:
            cli.cookies.update(cookies)
        resp = await cli.get(entry_url)
        if resp.status_code != 200:
            raise ValueError(f"FineReport 入口加载失败 status={resp.status_code}")
        sid = _extract_sid(resp.text)
        if not sid:
            raise ValueError("未能从报表页面解析会话标识")
        if spec.engine == "v10":
            headers = {
                "Authorization": f"Bearer {auth_token}",
                "X-Requested-With": "XMLHttpRequest",
                "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                "Origin": BI_BASE,
                "Referer": entry_url,
                "sessionid": sid,
            }
            submit_body = "__parameters__=" + quote(json.dumps(params, ensure_ascii=False))
            pr = await cli.post(
                f"{BI_BASE}/webroot/decision/url/report/v10/para/submit",
                headers=headers,
                content=submit_body.encode("utf-8"),
            )
            if pr.status_code != 200:
                raise ValueError(f"参数提交失败 status={pr.status_code}")
            er = await cli.post(
                f"{BI_BASE}/webroot/decision/url/report/v10/export",
                headers=headers,
                content=(
                    f"sessionID={quote(sid)}&format=excel&extype=simple"
                ).encode("utf-8"),
            )
        else:
            headers = {
                "Authorization": f"Bearer {auth_token}",
                "X-Requested-With": "XMLHttpRequest",
                "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                "Origin": BI_BASE,
                "Referer": entry_url,
                "sessionid": sid,
            }
            pr = await cli.post(
                f"{BI_BASE}/webroot/decision/view/report?op=fr_dialog&cmd=parameters_d",
                headers=headers,
                data={"__parameters__": json.dumps(params, ensure_ascii=False)},
            )
            if pr.status_code != 200:
                raise ValueError(f"参数提交失败 status={pr.status_code}")
            er = await cli.post(
                f"{BI_BASE}/webroot/decision/view/report",
                headers={"Authorization": f"Bearer {auth_token}"},
                data={"op": "export", "sessionID": sid, "format": "excel", "extype": "simple"},
            )
        if er.status_code != 200:
            raise ValueError(f"FineReport 导出失败 status={er.status_code}")
        if er.content[:4] != b"PK\x03\x04":
            raise ValueError("FineReport 导出内容不是有效 Excel")
        return er.content
    finally:
        if own_client:
            await cli.aclose()


def build_pos_request_json(
    period: CollectionPeriod,
    *,
    area_code: str,
    spec: ReportSpec,
    include_fixed_filters: bool = True,
) -> dict[str, Any]:
    start, end = period.window_for(spec)
    payload: dict[str, Any] = {
        "memberCardCode": "",
        "SaleOfficeCode": area_code,
        "MaintainEntityCode": "",
        "IndividualName": "",
        "SearchKey": "",
        "SalesRepUserCode": "",
        "FullName": "",
        "FMTypeCode": "",
        "accountType": "",
        "chargeCardType": "",
        "CardCategory": "",
        "Sources": "",
        "StateOfSAP": "",
        "CardNumber": "",
        "DocumentDate": f"{start.isoformat()} ~ {end.isoformat()}",
    }
    if include_fixed_filters:
        payload["FMTypeCode"] = "40"
        payload["CardCategory"] = "10"
        payload["chargeCardType"] = "0"
    return payload


async def fetch_pos_export_http(
    spec: ReportSpec,
    period: CollectionPeriod,
    *,
    area_code: str,
    cookies: Mapping[str, str],
    url_guard: _UrlGuard,
    client: httpx.AsyncClient | None = None,
) -> bytes:
    url = f"{POS_BASE}/CRMCenter/CardMaitain/ExportCardJournalDetailsRechargeV3"
    url_guard.check(url, context="api_call")
    req_json = build_pos_request_json(period, area_code=area_code, spec=spec)
    own_client = client is None
    cli = client or httpx.AsyncClient(verify=False, cookies=dict(cookies), timeout=180.0)
    try:
        if own_client:
            cli.cookies.update(cookies)
        resp = await cli.get(url, params={"requestJson": json.dumps(req_json, ensure_ascii=False)})
        if resp.status_code != 200:
            raise ValueError(f"POS 导出失败 status={resp.status_code}")
        if len(resp.content) < 200 or resp.content[:4] not in (b"\xd0\xcf\x11\xe0", b"PK\x03\x04"):
            raise ValueError("POS 导出内容不是有效表格文件")
        return resp.content
    finally:
        if own_client:
            await cli.aclose()


def _ec_filter_params(spec: ReportSpec, period: CollectionPeriod) -> dict[str, str]:
    start, end = period.window_for(spec)
    if spec.ec_date_filter_mode == "creation":
        return {
            "creationDateStart": f"{start.isoformat()} 00:00:00",
            "creationDateEnd": f"{end.isoformat()} 23:59:59",
        }
    if spec.ec_date_filter_mode == "start_end":
        # 月度邀约任务多从当月 1 号开始、次月 1 号上午结束；EC 后台按 task.start>=startTime AND task.end<=endTime 过滤
        end_plus_two = period.natural_end + timedelta(days=2)
        return {
            "startTime": f"{period.natural_start.isoformat()} 00:00:00",
            "endTime": f"{end_plus_two.isoformat()} 23:59:59",
        }
    return {}


def _url_origin(raw_url: str) -> tuple[str, str, int]:
    parts = urlsplit(raw_url)
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else (80 if scheme == "http" else 0))
    return scheme, host, port


async def _safe_http_get_with_redirects(
    cli: Any,
    url: str,
    *,
    url_guard: _UrlGuard,
    headers: Mapping[str, str] | None = None,
    params: Mapping[str, Any] | None = None,
    max_hops: int = 5,
    context: str = "api_call",
) -> Any:
    """带域名白名单逐跳校验的受控 GET：禁自动重定向、最多 5 跳、跨源剥离 Cookie/Authorization。"""
    cur_url = str(url)
    cur_headers: dict[str, str] = dict(headers or {})
    cur_params: dict[str, Any] | None = dict(params) if params is not None else None
    crossed_origin = False
    base_origin = _url_origin(cur_url)

    for _hop in range(max_hops + 1):
        url_guard.check(cur_url, context=context)
        if crossed_origin and callable(getattr(cli, "build_request", None)) and callable(getattr(cli, "send", None)):
            req = cli.build_request("GET", cur_url, headers=cur_headers or None, params=cur_params)
            req.headers.pop("cookie", None)
            req.headers.pop("authorization", None)
            resp = await cli.send(req, follow_redirects=False)
        else:
            get_kwargs: dict[str, Any] = {}
            if cur_headers:
                get_kwargs["headers"] = cur_headers
            if cur_params is not None:
                get_kwargs["params"] = cur_params
            try:
                resp = await cli.get(cur_url, follow_redirects=False, **get_kwargs)
            except TypeError:
                resp = await cli.get(cur_url, **get_kwargs)

        resp_headers = getattr(resp, "headers", None) or {}
        location = resp_headers.get("location") or resp_headers.get("Location")
        if getattr(resp, "status_code", 0) in (301, 302, 303, 307, 308) and location:
            if _hop >= max_hops:
                raise ValueError(f"EC 下载重定向次数超过上限（{max_hops} 跳）")
            next_url = urljoin(cur_url, str(location).strip())
            url_guard.check(next_url, context=context)
            next_origin = _url_origin(next_url)
            if next_origin != base_origin:
                crossed_origin = True
                cur_headers = {
                    k: v
                    for k, v in cur_headers.items()
                    if k.lower() not in ("authorization", "cookie")
                }
            cur_url = next_url
            cur_params = None
            continue
        return resp
    raise ValueError(f"EC 下载重定向次数超过上限（{max_hops} 跳）")


async def fetch_ec_report_http(
    spec: ReportSpec,
    period: CollectionPeriod,
    *,
    cookies: Mapping[str, str],
    access_token: str,
    url_guard: _UrlGuard,
    poll_interval_sec: float = 4.0,
    poll_timeout_sec: float = 150.0,
    client: httpx.AsyncClient | None = None,
) -> tuple[bytes, str | None]:
    """EC 报表导出：触发导出→异步任务轮询→受控重定向下载文件；空表自动回退全量并返回说明。"""
    if not access_token:
        raise ValueError("EC 会话缺少访问令牌")
    api_headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json, text/plain, */*",
        "Origin": EC_ORIGIN,
        "Referer": EC_ORIGIN + "/",
    }
    list_url = f"{EC_API_BASE}/hrpt/v1/2/report-requests/user"
    url_guard.check(list_url, context="api_call")
    exported_url = f"{EC_API_BASE}/hrpt/v1/2/reports/export/{spec.ec_uuid}/XLSX"
    url_guard.check(exported_url, context="api_call")
    own_client = client is None
    cli = client or httpx.AsyncClient(verify=False, cookies=dict(cookies), timeout=180.0, follow_redirects=False)
    try:
        if own_client:
            cli.cookies.update(cookies)
        cols = ",".join(spec.ec_columns)

        async def _known_request_ids() -> set[str]:
            try:
                lr = await _safe_http_get_with_redirects(
                    cli,
                    list_url,
                    url_guard=url_guard,
                    headers=api_headers,
                    params={"backPatch": "/hrpt/report-query", "page": 0, "size": 20},
                )
                if lr.status_code == 200:
                    data = lr.json()
                    return {
                        str(it.get("requestId"))
                        for it in data.get("content", []) or []
                        if it.get("requestId")
                    }
            except Exception:
                pass
            return set()

        async def _trigger_and_download(date_params: Mapping[str, str]) -> tuple[bytes | None, str | None]:
            known = await _known_request_ids()
            params: dict[str, str] = {"f-columns": cols}
            params.update({k: v for k, v in date_params.items() if v})
            ex = await _safe_http_get_with_redirects(
                cli,
                exported_url,
                url_guard=url_guard,
                headers=api_headers,
                params=params,
            )
            if ex.status_code != 200:
                raise ValueError(f"EC 导出触发失败 status={ex.status_code}")
            if ex.content[:4] == b"PK\x03\x04":
                return ex.content, None
            deadline = time.monotonic() + poll_timeout_sec
            while time.monotonic() < deadline:
                lr = await _safe_http_get_with_redirects(
                    cli,
                    list_url,
                    url_guard=url_guard,
                    headers=api_headers,
                    params={"backPatch": "/hrpt/report-query", "page": 0, "size": 20},
                )
                if lr.status_code == 200:
                    data = lr.json()
                    for it in data.get("content", []) or []:
                        rid = str(it.get("requestId") or "")
                        if (
                            it.get("reportCode") == spec.ec_code
                            and it.get("requestStatus") == "F"
                            and it.get("fileUrl")
                            and rid
                            and rid not in known
                        ):
                            file_url = str(it["fileUrl"])
                            fr = await _safe_http_get_with_redirects(
                                cli,
                                file_url,
                                url_guard=url_guard,
                                context="api_call",
                            )
                            if fr.status_code == 404:
                                fr = await _safe_http_get_with_redirects(
                                    cli,
                                    file_url,
                                    url_guard=url_guard,
                                    context="navigation",
                                )
                            if fr.status_code != 200:
                                raise ValueError(f"EC 结果文件下载失败 status={fr.status_code}")
                            if fr.content[:4] != b"PK\x03\x04":
                                raise ValueError("EC 结果文件不是有效 Excel")
                            return fr.content, None
                        if (
                            it.get("reportCode") == spec.ec_code
                            and it.get("requestStatus") in ("E", "FAIL", "FAILED")
                            and rid
                            and rid not in known
                        ):
                            raise ValueError("EC 导出任务失败")
                await asyncio.sleep(max(0.05, poll_interval_sec))
            return None, "EC 导出轮询超时"

        filtered = _ec_filter_params(spec, period)
        data, _err = await _trigger_and_download(filtered)
        note: str | None = None
        if data is None:
            raise ValueError("EC 导出未取得结果文件")
        rows = inspect_table_bytes(data, ".xlsx")
        if rows <= 1 and filtered:
            fallback_bytes, _e = await _trigger_and_download({})
            if fallback_bytes is not None:
                fb_rows = inspect_table_bytes(fallback_bytes, ".xlsx")
                if fb_rows > rows:
                    data = fallback_bytes
                    note = "日期过滤仅返回表头，已回退全量导出（manifest 标注）"
        return data, note
    finally:
        if own_client:
            await cli.aclose()


# ---------------------------------------------------------------------------
# 浏览器登录与 FineBI 确定性操作
# ---------------------------------------------------------------------------


class _BrowserGuard:
    """Playwright 网络路由硬门禁：非白名单域名请求直接 abort。"""

    @staticmethod
    async def install(context: Any, url_guard: _UrlGuard) -> list[str]:
        blocked: list[str] = []

        async def _handler(route: Any, request: Any) -> None:
            url = str(getattr(request, "url", "") or "")
            if url.startswith(("data:", "blob:", "about:", "chrome", "devtools")):
                await route.continue_()
                return
            try:
                url_guard.check(url, context="navigation")
            except DomainNotAllowedError:
                blocked.append(url[:200])
                await route.abort()
                return
            await route.continue_()

        await context.route("**/*", _handler)
        return blocked


async def _resolve_login_secrets(
    vault: CredentialVault,
    *,
    credential_id: str,
    target_url: str,
    actor_role: str,
    job_id: str,
    allowlist_guard: DomainAllowlistGuard,
) -> tuple[str, str]:
    summary = vault.get_credential_summary(credential_id)
    fields = list(summary.field_names)
    user_field = next((f for f in ("username", "account", "user", "login") if f in fields), "")
    pass_field = next((f for f in ("password", "passwd", "pwd") if f in fields), "")
    if not user_field or not pass_field:
        raise ValueError("托管账号缺少登录名/密码字段")
    username, _ = vault.resolve_secret_for_injection(
        credential_id,
        field_name=user_field,
        target_url=target_url,
        actor_role=actor_role,
        task_id=job_id,
        allowlist_guard=allowlist_guard,
    )
    password, _ = vault.resolve_secret_for_injection(
        credential_id,
        field_name=pass_field,
        target_url=target_url,
        actor_role=actor_role,
        task_id=job_id,
        allowlist_guard=allowlist_guard,
    )
    return username, password


async def _launch_browser(playwright: Any, settings: AppSettings) -> Any:
    """启动或连接浏览器：配置 browser_ws_endpoint 时连接远程 browser-farm，否则本地启动。

    远程连接由调用方 finally 中的 ``browser.close()`` 安全关闭（仅断开 WS 连接，
    不终止 browser-farm 容器进程）；本地启动支持 ``resolve_chromium_executable`` 兜底。
    """
    ws_endpoint = str(getattr(settings, "browser_ws_endpoint", "") or "").strip()
    if ws_endpoint:
        return await playwright.chromium.connect(ws_endpoint)
    args = ["--ignore-certificate-errors", "--disable-dev-shm-usage"]
    kwargs: dict[str, Any] = {"headless": bool(settings.browser_headless), "args": args}
    explicit_exe = str(getattr(settings, "browser_executable_path", "") or "").strip()
    if explicit_exe:
        kwargs["executable_path"] = explicit_exe
    else:
        default_exe = ""
        try:
            default_exe = str(playwright.chromium.executable_path or "")
        except Exception:
            default_exe = ""
        if not default_exe or not Path(default_exe).is_file():
            fallback = resolve_chromium_executable("")
            if fallback:
                kwargs["executable_path"] = fallback
    return await playwright.chromium.launch(**kwargs)


_BI_SUBMIT_SELECTOR = 'input[type="submit"], button[type="submit"], .btn-submit, #loginBtn'
_EC_LOGIN_BTN_JS = """() => { const cands=[]; for (const el of document.querySelectorAll('button,[role=button],a,span,div')) {
    const t=(el.textContent||'').trim(); if (t==='登录') { const r=el.getBoundingClientRect(); const cs=getComputedStyle(el);
    if (r.width>0 && r.height>0 && cs.visibility!=='hidden' && cs.display!=='none') cands.push({x:r.x+r.width/2,y:r.y+r.height/2,w:r.width*r.height});
} } cands.sort((a,b)=>b.w-a.w); return cands; }"""

DEFAULT_PAGE_TIMEOUT_MS = 300000
DEFAULT_LOGIN_TIMEOUT_SEC = 180.0
DEFAULT_LOGIN_MAX_ATTEMPTS = 5


async def _login_bi(
    browser: Any,
    *,
    username: str,
    password: str,
    url_guard: _UrlGuard,
    blocked_out: list[str],
    timeout_sec: float = DEFAULT_LOGIN_TIMEOUT_SEC,
    poll_interval_sec: float = 0.5,
    max_login_attempts: int = DEFAULT_LOGIN_MAX_ATTEMPTS,
    submit_stabilize_sec: float = 0.8,
    retry_backoff_sec: float = 2.0,
    page_timeout_ms: int = DEFAULT_PAGE_TIMEOUT_MS,
) -> tuple[Any, dict[str, str], str]:
    poll_step = max(0.05, float(poll_interval_sec))
    max_wait = max(0.2, float(timeout_sec))
    max_attempts = max(1, int(max_login_attempts))
    stabilize_sec = max(0.0, float(submit_stabilize_sec))
    backoff_sec = min(max(0.0, float(retry_backoff_sec)), max(0.05, max_wait))
    eff_page_ms = max(1000, int(page_timeout_ms))
    submit_wait_ms = 5000 if eff_page_ms <= 60000 else eff_page_ms
    nav_wait_ms = max(30000, eff_page_ms // 2)
    last_exc: Exception | None = None

    for attempt in range(1, max_attempts + 1):
        context = await browser.new_context(
            ignore_https_errors=True,
            viewport={"width": 1600, "height": 1000},
            locale="zh-CN",
            accept_downloads=True,
        )

        async def _extract_bi_session() -> tuple[dict[str, str], str]:
            cookies_list = await context.cookies()
            cookies = {c["name"]: c["value"] for c in cookies_list if c.get("name") and c.get("value")}
            return cookies, cookies.get("fine_auth_token", "")

        def _is_decision_logged_in(cur_url: str, token: str) -> bool:
            if not token:
                return False
            low = cur_url.lower()
            return "/decision" in low and "login" not in low

        page: Any = None
        try:
            await _BrowserGuard.install(context, url_guard)
            page = await context.new_page()
            await page.goto(
                f"{BI_BASE}/webroot/decision#/directory?activeTab=dec-tabs-homepage",
                wait_until="domcontentloaded",
                timeout=eff_page_ms,
            )
            # 兼容已登录直接跳入 /decision 的场景：轮询等待登录表单出现或已持有会话令牌
            login_form_found = False
            form_wait = min(max(25.0, max_wait * 0.6), max_wait)
            form_deadline = time.monotonic() + form_wait
            while True:
                cookies, token = await _extract_bi_session()
                cur_url = str(getattr(page, "url", "") or "")
                if _is_decision_logged_in(cur_url, token):
                    close_fn = getattr(page, "close", None)
                    if callable(close_fn):
                        with suppress(Exception):
                            await close_fn()
                    return context, cookies, token
                has_username = False
                try:
                    query_fn = getattr(page, "query_selector", None)
                    if callable(query_fn):
                        has_username = (await query_fn("#username")) is not None
                    else:
                        await page.wait_for_selector("#username", timeout=int(poll_step * 1000))
                        has_username = True
                except Exception:
                    has_username = False
                if has_username:
                    login_form_found = True
                    break
                if time.monotonic() >= form_deadline:
                    break
                await asyncio.sleep(poll_step)

            if not login_form_found:
                cookies, token = await _extract_bi_session()
                if token:
                    close_fn = getattr(page, "close", None)
                    if callable(close_fn):
                        with suppress(Exception):
                            await close_fn()
                    return context, cookies, token
                diag = await _safe_page_diag(page, (username, password))
                raise ValueError(f"BI 登录页面未就绪且未获取到会话令牌 ({diag})")

            # 等待提交按钮可点击并短暂停顿，降低并发冷启动时 CAS 表单脚本未就绪概率
            try:
                wait_fn = getattr(page, "wait_for_selector", None)
                if callable(wait_fn):
                    await wait_fn(_BI_SUBMIT_SELECTOR, state="visible", timeout=submit_wait_ms)
            except Exception:
                pass
            if stabilize_sec > 0:
                await asyncio.sleep(min(stabilize_sec, max_wait))

            await page.fill("#username", username)
            await page.fill("#password", password)
            clicked = False
            try:
                async with page.expect_navigation(wait_until="domcontentloaded", timeout=nav_wait_ms):
                    await page.click(_BI_SUBMIT_SELECTOR)
                    clicked = True
            except Exception:
                if not clicked:
                    raise

            attempt_wait = (
                max_wait
                if attempt == max_attempts
                else max(min(max_wait, 15.0), max_wait / 2.0)
            )
            deadline = time.monotonic() + attempt_wait
            while True:
                cookies, token = await _extract_bi_session()
                if token:
                    close_fn = getattr(page, "close", None)
                    if callable(close_fn):
                        with suppress(Exception):
                            await close_fn()
                    return context, cookies, token
                if time.monotonic() >= deadline:
                    break
                await asyncio.sleep(poll_step)

            diag = await _safe_page_diag(page, (username, password))
            raise ValueError(f"BI 登录后未获取到会话令牌 ({diag})")
        except asyncio.CancelledError:
            with suppress(Exception):
                await context.close()
            raise
        except Exception as exc:
            with suppress(Exception):
                await context.close()
            last_exc = exc
            if attempt < max_attempts:
                if backoff_sec > 0:
                    await asyncio.sleep(backoff_sec)
                continue
            raise

    assert last_exc is not None
    raise last_exc


async def _login_pos(
    browser: Any,
    *,
    username: str,
    password: str,
    url_guard: _UrlGuard,
    region_name: str,
    timeout_sec: float = DEFAULT_LOGIN_TIMEOUT_SEC,
    poll_interval_sec: float = 0.5,
    max_login_attempts: int = DEFAULT_LOGIN_MAX_ATTEMPTS,
    retry_backoff_sec: float = 2.0,
    page_timeout_ms: int = DEFAULT_PAGE_TIMEOUT_MS,
) -> tuple[Any, dict[str, str]]:
    poll_step = max(0.05, float(poll_interval_sec))
    max_wait = max(0.2, float(timeout_sec))
    max_attempts = max(1, int(max_login_attempts))
    backoff_sec = min(max(0.0, float(retry_backoff_sec)), max(0.05, max_wait))
    eff_page_ms = max(1000, int(page_timeout_ms))
    selector_wait_ms = 20000 if eff_page_ms <= 60000 else eff_page_ms
    last_exc: Exception | None = None

    for attempt in range(1, max_attempts + 1):
        context = await browser.new_context(
            ignore_https_errors=True,
            viewport={"width": 1500, "height": 950},
            locale="zh-CN",
            accept_downloads=True,
        )
        page: Any = None
        try:
            await _BrowserGuard.install(context, url_guard)
            page = await context.new_page()
            await page.goto(f"{POS_BASE}/Login/Index", wait_until="domcontentloaded", timeout=eff_page_ms)
            await page.wait_for_selector("#username", timeout=selector_wait_ms)
            await page.fill("#username", username)
            await page.fill("#password", password)
            await page.get_by_text("登 录", exact=False).last.click(timeout=8000)

            region_handled = False
            deadline = time.monotonic() + max_wait
            while True:
                txt = ""
                try:
                    raw_txt = await page.evaluate(
                        "() => (document.body && document.body.innerText || '').replace(/\\s+/g,' ').slice(0,600)"
                    )
                    txt = str(raw_txt or "")
                except Exception:
                    txt = ""

                if "门店区域" in txt and not region_handled:
                    await page.locator(".layui-form-select").first.click()
                    await page.wait_for_timeout(800)
                    dds = await page.locator("dd").all_inner_texts()
                    labels = [d.strip() for d in dds if d.strip()]
                    pick = region_name if any(region_name == x for x in labels) else None
                    if not pick:
                        cands = [x for x in labels if "请选择" not in x]
                        pick = cands[0] if cands else None
                    if pick:
                        await page.get_by_text(pick, exact=True).last.click()
                        await page.wait_for_timeout(500)
                        await page.get_by_text("保存", exact=True).first.click()
                    region_handled = True
                    if time.monotonic() >= deadline:
                        break
                    await asyncio.sleep(poll_step)
                    continue

                cookies_list = await context.cookies()
                cookies = {c["name"]: c["value"] for c in cookies_list if c.get("name") and c.get("value")}
                cur_url = str(getattr(page, "url", "") or "")
                on_login_page = "/login" in cur_url.lower()
                if cookies and "门店区域" not in txt and not on_login_page:
                    close_fn = getattr(page, "close", None)
                    if callable(close_fn):
                        with suppress(Exception):
                            await close_fn()
                    return context, cookies

                if time.monotonic() >= deadline:
                    break
                await asyncio.sleep(poll_step)

            diag = await _safe_page_diag(page, (username, password))
            raise ValueError(f"POS 登录后未获取到会话 Cookie ({diag})")
        except asyncio.CancelledError:
            with suppress(Exception):
                await context.close()
            raise
        except Exception as exc:
            with suppress(Exception):
                await context.close()
            last_exc = exc
            if attempt < max_attempts:
                if backoff_sec > 0:
                    await asyncio.sleep(backoff_sec)
                continue
            raise

    assert last_exc is not None
    raise last_exc


async def _login_ec(
    browser: Any,
    *,
    username: str,
    password: str,
    url_guard: _UrlGuard,
    timeout_sec: float = DEFAULT_LOGIN_TIMEOUT_SEC,
    poll_interval_sec: float = 0.5,
    max_login_attempts: int = DEFAULT_LOGIN_MAX_ATTEMPTS,
    submit_stabilize_sec: float = 0.6,
    reclick_after_sec: float = 5.0,
    retry_backoff_sec: float = 2.0,
    page_timeout_ms: int = DEFAULT_PAGE_TIMEOUT_MS,
) -> tuple[Any, dict[str, str], str]:
    poll_step = max(0.05, float(poll_interval_sec))
    max_wait = max(0.2, float(timeout_sec))
    max_attempts = max(1, int(max_login_attempts))
    stabilize_sec = max(0.0, float(submit_stabilize_sec))
    reclick_wait = max(0.05, float(reclick_after_sec))
    backoff_sec = min(max(0.0, float(retry_backoff_sec)), max(0.05, max_wait))
    eff_page_ms = max(1000, int(page_timeout_ms))
    ec_goto_ms = max(90000, eff_page_ms)
    ec_selector_ms = 45000 if eff_page_ms <= 60000 else eff_page_ms
    last_exc: Exception | None = None

    for attempt in range(1, max_attempts + 1):
        context = await browser.new_context(
            ignore_https_errors=True,
            viewport={"width": 1500, "height": 950},
            locale="zh-CN",
            accept_downloads=True,
        )
        page: Any = None
        try:
            await _BrowserGuard.install(context, url_guard)
            page = await context.new_page()
            await page.goto(f"{EC_CONSOLE_BASE}/workplace", wait_until="domcontentloaded", timeout=ec_goto_ms)
            await page.wait_for_selector('input[placeholder*="登录名"]', timeout=ec_selector_ms)
            await page.fill('input[placeholder*="登录名"]', username)
            await page.fill('input[type="password"]', password)
            if stabilize_sec > 0:
                await asyncio.sleep(min(stabilize_sec, max_wait))

            pt = await page.evaluate(_EC_LOGIN_BTN_JS)
            if not pt:
                await page.get_by_text("登录", exact=True).last.click(timeout=8000)
            else:
                await page.mouse.click(pt[0]["x"], pt[0]["y"])

            click_ts = time.monotonic()
            reclicked = False
            deadline = click_ts + max_wait
            while True:
                token = ""
                try:
                    ls = await page.evaluate("() => Object.fromEntries(Object.entries(localStorage))")
                except Exception:
                    ls = None
                if isinstance(ls, dict):
                    if isinstance(ls.get("UVYC3FE78"), str) and ls["UVYC3FE78"].strip():
                        token = ls["UVYC3FE78"].strip()
                    else:
                        for _k, v in ls.items():
                            if isinstance(v, str) and re.match(
                                r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
                                v,
                            ):
                                token = v
                                break
                if token:
                    cookies = {
                        c["name"]: c["value"]
                        for c in await context.cookies()
                        if c.get("name") and "eeka" in str(c.get("domain", ""))
                    }
                    close_fn = getattr(page, "close", None)
                    if callable(close_fn):
                        with suppress(Exception):
                            await close_fn()
                    return context, cookies, token

                # 点击后 5s 仍未取到 token 且登录按钮仍可见时，补点一次登录按钮（防偶发首次点击未触发）
                if not reclicked and (time.monotonic() - click_ts) >= reclick_wait:
                    reclicked = True
                    try:
                        retry_pt = await page.evaluate(_EC_LOGIN_BTN_JS)
                        if retry_pt:
                            await page.mouse.click(retry_pt[0]["x"], retry_pt[0]["y"])
                    except Exception:
                        pass

                if time.monotonic() >= deadline:
                    break
                await asyncio.sleep(poll_step)

            diag = await _safe_page_diag(page, (username, password))
            raise ValueError(f"EC 登录后未获取到访问令牌 ({diag})")
        except asyncio.CancelledError:
            with suppress(Exception):
                await context.close()
            raise
        except Exception as exc:
            with suppress(Exception):
                await context.close()
            last_exc = exc
            if attempt < max_attempts:
                if backoff_sec > 0:
                    await asyncio.sleep(backoff_sec)
                continue
            raise

    assert last_exc is not None
    raise last_exc


async def _click_leaf_text(
    page: Any,
    text: str,
    *,
    prefer: str = "first",
    max_y: float | None = None,
    min_y: float | None = None,
    within: str | None = None,
) -> bool:
    pt = await page.evaluate(
        """([text, prefer, maxY, minY, within]) => {
            const roots = within ? Array.from(document.querySelectorAll(within)) : [document];
            const out = [];
            for (const root of roots) {
                for (const el of root.querySelectorAll('*')) {
                    if (el.children.length > 0) continue;
                    if ((el.textContent || '').trim() !== text) continue;
                    const r = el.getBoundingClientRect();
                    const cs = getComputedStyle(el);
                    if (r.width <= 0 || r.height <= 0 || cs.visibility === 'hidden' || cs.display === 'none') continue;
                    if (maxY !== null && r.y > maxY) continue;
                    if (minY !== null && r.y < minY) continue;
                    out.push({ x: r.x + r.width / 2, y: r.y + r.height / 2 });
                }
            }
            if (!out.length) return null;
            if (prefer === 'last_y') out.sort((a,b) => b.y - a.y);
            else if (prefer === 'first_y') out.sort((a,b) => a.y - b.y);
            return out[0];
        }""",
        [text, prefer, max_y, min_y, within],
    )
    if not pt:
        return False
    await page.mouse.click(float(pt["x"]), float(pt["y"]))
    return True


_FINEBI_DATE_CONTROLS_JS = """() => {
    const out = [];
    const dateRe = /^\\d{4}-\\d{2}-\\d{2}$/;
    for (const el of document.querySelectorAll('input')) {
        const val = (el.value || '').trim();
        if (!dateRe.test(val)) continue;
        const r = el.getBoundingClientRect();
        const cs = getComputedStyle(el);
        if (r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none' && r.y <= 320) {
            out.push({ t: val, x: r.x + r.width / 2, y: r.y + r.height / 2, isInput: true });
        }
    }
    for (const el of document.querySelectorAll('*')) {
        if (el.tagName === 'INPUT' || el.children.length > 0) continue;
        const t = (el.textContent || '').trim();
        if (!dateRe.test(t)) continue;
        const r = el.getBoundingClientRect();
        const cs = getComputedStyle(el);
        if (r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none' && r.y <= 320) {
            const cx = r.x + r.width / 2;
            const cy = r.y + r.height / 2;
            const dup = out.some(item => Math.abs(item.x - cx) < 16 && Math.abs(item.y - cy) < 16);
            if (!dup) {
                out.push({ t, x: cx, y: cy, isInput: false });
            }
        }
    }
    out.sort((a, b) => (Math.abs(a.y - b.y) <= 40 ? a.x - b.x : a.y - b.y));
    return out;
}"""

_TAG_FINEBI_DATE_INPUTS_JS = """() => {
    const dateRe = /^\\d{4}-\\d{2}-\\d{2}$/;
    const matched = [];
    for (const el of document.querySelectorAll('input[data-w35-date-idx]')) {
        el.removeAttribute('data-w35-date-idx');
    }
    for (const el of document.querySelectorAll('input')) {
        const val = (el.value || '').trim();
        if (!dateRe.test(val)) continue;
        const r = el.getBoundingClientRect();
        const cs = getComputedStyle(el);
        if (r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none' && r.y <= 320) {
            matched.push({ el, x: r.x + r.width / 2, y: r.y + r.height / 2 });
        }
    }
    matched.sort((a, b) => (Math.abs(a.y - b.y) <= 40 ? a.x - b.x : a.y - b.y));
    matched.forEach((item, idx) => item.el.setAttribute('data-w35-date-idx', String(idx)));
    return matched.length;
}"""


async def _set_finebi_dates(
    page: Any,
    start: date,
    end: date,
    *,
    period: str = "current",
    settle_ms: int = 500,
) -> bool:
    """修改 FineBI 仪表板起止日期并回读校验；未生效时定位 <input> 重试 1 次，同期仍未生效则显式报错。"""
    targets = [start.isoformat(), end.isoformat()]

    async def _read_dates() -> list[dict[str, Any]]:
        res = await page.evaluate(_FINEBI_DATE_CONTROLS_JS)
        return list(res) if isinstance(res, list) else []

    def _matches(items: list[dict[str, Any]]) -> bool:
        return len(items) >= 2 and str(items[0].get("t", "")) == targets[0] and str(items[1].get("t", "")) == targets[1]

    dates = await _read_dates()
    if len(dates) < 2:
        if period == "prior":
            raise ValueError(f"未在页面找到同期日期筛选控件（期望 {targets[0]} ~ {targets[1]}）")
        return False

    if _matches(dates):
        return True

    # 第一轮：点击日期显示项并通过键盘全选输入 + Enter 提交
    for idx in range(2):
        old = str(dates[idx].get("t", ""))
        new = targets[idx]
        if old == new:
            continue
        await page.mouse.click(float(dates[idx]["x"]), float(dates[idx]["y"]))
        await page.wait_for_timeout(min(300, settle_ms))
        await page.keyboard.press("Control+A")
        await page.keyboard.type(new)
        await page.keyboard.press("Enter")
        if settle_ms > 0:
            await page.wait_for_timeout(settle_ms)

    after_first = await _read_dates()
    if _matches(after_first):
        return True

    # 第二轮：定位实际 <input> 执行 fill + Enter + 失焦重试 1 次
    tagged_count = 0
    try:
        tagged_raw = await page.evaluate(_TAG_FINEBI_DATE_INPUTS_JS)
        tagged_count = int(tagged_raw or 0)
    except Exception:
        tagged_count = 0

    locator_fn = getattr(page, "locator", None)
    cur_dates = after_first if len(after_first) >= 2 else dates
    for idx in range(2):
        new = targets[idx]
        if idx < len(cur_dates) and str(cur_dates[idx].get("t", "")) == new:
            continue
        filled_via_input = False
        if tagged_count >= 2 and callable(locator_fn):
            try:
                inp = locator_fn(f'input[data-w35-date-idx="{idx}"]').first
                await inp.fill(new)
                await inp.press("Enter")
                filled_via_input = True
            except Exception:
                filled_via_input = False
        if not filled_via_input and idx < len(cur_dates):
            await page.mouse.click(float(cur_dates[idx]["x"]), float(cur_dates[idx]["y"]))
            await page.wait_for_timeout(min(300, settle_ms))
            # 点击后控件可能动态切换为 <input>，尝试直接对当前聚焦 input 填值
            if callable(locator_fn):
                try:
                    focused_inp = locator_fn("input:focus").first
                    await focused_inp.fill(new)
                    await focused_inp.press("Enter")
                    filled_via_input = True
                except Exception:
                    filled_via_input = False
            if not filled_via_input:
                await page.keyboard.press("Control+A")
                await page.keyboard.press("Backspace")
                await page.keyboard.type(new)
                await page.keyboard.press("Enter")
        try:
            await page.evaluate(
                "() => { if (document.activeElement && typeof document.activeElement.blur === 'function') document.activeElement.blur(); }"
            )
        except Exception:
            pass
        if settle_ms > 0:
            await page.wait_for_timeout(settle_ms)

    after_retry = await _read_dates()
    if _matches(after_retry):
        return True

    actual = [str(d.get("t", "")) for d in after_retry[:2]]
    if period == "prior":
        raise ValueError(f"同期日期修改未生效：期望 {targets[0]} ~ {targets[1]}，实际 {actual}")
    _LOGGER.warning("FineBI 当期日期回读与目标不一致：期望 %s，实际 %s", targets, actual)
    return False


async def _apply_finebi_region_filter(
    page: Any,
    label: str,
    region: str,
    *,
    option_wait_sec: float = 4.0,
    poll_interval_sec: float = 0.25,
    max_open_retries: int = 1,
    settle_ms: int = 2500,
) -> str | None:
    """在 FineBI 仪表板按筛选字段标签选择目标区域并确认；支持轮询等待选项渲染、搜索过滤与最多 1 次重试展开。"""
    poll_step = max(0.05, float(poll_interval_sec))
    opt_timeout = max(0.2, float(option_wait_sec))

    async def _find_trigger() -> dict[str, Any] | None:
        return await page.evaluate(
            """(label) => {
                for (const el of document.querySelectorAll('*')) {
                    if (el.children.length > 1) continue;
                    if ((el.textContent || '').trim() !== label) continue;
                    const r0 = el.getBoundingClientRect();
                    if (r0.width <= 0 || r0.height <= 0 || r0.y > 330) continue;
                    const widget = el.closest('.bi-fit-widget') || el.closest('.bi-combo') || el.parentElement;
                    if (!widget) continue;
                    const trig = widget.querySelector('[class*="select-trigger"]') ||
                                 widget.querySelector('.bi-multi-select-trigger') ||
                                 widget.querySelector('[class*="trigger"]');
                    if (trig) {
                        const r = trig.getBoundingClientRect();
                        if (r.width > 0 && r.height > 0) return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
                    }
                    const wr = widget.getBoundingClientRect();
                    if (wr.width > 0 && wr.height > 0) return { x: wr.x + wr.width / 2, y: wr.y + wr.height * 0.68 };
                }
                return null;
            }""",
            label,
        )

    popup_js = r"""() => {
        const pops = Array.from(document.querySelectorAll('[class*="popup-view"], [class*="control-widget-popup"]'));
        let best = null;
        for (const p of pops) {
            const r = p.getBoundingClientRect();
            const cs = getComputedStyle(p);
            if (r.width < 100 || r.height < 80 || cs.display === 'none' || cs.visibility === 'hidden') continue;
            if (!best || r.width * r.height > best.area) best = { el: p, area: r.width * r.height };
        }
        return best ? best.el : null;
    }"""

    async def _wait_popup_open(wait_sec: float) -> bool:
        deadline = time.monotonic() + max(0.1, wait_sec)
        while True:
            opened = bool(
                await page.evaluate(f"""() => {{ const fn = {popup_js}; return Boolean(fn()); }}""")
            )
            if opened:
                return True
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(poll_step)

    async def _click_popup_option() -> bool:
        pt = await page.evaluate(
            """(region) => {
                const pops = Array.from(document.querySelectorAll('[class*="popup-view"], [class*="control-widget-popup"]'));
                const visible = pops.filter(p => {
                    const r = p.getBoundingClientRect();
                    const cs = getComputedStyle(p);
                    return r.width > 10 && r.height > 10 && cs.display !== 'none' && cs.visibility !== 'hidden';
                });
                for (const p of visible) {
                    for (const el of p.querySelectorAll('*')) {
                        if (el.children.length > 0) continue;
                        if ((el.textContent || '').trim() !== region) continue;
                        const r = el.getBoundingClientRect();
                        const cs = getComputedStyle(el);
                        if (r.width <= 0 || r.height <= 0 || cs.display === 'none' || cs.visibility === 'hidden') continue;
                        return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
                    }
                }
                return null;
            }""",
            region,
        )
        if not pt:
            return False
        await page.mouse.click(float(pt["x"]), float(pt["y"]))
        return True

    async def _poll_click_option(wait_sec: float) -> bool:
        deadline = time.monotonic() + max(0.1, wait_sec)
        while True:
            if await _click_popup_option():
                return True
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(poll_step)

    async def _find_search_input() -> dict[str, Any] | None:
        return await page.evaluate(
            """() => {
                const pops = Array.from(document.querySelectorAll('[class*="popup-view"], [class*="control-widget-popup"]'));
                for (const p of pops) {
                    const pr = p.getBoundingClientRect();
                    const pcs = getComputedStyle(p);
                    if (pr.width <= 10 || pr.height <= 10 || pcs.display === 'none' || pcs.visibility === 'hidden') continue;
                    for (const inp of p.querySelectorAll('input')) {
                        const r = inp.getBoundingClientRect();
                        const cs = getComputedStyle(inp);
                        if (r.width > 20 && r.height > 0 && cs.display !== 'none' && cs.visibility !== 'hidden') {
                            return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
                        }
                    }
                }
                return null;
            }"""
        )

    trigger = await _find_trigger()
    if not trigger:
        return f"未找到筛选控件「{label}」"

    clicked = False
    cleared_once = False
    for attempt in range(max(0, int(max_open_retries)) + 1):
        if attempt > 0:
            try:
                await page.keyboard.press("Escape")
            except Exception:
                pass
            await asyncio.sleep(poll_step)
            retry_trigger = await _find_trigger()
            if retry_trigger:
                trigger = retry_trigger

        await page.mouse.click(float(trigger["x"]), float(trigger["y"]))
        await _wait_popup_open(min(2.0, opt_timeout))

        # 清空已有选择（多选下拉）；清空后弹层可能自动收起，需要再次展开
        if not cleared_once:
            cleared = await page.evaluate(
                """() => {
                    const pops = Array.from(document.querySelectorAll('[class*="popup-view"], [class*="control-widget-popup"]'));
                    for (const p of pops) {
                        const r = p.getBoundingClientRect();
                        const cs = getComputedStyle(p);
                        if (r.width <= 10 || r.height <= 10 || cs.display === 'none' || cs.visibility === 'hidden') continue;
                        for (const el of p.querySelectorAll('*')) {
                            if (el.children.length > 0) continue;
                            if ((el.textContent || '').trim() !== '清空') continue;
                            const er = el.getBoundingClientRect();
                            if (er.width <= 0 || er.height <= 0) continue;
                            const btn = el.closest('[class*="button"]') || el;
                            btn.click();
                            return true;
                        }
                    }
                    return false;
                }"""
            )
            if cleared:
                cleared_once = True
                await asyncio.sleep(min(0.6, opt_timeout))
                if not await _wait_popup_open(min(1.0, opt_timeout)):
                    await page.mouse.click(float(trigger["x"]), float(trigger["y"]))
                    await _wait_popup_open(min(2.0, opt_timeout))

        # 展开弹层后轮询等待目标选项渲染（默认最长 4s）
        clicked = await _poll_click_option(opt_timeout)
        if not clicked:
            # 未直接命中且存在搜索 <input> 时输入目标区域名过滤后再轮询勾选
            search_pt = await _find_search_input()
            if search_pt:
                await page.mouse.click(float(search_pt["x"]), float(search_pt["y"]))
                try:
                    await page.keyboard.press("Control+A")
                    await page.keyboard.press("Backspace")
                except Exception:
                    pass
                await page.keyboard.type(region)
                clicked = await _poll_click_option(opt_timeout)
        if clicked:
            break

    if not clicked:
        return f"筛选下拉中未找到选项「{region}」"
    await page.wait_for_timeout(min(500, settle_ms))
    confirm_pt = await page.evaluate(
        """() => {
            const pops = Array.from(document.querySelectorAll('[class*="popup-view"], [class*="control-widget-popup"]'));
            for (const p of pops) {
                const pr = p.getBoundingClientRect();
                const pcs = getComputedStyle(p);
                if (pr.width <= 10 || pr.height <= 10 || pcs.display === 'none' || pcs.visibility === 'hidden') continue;
                for (const el of p.querySelectorAll('*')) {
                    if (el.children.length > 0) continue;
                    if ((el.textContent || '').trim() !== '确定') continue;
                    const r = el.getBoundingClientRect();
                    if (r.width <= 0 || r.height <= 0) continue;
                    return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
                }
            }
            return null;
        }"""
    )
    if confirm_pt:
        await page.mouse.click(float(confirm_pt["x"]), float(confirm_pt["y"]))
    if settle_ms > 0:
        await page.wait_for_timeout(settle_ms)
    return None


async def _clear_finebi_filter(
    page: Any,
    label: str,
    *,
    wait_sec: float = 3.0,
    poll_interval_sec: float = 0.2,
    max_retries: int = 1,
    settle_ms: int = 600,
) -> str | None:
    """清空 FineBI 指定下拉筛选控件的默认勾选（如 2106 的「商品品牌」「商品二级」），并校验变为「无限制」。"""
    poll_step = max(0.05, float(poll_interval_sec))
    timeout = max(0.2, float(wait_sec))

    async def _read_filter_widget() -> dict[str, Any] | None:
        return await page.evaluate(
            """(label) => {
                for (const el of document.querySelectorAll('*')) {
                    if (el.children.length > 1) continue;
                    if ((el.textContent || '').trim() !== label) continue;
                    const r0 = el.getBoundingClientRect();
                    if (r0.width <= 0 || r0.height <= 0 || r0.y > 330) continue;
                    const widget = el.closest('.bi-fit-widget') || el.closest('.bi-combo') || el.parentElement;
                    if (!widget) continue;
                    const trig = widget.querySelector('[class*="select-trigger"]') ||
                                 widget.querySelector('.bi-multi-select-trigger') ||
                                 widget.querySelector('[class*="trigger"]');
                    const text = (trig ? (trig.textContent || '') : (widget.textContent || '')).replace(/\\s+/g, ' ').trim();
                    const box = trig || widget;
                    const r = box.getBoundingClientRect();
                    if (r.width > 0 && r.height > 0) {
                        const cy = trig ? (r.y + r.height / 2) : (r.y + r.height * 0.68);
                        return { x: r.x + r.width / 2, y: cy, text };
                    }
                }
                return null;
            }""",
            label,
        )

    popup_open_js = """() => {
        const pops = Array.from(document.querySelectorAll('[class*="popup-view"], [class*="control-widget-popup"]'));
        for (const p of pops) {
            const r = p.getBoundingClientRect();
            const cs = getComputedStyle(p);
            if (r.width >= 100 && r.height >= 80 && cs.display !== 'none' && cs.visibility !== 'hidden') {
                return true;
            }
        }
        return false;
    }"""

    async def _wait_popup_open(sec: float) -> bool:
        deadline = time.monotonic() + max(0.1, sec)
        while True:
            if bool(await page.evaluate(popup_open_js)):
                return True
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(poll_step)

    widget = await _read_filter_widget()
    if not widget:
        return f"未找到筛选控件「{label}」"
    if "无限制" in str(widget.get("text") or ""):
        return None

    for attempt in range(max(0, int(max_retries)) + 1):
        if attempt > 0:
            try:
                await page.keyboard.press("Escape")
            except Exception:
                pass
            await asyncio.sleep(poll_step)
            refreshed = await _read_filter_widget()
            if refreshed:
                widget = refreshed
                if "无限制" in str(widget.get("text") or ""):
                    return None

        await page.mouse.click(float(widget["x"]), float(widget["y"]))
        await _wait_popup_open(min(2.0, timeout))

        cleared = bool(
            await page.evaluate(
                """() => {
                    const pops = Array.from(document.querySelectorAll('[class*="popup-view"], [class*="control-widget-popup"]'));
                    for (const p of pops) {
                        const r = p.getBoundingClientRect();
                        const cs = getComputedStyle(p);
                        if (r.width <= 10 || r.height <= 10 || cs.display === 'none' || cs.visibility === 'hidden') continue;
                        for (const el of p.querySelectorAll('*')) {
                            if (el.children.length > 0) continue;
                            if ((el.textContent || '').trim() !== '清空') continue;
                            const er = el.getBoundingClientRect();
                            if (er.width <= 0 || er.height <= 0) continue;
                            const btn = el.closest('[class*="button"]') || el;
                            btn.click();
                            return true;
                        }
                    }
                    return false;
                }"""
            )
        )
        if cleared and settle_ms > 0:
            await page.wait_for_timeout(min(300, settle_ms))

        # 若清空后弹窗仍然开启，点击「确定」提交空筛选
        if bool(await page.evaluate(popup_open_js)):
            confirm_pt = await page.evaluate(
                """() => {
                    const pops = Array.from(document.querySelectorAll('[class*="popup-view"], [class*="control-widget-popup"]'));
                    for (const p of pops) {
                        const pr = p.getBoundingClientRect();
                        const pcs = getComputedStyle(p);
                        if (pr.width <= 10 || pr.height <= 10 || pcs.display === 'none' || pcs.visibility === 'hidden') continue;
                        for (const el of p.querySelectorAll('*')) {
                            if (el.children.length > 0) continue;
                            if ((el.textContent || '').trim() !== '确定') continue;
                            const r = el.getBoundingClientRect();
                            if (r.width <= 0 || r.height <= 0) continue;
                            return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
                        }
                    }
                    return null;
                }"""
            )
            if confirm_pt:
                await page.mouse.click(float(confirm_pt["x"]), float(confirm_pt["y"]))

        verify_deadline = time.monotonic() + min(2.0, timeout)
        while True:
            after = await _read_filter_widget()
            if after and "无限制" in str(after.get("text") or ""):
                if settle_ms > 0:
                    await page.wait_for_timeout(min(400, settle_ms))
                return None
            if time.monotonic() >= verify_deadline:
                break
            await asyncio.sleep(poll_step)

    return f"清空筛选控件「{label}」后未变为无限制"


async def _wait_finebi_controls_ready(
    page: Any,
    *,
    target_texts: Sequence[str],
    check_dates: bool = True,
    max_wait_ms: int = 15000,
    poll_ms: int = 300,
    settle_ms: int = 800,
) -> bool:
    """轮询等待 FineBI 目标控件（页签/筛选标签/导出按钮或日期框）渲染完成，就绪后短暂稳定即返回。"""
    if max_wait_ms <= 0:
        return True
    labels = [str(t).strip() for t in target_texts if str(t or "").strip()]
    deadline = time.monotonic() + (max_wait_ms / 1000.0)
    poll_sec = max(0.05, poll_ms / 1000.0)
    ready = False
    while True:
        try:
            found = bool(
                await page.evaluate(
                    """([labels, checkDates]) => {
                        const dateRe = /^\\d{4}-\\d{2}-\\d{2}$/;
                        let dateHits = 0;
                        if (checkDates) {
                            for (const inp of document.querySelectorAll('input')) {
                                const v = (inp.value || '').trim();
                                if (!dateRe.test(v)) continue;
                                const r = inp.getBoundingClientRect();
                                const cs = getComputedStyle(inp);
                                if (r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none' && r.y <= 320) {
                                    dateHits += 1;
                                    if (dateHits >= 2) return true;
                                }
                            }
                        }
                        const labelSet = new Set(labels);
                        for (const el of document.querySelectorAll('*')) {
                            if (el.children.length > 0) continue;
                            const t = (el.textContent || '').trim();
                            if (!t) continue;
                            const isLabel = labelSet.has(t);
                            const isDate = checkDates && dateRe.test(t);
                            if (!isLabel && !isDate) continue;
                            const r = el.getBoundingClientRect();
                            const cs = getComputedStyle(el);
                            if (r.width <= 0 || r.height <= 0 || cs.visibility === 'hidden' || cs.display === 'none') continue;
                            if (isLabel) return true;
                            if (isDate && r.y <= 320) {
                                dateHits += 1;
                                if (dateHits >= 2) return true;
                            }
                        }
                        return false;
                    }""",
                    [labels, bool(check_dates)],
                )
            )
        except Exception:
            found = False
        if found:
            ready = True
            break
        if time.monotonic() >= deadline:
            break
        await asyncio.sleep(poll_sec)
    eff_settle = min(max(0, settle_ms), max_wait_ms)
    if eff_settle > 0:
        await page.wait_for_timeout(eff_settle)
    return ready


async def _wait_finebi_network_quiet(
    page: Any,
    *,
    max_wait_ms: int = 3500,
    settle_ms: int = 800,
) -> None:
    """短暂等待 FineBI 异步查询网络静默与渲染稳定，超时不报错。"""
    if max_wait_ms <= 0:
        return
    wait_state = getattr(page, "wait_for_load_state", None)
    if callable(wait_state):
        try:
            await wait_state("networkidle", timeout=max_wait_ms)
        except Exception:
            pass
    eff_settle = min(max(0, settle_ms), max_wait_ms)
    if eff_settle > 0:
        await page.wait_for_timeout(eff_settle)


def group_specs_by_entry_id(specs: Sequence[ReportSpec]) -> list[tuple[str, list[ReportSpec]]]:
    """按 FineBI entry_id 分组（保留原始顺序），同组内表串行、不同组可并发。"""
    groups: dict[str, list[ReportSpec]] = {}
    order: list[str] = []
    for spec in specs:
        key = spec.entry_id or spec.report_key
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(spec)
    return [(k, groups[k]) for k in order]


DEFAULT_FINEBI_MAX_CONCURRENCY = 3


async def run_finebi_grouped_specs(
    specs: Sequence[ReportSpec],
    run_one: Callable[[ReportSpec], Awaitable[None]],
    *,
    max_concurrency: int = DEFAULT_FINEBI_MAX_CONCURRENCY,
) -> None:
    """FineBI 分组并发编排：同 entry_id 组内串行防会话冲突，不同 entry_id 间受信号量限制并发。"""
    groups = group_specs_by_entry_id(specs)
    if not groups:
        return
    sem = asyncio.Semaphore(max(1, int(max_concurrency)))

    async def _run_group(group_specs: Sequence[ReportSpec]) -> None:
        async with sem:
            for spec in group_specs:
                await run_one(spec)

    await asyncio.gather(*(_run_group(group_specs) for _key, group_specs in groups))


async def _collect_finebi_dashboard(
    context: Any,
    spec: ReportSpec,
    period: CollectionPeriod,
    *,
    area_code: str,
    wait_secs: float,
    init_wait_ms: int = 15000,
    tab_wait_ms: int = 6000,
    post_filter_wait_ms: int = 3500,
    query_wait_ms: int = 6000,
    date_settle_ms: int = 500,
    page_timeout_ms: int = DEFAULT_PAGE_TIMEOUT_MS,
    temp_dir: Path | None = None,
) -> tuple[bytes, str | None]:
    page = await context.new_page()
    downloads: list[Any] = []
    page.on("download", lambda d: downloads.append(d))
    note: str | None = None
    eff_page_ms = max(1000, int(page_timeout_ms))
    eff_init_wait_ms = (
        max(init_wait_ms, min(eff_page_ms, 60000))
        if init_wait_ms > 0 and eff_page_ms > 60000
        else init_wait_ms
    )
    try:
        await page.goto(
            _build_bi_entry_url(spec.entry_id),
            wait_until="domcontentloaded",
            timeout=eff_page_ms,
        )
        # 控件就绪轮询（上限 eff_init_wait_ms，就绪后短暂稳定即继续，不再盲等）
        init_targets = [t for t in (spec.tab, "导出", "查询") if t]
        await _wait_finebi_controls_ready(
            page,
            target_texts=init_targets,
            check_dates=True,
            max_wait_ms=eff_init_wait_ms,
            settle_ms=1000,
        )
        # 必须先切目标页签并等待该页签控件渲染完成后再改日期，避免切页签重置日期筛选栏
        if spec.tab:
            ok = await _click_leaf_text(page, spec.tab, prefer="last_y")
            if not ok:
                raise ValueError(f"未找到页签「{spec.tab}」")
            if tab_wait_ms > 0:
                tab_targets = [t for t in (spec.filter_label, "查询", "导出") if t]
                await _wait_finebi_controls_ready(
                    page,
                    target_texts=tab_targets,
                    check_dates=True,
                    max_wait_ms=tab_wait_ms,
                    settle_ms=600,
                )
                await _wait_finebi_network_quiet(
                    page,
                    max_wait_ms=min(2500, tab_wait_ms),
                    settle_ms=500,
                )
        start, end = period.window_for(spec)
        await _set_finebi_dates(page, start, end, period=spec.period, settle_ms=date_settle_ms)
        if spec.needs_region_filter and spec.filter_label:
            region_label = AREA_CODE_TO_REGION_NAME.get(area_code, DEFAULT_REGION_NAME)
            err = await _apply_finebi_region_filter(page, spec.filter_label, region_label)
            if err:
                raise ValueError(err)
            if post_filter_wait_ms > 0:
                await _wait_finebi_network_quiet(
                    page,
                    max_wait_ms=post_filter_wait_ms,
                    settle_ms=700,
                )
        for clear_label in spec.clear_filter_labels:
            err = await _clear_finebi_filter(
                page,
                clear_label,
                settle_ms=min(600, max(0, post_filter_wait_ms)),
            )
            if err:
                raise ValueError(err)
            if post_filter_wait_ms > 0:
                await _wait_finebi_network_quiet(
                    page,
                    max_wait_ms=min(2000, post_filter_wait_ms),
                    settle_ms=400,
                )
        if await _click_leaf_text(page, "查询", prefer="first", max_y=400):
            if query_wait_ms > 0:
                await _wait_finebi_network_quiet(
                    page,
                    max_wait_ms=query_wait_ms,
                    settle_ms=800,
                )
                await _wait_finebi_controls_ready(
                    page,
                    target_texts=("导出",),
                    check_dates=False,
                    max_wait_ms=min(4000, query_wait_ms),
                    settle_ms=400,
                )
        if not await _click_leaf_text(page, "导出", prefer="first_y"):
            raise ValueError("未找到导出按钮")
        await page.wait_for_timeout(min(900, max(50, date_settle_ms * 2)))
        if not await _click_leaf_text(page, "导出Excel", prefer="first"):
            if not await _click_leaf_text(page, "Excel", prefer="first"):
                raise ValueError("未找到导出 Excel 菜单项")
        deadline = time.monotonic() + max(10.0, wait_secs)
        while time.monotonic() < deadline and not downloads:
            await page.wait_for_timeout(500)
        if not downloads:
            raise ValueError("等待导出文件下载超时")
        download = downloads[0]
        tmp_root = (
            temp_dir
            if (temp_dir is not None and temp_dir.exists() and temp_dir.is_dir())
            else Path(os.environ.get("TEMP", "/tmp"))
        )
        tmp_path = tmp_root / f".w35_{spec.report_key}_{secrets.token_hex(6)}.part"
        try:
            await download.save_as(str(tmp_path))
            data = tmp_path.read_bytes()
        finally:
            if tmp_path.exists():
                with suppress(OSError):
                    tmp_path.unlink()
        return data, note
    finally:
        try:
            await page.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 批量编排
# ---------------------------------------------------------------------------


def _normalize_spec_result(raw_result: Any) -> tuple[bytes, str | None]:
    """兼容单值 bytes（如 FineReport/POS HTTP 导出）与 (bytes, note) 二元组返回。"""
    if isinstance(raw_result, (bytes, bytearray, memoryview)):
        return bytes(raw_result), None
    if isinstance(raw_result, tuple) and len(raw_result) == 2:
        data_part, note_part = raw_result
        if isinstance(data_part, (bytes, bytearray, memoryview)):
            return bytes(data_part), (str(note_part) if note_part is not None else None)
    raise ValueError(f"采集器返回格式异常: {type(raw_result).__name__}")


DEFAULT_REPORT_MAX_ATTEMPTS = 3
DEFAULT_RETRY_BACKOFF_SEC: tuple[float, ...] = (5.0, 15.0)


def parse_retry_delays_sec(
    raw: str | Sequence[float | int] | None,
    *,
    default: tuple[float, ...] = DEFAULT_RETRY_BACKOFF_SEC,
) -> tuple[float, ...]:
    """解析逗号分隔或序列形式的非负重试退避秒数；空输入回落至默认值。"""
    if raw is None:
        return default
    if isinstance(raw, str):
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        if not parts:
            return default
        parsed: list[float] = []
        for part in parts:
            val = float(part)
            if not math.isfinite(val) or val < 0.0:
                raise ValueError(f"重试退避秒数必须为非负有限数，收到: {raw!r}")
            parsed.append(val)
        return tuple(parsed)
    parsed_seq: list[float] = []
    for item in raw:
        val = float(item)
        if not math.isfinite(val) or val < 0.0:
            raise ValueError(f"重试退避秒数必须为非负有限数，收到: {item!r}")
        parsed_seq.append(val)
    return tuple(parsed_seq) if parsed_seq else default


def resolve_bulk_collect_retry_options(
    settings: AppSettings | None,
    *,
    max_attempts: int | None = None,
    retry_backoff_sec: str | Sequence[float | int] | None = None,
) -> tuple[int, tuple[float, ...]]:
    """解析单表最大尝试次数与递增退避间隔：显式传参优先，否则回落到 AppSettings 配置。"""
    eff_max = (
        max(1, int(max_attempts))
        if max_attempts is not None
        else max(1, int(getattr(settings, "bulk_collect_report_max_attempts", DEFAULT_REPORT_MAX_ATTEMPTS)))
    )
    raw_backoff = (
        retry_backoff_sec
        if retry_backoff_sec is not None
        else getattr(settings, "bulk_collect_retry_backoff_sec", None)
    )
    eff_backoff = parse_retry_delays_sec(raw_backoff, default=DEFAULT_RETRY_BACKOFF_SEC)
    return eff_max, eff_backoff


def resolve_bulk_collect_runtime_options(
    settings: AppSettings | None,
    *,
    serial_systems: bool | None = None,
    finebi_max_concurrency: int | None = None,
    page_timeout_ms: int | None = None,
    login_timeout_sec: float | None = None,
    login_max_attempts: int | None = None,
) -> dict[str, Any]:
    """解析批量直采运行时参数：显式传参优先，否则回落到 AppSettings 环境变量值与默认口径。"""
    eff_serial = (
        bool(serial_systems)
        if serial_systems is not None
        else bool(getattr(settings, "bulk_collect_serial_systems", False))
    )
    eff_finebi = (
        max(1, int(finebi_max_concurrency))
        if finebi_max_concurrency is not None
        else max(1, int(getattr(settings, "bulk_collect_finebi_concurrency", DEFAULT_FINEBI_MAX_CONCURRENCY)))
    )
    eff_page_ms = (
        max(1000, int(page_timeout_ms))
        if page_timeout_ms is not None
        else max(1000, int(getattr(settings, "bulk_collect_page_timeout_ms", DEFAULT_PAGE_TIMEOUT_MS)))
    )
    eff_login_sec = (
        max(0.2, float(login_timeout_sec))
        if login_timeout_sec is not None
        else max(0.2, float(getattr(settings, "bulk_collect_login_timeout_sec", DEFAULT_LOGIN_TIMEOUT_SEC)))
    )
    eff_login_attempts = (
        max(1, int(login_max_attempts))
        if login_max_attempts is not None
        else max(1, int(getattr(settings, "bulk_collect_login_max_attempts", DEFAULT_LOGIN_MAX_ATTEMPTS)))
    )
    return {
        "serial_systems": eff_serial,
        "finebi_max_concurrency": eff_finebi,
        "page_timeout_ms": eff_page_ms,
        "login_timeout_sec": eff_login_sec,
        "login_max_attempts": eff_login_attempts,
    }


async def run_collect_batch(
    *,
    settings: AppSettings,
    vault: CredentialVault,
    allowlist_guard: DomainAllowlistGuard,
    tenant_id: str,
    actor_role: str,
    job_id: str,
    target_month: str,
    area_code: str,
    credentials: Mapping[str, str],
    batch_dir: Path,
    download_dir: str,
    progress_cb: Callable[[dict[str, Any]], None] | None = None,
    max_attempts: int | None = None,
    retry_backoff_sec: str | Sequence[float | int] | None = None,
    finebi_wait_secs: float = 120.0,
    finebi_max_concurrency: int | None = None,
    serial_systems: bool | None = None,
    page_timeout_ms: int | None = None,
    login_timeout_sec: float | None = None,
    login_max_attempts: int | None = None,
    login_stagger_sec: float = 1.5,
    ec_poll_interval_sec: float = 4.0,
    ec_poll_timeout_sec: float = 150.0,
    now: datetime | None = None,
    only_report_keys: Sequence[str] | None = None,
    initial_items: Sequence[Mapping[str, Any]] | None = None,
    manifest_extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """执行一次标准表直采（按 REPORT_CATALOG 全量或按 only_report_keys 增量重试）并返回 manifest。"""
    eff_max_attempts, eff_retry_backoff = resolve_bulk_collect_retry_options(
        settings,
        max_attempts=max_attempts,
        retry_backoff_sec=retry_backoff_sec,
    )
    runtime_opts = resolve_bulk_collect_runtime_options(
        settings,
        serial_systems=serial_systems,
        finebi_max_concurrency=finebi_max_concurrency,
        page_timeout_ms=page_timeout_ms,
        login_timeout_sec=login_timeout_sec,
        login_max_attempts=login_max_attempts,
    )
    eff_serial_systems: bool = runtime_opts["serial_systems"]
    eff_finebi_concurrency: int = runtime_opts["finebi_max_concurrency"]
    eff_page_timeout_ms: int = runtime_opts["page_timeout_ms"]
    eff_login_timeout_sec: float = runtime_opts["login_timeout_sec"]
    eff_login_max_attempts: int = runtime_opts["login_max_attempts"]
    batch_started_at = utc_now_iso()
    batch_t0 = time.monotonic()
    period = resolve_collection_period(target_month, now=now)
    target_keys: set[str] = (
        {str(k) for k in only_report_keys if str(k) in CATALOG_BY_KEY}
        if only_report_keys is not None
        else {spec.report_key for spec in REPORT_CATALOG}
    )
    prev_by_key: dict[str, Mapping[str, Any]] = {}
    if initial_items:
        for it in initial_items:
            rk = str(it.get("report_key") or "")
            if rk:
                prev_by_key[rk] = it

    items: list[dict[str, Any]] = []
    for spec in REPORT_CATALOG:
        if spec.report_key not in target_keys and spec.report_key in prev_by_key:
            items.append(dict(prev_by_key[spec.report_key]))
        else:
            items.append(new_item_state(spec, period.target_month, area_code))
    item_index = {it["report_key"]: idx for idx, it in enumerate(items)}
    state_lock = asyncio.Lock()
    secrets_in_memory: list[str] = []

    base_manifest_extra: dict[str, Any] = dict(manifest_extra or {})
    base_manifest_extra.setdefault("period_window", period.to_window_dict())

    def _snapshot_manifest(extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
        merged_extra = dict(base_manifest_extra)
        if extra:
            merged_extra.update(dict(extra))
        return build_manifest(
            job_id=job_id,
            tenant_id=tenant_id,
            target_month=period.target_month,
            area_code=area_code,
            download_dir=download_dir,
            items=items,
            extra=merged_extra,
        )

    async def _emit(idx: int) -> None:
        snap = dict(items[idx])
        if progress_cb is not None:
            try:
                progress_cb(snap)
            except Exception:
                pass
        try:
            write_manifest_atomic(batch_dir, _snapshot_manifest())
        except Exception as exc:
            _LOGGER.warning("写入采集清单失败: %s", type(exc).__name__)

    async def _run_spec(
        spec: ReportSpec,
        executor_fn: Callable[[], Awaitable[bytes | tuple[bytes, str | None]]],
    ) -> None:
        idx = item_index[spec.report_key]
        t0 = time.monotonic()
        last_err = ""
        for attempt in range(1, eff_max_attempts + 1):
            async with state_lock:
                items[idx]["status"] = "running"
                items[idx]["attempts"] = attempt
                items[idx]["started_at"] = utc_now_iso()
                items[idx]["error"] = None
            await _emit(idx)
            try:
                data, note = _normalize_spec_result(await executor_fn())
                rows = inspect_table_bytes(data, spec.ext)
                if rows <= 0:
                    raise ValueError("导出结果为空表（0 行）")
                filename = build_output_filename(spec, period.target_month, area_code)
                target_path = batch_dir / filename
                tmp_path = batch_dir / f".{filename}.{secrets.token_hex(4)}.tmp"
                try:
                    tmp_path.write_bytes(data)
                    os.replace(tmp_path, target_path)
                finally:
                    if tmp_path.exists():
                        with suppress(OSError):
                            tmp_path.unlink()
                digest = sha256_bytes(data)
                data_warning = "EMPTY_DATA_ROWS" if rows <= 1 else None
                async with state_lock:
                    items[idx].update(
                        {
                            "filename": filename,
                            "size_bytes": len(data),
                            "sha256": digest,
                            "row_count": rows,
                            "status": "success",
                            "note": note,
                            "data_warning": data_warning,
                            "duration_ms": int((time.monotonic() - t0) * 1000),
                            "finished_at": utc_now_iso(),
                        }
                    )
                await _emit(idx)
                return
            except Exception as exc:
                last_err = _scrub_secrets(f"{type(exc).__name__}: {exc}", secrets_in_memory)
                if attempt < eff_max_attempts:
                    delay_sec = (
                        eff_retry_backoff[min(attempt - 1, len(eff_retry_backoff) - 1)]
                        if eff_retry_backoff
                        else 0.0
                    )
                    if delay_sec > 0.0:
                        await asyncio.sleep(delay_sec)
        async with state_lock:
            items[idx].update(
                {
                    "status": "failed",
                    "error": last_err,
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                    "finished_at": utc_now_iso(),
                }
            )
        await _emit(idx)

    async def _fail_system(system: str, message: str, keys: Sequence[str] | None = None) -> None:
        key_filter = set(keys) if keys is not None else target_keys
        targets = [s for s in REPORT_CATALOG if s.system == system and s.report_key in key_filter]
        for spec in targets:
            idx = item_index[spec.report_key]
            async with state_lock:
                if items[idx]["status"] in ("success",):
                    continue
                items[idx].update(
                    {
                        "status": "failed",
                        "attempts": max(1, int(items[idx].get("attempts") or 0)),
                        "error": _scrub_secrets(message, secrets_in_memory),
                        "finished_at": utc_now_iso(),
                    }
                )
            await _emit(idx)

    if not target_keys:
        manifest = _snapshot_manifest(extra={"finished_at": utc_now_iso()})
        write_manifest_atomic(batch_dir, manifest)
        return manifest

    # 凭据绑定校验（不落盘、不入日志）
    cred_for_system: dict[str, str] = {}
    for sys_key, cred_slot in CREDENTIAL_SYSTEM_MAP.items():
        cid = str(credentials.get(cred_slot, "") or "").strip()
        cred_for_system[sys_key] = cid
    bi_cred = cred_for_system["bi_finereport"]
    pos_cred = cred_for_system["pos"]
    ec_cred = cred_for_system["ec"]
    missing_msg = "缺少系统托管账号绑定"

    fr_specs = [s for s in REPORT_CATALOG if s.system == "bi_finereport" and s.report_key in target_keys]
    finebi_specs = [s for s in REPORT_CATALOG if s.system == "bi_finebi" and s.report_key in target_keys]
    pos_specs = [s for s in REPORT_CATALOG if s.system == "pos" and s.report_key in target_keys]
    ec_specs = [s for s in REPORT_CATALOG if s.system == "ec" and s.report_key in target_keys]

    try:
        from playwright.async_api import async_playwright
    except Exception:
        await _fail_system("bi_finereport", "浏览器驱动不可用")
        await _fail_system("bi_finebi", "浏览器驱动不可用")
        await _fail_system("pos", "浏览器驱动不可用")
        await _fail_system("ec", "浏览器驱动不可用")
        manifest = _snapshot_manifest(extra={"finished_at": utc_now_iso()})
        write_manifest_atomic(batch_dir, manifest)
        return manifest

    async with async_playwright() as p:
        browser = None
        try:
            browser = await _launch_browser(p, settings)
        except Exception as exc:
            msg = _scrub_secrets(f"浏览器启动失败: {type(exc).__name__}", secrets_in_memory)
            for sys_key in ("bi_finereport", "bi_finebi", "pos", "ec"):
                await _fail_system(sys_key, msg)
            manifest = _snapshot_manifest(extra={"finished_at": utc_now_iso()})
            write_manifest_atomic(batch_dir, manifest)
            return manifest

        async def _run_bi() -> None:
            if not fr_specs and not finebi_specs:
                return
            if not bi_cred:
                await _fail_system("bi_finereport", missing_msg)
                await _fail_system("bi_finebi", missing_msg)
                return
            url_guard = _UrlGuard(allowlist_guard, "")
            try:
                summary = vault.get_credential_summary(bi_cred)
                url_guard.profile_id = summary.allowlist_profile_id
                url_guard.check(DEFAULT_BI_CREDENTIAL_ENTRY, context="navigation")
                # 动态获取凭据与授权校验；失败时两个 BI 子系统统一标失败
                username, password = await _resolve_login_secrets(
                    vault,
                    credential_id=bi_cred,
                    target_url=DEFAULT_BI_CREDENTIAL_ENTRY,
                    actor_role=actor_role,
                    job_id=job_id,
                    allowlist_guard=allowlist_guard,
                )
                secrets_in_memory.extend([username, password])
                context, cookies, token = await _login_bi(
                    browser,
                    username=username,
                    password=password,
                    url_guard=url_guard,
                    blocked_out=[],
                    timeout_sec=eff_login_timeout_sec,
                    max_login_attempts=eff_login_max_attempts,
                    page_timeout_ms=eff_page_timeout_ms,
                )
            except Exception as exc:
                await _fail_system("bi_finereport", f"BI 登录失败: {type(exc).__name__}: {exc}")
                await _fail_system("bi_finebi", f"BI 登录失败: {type(exc).__name__}: {exc}")
                return

            try:
                # 仅重采 FineReport（无 FineBI 仪表板）时，登录取票后立即关闭 context 释放浏览器内存
                if not finebi_specs and context is not None:
                    with suppress(Exception):
                        await context.close()
                    context = None

                # FineReport 纯 HTTP 并发与 FineBI 按 entry_id 分组并发（弱网串行模式下依次执行）
                async def _run_all_fr() -> None:
                    if not fr_specs:
                        return
                    sem = asyncio.Semaphore(max(1, min(4, len(fr_specs))))
                    async with httpx.AsyncClient(verify=False, cookies=cookies, timeout=180.0) as http_cli:
                        async def _run_fr(spec: ReportSpec) -> None:
                            async with sem:
                                await _run_spec(
                                    spec,
                                    lambda sp=spec: fetch_bi_finereport_http(
                                        sp,
                                        period,
                                        area_code=area_code,
                                        cookies=cookies,
                                        auth_token=token,
                                        url_guard=url_guard,
                                        client=http_cli,
                                    ),
                                )

                        await asyncio.gather(*(_run_fr(s) for s in fr_specs))

                async def _run_all_finebi() -> None:
                    if not finebi_specs:
                        return
                    await run_finebi_grouped_specs(
                        finebi_specs,
                        lambda sp: _run_spec(
                            sp,
                            lambda s=sp: _collect_finebi_dashboard(
                                context,
                                s,
                                period,
                                area_code=area_code,
                                wait_secs=finebi_wait_secs,
                                page_timeout_ms=eff_page_timeout_ms,
                                temp_dir=batch_dir,
                            ),
                        ),
                        max_concurrency=eff_finebi_concurrency,
                    )

                if eff_serial_systems:
                    await _run_all_fr()
                    await _run_all_finebi()
                else:
                    bi_subtasks = [
                        asyncio.create_task(_run_all_fr()),
                        asyncio.create_task(_run_all_finebi()),
                    ]
                    try:
                        await asyncio.gather(*bi_subtasks)
                    except asyncio.CancelledError:
                        for t in bi_subtasks:
                            if not t.done():
                                t.cancel()
                        await asyncio.gather(*bi_subtasks, return_exceptions=True)
                        raise
            finally:
                if context is not None:
                    with suppress(Exception):
                        await context.close()

        async def _run_pos() -> None:
            if not pos_specs:
                return
            if not pos_cred:
                await _fail_system("pos", missing_msg)
                return
            url_guard = _UrlGuard(allowlist_guard, "")
            context: Any = None
            try:
                summary = vault.get_credential_summary(pos_cred)
                url_guard.profile_id = summary.allowlist_profile_id
                url_guard.check(DEFAULT_POS_CREDENTIAL_ENTRY, context="navigation")
                username, password = await _resolve_login_secrets(
                    vault,
                    credential_id=pos_cred,
                    target_url=DEFAULT_POS_CREDENTIAL_ENTRY,
                    actor_role=actor_role,
                    job_id=job_id,
                    allowlist_guard=allowlist_guard,
                )
                secrets_in_memory.extend([username, password])
                context, cookies = await _login_pos(
                    browser,
                    username=username,
                    password=password,
                    url_guard=url_guard,
                    region_name=AREA_CODE_TO_REGION_NAME.get(area_code, DEFAULT_REGION_NAME),
                    timeout_sec=eff_login_timeout_sec,
                    max_login_attempts=eff_login_max_attempts,
                    page_timeout_ms=eff_page_timeout_ms,
                )
            except Exception as exc:
                await _fail_system("pos", f"POS 登录失败: {type(exc).__name__}: {exc}")
                return
            # 取到 Cookie 后立即释放浏览器 context，避免占用 2GB browser-farm 内存
            if context is not None:
                with suppress(Exception):
                    await context.close()
                context = None
            async with httpx.AsyncClient(verify=False, cookies=cookies, timeout=180.0) as http_cli:
                for spec in pos_specs:
                    await _run_spec(
                        spec,
                        lambda sp=spec: fetch_pos_export_http(
                            sp,
                            period,
                            area_code=area_code,
                            cookies=cookies,
                            url_guard=url_guard,
                            client=http_cli,
                        ),
                    )

        async def _run_ec() -> None:
            if not ec_specs:
                return
            if not ec_cred:
                await _fail_system("ec", missing_msg)
                return
            url_guard = _UrlGuard(allowlist_guard, "")
            context: Any = None
            try:
                summary = vault.get_credential_summary(ec_cred)
                url_guard.profile_id = summary.allowlist_profile_id
                url_guard.check(DEFAULT_EC_CREDENTIAL_ENTRY, context="navigation")
                username, password = await _resolve_login_secrets(
                    vault,
                    credential_id=ec_cred,
                    target_url=DEFAULT_EC_CREDENTIAL_ENTRY,
                    actor_role=actor_role,
                    job_id=job_id,
                    allowlist_guard=allowlist_guard,
                )
                secrets_in_memory.extend([username, password])
                context, cookies, token = await _login_ec(
                    browser,
                    username=username,
                    password=password,
                    url_guard=url_guard,
                    timeout_sec=eff_login_timeout_sec,
                    max_login_attempts=eff_login_max_attempts,
                    page_timeout_ms=eff_page_timeout_ms,
                )
            except Exception as exc:
                await _fail_system("ec", f"EC 登录失败: {type(exc).__name__}: {exc}")
                return

            # 取到 Cookie 与 Token 后立即释放浏览器 context，进入受控 HTTP 下载阶段
            if context is not None:
                with suppress(Exception):
                    await context.close()
                context = None
            async with httpx.AsyncClient(
                verify=False,
                cookies=cookies,
                timeout=180.0,
                follow_redirects=False,
            ) as http_cli:
                ec_sem = asyncio.Semaphore(2)

                async def _run_one(spec: ReportSpec) -> None:
                    async with ec_sem:
                        await _run_spec(
                            spec,
                            lambda sp=spec: fetch_ec_report_http(
                                sp,
                                period,
                                cookies=cookies,
                                access_token=token,
                                url_guard=url_guard,
                                poll_interval_sec=ec_poll_interval_sec,
                                poll_timeout_sec=ec_poll_timeout_sec,
                                client=http_cli,
                            ),
                        )

                await asyncio.gather(*(_run_one(s) for s in ec_specs))

        if eff_serial_systems:
            try:
                await _run_bi()
                await _run_pos()
                await _run_ec()
            finally:
                try:
                    await browser.close()
                except Exception:
                    pass
        else:
            stagger = max(0.0, float(login_stagger_sec))
            active_order = [
                name
                for name, has_work in (
                    ("bi", bool(fr_specs or finebi_specs)),
                    ("pos", bool(pos_specs)),
                    ("ec", bool(ec_specs)),
                )
                if has_work
            ]
            delay_by_sys = {name: idx * stagger for idx, name in enumerate(active_order)}

            async def _with_stagger(delay_sec: float, coro_fn: Callable[[], Awaitable[None]]) -> None:
                if delay_sec > 0:
                    await asyncio.sleep(delay_sec)
                await coro_fn()

            sys_tasks = [
                asyncio.create_task(_with_stagger(delay_by_sys.get("bi", 0.0), _run_bi)),
                asyncio.create_task(_with_stagger(delay_by_sys.get("pos", 0.0), _run_pos)),
                asyncio.create_task(_with_stagger(delay_by_sys.get("ec", 0.0), _run_ec)),
            ]
            try:
                await asyncio.gather(*sys_tasks)
            except asyncio.CancelledError:
                for t in sys_tasks:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*sys_tasks, return_exceptions=True)
                raise
            finally:
                try:
                    await browser.close()
                except Exception:
                    pass

    manifest = _snapshot_manifest(
        extra={
            "started_at": batch_started_at,
            "finished_at": utc_now_iso(),
            "total_duration_ms": int((time.monotonic() - batch_t0) * 1000),
        }
    )
    write_manifest_atomic(batch_dir, manifest)
    return manifest
