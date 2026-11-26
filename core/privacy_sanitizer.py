# -*- coding: utf-8 -*-
"""W01 · 模型出网统一脱敏与 Vault 秘钥原文防外泄护栏。"""
from __future__ import annotations

import copy
import re
from typing import Any, Sequence

_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK_CODES = "10X98765432"

_ID_CARD_RE = re.compile(r"(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)")
_BANK_CONTEXT_RE = re.compile(
    r"((?:银行卡|卡号|账户|账号|对公账户|收款账号|付款账号)[：:\s]*)(\d[\d\s-]{13,22}\d)"
)


class SecretLeakBlockedError(RuntimeError):
    """检测到待发送文本中包含托管凭证或注册秘钥明文时触发的硬阻断异常。"""


def _is_valid_gb11643_id(candidate: str) -> bool:
    if len(candidate) != 18 or not candidate[:17].isdigit():
        return False
    total = sum(int(ch) * w for ch, w in zip(candidate[:17], _ID_WEIGHTS))
    expected = _ID_CHECK_CODES[total % 11]
    return candidate[17].upper() == expected


def _mask_same_length_keep_edges(raw: str, head: int = 4, tail: int = 4) -> str:
    digits = [c for c in raw if c.isdigit()]
    if len(digits) < head + tail + 4:
        return raw
    seen = 0
    total_digits = len(digits)
    out: list[str] = []
    for ch in raw:
        if ch.isdigit():
            if head <= seen < total_digits - tail:
                out.append("*")
            else:
                out.append(ch)
            seen += 1
        else:
            out.append(ch)
    return "".join(out)


def sanitize_text(
    text: str,
    forbidden_secrets: Sequence[str] = (),
) -> tuple[str, dict[str, int]]:
    """对单段出网文本执行秘密阻断检测与 PII 等长幂等脱敏。"""
    for idx, secret in enumerate(forbidden_secrets):
        clean_secret = str(secret or "")
        if len(clean_secret) >= 4 and clean_secret in text:
            # 严禁在异常消息中回显任何明文片段
            raise SecretLeakBlockedError(
                f"Blocked outbound LLM prompt containing forbidden vault secret #{idx + 1}"
            )

    stats = {"id_masked": 0, "bank_masked": 0}

    def _replace_id(match: re.Match[str]) -> str:
        val = match.group(1)
        if not _is_valid_gb11643_id(val):
            return val
        stats["id_masked"] += 1
        return val[:4] + ("*" * 10) + val[-4:]

    masked = _ID_CARD_RE.sub(_replace_id, text)

    def _replace_bank(match: re.Match[str]) -> str:
        prefix, num_raw = match.group(1), match.group(2)
        digits_only = "".join(ch for ch in num_raw if ch.isdigit())
        if not (15 <= len(digits_only) <= 21):
            return match.group(0)
        stats["bank_masked"] += 1
        return prefix + _mask_same_length_keep_edges(num_raw, head=4, tail=4)

    masked = _BANK_CONTEXT_RE.sub(_replace_bank, masked)
    return masked, stats


def sanitize_messages(
    messages: list[dict[str, Any]],
    forbidden_secrets: Sequence[str] = (),
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """对 OpenAI 兼容消息列表执行脱敏与秘钥检查，严格保全 image_url 多模态块。"""
    cloned = copy.deepcopy(messages)
    total_stats = {"id_masked": 0, "bank_masked": 0}

    for msg in cloned:
        content = msg.get("content")
        if isinstance(content, str):
            new_text, st = sanitize_text(content, forbidden_secrets=forbidden_secrets)
            msg["content"] = new_text
            total_stats["id_masked"] += st["id_masked"]
            total_stats["bank_masked"] += st["bank_masked"]
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
                    new_text, st = sanitize_text(part["text"], forbidden_secrets=forbidden_secrets)
                    part["text"] = new_text
                    total_stats["id_masked"] += st["id_masked"]
                    total_stats["bank_masked"] += st["bank_masked"]
                # image_url / 其他结构原样保留不被破坏

    return cloned, total_stats
