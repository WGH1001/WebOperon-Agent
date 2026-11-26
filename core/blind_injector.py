# -*- coding: utf-8 -*-
"""W03 · 隔离上下文凭证内存盲填注入器（明文绝不进 LLM Prompt、结果对象或日志）。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import re

from core.browser_pool import BrowserSession, BrowserSessionClosedError
from core.credential_vault import CredentialVault

_PLACEHOLDER_RE = re.compile(r"^\{\{vault\.([A-Za-z0-9_\-]+)\.([A-Za-z0-9_\-]+)\}\}$")


@dataclass(frozen=True)
class BlindInjectionResult:
    credential_id: str
    authorization_id: str
    target_url: str
    injected_fields: tuple[str, ...]
    masked_preview: dict[str, str]


class BlindCredentialInjector:
    """在浏览器隔离上下文内直接注入解密凭证，并立刻销毁内存局部明文引用。"""

    def __init__(self, vault: CredentialVault) -> None:
        self.vault = vault

    @staticmethod
    def parse_placeholder(raw: str) -> tuple[str, str] | None:
        match = _PLACEHOLDER_RE.match(str(raw or "").strip())
        if not match:
            return None
        return match.group(1), match.group(2)

    async def fill_login_credentials(
        self,
        session: BrowserSession,
        credential_id: str,
        *,
        username_selector: str,
        password_selector: str,
        actor_role: str,
        task_id: str,
        now: datetime | None = None,
    ) -> BlindInjectionResult:
        if not session.is_alive():
            raise BrowserSessionClosedError(f"BrowserSession {session.session_id!r} is closed")

        target_url = session.current_url
        user_pt, auth_id = self.vault.resolve_secret_for_injection(
            credential_id,
            field_name="username",
            target_url=target_url,
            actor_role=actor_role,
            task_id=task_id,
            allowlist_guard=session.allowlist_guard,
            now=now,
        )
        pw_pt, _ = self.vault.resolve_secret_for_injection(
            credential_id,
            field_name="password",
            target_url=target_url,
            actor_role=actor_role,
            task_id=task_id,
            allowlist_guard=session.allowlist_guard,
            now=now,
        )
        try:
            await session.page.locator(username_selector).fill(user_pt)
            await session.page.locator(password_selector).fill(pw_pt)
        finally:
            user_pt = ""
            pw_pt = ""
            del user_pt
            del pw_pt

        session.touch()
        return BlindInjectionResult(
            credential_id=credential_id,
            authorization_id=auth_id,
            target_url=target_url,
            injected_fields=("username", "password"),
            masked_preview={"username": "********", "password": "********"},
        )

    async def fill_value_or_placeholder(
        self,
        session: BrowserSession,
        selector: str,
        value: str,
        *,
        actor_role: str,
        task_id: str,
        now: datetime | None = None,
    ) -> BlindInjectionResult | None:
        if not session.is_alive():
            raise BrowserSessionClosedError(f"BrowserSession {session.session_id!r} is closed")

        parsed = self.parse_placeholder(value)
        if parsed is None:
            await session.page.locator(selector).fill(value)
            session.touch()
            return None

        cred_id, field_name = parsed
        target_url = session.current_url
        secret_pt, auth_id = self.vault.resolve_secret_for_injection(
            cred_id,
            field_name=field_name,
            target_url=target_url,
            actor_role=actor_role,
            task_id=task_id,
            allowlist_guard=session.allowlist_guard,
            now=now,
        )
        try:
            await session.page.locator(selector).fill(secret_pt)
        finally:
            secret_pt = ""
            del secret_pt

        session.touch()
        return BlindInjectionResult(
            credential_id=cred_id,
            authorization_id=auth_id,
            target_url=target_url,
            injected_fields=(field_name,),
            masked_preview={field_name: "********"},
        )
