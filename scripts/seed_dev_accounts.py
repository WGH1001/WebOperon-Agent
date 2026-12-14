# -*- coding: utf-8 -*-
"""W13.3 / W13.4 / W15 · 本地开发与演示环境两角色双账号种子初始化脚本（支持 --reset；零密码输出）。"""
from __future__ import annotations

import argparse
from decimal import Decimal
from pathlib import Path
import sys
from typing import Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.app import DEMO_LOGIN_ACCOUNTS  # noqa: E402
from backend.auth_store import AuthStore  # noqa: E402
from core.settings import AppSettings  # noqa: E402


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Idempotently seed the 2 fixed RBAC accounts from ADMIN_INITIAL_PASSWORD / DEMO_LOGIN_* env vars.",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Reset existing accounts to the current ADMIN_INITIAL_PASSWORD / DEMO_LOGIN_PASSWORD.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        settings = AppSettings.from_env()
    except ValueError as exc:
        print(f"ERROR: invalid runtime configuration ({exc})", file=sys.stderr)
        return 2

    pw = settings.admin_initial_password.get_secret_value() or settings.demo_login_password.get_secret_value()
    if len(pw) < 8:
        print(
            "ERROR: ADMIN_INITIAL_PASSWORD (or DEMO_LOGIN_PASSWORD, len >= 8) is required to seed initial accounts.",
            file=sys.stderr,
        )
        return 2

    tenant_id = settings.demo_login_tenant_id.strip()
    store = AuthStore(settings=settings)
    summary_rows: list[tuple[str, str, str]] = []
    existing_map = {u.username: u for u in store.list_users(tenant_id)}

    for uname, role, label in DEMO_LOGIN_ACCOUNTS:
        if uname not in existing_map:
            created = store.create_user(
                tenant_id=tenant_id,
                username=uname,
                password=pw,
                role=role,  # type: ignore[arg-type]
                display_name=label,
            )
            print(f"created {created.tenant_id} {created.username} {created.role}")
            summary_rows.append((created.tenant_id, created.username, created.role))
        elif args.reset:
            # W13.4.1：--reset 除重置密码外，同步将已存在演示账号恢复为种子定义的 role 与 active=True。
            store.update_user(
                tenant_id=tenant_id,
                user_id=existing_map[uname].user_id,
                role=role,  # type: ignore[arg-type]
                active=True,
            )
            updated = store.reset_user_password(
                tenant_id=tenant_id,
                username=uname,
                password=pw,
            )
            print(f"reset {updated.tenant_id} {updated.username} {updated.role}")
            summary_rows.append((updated.tenant_id, updated.username, updated.role))
        else:
            existing = existing_map[uname]
            print(f"exists {existing.tenant_id} {existing.username} {existing.role}")
            summary_rows.append((existing.tenant_id, existing.username, existing.role))

    if store.get_tenant_model_config(tenant_id) is None:
        store.upsert_tenant_model_config(
            tenant_id=tenant_id,
            enabled=True,
            model_source=None,
            default_max_steps=0,
            default_max_vision_calls=0,
            default_max_total_tokens=0,
            default_max_cost_rmb=Decimal("0.0000"),
            updated_by="seed_dev_accounts",
        )

    print(f"SUMMARY total={len(summary_rows)} tenant={tenant_id}")
    for tid, uname, role in summary_rows:
        print(f"- {tid} {uname} {role}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
