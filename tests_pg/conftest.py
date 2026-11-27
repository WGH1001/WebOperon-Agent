# -*- coding: utf-8 -*-
"""W11 · PostgreSQL 16 专项回归夹具：强制校验库名 weboperon_test 与连通性（失败直接 fail，严禁 skip）。"""
from __future__ import annotations

import os
from typing import Iterator

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from core.db_engine import PG_SCHEMAS, normalize_database_url


def _resolve_and_validate_test_url() -> str:
    raw = os.environ.get("WEBOPERON_TEST_DATABASE_URL", "").strip()
    if not raw:
        pytest.fail("WEBOPERON_TEST_DATABASE_URL 未设置；tests_pg 严禁静默 skip")

    url = normalize_database_url(raw)
    if make_url(url).database != "weboperon_test":
        pytest.fail("tests_pg 只允许连接 weboperon_test，拒绝在任何其他库上运行")

    probe_engine = create_engine(url, future=True, pool_pre_ping=True)
    try:
        with probe_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:
        pytest.fail(f"PostgreSQL 测试库 weboperon_test 不可用（严禁 skip）: {exc}")
    finally:
        probe_engine.dispose()
    return url


@pytest.fixture()
def pg_test_url() -> Iterator[str]:
    """每个测试前清空重建四 schema，保证 100% 离线隔离与可重入。"""
    url = _resolve_and_validate_test_url()
    eng = create_engine(url, future=True)
    try:
        with eng.begin() as conn:
            for schema in PG_SCHEMAS:
                conn.execute(text(f"DROP SCHEMA IF EXISTS {schema} CASCADE"))
        yield url
    finally:
        with eng.begin() as conn:
            for schema in PG_SCHEMAS:
                conn.execute(text(f"DROP SCHEMA IF EXISTS {schema} CASCADE"))
        eng.dispose()
