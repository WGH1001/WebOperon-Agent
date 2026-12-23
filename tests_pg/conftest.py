# -*- coding: utf-8 -*-
"""W11 · PostgreSQL 16 专项回归夹具：强制校验库名 weboperon_test 与连通性（失败直接 fail，严禁 skip）。

性能约束（W35.2）：URL 校验、连通性探活与共享 SQLAlchemy ``Engine`` 提升为 ``scope="session"``
夹具，整个测试会话仅执行一次、结束统一 ``dispose``；``pg_test_url`` 仅在每个用例开始前清空
四个 Schema（``DROP SCHEMA IF EXISTS ... CASCADE``），用例结束后不再重复删库，最后一次清理由
session teardown 收尾。用例隔离性与可重入性保持 100% 不变。
"""
from __future__ import annotations

import os
from typing import Iterator

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url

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


def _drop_all_schemas(engine: Engine) -> None:
    with engine.begin() as conn:
        for schema in PG_SCHEMAS:
            conn.execute(text(f"DROP SCHEMA IF EXISTS {schema} CASCADE"))


@pytest.fixture(scope="session")
def _pg_engine() -> Iterator[Engine]:
    """会话级共享 Engine：URL 校验与探活仅一次；会话结束先收尾清理四 Schema 再统一 dispose。"""
    url = _resolve_and_validate_test_url()
    engine = create_engine(url, future=True, pool_pre_ping=True)
    try:
        yield engine
    finally:
        try:
            _drop_all_schemas(engine)
        finally:
            engine.dispose()


@pytest.fixture(scope="session")
def _pg_url(_pg_engine: Engine) -> str:
    """规范化连接串（保留密码原文，仅会话级解析一次，不暴露到日志/断言）。"""
    return _pg_engine.url.render_as_string(hide_password=False)


@pytest.fixture()
def pg_test_url(_pg_engine: Engine, _pg_url: str) -> Iterator[str]:
    """每个测试前清空重建四 schema（仅开始前清理一次），保证 100% 离线隔离与可重入。"""
    _drop_all_schemas(_pg_engine)
    yield _pg_url
