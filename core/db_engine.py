# -*- coding: utf-8 -*-
"""W11 · 统一 SQLAlchemy 双驱动引擎工厂、四 Schema 管理与 PG16 方言类型适配。"""
from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any

from sqlalchemy import DateTime, Numeric, String, create_engine, event, text
from sqlalchemy.engine import Dialect, Engine, make_url
from sqlalchemy.types import TypeDecorator, TypeEngine

if TYPE_CHECKING:
    from core.settings import AppSettings

PG_SCHEMAS: tuple[str, ...] = ("backend", "audit", "vault", "scripts")
SQLITE_SCHEMA_TRANSLATE_MAP: dict[str, str | None] = {schema: None for schema in PG_SCHEMAS}

_SCHEMA_NAME_RE = re.compile(r"^[a-z_][a-z0-9_]*$")
_DSN_PASS_RE = re.compile(r"://([^:/?#]+):([^@/?#]+)@")


def is_postgres_url(url: str | None) -> bool:
    """判断给定连接串是否指向 PostgreSQL。"""
    clean = (url or "").strip().lower()
    return clean.startswith(("postgresql+psycopg://", "postgresql://", "postgres://", "postgresql+psycopg2://"))


def normalize_database_url(url: str) -> str:
    """规范化 PostgreSQL 连接串为 psycopg 3 方言，严禁 psycopg2。"""
    clean = (url or "").strip()
    if not clean:
        return ""
    scheme = clean.split("://", 1)[0].lower() if "://" in clean else clean.lower()
    if "psycopg2" in scheme:
        raise ValueError("Forbidden PostgreSQL driver psycopg2; must use postgresql+psycopg:// (psycopg 3)")
    if clean.startswith("postgres://"):
        return "postgresql+psycopg://" + clean[len("postgres://") :]
    if clean.startswith("postgresql://"):
        return "postgresql+psycopg://" + clean[len("postgresql://") :]
    if clean.startswith("postgresql+psycopg://") or clean.startswith("sqlite"):
        return clean
    raise ValueError(f"Unsupported database_url scheme: {scheme!r}")


def mask_database_url(url: str | None) -> str:
    """脱敏数据库连接串中的口令，避免日志或异常输出泄露密码。"""
    clean = (url or "").strip()
    if not clean:
        return ""
    try:
        return make_url(clean).render_as_string(hide_password=True)
    except Exception:
        return _DSN_PASS_RE.sub(r"://\1:***@", clean)


def is_postgres_engine(engine: Engine) -> bool:
    """判断 SQLAlchemy Engine 是否为 PostgreSQL 方言。"""
    return engine.dialect.name == "postgresql"


def ensure_schema_exists(engine: Engine, schema_name: str) -> None:
    """在 PG 引擎上执行 CREATE SCHEMA IF NOT EXISTS；SQLite 下为空操作。"""
    if not _SCHEMA_NAME_RE.match(schema_name):
        raise ValueError(f"Invalid schema name: {schema_name!r}")
    if is_postgres_engine(engine):
        with engine.begin() as conn:
            conn.execute(text(f"CREATE SCHEMA IF NOT EXISTS {schema_name}"))


def qualified_table_name(engine: Engine, schema: str, table: str) -> str:
    """按方言返回原生 SQL 使用的全限定表名（PG 带 schema，SQLite 无 schema）。"""
    if is_postgres_engine(engine):
        return f"{schema}.{table}"
    return table


def resolve_database_url(
    *,
    database_url: str | None = None,
    sqlite_path: Path | str | None = None,
    settings: AppSettings | None = None,
) -> str:
    """按显式参数 -> settings -> 默认逻辑解析目标数据库连接串。"""
    if database_url is not None:
        return database_url.strip()
    if settings is not None:
        return settings.database_url.strip()
    if sqlite_path is not None:
        return ""
    from core.settings import AppSettings as _AppSettings

    return _AppSettings.from_env().database_url.strip()


def create_db_engine(
    *,
    database_url: str | None = None,
    sqlite_path: Path | str | None = None,
    settings: AppSettings | None = None,
    enable_sqlite_wal: bool = True,
) -> Engine:
    """统一创建 PG16（psycopg 3）或 SQLite（schema_translate_map）引擎；PG 路径绝不执行 PRAGMA。"""
    eff_url = resolve_database_url(
        database_url=database_url,
        sqlite_path=sqlite_path,
        settings=settings,
    )
    if eff_url and is_postgres_url(eff_url):
        norm_url = normalize_database_url(eff_url)
        pool_size = settings.db_pool_size if settings is not None else 5
        max_overflow = settings.db_max_overflow if settings is not None else 10
        return create_engine(
            norm_url,
            future=True,
            pool_pre_ping=True,
            pool_size=pool_size,
            max_overflow=max_overflow,
        )

    if eff_url and eff_url.lower().startswith("sqlite"):
        norm_sqlite = normalize_database_url(eff_url)
        engine = create_engine(
            norm_sqlite,
            future=True,
            connect_args={"check_same_thread": False},
            execution_options={"schema_translate_map": SQLITE_SCHEMA_TRANSLATE_MAP},
        )
    else:
        if eff_url:
            normalize_database_url(eff_url)
        path = Path(sqlite_path or "data/app.db")
        path.parent.mkdir(parents=True, exist_ok=True)
        engine = create_engine(
            f"sqlite:///{path.as_posix()}",
            future=True,
            connect_args={"check_same_thread": False},
            execution_options={"schema_translate_map": SQLITE_SCHEMA_TRANSLATE_MAP},
        )

    if enable_sqlite_wal:
        @event.listens_for(engine, "connect")
        def _configure_sqlite_pragmas(dbapi_conn: Any, _record: Any) -> None:
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.close()

    return engine


class PgNumericDecimalStr(TypeDecorator[str]):
    """在 PG16 落原生 NUMERIC(18,4)，在 SQLite 保留 String(32)，对上层保持精确 Decimal 字符串。"""

    impl = String(32)
    cache_ok = True

    def __init__(self, scale: int = 2) -> None:
        super().__init__()
        self.scale = scale

    def load_dialect_impl(self, dialect: Dialect) -> TypeEngine[Any]:
        if dialect.name == "postgresql":
            return dialect.type_descriptor(Numeric(18, 4))
        return dialect.type_descriptor(String(32))

    def _quant(self) -> Decimal:
        return Decimal("0.0001") if self.scale == 4 else Decimal("0.01")

    def process_bind_param(self, value: str | Decimal | None, dialect: Dialect) -> Any:
        if value is None:
            return None
        dec = (value if isinstance(value, Decimal) else Decimal(str(value).strip())).quantize(
            self._quant(),
            rounding=ROUND_HALF_UP,
        )
        if dialect.name == "postgresql":
            return dec
        return f"{dec:.{self.scale}f}"

    def process_result_value(self, value: Any, dialect: Dialect) -> str | None:
        if value is None:
            return None
        if isinstance(value, Decimal):
            return f"{value.quantize(self._quant(), rounding=ROUND_HALF_UP):.{self.scale}f}"
        if dialect.name == "postgresql":
            dec = Decimal(str(value).strip()).quantize(self._quant(), rounding=ROUND_HALF_UP)
            return f"{dec:.{self.scale}f}"
        return str(value)


class PgTimestamptzIsoStr(TypeDecorator[str]):
    """在 PG16 落原生 TIMESTAMPTZ，在 SQLite 保留 String(64)，对上层统一保持 UTC ISO-8601 字符串。"""

    impl = String(64)
    cache_ok = True

    def load_dialect_impl(self, dialect: Dialect) -> TypeEngine[Any]:
        if dialect.name == "postgresql":
            return dialect.type_descriptor(DateTime(timezone=True))
        return dialect.type_descriptor(String(64))

    def process_bind_param(self, value: str | datetime | None, dialect: Dialect) -> Any:
        if value is None:
            return None
        if dialect.name == "postgresql":
            dt = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        if isinstance(value, datetime):
            dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat()
        return str(value)

    def process_result_value(self, value: Any, dialect: Dialect) -> str | None:
        if value is None:
            return None
        if isinstance(value, datetime):
            dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat()
        return str(value)
