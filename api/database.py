"""
SQLAlchemy database engine and session management.

Connection pool settings (PostgreSQL only):
  DB_POOL_SIZE     — steady-state connections kept open (default 10)
  DB_MAX_OVERFLOW  — extra connections allowed above pool_size (default 20)
  DB_POOL_TIMEOUT  — seconds to wait for a connection before raising (default 30)
  pool_pre_ping    — validates connections before handing them to the app;
                     silently reconnects after a database restart or proxy timeout

SQLite ignores all pool settings (it uses StaticPool / NullPool internally).
"""

from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker, DeclarativeBase

from api.config import settings

_is_sqlite = "sqlite" in settings.DATABASE_URL.lower()

_engine_kwargs: dict = {}
if _is_sqlite:
    _engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    _engine_kwargs.update(
        {
            "pool_size": settings.DB_POOL_SIZE,
            "max_overflow": settings.DB_MAX_OVERFLOW,
            "pool_timeout": settings.DB_POOL_TIMEOUT,
            "pool_pre_ping": True,   # reconnect silently after DB restart / proxy timeout
        }
    )

engine = create_engine(settings.DATABASE_URL, **_engine_kwargs)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def get_db():
    """FastAPI dependency — provides a scoped database session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def create_all_tables() -> None:
    """
    Create all database tables if they do not already exist.

    Used by tests (SQLite, ephemeral) and for SQLite dev deployments.
    Production PostgreSQL deployments should use Alembic migrations instead
    (`alembic upgrade head` before starting the server).
    """
    from api import models  # noqa: F401 — registers ORM models before create_all
    Base.metadata.create_all(bind=engine)


def check_db_connection() -> bool:
    """Return True if the database is reachable, False otherwise."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False
