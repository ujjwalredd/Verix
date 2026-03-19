"""
Alembic migration environment for Verix.

Reads DATABASE_URL from the same pydantic-settings object used by the
application — no hardcoded credentials anywhere.
"""

import os
import sys
from logging.config import fileConfig

from sqlalchemy import engine_from_config, pool
from alembic import context

# Make sure `api` package is importable when running alembic from the project root.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Import application settings and all ORM models so Alembic can autogenerate.
from api.config import settings  # noqa: E402
from api.database import Base    # noqa: E402
import api.models                # noqa: E402, F401  — registers all tables on Base.metadata

# Alembic Config object (provides access to values in alembic.ini).
config = context.config

# Override sqlalchemy.url with the live application setting.
# This means DATABASE_URL in .env / environment is the single source of truth.
config.set_main_option("sqlalchemy.url", settings.DATABASE_URL)

# Set up Python logging as configured in alembic.ini.
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Metadata for autogenerate support.
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """
    Run migrations in 'offline' mode (no live DB connection required).

    Emits SQL to stdout — useful for generating migration scripts for
    review before applying them to a production database.
    """
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """
    Run migrations in 'online' mode (connects directly to the database).

    Uses NullPool so the migration process releases the connection
    immediately after use — important for short-lived processes like
    the Docker entrypoint.
    """
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            compare_server_default=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
