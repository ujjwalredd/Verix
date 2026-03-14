"""
Database initialization script.

Creates all five Verix tables if they do not already exist and
verifies each table is queryable. Run this once before starting the API.

Usage:
    cd agentscan
    python -m database.init_db
    -- or --
    python database/init_db.py
"""

import os
import sys

# Ensure the agentscan project root is on sys.path regardless of how
# this script is invoked.
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

# Load .env from the project root before importing app modules.
from dotenv import load_dotenv  # noqa: E402

load_dotenv(os.path.join(_ROOT, ".env"))

from sqlalchemy import inspect, text  # noqa: E402

from api.database import create_all_tables, engine  # noqa: E402

EXPECTED_TABLES = [
    "organizations",
    "agents",
    "ledger_entries",
    "policies",
    "api_keys",
]


def main():
    print()
    print("=" * 60)
    print("  Verix — Database Initialization")
    print("=" * 60)
    print(f"  Database: {engine.url}")
    print()

    create_all_tables()

    inspector = inspect(engine)
    existing = set(inspector.get_table_names())

    all_ok = True
    for table in EXPECTED_TABLES:
        if table in existing:
            print(f"  ✓  {table}")
        else:
            print(f"  ✗  {table}  — MISSING")
            all_ok = False

    print()

    if not all_ok:
        print("ERROR: One or more tables were not created.")
        sys.exit(1)

    # Verify each table accepts a COUNT(*) query.
    print("  Row counts:")
    with engine.connect() as conn:
        for table in EXPECTED_TABLES:
            count = conn.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar()
            print(f"    {table}: {count} rows")

    print()
    print("  All 5 tables created and verified. Database is ready.")
    print()


if __name__ == "__main__":
    main()
