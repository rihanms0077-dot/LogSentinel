"""Tiny, safe "add the missing columns" step.

db.create_all() creates new tables but never changes tables that already
exist. When a stage adds a column to an existing table, this adds it, so you
keep your accounts and scans after updating. It only ADDs columns; it never
drops or changes anything.
"""

from sqlalchemy import inspect, text

from .extensions import db


def add_missing_columns() -> list:
    added = []
    inspector = inspect(db.engine)
    existing_tables = set(inspector.get_table_names())
    dialect = db.engine.dialect
    for table in db.metadata.sorted_tables:
        if table.name not in existing_tables:
            continue
        have = {c["name"] for c in inspector.get_columns(table.name)}
        for column in table.columns:
            if column.name in have:
                continue
            if not column.nullable and column.default is None and column.server_default is None:
                continue                      # cannot add a required column blindly
            ctype = column.type.compile(dialect=dialect)
            with db.engine.begin() as conn:
                conn.execute(text(
                    f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {ctype}'))
            added.append(f"{table.name}.{column.name}")
    return added
