"""Database connections. Agents read through the read-only role; only writers use `gz`."""
from __future__ import annotations

import json
import time
from contextlib import contextmanager
from typing import Any, Iterator

import psycopg
from psycopg.types.json import Jsonb
from psycopg.rows import dict_row

from groundzero import config


def dsn(reader: bool = False, dbname: str | None = None) -> str:
    user = config.DB_READER if reader else config.DB_USER
    return (
        f"host={config.DB_HOST} port={config.DB_PORT} dbname={dbname or config.DB_NAME} "
        f"user={user} connect_timeout=5 application_name=groundzero"
    )


def connect(reader: bool = False, dbname: str | None = None, retries: int = 60,
            autocommit: bool = True) -> psycopg.Connection:
    """Connect, retrying while the database starts, so a Docker restart heals by itself."""
    last: Exception | None = None
    for _ in range(max(1, retries)):
        try:
            conn = psycopg.connect(dsn(reader, dbname), row_factory=dict_row, autocommit=autocommit)
            if reader:
                conn.execute("SET default_transaction_read_only = on")
            return conn
        except psycopg.OperationalError as exc:
            last = exc
            time.sleep(2)
    raise RuntimeError(f"database not reachable: {last}")


def wait_until_seeded(timeout_s: float = 600) -> None:
    """Block until the seed step has finished (its marker row exists)."""
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with connect(retries=1) as conn:
                row = conn.execute(
                    "SELECT to_regclass('public.gz_seed_state') IS NOT NULL AS ok").fetchone()
                if row and row["ok"]:
                    done = conn.execute("SELECT done FROM gz_seed_state WHERE id = 1").fetchone()
                    if done and done["done"]:
                        return
        except Exception:
            pass
        time.sleep(2)
    raise RuntimeError("seed step did not finish in time")


@contextmanager
def tx(reader: bool = False) -> Iterator[psycopg.Connection]:
    conn = connect(reader=reader, autocommit=False)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def jsonb(value: Any) -> Jsonb:
    return Jsonb(value)


def dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)
