"""Tests run in their own database (groundzero_test), never the demo's, with the tools in-process."""
import os

os.environ.setdefault("GZ_DB_NAME", "groundzero_test")
os.environ.setdefault("GZ_TOOLS_INPROCESS", "1")
assert os.environ["GZ_DB_NAME"] != "groundzero", "tests must never use the demo database"

import pytest  # noqa: E402


@pytest.fixture
def conn():
    from groundzero import db
    with db.connect() as c:
        yield c
