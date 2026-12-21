"""Tests run in their own database (groundzero_test), never the demo's."""
import os

os.environ.setdefault("GZ_DB_NAME", "groundzero_test")
assert os.environ["GZ_DB_NAME"] != "groundzero", "tests must never use the demo database"
