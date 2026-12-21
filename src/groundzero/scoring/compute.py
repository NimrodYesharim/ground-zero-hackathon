"""Score computation (spec 006). Slice 1 placeholder: no grades exist yet, so nothing is scored."""
from __future__ import annotations

from typing import Any

from groundzero import db


def score(run_id: int, key: dict[str, Any] | None) -> None:
    with db.connect() as conn:
        n = conn.execute("SELECT count(*) AS n FROM cases WHERE run_id = %s", (run_id,)).fetchone()["n"]
    if n == 0:
        return
    raise NotImplementedError("scoring is built in slice 3")
