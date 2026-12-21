"""Run at the start of every app container (the image's entrypoint), then exec the service's command.

Records whether this container holds or mounts the answer key. Only the scorer may. The health check reads
the records and fails if any other service has it. Names only, never content.
"""
from __future__ import annotations

import os
import socket
import sys
from pathlib import Path

HINTS = ("answer_key", "fleet_truth")
SCORER = "groundzero.scoring.score"     # the only service that may mount the key


def look() -> tuple[bool, str]:
    found = []
    key_dir = os.environ.get("GZ_KEY_MOUNT", "/key")
    if Path(key_dir).exists():
        found.append(f"{key_dir} present")
    mounts = Path("/proc/mounts").read_text() if Path("/proc/mounts").exists() else ""
    found += [f"mount {m.split()[1]}" for m in mounts.splitlines() if any(h in m for h in HINTS)]
    for root in ("/app", "/home", "/tmp", "/srv", "/opt", "/scout", "/feed"):
        p = Path(root)
        if p.exists():
            found += [f"file {x}" for x in p.rglob("*") if any(h in x.name.lower() for h in HINTS)][:3]
    return bool(found), "; ".join(found)[:400]


def main() -> None:
    args = sys.argv[1:]
    mods = [a for a in args if a.startswith("groundzero.")]
    service = mods[0].split(":")[0] if mods else (args[0] if args else "unknown")
    present, detail = look()
    try:
        from groundzero import db
        with db.connect(retries=30) as conn:
            conn.execute("INSERT INTO container_checks (container, service, key_present, detail) VALUES (%s, %s, %s, %s) "
                         "ON CONFLICT (container) DO UPDATE SET service = EXCLUDED.service, key_present = EXCLUDED.key_present, "
                         "detail = EXCLUDED.detail, checked_at = now()",
                         (socket.gethostname(), service, present, detail or None))
    except Exception as exc:          # never stops the service; the health check shows a missing record
        print(f"selfcheck: not recorded ({type(exc).__name__})", flush=True)
    if present and service != SCORER:
        print(f"selfcheck: ANSWER KEY FOUND in {service}: {detail}", flush=True)
    if len(sys.argv) > 1:
        os.execvp(sys.argv[1], sys.argv[1:])


if __name__ == "__main__":
    main()
