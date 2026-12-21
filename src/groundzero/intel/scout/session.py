"""The recorded live session: what the Scout read from the live web, kept so the session replays offline.

Online, every live feed entry and every live page the Scout fetched is written under
data/recordings/<session>/ (feed.json, fetch/<hash>.json). Offline, the Scout reads them back instead of
the web: zero outside calls, the same entries and pages, so the Librarian's recorded answers match and
the session plays again at $0. The session's name is GZ_LIVE_SESSION (default "live").
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from groundzero import config


def name() -> str:
    return os.environ.get("GZ_LIVE_SESSION", "live")


def _dir() -> Path:
    return config.RECORDINGS_DIR / name()


def _page_path(url: str) -> Path:
    return _dir() / "fetch" / f"{hashlib.sha256(url.encode()).hexdigest()[:32]}.json"


def save_page(url: str, text: str, links: list[str]) -> None:
    p = _page_path(url)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps({"url": url, "text": text, "links": links, "recorded_at": time.time()}))
    tmp.replace(p)


def load_page(url: str) -> tuple[str, list[str]] | None:
    p = _page_path(url)
    if not p.exists():
        return None
    d = json.loads(p.read_text())
    return d["text"], d.get("links", [])


def save_entries(entries: list[dict[str, Any]]) -> None:
    p = _dir() / "feed.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    have = json.loads(p.read_text()) if p.exists() else {"session": name(), "started": time.time(), "entries": []}
    keys = {(e["feed"], e["cve_id"]) for e in have["entries"]}
    for e in entries:
        if (e["feed"], e["cve_id"]) not in keys:
            have["entries"].append(dict(e, recorded_at=time.time()))
            keys.add((e["feed"], e["cve_id"]))
    have["updated"] = time.time()
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(have, indent=1))
    tmp.replace(p)


def load_entries() -> list[dict[str, Any]]:
    p = _dir() / "feed.json"
    if not p.exists():
        return []
    return [{k: v for k, v in e.items() if k != "recorded_at"} for e in json.loads(p.read_text())["entries"]]


def info() -> dict[str, Any]:
    p = _dir() / "feed.json"
    if not p.exists():
        return {"session": name(), "recorded": False}
    d = json.loads(p.read_text())
    return {"session": name(), "recorded": True, "started": d.get("started"), "updated": d.get("updated"),
            "entries": len(d["entries"]), "pages": len(list((_dir() / "fetch").glob("*.json")))}
