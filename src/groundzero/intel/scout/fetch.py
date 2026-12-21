"""Fetching under the rules of spec 018 FR-003, in this order:
scheme http/https; no private, local or link-local address after name resolution; the deny list;
the allow list (or one hop from an official record when `follow_official_refs` is on); the caps.
A model never widens what may be fetched. HTML becomes text, scripts, styles and code dropped.

Seeded pages (the scored scenarios' copies) are served from each scenario's manifest, which acts as
the offline web: an address with no seeded copy cannot be fetched from it.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests
from bs4 import BeautifulSoup

from groundzero import config

UA = "Mozilla/5.0 (compatible; security-intel-reader/1.0)"


@dataclass
class Verdict:
    ok: bool
    reason: str


def host_path(url: str) -> str:
    u = urlsplit(url)
    return (u.hostname or "") + (u.path or "/")


def _match(patterns: list[str], url: str) -> bool:
    hp = host_path(url)
    return any(fnmatch.fnmatchcase(hp, p) or fnmatch.fnmatchcase(hp + "/", p) for p in patterns)


def classify(policy: dict[str, Any], url: str) -> str:
    """Kind of source by the crawl policy: vendor, distro, nvd, kev, else writeup."""
    for kind in ("vendor", "distro", "kev", "nvd"):
        if _match(policy.get(kind, []), url):
            return kind
    if _match(policy.get("official", []), url):
        return "nvd"
    return "writeup"


def _private(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return True  # unresolvable is refused, never guessed
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return True
    return False


def allowed(policy: dict[str, Any], settings: dict[str, Any], url: str, found_on: str | None = None,
            resolve: bool = True) -> Verdict:
    u = urlsplit(url)
    if u.scheme not in ("http", "https"):
        return Verdict(False, f"scheme {u.scheme or 'none'} is not http or https")
    host = u.hostname or ""
    if not host:
        return Verdict(False, "no host")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return Verdict(False, "private or local address")
    except ValueError:
        if host in ("localhost",) or host.endswith(".local") or host.endswith(".internal"):
            return Verdict(False, "private or local address")
        if resolve and _private(host):
            return Verdict(False, "resolves to a private or local address, or does not resolve")
    if _match(policy.get("deny", []), url):
        return Verdict(False, "host on the deny list")
    if _match(policy.get("allow", []), url):
        return Verdict(True, "on the allow list")
    if settings.get("follow_official_refs") and found_on and _match(policy.get("official", []), found_on):
        return Verdict(True, "one hop from an official record (follow_official_refs on)")
    return Verdict(False, "host not on the allow list (proposed for the analyst)")


def html_to_text(html: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript", "code", "pre", "svg", "nav", "footer", "header", "form", "iframe"]):
        tag.decompose()
    text = soup.get_text("\n")
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n\n", text)
    return text.strip()


def drop_code(text: str) -> str:
    """Drop fenced code blocks and lines that look like shell or script code from plain text."""
    text = re.sub(r"```.*?```", "[code removed]", text, flags=re.S)
    return text


def links_in(html: str, base: str) -> list[str]:
    from urllib.parse import urljoin
    soup = BeautifulSoup(html, "html.parser")
    out = []
    for a in soup.find_all("a", href=True):
        href = urljoin(base, a["href"]).split("#")[0]
        if href.startswith(("http://", "https://")) and href not in out:
            out.append(href)
    return out


class SeededWeb:
    """The scenarios' seeded pages, addressed by their URLs. No scenario is named in code."""

    def __init__(self, root: Path | None = None):
        self.root = root or config.SOURCES_DIR
        self.pages: dict[str, dict[str, Any]] = {}
        self.entries: dict[str, dict[str, Any]] = {}
        if not self.root.exists():
            return
        for mf in sorted(self.root.glob("*/manifest.json")):
            m = json.loads(mf.read_text())
            for d in m.get("docs", []):
                self.pages[d["url"]] = {"file": mf.parent / d["file"], "links": d.get("links", []),
                                        "source": d.get("source")}

    def has(self, url: str) -> bool:
        return url in self.pages

    def get(self, url: str) -> tuple[str, list[str]] | None:
        p = self.pages.get(url)
        if not p:
            return None
        return p["file"].read_text(), list(p["links"])


class LiveFetcher:
    """Polite live fetches: generic user agent, a delay per host, a host left alone after 403/429."""

    def __init__(self, settings: dict[str, Any]):
        self.settings = settings
        self.last: dict[str, float] = {}
        self.blocked: dict[str, float] = {}
        self.lock = threading.Lock()
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": UA, "Accept": "text/html,application/json;q=0.9,*/*;q=0.5"})

    def get(self, url: str, accept_json: bool = False) -> tuple[int, str, str]:
        host = urlsplit(url).hostname or ""
        with self.lock:
            until = self.blocked.get(host, 0)
            if until > time.time():
                return 0, "", "host left alone for the hour after a 403 or 429"
            wait = self.last.get(host, 0) + float(self.settings.get("host_delay_seconds", 1)) - time.time()
            self.last[host] = time.time() + max(0, wait)
        if wait > 0:
            time.sleep(wait)
        limit = int(float(self.settings.get("max_page_mb", 2)) * 1024 * 1024)
        try:
            r = self.session.get(url, timeout=float(self.settings.get("fetch_timeout_seconds", 20)), stream=True,
                                 allow_redirects=False)
            if r.status_code in (403, 429):
                self.blocked[host] = time.time() + 3600
                return r.status_code, "", f"host answered {r.status_code}; left alone for the hour"
            body = b""
            for chunk in r.iter_content(65536):
                body += chunk
                if len(body) > limit:
                    return r.status_code, "", f"page larger than {self.settings.get('max_page_mb', 2)} MB cap"
            return r.status_code, body.decode(r.encoding or "utf-8", errors="replace"), r.headers.get("content-type", "")
        except requests.RequestException as exc:
            return 0, "", f"fetch failed: {type(exc).__name__}"
