#!/usr/bin/env python3
"""Model API usage for STATUS.md: the system's model calls and the Claude Code build sessions.

A dev tool, not part of the demo path. Run it from the repo root at the end of each slice:

    python3 tools/usage-report.py            # print the section
    python3 tools/usage-report.py --write    # replace the section in STATUS.md (between the markers)

The build dashboard (tools/build-dashboard) reads the "Model usage" table from STATUS.md once it is
pushed.

- **System:** rows of `llm_calls`, read through `docker compose exec db psql`. The database is reset on
  a clean start, so this is "since the last clean start". It never prints a key. Split by provider:
  OpenRouter (the parser, reasoner and judge roles, through the LiteLLM gateway; models in
  deploy/litellm.yaml) and Jev (TypeSafe). "If live" is the list price the call would cost live: a
  replayed call costs $0.
- **Build:** the Claude Code session logs of this repo for today, at the API list prices of Claude
  Opus 5.5 (platform.claude.com/docs/en/about-claude/pricing). Each API response is counted once
  (by message id). A subscription may bill differently, so this is the list-price equivalent.
"""
from __future__ import annotations

import datetime as dt
import json
import pathlib
import re
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[1]
LOGS = pathlib.Path.home() / ".claude" / "projects" / ("-" + str(REPO).strip("/").replace("/", "-"))
START, END = "<!-- usage:start -->", "<!-- usage:end -->"
# USD per million tokens, Claude Opus 5.5 standard API list prices
PRICE = {"input": 4.0, "cache_5m": 5.0, "cache_1h": 8.0, "cache_read": 0.20, "output": 20.0}
GEO = {"us": 1.1}   # data residency multiplier; "global" is 1.0


PROVIDER = {"jev": "Jev"}   # every other role goes through the LiteLLM gateway to OpenRouter


def system(by: str = "agent") -> list[tuple]:
    sql = (f"select {by}, count(*), sum(case when replayed then 1 else 0 end), coalesce(sum(tokens_in),0), "
           "coalesce(sum(tokens_out),0), coalesce(sum(cost_usd),0), coalesce(sum(list_cost_usd),0) "
           f"from llm_calls group by {by} order by {by}")
    try:
        out = subprocess.run(["docker", "compose", "exec", "-T", "db", "psql", "-U", "gz", "-d", "groundzero",
                              "-At", "-F", "|", "-c", sql], cwd=REPO, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return []
    rows = []
    for line in out.stdout.splitlines():
        a, n, rep, tin, tout, cost, lst = line.split("|")
        rows.append((a, int(n), int(rep), int(tin), int(tout), float(cost), float(lst)))
    return rows


def build(day: dt.date) -> dict[str, dict]:
    seen: set[str] = set()
    per: dict[str, dict] = {}
    for f in sorted(LOGS.rglob("*.jsonl")):
        session = f.stem if f.parent == LOGS else f.parent.parent.name
        for line in f.open(errors="replace"):
            try:
                d = json.loads(line)
            except ValueError:
                continue
            m = d.get("message")
            if not isinstance(m, dict) or not m.get("usage") or m.get("model") in (None, "<synthetic>"):
                continue
            mid = m.get("id") or d.get("requestId")
            ts = d.get("timestamp")
            if not mid or mid in seen or not ts:
                continue
            if dt.datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone().date() != day:
                continue
            seen.add(mid)
            u = m["usage"]
            cc = u.get("cache_creation") or {}
            w5 = cc.get("ephemeral_5m_input_tokens", 0) or 0
            w1 = cc.get("ephemeral_1h_input_tokens", 0) or 0
            if not cc:
                w5 = u.get("cache_creation_input_tokens", 0) or 0
            tok = {"input": u.get("input_tokens", 0) or 0, "cache_5m": w5, "cache_1h": w1,
                   "cache_read": u.get("cache_read_input_tokens", 0) or 0, "output": u.get("output_tokens", 0) or 0}
            mult = GEO.get(u.get("inference_geo") or "global", 1.0)
            cost = sum(tok[k] * PRICE[k] for k in tok) / 1e6 * mult
            s = per.setdefault(session[:8], {"calls": 0, "in": 0, "out": 0, "cost": 0.0})
            s["calls"] += 1
            s["in"] += tok["input"] + w5 + w1 + tok["cache_read"]
            s["out"] += tok["output"]
            s["cost"] += cost
    return per


def fmt(n: float) -> str:
    return f"{n:,.0f}"


def section() -> str:
    now = dt.datetime.now()
    sysrows, b = system(), build(now.date())
    prov: dict[str, list[float]] = {}
    for role, n, rep, tin, tout, cost, lst in system("role"):
        acc = prov.setdefault(PROVIDER.get(role, "OpenRouter"), [0, 0, 0, 0, 0.0, 0.0])
        for i, v in enumerate((n, n - rep, tin, tout, cost, lst)):
            acc[i] += v
    s_calls = sum(r[1] for r in sysrows)
    s_rep = sum(r[2] for r in sysrows)
    s_in, s_out = sum(r[3] for r in sysrows), sum(r[4] for r in sysrows)
    s_cost, s_list = sum(r[5] for r in sysrows), sum(r[6] for r in sysrows)
    b_calls = sum(v["calls"] for v in b.values())
    b_in, b_out = sum(v["in"] for v in b.values()), sum(v["out"] for v in b.values())
    b_cost = sum(v["cost"] for v in b.values())
    lines = [START, "## Model usage", "",
             f"Updated {now:%H:%M} by `tools/usage-report.py`. System: model calls since the last clean start "
             f"({s_rep} of {s_calls} replayed at $0). Build: Claude Code sessions today at API list prices.", "",
             "| Scope | Calls | Live calls | Tokens in | Tokens out | Cost ($) | If live ($) |",
             "|---|---|---|---|---|---|---|",
             f"| System | {s_calls} | {s_calls - s_rep} | {fmt(s_in)} | {fmt(s_out)} | {s_cost:.4f} | {s_list:.4f} |"]
    for name in ("OpenRouter", "Jev"):
        n, live, tin, tout, cost, lst = prov.get(name, [0, 0, 0, 0, 0.0, 0.0])
        lines.append(f"| {name} | {n} | {live} | {fmt(tin)} | {fmt(tout)} | {cost:.4f} | {lst:.4f} |")
    lines += [f"| Build | {b_calls} | {b_calls} | {fmt(b_in)} | {fmt(b_out)} | {b_cost:.2f} | {b_cost:.2f} |", ""]
    if sysrows:
        lines += ["System by agent:", "", "| Agent | Calls | Replayed | Tokens in | Tokens out | Cost ($) | List cost ($) |",
                  "|---|---|---|---|---|---|---|"]
        lines += [f"| {a} | {n} | {rep} | {fmt(i)} | {fmt(o)} | {c:.4f} | {lc:.4f} |" for a, n, rep, i, o, c, lc in sysrows]
        lines.append("")
    if b:
        lines += ["Build by session:", "", "| Session | Calls | Tokens in | Tokens out | Cost ($) |", "|---|---|---|---|---|"]
        lines += [f"| {k} | {v['calls']} | {fmt(v['in'])} | {fmt(v['out'])} | {v['cost']:.2f} |"
                  for k, v in sorted(b.items(), key=lambda kv: -kv[1]["cost"])]
        lines.append("")
    lines.append(END)
    return "\n".join(lines)


def main() -> int:
    text = section()
    if "--write" not in sys.argv:
        print(text)
        return 0
    p = REPO / "STATUS.md"
    status = p.read_text()
    if START in status and END in status:
        status = re.sub(re.escape(START) + r".*?" + re.escape(END), lambda _: text, status, flags=re.S)
    elif "\n## Commands" in status:
        status = status.replace("\n## Commands", "\n" + text + "\n\n## Commands", 1)
    else:
        status = status.rstrip() + "\n\n" + text + "\n"
    p.write_text(status)
    print("STATUS.md: Model usage section written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
