"""The one model client. Every model call in Ground Zero goes through here.

- Text models by role name (parser, reasoner, judge) through the LiteLLM gateway.
- Typed judgments (noul, choice, score) through TypeSafe Jev; question wording lives in
  `groundzero.questions`.
- Every call is logged in `llm_calls` with tokens, cost and stop reason.
- Every answer is recorded under data/recordings/<bucket>/ and replayed by request hash, so a
  repeat costs $0. Offline, a missing recording becomes "pending", never a guess.
- A refusal, an error or a spent budget also becomes "pending". The daily budget is 0 by
  default, so answers come from recordings until Nimi sets one.
- If the model service drops mid-run, later calls switch to recordings only and say so.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

from groundzero import config, db

JEV_URL = os.environ.get("GZ_JEV_URL", "https://api.typesafe.ai/v1/systemone")
JEV_MODEL = os.environ.get("GZ_JEV_MODEL", "jev-1.16.0")

# USD per million tokens (input, output). Read 2026-12-21 from OpenRouter and TypeSafe.
PRICES = {
    "parser": (0.09, 0.18),
    "reasoner": (0.888, 1.508),
    "judge": (0.888, 1.508),
    "jev": (0.021, 0.0),
}
OPENROUTER_FEE = 1.055

_state = threading.local()
_degraded = {"on": False, "reason": None, "at": 0.0}
DEGRADED_RETRY_S = 60     # outside a run, the live service is tried again after this long


@dataclass
class Result:
    status: str                       # "ok" or "pending"
    stop_reason: str                  # end_turn, refusal, error, offline_miss, budget
    content: Any = None               # text for chat, answers dict for judge
    model: str | None = None
    call_id: int | None = None
    replayed: bool = False
    cost_usd: float = 0.0
    request_hash: str = ""
    note: str | None = None
    usage: dict[str, int] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status == "ok"


def degraded() -> dict[str, Any]:
    return dict(_degraded)


def reset_degraded() -> None:
    _degraded.update({"on": False, "reason": None, "at": 0.0})


def _hash(kind: str, payload: dict[str, Any]) -> str:
    canon = json.dumps({"kind": kind, **payload}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()


def _rec_path(bucket: str, kind: str, h: str) -> Path:
    return config.RECORDINGS_DIR / (bucket or "live") / kind / f"{h}.json"


def _load_recording(bucket: str, kind: str, h: str) -> dict[str, Any] | None:
    for b in [bucket or "live", "shared"]:
        p = _rec_path(b, kind, h)
        if p.exists():
            try:
                return json.loads(p.read_text())
            except json.JSONDecodeError:
                return None
    return None


def _save_recording(bucket: str, kind: str, h: str, record: dict[str, Any]) -> None:
    p = _rec_path(bucket, kind, h)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(record, indent=1, sort_keys=True, ensure_ascii=False))
        tmp.replace(p)
    except OSError:
        pass  # a read-only recordings folder must never fail a run


def spent_today() -> float:
    try:
        with db.connect(retries=3) as conn:
            row = conn.execute(
                "SELECT coalesce(sum(cost_usd), 0) AS s FROM llm_calls "
                "WHERE NOT replayed AND created_at >= date_trunc('day', now())").fetchone()
            return float(row["s"])
    except Exception:
        return 0.0


def _log(*, run_id: int | None, role: str, model: str | None, h: str, replayed: bool, stop: str,
         tin: int, tout: int, cost: float, latency_ms: int | None, kind: str, request: Any,
         response: Any, scenario: str | None, agent: str | None, prompt_version: str | None,
         live_price: float | None = None) -> int | None:
    """cost is what this call paid; live_price what the same call costs when made live (a replay pays $0)."""
    try:
        with db.connect(retries=3) as conn:
            row = conn.execute(
                "INSERT INTO llm_calls (run_id, role, model, request_hash, replayed, stop_reason, tokens_in, "
                "tokens_out, cost_usd, latency_ms, kind, request, response, list_cost_usd, scenario, agent, "
                "prompt_version) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING call_id",
                (run_id, role, model, h, replayed, stop, tin, tout, round(cost, 6), latency_ms, kind,
                 db.jsonb(request), db.jsonb(response), round(cost if live_price is None else live_price, 6), scenario,
                 agent, prompt_version),
            ).fetchone()
            return int(row["call_id"])
    except Exception:
        return None


def _cost(role: str, tin: int, tout: int) -> float:
    pin, pout = PRICES.get(role, PRICES["reasoner"])
    c = (tin * pin + tout * pout) / 1_000_000
    return c * (OPENROUTER_FEE if role != "jev" else 1.0)


def _gate(role: str, est_cost: float) -> str | None:
    """Return a stop reason when a live call may not happen, else None."""
    if config.OFFLINE:
        return "offline_miss"
    if _degraded["on"] and time.time() - _degraded.get("at", 0.0) >= DEGRADED_RETRY_S:
        _degraded.update({"on": False, "reason": None, "at": 0.0})   # try the live service again
    if _degraded["on"]:
        return "offline_miss"
    if config.DAILY_BUDGET_USD <= 0 or spent_today() + est_cost > config.DAILY_BUDGET_USD:
        return "budget"
    return None


def _finish(kind: str, role: str, h: str, payload: dict[str, Any], rec: dict[str, Any] | None,
            meta: dict[str, Any]) -> Result:
    """Replay a recording into a Result and log it at $0."""
    assert rec is not None
    stop = rec.get("stop_reason", "end_turn")
    tin = rec.get("usage", {}).get("input_tokens", 0)
    tout = rec.get("usage", {}).get("output_tokens", 0)
    # the live price: what the recorded call paid, else the price table on its tokens
    live = rec.get("cost_usd") or _cost(role, tin, tout)
    call_id = _log(run_id=meta.get("run_id"), role=role, model=rec.get("model"), h=h, replayed=True, stop=stop,
                   tin=tin, tout=tout, cost=0.0, latency_ms=0, kind=kind, request=payload, response=rec.get("content"),
                   scenario=meta.get("scenario"), agent=meta.get("agent"), prompt_version=meta.get("prompt_version"),
                   live_price=live)
    status = "ok" if stop == "end_turn" else "pending"
    return Result(status=status, stop_reason=stop, content=rec.get("content"), model=rec.get("model"),
                  call_id=call_id, replayed=True, cost_usd=0.0, request_hash=h, usage=rec.get("usage", {}))


def _pending(kind: str, role: str, h: str, payload: dict[str, Any], stop: str, meta: dict[str, Any],
             note: str) -> Result:
    call_id = _log(run_id=meta.get("run_id"), role=role, model=None, h=h, replayed=False, stop=stop, tin=0, tout=0,
                   cost=0.0, latency_ms=0, kind=kind, request=payload, response={"note": note},
                   scenario=meta.get("scenario"), agent=meta.get("agent"), prompt_version=meta.get("prompt_version"))
    return Result(status="pending", stop_reason=stop, call_id=call_id, request_hash=h, note=note)


def chat(role: str, messages: list[dict[str, str]], *, run_id: int | None = None, bucket: str = "live",
         agent: str | None = None, prompt_version: str | None = None, json_mode: bool = False,
         max_tokens: int = 2000, scenario: str | None = None) -> Result:
    """A text-model call by role. Returns content as text."""
    payload = {"role": role, "messages": messages, "json_mode": json_mode, "max_tokens": max_tokens}
    h = _hash("chat", payload)
    meta = {"run_id": run_id, "scenario": scenario, "agent": agent, "prompt_version": prompt_version}
    rec = _load_recording(bucket, "chat", h)
    if rec is not None:
        return _finish("chat", role, h, payload, rec, meta)
    est = _cost(role, sum(len(m.get("content", "")) for m in messages) // 3, max_tokens)
    stop = _gate(role, est)
    if stop:
        note = {"offline_miss": "no recording for this call (offline or model service down)",
                "budget": f"daily model budget ${config.DAILY_BUDGET_USD:.2f} does not allow a live call"}[stop]
        return _pending("chat", role, h, payload, stop, meta, note)

    body: dict[str, Any] = {"model": role, "messages": messages, "max_tokens": max_tokens, "temperature": 0}
    if json_mode:
        body["response_format"] = {"type": "json_object"}
    t0 = time.time()
    try:
        r = requests.post(f"{config.GATEWAY_URL}/v1/chat/completions", json=body, timeout=180,
                          headers={"Authorization": f"Bearer {os.environ.get('LITELLM_MASTER_KEY', '')}"})
        latency = int((time.time() - t0) * 1000)
        if r.status_code >= 500 or r.status_code in (401, 403, 429):
            raise requests.RequestException(f"gateway answered {r.status_code}")
        data = r.json()
    except (requests.RequestException, ValueError) as exc:
        _degraded.update({"on": True, "reason": f"model service failed: {str(exc)[:200]}", "at": time.time()})
        return _pending("chat", role, h, payload, "error", meta, _degraded["reason"])
    choice = (data.get("choices") or [{}])[0]
    content = (choice.get("message") or {}).get("content")
    finish = choice.get("finish_reason") or ""
    refusal = (choice.get("message") or {}).get("refusal")
    if finish == "length":
        stop = "error"  # cut off at the token cap: not an answer, never recorded
    else:
        stop = "refusal" if (refusal or finish == "content_filter" or not content) else "end_turn"
    usage = data.get("usage") or {}
    tin, tout = int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0))
    cost = _cost(role, tin, tout)
    model = data.get("model")
    record = {"content": content, "model": model, "stop_reason": stop, "usage": {"input_tokens": tin, "output_tokens": tout},
              "cost_usd": cost, "request": payload, "recorded_at": datetime.now(timezone.utc).isoformat(),
              "prompt_version": prompt_version}
    if stop == "end_turn":
        _save_recording(bucket, "chat", h, record)
    call_id = _log(run_id=run_id, role=role, model=model, h=h, replayed=False, stop=stop, tin=tin, tout=tout,
                   cost=cost, latency_ms=latency, kind="chat", request=payload, response=content,
                   scenario=scenario, agent=agent, prompt_version=prompt_version)
    return Result(status="ok" if stop == "end_turn" else "pending", stop_reason=stop, content=content, model=model,
                  call_id=call_id, replayed=False, cost_usd=cost, request_hash=h,
                  usage={"input_tokens": tin, "output_tokens": tout})


def judge(state: Any, questions: dict[str, dict[str, Any]], *, run_id: int | None = None, bucket: str = "live",
          agent: str | None = None, prompt_version: str | None = None, scenario: str | None = None) -> Result:
    """Typed judgments from Jev. Returns content = {name: answer}. Code makes the decision."""
    payload = {"model": JEV_MODEL, "state": state, "questions": questions}
    h = _hash("judge", payload)
    meta = {"run_id": run_id, "scenario": scenario, "agent": agent, "prompt_version": prompt_version}
    rec = _load_recording(bucket, "judge", h)
    if rec is not None:
        return _finish("judge", "jev", h, payload, rec, meta)
    est = _cost("jev", len(json.dumps(state)) // 3 * max(1, len(questions)), 0)
    stop = _gate("jev", est)
    if stop:
        note = {"offline_miss": "no recording for this judgment (offline or model service down)",
                "budget": f"daily model budget ${config.DAILY_BUDGET_USD:.2f} does not allow a live call"}[stop]
        return _pending("judge", "jev", h, payload, stop, meta, note)
    t0 = time.time()
    try:
        r = requests.post(JEV_URL, json=payload, timeout=60,
                          headers={"Authorization": f"Bearer {os.environ.get('TYPESAFE_API_KEY', '')}"})
        latency = int((time.time() - t0) * 1000)
        if r.status_code >= 500 or r.status_code in (401, 403, 429):
            raise requests.RequestException(f"judgment service answered {r.status_code}")
        if r.status_code >= 400:
            return _pending("judge", "jev", h, payload, "error", meta, f"request refused: {r.text[:300]}")
        data = r.json()
    except (requests.RequestException, ValueError) as exc:
        _degraded.update({"on": True, "reason": f"judgment service failed: {str(exc)[:200]}", "at": time.time()})
        return _pending("judge", "jev", h, payload, "error", meta, _degraded["reason"])
    answers = data.get("answers") or {}
    usage = data.get("usage") or {}
    tin, tout = int(usage.get("input_tokens", 0)), int(usage.get("output_tokens", 0))
    cost = _cost("jev", tin, tout)
    stop = "end_turn" if answers else "refusal"
    record = {"content": answers, "model": data.get("model"), "stop_reason": stop,
              "usage": {"input_tokens": tin, "output_tokens": tout}, "cost_usd": cost, "request": payload,
              "recorded_at": datetime.now(timezone.utc).isoformat(), "prompt_version": prompt_version}
    if stop == "end_turn":
        _save_recording(bucket, "judge", h, record)
    call_id = _log(run_id=run_id, role="jev", model=data.get("model"), h=h, replayed=False, stop=stop, tin=tin,
                   tout=tout, cost=cost, latency_ms=latency, kind="judge", request=payload, response=answers,
                   scenario=scenario, agent=agent, prompt_version=prompt_version)
    return Result(status="ok" if stop == "end_turn" else "pending", stop_reason=stop, content=answers,
                  model=data.get("model"), call_id=call_id, cost_usd=cost, request_hash=h,
                  usage={"input_tokens": tin, "output_tokens": tout})


def noul(answer: dict[str, Any] | None) -> float | None:
    if not answer:
        return None
    v = answer.get("noul")
    return float(v) if v is not None else None


def decide_noul(p: float | None, yes: float | None = None, no: float | None = None) -> str:
    """Map a Noul probability to yes / no / unsettled. Code decides, not the model."""
    if p is None:
        return "unsettled"
    if p >= (config.JUDGE_YES if yes is None else yes):
        return "yes"
    if p <= (config.JUDGE_NO if no is None else no):
        return "no"
    return "unsettled"
