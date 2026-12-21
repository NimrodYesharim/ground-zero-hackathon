"""The planted claim: one labelled false claim per run, sent through the Gatekeeper like any other.

It proves the Gatekeeper catches a confident claim its proof does not support. It is counted once
and kept apart from the real agents in every rate (hallucinations.planted). The switch is for checks
only; every demo run has it on.
"""
from __future__ import annotations

from typing import Any

from groundzero import config, runs
from groundzero.evidence import gatekeeper


def plant(run_id: int, cve_id: str, card: dict[str, Any], facts: list) -> tuple[int, str] | None:
    if not config.PLANTED_CLAIM:
        return None
    # a device without the product, claimed to run the first affected version: its own software list says otherwise
    target = next((f for f in facts if not f.present and "software" in f.proofs), None)
    rng = next((r for r in card.get("affected", []) if r.get("from")), None)
    if target is None or rng is None:
        return None
    version = str(rng["from"])
    cid, verdict = gatekeeper.submit(
        agent="planted", subject={"cve_id": cve_id, "device_id": target.device_id, "planted": True},
        statement=f"[planted] {target.device_id} runs the affected product at version {version}",
        value={"version": version}, proof_ids=[target.proofs["software"]], run_id=run_id, planted=True,
        claim_key=f"planted:{run_id}")
    runs.message(run_id, "gatekeeper", f"planted claim on {target.device_id}: {verdict} (it must be rejected)")
    return cid, verdict
