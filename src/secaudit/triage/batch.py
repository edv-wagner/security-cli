"""Message Batches mode: ~50% cheaper, results usually < 1h (max 24h). State lives in <run>/triage/batch.json.
Batches do not support server-side fallbacks, so refused/missing entries become 'needs_review' fallbacks."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.findings.models import Finding
from secaudit.logging import Output
from secaudit.store.db import Store
from secaudit.triage import context_builder as cb
from secaudit.triage.client import Usage, max_tokens_for, system_blocks, user_message
from secaudit.triage.pipeline import (
    TriageOutcome,
    cache_key,
    cost_of,
    estimate_cost,
    fallback_record,
    groups_of,
    select,
)
from secaudit.triage.prompts import PROMPT_VERSION
from secaudit.triage.schemas import TriageBatchResult, TriageRecord

STATE = "batch.json"


@dataclass
class BatchState:
    batch_id: str
    groups: dict[str, list[str]]          # custom_id -> fingerprints
    keys: dict[str, str]                  # fingerprint -> cache key
    estimated_cost_usd: float


def _params(cfg: GlobalConfig, ctx: str, xml: list[str]) -> dict[str, Any]:
    import anthropic
    c = cfg.triage
    return {"model": c.model, "max_tokens": max_tokens_for(len(xml)), "system": system_blocks(ctx),
            "messages": [user_message(xml)], "thinking": {"type": "adaptive"},
            "output_config": {"effort": c.effort, "format": {
                "type": "json_schema", "schema": anthropic.transform_schema(TriageBatchResult)}}}


async def submit(findings: list[Finding], t: TargetConfig, cfg: GlobalConfig, out: Output, store: Store,
                 run_dir: Path, sdk: Any | None = None, yes: bool = False, api_key: str | None = None) -> TriageOutcome:
    c = cfg.triage
    res = TriageOutcome()
    cand = select(findings, c)
    ctx = cb.build_app_context(t, c, cfg.report.language)
    todo, keys = [], {}
    for f in cand:
        ev = cb.evidence_for(f, t, c)
        ev_json = json.dumps(ev, sort_keys=True, default=str)
        key = cache_key(f, ev_json, c)
        hit = store.cache_get(key)
        if hit:
            f.triage = TriageRecord.model_validate_json(hit).model_copy(update={"source": "cache"})
            res.from_cache += 1
        else:
            keys[f.fingerprint] = key
            todo.append((f, cb.render_finding(ev)))
    if not todo:
        res.skipped = "nothing to submit (all cached or no candidates)"
        return res
    groups = groups_of(todo, c.group_size)
    res.est_cost_usd = estimate_cost(ctx, [[x for _, x in g] for g in groups], len(todo), c, batch=True)
    if res.est_cost_usd > c.max_cost_usd:
        res.skipped = f"estimated batch cost ${res.est_cost_usd:.2f} exceeds max_cost_usd ${c.max_cost_usd:.2f}"
        return res
    if sdk is None:
        import anthropic
        sdk = anthropic.AsyncAnthropic(api_key=api_key)
    reqs: list[Any] = []
    gmap: dict[str, list[str]] = {}
    for i, g in enumerate(groups):
        cid = f"g{i:04d}"
        gmap[cid] = [f.fingerprint for f, _ in g]
        reqs.append({"custom_id": cid, "params": _params(cfg, ctx, [x for _, x in g])})
    batch = await sdk.messages.batches.create(requests=reqs)
    d = run_dir / "triage"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    (d / STATE).write_text(json.dumps({"batch_id": batch.id, "groups": gmap, "keys": keys,
                                       "estimated_cost_usd": res.est_cost_usd}))
    res.skipped = f"batch {batch.id} submitted ({len(reqs)} requests, ≈ ${res.est_cost_usd:.2f}); fetch with `secaudit triage collect <run-id>`"
    return res


async def collect(findings: list[Finding], cfg: GlobalConfig, out: Output, store: Store, run_dir: Path,
                  sdk: Any | None = None, api_key: str | None = None) -> TriageOutcome:
    c = cfg.triage
    res = TriageOutcome()
    sf = run_dir / "triage" / STATE
    if not sf.exists():
        res.skipped = "no batch submitted for this run"
        return res
    st = json.loads(sf.read_text())
    if sdk is None:
        import anthropic
        sdk = anthropic.AsyncAnthropic(api_key=api_key)
    batch = await sdk.messages.batches.retrieve(st["batch_id"])
    if batch.processing_status != "ended":
        res.skipped = f"batch {st['batch_id']} still {batch.processing_status}"
        return res
    by_fp = {f.fingerprint: f for f in findings}
    usage = Usage()
    answered: set[str] = set()
    async for item in await sdk.messages.batches.results(st["batch_id"]):     # results arrive in any order
        fps = st["groups"].get(item.custom_id, [])
        if item.result.type != "succeeded":
            res.notes.append(f"{item.custom_id}: {item.result.type}")
            continue
        msg = item.result.message  # type: ignore[union-attr]
        usage.add(msg.usage)
        if msg.stop_reason == "refusal":
            res.notes.append(f"{item.custom_id}: refusal")
            continue
        text = "".join(getattr(b, "text", "") for b in msg.content if getattr(b, "type", "") == "text")
        try:
            parsed = TriageBatchResult.model_validate_json(text)
        except ValueError as e:
            res.notes.append(f"{item.custom_id}: unparsable result ({str(e)[:80]})")
            continue
        for r in parsed.results:
            f = by_fp.get(r.fingerprint)
            if f is not None and r.fingerprint in fps:
                f.triage = TriageRecord(result=r, source="llm", model=c.model, prompt_version=PROMPT_VERSION)
                store.cache_put(st["keys"][r.fingerprint], f.triage.model_dump_json())
                answered.add(r.fingerprint)
                res.triaged += 1
    for fps in st["groups"].values():
        for fp in fps:
            if fp not in answered and fp in by_fp:
                by_fp[fp].triage = fallback_record(by_fp[fp], "Batch lieferte kein Ergebnis für dieses Finding.", c)
                res.fallback += 1
    res.usage = usage
    res.cost_usd = cost_of(usage, c, batch=True)
    sf.rename(sf.with_name("batch.collected.json"))
    return res
