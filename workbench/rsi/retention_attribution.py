"""Attribute a previously matched, ordinary review mechanism to a pipeline stage.

Matchings are explicit human or independently validated mechanism IDs. Neither source
coordinates nor CWE are sufficient to identify a finding. This module does no matching.
"""
from __future__ import annotations


def trace_reference(ref, raw_matches, confirmed_matches, decisions, first_ids, final_ids,
                    filters, missing_stages=()):
    """Trace one reference using original candidates, host decisions and actual published IDs."""
    if not set(first_ids) <= set(final_ids) <= set(confirmed_matches):
        raise ValueError("published IDs must preserve the first pass and have a confirmation")
    raw = {cid for cid, refs in raw_matches.items() if ref in refs}
    confirmed = {cid for cid, refs in confirmed_matches.items() if ref in refs}
    if any(decisions.get(cid) != "CONFIRMED_STATIC" for cid in confirmed):
        raise ValueError("matched confirmation lacks a confirmed verdict")
    if confirmed & set(first_ids):
        stage = "published_first"
    elif confirmed & set(final_ids):
        stage = "published_after_patch_repair"
    elif confirmed:
        stage = "blocked_after_confirmation"
    elif any(cid not in decisions for cid in raw):
        stage = "adjudication_unavailable"
    elif raw:
        stage = "no_matching_confirmation"
    elif any(s == "discovery" for _,s in missing_stages):
        stage = "discovery_incomplete"
    else:
        stage = "not_discovered"
    return {"stage":stage,"discovery_ids":sorted(raw),"confirmed_ids":sorted(confirmed),
            "verdicts":{cid:decisions.get(cid) for cid in sorted(raw | confirmed)},
            "host_reasons":{cid:filters[cid] for cid in sorted(confirmed - set(final_ids)) if cid in filters}}
