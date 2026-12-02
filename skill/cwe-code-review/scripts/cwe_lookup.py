#!/usr/bin/env python3
"""Stage 3: Query local MITRE CWE catalog with hierarchy path and confusion-pair disambiguation."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parent.parent / "configs" / "cwe_catalog.json"
TOKEN_RE = re.compile(r"[a-zA-Z0-9_]+|CWE-\d+")

ABSTRACTION_BONUS = {
    "Base": 2.0,
    "Variant": 1.6,
    "Class": 0.4,
    "Pillar": 0.0,
}


def build_hierarchy_path(cwe_id: str, by_id: dict[str, dict[str, Any]]) -> list[str]:
    path: list[str] = []
    cur: str | None = cwe_id
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        path.append(cur)
        node = by_id.get(cur)
        cur = node.get("parent_cwe") if node else None
    path.reverse()
    return path


def lookup_cwe(
    language: str,
    query: str = "",
    cwe_id: str = "",
    top_k: int = 6,
    catalog_path: Path = DEFAULT_CATALOG_PATH,
) -> dict[str, Any]:
    lang_norm = "cpp" if language.lower() in {"c", "cpp", "c++"} else "java"
    lang_aliases = {lang_norm, "c"} if lang_norm == "cpp" else {"java"}
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    entries = catalog.get("cwes", [])
    by_id = {e["cwe_id"].upper(): e for e in entries}

    q_tokens = {t.lower() for t in TOKEN_RE.findall(f"{query} {cwe_id}")}
    target_cwe = cwe_id.strip().upper() if cwe_id else ""

    scored: list[tuple[float, dict[str, Any]]] = []
    for entry in entries:
        entry_langs = set(entry.get("languages", []))
        if not (entry_langs & lang_aliases):
            continue
        cid = entry["cwe_id"].upper()
        score = 0.0
        if target_cwe and cid == target_cwe:
            score += 100.0

        kw_tokens = {t.lower() for kw in entry.get("keywords", []) for t in TOKEN_RE.findall(kw)}
        sink_tokens = {t.lower() for s in entry.get("typical_sinks", []) for t in TOKEN_RE.findall(s)}
        text_tokens = {t.lower() for t in TOKEN_RE.findall(f"{entry.get('name_en','')} {entry.get('name_zh','')} {entry.get('definition','')}")}

        score += 3.0 * len(q_tokens & kw_tokens)
        score += 2.5 * len(q_tokens & sink_tokens)
        score += 1.0 * len(q_tokens & text_tokens)
        if score > 0 or not q_tokens:
            score += ABSTRACTION_BONUS.get(entry.get("abstraction", "Base"), 0.5)
            scored.append((score, entry))

    scored.sort(key=lambda item: (-item[0], item[1]["cwe_id"]))
    top_entries = []
    top_ids: set[str] = set()
    for sc, entry in scored[:top_k]:
        cid = entry["cwe_id"]
        top_ids.add(cid)
        enriched = dict(entry)
        enriched["score"] = round(sc, 2)
        enriched["hierarchy_path"] = build_hierarchy_path(cid, by_id)
        top_entries.append(enriched)

    relevant_pairs = [
        cp for cp in catalog.get("confusion_pairs", [])
        if (set(cp.get("pair", [])) & top_ids) and (set(cp.get("languages", [])) & lang_aliases)
    ]

    disambiguation_rules: list[dict[str, Any]] = []
    disambig_path = catalog_path.resolve().parent.parent / "memory" / "cwe_disambiguation.json"
    if disambig_path.is_file():
        try:
            disambig_doc = json.loads(disambig_path.read_text(encoding="utf-8"))
            for entry in disambig_doc.get("entries", []):
                if entry.get("status") != "promoted":
                    continue
                entry_lang = str(entry.get("language", "")).lower()
                if entry_lang and entry_lang not in lang_aliases:
                    continue
                entry_cwes = {str(x).upper() for x in entry.get("cwe_ids", [])}
                if entry_cwes & top_ids:
                    disambiguation_rules.append({
                        "rule_id": entry.get("rule_id"),
                        "cwe_ids": entry.get("cwe_ids", []),
                        "summary": entry.get("summary", ""),
                        "decision_rule": entry.get("decision_rule", ""),
                    })
        except (OSError, json.JSONDecodeError):
            pass

    return {
        "schema_version": 1,
        "language": lang_norm,
        "query": query,
        "candidates": top_entries,
        "confusion_pairs": relevant_pairs,
        "disambiguation_rules": disambiguation_rules,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lang", required=True, choices=["java", "c", "cpp"])
    parser.add_argument("--query", default="")
    parser.add_argument("--cwe", default="")
    parser.add_argument("--top-k", default=6, type=int)
    parser.add_argument("--catalog", default=DEFAULT_CATALOG_PATH, type=Path)
    args = parser.parse_args()

    result = lookup_cwe(args.lang, args.query, args.cwe, args.top_k, args.catalog)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
