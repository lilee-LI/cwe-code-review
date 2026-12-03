#!/usr/bin/env python3
"""Stage 0E: Pure-Python BM25/tag retriever over offline-compiled ACE memory Playbooks."""
from __future__ import annotations

import argparse
import json
import math
import re
from pathlib import Path
from typing import Any

DEFAULT_MEMORY_DIR = Path(__file__).resolve().parent.parent / "memory"
TOKEN_RE = re.compile(r"CWE-\d+|[a-zA-Z0-9_]+")
CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")


def _tokenize(text: str) -> list[str]:
    tokens = [t.lower() for t in TOKEN_RE.findall(text)]
    for run in CJK_RUN_RE.findall(text):
        if len(run) == 1:
            tokens.append(run)
        else:
            for idx in range(len(run) - 1):
                tokens.append(run[idx : idx + 2])
    return tokens


def _bm25_rank(docs: list[dict[str, Any]], query_tokens: list[str], top_k: int, boost_cwes: set[str]) -> list[dict[str, Any]]:
    if not docs:
        return []
    tokenized = []
    df: dict[str, int] = {}
    for doc in docs:
        blob = " ".join([
            str(doc.get("summary", "")),
            " ".join(doc.get("tags", [])),
            " ".join(doc.get("cwe_ids", [])),
            str(doc.get("trigger_shape", "")),
            str(doc.get("safe_idiom", "")),
            str(doc.get("decision_rule", "")),
            str(doc.get("fix_template", "")),
        ])
        toks = _tokenize(blob)
        tokenized.append(toks)
        for term in set(toks):
            df[term] = df.get(term, 0) + 1

    n_docs = len(docs)
    avgdl = sum(len(t) for t in tokenized) / max(1, n_docs)
    k1 = 1.5
    b = 0.75

    scored: list[tuple[float, int, dict[str, Any]]] = []
    for idx, (doc, toks) in enumerate(zip(docs, tokenized)):
        score = 0.0
        tf: dict[str, int] = {}
        for t in toks:
            tf[t] = tf.get(t, 0) + 1
        dl = len(toks)
        for q in query_tokens:
            if q not in tf:
                continue
            idf = math.log(1.0 + (n_docs - df.get(q, 0) + 0.5) / (df.get(q, 0) + 0.5))
            freq = tf[q]
            denom = freq + k1 * (1.0 - b + b * dl / max(1.0, avgdl))
            score += idf * (freq * (k1 + 1.0)) / max(1e-9, denom)

        doc_cwes = {c.upper() for c in doc.get("cwe_ids", [])}
        if boost_cwes & doc_cwes:
            score += 3.0
        if score > 0 or not query_tokens:
            scored.append((score, idx, doc))

    scored.sort(key=lambda item: (-item[0], item[1]))
    return [item[2] for item in scored[:top_k]]


def retrieve_memory(
    language: str,
    query: str = "",
    sinks: str = "",
    cwe: str = "",
    top_k: int = 5,
    memory_dir: Path = DEFAULT_MEMORY_DIR,
    mode: str = "all",
) -> dict[str, Any]:
    lang_norm = "cpp" if language.lower() in {"c", "cpp", "c++"} else "java"
    mode_norm = (mode or "all").strip().lower()
    q_text = f"{query} {sinks} {cwe}".strip()
    q_tokens = _tokenize(q_text)
    boost_cwes = {c.strip().upper() for c in re.findall(r"CWE-\d+", cwe.upper())}

    def load_entries(fname: str) -> list[dict[str, Any]]:
        path = memory_dir / fname
        if not path.is_file():
            return []
        data = json.loads(path.read_text(encoding="utf-8"))
        entries: list[dict[str, Any]] = []
        for e in data.get("entries", []):
            if e.get("status", "promoted") != "promoted":
                continue
            entry_mode = str(e.get("mode") or "all").strip().lower()
            if mode_norm != "all" and entry_mode not in {"all", "both", mode_norm}:
                continue
            entries.append(e)
        return entries

    pos_docs = load_entries(f"positive_patterns_{lang_norm}.json")
    fp_docs = load_entries(f"fp_suppression_{lang_norm}.json")
    dis_docs = [e for e in load_entries("cwe_disambiguation.json") if e.get("language") in {lang_norm, "both", None}]
    fix_docs = [e for e in load_entries("fix_recipes.json") if e.get("language") in {lang_norm, "both", None}]

    return {
        "schema_version": 1,
        "language": lang_norm,
        "mode": mode_norm,
        "query": q_text,
        "positive_patterns": _bm25_rank(pos_docs, q_tokens, top_k, boost_cwes),
        "fp_suppression": _bm25_rank(fp_docs, q_tokens, top_k, boost_cwes),
        "cwe_disambiguation": _bm25_rank(dis_docs, q_tokens, min(top_k, 5), boost_cwes),
        "fix_recipes": _bm25_rank(fix_docs, q_tokens, min(top_k, 5), boost_cwes),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lang", required=True, choices=["java", "c", "cpp"])
    parser.add_argument("--query", default="")
    parser.add_argument("--sinks", default="")
    parser.add_argument("--cwe", default="")
    parser.add_argument("--top-k", default=5, type=int)
    parser.add_argument("--memory-dir", default=DEFAULT_MEMORY_DIR, type=Path)
    parser.add_argument("--mode", default="all", choices=["all", "mr", "stock"])
    args = parser.parse_args()

    result = retrieve_memory(args.lang, args.query, args.sinks, args.cwe, args.top_k, args.memory_dir, mode=args.mode)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
