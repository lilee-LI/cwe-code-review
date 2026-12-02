---
name: cwe-code-review
description: Use when reviewing Java or C/C++ Git repositories (MR diff reviews or stock codebase reviews) to produce a high-precision CWE-classified defect review list with exact file/line localization, root-cause analysis, and statically verified fixes without requiring a runtime sandbox.
---

# CWE Code Review Skill (Java & C/C++ | MR & Stock)

## Core Principles

1. **Zero-Sandbox Deterministic Grounding**: Never guess line numbers or claim runtime execution. All scripts use Python 3 stdlib only; every finding, CWE ID, code snippet, and unified diff is verified against actual repository files.
2. **Progressive Disclosure**: Read ONLY the workflow and language references matching the detected mode (`mr` vs `stock`) and language (`java` vs `cpp`). Never dump whole config JSONs into context.
3. **Precision-First F1 Discipline**: Discover broadly in Stage 1, then aggressively refute false positives in Stage 2 (Falsifier) using repository L2 memory and concrete counterexamples.

## Routing Table

| Context | Read and Follow |
| --- | --- |
| MR / Commit Diff Review | `references/workflows/mr-review.md` |
| Stock / Full-File / Module Review | `references/workflows/stock-review.md` |
| Target includes Java | `references/lang/java-invariants.md` |
| Target includes C or C++ | `references/lang/cpp-invariants.md` |

## Mechanical Execution Pipeline

Run from `<SKILL_ROOT>/scripts/` against `<REPO>` with `--work-dir <REPO>/.review_work`:

1. **Stage 0 — Unified Intake, Repo Memory & Callee-Inlined Slicing** (single CLI command):
   - `python stage0_prepare.py --repo <REPO> --mode <auto|mr|stock> [--targets <PATHS...>] --work-dir <WORK>`
   - Produces `00_intake.json`, repo-wide `01_repo_memory.json`, callee-inlined `slices/*.txt` (`02_context_slices.json`), `02b_static_hints.json`, `02c_memory_priors.json`, and `00_stage0_summary.json` (`routing_tier`, `timings_ms`).
   - Run `python memory_retrieve.py --lang <java|cpp> --query "<keywords>"` again on demand for specific sinks/CWEs.
2. **Stage 1 — Dual-Track Discovery** (`references/stages/01-discovery.md`):
   - **Track A (Bare Read)**: Inspect numbered slices in `<WORK>/slices/` (including inlined callees and `Referenced Config` blocks) WITHOUT bug-class checklists; find logic, boundary, arithmetic, resource, and concurrency bugs.
   - **Track B (Guided + Trace)**: Cross-check `02b_static_hints.json`, `02c_memory_priors.json`, invariant cards (`configs/cards_<lang>.json`), and `01_repo_memory.json`; trace **fatal-consumer-first** across 1-hop callers/callees.
   - Write merged raw candidates to `<WORK>/03_raw_candidates.json`.
3. **Stage 2 — Independent Falsifier Gate** (`references/stages/02-falsifier.md`):
   - Evaluate every candidate in a fresh context (subagent if supported, or strict role-switch reading ONLY `<WORK>` artifacts + numbered source). Attempt to disprove via path feasibility, repo guards (`01_repo_memory.json`), MR attribution, and the **Actionable Defect Bar (Anti-Nitpick Gate: do NOT escalate style/EOF nits into CWE defects when a file is otherwise safe)**.
   - Keep `CONFIRMED_STATIC` vs `REFUTED` / `PRE_EXISTING_UNRELATED` explicitly tagged.
4. **Stage 3 — Grounded CWE & Dual-Anchor Localization** (`references/stages/03-cwe-and-comment.md`):
   - Call `python cwe_lookup.py --lang <java|cpp> --query "<mechanism>"` to resolve the most specific Base-level `primary_cwe`, `parent_cwe`, and `related_cwe_chain` using confusion-pair rules.
   - Record exact `root_cause_location` and `sink_location` from numbered slices.
5. **Stage 4 — Static Patch Synthesis & 5-Guardrail Verification** (`references/stages/04-static-patch.md`):
   - Synthesize minimal, compile-safe unified diffs (`solution.patch_diff`) checked against repo imports/includes, method signatures/`throws`, and cleanup paths.
   - Write `<WORK>/04_verified_candidates.json` and run:
     `python verify_grounding.py --repo <REPO> --input <WORK>/04_verified_candidates.json --intake <WORK>/00_intake.json --output <WORK>/05_grounding_report.json`
   - Fix any grounding, diff-apply, or comment-linter failures before closeout.
6. **Stage 5 — Canonical Reduce, Suppression & Render**:
   - `python reduce_and_render.py --candidates <WORK>/04_verified_candidates.json --grounding <WORK>/05_grounding_report.json --intake <WORK>/00_intake.json --repo <REPO> --out-md <OUT>/REVIEW_COMMENTS.md --out-json <OUT>/review_result.json [--out-sarif <OUT>/review_result.sarif]`
   - Automatically applies repo-level `.cwe-review-ignore.json` / inline `cwe-ignore:` suppressions and attaches deterministic fingerprints & Stage 0 telemetry.

## Dual-Mode Agent Execution

- **If internal Agent supports subagents**: Spawn fresh-context subagents for Track A, Track B, Falsifier (Stage 2), and Patch Auditor (Stage 4). Parent owns file merging and script execution.
- **If single-agent loop**: Persist each stage's JSON to `<WORK>/`, then explicitly discard prior assumptions and re-read only `<WORK>/01_repo_memory.json`, `<WORK>/slices/*.txt`, and the JSON artifact before acting as Falsifier or Patch Auditor.

## Final Output Contract

Always deliver:
1. **`REVIEW_COMMENTS.md`**: Chinese Markdown review comment list where EVERY finding contains 4 explicit sections: `CWE 缺陷分类`, `缺陷定位` (file + exact lines + snippet), `缺陷原因` (root cause + trace + concrete trigger + impact), and `解决方案` (fix guidance + verified unified diff).
2. **`review_result.json`**: Machine-readable schema produced solely by `reduce_and_render.py`.
