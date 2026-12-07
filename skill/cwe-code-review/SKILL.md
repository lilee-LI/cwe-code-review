---
name: cwe-code-review
description: Use when reviewing Java or C/C++ Git repositories (MR diff reviews or stock codebase reviews) to produce a high-precision CWE-classified defect review list with exact file/line localization, root-cause analysis, and statically verified fixes without requiring a runtime sandbox.
---

# CWE Code Review Skill (Java & C/C++ | MR & Stock)

## Core Principles

1. **Zero-Sandbox Deterministic Grounding**: Never guess line numbers or claim runtime execution. The Python scripts use the standard library. Git checks the actual deliverable patch on an isolated copy. This check establishes that the change applies. Compilation and functional correctness need separate evidence.
2. **Progressive Disclosure**: Read ONLY the workflow and language references matching the detected mode (`mr` vs `stock`) and language (`java` vs `cpp`). Never dump whole config JSONs into context.
3. **Precision-First F1 Discipline**: Discover broadly in Stage 1, then aggressively refute false positives in Stage 2 (Falsifier) using repository L2 memory and concrete counterexamples.

## Routing Table

| Context | Read and Follow |
| --- | --- |
| MR / Commit Diff Review | `references/workflows/mr-review.md` |
| MR with an explicit focus on cross-file business behavior or performance | `references/stages/ordinary-discovery.md`, then `references/stages/ordinary-adjudication.md` |
| Stock / Full-File / Module Review | `references/workflows/stock-review.md` |
| Target includes Java | `references/lang/java-invariants.md` |
| Target includes C or C++ | `references/lang/cpp-invariants.md` |

## Mechanical Execution Pipeline

Run from `<SKILL_ROOT>/scripts/` against `<REPO>` using a fresh work directory for each review.

1. **Stage 0 — Unified Intake, Repo Memory & Callee-Inlined Slicing** (single CLI command):
   - `python stage0_prepare.py --repo <REPO> --mode <auto|mr|stock> [--base <BASE> --head <HEAD> | --diff-file <DIFF>] [--targets <PATHS...>] --work-dir <WORK>`
   - Produces `00_intake.json`, repo-wide `01_repo_memory.json`, callee-inlined `slices/*.txt` (`02_context_slices.json`), `02b_static_hints.json`, `02c_memory_priors.json`, and `00_stage0_summary.json` (`routing_tier`, `timings_ms`).
   - For a commit review use the source directory recorded in `00_intake.json.source_snapshot` for follow-up reads. An empty MR target list completes the code intake with zero target files.
   - For a delegated MR review, send the exact contents of `02d_review_context.txt` to the reviewer. Check the SHA-256, head and omitted sections in `02d_review_context.json`. A routing tier or slice count alone does not establish what the reviewer received. See the MR workflow for partial inputs.
   - Run `python memory_retrieve.py --lang <java|cpp> --query "<keywords>"` again on demand for specific sinks/CWEs.
2. **Stage 1 — Dual-Track Discovery** (`references/stages/01-discovery.md`):
   - For an ordinary business or performance MR, add `--ordinary-paths` to Stage 0. It automatically emits `ordinary_discovery/{business,performance}.txt`, deterministic hot-path leads in `ordinary_discovery/perf_probes.json`, and bounded `return_consumers/` packets (for pinned base..head commits). Send the business and performance packets listed in `ordinary_discovery/index.json` to independent readers when both subjects are in scope. Check changed and removed line coverage. Read the listed overflow if present, or disclose the remaining gap. On an existing general review retain its original nominations. In an ordinary-only review use the ordinary guide and skip unrelated checklists. Record the SHA of each packet actually sent.
   - When a changed return value decides what another production file does, inspect `<WORK>/return_consumers/source.txt` and its index (or run `python ordinary_return_consumers.py --repo <REPO> --base <BASE> --head <HEAD> --out <WORK>/return_consumers` directly for custom budgets). The [return-value guide](references/stages/ordinary-return-consumers.md) explains conditional and assigned uses, search limits and potential bindings. Verify the actual declaration and build configuration before claiming the caller is affected.
   - **Track A (Bare Read)**: Inspect numbered slices in `<WORK>/slices/` (including inlined callees and `Referenced Config` blocks) WITHOUT bug-class checklists; find logic, boundary, arithmetic, resource, and concurrency bugs.
   - **Track B (Guided + Trace)**: Cross-check `02b_static_hints.json`, `02c_memory_priors.json`, invariant cards (`configs/cards_<lang>.json`), and `01_repo_memory.json`; trace **fatal-consumer-first** across 1-hop callers/callees.
   - Write merged raw candidates to `<WORK>/03_raw_candidates.json`.
   - Keep the same candidate IDs through adjudication. Record the evidence for dismissing an item or the missing fact for an item marked `NEEDS_EVIDENCE`.
3. **Stage 2 — Independent Falsifier Gate** (`references/stages/02-falsifier.md`):
   - For ordinary candidates use the independent ordinary adjudication guide. Keep a proven bounded effect separate from a contradicted claim. Read the complete conditional and an actual caller on the nominated path before dismissing it. If a decisive declaration is absent, request the smallest source expansion that could settle it.
   - Evaluate every candidate in a fresh context (subagent if supported, or strict role-switch reading ONLY `<WORK>` artifacts + numbered source). Attempt to disprove via path feasibility, repo guards (`01_repo_memory.json`), MR attribution, and the **Actionable Defect Bar (Anti-Nitpick Gate: do NOT escalate style/EOF nits into CWE defects when a file is otherwise safe)**.
   - Use `CONFIRMED_STATIC`, `REFUTED`, `PRE_EXISTING_UNRELATED`, or `NEEDS_EVIDENCE`. If a specific missing source prevents a decision, use the MR workflow to obtain it and record the outcome under the original ID.
4. **Stage 3 — Grounded CWE & Dual-Anchor Localization** (`references/stages/03-cwe-and-comment.md`):
   - Call `python cwe_lookup.py --lang <java|cpp> --query "<mechanism>"` to resolve the most specific supported `primary_cwe`, `parent_cwe`, and `related_cwe_chain` using confusion-pair rules.
   - Record exact `root_cause_location` and `sink_location` from numbered slices.
5. **Stage 4 — Static Patch Synthesis & 5-Guardrail Verification** (`references/stages/04-static-patch.md`):
   - Give the model exactly one output contract. With the ordinary exact-line contract, request `solution.fix_guidance` and `solution.source_edits` only. With the unified diff contract request `solution.fix_guidance` and `solution.patch_diff` only. For an existing dual-format ordinary reply, `verify_grounding.py --allow-equivalent-edits` can accept it only if both alternatives pass Git verification independently and produce byte-identical results. If a confirmed ordinary finding fails solely on its patch format, keep the decision and request one focused rewrite of the solution. Use `ordinary_patch_reply.py` to read a one-item correction, then run grounding again.
   - Synthesize minimal, compile-safe unified diffs (`solution.patch_diff`) checked against repo imports/includes, method signatures/`throws`, and cleanup paths.
   - Write `<WORK>/04_verified_candidates.json` and run (auto-discovers `04_verified_candidates.json`, `00_intake.json`, `patch_behavior/*.json` -> writes `05_grounding_report.json`; explicit flags override):
     `python verify_grounding.py --repo <REPO> --work-dir <WORK>`
   - Resolve failed checks before closeout. If an issue remains unverified, keep its reason visible in `filtered_out` and disclose the incomplete review. Git application does not establish that the fix works.
   - For an ordinary MR where the fix belongs in another changed production file, keep the original root and sink. Read the changed caller or consumer, then supply a single-file unified diff with its full path. Use `verify_grounding.py --allow-ordinary-cross-file-fix` and a separately obtained `--patch-behavior-record` for the exact proposed patch. Until the trigger and normal controls pass, leave the repair pending. See [ordinary repair evidence](references/stages/ordinary-evidence.md).
6. **Stage 5 — Canonical Reduce, Suppression & Render**:
   - For an ordinary review, record the planned topics before sending discovery requests. From the host's actual replies, pass `--ordinary-completeness <WORK>/ordinary_delivery.json` alongside the raw candidates and intake. Use the reviewed head and the same candidate IDs as the raw nominations. Record a valid empty reply as `{"status":"returned","candidate_ids":[]}`. A missing, timed-out or invalid reply needs `{"status":"technical_failure","reason":"<what failed>"}`. A model's claim of completion cannot supply this record. The following example records a performance reader timeout.
     ```json
     {"schema_version":1,"head":"<full intake.head_commit>","planned_topics":["business","performance"],"discovery":{"business":{"status":"returned","candidate_ids":["B1"]},"performance":{"status":"technical_failure","reason":"timeout"}},"adjudication":{"expected_ids":["B1"],"returned_ids":["B1"]}}
     ```
     List every expected adjudication, including any earlier nominations retained in this run. Count a returned ID only after receiving its decision. Missing topics or decisions are disclosed at the top of the Markdown and mark the JSON incomplete. Independently verified findings still appear.
   - For candidates assessed with the ordinary guide, pass `--ordinary-claims --raw-candidates <WORK>/03_raw_candidates.json`. When trusted results from testing the exact proposed patch exist, pass `--patch-behavior-record <FILE>`. A failing control blocks that repair. The decision history retains the original candidate. Source-traced observations and independently measured effects have separate sections and do not count as formal defects.
   - `python reduce_and_render.py --repo <REPO> --work-dir <WORK> [--out-sarif <OUT>/review_result.sarif]` (auto-discovers `<WORK>` artifacts including `00_intake.json`, `00_stage0_summary.json`, `03_raw_candidates.json`, `04_verified_candidates.json`, `05_grounding_report.json`, `ordinary_delivery.json`, `patch_behavior/*.json`, `patch_counterexamples/*.json`, and `observations/*.json`, writing `REVIEW_COMMENTS.md` and `review_result.json`; explicit flags override)
   - Automatically applies repo-level `.cwe-review-ignore.json` / inline `cwe-ignore:` suppressions and attaches deterministic fingerprints & Stage 0 telemetry.
   - Pass `--raw-candidates <WORK>/03_raw_candidates.json` to account for each original ID in `review_result.json.candidate_history`. Unresolved items stay separate from confirmed findings.

## Dual-Mode Agent Execution

- **If internal Agent supports subagents**: Spawn fresh-context subagents for Track A, Track B, Falsifier (Stage 2), and Patch Auditor (Stage 4). Parent owns file merging and script execution.
- **If single-agent loop**: Persist each stage's JSON to `<WORK>/`, then explicitly discard prior assumptions and re-read only `<WORK>/01_repo_memory.json`, `<WORK>/slices/*.txt`, and the JSON artifact before acting as Falsifier or Patch Auditor.

## Final Output Contract

Always deliver:
1. **`REVIEW_COMMENTS.md`**: Chinese Markdown review comment list where EVERY finding contains 4 explicit sections: `CWE 缺陷分类`, `缺陷定位` (file + exact lines + snippet), `缺陷原因` (root cause + trace + concrete trigger + impact), and `解决方案` (fix guidance + verified unified diff).
2. **`review_result.json`**: Machine-readable schema produced solely by `reduce_and_render.py`.
