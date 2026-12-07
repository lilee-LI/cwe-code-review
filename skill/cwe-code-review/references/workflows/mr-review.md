# MR Diff Review Workflow

## Purpose
Review a Merge Request / Pull Request / Commit diff in a complete Git repository with **high Precision & F1**, ensuring:
1. Cross-file and enclosing-function context are never lost when inspecting a small diff hunk.
2. Pre-existing unrelated bugs outside the MR's responsibility are NOT reported as MR defects.

## Step-by-Step Protocol

For a disputed cross-file business outcome or operation count, follow [Rechecking ordinary business and performance findings](../stages/ordinary-evidence.md) when additional source or a local observation can decide it. Keep the original and subsequent decisions separately.

When the requested scope includes cross-file business behavior or performance, use `stage0_prepare.py --ordinary-paths` with the same review range. Send `ordinary_discovery/business.txt` and `ordinary_discovery/performance.txt` to their respective readers. The index distinguishes primary change coverage across both packets from optional navigation and names any overflow. [Ordinary discovery](../stages/ordinary-discovery.md) describes how to read the producer, decision and consumer together and keep distinct reading time for each subject. [Ordinary adjudication](../stages/ordinary-adjudication.md) explains how to record what the source proves, the practical impact and a contrasting input. Findings still go through normal MR attribution, source grounding and Git validation.

1. **Intake & Diff Hunk Extraction**:
   ```bash
   python <SKILL_ROOT>/scripts/inspect_repo.py --repo <REPO> --mode mr --base <BASE> --head <HEAD> --work-dir <WORK>
   ```
   For commit ranges, subsequent reads use the recorded `source_snapshot` containing tracked regular files at the resolved head. This leaves the checkout unchanged. An initial commit is compared with the empty tree. For an external patch use `--diff-file <PATH>` against its post-change working tree, or pair it with `--head` for a committed tree. A docs-only or out-of-target MR has no source targets.

2. **Build L2 Repo Memory & Diff Impact Cone**:
   ```bash
   python <SKILL_ROOT>/scripts/build_repo_memory.py --repo <REPO> --work-dir <WORK>
   python <SKILL_ROOT>/scripts/build_context_slice.py --repo <REPO> --work-dir <WORK>
   python <SKILL_ROOT>/scripts/static_prefilter.py --repo <REPO> --work-dir <WORK>
   ```
   Each `<WORK>/slices/SLICE-*.txt` includes:
   - The **full enclosing function(s)** around changed lines (not just 3-line hunks)
   - Any **deleted hunks** (`deleted_hunks`) so removed security/cleanup/null checks are caught
   - **1-hop callers** across the repository and referenced **callees**

   For an API or tool-limited reviewer, use the Stage 0 MR handoff. It contains numbered head code, removed lines labelled with their base coordinates, and the selected source for related definitions and possible callers. Java call records identify the declaration when the built-in resolver recognizes the binding. An unresolved call may require the dependency version, the actual implementation, or a wider read from the snapshot. Caller name matches alone do not prove dispatch.

   Read `02d_review_context.json` and send the corresponding `02d_review_context.txt` bytes. The index records which sections fit, their byte offsets and the packet digest. `complete` describes delivery of the selected sections. A long definition can still be an excerpt, with its declared end recorded. If sections are omitted, read the listed ranges from the same snapshot or rebuild with `python review_context.py --repo <REPO> --work-dir <WORK> --max-bytes <BYTES>`. Record the digest of the packet actually sent. A reviewer who could not read the missing sections should disclose the gap.

   When a pending decision depends on the state, overloads or callers in a referenced file, request its full head source with `python review_context.py --repo <REPO> --work-dir <WORK> --expand <RELATIVE_FILE> [<RELATIVE_FILE> ...]`. Read and send the returned packet before deciding that item. This makes a separate handoff and preserves the initial one. An absent external dependency or undocumented product requirement can still leave a question open.

3. **MR Attribution Rule (Mandatory for Precision)**:
   Every candidate finding MUST classify its `mr_relation` honestly:
   - `INTRODUCED_BY_DIFF`: Buggy logic or missing check was directly added or modified by the MR.
   - `EXPOSED_BY_DIFF`: MR changed callers/dataflow/removed a guard, making an existing dormant path reachable/exploitable.
   - `INCOMPLETE_FIX_IN_DIFF`: MR attempted to fix a flaw in the modified function/branch itself, yet left a concrete bypass on that changed path (untouched sibling or legacy code belongs in `PRE_EXISTING_UNRELATED`).
   - `PRE_EXISTING_UNRELATED`: Bug sits in untouched code outside the MR's causal impact.

   In MR mode, `reduce_and_render.py` **automatically filters `PRE_EXISTING_UNRELATED`** from `REVIEW_COMMENTS.md` so MR Precision/F1 is never penalized for unrelated legacy debt.

4. **Check Deleted Lines Carefully**:
   Always inspect `deleted_hunks` in slices: removing a `free()`, `close()`, `unlock()`, `@PreAuthorize`, `normalize().startsWith()`, or bounds check is a top MR regression pattern.
