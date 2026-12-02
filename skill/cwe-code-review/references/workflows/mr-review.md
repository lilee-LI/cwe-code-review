# MR Diff Review Workflow

## Purpose
Review a Merge Request / Pull Request / Commit diff in a complete Git repository with **high Precision & F1**, ensuring:
1. Cross-file and enclosing-function context are never lost when inspecting a small diff hunk.
2. Pre-existing unrelated bugs outside the MR's responsibility are NOT reported as MR defects.

## Step-by-Step Protocol

1. **Intake & Diff Hunk Extraction**:
   ```bash
   python <SKILL_ROOT>/scripts/inspect_repo.py --repo <REPO> --mode mr --base <BASE> --head <HEAD> --work-dir <WORK>
   ```
   (If reviewing the latest commit against its parent, `--base` may be omitted and `HEAD~1..HEAD` is used automatically. If a patch file is supplied, use `--diff-file <PATH>`.)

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

3. **MR Attribution Rule (Mandatory for Precision)**:
   Every candidate finding MUST classify its `mr_relation` honestly:
   - `INTRODUCED_BY_DIFF`: Buggy logic or missing check was directly added or modified by the MR.
   - `EXPOSED_BY_DIFF`: MR changed callers/dataflow/removed a guard, making an existing dormant path reachable/exploitable.
   - `INCOMPLETE_FIX_IN_DIFF`: MR attempted to fix a flaw in the modified function/branch itself, yet left a concrete bypass on that exact changed path. Do NOT escalate untouched sibling overloads/serialization hooks (`PRE_EXISTING_UNRELATED`) or explicit caller-supplied dependency paths when the changed default path was cleanly hardened.
   - `PRE_EXISTING_UNRELATED`: Bug sits in untouched code outside the MR's causal impact.

   In MR mode, `reduce_and_render.py` **automatically filters `PRE_EXISTING_UNRELATED`** from `REVIEW_COMMENTS.md` so MR Precision/F1 is never penalized for unrelated legacy debt.

4. **Check Deleted Lines Carefully**:
   Always inspect `deleted_hunks` in slices: removing a `free()`, `close()`, `unlock()`, `@PreAuthorize`, `normalize().startsWith()`, or bounds check is a top MR regression pattern.
