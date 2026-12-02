# Stock Codebase Review Workflow

## Purpose
Review existing (stock) Java or C/C++ files/modules in a Git repository with **balanced Recall and Precision** within bounded context and latency.

## Step-by-Step Protocol

1. **Intake & Target Discovery**:
   ```bash
   python <SKILL_ROOT>/scripts/inspect_repo.py --repo <REPO> --mode stock [--targets <PATH...>] --work-dir <WORK>
   python <SKILL_ROOT>/scripts/build_repo_memory.py --repo <REPO> --work-dir <WORK>
   python <SKILL_ROOT>/scripts/build_context_slice.py --repo <REPO> --work-dir <WORK> --max-slice-lines 300
   python <SKILL_ROOT>/scripts/static_prefilter.py --repo <REPO> --work-dir <WORK>
   ```

2. **Risk-Prioritized Slice Scheduling**:
   `02_context_slices.json` orders slices by `risk_score` descending.
   - Always inspect high-risk slices first (parsers, network/HTTP endpoints, SQL/file I/O, deserialization, manual memory management, concurrency).
   - For large files split into multiple slices, process each slice cleanly rather than pasting an entire 2,000-line file into one prompt.

3. **Cross-File Context Lookup**:
   When a slice calls a helper or receives an external parameter whose guard is unknown:
   - Check `<WORK>/01_repo_memory.json` first to see if the callee is a known repo sanitizer/validator/non-null allocator.
   - Read the callee or caller definition directly in `<REPO>` to confirm whether preconditions hold before emitting or refuting a finding.

4. **Lightweight Coverage Check**:
   Use `coverage_manifest` in `02_context_slices.json` to ensure no high-risk function in target files was skipped. Remember: reading coverage aids recall; it is never a proof of safety.
