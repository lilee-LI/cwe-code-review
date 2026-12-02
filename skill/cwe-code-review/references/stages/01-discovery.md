# Stage 1: Dual-Track Complementary Discovery

Empirical finding from prior hunts: **Bare-read general defect discovery** and **guided invariant + cross-file trace** catch non-overlapping bugs. Run both tracks and merge before Stage 2.

## Track A — Bare-Read Deep Inspection (No Checklist Bias)
- Read each numbered slice (`<WORK>/slices/SLICE-*.txt`) line by line, branch by branch.
- Do **NOT** load `cards_*.json` or `02b_static_hints.json` during Track A. Focus purely on:
  - Off-by-one, inverted boolean conditions, operator typos (`&` vs `&&`, `=` vs `==`), missing `break`
  - **Call-site argument mismatches (`CWE-628`)**: verify every function call's arguments match the callee's parameter order & semantic roles (e.g., swapped `onSuccess`/`onError` callbacks, `dst`/`src`, `memset(ptr, len, 0)`)
  - **Authentication & credential handling (`CWE-522`)**: check multi-function auth flows for plaintext password storage in config files and direct `strcmp` password comparison without salted hashing
  - Unchecked edge cases (`0`, `-1`, `INT_MIN`, empty string/list, `NULL`) and wrong return-value checks (`CWE-253`)
  - **Resource & double-pointer aliasing (`CWE-401`, `CWE-415`)**: assign symbolic heap IDs (`H1`, `H2`) to every `malloc`/`calloc`/`new` allocation and trace pointer values step-by-step across `&ptr` wrapper frees (`safeFree(&a)`) and `T**` pointer-swap/out-param helpers (`swap(&a, &b)`) so leaked or overwritten blocks are never missed
  - Resource/lock pairing across early returns, exception branches, and unbounded `while(1)` `accept()` + `fork()`/`pthread_create()` server loops (`CWE-401`, `CWE-770`, `CWE-772`)
  - Race conditions, stale pointers/iterators, state resets (`CWE-362`, `CWE-416`, `CWE-843`)
- **Sink-First Reading Priority**: inspect high-severity security sinks and static hints first (`exec`/`ProcessBuilder`, path/file resolution, SQL/XML/XSS, crypto/cookies, `accept()`+`fork()` loops, `malloc`+`**` aliasing) before low-severity validation issues; on large files (>300 lines), focus on security-relevant methods, entry points, and `02b_static_hints.json` spans rather than auditing boilerplate getters/setters.
- Even when all `02b_static_hints.json` items turn out to be false positives, still inspect security-relevant functions in the slice—semantic bugs (`CWE-522`, `CWE-628`, `CWE-843`, `CWE-401`) often have zero regex hints!
- In MR mode, inspect `deleted_hunks` to spot removed guards or cleanup calls.
- Output raw candidates with `found_by: ["TrackA"]`.

## Track B — Guided Invariant + Static Hints + Fatal-Consumer-First Trace
1. Review `<WORK>/02b_static_hints.json` and the retrieved Playbook patterns (`memory_retrieve.py`).
2. Check applicable invariant assertions in `configs/cards_java.json` or `configs/cards_cpp.json` (never rubber-stamp; verify the concrete `assertion` and `exceptions`).
3. **Fatal-Consumer-First Cross-File Trace**:
   - Start from the dangerous consumer / sink (e.g., `memcpy`, `free`, `executeQuery`, `new File`, `readObject`).
   - Trace backward to the first missing guard or bad state producer, consulting 1-hop callers/callees in `<WORK>/slices/` and reading callee definitions directly in `<REPO>` when needed.
   - Check `01_repo_memory.json` to see if an upstream helper already enforces the contract.
4. Output raw candidates with `found_by: ["TrackB"]` (or `["StaticHint", "TrackB"]`).

## Merge Rule
Combine Track A and Track B findings into `<WORK>/03_raw_candidates.json` without pruning yet—Stage 2 (Falsifier) performs precision filtering.
