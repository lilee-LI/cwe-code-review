# Stage 2: Independent Falsifier Gate (Precision & F1 Guardrail)

To eliminate alert fatigue and maximize **Precision and F1** without a runtime sandbox, every candidate in `03_raw_candidates.json` MUST pass an adversarial falsification audit in a fresh context (or strict role-switch reading ONLY `<WORK>` artifacts and original numbered source).

## 4 Mandatory Falsification Checks

For each candidate, actively try to **DISPROVE** it:

1. **Path Feasibility & Concrete Trigger**:
   - Can an untrusted or valid caller actually reach `sink_location` with the bad value/state?
   - **Library / Component API Assumption**: for `public` Java methods, non-`static` C/C++ functions, OR an isolated component function under review when no closed-world `main()` caller exists in the repo/slice, function parameters (`path`, `name`, `filename`, `url`, `len`, `expr`, `cmd`, `data`) represent **external caller-controlled inputs**. Filesystem operations `stat`/`lstat`/`access`/`opendir`/`unlink` on unsanitized concatenated paths **ARE** valid `CWE-22` sinks (arbitrary existence/size oracle or metadata probing)—do **NOT** refute a genuine missing path validation (`CWE-22`), command/SQL/expression injection (`CWE-78`/`CWE-89`/`CWE-94`), or bounds bug merely because no caller site appears inside the reviewed file or because `lstat`/`stat` only inspects file metadata instead of opening file contents.
   - You MUST construct a concrete `trigger_example` (specific variable values, input string, or thread interleaving, e.g., `len = -5` bypassing `len <= 1024`, or `entryName = "../../etc/cron.d/pwn"`).
   - When the inspected source rules out the trigger (for example, mutually exclusive conditions or an upstream bound), record the counterevidence and mark it `REFUTED`. When a specific missing implementation prevents the check, try to obtain it from the reviewed snapshot. A question still awaiting that evidence stays `NEEDS_EVIDENCE` and does not enter the findings list.

2. **Repo & Framework Guard Verification**:
   - Inspect `01_repo_memory.json` and actual caller/callee definitions in `<REPO>`.
   - Check `memory/fp_suppression_<lang>.json` for safe idioms (e.g., `PreparedStatement`, `try-with-resources`, `std::unique_ptr`, `Path.normalize().startsWith`, `snprintf(buf, sizeof(buf), "%s", ...)`, custom non-null `xmalloc`).
   - If a dominating guard or safe framework behavior holds on all paths, mark `falsifier_verdict: "REFUTED"`.

3. **MR Attribution Check (MR Mode Only)**:
   - Classify `mr_relation` strictly:
     - `INTRODUCED_BY_DIFF`
     - `EXPOSED_BY_DIFF`
     - `INCOMPLETE_FIX_IN_DIFF`
     - `PRE_EXISTING_UNRELATED`
   - **INCOMPLETE_FIX_IN_DIFF Scope**: Assign `INCOMPLETE_FIX_IN_DIFF` only when the modified function or branch itself still contains a concrete bypass of the flaw the diff attempted to fix; classify untouched legacy code or independent sibling paths as `PRE_EXISTING_UNRELATED`.
   - If the bug is untouched legacy code unrelated to the MR's changes, mark `mr_relation: "PRE_EXISTING_UNRELATED"` so it will NOT pollute MR Precision.

4. **Exact Source Grounding**:
   - Confirm file path, function/method symbol, and exact 1-based line numbers directly from numbered slices (`0142 | ...`). Never extrapolate line numbers from memory.

5. **Actionable Defect Bar (Anti-Nitpick Gate — Crucial for Zero-FP Precision)**:
   - When the primary security/safety property of a function holds (e.g., strong hash/PRNG used, bounds strictly enforced, sanitization verified), do **NOT** manufacture low-impact defensive-coding nits as confirmed CWE defects just to emit a finding:
     - **Do NOT report** an interactive CLI `scanf` (inside a bounded `do-while` range-validation loop) or bounded `fgets(buf, sizeof(buf), stdin)` (strictly capped by `sizeof(buf)`) as `CWE-252`/`CWE-457` when buffer capacities are strictly respected and no untrusted exploit/memory-corruption path exists.
     - **Do NOT report** a single synchronous `FileWriter`/`Stream` that already calls `.close()` on the normal path of a small fixed-file write (without loops, conditional early-return skips, or untrusted amplification) as a `CWE-772`/`CWE-775` security leak — treat `try-with-resources` modernization here as `REFUTED`.
     - **Do NOT confirm `CWE-416` (UAF) or `CWE-415` (Double-Free) solely from passing a freed pointer variable by value, nor by speculating about hidden/implicit use of a freed pointer by a callee that does not receive that pointer as an argument, nor past an early `return`/`goto`/`break` (including one added by an MR fix diff)**: inspect the actual caller and callee body first—confirm ONLY if a concrete reachable statement *after* release and *before* any early exit explicitly references/dereferences the freed pointer or a proven alias (`*p`, `p->`, `p[]`, `memcpy(p, ...)`, printing string data) or calls `free(p)`/`delete p` again; if the callee is an empty no-op helper (`{ ; }`) or never receives the freed pointer, mark `falsifier_verdict: "REFUTED"`.
     - **Do NOT report** intentional fail-closed error returns or exceptions on unsupported/unsafe inputs or configurations as a vulnerability unless the error path itself leaks resources, memory, or bypasses auth.
     - **NEVER refute** real contract/resource/crypto defects as "just a style nit", "OS reclaims on exit", or "consumer not in file": explicitly confirm (a) heap allocations (`malloc`/`calloc`/wrapper) never paired with `free()` anywhere before `main()`/function return (`CWE-401`), (b) wrong libc/POSIX error-sentinel checks (`CWE-253` such as `snprintf(...) == 0` or `socket(...) == 0`), (c) user-controlled integers from `scanf`/`atoi`/`strtoul` passed to `malloc(n)` without an explicit reasonable upper limit (`CWE-770`), and (d) weak cryptographic hash/cipher algorithms (`MD5`, `SHA-1`, `DES`, `ECB`) applied to passwords/credentials/security tokens (`CWE-328`/`CWE-327`) even when the consumer reading the output file is outside the current single-file repo.
   - If an issue is purely a theoretical style modernization (`try-with-resources`) or benign CLI EOF robustness nit rather than a realistic crash, corruption, leak-amplification, or security defect, mark `falsifier_verdict: "REFUTED"` (or set `confidence < 0.65` so `reduce_and_render.py` excludes it from the primary list).

Only findings surviving all 5 checks receive `falsifier_verdict: "CONFIRMED_STATIC"`.

For a confirmed business or performance finding, put the repair guidance in `solution.fix_guidance`. Supply exactly one edit representation as requested by the host. For the exact-line contract use `solution.source_edits` with one-based lines and the original indentation. For the unified diff contract use `solution.patch_diff` including the final newline. An item awaiting evidence or already refuted can use `"solution": null`.

An ordinary MR can introduce the error in a producer while the appropriate repair is in a changed caller or consumer. Preserve the original candidate ID, root and sink. Read the caller's actual HEAD lines and cite the file and lines in the evidence. If the host enables cross-file repair and requests one representation, supply a complete single-file unified diff with matching original and new repository paths. Line edits without a path apply only to the original root file. Never infer a different file from matching text. A cross-file repair also requires an independent host check of the reproduced trigger and a preserved nearby normal case before publication.
