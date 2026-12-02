# Stage 2: Independent Falsifier Gate (Precision & F1 Guardrail)

To eliminate alert fatigue and maximize **Precision and F1** without a runtime sandbox, every candidate in `03_raw_candidates.json` MUST pass an adversarial falsification audit in a fresh context (or strict role-switch reading ONLY `<WORK>` artifacts and original numbered source).

## 4 Mandatory Falsification Checks

For each candidate, actively try to **DISPROVE** it:

1. **Path Feasibility & Concrete Trigger**:
   - Can an untrusted or valid caller actually reach `sink_location` with the bad value/state?
   - **Library / Component API Assumption**: for `public` Java methods, non-`static` C/C++ functions, OR an isolated component function under review when no closed-world `main()` caller exists in the repo/slice, function parameters (`path`, `name`, `filename`, `url`, `len`, `expr`, `cmd`, `data`) represent **external caller-controlled inputs**. Filesystem operations `stat`/`lstat`/`access`/`opendir`/`unlink` on unsanitized concatenated paths **ARE** valid `CWE-22` sinks (arbitrary existence/size oracle or metadata probing)—do **NOT** refute a genuine missing path validation (`CWE-22`), command/SQL/expression injection (`CWE-78`/`CWE-89`/`CWE-94`), or bounds bug merely because no caller site appears inside the reviewed file or because `lstat`/`stat` only inspects file metadata instead of opening file contents.
   - You MUST construct a concrete `trigger_example` (specific variable values, input string, or thread interleaving, e.g., `len = -5` bypassing `len <= 1024`, or `entryName = "../../etc/cron.d/pwn"`).
   - If you cannot construct a concrete feasible trigger (e.g., conditions are mutually exclusive or upstream constants bound the value), mark `falsifier_verdict: "REFUTED"`.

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
   - **Strict `INCOMPLETE_FIX_IN_DIFF` Bar**: Assign `INCOMPLETE_FIX_IN_DIFF` ONLY when the *modified function/branch itself* still has a concrete, directly exploitable bypass of the exact flaw the diff attempted to fix. If a security-fix MR cleanly hardens the changed/default branch (e.g., disabling `SUPPORT_DTD`/external entities on a library-created default XML factory, adding allowlist/regex/path-containment validation, or adding null/bounds/early-return guards), do **NOT** escalate untouched sibling methods, serialization hooks (`readResolve`), or explicit caller-injected dependency paths (where the caller supplies a custom factory/client) as `INCOMPLETE_FIX_IN_DIFF` — classify untouched legacy code as `PRE_EXISTING_UNRELATED` and caller-owned dependency branches as `REFUTED`.
   - If the bug is untouched legacy code unrelated to the MR's changes, mark `mr_relation: "PRE_EXISTING_UNRELATED"` so it will NOT pollute MR Precision.

4. **Exact Source Grounding**:
   - Confirm file path, function/method symbol, and exact 1-based line numbers directly from numbered slices (`0142 | ...`). Never extrapolate line numbers from memory.

5. **Actionable Defect Bar (Anti-Nitpick Gate — Crucial for Zero-FP Precision)**:
   - When the primary security/safety property of a function holds (e.g., strong hash/PRNG used, bounds strictly enforced, sanitization verified), do **NOT** manufacture low-impact defensive-coding nits as confirmed CWE defects just to emit a finding:
     - **Do NOT report** an interactive CLI `scanf` (inside a bounded `do-while` range-validation loop) or bounded `fgets(buf, sizeof(buf), stdin)` (strictly capped by `sizeof(buf)`) as `CWE-252`/`CWE-457` when buffer capacities are strictly respected and no untrusted exploit/memory-corruption path exists.
     - **Do NOT report** a single synchronous `FileWriter`/`Stream` that already calls `.close()` on the normal path of a small fixed-file write (without loops, conditional early-return skips, or untrusted amplification) as a `CWE-772`/`CWE-775` security leak — treat `try-with-resources` modernization here as `REFUTED`.
     - **Do NOT confirm `CWE-416` (UAF) or `CWE-415` (Double-Free) solely from passing a freed pointer variable by value, nor by speculating about hidden/implicit use of a freed pointer by a callee that does not receive that pointer as an argument, nor past an early `return`/`goto`/`break` (including one added by an MR fix diff)**: inspect the actual caller and callee body first—confirm ONLY if a concrete reachable statement *after* release and *before* any early exit explicitly references/dereferences the freed pointer or a proven alias (`*p`, `p->`, `p[]`, `memcpy(p, ...)`, printing string data) or calls `free(p)`/`delete p` again; if the callee is an empty no-op helper (`{ ; }`) or never receives the freed pointer, mark `falsifier_verdict: "REFUTED"`.
     - **Do NOT report `CWE-670` (Always-Incorrect Control Flow) or "feature removed" when an MR intentionally fails closed by returning an error code or throwing an exception on an unsupported/unsafe input, encoding, or configuration**: rejecting unsafe/unsupported combinations cleanly is a defensive security fix, not a vulnerability (unless the fail-closed path leaks resources, memory, or bypasses auth).
     - **NEVER refute** real contract/resource/crypto/XXE defects as "just a style nit", "OS reclaims on exit", or "consumer not in file": explicitly confirm (a) heap allocations (`malloc`/`calloc`/wrapper) never paired with `free()` anywhere before `main()`/function return (`CWE-401`), (b) wrong libc/POSIX error-sentinel checks (`CWE-253` such as `snprintf(...) == 0` or `socket(...) == 0`), (c) user-controlled integers from `scanf`/`atoi`/`strtoul` passed to `malloc(n)` without an explicit reasonable upper limit (`CWE-770`), (d) weak cryptographic hash/cipher algorithms (`MD5`, `SHA-1`, `DES`, `ECB`) applied to passwords/credentials/security tokens (`CWE-328`/`CWE-327`) even when the consumer reading the output file is outside the current single-file repo, and (e) Java `XMLInputFactory` that sets `IS_SUPPORTING_EXTERNAL_ENTITIES=FALSE` **WITHOUT** also setting `SUPPORT_DTD=FALSE` (`CWE-611`: external DTD fetching & entity expansion remain enabled).
   - If an issue is purely a theoretical style modernization (`try-with-resources`) or benign CLI EOF robustness nit rather than a realistic crash, corruption, leak-amplification, or security defect, mark `falsifier_verdict: "REFUTED"` (or set `confidence < 0.65` so `reduce_and_render.py` excludes it from the primary list).

Only findings surviving all 5 checks receive `falsifier_verdict: "CONFIRMED_STATIC"`.
