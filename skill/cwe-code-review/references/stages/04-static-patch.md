# Stage 4: No-Sandbox 5-Guardrail Static Patch Synthesis & Audit

Because the evaluation environment has no compile/execution sandbox, patches must achieve **compile-level correctness and semantic completeness statically**.

## The 5 Guardrails

1. **Full-File Import / Include / Signature Check**:
   - Read the top of the target file to verify existing `import` (Java) or `#include` (C/C++) headers. Include any newly needed imports/headers in your unified diff hunk.
   - Check the method signature & `throws` clause (Java) or return type & error convention (`NULL` / `-1` / `false` / `goto cleanup` in C/C++). Do NOT introduce undeclared checked exceptions or mismatched return types.
   - Verify variable scope, `final`/effectively-final lambda rules, and `const` qualifiers.

2. **Idiomatic Safe Fix Recipes**:
   - Consult `python <SKILL_ROOT>/scripts/memory_retrieve.py --lang <java|cpp> --cwe <CWE-XXX>` for verified `fix_recipes`.
   - Keep patches **minimal**: touch only what is necessary to restore the violated invariant; do not refactor unrelated code.

3. **In-Memory Unified Diff Apply Check**:
   - Format `solution.patch_diff` as a standard unified diff with exact surrounding context lines matching the target file.
   - Run `python <SKILL_ROOT>/scripts/verify_grounding.py ...` — it applies every hunk in memory and fails immediately if context lines, line numbers, or `{}`/`()` brace balance break.

4. **Post-Patch Static Hazard Rescan**:
   - `verify_grounding.py` automatically re-runs `hazard_rules.json` on the in-memory patched file and verifies that the hazard signal near the root cause is eliminated without introducing new hazards.

5. **Independent Anti-Cheat Patch Audit**:
   - Confirm the patch does NOT:
     - Swallow exceptions (`catch (Exception e) {}`) or silence errors without handling/returning
     - Break legitimate business functionality or delete valid behavior
     - Fix only a symptom (e.g., filtering `"../"` string literally without path canonicalization)
     - Introduce a new resource/lock leak on newly added early-return error paths
     - Drift away from `root_cause_location` (patch lines and `root_cause_location` must align)
