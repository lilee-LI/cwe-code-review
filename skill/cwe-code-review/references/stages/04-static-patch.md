# Stage 4: No-Sandbox 5-Guardrail Static Patch Synthesis & Audit

Review compilation assumptions and semantics statically. State any build or behavior check that was actually run.

## The 5 Guardrails

1. **Full-File Import / Include / Signature Check**:
   - Read the top of the target file to verify existing `import` (Java) or `#include` (C/C++) headers. Include any newly needed imports/headers in your unified diff hunk.
   - Check the method signature & `throws` clause (Java) or return type & error convention (`NULL` / `-1` / `false` / `goto cleanup` in C/C++). Do NOT introduce undeclared checked exceptions or mismatched return types.
   - Verify variable scope, `final`/effectively-final lambda rules, and `const` qualifiers.

2. **Idiomatic Safe Fix Recipes**:
   - Consult `python <SKILL_ROOT>/scripts/memory_retrieve.py --lang <java|cpp> --cwe <CWE-XXX>` for verified `fix_recipes`.
   - Keep patches **minimal**: touch only what is necessary to restore the violated invariant; do not refactor unrelated code.

3. **Verify the exact patch with Git**:
   - For the unified diff format, use `solution.patch_diff` with exact surrounding context lines matching the target file. An ordinary finding can instead use the host's exact-line format in `solution.source_edits`. Request a single representation when generating or repairing a patch.
   - Run `python <SKILL_ROOT>/scripts/verify_grounding.py ...`. The verifier checks each edit at its declared old line and applies the single-file diff to an isolated copy. When the source edits match exactly, it can regenerate hunk metadata, context and line endings. The renderer publishes the exact bytes Git accepted. A wrong file, mismatched source, or missing patch remains pending.

4. **Post-Patch Static Hazard Rescan**:
   - `verify_grounding.py` automatically re-runs `hazard_rules.json` on the in-memory patched file and records whether targeted signals remain near the root. A quiet scan cannot prove semantic correctness.

5. **Independent Anti-Cheat Patch Audit**:
   - Confirm the patch does NOT:
     - Swallow exceptions (`catch (Exception e) {}`) or silence errors without handling/returning
     - Break legitimate business functionality or delete valid behavior
     - Fix only a symptom (e.g., filtering `"../"` string literally without path canonicalization)
     - Introduce a new resource/lock leak on newly added early-return error paths
     - Drift away from `root_cause_location` (patch lines and `root_cause_location` must align)
