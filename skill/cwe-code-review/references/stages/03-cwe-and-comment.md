# Stage 3: Grounded CWE Classification, Dual-Anchor Localization & Review Comment Spec

## 1. Two-Stage Grounded CWE Classification
Never guess a CWE number from memory during discovery. For every `CONFIRMED_STATIC` candidate:
1. Run:
   ```bash
   python <SKILL_ROOT>/scripts/cwe_lookup.py --lang <java|cpp> --query "<root cause mechanism + sink>"
   ```
2. Compare the returned Top-K candidates and `confusion_pairs`:
   - **Prefer Base-level CWEs** over overly broad Class/Pillar CWEs (e.g., `CWE-787`/`CWE-125` instead of `CWE-119`; `CWE-787` instead of `CWE-120` for all out-of-bounds writes into fixed stack/heap buffers while keeping `CWE-120`/`CWE-121`/`CWE-122` in `related_cwe_chain`; `CWE-94` over `CWE-917` when expression or script evaluation allows arbitrary method/code execution, keeping `CWE-917` in the chain; `CWE-835` over `CWE-252` when a missing EOF/progress check inside a loop causes an infinite-loop DoS; `CWE-78` instead of `CWE-77`; `CWE-89` instead of `CWE-943` for SQL; `CWE-22` instead of `CWE-73` for untrusted file/path traversal; `CWE-772`/`CWE-775` instead of `CWE-404`).
   - **Root Cause First, Chain Explicitly**: When one weakness triggers another (e.g., integer overflow `CWE-190` -> heap buffer overflow `CWE-787`, or signed-to-unsigned `CWE-195` -> OOB write `CWE-787`), set `primary_cwe` to the root cause and record the full chain in `related_cwe_chain` (e.g., `["CWE-190", "CWE-787"]`) plus `parent_cwe`.
   - Ensure language compatibility (never assign C/C++ memory corruption CWEs like `CWE-416`/`CWE-121` to pure Java, or Java deserialization `CWE-502` to C).

## 2. Dual-Anchor Localization
Record both anchors explicitly from numbered source lines:
- `root_cause_location`: Where the missing guard, bad arithmetic, wrong type, or missing release occurs (and where the patch should normally be applied).
- `sink_location`: Where the crash, injection, leak, or invalid access manifests.
- `trace_steps`: Ordered list of `{role, file, line, expr}` connecting source -> missing guard -> sink.

## 3. Mandatory 4-Section Review Comment Quality Standard
Every candidate JSON emitted for `reduce_and_render.py` MUST populate:
1. **`primary_cwe`, `parent_cwe`, `related_cwe_chain`** -> renders **1. CWE 缺陷分类**
2. **`root_cause_location`, `sink_location`** (with real file, symbol, exact lines, snippet) -> renders **2. 缺陷定位**
3. **`reason`** (`mechanism` referencing real variable/function identifiers >= 25 chars, `trigger_example` with concrete inputs/state, `impact`) -> renders **3. 缺陷原因**
4. **`solution`** (`fix_guidance`, `patch_diff` unified diff, `notes`) -> renders **4. 解决方案**
