# C/C++ Code Review Invariants & No-Sandbox Repair Pitfalls

## High-Value Vulnerability & Bug Patterns
1. **Buffer Bounds & Integer Domain (CWE-787, CWE-125, CWE-120, CWE-190, CWE-191, CWE-195, CWE-193, CWE-170)**:
   - Signed length (`int len`) checked only for `len <= MAX` then passed to `memcpy`/`malloc` (`size_t`) -> negative `len` becomes huge positive (CWE-195 -> CWE-787/125).
   - `malloc(count * sizeof(T))` integer wraparound (CWE-190 -> CWE-787).
   - Packet/protocol `total_len - hdr_len` unsigned underflow (CWE-191 -> CWE-125/787).
   - `strcpy`/`strcat`/`sprintf`/`gets` (CWE-120); `strncpy` missing explicit NUL termination (CWE-170); off-by-one `<= size` (CWE-193); `pos += snprintf(...)` without clamping truncation return (CWE-253 -> CWE-787).
2. **Memory Lifetime & Ownership (CWE-416, CWE-415, CWE-825, CWE-401)**:
   - Use-after-free via alias pointer, `realloc` invalidating interior pointers, or container reallocation invalidating `std::vector` iterators/references (CWE-416).
   - Double free across inner error handler + outer `goto cleanup` without setting `ptr = NULL` (CWE-415).
   - Returning `&local_var` or `local_std_string.c_str()` / dangling `std::string_view` (CWE-825).
   - Early `return` leaking `malloc`/`fopen`/`open`/`pthread_mutex_lock` (CWE-401, CWE-775, CWE-772, CWE-667).
3. **Null, Uninitialized & Format/Command/TOCTOU/Auth/Args (CWE-476, CWE-457, CWE-908, CWE-134, CWE-78, CWE-367, CWE-522, CWE-628)**:
   - Unchecked `malloc`/`calloc`/`realloc`/`strdup`/`fopen` return; direct `p = realloc(p, sz)` leaking on OOM.
   - Uninitialized local variable or struct with padding bytes copied/sent externally (CWE-457 / CWE-908).
   - Non-literal format string passed to `printf`/`fprintf`/`snprintf`/`syslog` (CWE-134).
   - `system()`/`popen()` with external input (CWE-78); `access()`/`stat()` followed by `open()` TOCTOU (CWE-367).
   - Plaintext password loading from config/files & direct `strcmp(password, input)` comparison without salted hashing (CWE-522).
   - Call-site argument order swapped vs callee parameter signature, e.g., swapped callbacks `(onError, onSuccess)` or `memset(p, len, 0)` (CWE-628).

## Common C/C++ False Positives to Suppress
- C++ RAII (`std::unique_ptr`, `std::shared_ptr`, `std::lock_guard`, `std::scoped_lock`, `std::vector`, `std::string`) unless raw `.release()`/alias escapes.
- `free(p); p = NULL;` followed by `cleanup: free(p);` (`free(NULL)` is guaranteed no-op).
- Standard C++ `new` (without `std::nothrow`) throws `std::bad_alloc`, does not return `nullptr`.
- Repo-custom non-null allocators (check `01_repo_memory.json`, e.g., `xmalloc` that aborts on OOM).
- Dominating bounds checks (`if (len < 0 || (size_t)len > cap) return;`).

## No-Sandbox C/C++ Patch Safety Checklist
- Verify required headers (`<stdint.h>` for `SIZE_MAX`, `<limits.h>` for `INT_MAX`, `<string.h>` for `memset`, `<stdio.h>` for `snprintf`) are included or added cleanly at top.
- Avoid `if (a * b < a)` overflow checks (signed overflow is UB; use `if (b != 0 && a > SIZE_MAX / b)` or `__builtin_mul_overflow`).
- Match the function's return convention (`NULL` vs `-1` vs `false` vs `goto cleanup`) and ensure every added early error return releases previously acquired locks/FDs/heap memory.
- Never use `sizeof(ptr)` on a pointer parameter; use the explicit capacity variable.
