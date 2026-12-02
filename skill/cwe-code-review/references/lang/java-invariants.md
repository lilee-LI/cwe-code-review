# Java Code Review Invariants & No-Sandbox Repair Pitfalls

## High-Value Vulnerability & Bug Patterns
1. **Injection (CWE-89, CWE-78, CWE-90, CWE-917, CWE-94)**:
   - SQLi via string concatenation (`+`, `String.format`, `StringBuilder`) or MyBatis `${param}`.
   - OS Command Injection via `Runtime.exec(cmd)` or `ProcessBuilder("sh", "-c", ...)` / `cmd /c`.
   - SpEL/OGNL injection (`SpelExpressionParser.parseExpression` with `StandardEvaluationContext`).
2. **Path & Archive Safety (CWE-22, CWE-73, CWE-434)**:
   - `new File(base, userPath)` / `Paths.get` / `ZipEntry.getName()` without canonical/normalized containment check.
   - Watch for sibling-directory prefix bypass: `canonicalPath.startsWith(baseCanonical)` without trailing `File.separator`! Use `Path.normalize().startsWith(base.normalize())`.
3. **Deserialization & XML (CWE-502, CWE-611)**:
   - `ObjectInputStream.readObject` without `ObjectInputFilter`/`resolveClass` allowlist, `new Yaml().load()` without `SafeConstructor`, `enableDefaultTyping()`, `XMLDecoder`.
   - `DocumentBuilderFactory` / `SAXParserFactory` / `XMLInputFactory` / `SAXReader` without `disallow-doctype-decl=true`.
4. **Network, Web & Auth (CWE-918, CWE-601, CWE-79, CWE-306, CWE-862, CWE-639)**:
   - SSRF via `URL.openConnection` / `RestTemplate` / `HttpClient` without scheme + resolved-IP private/loopback/link-local blocking.
   - IDOR (CWE-639): Controller/Service loads/mutates record by client-supplied `id` without binding `currentUserId` or checking ownership.
5. **Resource, Null & Concurrency (CWE-772, CWE-775, CWE-476, CWE-362, CWE-1333, CWE-770)**:
   - Streams/Connections/Sockets opened outside `try-with-resources`; `ReentrantLock.lock()` not immediately followed by `try { ... } finally { lock.unlock(); }`.
   - Unchecked `Map.get()`, `Optional.get()`, partial `InputStream.read()` return ignored (CWE-252).
   - Shared non-thread-safe `HashMap`/`ArrayList` or DCL singleton missing `volatile`.

## Common Java False Positives to Suppress
- `PreparedStatement` with `?` placeholders or MyBatis `#{}`; `ORDER BY` mapped via fixed enum/`Map.get` allowlist.
- `@RestController` returning DTOs serialized as `application/json` (not raw HTML XSS).
- `Path.normalize().startsWith(base.normalize())` (unlike `String.startsWith`, `Path.startsWith` compares path segments).
- `try (Resource r = ...)` auto-closing streams/connections, or Spring `JdbcTemplate` managed connections.

## No-Sandbox Java Patch Safety Checklist
- Verify every newly used class has a matching `import` in the file (or uses `java.lang.*`).
- Never introduce a new **checked exception** (e.g., `throws IOException`, `ParserConfigurationException`) into a method that does not declare it — throw `IllegalArgumentException` / `SecurityException` / `IllegalStateException` or wrap cleanly.
- Never use `SafeConstructor()` no-arg blindly if project uses SnakeYAML 2.x (requires `new LoaderOptions()`); check `pom.xml`/`build.gradle`.
