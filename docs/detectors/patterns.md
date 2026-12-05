# AST patterns

AST patterns are tree-sitter queries that match dangerous structural shapes in source. No dataflow, no CFG. A match means the construct is present, not that it is exploitable.

Patterns run in `full` and `ast` modes. Both modes also run standalone authorization checks. In full mode, taint evidence can suppress a redundant match.

## Rule IDs

```
<lang>.<category>.<name>
```

Examples: `js.code_exec.eval`, `py.deser.pickle_loads`, `c.memory.gets`, `java.sqli.execute_concat`.

The separate EJS text scanner checks raw template output. The rule reference lists the EJS rule and the severity, tier, and confidence of each tree-sitter pattern. [Rule reference](../rules.md#ast-patterns-by-language)

## Tiers

| Tier | Meaning |
|---|---|
| **A** | Structural presence alone is high-signal. `gets`, `eval`, `pickle.loads`, `mem::transmute` |
| **B** | Pattern includes a tree-sitter heuristic guard. For example, `java.sqli.execute_concat` checks for concatenation in a SQL-shaped execution call |

## Categories

| Category | Examples |
|---|---|
| CommandExec | `system`, `os.system`, `Runtime.exec`, backticks |
| CodeExec | `eval`, `Function`, PHP `assert("string")`, `class_eval`, `instance_eval` |
| Deserialization | `pickle.loads`, `yaml.load`, `Marshal.load`, `readObject`, `unserialize` |
| SqlInjection | `executeQuery`/`Query`/`execute` with concatenated argument (Tier B) |
| PathTraversal | PHP `include $var` |
| Xss | `document.write`, `outerHTML`, `insertAdjacentHTML`, `getWriter().print` |
| Crypto | `md5`, `sha1`, `Math.random`, `java.util.Random` for security use |
| Secrets | hardcoded API keys (Go, JS, TS) |
| InsecureTransport | `InsecureSkipVerify`, `fetch("http://...")` |
| Reflection | `Class.forName`, `Method.invoke`, `send`, `constantize` |
| MemorySafety | `transmute`, `unsafe`, `gets`, `strcpy`, `sprintf` |
| Prototype | `__proto__` assignment, `Object.prototype.*` |
| Config | CORS dynamic origin, `rejectUnauthorized: false`, insecure session settings |
| CodeQuality | `unwrap`, `panic!`, `as any` |

## What patterns can't tell you

- Dataflow. `eval("1+1")` (safe) and `eval(userInput)` (dangerous) both match `js.code_exec.eval`; the taint detector is the one that distinguishes them.
- Reachability. A pattern in dead code matches identically.
- Semantics. `strcpy(dst, src)` always matches, regardless of buffer sizes.
- Indirect calls. `let e = eval; e(input)` doesn't match `eval`.
- Aliased imports. `from os import system as s; s(cmd)` won't match `system`.
- Macro expansions. Tree-sitter parses the macro call site, not the expansion.

## Common false positives

| Scenario | Why | Mitigation |
|---|---|---|
| `eval("hardcoded literal")` | Pattern matches structure | Run `--mode cfg` to drop AST patterns and rely on taint |
| `unsafe` block with sound justification | Every `unsafe` matches `rs.quality.unsafe_block` | Review the documented safety conditions or use a scoped suppression |
| `.unwrap()` in tests | Acceptable in test code | Default non-prod severity downgrade reduces it |
| `md5` for non-cryptographic checksums | Pattern can't see intent in most languages | PHP recognizes several cache and deduplication contexts. Static-only builds also track recognized uses of weak hashes for ETags or memoization and weak randomness used for timer jitter |
| SQL concat with trusted data (Tier B) | Heuristic can't verify the source | Taint is more precise; or convert to a parameterized query |
| C++ `reinterpret_cast<T>(...)` for byte-pointer / void* / `sockaddr` | Pattern fires on every cast regardless of target type | Suppressed when the target is well-defined by C++ aliasing rules: `char*`, `unsigned char*`, `signed char*`, `wchar_t*`, `uint8_t*`, `int8_t*`, `std::byte*`, `byte*`, `void*`, `uintptr_t` / `intptr_t` (and `std::` variants), and the BSD socket address family. User-defined struct or class pointer targets keep firing. |
| JS / TS `secrets.fallback_secret` on `process.env.X \|\| ""` | Empty-string fallback satisfies non-undefined string types without committing a secret | Empty-string fallbacks are excluded from the rule. Non-empty literal fallbacks still fire. |

## Confidence levels

Confidence measures how reliably the structural match identifies the construct. For example, `c.memory.gets` has High confidence, `java.sqli.execute_concat` has Medium confidence, and the bare-name Python pattern `py.crypto.md5_bare` has Low confidence. Assess input, reachability, and runtime context separately.

`--min-confidence medium` (or `output.min_confidence = "medium"`) drops Low-confidence matches.

## Tuning

```bash
nyx scan . --severity ">=MEDIUM"        # drop Low-tier patterns
nyx scan . --severity HIGH              # keep findings with High severity
nyx scan . --mode cfg                   # drop AST patterns; keep taint + state + cfg
```

```toml
[scanner]
excluded_directories = ["node_modules", "vendor", "generated"]
```

## Examples

Tier A, structural presence:

```c
char buf[64];
gets(buf);                              // c.memory.gets
```

```python
import pickle
data = pickle.loads(user_input)         // py.deser.pickle_loads
```

Tier B, heuristic guard:

```java
// Fires: concatenated argument
stmt.executeQuery("SELECT * FROM users WHERE id=" + userId);  // java.sqli.execute_concat

// Does not fire: parameterized
stmt.executeQuery(preparedSql);
```

```c
printf(user_input);                     // c.memory.printf_no_fmt: fires (variable as fmt)
printf("%s", user_input);               // does not fire (literal fmt)
```
