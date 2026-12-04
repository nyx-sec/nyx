# CFG structural analysis

Nyx builds an intra-procedural control-flow graph per function and checks structural properties: whether sinks are guarded by sanitizers or validators, whether web handlers check authentication, whether resources are released on all exit paths, and whether error paths terminate before reaching dangerous code.

These detectors use dominator analysis. A guard dominates a sink when the guard must execute before the sink on every path from entry.

## Rule IDs

| Rule ID | Severity |
|---|---|
| `cfg-unguarded-sink` | High/Medium |
| `cfg-auth-gap` | High |
| `cfg-unreachable-sink` | Medium |
| `cfg-unreachable-sanitizer` | Medium |
| `cfg-unreachable-guard` | Medium |
| `cfg-unreachable-source` | Low |
| `cfg-error-fallthrough` | Medium |
| `cfg-resource-leak` | Medium |
| `cfg-lock-not-released` | Medium |
| `cfg-buffer-overflow` | High |

## What it detects

`cfg-unguarded-sink`: a sink call (`system`, `eval`, `Command::new`, `db.execute`, etc.) reachable from function entry without passing any guard or sanitizer that matches the sink's capability.

`cfg-auth-gap`: a function identified as a web handler (by parameter naming conventions like `req`, `res`, `ctx`, `request`, language-dependent) reaches a privileged sink (shell execution, file I/O) with no preceding authentication call. An authentication test written in a branch condition counts as a call: `if (!req.isAuthenticated()) return ..;` and `if not request.user.is_authenticated: return ..` guard what follows, but only when the failed branch cannot rejoin the flow before the sink. A rejection that redirects without returning guards nothing, and a condition that compares the result (`req.isAuthenticated() === false`) or negates a compound test is not read as a guard.

`cfg-unreachable-*`: sinks, sanitizers, guards, or sources in dead code. Usually a refactoring error that silently disabled security-relevant logic.

`cfg-error-fallthrough`: an error-handling branch (null check, error-return check) does not terminate, so execution falls through to a dangerous operation on the error path. A sink whose payload arguments are all constant literals (`exec.Command("sync")`, `res.send('saved')`) does not count, since nothing from the failed call can reach it.

`cfg-resource-leak`, `cfg-lock-not-released`: a resource acquisition (`File::open`, `fopen`, `socket`, `Lock`) is not matched by a release on every exit path from the function.

`cfg-buffer-overflow` (C and C++): a bounded copy (`memcpy`, `memmove`, `memset`, `strncpy`, `strncat`, `snprintf`, `fgets` and their wide forms) or a counted loop writing `p[i]` asks for more room than the destination is proven to have. The capacity comes from a local array, a `malloc`, `calloc`, `alloca` or `new T[N]` with a constant size, followed through assignments and branches. A finding needs a constant length and a known capacity on at least one path; when either side is unknown, or the pointer may be written where the analysis cannot see it (address taken, passed by reference or to a macro, a `static` local, a non-trivial `goto`), nothing is reported. A counted loop counts only when its body has no early exit and calls nothing that may not return. The same proof clears a `strcpy` finding when the source buffer fits the destination on every path.

## Coverage and limits

- The auth-gap check recognizes authentication calls, matching handler decorators, and certain early-return guards. Route-level ownership and middleware analysis has a separate rule family. [Authorization analysis](../auth.md)
- A recognized guard can suppress an unguarded-sink finding even when its implementation is incomplete. An unrelated conditional alone does not establish validation.
- Nyx can use a helper’s summary when every argument that reaches its return value is validated. Unmodeled validators and unresolved calls can still interrupt this reasoning.
- Returning an acquired handle can transfer ownership to the caller. Nyx also recognizes some wrapper and callback cleanup patterns. Release paths through unrecognized owners or indirect calls can produce apparent leaks.
- In static-only builds, a `cfg-unguarded-sink` finding supported only by a formal parameter can move to Quality when callers provide no evidence of external input. Use `--all` to include these findings.

## Tuning

### Recognised guard names

Nyx accepts these patterns as dominating guards:

| Pattern | Applies to |
|---|---|
| `validate`, `sanitize` | All sinks |
| `check_*`, `verify_*`, `assert_*` | All sinks |
| `shell_escape` | Shell sinks |
| `html_escape` | HTML/XSS sinks |
| `url_encode` | URL sinks |
| `which` | Shell execution (binary lookup) |

### Recognised auth names

| Pattern | Language |
|---|---|
| `is_authenticated`, `require_auth`, `check_permission`, `authorize`, `authenticate`, `require_login`, `check_auth`, `verify_token`, `validate_token` | Cross-language |
| `middleware.auth`, `auth.required` | Go |
| `isAuthenticated`, `checkPermission`, `hasAuthority`, `hasRole` | Java |

For Rust auth checks (`require_*`, ownership equality, row-level checks), see [auth.md](../auth.md).

### Custom guards

```toml
[[analysis.languages.python.rules]]
matchers = ["validate_request", "check_csrf"]
kind = "sanitizer"
cap  = "all"
```

Custom sanitizer entries extend the unguarded-sink check. To teach the standalone authorization analyzer a project-specific permission check, use the language’s auth configuration. [Authorization settings](../auth.md#tuning)

## Example

A file handle stays open on the early return.

```c
void process() {
    FILE *f = fopen("data.txt", "r");
    if (error) {
        return;           // cfg-resource-leak: f not closed on this path
    }
    fclose(f);
}
```
