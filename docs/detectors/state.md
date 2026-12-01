# State model analysis

Tracks resource lifecycle and authentication state through a function: use-after-close, double-close, leaks, and unauthenticated access to privileged operations.

State analysis is on by default. It runs in `full`, `cfg`, and `taint` modes. Disable it with `--no-state` or `scanner.enable_state_analysis = false`.

## Rule IDs

| Rule ID | Severity |
|---|---|
| `state-use-after-close` | High |
| `state-double-close` | Medium |
| `state-resource-leak` | Medium |
| `state-resource-leak-possible` | Low |
| `state-unauthed-access` | High |

## What it detects

`state-use-after-close`: a resource reaches CLOSED (via `close`, `fclose`, `disconnect`, ...) and is then used.

```c
FILE *f = fopen("data.txt", "r");
fclose(f);
fread(buf, 1, 100, f);  // state-use-after-close
```

`state-double-close`: the same tracked resource is closed twice. The runtime effect depends on the resource and API.

`state-resource-leak`: opened but never closed on any path through the function. Definite leak.

`state-resource-leak-possible`: closed on some paths but not others. Lower confidence, often an early-return error path.

`state-unauthed-access`: a function recognised as a web handler reaches a privileged sink without an auth call on the path.

The state detector recognizes `handle_*` and `route_*` by name. For `api_*`, `serve_*`, `process_*`, and the exact name `handler`, it also checks that this function has a web-shaped parameter such as `request` or `req`. It excludes `main`.

## Managed-resource suppression

Several language-specific cleanup patterns suppress leak findings:

| Pattern | Languages | Effect |
|---|---|---|
| RAII / Drop | Rust | All leak findings suppressed except `alloc`/`dealloc` |
| Smart pointers | C++ | `make_unique`/`make_shared` treated as managed; raw `new`/`malloc` still tracked |
| `defer` | Go | `defer f.Close()` suppresses leak at exit |
| `with` context manager | Python | `with open(f) as f:` suppresses leak for the bound name |
| try-with-resources | Java | TWR-bound resources suppressed |

## Ownership and limits

Returning a handle or passing it to a recognized owning wrapper, field, or collection can transfer the local release obligation. Nyx also recognizes same-file close wrappers and some cleanup callbacks. A transfer can hide a leak if the receiving collection is discarded without closing its members.

Indirect calls, unmodeled framework-managed resources, and shadowed names can interrupt lifecycle tracking. Review where the handle is transferred and which object ultimately closes it. The state auth check recognizes selected calls and decorators. Framework-specific route and ownership checks have their own rules. [Authorization analysis](../auth.md)

## Per-language detection

| Language | Leak | Double-close | Use-after-close | Notes |
|---|---|---|---|---|
| C | yes | yes | yes | `fopen`/`fclose`, `malloc`/`free`, `pthread_mutex_*` |
| C++ | yes | yes | yes | C pairs plus `new`/`delete`; smart pointers suppressed |
| Python | yes | yes | yes | `with` suppressed; `open`, `socket`, `connect` |
| Go | yes | yes | yes | `defer` suppressed; `os.Open` / `.Close` |
| Rust | unsafe only | n/a | n/a | RAII suppresses everything except `alloc`/`dealloc` |
| JavaScript | yes | yes | partial | `fs.openSync`/`closeSync` |
| TypeScript | yes | yes | partial | Same as JS |
| PHP | yes | yes | partial | `fopen`/`fclose`, `curl_init`/`curl_close`, `mysqli_*` |
| Ruby | partial | partial | partial | `File.open`/`close`, `TCPSocket` |
| Java | limited | limited | limited | Constructor-callee matching is incomplete |

## Tuning

```bash
nyx scan . --severity ">=MEDIUM"   # Skip "possible" leaks (Low)
```

```toml
[scanner]
enable_state_analysis = true        # default
excluded_directories  = ["tests", "test", "spec"]
```

## Recognised pairs

The state engine ships these acquire/release pairs. Custom pairs are not yet configurable; file an issue if you need one.

**C / C++**

| Acquire | Release |
|---|---|
| `fopen` | `fclose` |
| `open` | `close` |
| `socket` | `close` |
| `malloc`, `calloc`, `realloc` | `free` |
| `pthread_mutex_lock` | `pthread_mutex_unlock` |
| `new`, `new[]` *(C++)* | `delete`, `delete[]` |

**Rust**

| Acquire | Release |
|---|---|
| `File::open`, `File::create` | `drop`, `close` |
| `TcpStream::connect` | `shutdown` |
| `lock`, `read`, `write` (Mutex/RwLock) | `drop` |

**Java**

| Acquire | Release |
|---|---|
| `new FileInputStream` (and friends) | `close` |
| `getConnection` | `close` |
| `new Socket` | `close` |

Go, Python, JavaScript, Ruby, PHP follow language-idiomatic equivalents.

## Use-after-close triggers

These operations on a closed resource fire `state-use-after-close`:

```
read, write, send, recv, fread, fwrite, fgets, fputs, fprintf, fscanf,
fflush, fseek, ftell, rewind, feof, ferror, fgetc, fputc, getc, putc,
ungetc, query, execute, fetch, sendto, recvfrom, ioctl, fcntl,
strcpy, strncpy, strcat, strncat, memcpy, memmove, memset, memcmp,
strcmp, strncmp, strlen, sprintf, snprintf
```
