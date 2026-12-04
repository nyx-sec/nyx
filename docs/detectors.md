# Detectors

Full mode combines five analyses. Nyx deduplicates and ranks their findings before applying output limits.

| Family | Rule prefix | Looks at | What it finds |
|---|---|---|---|
| [Taint analysis](detectors/taint.md) | `taint-*` | Cross-file dataflow | Unsanitized data flowing source to sink |
| [CFG structural](detectors/cfg.md) | `cfg-*` | Per-function control flow | Auth gaps, unguarded sinks, error fallthrough, resource release on all paths |
| [State model](detectors/state.md) | `state-*` | Per-function state lattice | Use-after-close, double-close, leaks, unauthenticated access |
| [Authorization](auth.md) | `<lang>.auth.*` | Framework routes, middleware, ownership, and permissions | Missing or incomplete authorization checks |
| [AST patterns](detectors/patterns.md) | `<lang>.<cat>.<name>` | Tree-sitter structural match | Banned APIs, weak crypto, dangerous constructs |

```mermaid
flowchart LR
    Taint["Taint analysis<br/>cross-file source-to-sink"] --> Normalize["Normalize findings"]
    Cfg["CFG structural<br/>guards, exits, resource paths"] --> Normalize
    State["State model<br/>resource and auth lattice"] --> Normalize
    Auth["Authorization<br/>routes, roles, ownership"] --> Normalize
    Ast["AST patterns<br/>tree-sitter structural match"] --> Normalize
    Normalize --> Dedupe["Deduplicate<br/>same site and rule"]
    Dedupe --> Rank["Rank<br/>severity, evidence, context"]
    Rank --> Output["Console, JSON, SARIF, UI"]
```

When a sink callee carries several vulnerability classes, the taint family splits into cap-specific rule classes:

| Rule id | Cap | Surface |
|---|---|---|
| `taint-unsanitised-flow` | `sql_query`, `ssrf`, `code_exec`, `shell_escape`, `html_escape`, `file_io`, and others | Other taint flows, including shell execution and HTML output. |
| `taint-ldap-injection` | `ldap_injection` | Attacker-controlled data concatenated into an LDAP filter or DN without RFC 4515 escaping. Sinks: `LdapClient`-typed receivers (JNDI `DirContext`, Spring `LdapTemplate`, ldapjs `Client`, python-ldap `LDAPObject`, ldap3 `Connection`) with chained `.search` / `.searchByEntity` / `.search_s`. |
| `taint-xpath-injection` | `xpath_injection` | Attacker-controlled string passed as the XPath expression to `xpath.evaluate` / `xpath.compile` / `document.evaluate` / `DOMXPath::query` / `etree.XPath`. Suppressed when the receiver was bound to an `XPathVariableResolver` (parameterised XPath shape). |
| `taint-header-injection` | `header_injection` | Attacker-controlled bytes landing in an HTTP response header without `\r\n` stripping (response splitting, cache poisoning). Covers `setHeader` / `res.set` / `res.append` / `headers["X-Foo"] = bar` / `Header().Set` / `add_header` / `setcookie` / `http.Header.Set`. |
| `taint-open-redirect` | `open_redirect` | Attacker-controlled URL driving a redirect / `Location` header without an allowlist or relative-URL check. Includes the Spring MVC `return "redirect:" + url` view-name shape via the `__spring_redirect__` synthetic sink. Recognized guards include a relative-path check that also excludes protocol-relative destinations, and an allowlist check on the parsed host. |
| `taint-template-injection` | `ssti` | Attacker controls the *template source string* fed to a server-side renderer (Jinja2 / Mako / FreeMarker / Twig / Handlebars / EJS / Mustache / ERB / `text/template` / `html/template` / Smarty / Blade `Template(...)` / `compile(...)`), as distinct from rendering a trusted template with tainted variables. |
| `taint-xxe` | `xxe` | Attacker-controlled XML reaching a parser that resolves external entities. Covers JAXP `DocumentBuilder.parse` / `SAXParser.parse` / `XMLReader.parse`, lxml `etree.parse`, Nokogiri, fast-xml-parser, xml2js, libxml2 `xmlReadFile` / `xmlReadMemory`. Suppressed when the receiver carries a hardening fact in `xml_parser_config` (`secure_processing`, `disallow_doctype`, `processEntities: false`, `LIBXML_NOENT` not set). |
| `taint-prototype-pollution` | `prototype_pollution` | Attacker-controlled key reaching an object property assignment that can mutate `Object.prototype`. Enabled for JavaScript and TypeScript by default. Covers `obj[tainted] = v` (synthetic `__index_set__` sink), library-mediated deep-merge / set helpers (`_.merge`, `_.set`, `dotProp.set`, `objectPath.set`, `setValue`), and jQuery's `extend(true, target, src)` deep-merge form via the `LiteralOnly` activation gate. Suppressed by constant-key fold (`__proto__` / `constructor` / `prototype` filtering), reject / allowlist guards on the key, and `Object.create(null)` receivers (flow-sensitive `NullPrototypeObject` type). Python equivalent (`dict.update`) is opt-in via `NYX_PYTHON_PROTO_POLLUTION=1`. |
| `taint-data-exfiltration` | `data_exfil` | Sensitive data flowing into the payload of an outbound network request (body / headers / json on `fetch`, body on `XMLHttpRequest.send`). Distinct from SSRF: the destination is fixed but attacker-influenced bytes leave the process. |
| `taint-trust-boundary` | `trust_boundary` | Request data stored in a server-side session that later code reads as state the server wrote (CWE-501). Go only: the `Values` map of a gorilla or echo-contrib session, gin-contrib `Session.Set`, and scs `SessionManager.Put`. A gorilla session is recognized from its declared type or from a store `Get` / `New` call with the handler's request and two results. A JWT result is trusted only when a recognized parser uses an environment-derived key inline, a single-use local key, or a private package key whose uses are confined to its declaring file, and a subsequent error guard exits before the result can be used. A checked OAuth exchange can yield a provider-issued access token. |
| `rs.auth.missing_ownership_check.taint` | `unauthorized_id` | Rust auth subsystem fold-in; see [auth.md](auth.md). |

One HTTP call can produce separate findings when untrusted input reaches the destination and sensitive data reaches the body. Nyx checks each argument against its own capability.

Each cap class is registered in `CAP_RULE_REGISTRY` (`src/labels/mod.rs`) with its title, severity, OWASP 2021 code, and description. Browse it with `nyx rules list --class-only`, or `nyx rules list --kind class --json` for machine output.

## How they combine

1. In full mode, Nyx suppresses a redundant AST finding when a flow at the same line already identifies the same capability. Different capabilities on one line can produce separate findings.
2. When state analysis reports a finding on a line, it supersedes overlapping `cfg-resource-leak` and `cfg-auth-gap` reports there.
3. Findings with the same file, line, column, and rule ID collapse to the highest severity.

## Modes

| Mode | Active detectors |
|---|---|
| `full` (default) | AST patterns, standalone authorization, CFG, taint, and state |
| `ast` | AST patterns and standalone authorization |
| `cfg` | Taint + CFG + State (no AST patterns) |
| `taint` | Alias for `cfg` |

## Attack-surface ranking

Every finding gets a deterministic score, and findings sort by descending score by default. Disable with `--no-rank` or `output.attack_surface_ranking = false`.

| Component | Score adjustment |
|---|---|
| Severity | High +60, Medium +30, Low +10 |
| Analysis | Taint +10, data exfiltration +7, state +8, CFG +3 or +5 depending on evidence |
| Evidence | Up to +4 for recorded evidence items, plus a source-kind bonus when available |
| Entry-point exposure | +10 for an unauthenticated entry point or +4 for an authenticated one. Transitive reach reduces either by 2 |
| State | Use-after-close or unauthenticated access +6, double-close +3, definite leak +2, possible leak +1 |
| Validated path | −5 |
| Confidence | High +3, Medium 0, Low −5 |
| Dynamic verdict | Confirmed +20, PartiallyConfirmed +8, NotConfirmed with recorded attempts −5 |
| Engine limits | −8 for a bail or possible over-report, −3 for a possible under-report. Only the worst applicable penalty counts |

The JSON `rank_reason` field records the components applied to a finding. [Ranking implementation](https://github.com/nyx-sec/nyx/blob/master/src/rank.rs)

For the engine's runtime model (passes, summaries, SCC fixed-point), see [how-it-works.md](how-it-works.md).
