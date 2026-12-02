# Security research and public advisory regressions

Nyx tracks known issues and their fixed counterparts to audit detector
behavior. These examples are regressions derived from public advisories.
Discovery credit and disclosure dates come from the advisory record.

## Vite source-map path confinement

- **Project and class:** Vite, path traversal (CWE-22), CVE-2026-39365.
- **Nyx evidence:** The project corpus records a TypeScript flow from
  request-derived path data to a file read. The paired fixed case exercises
  whether Nyx recognizes a path-confinement check across a helper call.
- **Public resolution:** Vite published the advisory April 6, 2026 and lists
  patched versions 6.4.2, 7.3.2 and 8.0.5. Update the affected release line.
- [Vite advisory and fixed versions](https://github.com/vitejs/vite/security/advisories/GHSA-4w7w-66w2-5vf9) ·
  [Nyx regression results](https://github.com/nyx-sec/nyx/blob/master/tests/benchmark/RESULTS.md)

## SnakeYAML deserialization policy

- **Project and class:** SnakeYAML, unsafe deserialization (CWE-502), CVE-2022-1471.
- **Nyx evidence:** The Java corpus checks that unrestricted construction
  from external YAML is distinguishable from a restricted parser.
- **Public resolution:** Google Security Research's advisory was published
  October 13, 2022. The advisory lists SnakeYAML 2.0 as the patched version.
  Use the fixed release and keep untrusted data under an explicit type policy.
- [Original public advisory](https://github.com/google/security-research/security/advisories/GHSA-mjmj-j48q-9wg2) ·
  [Nyx regression results](https://github.com/nyx-sec/nyx/blob/master/tests/benchmark/RESULTS.md)
