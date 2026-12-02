# Runtime verification of eligible static findings

Supported builds can attach runtime observations to selected static findings.
The standard CLI requests verification for eligible findings unless
`--no-verify` is set. Eligibility, toolchains and sandbox availability depend
on the finding, build and host platform.

Use static-only scanning for a first review of untrusted source:

```sh
nyx scan . --no-verify --format json > nyx.json
```

If verification runs in a controlled environment, inspect the verdict and its
reason alongside the static trace. A confirmation describes an effect observed
under those conditions. An inconclusive or unconfirmed run can leave the
underlying question open.

Verification can execute generated harness code from the target. Docker may
pull an image. Host-side preparation and the process backend have different
boundaries. The [verification guide](../dynamic.md) describes network controls,
limits and supported backends, and [privacy and trust](../privacy.md) describes
data storage and report handling.
