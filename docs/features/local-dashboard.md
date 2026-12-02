# Local dashboard and finding triage

```sh
nyx serve .
```

Open `http://127.0.0.1:9700`, select **Start scan** and review the target and
verification settings. Choose a finding to inspect the source, sink and
available flow steps. Compare saved runs or add a triage state and comment.
When triage sync is enabled, review decisions are written to
`.nyx/triage.json`. Review the contents before committing it.

The dashboard binds to loopback and uses a project-local review workflow.
Scan history and findings can contain sensitive source context. Keep access to
the workstation and its Nyx data under your team's normal controls.

[Dashboard guide](../serve.md) · [Privacy and trust](../privacy.md) ·
[Runtime verification controls](runtime-verification.md)
