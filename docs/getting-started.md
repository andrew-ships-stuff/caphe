# Getting started

Caphe is an evidence-first security audit CLI. It compiles declarative YAML workflows into content-addressed locks, executes a fixed DAG of installed scanners (Opengrep, Syft, Grype, Gitleaks, Poutine, and optional extras), preserves raw output, normalizes and correlates findings in SQLite, and emits digest-pinned JSON, SARIF, Markdown, and HTML reports. Optional CPU inference may annotate results, but only as clearly labeled, unverified `hypothesis` output — the model never controls execution or policy.

## Install

```bash
brew install andrew-ships-stuff/tap/caphe
caphe version
```

From a source checkout (Go 1.27+):

```bash
make build            # development binary at ./bin/caphe
make build-release    # embeds the checksum-pinned native runtime
make install          # release build + pinned managed tools
```

Ordinary release binaries embed a platform-specific pinned native runtime. Scanner executables are installed separately with `caphe setup --install`, `make install-tools` on macOS/Linux, or your package manager. Windows release archives include the native PowerShell managed installer. Caphe discovers its managed tool directory automatically — no `PATH` edit is required. See [platform support](platform-support.md) for scanner asset gaps and standalone availability.

## First audit

```bash
caphe setup     # choose scanners + bounded CPU inference; installs what you select
caphe audit .
```

`caphe setup` is the first-run command: it initializes local state, writes the workflow and AI preferences used by later audits (`<data-dir>/workflows/selected.yaml`, `settings.json`), and with `--install` provisions every missing checksum-pinned tool plus the digest-verified model weights. Use `caphe doctor` any time to see exactly what is available and what to fix next.

A typical audit narrates real work as it runs:

```text
$ caphe audit .
Caphe audit
  Target    .
  Workflow  caphe:default (fixed DAG)

→ Running SAST scan with Opengrep...
→ Running SBOM inventory with Syft...
○ secret scan with Gitleaks skipped — gitleaks unavailable
  Fix: run caphe setup --install; or install only this scanner with brew install gitleaks
✓ SAST scan with Opengrep done — 12 findings · 1.4s
✓ SBOM inventory with Syft done — 0 findings · 2.1s
✓ Deterministically normalized and correlated 18 scanner findings
→ Using Qwen2.5-1.5B-Instruct-Q4_K_M.gguf to interpret 18 findings as unverified hypotheses...
✓ Model proposed 3 repository priorities (hypothesis · unverified)
✓ Built deterministic remediation plan — 9 groups from 18 findings
```

Read coverage as carefully as findings:

- Missing optional scanners become explicit `skipped` tasks; Caphe never fabricates findings for them.
- A failed or skipped scanner marks the audit `incomplete` while retaining all available evidence. An incomplete scan with zero findings is not a clean bill of health.
- Inference is enabled by default (including `--json` and non-interactive runs); `--ai=false` selects scanner-only execution. When scanners produce no findings, inference reports `no_evidence` and does not load a model.

Outputs land in the working directory: `caphe-audit.json` (the canonical bundle), `caphe-audit.sarif`, `caphe-audit.md`, and a self-contained offline `caphe-audit.html`. Pass an empty output flag value to skip one.

## Where state lives

State defaults to the OS user config directory under `caphe/` (macOS `~/Library/Application Support/caphe`, Linux `~/.config/caphe`, Windows `%AppData%\caphe`): the SQLite evidence database, content-addressed raw artifacts, saved settings, and cached model weights. Use `--data-dir PATH` for isolated or disposable runs. Managed scanner binaries live under `${XDG_CACHE_HOME:-$HOME/.cache}/caphe/bin` (override with `CAPHE_TOOL_BIN`).

## Try the demo fixture

The included fixture is deliberately vulnerable and must not be deployed:

```bash
caphe workflows validate caphe:demo-local
caphe compile caphe:demo-local --output demo.lock.json
caphe validate demo.lock.json
caphe run demo.lock.json --target examples/vulnerable-go
caphe findings list
caphe report --format html --output caphe-report.html
```

`caphe:demo-local` uses real Opengrep and Syft executables with its rules stored alongside the target, so the demo fetches no ruleset.

## Where to go next

- [audit.md](audit.md) — bundle semantics, digest pinning, report views, offline boundary.
- [cli.md](cli.md) — every command and flag.
- [workflows.md](workflows.md) — workflow YAML, bundled workflows, lockfiles.
- [adapters.md](adapters.md) — scanner adapters and managed tool installation.
- [platform-support.md](platform-support.md) — macOS, Linux, Windows, standalone, and Cloudflare support.
- [inference.md](inference.md) — CPU model lifecycle, budgets, and the hypothesis boundary.
- [cluster.md](cluster.md) and [deployments.md](deployments.md) — the same engine as a self-hosted service, plus Compose/Swarm/Minikube stacks.
- [cloudflare.md](cloudflare.md) — Cloudflare Worker edge proxy for a separately hosted Caphe cluster API.
- [github-ci.md](github-ci.md) — pull-request security review in another repository.
- [security.md](security.md) — trust boundaries and limitations; read before scanning hostile repositories.
