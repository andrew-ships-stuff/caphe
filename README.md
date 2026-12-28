<p align="center">
  <img src="assets/caphe_logo_640.png" alt="Caphe" width="440" height="174" />
</p>

# Caphe

[![CI](https://github.com/andrew-ships-stuff/caphe/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/andrew-ships-stuff/caphe/actions/workflows/ci.yml)
[![End-to-end](https://github.com/andrew-ships-stuff/caphe/actions/workflows/e2e.yml/badge.svg?branch=main)](https://github.com/andrew-ships-stuff/caphe/actions/workflows/e2e.yml)
[![Caphe security analysis](https://github.com/andrew-ships-stuff/caphe/actions/workflows/caphe-pr.yml/badge.svg?event=pull_request)](https://github.com/andrew-ships-stuff/caphe/actions/workflows/caphe-pr.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/andrew-ships-stuff/caphe?logo=go)](https://github.com/andrew-ships-stuff/caphe/blob/main/go.mod)
[![License: MIT](https://img.shields.io/github/license/andrew-ships-stuff/caphe)](https://github.com/andrew-ships-stuff/caphe/blob/main/LICENSE)

Caphe is an open source security scanner for repositories. Give it a folder, ZIP archive, or HTTPS Git URL. It runs the scanners you have installed and gives you one report showing potential issues, the evidence behind them, and which checks ran. Teams can also host its authenticated API and workers. Reports are available as JSON, SARIF, Markdown, and HTML.

Under the hood, Caphe compiles a fixed scanner workflow, retains scanner evidence, and correlates observations into a digest-verified bundle. Sensitive source excerpts are removed from some scanner artifacts before storage. Those controls make the result traceable without making you author a workflow to run your first scan.

Security scanners—not an LLM—produce Caphe's potential vulnerability findings. Caphe groups their evidence, surfaces available package fix versions, and generates copyable fix prompts. Optional CPU inference can review scanner results using a small, digest-verified model served by `llama.cpp` on loopback. Model-written explanations, priorities, and deduplication suggestions remain clearly labeled, unverified `hypothesis` output and never control execution or policy.

Caphe runs locally without a GPU, Docker, Kubernetes, API key, or database server. Release binaries embed the checksum-pinned native CPU runtime. Audits enable local inference by default, including JSON and non-interactive execution; `--ai=false` selects scanner-only execution. The same audit engine runs behind the authenticated cluster API, with one operator-controlled model runtime shared by each worker's concurrent jobs.

## How it works

Scanners produce findings; Caphe only compiles, executes, correlates, and reports. The optional model never enters the finding path — it can only annotate.

```mermaid
flowchart TD
    W["Workflow YAML<br/>file or caphe:name bundled"] --> C["Compiler<br/>lock plan · adapter pins · gates · SHA-256 digest"]
    C --> L["Workflow lock<br/>content-addressed"]
    T["Target directory / repository"] --> R

    L --> R["Runtime DAG executor<br/>retries · budgets · cancellation"]
    R --> A["Typed adapters<br/>argument arrays · no shell"]
    A --> S["Installed scanners<br/>Opengrep · Syft · Grype · Gitleaks · Poutine<br/>Zizmor · OPA · OSV-Scanner · Checkov · Kubescape"]
    S -->|"bounded scanner evidence"| E["SQLite evidence store<br/>+ content-addressed artifacts"]
    E --> N["Normalize & correlate findings"]

    N --> M{{"Optional CPU LLM · llama.cpp<br/>loopback only · digest-verified model · budgets"}}
    M -->|"labeled hypothesis · never policy"| B
    N --> B["Digest-pinned audit bundle<br/>JSON + SARIF + Markdown · plus HTML report"]

    subgraph cluster["Self-hosted cluster mode — same engine"]
        API["Authenticated cluster API<br/>bearer tokens · bounded submissions"] --> Q["Shared-volume job queue"]
        Q --> WK["Workers · no network<br/>one task DAG per job"]
    end
    API -.->|"compiled lock + target archive"| R
    B --> UI["caphe ui workbench · GitHub PR annotations"]
```

Missing optional scanners become explicit `skipped` tasks, never fabricated findings; a failed or skipped scanner marks the audit `incomplete` while retaining all available evidence.

## Quick start

To inspect AI prompts or model output without a repository scan, pipe text to `caphe text`. It emits redacted JSON indicators labeled `hypothesis`; `--checks secret,injection,pii` selects the checks to run. `caphe text --stream --framing jsonl` accepts one `{ "id": "...", "text": "..." }` record per line, while `--framing length` preserves multiline records. See [CLI text scanning](docs/cli.md#caphe-text) for workflow, syslog, and webhook options and [cluster text jobs](docs/cluster.md#text-jobs) for the asynchronous API.

On macOS with Homebrew:

```bash
brew install andrew-ships-stuff/tap/caphe
caphe setup
caphe audit .
# Or scan a remote repository at its current HEAD:
caphe audit https://github.com/example/project.git
```

For Linux and Windows, download the matching ordinary release archive from [GitHub Releases](https://github.com/andrew-ships-stuff/caphe/releases), extract it, and run `caphe setup --install` followed by `caphe audit PATH`. Setup uses the packaged, checksum-pinned installer: Bash on macOS/Linux and PowerShell on Windows. To scan without downloading the optional CPU model, use `caphe setup --tools opengrep,syft,grype,gitleaks --ai=false --install --non-interactive`, then `caphe audit . --ai=false`. See the [platform support matrix](docs/platform-support.md) for scanner asset gaps and standalone availability.

The report distinguishes findings from missing or failed checks. A missing optional scanner is marked `skipped`, and the audit is `incomplete`; it is never silently treated as a clean scan. Scanner findings are observations to investigate, not proof that an exploit works. [Getting started](docs/getting-started.md) explains the first audit and its outputs.

Use `caphe audit URL --ref COMMIT_SHA` to pin a remote scan to a specific full commit ID. Without `--ref`, Caphe resolves the remote HEAD once, fetches that exact commit, and records it in the bundle target. Git URL scans require Git and network access. Release archives contain the Caphe binary and native CPU inference runtime; scanner executables are installed separately by `caphe setup` or your package manager.

The top-level help focuses on `audit`, `setup`, `doctor`, `ui`, and `cluster`. Lower-level commands live under `workflow`, `results`, `system`, and `integrations`. Previous command paths remain available for existing scripts.

On a deployed service with one registered workflow, `caphe cluster audit ./my-repo --endpoint https://caphe.example.internal` uploads the repository, waits for the worker, and downloads a verified bundle. It accepts a ZIP or HTTPS Git URL too. Set `CAPHE_CLUSTER_TOKEN` for authentication; pass `--json` to print the complete findings and coverage response.

`caphe setup` is the first-run command: it initializes local state, lets you choose scanners and bounded CPU inference, and offers to install every missing checksum-pinned tool needed by that selection. Caphe automatically discovers its managed tool directory; no shell `PATH` edit is required. Run `caphe setup --install` later to repair a partial installation, or `caphe doctor` to inspect exactly what is available. Missing optional scanners still degrade to explicit `skipped` tasks; Caphe never fabricates replacement findings.

Setup with installation also downloads and verifies the pinned model weights. Weights are cached separately from the executable. Inference runs in an automatically managed, private loopback subprocess with GPU layers disabled. `--ai-threads` controls its CPU threads and `--ai-parallel` controls concurrent requests sharing those weights. More slots consume additional context memory and do not guarantee better throughput on a memory-bandwidth-limited CPU.

Audit bundles include scanner coverage, deterministic remediation groups, and AI reviewed/unreviewed counts. Missing scanners and failed scanners are distinguished; either produces an `incomplete` audit, while available evidence is retained. Gitleaks scans current directory contents, including uncommitted files, rather than Git history. Findings indicate scanner observations in the snapshot, not independently proven exploitability. Adapter identity changes require recompiling old workflow locks and regenerating comparison baselines.

For a source checkout, `make build` produces the lightweight development binary; `make build-release` embeds the verified native runtime for the current platform. `make install` uses that bundled build. Published releases embed a platform-specific runtime for macOS, Linux, and Windows on amd64 and arm64.

`make build-standalone` produces `bin/caphe-standalone` for the host macOS or Linux architecture. This separate, roughly 1.4 GB binary embeds checksum-verified Opengrep, Syft, Grype, Gitleaks, Poutine, the native CPU runtime, the verified Qwen model, the same reviewed `caphe:rules-core` pack embedded in the ordinary binary, and a dated Grype vulnerability database. The build downloads and verifies the pinned executables and model, then records the selected database URL, build date, and SHA-256 in its asset manifest. At runtime it extracts tools and data to a private cache; it does not install them system-wide. Its default `caphe:standalone` workflow uses the embedded core rules and records `network: disabled`; Caphe does not OS-enforce scanner network isolation. Rule coverage is limited to the fixture-backed patterns listed in [Caphe Opengrep rules](docs/standalone-rules.md). A Grype database older than five days becomes invalid and the dependency task may be skipped; `caphe-standalone tools db-update` explicitly downloads a fresh database. Published standalone archives are separate from the ordinary release and include third-party license texts and an asset manifest.

## Current working scope

- Go CLI: `version`, `doctor`, `init`, hardware inspection, tool discovery, workflow validation/compilation/lock validation, scan/run/audit, cluster service and workers, findings, graph queries, reports, and optional AI analysis.
- Real installed-tool adapters for Opengrep, Syft, Grype, Gitleaks, Poutine, Zizmor, OPA, OSV-Scanner, Checkov, and Kubescape. No production mock fallback exists. Zizmor is optional and runs GitHub Actions checks offline.
- Canonical workflow locks with adapter pinning, bounded timeout/retry policy, security/syntax gate records, and SHA-256 digests.
- Dependency-aware concurrent executor with partial failure, cancellation, bounded scanner artifact retention, and execution manifests.
- SQLite findings/evidence store and content-addressed artifact files.
- Scriptable `caphe model init`, `collect`, and `review` for public Hugging Face collection evidence, scoped policy answers, and deterministic threat prompts; optional `model hypothesize` sends a public review packet to an explicitly selected private AI service. See [the review guide](docs/model-review.md). Reports do not approve models.
- Native JSON, SARIF 2.1.0, and self-contained HTML reporting: dark dashboard with per-tool cards (tasks merged into their scanner identity), global and per-column filters, paginated findings in a sortable-free clean table (25/50/100/ALL), CSV export, a deterministic deduplicated remediation plan (package@version → fix versions, repeated rule+location occurrences collapsed, tallied advisories with NVD/GitHub/OSV/Opengrep-registry links), per-line copyable agent fix prompts, a copy-all button that falls back to grep-against-the-file instructions when the prompt set is too large to paste, and optional local-LLM dedup **hypothesis** suggestions (never auto-merged; deterministic grouping is authoritative).
- CPU/memory/disk inspection and conservative, explicitly unvalidated model recommendations.
- A loopback-only `llama.cpp` provider. `caphe audit --ai --ai-serve` downloads a digest-verified model, launches a private CPU inference subprocess on an ephemeral loopback port, enforces call/token/time budgets, and stops it after the audit.
- An authenticated cluster API with bounded archive or immutable-Git submissions, renewable worker leases, Docker Compose packaging, and a Helm chart. The current queue uses shared filesystem storage and does not yet claim OIDC, object storage, or exactly-once execution.

See [docs/roadmap.md](docs/roadmap.md) for the exact boundary between implemented and planned functionality.

## Build

Requirements: Go 1.27 or newer for this development snapshot.

```bash
go build -o caphe ./cmd/caphe
go test ./...
go vet ./...
./caphe version
./caphe doctor
```

Scanners are optional per workflow. Install the tools required by the selected workflow and verify them with:

```bash
caphe tools doctor
```

Caphe never silently substitutes generated findings when a scanner is missing. Install only scanners supported by your platform and selected workflow; see [platform support](docs/platform-support.md). Pin versions in CI and preserve the execution manifest that records detected versions.

For an easily removable local toolchain, `make install` builds and installs Caphe and calls `install-tools` to install the checksum-pinned managed tools. The standalone tool targets also work; use `TOOLS=` to install only a subset:

```bash
make install
make install-tools
make tools-install TOOLS=syft,grype,gitleaks
caphe tools doctor
```

The source checkout's default managed set is Opengrep, Poutine, Syft, Grype, Gitleaks, `llama.cpp`, and the repository companion actionlint. Select other pinned tools with `TOOLS=zizmor,opa,osv-scanner,kubescape` on macOS/Linux. On Windows, use `caphe setup --install` or `scripts/install-tools.ps1 -Tools zizmor,opa`; the script only installs tools with reviewed native Windows assets. The default cache is `${XDG_CACHE_HOME:-$HOME/.cache}/caphe`; set `CAPHE_TOOL_BIN` or pass `scripts/install-tools.sh --bin-dir PATH` to choose another location. Add its `bin` directory to `PATH` to invoke managed tools directly; Caphe discovers it automatically. Removing that dedicated directory removes the managed binaries. Caphe does not install system packages or request elevated privileges. Use `make build` to build only Caphe without downloading tools. The default Opengrep rules are embedded as `caphe:rules-core` and require no rule-registry access. Explicit remote presets such as `p/security-audit` may require network access. The cluster image contains Caphe's core rules but needs an Opengrep executable for SAST.

The [Caphe Opengrep core pack](docs/standalone-rules.md) is authored in this repository under MIT and shared byte-for-byte by ordinary and standalone builds. Version 1.3.0 contains 96 fixture-backed rules across 14 core languages, including 30 AI-focused observations; the opt-in experimental pack contains 26 rules. Most AI data-source indicators rely on variable names rather than taint analysis; see the [AI rule research](docs/rule-research-1.3.md) for coverage and limits. Existing workflow locks are never silently retargeted to it. Recompile an old workflow with `ruleset: caphe:rules-core` after reviewing the changed coverage and finding IDs.

For a one-file executable with the five default scanners and offline first-run data on macOS or Linux, use `make build-standalone`. The generated file is `bin/caphe-standalone`; the normal `make build` output remains small. Standalone archives contain their own license notices. The optional Zizmor, OPA, OSV-Scanner, Checkov, and Kubescape adapters still use installed tools when selected in a custom workflow.

For the regular managed toolchain, `caphe setup --install` verifies Grype's vulnerability database when Grype is selected and downloads an update if it is missing or stale. `caphe doctor` reports database readiness separately from binary availability; `caphe doctor --fix` refreshes an installed Grype database. These repairs require network access. If corruption persists, `grype db delete` followed by `grype db update` rebuilds the local database. A repeated hydration or migration failure may require an upstream Grype fix and a separately reviewed version/checksum pin update. Do not disable database age validation to make the scan pass. Cluster workers remain offline and need a separately provisioned database.

Homebrew users can install commonly used tools independently:

```bash
brew install poutine syft grype gitleaks opa osv-scanner checkov kubescape actionlint
```

`scripts/install-tools.sh` and `scripts/install-tools.ps1` only manage tools with reviewed version and checksum pins. Checkov still needs a separate Python installation; Caphe discovers it from `PATH`. actionlint remains a repository/CI companion rather than a workflow adapter.

## Homebrew installation

Install the current checksum-pinned release from the public tap:

```bash
brew install andrew-ships-stuff/tap/caphe
caphe version
```

The formula installs the Caphe binary from the published release artifacts. It does not install scanner executables or an inference model without a separate, explicit user action. Source-checkout users can still build the HEAD formula with `brew install --HEAD --formula ./packaging/homebrew/caphe.rb`.

## What an audit shows

Human-readable audits narrate the real workflow as it runs. Tasks may complete in a different order when scanners run concurrently:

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

Audits enable the pinned, bounded CPU model by default and report accepted hypotheses, repository priorities, possible duplicate-group proposals, and unreviewed findings. Use `--ai=false` or a saved setup preference for scanner-only execution. This default also applies to non-interactive and `--json` audits; `--json` suppresses the human narrative so stdout stays machine-readable.

## Self-hosted service

`caphe cluster` exposes the same scanner-driven audit engine through an authenticated API and horizontally scalable workers. Development deployments are included for Docker Compose and Kubernetes:

```bash
make deploy-compose
helm upgrade --install caphe deployments/helm/caphe --set auth.existingSecret=caphe-auth
```

See [docs/cluster.md](docs/cluster.md) for authentication, storage, network isolation, submission, and current scalability boundaries. Cluster workers run inference by default from a pre-provisioned, digest-verified model cache and never download weights; `--ai=false` selects scanner-only workers. Model output remains a hypothesis under operator-set budgets.

The control-plane API listens on port 8787 (`/healthz`); the browser workbench is a separate `caphe ui` server on port 3000. Run a worker with `caphe cluster worker`. A standalone worker can materialize its embedded default model on first run, but host-only processes do not provide the network isolation required to execute cluster jobs; use the supplied Compose or Kubernetes deployment for that boundary.

For AWS, see [docs/aws.md](docs/aws.md) for a single EC2 host with Compose, EKS with EFS, and ECS Fargate with EFS. These paths include deployment templates and the required storage, network, image, and credential setup.

For Cloudflare, [the Worker edge proxy](docs/cloudflare.md) can expose a separately hosted Caphe cluster API through Cloudflare Access. The Worker does not execute scanners. The current shared-filesystem queue is not a durable Cloudflare Container deployment; see the guide for that boundary.

Optional queue modes include `caphe cluster sqs worker` for ECS and an SQS-triggered Lambda entry point; see [docs/sqs.md](docs/sqs.md) and [docs/aws-lambda.md](docs/aws-lambda.md). `caphe temporal worker` runs fixed-target audits from a Temporal task queue and stores verified bundles locally; see [docs/temporal.md](docs/temporal.md). These modes use bounded concurrency and require their respective external queue or service.

## GitHub CI for other repositories

Caphe ships a reusable composite Action and a fork-safe two-workflow review pattern. See [docs/github-ci.md](docs/github-ci.md) for complete copy/paste analyzer and trusted-publisher workflows, required permissions, branch-protection guidance, optional bounded CPU inference, and the pinned upgrade procedure. The consumer template currently uses `caphe:git-security` for GitHub Actions scanning; it does not claim the full local `caphe audit .` scanner suite.

## Five-minute local demo

The included fixture is deliberately vulnerable and must not be deployed.

```bash
go build -o caphe ./cmd/caphe
./caphe workflows validate caphe:demo-local
./caphe compile caphe:demo-local --output demo.lock.json
./caphe validate demo.lock.json
./caphe run demo.lock.json --target examples/vulnerable-go
./caphe findings list
./caphe report --format json --output caphe-report.json
./caphe report --format sarif --output caphe-report.sarif
./caphe report --format html --output caphe-report.html
```

`caphe:demo-local` (bundled in the binary) uses real Opengrep and Syft executables. Its Opengrep rule is stored with the target, so the demo does not fetch a ruleset. The broader default workflow additionally uses Grype and treats unavailable Gitleaks/Opengrep tasks as optional.

State defaults to the user config directory under `caphe/`. Use `--data-dir PATH` for isolated runs.

Initialize state and add only missing repository security configuration with:

```bash
caphe init --project .
```

This creates `.poutine.yml` and `.github/dependabot.yml` when absent. Existing files are reported and never overwritten. Use `--no-project-config` when only local Caphe state should be initialized.

This `init` command is optional and is not required before `audit`; `caphe setup` already initializes the local database and artifact directories. `init --project` exists specifically for adding the repository configuration files above.

## End-to-end tests

The primary integration path builds the real CLI, compiles and validates a workflow, runs a controllable scanner process, persists findings to SQLite, and validates SARIF output:

```bash
make test-e2e
```

The real-tool path scans this repository with Poutine through Caphe's compiled executor:

```bash
make install-tools
make test-e2e-real
```

## Workflow example

```yaml
apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: local-demo, version: "1.0.0"}
spec:
  target: {type: repository}
  policies:
    network: restricted
    executeGeneratedCode: false
    allowActiveTesting: false
  tasks:
    - id: sast
      uses: scanner.opengrep
      with: {ruleset: .caphe/security.yaml}
    - id: normalize
      uses: core.normalize
      needs: [sast]
```

Caphe passes scanner arguments as an argument array, never through a shell. Repository content remains untrusted; ordinary subprocess execution is not a strong sandbox. Read [docs/security.md](docs/security.md) before scanning hostile repositories.

The additional adapters can be selected in any custom workflow:

```yaml
tasks:
  - id: dependency-vulnerabilities
    uses: scanner.osv
    optional: true
    with: {offline: true}
  - id: infrastructure
    uses: scanner.checkov
    optional: true
    with: {framework: "terraform,kubernetes"}
  - id: kubernetes
    uses: scanner.kubescape
    optional: true
    with: {useArtifactsFrom: .kubescape}
  - id: policy
    uses: scanner.opa
    optional: true
    with:
      policy: policy/deny.rego
      input: policy/input.json
      query: data.caphe.deny
```

OPA queries should return a boolean, string, or collection of objects. Object results may include `id`, `message`, `severity`, `path`, and `line`. OSV-Scanner normally uses its remote vulnerability database; set `offline: true` after pre-downloading its local database. Checkov runs with result upload and policy downloads disabled, and Caphe redacts source blocks and evaluated values by default. Set `includeSensitiveOutput: true` only when full Checkov evidence is explicitly required and the artifact store is protected. Set Kubescape's `useArtifactsFrom` to a pre-downloaded artifact directory when it must remain offline.

## Terminal and automation output

Caphe commands are human-readable by default. Diagnostics, scanner coverage, workflow execution, findings, validation, and AI status use aligned sections with `✓`, `✗`, `!`, and `○` status marks. Audits narrate real scanner, remediation, and inference stages as they happen; other long-running workflow commands use a spinner only in an interactive terminal. Redirected output never receives terminal control sequences.

Pass the global `--json` flag anywhere in the command to retain stable machine-readable output:

```bash
caphe doctor                 # terminal dashboard
caphe doctor --json          # JSON for scripts and CI
caphe findings list          # readable finding list
caphe findings list --json   # structured findings
```

`caphe report` defaults to a readable table. Use `--format json`, `--format sarif`, or `--format html` for report artifacts; `caphe report --json` also selects JSON when no explicit format is supplied.

## Documentation

Full documentation lives in [docs/](docs/) and is published to the [GitHub wiki](https://github.com/andrew-ships-stuff/caphe/wiki): every merge to `main` syncs the two automatically, and `make wiki-sync` performs a manual sync.

Agent contributors should start with [AGENTS.md](AGENTS.md). Task-specific skills are provided for [Codex](.agents/skills/) and [Claude Code](.claude/skills/) with matching, repository-local instructions.

- [Getting started](docs/getting-started.md) — install, first audit, demo fixture
- [Command reference](docs/cli.md) — every command and flag
- [Audit bundles](docs/audit.md) · [Workflows and lockfiles](docs/workflows.md) · [Scanner adapters](docs/adapters.md) · [Architecture](docs/architecture.md)
- [CPU inference](docs/inference.md) · [Cluster execution](docs/cluster.md) · [Local deployments](docs/deployments.md) (including the [workbench](docs/deployments.md#workbench))
- [GitHub CI for other repositories](docs/github-ci.md) · [Security model](docs/security.md) · [Releasing](docs/releasing.md) · [Roadmap](docs/roadmap.md)

## License

MIT. See [LICENSE](LICENSE).
