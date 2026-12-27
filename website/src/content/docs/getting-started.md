---
title: Getting started
description: Build Caphe, install the scanners your workflow needs, and run a first local scan.
---

import { Aside, Steps } from '@astrojs/starlight/components';

Caphe publishes ordinary release archives for macOS, Linux, and Windows, plus a Homebrew tap for macOS. A source build remains available for contributors. The [platform matrix](../platform-support/) explains scanner asset gaps and the separate standalone build.

## Requirements

- Homebrew on macOS for the shortest install, a matching release archive on Linux or Windows, or Go 1.27+ for a source build.
- Only the scanner executables referenced by your selected workflow. The included local demo needs [Opengrep](https://github.com/opengrep/opengrep) and [Syft](https://github.com/anchore/syft).
- No GPU, LLM API key, Docker, Kubernetes, or database server is required.

<Steps>

1. **Install Caphe**

   ```bash
   brew install andrew-ships-stuff/tap/caphe
   caphe version
   ```

   On Linux or Windows, download the matching archive from [GitHub Releases](https://github.com/andrew-ships-stuff/caphe/releases) and extract it. For a source build, clone the repository and run `go build -o caphe ./cmd/caphe` with Go 1.27 or newer.

   On macOS or Linux, `make install` builds and installs Caphe and calls `install-tools` for the checksum-pinned managed set: Opengrep, Poutine, actionlint, Syft, Grype, Gitleaks, and `llama.cpp`. The default destination is `${XDG_CACHE_HOME:-$HOME/.cache}/caphe/bin`. Use `TOOLS=syft,grype` for a subset; `CAPHE_TOOL_BIN` sets the managed tool destination. On Windows, the ordinary archive includes a PowerShell installer used by `caphe setup --install`. Use `make build` to build only Caphe. The default `caphe:rules-core` pack is embedded and requires no rule-registry access.

2. **Complete first-run setup**

   ```bash
   caphe setup
   ```

   Setup initializes local state, lets you choose scanners and bounded CPU inference, and offers to install missing selected checksum-pinned tools where upstream native assets are available. When Grype is selected and available, installation also verifies and updates its vulnerability database. Caphe discovers its managed tool directory automatically, so no shell `PATH` edit is required. Run `caphe setup --install` later to repair a partial installation, or `caphe doctor` to inspect it. Caphe does not substitute generated or mock findings. Zizmor is an optional offline GitHub Actions scanner; select it explicitly with `caphe setup --tools zizmor --install --non-interactive --ai=false`.

3. **Run the fixed audit workflow**

   ```bash
   caphe audit .
   caphe audit https://github.com/example/repository.git
   ```

   The terminal narrates each scanner and core task, reports skips and finding counts, then builds the deterministic remediation plan. Missing optional scanners do not fail the audit. HTTPS Git scans require Git and network access; Caphe records the fetched commit in the bundle. Use `--json` for quiet, stable machine output.

4. **Optionally run the deliberately vulnerable fixture from a source checkout**

   ```bash
   ./caphe workflow workflows validate caphe:demo-local
   ./caphe audit examples/vulnerable-go --workflow caphe:demo-local
   ```

   <Aside type="caution" title="Fixture only">The example is intentionally vulnerable. Do not deploy it.</Aside>

5. **Inspect and export results**

   ```bash
   caphe results findings list
   open caphe-audit.html
   ```

</Steps>

## Open the installed workbench

Run `caphe ui`, then open `http://127.0.0.1:3000`. Import a completed audit bundle
or connect to a cluster API to investigate findings and compare runs. The workbench
is an installed product interface, separate from this documentation site. See the
[workbench guide](../workbench/) for launch commands and evidence boundaries.

## State location

Caphe stores SQLite state and content-addressed raw artifacts under the user configuration directory in a `caphe/` folder. Use an isolated location in CI or tests:

```bash
caphe --data-dir .caphe-ci audit . --json
```

## Optional CPU inference

Inference is not required for scanning. Audits enable it by default, including JSON and non-interactive execution; use `caphe audit . --ai=false` for scanner-only execution. Release binaries embed the native CPU runtime. Setup with installation provisions verified model weights; Caphe manages the private runtime process automatically.

```bash
caphe system hardware inspect --json
caphe system ai recommend --json
caphe system ai doctor --json
```

Use the complete command printed by `caphe doctor` to enable `audit --ai --ai-serve`; it includes the model name, HTTPS source, and required digest. All accepted model text remains an unverified hypothesis. See [CPU inference](../cpu-inference/) for the trust boundary.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `scanner executable not found` | Run `caphe setup --install`, then `caphe system tools doctor`. |
| Grype database is stale or fails to load | Run `caphe doctor --fix` or `caphe setup --install`; both refresh the database when Grype is selected or installed. For persistent corruption, run `grype db delete` then `grype db update` (requires network). Repeated hydration/migration errors may need an upstream fix and a reviewed pin update. |
| Lock validation fails | Recompile after changing the workflow or adapter contract. Locks are tamper-evident. |
| A required task is skipped | Inspect the execution manifest for a failed dependency. Optional dependencies must be declared in both `needs` and `optionalNeeds`. |
| Inference server unavailable | Confirm `llama-server` is listening on `localhost`, `127.0.0.1`, or `::1`. Remote endpoints are rejected. |
| Scanner runs against hostile content | Use a nonprivileged container or dedicated sandbox; ordinary subprocesses are not a strong sandbox. |
