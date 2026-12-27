# Platform support

Caphe's ordinary release binary is built for macOS, Linux, and Windows on amd64 and arm64. The Go engine and report formats are the same across platforms. Scanner availability depends on upstream native assets and on the selected workflow; an unavailable optional scanner is recorded as skipped, and the audit reports incomplete coverage.

| Environment | Caphe | Managed scanner install | Standalone bundle | Notes |
| --- | --- | --- | --- | --- |
| macOS amd64/arm64 | Release archive, Homebrew, or source | `caphe setup --install` via pinned Bash installer | Yes | Standalone includes five default scanners and dated offline data. |
| Linux amd64/arm64 | Release archive or source | `caphe setup --install` via pinned Bash installer | Yes | Docker cluster image is Linux based. |
| Windows amd64 | Release archive or source | `caphe setup --install` via pinned PowerShell installer | No | Poutine has no pinned native Windows release. |
| Windows arm64 | Release archive or source | Selected pinned PowerShell tools | No | No pinned native Grype, Opengrep, Poutine, Zizmor, or OPA assets in this revision. |
| Cloudflare Workers | Edge proxy for the cluster API | None in the Worker | No | Native scanners run on the separate Caphe origin and workers. See [Cloudflare](cloudflare.md). |
| Cloudflare Containers | Design boundary documented | No supported Caphe queue deployment | No | A durable queue and artifact backend is required before claiming a Caphe Container worker deployment. |

The managed installer provisions only selected, checksum-pinned tools. On macOS and Linux it supports Opengrep, Syft, Grype, Gitleaks, Poutine, Zizmor, OPA, OSV-Scanner, Kubescape, actionlint, and llama.cpp. On Windows it supports the tools with pinned native assets in `scripts/install-tools.ps1`; unsupported selections stay optional and require a separately installed compatible scanner if one exists. Checkov is an external Python tool and is not provisioned by either managed installer.

The default bundled workflow uses Opengrep, Syft, Grype, Gitleaks, and Poutine. Zizmor and the other extra adapters are opt-in through `caphe setup --tools zizmor --install --non-interactive --ai=false` or a custom workflow. The separate standalone build remains macOS/Linux only; it does not include Zizmor or the other optional adapters. Its Opengrep rules are the same reviewed core pack embedded in ordinary binaries. Coverage is limited to the tested patterns in [Caphe Opengrep rules](standalone-rules.md). Neither installing an adapter nor emitting an SBOM establishes security coverage for every language in a repository.

Managed downloads and model weights require network access. An explicitly selected remote preset or a scanner may still require network access or vulnerability data; `caphe doctor` reports local readiness. For offline operation, provision those inputs before isolation and inspect the audit's scanner coverage and execution manifest.
