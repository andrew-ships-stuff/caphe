---
title: Platform support
description: Caphe release, managed scanner, standalone, and Cloudflare support by environment.
---

Ordinary Caphe releases target macOS, Linux, and Windows on amd64 and arm64. The selected scanners determine actual audit coverage. Missing optional tools are reported as skipped, and the audit is incomplete.

| Platform | Ordinary release and setup | Standalone |
| --- | --- | --- |
| macOS amd64/arm64 | Native release; `caphe setup --install` uses the packaged pinned Bash installer | Available |
| Linux amd64/arm64 | Native release; `caphe setup --install` uses the packaged pinned Bash installer | Available |
| Windows amd64 | Native release; `caphe setup --install` uses the packaged pinned PowerShell installer | Unavailable |
| Windows arm64 | Native release; selected pinned tools available, with upstream asset gaps | Unavailable |
| Cloudflare Workers | Edge proxy to a separately hosted Caphe cluster API | Unavailable |

Poutine has no pinned native Windows asset. On Windows arm64 this revision also lacks pinned Grype, Opengrep, Zizmor, and OPA assets. Checkov is an external Python installation. Zizmor, OPA, OSV-Scanner, and Kubescape have managed pins where upstream assets are available. The default workflow uses Opengrep, Syft, Grype, Gitleaks, and Poutine. The standalone macOS/Linux binary embeds those five scanners, the shared reviewed `caphe:rules-core` pack, and dated first-run data; it does not embed the optional adapters. See [Getting started](../getting-started/) and [Cloudflare](../cloudflare/) for setup details.
