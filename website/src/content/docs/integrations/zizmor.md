---
title: Zizmor
description: Optional offline GitHub Actions scanner with SARIF findings.
---

The optional `scanner.zizmor` adapter checks GitHub Actions workflows with fixed `--offline` and SARIF arguments. It accepts no configuration keys. Caphe validates the SARIF result and execution status, maps severity and source locations, and removes source excerpts and code flows from stored output.

It is available in a selected workflow with `caphe setup --tools zizmor --install --non-interactive --ai=false`, or by adding `scanner.zizmor` to a custom workflow. It is not part of `caphe:default` or the standalone binary. The managed v1.33.1 asset covers macOS/Linux amd64 and arm64, and Windows amd64. See [platform support](../../platform-support/) for limits.
