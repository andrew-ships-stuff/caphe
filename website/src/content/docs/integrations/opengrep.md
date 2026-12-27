---
title: Opengrep
description: Available SAST adapter configuration, inputs, outputs, and limitations.
sidebar:
  order: 2
---

**Status:** Available · **Adapter:** `scanner.opengrep`

The adapter discovers `opengrep`, runs `scan --json --config RULESET .`, parses result locations and severity, and preserves each complete result object in normalized properties.

```yaml
- id: sast
  uses: scanner.opengrep
  with:
    ruleset: caphe:rules-core
```

Install the pinned Opengrep engine with `caphe setup --install` and confirm discovery with `caphe tools doctor`. `caphe:rules-core` is embedded in the ordinary and standalone Caphe binaries; its content digest is pinned in new workflow locks and verified before execution. Custom local rules and explicit remote presets remain available. A remote preset can require network access, and Caphe's recorded `network: restricted` policy does not enforce egress. [Rule coverage](../../rules/) is limited to fixture-backed patterns.

Normalized output includes tool, rule ID, title, severity, path, line, deterministic fingerprint, and provenance. Source snippets in scanner properties may be sensitive.
