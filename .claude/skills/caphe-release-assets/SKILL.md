---
name: caphe-release-assets
description: Change Caphe standalone packaging, managed tool/model pins, release workflows, embedded assets, or release documentation.
---

# Release asset work

Read `AGENTS.md`, `docs/releasing.md`, and `docs/standalone-data-review.md`. Check `scripts/install-tools.sh`, `scripts/embed-standalone/main.go`, `internal/inference/serve.go`, packaging notices, and `.github/workflows/standalone.yml` for the asset being changed. External binaries and models need an explicit version and verified SHA-256; do not replace pins with `latest` or floating tags.

Keep compilation, archive smoke, attestation, and publication boundaries clear. A release archive should be built from verified assets, extracted and exercised on its target OS/architecture, and published only after every required package job succeeds. Keep untrusted PR jobs read-only. Update all matching pin sites together and record data rights or attribution gaps in versioned docs instead of presenting them as resolved.

For a pin refresh, verify upstream release digests, install the pinned tools, run Go tests and relevant real-tool e2e, then validate changed workflows with actionlint. For a standalone change, check the embedded manifest, rule pack fixtures, offline scanner behavior, and model startup on the platforms actually exercised. Make release claims match the CI matrix and note any platform or live-data gaps.
