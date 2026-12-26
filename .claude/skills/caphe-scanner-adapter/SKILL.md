---
name: caphe-scanner-adapter
description: Add or change a Caphe scanner adapter, including tool discovery, strict configuration, output parsing, provenance, and missing-tool behavior.
---

# Scanner adapter work

Read `AGENTS.md` and `docs/adapters.md`, then inspect `internal/adapters/scanner.go` and a neighboring adapter. The adapter contract is a fixed `ID`, `Detect`, `Validate`, and `Execute`; register it in `DefaultRegistry` and add a `ParseScannerOutput` case. Keep executable and arguments separate, and preserve bounded raw output only after a valid parse.

Check the scanner's real JSON exit and error conventions before normalizing it. Reject unknown configuration fields and arbitrary command or executable settings. Keep source locations, evidence identity, and useful original fields; redact secrets and sensitive source values. An absent optional executable produces a skipped task and incomplete scanner coverage, never a fabricated finding.

Use fake executables on `PATH` for ordinary tests. Cover valid findings, empty output, malformed output, unavailable tool, bounds, and sensitive-property redaction. If the adapter uses a managed binary, pin its version and SHA-256 in `scripts/install-tools.sh` and exercise its real output through the opt-in integration path. Update `docs/adapters.md`, `docs/cli.md` if the command surface changes, and the site scanner list in `website/src/pages/index.astro`.

Run the Go formatting, vet, and test gates in `AGENTS.md`; use `make test-e2e-real` only when the pinned real tools are installed. Report what was validated with a real scanner and what remains fixture-only.
