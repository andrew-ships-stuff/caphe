---
name: caphe-inference-boundary
description: Change Caphe CPU inference, prompt schemas, model lifecycle, or AI annotations while preserving the hypothesis-only trust boundary.
---

# Inference boundary work

Read `AGENTS.md`, `docs/inference.md`, and `docs/security.md`. Follow an existing prompt/schema/validator pair in `internal/inference/` such as `synthesis.go`. Model output is always a bounded `hypothesis`; it cannot create scanner tasks, establish a confirmed finding, or decide policy.

Ship a fixed system prompt, JSON schema, and strict validator together. Reject unknown fields, trailing JSON, overlong text or arrays, invalid confidence, and evidence IDs outside the caller's allowlist. Keep calls, tokens, and wall time budgeted. The managed `llama-server` uses an ephemeral loopback listener, digest-verified weights, and a restricted subprocess environment; do not widen the environment allowlist or accept remote inference endpoints incidentally.

Use the fake server pattern in `internal/inference/serve_test.go` for default tests. Exercise malformed and fabricated responses and ensure deterministic scanner results remain available when inference is disabled or fails. Real model tests are opt-in and require the pinned asset. Update `docs/inference.md`, `docs/cli.md`, and site AI claims when user-visible behavior changes; state inference output as unverified in every surface.
