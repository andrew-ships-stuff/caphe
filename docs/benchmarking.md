# Benchmarking

## What runs today

`caphe benchmark run` is implemented as a determinism harness:

```bash
caphe benchmark run                   # 1000 iterations (default)
caphe benchmark run --iterations 5000 # 1–100000 allowed
```

It repeatedly normalizes one embedded synthetic Opengrep observation (`internal/benchmark/opengrep_fixture.json`, containing a single expected command-injection finding) through the real adapter parser and checks byte-for-byte reproducibility of the normalized result across every iteration. It reports wall time, allocated bytes, the reproducibility verdict, and iteration count.

The report (`caphe.dev/benchmark/v1alpha1`) carries four baselines:

| Baseline | Status | Meaning |
| --- | --- | --- |
| `A_scanner_only` | measured | the normalization determinism check above |
| `B_deterministic_correlation` | `not_run` | exact source-location edge construction is covered by storage tests; no accuracy corpus exists yet |
| `C_cpu_ai_assisted` | `not_run` | no provisioned, task-validated local model result |
| `D_cpu_ai_plus_verification` | `not_run` | verification benchmark fixtures are not implemented |

It also records explicit threats to validity: a single synthetic parser fixture, no measurement of scanner process or database-update time, precision/recall applying only to the embedded expected observation, and no model-quality claim.

This is a harness smoke test, not evidence of broad security accuracy. The paper's numbers are not Caphe measurements, and `not_run` baselines are reported honestly rather than estimated.

## Planned harness

The planned harness compares scanner-only normalization, deterministic graph correlation, bounded CPU inference, and inference plus independent verification. Fixtures must include vulnerable and clean negatives, distinct prompt-development/evaluation examples, fixed scanner outputs for reproducibility tests, and separately labeled live scanner runs.

Metrics are precision, recall, false positives/negatives, verified novel findings, inconclusive hypotheses, provenance completeness, CPU-seconds, peak RSS, wall time, graph/verification latency, token counts, cache hits, and additional independently verified findings per CPU-hour. The falsifiable hypothesis is whether bounded small-model inference improves verified security relationships over deterministic correlation at acceptable CPU cost.
