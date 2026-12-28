---
title: CLI reference
description: Commands and flags verified from the Caphe Cobra command tree.
---

This reference reflects the source command tree in the current `0.1.0-dev` snapshot.

## Global flags

| Flag | Default | Description |
| --- | --- | --- |
| `--data-dir PATH` | OS user config directory under `caphe` | State database and artifact directory. |
| `--json` | `false` | Emit stable machine-readable JSON instead of the terminal presentation. |
| `-h`, `--help` | — | Show command help. |

## Scan a repository

For bounded AI prompt, input, or output checks, pipe UTF-8 text to `caphe text`. It returns redacted JSON with possible secret, instruction-override, and basic PII indicators labeled `hypothesis`. `--checks` selects any subset of `secret,injection,pii`. `--stream --framing jsonl` reads one `{ "id": "...", "text": "..." }` object per line; `--stream --framing length` reads four-byte big-endian lengths followed by raw text. `--syslog HOST:PORT` and `--webhook HTTPS_URL` deliver redacted alerts for records with findings. `--workflow caphe:text-fast` and `--workflow caphe:text-deep` run compiled workflows per record, with optional external scanner work in the deep profile.

```text
caphe setup
caphe doctor
caphe audit [DIRECTORY|ZIP|HTTPS_GIT_URL] [--ref COMMIT_SHA]
caphe ui
caphe cluster audit TARGET [--ref COMMIT_SHA] [--workflow-digest DIGEST] [--json]
```

An HTTPS Git URL resolves to its current HEAD unless `--ref` supplies a full commit SHA. The fetched commit is verified and recorded in the bundle target. Git URL scans require Git and network access.

`cluster audit` submits a directory, ZIP, or HTTPS Git URL to a configured service, waits, downloads a verified bundle, and prints its findings with `--json`. It selects the registered workflow automatically when the service has exactly one.

## Compile and execute workflows

```text
caphe workflow workflows list
caphe workflow workflows validate WORKFLOW
caphe workflow compile WORKFLOW [-o|--output workflow.lock.json]
caphe workflow validate LOCKFILE
caphe workflow run LOCKFILE [--target .] [--concurrency N]
caphe workflow scan TARGET [--workflow FILE] [--concurrency N]
caphe audit [TARGET] [--workflow FILE] [--concurrency N]
caphe setup [--tools LIST] [--ai=false] [--install]
```

`scan` compiles and runs in one process. With no `--workflow`, both `scan` and `audit` load the embedded `caphe:default` workflow unless `caphe setup` has saved a selected default workflow. `setup` initializes local state, interactively chooses the default scanners and bounded CPU-inference preference, and offers to install missing selected pinned tools. `--install` performs that repair explicitly. `audit` also correlates evidence and writes digest-pinned JSON, SARIF, Markdown, and HTML outputs. `run` validates a compiled lock before execution.

## Inspect the installation

| Command | Purpose |
| --- | --- |
| `caphe version` | Print Caphe, compiler, Go, OS, and architecture versions. |
| `caphe doctor` | Inspect storage, hardware, scanners, and loopback inference availability. |
| `caphe workflow init` | Optionally initialize state and add missing Poutine/Dependabot repository configuration; it is not required before audit. |
| `caphe system hardware inspect` | Report CPU, memory, disk, container, and declared limit data. |
| `caphe system tools list` | List detected registered scanner adapters. |
| `caphe system tools doctor` | Inspect the same scanner detection information for diagnostics. |

The tool commands include Opengrep, Syft, Grype, Gitleaks, Poutine, Zizmor, OPA, OSV-Scanner, Checkov, and Kubescape. Detection does not install a tool or silently replace a missing executable. `caphe setup --tools zizmor --install --non-interactive --ai=false` selects the optional offline GitHub Actions scanner and installs its pinned binary where available.

## AI model review

`caphe model init --output review.json` creates a JSON checklist; `caphe model review --input review.json --output report.json` produces deterministic checks, scoped requirement answers, and threat prompts. `caphe model collect --collection owner/name --config policy-and-use.json --output-dir NEW_DIRECTORY` fetches public Hugging Face collection metadata and pinned model-card excerpts and writes per-model reports plus JSON and Markdown summaries. `caphe model hypothesize --input REQUEST --endpoint http://PRIVATE_IP:PORT/v1 --analysis-model ID --output HYPOTHESES.json` sends a bounded public review packet to an explicitly selected private AI service; its output remains an unverified hypothesis. The commands do not run the candidate model or approve a deployment. See the [AI model security review guide](../model-review/) for the Gemma 4 example and input contract.

`caphe model hypothesize-collection --input-dir COLLECTION_OUTPUT --output-dir NEW_DIRECTORY --endpoint http://PRIVATE_IP:PORT/v1 --analysis-model ID` runs that optional step sequentially over the collection with a model-call and time budget. Its summary marks each model `generated` or `skipped`; deterministic reports are unaffected.

Interactive output uses aligned sections and status marks: `✓` succeeded or available, `✗` failed or missing, `!` a finding that needs attention, and `○` skipped, optional, or inactive. `audit` narrates each real scanner and core task with completion status, finding counts, and duration. All audits enable bounded CPU inference by default unless disabled by setup preferences; pass `--ai=false` for scanner-only execution. Release binaries embed the native runtime. Concurrent reviews share one loaded model, and bundles report scanner coverage plus AI reviewed/unreviewed counts. Add `--json` to suppress the narrative and retain machine-readable stdout; it does not disable inference.

## Findings, graph, and reports

```text
caphe results findings list
caphe results findings explain FINDING_ID
caphe results graph query --finding FINDING_ID
caphe results report [--format table|json|sarif|html] [-o|--output -]
```

Reports read persisted findings. The default `table` format is human-readable. JSON and SARIF include structured records; HTML is a self-contained local report. `caphe report --json` selects JSON unless `--format` is explicitly provided.

## Optional inference

```text
caphe system ai status
caphe system ai models
caphe system ai recommend
caphe system ai doctor
caphe system ai analyze --finding ID --model NAME --model-digest sha256:…
                 [--endpoint http://127.0.0.1:8080] [--timeout 60s]
```

`ai analyze` requires all three identity flags. It only accepts a loopback HTTP endpoint and stores schema-valid output as a hypothesis.

## Benchmarks

```text
caphe system benchmark run [--iterations 1000]
```

This is a deterministic normalization smoke test. It explicitly reports unavailable correlation, AI, and verification baselines as `not_run`.

## Exit behavior

The compiled CLI exits `0` when a command completes successfully and `1` when command execution returns an error. On error it writes a line prefixed with `caphe:` to stderr. Individual scanners can produce partial task failure inside an execution manifest; use the command exit and manifest together.

## Shell completion

Cobra provides the generated `completion` command. Run `caphe completion --help` for supported shells and installation instructions for the built binary.
