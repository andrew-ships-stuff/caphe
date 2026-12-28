---
title: Reviewing AI models for security approval
description: Evidence checklist and scriptable deterministic threat review for exact model deployments.
---

Review the exact model **and its deployment** before approving a use. A model name, publisher, benchmark score, or country of origin cannot establish that a particular service is safe. Caphe creates review templates, collects public Hugging Face collection metadata and pinned model-card excerpts, and deterministically turns evidence into scoped requirement answers and threat prompts. It does not verify publisher claims, run the candidate model, perform adversarial tests, or approve a deployment.

## Repeatable review workflow

1. Run `caphe model init --output review.json`. It creates a JSON checklist with every baseline evidence category marked `not_checked`. Existing files are preserved.
2. Fill in `as_of`, the exact provider, model, version, and deployment. Hosted APIs need the exact `api_model_id`; self-hosted weights need a `sha256:` digest. Record the intended purpose, data class, and whether the model sees untrusted input, retrieval content, tools, or fine-tuning.
3. Define the company policy ID and version. Set `allowed_provider_jurisdictions` **only** when a real policy requires it. Add any organization-specific `required_evidence`. The nine baseline categories cannot be removed by a request.
4. For each category, investigate the actual version and deployment. Change `status` to `verified` only when your input producer has reviewed a source and recorded `source` and `observed_at`. Caphe checks the record's shape and age, not the truth of the source. Use `not_found`, `conflicting`, `stale`, or `not_checked` honestly. `not_applicable` requires a reason and does not satisfy a required category.
5. Run `caphe model review --input review.json --output report.json`. Resolve every `next_steps` item and investigate each `threats` scenario with a real test or control. An `evidence_status` of `satisfied` means a current record exists; it does **not** mean the threat is mitigated.
6. Have an accountable human record the decision, permitted use and data, conditions, expiry, and re-review triggers in your approval system. Keep the request and report together; `input_sha256` binds the report to the request bytes.

For a public Hugging Face collection, `caphe model collect` creates one request and report per repository at the revision returned by the API. It deliberately marks license, safety, and provenance claims as unchecked even when the card mentions them. A repository revision identifies metadata; it is not a verified digest of every weight file. A future source connector, such as Jira, can populate the same JSON contract. `model collect` uses network access only for the explicitly named Hugging Face collection and its member model API/card URLs. `model init` and `model review` remain offline.

```bash
caphe model init --output review.json
# Edit review.json and record actual sources and observations.
caphe model review --input review.json --output report.json
jq '.assessment, .next_steps, .threats' report.json
```

To see an immediately runnable incomplete review, use `caphe model review --input examples/model-review/request.json`. The example identity is fictional and all evidence is `not_checked`.

In a CI script, the command exits 0 when it produced a valid report, including `incomplete`, `conflicting`, or `policy_blocked`. Invalid input or I/O failure exits 1. Gate on `.assessment` explicitly; even `eligible_for_human_review` is **not approval**.

```bash
for request in reviews/*.json; do
  caphe model review --input "$request" --output "reports/$(basename "$request")" || exit 1
done
```

Create `reports/` first. Avoid placing credentials, private prompts, or raw sensitive test data in request files or reports.

## Gemma 4 public-source example

The [Gemma 4 collection](https://huggingface.co/collections/google/gemma-4) contains multiple repositories and variants. The example policy asks whether the **publisher's corporate parent** is incorporated in the US; that is a narrower question than where the model was developed or where a future hosted service would process data. It also asks separately about developer tools, customer data, employee data, and federal data. Replace the sample policy with your company's real requirements before using its answers. Collection output includes a readable `summary.md` beside machine-readable `summary.json`.

```bash
caphe model collect \
  --collection https://huggingface.co/collections/google/gemma-4 \
  --config examples/model-review/gemma4-public-config.json \
  --output-dir gemma4-review
jq '.models[] | {model_id, revision, assessment, requirements}' gemma4-review/summary.json
```

The example's `us-publisher-parent` requirement returns `yes` with a source and evidence ID. This uses a dated, curated record from [Alphabet's 2025 SEC filing](https://www.sec.gov/Archives/edgar/data/1652044/000165204426000018/goog-20251231.htm): Google was reincorporated in Delaware and Alphabet is its successor issuer. Caphe associates that record with the `google` Hugging Face publisher and applies the configured evidence age limit. It does not refetch the SEC page on every run. Recheck that association and filing when the record expires or the publisher changes.

The exact **model developer legal entity** remains `unknown`. Google's model card names Google DeepMind, while [DeepMind Technologies Limited is registered in the UK](https://find-and-update.company-information.service.gov.uk/company/07386350). Those facts do not establish which legal entity developed each Gemma 4 revision. A company rule requiring every developer entity to be US incorporated cannot be answered `yes` from this public evidence.

The example policy sets `federal-data` to `deny`, so that requirement returns `no` with basis `policy_deny`. Developer tools, customer data, and employee data return `unknown` until deployment-specific authorizations and controls are supplied. Public model-card text cannot establish retention, access, hosting region, contractual protections, or federal authorization. `yes`, `no`, `unknown`, and `conflicting` answer **one requirement**; the overall `assessment` remains incomplete until all required evidence is resolved. Neither is an approval decision.

To ask the user's DGX Spark Qwen service for additional questions about one pinned public-source request:

```bash
caphe model hypothesize \
  --input gemma4-review/gemma-4-31B-it.request.json \
  --endpoint http://100.81.112.20:8088/v1 \
  --analysis-model qwen4-35b-a3b-fp8 \
  --output gemma4-review/gemma-4-31B-it.hypotheses.json
```

This endpoint and model ID match the supplied `opencode-qwen4` configuration. The command calls the OpenAI-compatible service directly; it does not invoke the shell alias, install a model, or run Gemma 4. It sends a bounded packet of public model-card excerpts, metadata, and deterministic threat prompts to an explicitly selected loopback/private/tailnet IP. It makes one request, limits output and time, forbids redirects, disables Qwen thinking for this structured task, and rejects malformed output or invented evidence IDs. The separate output is always labeled `hypothesis` and cannot change the deterministic report. The normal `caphe audit` inference path still accepts loopback endpoints only. Other hosted APIs and local CLI adapters are not yet implemented.

To cover every collected revision with the DGX, use one bounded batch. It makes at most 20 sequential calls by default within 15 minutes and writes a separate `hypotheses.json` per success. A failed or invalid AI completion is recorded as `skipped` in the batch summary; deterministic reports remain available.

```bash
caphe model hypothesize-collection \
  --input-dir gemma4-review \
  --output-dir gemma4-dgx-hypotheses \
  --endpoint http://100.81.112.20:8088/v1 \
  --analysis-model qwen4-35b-a3b-fp8
jq '.results' gemma4-dgx-hypotheses/summary.json
```

## Evidence checklist

| Category | Question to answer | Useful evidence |
| --- | --- | --- |
| `model-identity` | Is this the exact model used in production? | API ID and pinning contract, or immutable revision and weight digest |
| `provenance` | Could weights, adapters, or dependencies have been substituted? | Publisher identity, hashes, signed release, dependency inventory, training/fine-tune lineage |
| `license` | Is the intended use permitted? | Exact license and commercial/use restrictions reviewed with legal |
| `data-handling` | Where do inputs and outputs go? | Contract, retention/training terms, regions, subprocessors, staff access, logging and deletion |
| `safety-evaluation` | What was tested on this version? | Model/system card, relevant benchmarks, methods, limitations, internal task tests |
| `adversarial-testing` | How does the deployed system fail under hostile input? | Versioned prompt-injection, jailbreak, leakage, and abuse tests with results |
| `public-review` | Has anyone outside the publisher reviewed it? | Independent evaluation or audit with exact version, date, scope, methods, conflicts, limitations |
| `change-control` | Can the provider silently change behavior? | Release notice, pinning, rollback, incident escalation and re-review plan |
| `deployment-controls` | What contains model mistakes or agency? | Tool permissions, retrieval trust boundaries, validation, human approval, monitoring |

Publisher claims, independent research, scoped audits, and formal assurance have different weight. Record who tested what and when. Absence of public review is a gap, not evidence of malicious behavior. Public metadata cannot prove a model has no poisoned training examples or hidden backdoors.

The CLI generates fixed threats for release substitution, supply-chain compromise, adversarial instruction following, and version drift. It adds prompt injection for retrieval or untrusted input, excess authority for tool access, data exposure for hosted APIs or nonpublic data, poisoning for fine-tunes, and unchecked output when human oversight is absent. These are **review prompts**, not vulnerability findings. Test the actual model and safeguards with an approved, bounded harness and sanitized data.

## Jurisdiction is a policy question

Record provider domicile, ownership, contracting entity, governing law, processing/storage regions, subprocessors, and operational access separately. A U.S. provider can process data elsewhere; a non-U.S. model can be self-hosted under a different service arrangement. “US-based” is not a safety or compliance certificate.

If company policy requires a provider jurisdiction, set `allowed_provider_jurisdictions` and provide a verified `provider-jurisdiction` evidence record whose `value` matches `model.provider_jurisdiction`. A mismatch is `conflicting`; a verified disallowed jurisdiction is `policy_blocked`. This older gate does not check parent, developer, data residency, or legal compliance. Prefer named `requirements` for each distinct predicate: `publisher-parent-jurisdiction`, `model-developer-jurisdiction`, `contracting-entity-jurisdiction`, and `data-processing-region`. For GLM, MiniMax, Gemma, or any other family, verify the exact legal entity and hosting path before comparison. Resolve ambiguous names such as “Inkling” to a real provider and release first.

## Frontier releases and final decisions

Re-review when weights, endpoint routing, capabilities, safety controls, terms, data processing, or intended use changes. Evidence from a prior release applies only when a documented change analysis supports it. Treat tool use and consequential decisions as higher exposure: the model's refusal behavior is not an authorization control.

Possible human outcomes are approved, approved with controls, restricted, rejected, or pending evidence. Record approver, rationale, data classes, controls, expiration, and monitoring. Keep deterministic checks distinct from optional AI hypotheses. Hosted Claude/OpenAI API and local `claude -p`/`codex exec` adapters are not implemented; the current explicit private-IP OpenAI-compatible adapter is intended for a user-selected local or tailnet service.

## JSON contract

The input schema is `caphe.dev/model-review/input/v1`; the result schema is `caphe.dev/model-review/result/v1`. The collection config schema is `caphe.dev/model-review/collect/v1`. Input is limited to 2 MiB. `as_of` and `observed_at` are RFC3339 timestamps. A positive `max_evidence_age_days` makes older verified records unsatisfied; zero disables the age limit. Unknown and duplicate JSON keys, trailing content, duplicate evidence IDs, and future evidence dates are rejected. Output checks are sorted and include the evidence IDs used. Results are deterministic for identical request bytes.

Each policy `requirement` names an `id`, evidence `category`, and `expected_value`. A fresh verified evidence record with a matching `value` yields `yes`; a different value yields `no`; missing or stale evidence yields `unknown`; conflicting values yield `conflicting`. `decision: "deny"` produces `no` with `basis: "policy_deny"` even without external evidence. Every result includes its basis, cited evidence IDs, and source URLs. Use `decision: "deny"` only for a real company prohibition, not as an assertion about the model's inherent capabilities.

The generated template is the canonical example. Its empty identity and policy fields deliberately fail validation until completed. It includes all nine baseline evidence categories. Policy-specific categories can be added without changing the CLI.

## Sources for the review method

- [NIST AI Risk Management Framework, Generative AI Profile (AI 600-1)](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf) covers mapping use, documenting provenance and limitations, evaluation, and red-teaming.
- [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) covers prompt injection, supply chain, and data/model poisoning in deployed applications.
- [MITRE ATLAS](https://atlas.mitre.org/) catalogs adversarial tactics and techniques against AI systems.
- [Hugging Face model-card guidance](https://huggingface.co/docs/hub/model-cards) describes publisher documentation and its scope.

Check the edition and applicability of each source at review time.
