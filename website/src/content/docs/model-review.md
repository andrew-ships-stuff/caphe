---
title: Reviewing AI models for security approval
description: Evidence checklist and scriptable deterministic threat review for exact model deployments.
---

Review the exact model **and its deployment** before approving a use. A model name, publisher, benchmark score, or country of origin cannot establish that a particular service is safe. Caphe can create a review template and deterministically turn supplied evidence into a threat review. It does not collect sources, verify claims, run adversarial tests, or approve a model.

## Repeatable review workflow

1. Run `caphe model init --output review.json`. It creates a JSON checklist with every baseline evidence category marked `not_checked`. Existing files are preserved.
2. Fill in `as_of`, the exact provider, model, version, and deployment. Hosted APIs need the exact `api_model_id`; self-hosted weights need a `sha256:` digest. Record the intended purpose, data class, and whether the model sees untrusted input, retrieval content, tools, or fine-tuning.
3. Define the company policy ID and version. Set `allowed_provider_jurisdictions` **only** when a real policy requires it. Add any organization-specific `required_evidence`. The nine baseline categories cannot be removed by a request.
4. For each category, investigate the actual version and deployment. Change `status` to `verified` only when your input producer has reviewed a source and recorded `source` and `observed_at`. Caphe checks the record's shape and age, not the truth of the source. Use `not_found`, `conflicting`, `stale`, or `not_checked` honestly. `not_applicable` requires a reason and does not satisfy a required category.
5. Run `caphe model review --input review.json --output report.json`. Resolve every `next_steps` item and investigate each `threats` scenario with a real test or control. An `evidence_status` of `satisfied` means a current record exists; it does **not** mean the threat is mitigated.
6. Have an accountable human record the decision, permitted use and data, conditions, expiry, and re-review triggers in your approval system. Keep the request and report together; `input_sha256` binds the report to the request bytes.

For many Hugging Face models, create one request per immutable repository revision and weight digest. Run the CLI for each request in a shell or cloud job. Never let a mutable model name stand in for the reviewed revision. A source connector (such as a future Jira importer) can populate the same JSON contract, but its assertions still need verification. The CLI performs no network requests.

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

If company policy requires a provider jurisdiction, set `allowed_provider_jurisdictions` and provide a verified `provider-jurisdiction` evidence record whose `value` matches `model.provider_jurisdiction`. A mismatch is `conflicting`; a verified disallowed jurisdiction is `policy_blocked`. This gate does not check data residency or legal compliance. For GLM, MiniMax, Gemma, or any other family, verify the exact legal entity and hosting path before comparison. Resolve ambiguous names such as “Inkling” to a real provider and release first.

## Frontier releases and final decisions

Re-review when weights, endpoint routing, capabilities, safety controls, terms, data processing, or intended use changes. Evidence from a prior release applies only when a documented change analysis supports it. Treat tool use and consequential decisions as higher exposure: the model's refusal behavior is not an authorization control.

Possible human outcomes are approved, approved with controls, restricted, rejected, or pending evidence. Record approver, rationale, data classes, controls, expiration, and monitoring. Keep deterministic checks distinct from any optional AI commentary. Hosted API, local `claude -p`, and `codex exec` commentary adapters are **not implemented** here. If later added, their output must be bounded, cite only supplied evidence IDs, remain labeled `hypothesis`, and never set assessment or approval status.

## JSON contract

The input schema is `caphe.dev/model-review/input/v1`; the result schema is `caphe.dev/model-review/result/v1`. Input is limited to 2 MiB. `as_of` and `observed_at` are RFC3339 timestamps. A positive `max_evidence_age_days` makes older verified records unsatisfied; zero disables the age limit. Unknown and duplicate JSON keys, trailing content, duplicate evidence IDs, and future evidence dates are rejected. Output checks are sorted and include the evidence IDs used. Results are deterministic for identical request bytes.

The generated template is the canonical example. Its empty identity and policy fields deliberately fail validation until completed. It includes all nine baseline evidence categories. Policy-specific categories can be added without changing the CLI.

## Sources for the review method

- [NIST AI Risk Management Framework, Generative AI Profile (AI 600-1)](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf) covers mapping use, documenting provenance and limitations, evaluation, and red-teaming.
- [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) covers prompt injection, supply chain, and data/model poisoning in deployed applications.
- [MITRE ATLAS](https://atlas.mitre.org/) catalogs adversarial tactics and techniques against AI systems.
- [Hugging Face model-card guidance](https://huggingface.co/docs/hub/model-cards) describes publisher documentation and its scope.

Check the edition and applicability of each source at review time.
