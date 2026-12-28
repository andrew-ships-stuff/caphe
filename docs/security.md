# Security model and limitations

Workflows and repositories are untrusted. The compiler allowlists adapter IDs and configuration fields, rejects command/executable overrides, bounds retries/timeouts/resources, validates dependency references, and hashes the final lock. Runtime commands use argument arrays. Scanner stdout is bounded. Normalized Gitleaks records exclude discovered secret values. Checkov raw evidence has source blocks and evaluated values removed unless the workflow explicitly sets `includeSensitiveOutput: true`.

`caphe init --project PATH` applies a deliberately small repository baseline: it creates missing Poutine and Dependabot configuration with exclusive file creation and does not replace existing policy. This convenience is not a complete repository-hardening audit.

LLM output is untrusted. The implemented invariant contract rejects unknown fields/types, non-hypothesis confidence, and verification strategies outside a fixed registry. Inference is not part of orchestration and cannot execute commands.

Public model review has an explicit exception to the normal loopback-only audit inference path: `caphe model hypothesize` can send a bounded packet from a request marked public-only to a user-selected private or tailnet IP. It does not send the raw request file, forbids redirects, and rejects malformed or uncited AI output. The caller must keep secrets and nonpublic text out of evidence fields before opting in. Hypotheses are stored separately and cannot change deterministic policy answers. `caphe model collect` makes explicit public Hugging Face requests and records pinned revisions; fetched model cards remain untrusted publisher material.

Important limitations:

- Scanner subprocesses currently have ordinary user privileges. Timeouts and output bounds are not a filesystem, syscall, process, memory, or network sandbox.
- The `network: restricted` policy is recorded but not OS-enforced. Do not rely on it as an egress control.
- Symlinks inside a target are handled by each scanner; Caphe currently resolves only the target root.
- SQLite and artifacts are permission-restricted but not encrypted.
- Normalized SAST properties may include source excerpts. Reports and model prompts require appropriate data handling.
- No active testing or repository build hooks are executed by the built-in workflows.
- A scanner observation confirms what that scanner reported; it does not independently prove exploitability.
- Release binaries embed a checksum-pinned native runtime archive, unpacked into a private cache and checked against embedded bytes before use. Model weights are separately digest-verified. Inference explicitly disables GPU offload, accepts loopback endpoints only, and rejects HTTP redirects. A private listener still exists; inference is not in-process Go code.
- Scan failures remain failed tasks; unavailable optional tools are skipped. Audit coverage must be considered alongside findings. An incomplete scan with zero findings is not a clean bill of health.

Run Caphe in a nonprivileged container or dedicated sandbox when scanning hostile repositories. Do not mount a container engine socket or grant cluster-admin.

## TLS and post-quantum measurement

Use `caphe system tls-probe HOST:PORT --json` to measure the TLS version, negotiated key-exchange group, and leaf certificate signature at a specific endpoint. Add `--require-pq` to fail unless the observed group is a hybrid ML-KEM group. Run a second probe with `--classical-only` to check the classical client path. `--ca-file` adds a trusted private CA, while normal certificate and hostname validation remain enabled. For a load balancer, the result describes the client-to-balancer hop only. Identify the TLS terminator before interpreting it.

The connection inventory for a deployment must be measured per hop:

| Hop | Typical termination | What to verify |
| --- | --- | --- |
| Browser or CLI to workbench ingress/ALB | Ingress or ALB | Certificate chain, hostname, TLS policy, negotiated group for a capable client and a classical client. Browsers may negotiate differently from this Go probe. |
| Ingress/ALB to workbench/API | HTTP by default; Caphe supports opt-in native TLS 1.3 on both listeners | Private network and transport policy; measure this hop separately when native TLS is enabled. Edge TLS alone does not establish backend TLS. |
| API to an allowed Git host | Remote Git HTTPS host | Host certificate and negotiated group on the actual outbound route. |
| Grype database updater to its source | Remote HTTPS host | Host certificate and negotiated group on the actual updater route. |
| API and worker to shared storage | Local volume or EFS | Filesystem access and, for EFS, mount transport encryption and IAM separately from HTTP TLS. Workers do not have an HTTP worker channel. |

Go's TLS client can offer hybrid key exchange by default, but the peer chooses the actual group. The opt-in native API and workbench listeners use TLS 1.3; `--tls-require-pq` restricts them to X25519MLKEM768, so classical-only clients fail. A hybrid exchange protects that TLS hop's key agreement; a conventional RSA/ECDSA certificate remains conventional authentication. The probe does not establish post-quantum authentication, browser behavior, or bundle provenance. Bundle SHA-256 detects changed download bytes but does not authenticate a signer. See [Go TLS](https://pkg.go.dev/crypto/tls) and [AWS ALB TLS policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html) for current implementation and policy details.

An optional signed-bundle design would need a canonical versioned manifest binding the redacted bundle digest, job, tenant, workflow digest, source identity, schema, and signing key ID. The trusted publisher would keep the signing key outside workers, define rotation and revocation, and reject unsigned or invalid signatures when a tenant requires them. Signing would attest provenance under that key, not the correctness of scanner findings. No signing key or signed-bundle mode is configured today.
