# Signed cluster bundles: proposed v1 contract

This is a design for an optional cluster provenance feature. Caphe does not
currently sign bundles or verify a signer. The existing `sha256:` bundle digest
detects changed bytes under Caphe's canonical JSON rule but does not identify
who produced them. A signature would attest that a configured Caphe publisher
approved a particular redacted bundle for one tenant job. It would not prove
that a scanner finding is true or make an AI hypothesis authoritative.

## Scope and trust boundary

Only a trusted control-plane publisher may sign. The worker runs untrusted
scanners and must never receive the private key. The publisher must first read
the completed job record, authenticate the tenant scope from that record,
validate the worker bundle with the existing strict bundle reader, check its
digest, and compare its workflow digest and source identity with the accepted
submission. It then signs the **redacted** bundle digest, after the worker's
redaction and `audit.RecomputeDigest`. A signing failure cannot be reported as a
valid signature or silently converted to unsigned output for a tenant that
requires signing.

The client trusts a public key installed through an operator-controlled channel
separate from the bundle endpoint. A key served alongside an otherwise
unauthenticated bundle would not establish provenance. Bearer authentication,
tenant-scoped bundle access, TLS, and the existing digest check remain in place.

## Exact v1 signed bytes

The detached envelope has a schema identifier
`caphe.dev/cluster/bundle-signature/v1`, an algorithm identifier
`ML-DSA-65`, the fields below, and a raw signature encoded as unpadded base64url
for transport. The envelope's JSON layout is not signed. The signature covers
the following byte string with pure ML-DSA-65 (no application prehash and an
empty ML-DSA context). The domain prefix below provides the application
separation. There is no newline, BOM, or terminating byte after the last field:

```text
ASCII("caphe.dev/cluster/bundle-signature/v1") || 0x00 ||
field("ML-DSA-65") ||
field(bundle_schema_version) ||
field(redacted_bundle_digest) ||
field(job_id) ||
field(tenant_id) ||
field(workflow_digest) ||
field(source_type) ||
field(source_identity) ||
field(signing_key_id)

field(s) = uint32_be(len(UTF8(s))) || UTF8(s)
```

The order is fixed. `len` counts bytes. All fields are nonempty and bounded
before allocation; a v1 parser rejects unknown or duplicate envelope fields,
invalid UTF-8, strings with control characters, and any field longer than its
specified bound. The implementation must publish those bounds with the wire
schema. IDs and digests use their existing validated ASCII forms. No Unicode
normalization or case folding is applied to source identity: the publisher
copies the exact canonical value in the accepted job record, and verification
compares the exact bytes. A later change to the field list, encoding, hash, or
signature algorithm requires a new envelope version and domain prefix.

`redacted_bundle_digest` is the existing `bundle.digest` value, recomputed by
the publisher from the redacted bundle with the digest field blank. The
publisher rejects a mismatch before signing. `bundle_schema_version` is the
bundle's actual schema version, not an assumed current value. `job_id` and
`tenant_id` come from the durable authenticated job record. `workflow_digest`
must equal both the accepted submission and bundle value. `source_type` is
`zip` or `git`. For ZIP jobs, `source_identity` is the lowercase `sha256:` digest
of the accepted ZIP bytes; for Git jobs it is the validated HTTPS repository
URL followed by `@` and the lowercase full resolved commit ID. A local
directory submission uses the resulting uploaded ZIP identity. These values
must be stored with the job at acceptance; a display name or mutable Git HEAD
is insufficient. `signing_key_id` identifies one configured trusted public
key and is covered by the signature.

The detached envelope is separate from `caphe-audit.json` and its digest.
Existing bundle readers therefore continue to read the same JSON, SARIF,
Markdown, and HTML artifacts. New readers may accept an unsigned legacy bundle
only when their configured policy permits it. Verification reports one of
`unsigned`, `valid`, or `invalid`; `invalid` includes malformed envelopes,
unknown or revoked keys, field mismatches, and signature failure. A tenant
requiring signatures treats `unsigned` and `invalid` as download failures, not
as incomplete scanner coverage.

## Key custody and lifecycle

Create each key in an approved control-plane signer or a KMS/HSM that supports
the selected algorithm and exposes a signing API. If no suitable managed
service is available, use an encrypted private-key store readable only by the
publisher process, with a separate unlock secret and restrictive filesystem
permissions. Do not put keys in the repository, worker image, job snapshot,
bundle, logs, environment dump, or CI artifact. Back up the encrypted key and
its recovery material separately; test restore before enabling a required
signature policy. Record a unique, nonsecret key ID and public-key fingerprint.

For rotation, provision the new public key to clients first, configure the
publisher to use the new private key, and retain the old public key for the
chosen verification window. Record the signing key ID with each envelope.
Revoke a compromised key in the verifier's operator-controlled trust store;
revocation overrides the existence of an old signature. Clients with stale
trust policy must not silently download an updated key from the same service.
Retired keys may remain trusted for historical verification only if the
operator's policy explicitly allows it. Define expiry, retention, and key
destruction together so old bundles do not unexpectedly become unverifiable.

Keep signing optional until a pilot proves key delivery, recovery, and
rotation. If a tenant requires signatures and the signer is unavailable, hold
the bundle from trusted publication and return a clear job error. An optional
tenant may receive an explicitly `unsigned` bundle only under its configured
policy. Rollback to unsigned publication must be an operator policy change,
never an automatic response to signing failure.

## Implementation and verification gate

Choose the ML-DSA implementation only after reviewing Go standard-library
support and any external library's version pin, platform behavior, license,
dependency graph, context binding, and test vectors. Do not import a floating
version. Keep the detached envelope parser strict and limit its size. The
publisher must revalidate worker output before signing; a verifier must check
the trusted key, exact signed bytes, signature, bundle digest, job and tenant
scope, workflow, and source identity before displaying `valid`.

Required tests include cross-process golden signed-byte and signature vectors;
changed bundle bytes; altered job, tenant, workflow, source, schema, algorithm,
or key ID; unknown, revoked, and wrong public keys; duplicate or trailing
envelope data; missing signature; and unsigned legacy bundles under both
optional and required policies. Inject signer and storage failures before and
after publication. Confirm that no private key enters worker inputs, logs,
reports, or stored artifacts. Run a pilot with an operator-controlled key and
verify rotation and recovery before enabling required signing for a tenant.
