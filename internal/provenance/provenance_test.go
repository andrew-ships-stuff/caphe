package provenance

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func fixtureClaims() Claims {
	return Claims{
		BundleSchemaVersion: "caphe.dev/audit/bundle/v1alpha1",
		BundleDigest:        "sha256:" + strings.Repeat("a", 64),
		JobID:               "job-123",
		TenantID:            "team-a",
		WorkflowDigest:      "sha256:" + strings.Repeat("b", 64),
		SourceType:          "zip",
		SourceIdentity:      "sha256:" + strings.Repeat("c", 64),
	}
}

func fixtureKey(t *testing.T, fill byte) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), []byte(strings.Repeat(string(fill), mldsa.PrivateKeySize)))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSignedBytesGoldenAndDomain(t *testing.T) {
	message, err := SignedBytes(fixtureClaims(), "key-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(message), SchemaVersion+"\x00") {
		t.Fatalf("missing domain prefix: %x", message[:40])
	}
	hash := sha256.Sum256(message)
	const want = "07ceb313e1410fd22bbb3f89fcaaed3c05ae8c9a887b3f2ae87544570b3f2782"
	if got := hex.EncodeToString(hash[:]); got != want {
		t.Fatalf("signed bytes SHA-256 = %s, want %s", got, want)
	}
	changed := fixtureClaims()
	changed.TenantID = "team-b"
	other, err := SignedBytes(changed, "key-1")
	if err != nil || string(other) == string(message) {
		t.Fatalf("tenant was not bound: %v", err)
	}
}

func TestSignVerifyTrustAndTamper(t *testing.T) {
	key := fixtureKey(t, 'a')
	claims := fixtureClaims()
	envelope, err := Sign(claims, "key-1", key)
	if err != nil {
		t.Fatal(err)
	}
	trusted := map[string]TrustedKey{"key-1": {PublicKey: key.PublicKey()}}
	if status, err := Verify(&envelope, claims, trusted, true); status != Valid || err != nil {
		t.Fatalf("valid signature rejected: %s %v", status, err)
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeEnvelope(data)
	if err != nil {
		t.Fatal(err)
	}
	if status, err := Verify(decoded, claims, trusted, true); status != Valid || err != nil {
		t.Fatalf("decoded signature rejected: %s %v", status, err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Envelope)
	}{
		{"bundle digest", func(e *Envelope) { e.BundleDigest = "sha256:" + strings.Repeat("d", 64) }},
		{"job", func(e *Envelope) { e.JobID = "job-456" }},
		{"tenant", func(e *Envelope) { e.TenantID = "team-b" }},
		{"workflow", func(e *Envelope) { e.WorkflowDigest = "sha256:" + strings.Repeat("d", 64) }},
		{"source", func(e *Envelope) { e.SourceIdentity = "sha256:" + strings.Repeat("d", 64) }},
		{"schema", func(e *Envelope) { e.BundleSchemaVersion = "caphe.dev/audit/bundle/v2" }},
		{"algorithm", func(e *Envelope) { e.Algorithm = "ML-DSA-44" }},
		{"key ID", func(e *Envelope) { e.KeyID = "key-2" }},
		{"signature", func(e *Envelope) {
			e.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, mldsa.MLDSA65().SignatureSize()))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := envelope
			tc.mutate(&changed)
			if status, err := Verify(&changed, claims, trusted, true); status != Invalid || err == nil {
				t.Fatalf("tamper accepted: %s %v", status, err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		keys map[string]TrustedKey
	}{
		{"unknown", nil},
		{"revoked", map[string]TrustedKey{"key-1": {PublicKey: key.PublicKey(), Revoked: true}}},
		{"wrong key", map[string]TrustedKey{"key-1": {PublicKey: fixtureKey(t, 'b').PublicKey()}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if status, err := Verify(&envelope, claims, tc.keys, true); status != Invalid || err == nil {
				t.Fatalf("untrusted key accepted: %s %v", status, err)
			}
		})
	}
	if status, err := Verify(nil, claims, trusted, false); status != Unsigned || err != nil {
		t.Fatalf("optional legacy bundle: %s %v", status, err)
	}
	if status, err := Verify(nil, claims, trusted, true); status != Unsigned || err == nil {
		t.Fatalf("required legacy bundle: %s %v", status, err)
	}
}

func TestDecodeEnvelopeStrict(t *testing.T) {
	key := fixtureKey(t, 'c')
	envelope, err := Sign(fixtureClaims(), "key-1", key)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, data string
	}{
		{"unknown", strings.Replace(string(data), `"keyId":`, `"extra":"x","keyId":`, 1)},
		{"duplicate", strings.Replace(string(data), `"keyId":`, `"keyId":"duplicate","keyId":`, 1)},
		{"trailing", string(data) + ` {}`},
		{"missing", strings.Replace(string(data), `,"keyId":"key-1"`, "", 1)},
		{"wrong type", strings.Replace(string(data), `"keyId":"key-1"`, `"keyId":7`, 1)},
		{"oversized", strings.Repeat(" ", maxEnvelope+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeEnvelope([]byte(tc.data)); err == nil {
				t.Fatal("invalid envelope accepted")
			}
		})
	}
}

func TestClaimValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Claims)
	}{
		{"empty", func(c *Claims) { c.JobID = "" }},
		{"control", func(c *Claims) { c.TenantID = "team\n" }},
		{"invalid digest", func(c *Claims) { c.WorkflowDigest = "sha256:ABC" }},
		{"invalid source", func(c *Claims) { c.SourceIdentity = "../relative" }},
		{"invalid git ref", func(c *Claims) { c.SourceType = "git"; c.SourceIdentity = "https://example.com/repo@main" }},
		{"invalid git URL", func(c *Claims) {
			c.SourceType = "git"
			c.SourceIdentity = "https://user@example.com/repo@" + strings.Repeat("a", 40)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := fixtureClaims()
			tc.mutate(&claims)
			if _, err := SignedBytes(claims, "key-1"); err == nil {
				t.Fatal("invalid claim accepted")
			}
		})
	}
}
