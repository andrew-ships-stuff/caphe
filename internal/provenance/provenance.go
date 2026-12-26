// Package provenance defines detached ML-DSA-65 signatures for cluster bundles.
// It does not publish bundles or manage signing keys.
package provenance

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	SchemaVersion = "caphe.dev/cluster/bundle-signature/v1"
	Algorithm     = "ML-DSA-65"
	maxEnvelope   = 16 << 10
)

type Claims struct {
	BundleSchemaVersion string `json:"bundleSchemaVersion"`
	BundleDigest        string `json:"bundleDigest"`
	JobID               string `json:"jobId"`
	TenantID            string `json:"tenantId"`
	WorkflowDigest      string `json:"workflowDigest"`
	SourceType          string `json:"sourceType"`
	SourceIdentity      string `json:"sourceIdentity"`
}

type Envelope struct {
	SchemaVersion string `json:"schemaVersion"`
	Algorithm     string `json:"algorithm"`
	Claims
	KeyID     string `json:"keyId"`
	Signature string `json:"signature"`
}

type TrustedKey struct {
	PublicKey *mldsa.PublicKey
	Revoked   bool
}

type Status string

const (
	Unsigned Status = "unsigned"
	Valid    Status = "valid"
	Invalid  Status = "invalid"
)

var (
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	idPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`)
)

func validateText(name, value string, limit int) error {
	if value == "" || len(value) > limit || !utf8.ValidString(value) {
		return fmt.Errorf("invalid %s", name)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid %s", name)
		}
	}
	return nil
}

func validateClaims(c Claims) error {
	for _, field := range []struct {
		name, value string
		limit       int
	}{
		{"bundle schema version", c.BundleSchemaVersion, 128},
		{"bundle digest", c.BundleDigest, 71},
		{"job ID", c.JobID, 128},
		{"tenant ID", c.TenantID, 128},
		{"workflow digest", c.WorkflowDigest, 71},
		{"source type", c.SourceType, 8},
		{"source identity", c.SourceIdentity, 2048},
	} {
		if err := validateText(field.name, field.value, field.limit); err != nil {
			return err
		}
	}
	if !digestPattern.MatchString(c.BundleDigest) || !digestPattern.MatchString(c.WorkflowDigest) {
		return errors.New("invalid bundle or workflow digest")
	}
	if !idPattern.MatchString(c.JobID) || !idPattern.MatchString(c.TenantID) {
		return errors.New("invalid job or tenant ID")
	}
	if c.SourceType == "zip" {
		if !digestPattern.MatchString(c.SourceIdentity) {
			return errors.New("invalid ZIP source identity")
		}
	} else if c.SourceType == "git" {
		at := strings.LastIndexByte(c.SourceIdentity, '@')
		if at < 0 || !commitPattern.MatchString(c.SourceIdentity[at+1:]) {
			return errors.New("invalid Git source identity")
		}
		u, err := url.Parse(c.SourceIdentity[:at])
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("invalid Git source identity")
		}
	} else {
		return errors.New("invalid source type")
	}
	return nil
}

func validateKeyID(id string) error {
	if err := validateText("key ID", id, 128); err != nil {
		return err
	}
	if !idPattern.MatchString(id) {
		return errors.New("invalid key ID")
	}
	return nil
}

// SignedBytes returns the exact v1 message defined in docs/signed-bundles.md.
func SignedBytes(claims Claims, keyID string) ([]byte, error) {
	if err := validateClaims(claims); err != nil {
		return nil, err
	}
	if err := validateKeyID(keyID); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString(SchemaVersion)
	b.WriteByte(0)
	for _, value := range []string{Algorithm, claims.BundleSchemaVersion, claims.BundleDigest, claims.JobID, claims.TenantID, claims.WorkflowDigest, claims.SourceType, claims.SourceIdentity, keyID} {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(value)))
		b.Write(size[:])
		b.WriteString(value)
	}
	return b.Bytes(), nil
}

// Sign produces an envelope. The caller must independently validate the
// redacted bundle and the accepted job record before supplying claims.
func Sign(claims Claims, keyID string, key *mldsa.PrivateKey) (Envelope, error) {
	if key == nil || key.PublicKey().Parameters() != mldsa.MLDSA65() {
		return Envelope{}, errors.New("ML-DSA-65 private key required")
	}
	message, err := SignedBytes(claims, keyID)
	if err != nil {
		return Envelope{}, err
	}
	signature, err := key.Sign(nil, message, &mldsa.Options{})
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{SchemaVersion: SchemaVersion, Algorithm: Algorithm, Claims: claims, KeyID: keyID, Signature: base64.RawURLEncoding.EncodeToString(signature)}, nil
}

// Verify compares every signed claim with the independently established
// expectation and checks a locally trusted, non-revoked public key.
func Verify(envelope *Envelope, expected Claims, keys map[string]TrustedKey, required bool) (Status, error) {
	if envelope == nil {
		if required {
			return Unsigned, errors.New("bundle signature required")
		}
		return Unsigned, nil
	}
	if envelope.SchemaVersion != SchemaVersion || envelope.Algorithm != Algorithm {
		return Invalid, errors.New("unsupported signature envelope")
	}
	if err := validateClaims(expected); err != nil {
		return Invalid, err
	}
	if envelope.Claims != expected {
		return Invalid, errors.New("signed claims do not match expected bundle and job")
	}
	message, err := SignedBytes(envelope.Claims, envelope.KeyID)
	if err != nil {
		return Invalid, err
	}
	trusted, ok := keys[envelope.KeyID]
	if !ok || trusted.PublicKey == nil || trusted.Revoked || trusted.PublicKey.Parameters() != mldsa.MLDSA65() {
		return Invalid, errors.New("unknown or revoked signing key")
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(envelope.Signature)
	if err != nil || len(signature) != mldsa.MLDSA65().SignatureSize() {
		return Invalid, errors.New("invalid signature encoding")
	}
	if err := mldsa.Verify(trusted.PublicKey, message, signature, &mldsa.Options{}); err != nil {
		return Invalid, errors.New("invalid bundle signature")
	}
	return Valid, nil
}

// DecodeEnvelope reads a bounded, strict, flat JSON envelope. Nil input is an
// unsigned bundle; an empty or malformed envelope is invalid.
func DecodeEnvelope(data []byte) (*Envelope, error) {
	if len(data) == 0 || len(data) > maxEnvelope {
		return nil, errors.New("invalid signature envelope size")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return nil, errors.New("signature envelope must be an object")
	}
	values := map[string]string{}
	for dec.More() {
		nameToken, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, ok := nameToken.(string)
		if !ok {
			return nil, errors.New("invalid envelope key")
		}
		if _, exists := values[name]; exists {
			return nil, errors.New("duplicate envelope field")
		}
		if !allowedFields[name] {
			return nil, errors.New("unknown envelope field")
		}
		var value string
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		values[name] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing envelope content")
	}
	if len(values) != len(allowedFields) {
		return nil, errors.New("missing envelope field")
	}
	e := &Envelope{SchemaVersion: values["schemaVersion"], Algorithm: values["algorithm"], Claims: Claims{
		BundleSchemaVersion: values["bundleSchemaVersion"], BundleDigest: values["bundleDigest"], JobID: values["jobId"], TenantID: values["tenantId"], WorkflowDigest: values["workflowDigest"], SourceType: values["sourceType"], SourceIdentity: values["sourceIdentity"],
	}, KeyID: values["keyId"], Signature: values["signature"]}
	if e.SchemaVersion != SchemaVersion || e.Algorithm != Algorithm {
		return nil, errors.New("unsupported signature envelope")
	}
	if _, err := SignedBytes(e.Claims, e.KeyID); err != nil {
		return nil, err
	}
	if len(e.Signature) > 5000 || e.Signature == "" {
		return nil, errors.New("invalid signature field")
	}
	return e, nil
}

var allowedFields = map[string]bool{
	"schemaVersion": true, "algorithm": true, "bundleSchemaVersion": true,
	"bundleDigest": true, "jobId": true, "tenantId": true,
	"workflowDigest": true, "sourceType": true, "sourceIdentity": true,
	"keyId": true, "signature": true,
}
