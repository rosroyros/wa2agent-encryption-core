// Package sealtest holds a synthetic key pair for message content sealed by
// patches/wacli-sealing.patch, and the matching open function. Tests and the
// public demo import it. The key protects nothing real.
package sealtest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// EnvName is the variable the patched writer and connector read.
const EnvName = "WA2AGENT_SEAL_PUBKEY"

// PublicKey is the synthetic test public key (base64url, raw X25519).
const PublicKey = "EFnep3IJ8ceYI91eUmEkKlxzEGBArvKBo8KJnVLWA1k"

// PrivateKey is public synthetic test/demo material. It protects nothing real.
const PrivateKey = "WNISV2jl30CRY0wXQclLKO9WK2FiDNJE4k-usTWFf3g"

// Env is the environment entry that gives a child process the test key.
func Env() string { return EnvName + "=" + PublicKey }

// CommandEnv is the current environment with the test key set, for writer
// and connector child processes.
func CommandEnv() []string { return append(WithoutKey(os.Environ()), Env()) }

// WithoutKey returns env without any key entry, for fail-closed checks.
func WithoutKey(env []string) []string {
	var out []string
	for _, kv := range env {
		if !strings.HasPrefix(kv, EnvName+"=") {
			out = append(out, kv)
		}
	}
	return out
}

// Setenv gives processes started by the test (for example the connector
// manager's child) the test key.
func Setenv(t testing.TB) { t.Helper(); t.Setenv(EnvName, PublicKey) }

// Open decrypts one sealed value with the test private key. The message ID is
// the associated data, so a value moved to another message fails.
func Open(msgID, value string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(PrivateKey)
	if err != nil {
		return "", err
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	data, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return "", err
	}
	if len(data) < 32+12+16 {
		return "", errors.New("sealed value too short")
	}
	eph, err := ecdh.X25519().NewPublicKey(data[:32])
	if err != nil {
		return "", err
	}
	shared, err := priv.ECDH(eph)
	if err != nil {
		return "", err
	}
	key, err := hkdf.Key(sha256.New, shared, data[:32], "wa2agent-e2e-v0", 32)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, data[32:44], data[44:], []byte(msgID))
	return string(plain), err
}

// MustOpen opens a sealed value or fails the test. An empty value stays
// empty, as the writer stores it.
func MustOpen(t testing.TB, msgID, value string) string {
	t.Helper()
	if value == "" {
		return ""
	}
	plain, err := Open(msgID, value)
	if err != nil {
		t.Fatalf("sealed value for message %q does not open: %v", msgID, err)
	}
	return plain
}

// Sealed record fields. Only location export rows carry a sealed "name"
// or "address"; a message read aliases them as location_name and location_address.
var messageFields = []string{"text", "media_caption", "filename", "reaction_emoji", "buttons", "media_text",
	"latitude", "longitude", "location_name", "location_address"}
var locationFields = []string{"name", "address"}

// OpenFields returns a deep copy of decoded JSON or reader records in which
// every sealed field of a record with a msg_id is opened. A sealed field that
// does not open (for example plaintext) fails the test.
func OpenFields(t testing.TB, v any) any {
	t.Helper()
	switch x := v.(type) {
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = OpenFields(t, x[i])
		}
		return out
	case []map[string]any:
		out := make([]map[string]any, len(x))
		for i := range x {
			out[i] = OpenFields(t, x[i]).(map[string]any)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = OpenFields(t, e)
		}
		id, ok := x["msg_id"].(string)
		if !ok {
			return out
		}
		for _, f := range messageFields {
			if sealed, ok := x[f].(string); ok && sealed != "" {
				out[f] = MustOpen(t, id, sealed)
			}
		}
		if _, loc := x["latitude"]; loc {
			for _, f := range locationFields {
				if sealed, ok := x[f].(string); ok && sealed != "" {
					out[f] = MustOpen(t, id, sealed)
				}
			}
		}
		return out
	default:
		return v
	}
}

// OpenJSON decodes raw JSON, opens every sealed field (see OpenFields) and
// returns the result as JSON text without HTML escaping, for content checks.
func OpenJSON(t testing.TB, raw []byte) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("sealed JSON: %v", err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(OpenFields(t, v)); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}
