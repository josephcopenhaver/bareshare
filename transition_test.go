package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These tests cover the v0.2 transition code in transition.go and are deleted
// with it.

// legacyKeyPEM returns a key file as v0.2 stored it: an ECDSA P-384 key in an
// "EC PRIVATE KEY" PEM block.
func legacyKeyPEM(t *testing.T) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal P-384 key: %v", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: legacyKeyPEMType, Bytes: der})
}

// writeLegacyKey stores a v0.2 key file as the user's default key and returns
// its path and contents.
func writeLegacyKey(t *testing.T) (string, []byte) {
	t.Helper()

	home := setTestHome(t)
	legacy := legacyKeyPEM(t)

	dir := filepath.Join(home, "."+cmdName)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(path, legacy, 0600); err != nil {
		t.Fatal(err)
	}

	return path, legacy
}

func TestLegacyKeyIsRefusedNotReplaced(t *testing.T) {
	path, legacy := writeLegacyKey(t)

	// The default key must be refused as a v0.2 key with a pointer to
	// rotate-key, and the file must be left as it was: peers still hold its
	// fingerprint.
	_, err := loadOrCreateKey()
	if !errors.Is(err, errLegacyKey) {
		t.Fatalf("loadOrCreateKey error = %v, want errLegacyKey", err)
	}
	if !strings.Contains(err.Error(), "rotate-key") {
		t.Errorf("error %q does not tell the user to run rotate-key", err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(legacy) {
		t.Errorf("loadOrCreateKey modified the v0.2 key file")
	}

	// An explicit --key-file is refused too.
	if _, err := loadKeyFromFile(path); !errors.Is(err, errLegacyKey) {
		t.Errorf("loadKeyFromFile error = %v, want errLegacyKey", err)
	}
}

func TestRotateKeyReportsLegacyFingerprint(t *testing.T) {
	_, legacy := writeLegacyKey(t)

	want, ok := legacyKeyFingerprint(legacy)
	if !ok {
		t.Fatalf("legacyKeyFingerprint did not recognise a v0.2 key")
	}
	if len(want) != legacyFingerprintLen {
		t.Errorf("v0.2 fingerprint length = %d, want %d (SHA-256)", len(want), legacyFingerprintLen)
	}

	// rotate-key replaces the v0.2 key, reports the fingerprint v0.2
	// displayed, and does not warn: the old key was understood.
	var (
		oldFP  string
		rotErr error
	)
	stderr := captureStderr(t, func() {
		_, oldFP, rotErr = rotateKey()
	})
	if rotErr != nil {
		t.Fatalf("rotateKey: %v", rotErr)
	}
	if oldFP != want {
		t.Errorf("old fingerprint = %q, want %q", oldFP, want)
	}
	if strings.Contains(stderr, "Warning") {
		t.Errorf("rotating a v0.2 key warned: %q", stderr)
	}

	// The replacement is a current key.
	if _, err := loadOrCreateKey(); err != nil {
		t.Errorf("loadOrCreateKey after rotate: %v", err)
	}
}

func TestLegacyKeyFingerprintIgnoresOtherFiles(t *testing.T) {
	t.Parallel()

	current, err := generateEphemeralKey()
	if err != nil {
		t.Fatalf("generateEphemeralKey: %v", err)
	}
	currentPEM, err := marshalKey(current)
	if err != nil {
		t.Fatalf("marshalKey: %v", err)
	}

	for name, data := range map[string][]byte{
		"current key":      currentPEM,
		"not PEM":          []byte("not a key\n"),
		"corrupt v0.2 key": pem.EncodeToMemory(&pem.Block{Type: legacyKeyPEMType, Bytes: []byte{1, 2, 3}}),
	} {
		if fp, ok := legacyKeyFingerprint(data); ok {
			t.Errorf("%s: legacyKeyFingerprint returned %q, want it to decline", name, fp)
		}
	}
}

func TestLegacyPeerKeyFlag(t *testing.T) {
	t.Parallel()

	err := checkPeerKeyFlag(strings.Repeat("A", legacyFingerprintLen))
	if err == nil || !strings.Contains(err.Error(), "v0.2 or earlier") {
		t.Errorf("error = %v, want one naming v0.2", err)
	}

	if err := checkLegacyPeerKeyFlag(strings.Repeat("A", fingerprintLen)); err != nil {
		t.Errorf("checkLegacyPeerKeyFlag rejects a current fingerprint: %v", err)
	}
}
