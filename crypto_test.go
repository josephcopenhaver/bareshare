package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// setTestHome points the user's home directory at a fresh temp directory, so
// key files land there instead of in the real ~/.bareshare.
func setTestHome(t *testing.T) string {
	t.Helper()

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // os.UserHomeDir on Windows

	return home
}

// selfSignedDER returns a self-signed certificate for the given key pair, in
// the shape makeTLSCert produces.
func selfSignedDER(t *testing.T, pub, priv any) []byte {
	t.Helper()

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	return der
}

func TestGeneratedKeyIsProfileParameterSet(t *testing.T) {
	t.Parallel()

	key, err := generateEphemeralKey()
	if err != nil {
		t.Fatalf("generateEphemeralKey: %v", err)
	}
	if got, want := key.PublicKey().Parameters(), mldsa.MLDSA87(); got != want {
		t.Errorf("key parameters = %s, want %s", got, want)
	}
}

func TestFingerprintIsSHA384Base64URL(t *testing.T) {
	t.Parallel()

	key, err := generateEphemeralKey()
	if err != nil {
		t.Fatalf("generateEphemeralKey: %v", err)
	}

	fp := fingerprint(key.PublicKey())
	if len(fp) != fingerprintLen {
		t.Errorf("fingerprint length = %d, want %d", len(fp), fingerprintLen)
	}

	raw, err := base64.RawURLEncoding.DecodeString(fp)
	if err != nil {
		t.Fatalf("fingerprint is not unpadded base64url: %v", err)
	}
	if len(raw) != 48 {
		t.Errorf("fingerprint decodes to %d bytes, want 48 (SHA-384)", len(raw))
	}

	if again := fingerprint(key.PublicKey()); again != fp {
		t.Errorf("fingerprint is not stable: %q then %q", fp, again)
	}
	if err := checkPeerKeyFlag(fp); err != nil {
		t.Errorf("checkPeerKeyFlag rejects a real fingerprint: %v", err)
	}
}

func TestCheckPeerKeyFlag(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		fp      string
		wantErr string // substring; empty means no error
	}{
		{"current", strings.Repeat("A", fingerprintLen), ""},
		{"short", "abc", "64-character"},
		{"long", strings.Repeat("A", fingerprintLen+1), "64-character"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := checkPeerKeyFlag(tt.fp)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tt.wantErr != "" && err == nil:
				t.Errorf("no error, want one containing %q", tt.wantErr)
			case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
				t.Errorf("error = %q, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestKeyFileRoundTrip(t *testing.T) {
	home := setTestHome(t)

	created, err := loadOrCreateKey()
	if err != nil {
		t.Fatalf("loadOrCreateKey (create): %v", err)
	}

	path := filepath.Join(home, "."+cmdName, "key.pem")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read stored key: %v", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("stored key is not PEM")
	}
	if block.Type != keyPEMType {
		t.Errorf("stored key PEM type = %q, want %q (PKCS #8)", block.Type, keyPEMType)
	}

	loaded, err := loadOrCreateKey()
	if err != nil {
		t.Fatalf("loadOrCreateKey (load): %v", err)
	}
	if !loaded.Equal(created) {
		t.Errorf("loadOrCreateKey returned a different key the second time")
	}

	fromFile, err := loadKeyFromFile(path)
	if err != nil {
		t.Fatalf("loadKeyFromFile: %v", err)
	}
	if !fromFile.Equal(created) {
		t.Errorf("loadKeyFromFile returned a different key")
	}
}

func TestRotateKeyReplacesKeyAndReportsOldFingerprint(t *testing.T) {
	setTestHome(t)

	old, err := loadOrCreateKey()
	if err != nil {
		t.Fatalf("loadOrCreateKey: %v", err)
	}

	rotated, oldFP, err := rotateKey()
	if err != nil {
		t.Fatalf("rotateKey: %v", err)
	}
	if want := fingerprint(old.PublicKey()); oldFP != want {
		t.Errorf("old fingerprint = %q, want %q", oldFP, want)
	}
	if rotated.Equal(old) {
		t.Errorf("rotateKey returned the old key")
	}

	loaded, err := loadOrCreateKey()
	if err != nil {
		t.Fatalf("loadOrCreateKey after rotate: %v", err)
	}
	if !loaded.Equal(rotated) {
		t.Errorf("stored key is not the rotated key")
	}
}

// TestUnusableKeyFileIsNeverReplaced covers key files that exist but cannot
// be used. loadOrCreateKey must report them and leave them alone: creating a
// key in their place would silently discard an identity peers may hold.
func TestUnusableKeyFileIsNeverReplaced(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	rsaDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal RSA key: %v", err)
	}

	tests := []struct {
		name     string
		content  []byte
		mode     os.FileMode
		unixOnly bool
	}{
		{"not PEM", []byte("not a key\n"), 0600, false},
		{"empty", nil, 0600, false},
		{"wrong PEM type", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}), 0600, false},
		{"corrupt PKCS #8", pem.EncodeToMemory(&pem.Block{Type: keyPEMType, Bytes: []byte{1, 2, 3}}), 0600, false},
		{"RSA key", pem.EncodeToMemory(&pem.Block{Type: keyPEMType, Bytes: rsaDER}), 0600, false},
		{"unreadable but writable", []byte("an existing key\n"), 0200, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.unixOnly && (runtime.GOOS == "windows" || os.Geteuid() == 0) {
				t.Skip("needs Unix permission bits and a non-root user")
			}

			home := setTestHome(t)
			dir := filepath.Join(home, "."+cmdName)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "key.pem")
			if err := os.WriteFile(path, tt.content, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tt.mode); err != nil {
				t.Fatal(err)
			}

			if _, err := loadOrCreateKey(); err == nil {
				t.Errorf("loadOrCreateKey succeeded with an unusable key file")
			} else {
				if !strings.Contains(err.Error(), path) {
					t.Errorf("error %q does not name the key file", err)
				}
				// A file that was read but is not a usable key has one way
				// out, and the error must name it.
				if !tt.unixOnly && !strings.Contains(err.Error(), "rotate-key") {
					t.Errorf("error %q does not tell the user to run rotate-key", err)
				}
			}

			// An explicit --key-file gets the same refusal, with what the
			// file must hold instead.
			if !tt.unixOnly {
				if _, err := loadKeyFromFile(path); err == nil {
					t.Errorf("loadKeyFromFile succeeded with an unusable key file")
				} else if !strings.Contains(err.Error(), "PKCS #8") {
					t.Errorf("error %q does not say what the key file must hold", err)
				}
			}

			if err := os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(tt.content) {
				t.Errorf("loadOrCreateKey modified the unusable key file")
			}
		})
	}
}

// captureStderr runs f and returns what it wrote to os.Stderr. Tests using it
// must not run in parallel.
func captureStderr(t *testing.T, f func()) string {
	t.Helper()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = orig }()

	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()

	f()

	os.Stderr = orig
	w.Close()
	out := <-done
	r.Close()

	return out
}

// TestRotateKeyWarnsWhenDiscardingUnreadableKey checks that rotate-key still
// replaces a file it cannot read as a key, and says so.
func TestRotateKeyWarnsWhenDiscardingUnreadableKey(t *testing.T) {
	home := setTestHome(t)
	dir := filepath.Join(home, "."+cmdName)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(path, []byte("not a key\n"), 0600); err != nil {
		t.Fatal(err)
	}

	var (
		rotated *mldsa.PrivateKey
		oldFP   string
		rotErr  error
	)
	stderr := captureStderr(t, func() {
		rotated, oldFP, rotErr = rotateKey()
	})
	if rotErr != nil {
		t.Fatalf("rotateKey: %v", rotErr)
	}
	if oldFP != "" {
		t.Errorf("old fingerprint = %q, want none for an unreadable key", oldFP)
	}
	for _, want := range []string{"Warning", path, "invalid PEM"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr %q does not contain %q", stderr, want)
		}
	}

	loaded, err := loadOrCreateKey()
	if err != nil {
		t.Fatalf("loadOrCreateKey after rotate: %v", err)
	}
	if !loaded.Equal(rotated) {
		t.Errorf("stored key is not the rotated key")
	}
}

// TestRotateKeyIsQuietForUsableKeys checks the warning does not appear when
// the old key could be read.
func TestRotateKeyIsQuietForUsableKeys(t *testing.T) {
	setTestHome(t)

	if _, err := loadOrCreateKey(); err != nil {
		t.Fatalf("loadOrCreateKey: %v", err)
	}
	if stderr := captureStderr(t, func() { rotateKey() }); strings.Contains(stderr, "Warning") {
		t.Errorf("rotating a usable key warned: %q", stderr)
	}
}

func TestParseKeyRejectsOtherParameterSets(t *testing.T) {
	t.Parallel()

	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65()} {
		t.Run(params.String(), func(t *testing.T) {
			t.Parallel()

			weak, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatalf("generate %s key: %v", params, err)
			}
			data, err := marshalKey(weak)
			if err != nil {
				t.Fatalf("marshal %s key: %v", params, err)
			}
			if _, err := parseKey(data); err == nil {
				t.Errorf("parseKey accepted a %s key", params)
			}
		})
	}
}

func TestVerifyPeerFingerprint(t *testing.T) {
	t.Parallel()

	key, err := generateEphemeralKey()
	if err != nil {
		t.Fatalf("generateEphemeralKey: %v", err)
	}
	cert, err := makeTLSCert(key)
	if err != nil {
		t.Fatalf("makeTLSCert: %v", err)
	}
	fp := fingerprint(key.PublicKey())

	t.Run("accepts the pinned key", func(t *testing.T) {
		t.Parallel()

		if err := verifyPeerFingerprint(cert.Certificate, fp); err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("rejects no certificate", func(t *testing.T) {
		t.Parallel()

		if err := verifyPeerFingerprint(nil, fp); err == nil {
			t.Errorf("accepted a peer with no certificate")
		}
	})

	t.Run("rejects another key", func(t *testing.T) {
		t.Parallel()

		other, err := generateEphemeralKey()
		if err != nil {
			t.Fatalf("generateEphemeralKey: %v", err)
		}
		err = verifyPeerFingerprint(cert.Certificate, fingerprint(other.PublicKey()))
		if err == nil || !strings.Contains(err.Error(), "MISMATCH") {
			t.Errorf("error = %v, want a fingerprint mismatch", err)
		}
	})

	t.Run("rejects an ECDSA P-384 peer", func(t *testing.T) {
		t.Parallel()

		ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("generate P-384 key: %v", err)
		}
		der := selfSignedDER(t, &ec.PublicKey, ec)
		err = verifyPeerFingerprint([][]byte{der}, fp)
		if err == nil || !strings.Contains(err.Error(), "ML-DSA-87") {
			t.Errorf("error = %v, want a rejection naming ML-DSA-87", err)
		}
	})

	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65()} {
		t.Run("rejects an "+params.String()+" peer", func(t *testing.T) {
			t.Parallel()

			weak, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatalf("generate %s key: %v", params, err)
			}
			der := selfSignedDER(t, weak.PublicKey(), weak)
			if err := verifyPeerFingerprint([][]byte{der}, fingerprint(weak.PublicKey())); err == nil {
				t.Errorf("accepted a %s peer", params)
			}
		})
	}

	t.Run("rejects a certificate signed by a different key", func(t *testing.T) {
		t.Parallel()

		// The pinned ML-DSA-87 public key, in a certificate signed by an
		// ECDSA key: the right identity key, the wrong certificate signature.
		ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("generate P-384 key: %v", err)
		}
		der := selfSignedDER(t, key.PublicKey(), ec)
		if err := verifyPeerFingerprint([][]byte{der}, fp); err == nil {
			t.Errorf("accepted a certificate not signed with ML-DSA-87")
		}
	})
}
