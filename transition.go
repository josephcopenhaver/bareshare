package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
)

// Everything that exists only to move users off v0.2 is in this file, in
// transition_test.go, and at the seams marked TRANSITION(v0.2). v0.2 used
// ECDSA P-384 identity keys and SHA-256 fingerprints; none of that is part of
// the current profile.
//
// To drop the transition:
//
//  1. Delete transition.go and transition_test.go.
//  2. In crypto.go and profile.go, delete each seam: the TRANSITION(v0.2)
//     comment and the if statement that follows it.
//  3. In README.md, delete each passage between a TRANSITION(v0.2) begin
//     marker and its end marker, markers included.
//  4. Confirm `grep -rn TRANSITION .` finds nothing, then build and test.
//
// Nothing else refers to v0.2. After the drop, a v0.2 key file is reported
// like any other unusable key file, and a v0.2 fingerprint like any other
// --peer-key of the wrong length.

const (
	// legacyKeyPEMType is the PEM block type of the identity keys v0.2
	// stored.
	legacyKeyPEMType = "EC PRIVATE KEY"

	// legacyFingerprintLen is the length of a v0.2 fingerprint: a SHA-256
	// digest in unpadded base64url.
	legacyFingerprintLen = 43
)

// errLegacyKey reports a key file left behind by v0.2.
var errLegacyKey = errors.New("it holds an ECDSA P-384 key from " + cmdName + " v0.2 or earlier, which is no longer accepted")

// checkLegacyKey returns errLegacyKey if block is a v0.2 identity key.
func checkLegacyKey(block *pem.Block) error {
	if block.Type == legacyKeyPEMType {
		return errLegacyKey
	}
	return nil
}

// legacyKeyFingerprint returns the fingerprint v0.2 displayed for the key
// file data, so rotate-key can show its owner which key is being replaced.
// It reports false if data is not a v0.2 key.
func legacyKeyFingerprint(data []byte) (string, bool) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != legacyKeyPEMType {
		return "", false
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return "", false
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", false
	}
	hash := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(hash[:]), true
}

// checkLegacyPeerKeyFlag rejects a --peer-key that has the length of a v0.2
// fingerprint, with a message that says the peer needs to upgrade.
func checkLegacyPeerKeyFlag(fp string) error {
	if len(fp) == legacyFingerprintLen {
		return fmt.Errorf("--peer-key is %d characters, which is a fingerprint from %s v0.2 or earlier; your peer must upgrade and send their new %d-character fingerprint", legacyFingerprintLen, cmdName, fingerprintLen)
	}
	return nil
}
