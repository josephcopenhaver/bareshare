package main

import (
	"crypto/tls"
	"errors"
	"unsafe"
)

// This file pins TLS 1.3 to a single cipher suite.
//
// crypto/tls does not let callers choose TLS 1.3 cipher suites, and it
// prefers AES-128-GCM. The profile requires AES-256-GCM with SHA-384, so this
// file reaches into crypto/tls with go:linkname and removes every other
// suite. The three symbols below are the ones crypto/tls keeps reachable for
// quic-go (see go.dev/issue/67401).
//
// This is a workaround, not a supported API. Two things contain the risk:
//   - checkProfile aborts any handshake that negotiates another suite, so a
//     Go release that breaks the pin makes transfers fail loudly.
//   - pinCipherSuite finds the suite by its ID, not by its position.
//
// Delete this file once crypto/tls ships a CNSA 2.0 profile
// (go.dev/issue/79043) and set tls.Config.Profile instead.

//go:linkname tlsCipherSuitesTLS13 crypto/tls.cipherSuitesTLS13
var tlsCipherSuitesTLS13 []unsafe.Pointer

//go:linkname tlsDefaultCipherSuitesTLS13 crypto/tls.defaultCipherSuitesTLS13
var tlsDefaultCipherSuitesTLS13 []uint16

//go:linkname tlsDefaultCipherSuitesTLS13NoAES crypto/tls.defaultCipherSuitesTLS13NoAES
var tlsDefaultCipherSuitesTLS13NoAES []uint16

// errCipherPin is non-nil when the pin could not be applied. The TLS config
// constructors return it, so no connection is attempted without the pin.
var errCipherPin = pinCipherSuite(profileCipherSuite)

// pinCipherSuite reduces the TLS 1.3 cipher suites of this process to id.
//
// Each element of tlsCipherSuitesTLS13 points at an unexported crypto/tls
// struct whose first field is the uint16 suite ID. Reading only that field
// keeps the pin independent of the order of the list.
func pinCipherSuite(id uint16) error {
	var pinned unsafe.Pointer
	for _, p := range tlsCipherSuitesTLS13 {
		if p != nil && *(*uint16)(p) == id {
			pinned = p
			break
		}
	}
	if pinned == nil {
		return errors.New("cannot pin TLS 1.3 to " + tls.CipherSuiteName(id) + ": this Go release changed crypto/tls internals; see tls13pin.go")
	}

	// The list of implementations decides what either side can negotiate.
	tlsCipherSuitesTLS13 = []unsafe.Pointer{pinned}

	// The default lists decide what a client offers.
	tlsDefaultCipherSuitesTLS13 = []uint16{id}
	tlsDefaultCipherSuitesTLS13NoAES = []uint16{id}

	return nil
}
