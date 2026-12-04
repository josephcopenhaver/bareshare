package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// loopbackListener starts a QUIC listener on 127.0.0.1 with the given TLS
// config and returns it with its address.
func loopbackListener(t *testing.T, tlsConf *tls.Config) (*quic.Listener, string) {
	t.Helper()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	tr := &quic.Transport{Conn: conn}
	t.Cleanup(func() {
		tr.Close()
		conn.Close()
	})

	ln, err := listenQUIC(tr, tlsConf)
	if err != nil {
		t.Fatalf("listenQUIC: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	return ln, conn.LocalAddr().String()
}

// loopbackDial dials addr over QUIC with the given TLS config.
func loopbackDial(t *testing.T, ctx context.Context, addr string, tlsConf *tls.Config) (*quic.Conn, error) {
	t.Helper()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	tr := &quic.Transport{Conn: conn}
	t.Cleanup(func() {
		tr.Close()
		conn.Close()
	})

	return dialQUIC(ctx, 10*time.Second, tr, "udp4", addr, tlsConf)
}

func newTestKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()

	key, err := generateEphemeralKey()
	if err != nil {
		t.Fatalf("generateEphemeralKey: %v", err)
	}

	return key
}

func TestCipherSuitePinApplied(t *testing.T) {
	t.Parallel()

	if errCipherPin != nil {
		t.Fatalf("cipher suite pin failed on this Go release: %v", errCipherPin)
	}
	if len(tlsCipherSuitesTLS13) != 1 {
		t.Errorf("crypto/tls has %d TLS 1.3 cipher suites after the pin, want 1", len(tlsCipherSuitesTLS13))
	}
	for name, list := range map[string][]uint16{
		"defaultCipherSuitesTLS13":      tlsDefaultCipherSuitesTLS13,
		"defaultCipherSuitesTLS13NoAES": tlsDefaultCipherSuitesTLS13NoAES,
	} {
		if len(list) != 1 || list[0] != profileCipherSuite {
			t.Errorf("crypto/tls.%s = %v, want only %s", name, list, tls.CipherSuiteName(profileCipherSuite))
		}
	}
}

// TestHandshakeNegotiatesProfile is the standing check that two peers end up
// on exactly the profile: it fails if a Go or quic-go update changes what is
// negotiated.
func TestHandshakeNegotiatesProfile(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	receiverKey, senderKey := newTestKey(t), newTestKey(t)

	srvConf, err := serverTLSConfig(receiverKey, fingerprint(senderKey.PublicKey()))
	if err != nil {
		t.Fatalf("serverTLSConfig: %v", err)
	}
	cliConf, err := clientTLSConfig(senderKey, fingerprint(receiverKey.PublicKey()))
	if err != nil {
		t.Fatalf("clientTLSConfig: %v", err)
	}

	ln, addr := loopbackListener(t, srvConf)

	type accepted struct {
		conn *quic.Conn
		err  error
	}
	acceptCh := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept(ctx)
		acceptCh <- accepted{c, err}
	}()

	cli, err := loopbackDial(t, ctx, addr, cliConf)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cli.CloseWithError(qErrCodeNoErr, "")

	srv := <-acceptCh
	if srv.err != nil {
		t.Fatalf("accept: %v", srv.err)
	}
	defer srv.conn.CloseWithError(qErrCodeNoErr, "")

	for side, cs := range map[string]tls.ConnectionState{
		"sender":   cli.ConnectionState().TLS,
		"receiver": srv.conn.ConnectionState().TLS,
	} {
		if cs.Version != tls.VersionTLS13 {
			t.Errorf("%s: TLS version = %s, want TLS 1.3", side, tls.VersionName(cs.Version))
		}
		if cs.CurveID != tls.MLKEM1024 {
			t.Errorf("%s: key exchange = %s, want MLKEM1024", side, cs.CurveID)
		}
		if cs.CipherSuite != tls.TLS_AES_256_GCM_SHA384 {
			t.Errorf("%s: cipher suite = %s, want TLS_AES_256_GCM_SHA384", side, tls.CipherSuiteName(cs.CipherSuite))
		}
		if cs.DidResume {
			t.Errorf("%s: session was resumed", side)
		}
		if len(cs.PeerCertificates) != 1 {
			t.Fatalf("%s: %d peer certificates, want 1", side, len(cs.PeerCertificates))
		}
		peer := cs.PeerCertificates[0]
		if peer.SignatureAlgorithm != x509.MLDSA87 {
			t.Errorf("%s: peer certificate signature = %s, want ML-DSA-87", side, peer.SignatureAlgorithm)
		}
		pub, ok := peer.PublicKey.(*mldsa.PublicKey)
		if !ok || pub.Parameters() != mldsa.MLDSA87() {
			t.Errorf("%s: peer key = %T, want ML-DSA-87", side, peer.PublicKey)
		}
		if err := checkProfile(cs); err != nil {
			t.Errorf("%s: checkProfile: %v", side, err)
		}
	}
}

func TestHandshakeRejectsWrongFingerprint(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	receiverKey, senderKey, strangerKey := newTestKey(t), newTestKey(t), newTestKey(t)

	srvConf, err := serverTLSConfig(receiverKey, fingerprint(senderKey.PublicKey()))
	if err != nil {
		t.Fatalf("serverTLSConfig: %v", err)
	}
	// The sender expects a different receiver than the one listening.
	cliConf, err := clientTLSConfig(senderKey, fingerprint(strangerKey.PublicKey()))
	if err != nil {
		t.Fatalf("clientTLSConfig: %v", err)
	}

	_, addr := loopbackListener(t, srvConf)

	conn, err := loopbackDial(t, ctx, addr, cliConf)
	if err == nil {
		conn.CloseWithError(qErrCodeNoErr, "")
		t.Fatalf("handshake succeeded against a receiver with the wrong fingerprint")
	}
	if !strings.Contains(err.Error(), "MISMATCH") {
		t.Errorf("error = %v, want a fingerprint mismatch", err)
	}
}

// TestHandshakeRejectsOtherKeyExchange dials with a hybrid key exchange. The
// receiver offers only ML-KEM-1024, so the two share no group.
func TestHandshakeRejectsOtherKeyExchange(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	receiverKey, senderKey := newTestKey(t), newTestKey(t)

	srvConf, err := serverTLSConfig(receiverKey, fingerprint(senderKey.PublicKey()))
	if err != nil {
		t.Fatalf("serverTLSConfig: %v", err)
	}
	cliConf, err := clientTLSConfig(senderKey, fingerprint(receiverKey.PublicKey()))
	if err != nil {
		t.Fatalf("clientTLSConfig: %v", err)
	}
	cliConf.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	cliConf.VerifyConnection = nil // prove the receiver refuses, not our own check

	_, addr := loopbackListener(t, srvConf)

	conn, err := loopbackDial(t, ctx, addr, cliConf)
	if err == nil {
		conn.CloseWithError(qErrCodeNoErr, "")
		t.Fatalf("handshake succeeded with X25519MLKEM768")
	}
}

// TestHandshakeRejectsECDSAReceiver dials a receiver whose identity is an
// ECDSA P-384 key.
func TestHandshakeRejectsECDSAReceiver(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	senderKey := newTestKey(t)

	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	srvConf := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{selfSignedDER(t, &ec.PublicKey, ec)},
			PrivateKey:  ec,
		}},
		ClientAuth:       tls.RequireAnyClientCert,
		CurvePreferences: []tls.CurveID{profileKeyExchange},
		NextProtos:       []string{cmdName},
		MinVersion:       tls.VersionTLS13,
	}

	cliConf, err := clientTLSConfig(senderKey, strings.Repeat("A", fingerprintLen))
	if err != nil {
		t.Fatalf("clientTLSConfig: %v", err)
	}

	_, addr := loopbackListener(t, srvConf)

	conn, err := loopbackDial(t, ctx, addr, cliConf)
	if err == nil {
		conn.CloseWithError(qErrCodeNoErr, "")
		t.Fatalf("handshake succeeded against an ECDSA P-384 receiver")
	}
	if !strings.Contains(err.Error(), "ML-DSA-87") {
		t.Errorf("error = %v, want a rejection naming ML-DSA-87", err)
	}
}

func TestCheckProfile(t *testing.T) {
	t.Parallel()

	good := tls.ConnectionState{
		Version:     tls.VersionTLS13,
		CurveID:     tls.MLKEM1024,
		CipherSuite: tls.TLS_AES_256_GCM_SHA384,
	}
	if err := checkProfile(good); err != nil {
		t.Fatalf("checkProfile rejects the profile itself: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*tls.ConnectionState)
	}{
		{"TLS 1.2", func(cs *tls.ConnectionState) { cs.Version = tls.VersionTLS12 }},
		{"X25519MLKEM768", func(cs *tls.ConnectionState) { cs.CurveID = tls.X25519MLKEM768 }},
		{"SecP384r1MLKEM1024", func(cs *tls.ConnectionState) { cs.CurveID = tls.SecP384r1MLKEM1024 }},
		{"P-384", func(cs *tls.ConnectionState) { cs.CurveID = tls.CurveP384 }},
		{"AES-128-GCM", func(cs *tls.ConnectionState) { cs.CipherSuite = tls.TLS_AES_128_GCM_SHA256 }},
		{"ChaCha20-Poly1305", func(cs *tls.ConnectionState) { cs.CipherSuite = tls.TLS_CHACHA20_POLY1305_SHA256 }},
		{"resumed session", func(cs *tls.ConnectionState) { cs.DidResume = true }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cs := good
			tt.mutate(&cs)
			if err := checkProfile(cs); err == nil {
				t.Errorf("checkProfile accepted a session with %s", tt.name)
			}
		})
	}
}
