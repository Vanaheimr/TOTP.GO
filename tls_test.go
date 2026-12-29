// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

package totp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	totp "github.com/Vanaheimr/TOTP.GO"
)

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func handshakePair(t *testing.T, cert tls.Certificate, minVer, maxVer uint16) (tls.ConnectionState, tls.ConnectionState) {
	t.Helper()
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	srv := tls.Server(sRaw, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   minVer,
		MaxVersion:   maxVer,
	})
	cli := tls.Client(cRaw, &tls.Config{
		ServerName:         "localhost",
		InsecureSkipVerify: true,
		MinVersion:         minVer,
		MaxVersion:         maxVer,
	})

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Handshake()
	}()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake failed: %v", err)
	}
	return cli.ConnectionState(), srv.ConnectionState()
}

func TestTLS13ChannelBindingInMemoryRoundTrip(t *testing.T) {
	if totp.TLSExporterLabel != "EXPORTER-Time-Based-One-Time-Password-v1" || totp.TLSExporterLength != 32 {
		t.Fatalf("frozen TLS exporter constants changed")
	}

	cert := selfSignedCert(t)
	cliA, srvA := handshakePair(t, cert, tls.VersionTLS13, tls.VersionTLS13)
	cliB, srvB := handshakePair(t, cert, tls.VersionTLS13, tls.VersionTLS13)

	matCliA, err := totp.TLSExporterMaterialOf(cliA)
	if err != nil {
		t.Fatalf("client A exporter failed: %v", err)
	}
	matSrvA, err := totp.TLSExporterMaterialOf(srvA)
	if err != nil {
		t.Fatalf("server A exporter failed: %v", err)
	}
	matSrvB, err := totp.TLSExporterMaterialOf(srvB)
	if err != nil {
		t.Fatalf("server B exporter failed: %v", err)
	}

	if len(matCliA) != 32 || string(matCliA) != string(matSrvA) {
		t.Fatalf("client and server on same TLS 1.3 session must derive identical 32-byte material")
	}
	if string(matSrvA) == string(matSrvB) {
		t.Fatalf("two distinct TLS 1.3 sessions must derive distinct exporter material")
	}

	// Custom length works.
	mat48, err := totp.TLSExporterMaterialOfLength(cliB, 48)
	if err != nil || len(mat48) != 48 {
		t.Fatalf("custom 48-byte exporter failed: len=%d err=%v", len(mat48), err)
	}

	// End-to-end channel-bound TOTP verification across client A -> server A (pass) and server B (fail).
	clientToken, err := totp.GenerateTOTPsAt(totp.NewOptions(testSecret).WithTLSExporterMaterial(matCliA), testTimestamp)
	if err != nil {
		t.Fatalf("generate bound token: %v", err)
	}
	if ok, err := totp.VerifyTOTPAt(clientToken.Current, totp.NewOptions(testSecret).WithTLSChannelBinding(true).WithTLSExporterMaterial(matSrvA), testTimestamp); err != nil || !ok {
		t.Fatalf("server A must accept client A's bound token")
	}
	if ok, err := totp.VerifyTOTPAt(clientToken.Current, totp.NewOptions(testSecret).WithTLSChannelBinding(true).WithTLSExporterMaterial(matSrvB), testTimestamp); err != nil || ok {
		t.Fatalf("server B must reject client A's bound token")
	}
}

func TestTLSExporterRejectsTLS12AndInvalidInputs(t *testing.T) {
	cert := selfSignedCert(t)
	cli12, _ := handshakePair(t, cert, tls.VersionTLS12, tls.VersionTLS12)

	var tlsErr *totp.TLSExporterError
	if _, err := totp.TLSExporterMaterialOf(cli12); !errors.As(err, &tlsErr) {
		t.Fatalf("TLS 1.2 must fail with *TLSExporterError, got %v", err)
	}
	if _, err := totp.TLSExporterMaterialOf(tls.ConnectionState{}); !errors.As(err, &tlsErr) {
		t.Fatalf("incomplete handshake must fail with *TLSExporterError, got %v", err)
	}
	if _, err := totp.TLSExporterMaterialOfConn(nil); !errors.As(err, &tlsErr) {
		t.Fatalf("nil conn must fail with *TLSExporterError, got %v", err)
	}
	if _, err := totp.TLSExporterMaterialOfLength(cli12, 0); !errors.As(err, &tlsErr) {
		t.Fatalf("zero length must fail with *TLSExporterError, got %v", err)
	}
}
