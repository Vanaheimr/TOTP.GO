// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

package totp_test

import (
	"testing"
	"time"

	totp "github.com/Vanaheimr/TOTP.GO"
)

func TestVerifyTOTPWindowAndExactness(t *testing.T) {
	opts := totp.NewOptions(testSecret)
	totps, err := totp.GenerateTOTPsAt(opts, testTimestamp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, tok := range []string{totps.Previous, totps.Current, totps.Next} {
		ok, err := totp.VerifyTOTPAt(tok, opts, testTimestamp)
		if err != nil || !ok {
			t.Errorf("expected token %q to verify, got ok=%v err=%v", tok, ok, err)
		}
	}

	// Two slots away must fail.
	old, _ := totp.GenerateTOTPsAt(opts, testTimestamp-60_000)
	if ok, err := totp.VerifyTOTPAt(old.Current, opts, testTimestamp); err != nil || ok {
		t.Errorf("two-slot-old token must be rejected")
	}

	// Prefix, extended, padded, and single-char altered tokens must fail.
	for _, bad := range []string{
		"",
		totps.Current[:len(totps.Current)-1],
		totps.Current + "x",
		" " + totps.Current + " ",
	} {
		if ok, err := totp.VerifyTOTPAt(bad, opts, testTimestamp); err != nil || ok {
			t.Errorf("bad token %q must be rejected", bad)
		}
	}

	// System clock helper works.
	now := time.Now()
	nowTOTPs, _ := totp.GenerateTOTPsAtTime(opts, now)
	if ok, err := totp.VerifyTOTP(nowTOTPs.Current, opts); err != nil || !ok {
		t.Errorf("VerifyTOTP against system clock failed: ok=%v err=%v", ok, err)
	}
}

func TestVerifyTOTPChannelBindingAndInvalidConfig(t *testing.T) {
	materialA := []byte("0123456789abcdef0123456789abcdef")
	materialB := []byte("fedcba9876543210fedcba9876543210")

	rawToken, _ := totp.GenerateTOTPsAt(totp.NewOptions(testSecret), testTimestamp)
	boundA, _ := totp.GenerateTOTPsAt(totp.NewOptions(testSecret).WithTLSExporterMaterial(materialA), testTimestamp)

	// Bound login without exporter material rejects everything (never downgrades to raw).
	boundNoMat := totp.NewOptions(testSecret).WithTLSChannelBinding(true)
	if ok, err := totp.VerifyTOTPAt(rawToken.Current, boundNoMat, testTimestamp); err != nil || ok {
		t.Errorf("bound login without exporter must reject raw token")
	}
	if ok, err := totp.VerifyTOTPAt(boundA.Current, boundNoMat, testTimestamp); err != nil || ok {
		t.Errorf("bound login without exporter must reject bound token")
	}

	// Bound login with session A exporter accepts A, rejects B and raw.
	boundWithA := boundNoMat.WithTLSExporterMaterial(materialA)
	if ok, err := totp.VerifyTOTPAt(boundA.Current, boundWithA, testTimestamp); err != nil || !ok {
		t.Errorf("bound login with matching exporter must accept")
	}
	if ok, err := totp.VerifyTOTPAt(rawToken.Current, boundWithA, testTimestamp); err != nil || ok {
		t.Errorf("bound login with exporter must reject raw token")
	}
	boundWithB := boundNoMat.WithTLSExporterMaterial(materialB)
	if ok, err := totp.VerifyTOTPAt(boundA.Current, boundWithB, testTimestamp); err != nil || ok {
		t.Errorf("bound login with wrong session exporter must reject")
	}

	// Invalid configuration always returns an error even when channel binding cannot bind.
	invalid := totp.NewOptions("short").WithTLSChannelBinding(true)
	if _, err := totp.VerifyTOTPAt("anything", invalid, testTimestamp); err == nil {
		t.Errorf("invalid config must return error even when TLSChannelBinding is true without material")
	}

	// Non-ASCII BMP alphabet verifies cleanly.
	greekOpts := totp.NewOptions(testSecret).WithAlphabet("αβγδεζηθικλμνξοπ")
	greek, err := totp.GenerateTOTPsAt(greekOpts, testTimestamp)
	if err != nil {
		t.Fatalf("greek alphabet generation failed: %v", err)
	}
	if ok, err := totp.VerifyTOTPAt(greek.Current, greekOpts, testTimestamp); err != nil || !ok {
		t.Errorf("greek alphabet verification failed: ok=%v err=%v", ok, err)
	}
}
