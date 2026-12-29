// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

package totp_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	totp "github.com/Vanaheimr/TOTP.GO"
)

const (
	testSecret    = "secure!Charging!"
	testTimestamp = int64(1716423785000)
)

func TestDefaultsAndAdjacentSlots(t *testing.T) {
	opts := totp.NewOptions(testSecret)
	a, err := totp.GenerateTOTPsAt(opts, testTimestamp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	explicit, err := totp.GenerateTOTPsAt(opts.WithHashAlgorithm(totp.HashSHA256), testTimestamp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if a.Current != explicit.Current {
		t.Fatalf("default algorithm did not match sha256")
	}

	b, err := totp.GenerateTOTPsAt(opts, testTimestamp+30_000)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	c, err := totp.GenerateTOTPsAt(opts, testTimestamp+60_000)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if a.Next != b.Current || b.Current != c.Previous {
		t.Fatalf("adjacent slots do not overlap: %q / %q / %q", a.Next, b.Current, c.Previous)
	}
}

func TestRingBufferAndChannelBinding(t *testing.T) {
	for _, tc := range []struct {
		alg     totp.HashAlgorithm
		hashLen int
	}{
		{totp.HashSHA256, 32},
		{totp.HashSHA384, 48},
		{totp.HashSHA512, 64},
		{totp.HashSHA3_256, 32},
		{totp.HashSHA3_384, 48},
		{totp.HashSHA3_512, 64},
	} {
		opts := totp.NewOptions(testSecret).WithHashAlgorithm(tc.alg).WithLength(tc.hashLen * 2)
		res, err := totp.GenerateTOTPsAt(opts, testTimestamp)
		if err != nil {
			t.Fatalf("%s failed: %v", tc.alg, err)
		}
		if res.Current[:tc.hashLen] != res.Current[tc.hashLen:] {
			t.Errorf("%s did not repeat hash as ring buffer", tc.alg)
		}
	}

	raw, _ := totp.GenerateTOTPsAt(totp.NewOptions(testSecret), testTimestamp)
	empty, _ := totp.GenerateTOTPsAt(totp.NewOptions(testSecret).WithTLSExporterMaterial([]byte{}), testTimestamp)
	bound, _ := totp.GenerateTOTPsAt(totp.NewOptions(testSecret).WithTLSExporterMaterial([]byte{1, 2, 3, 4}), testTimestamp)

	if raw != empty {
		t.Errorf("empty exporter material should equal raw")
	}
	if raw.Current == bound.Current || raw.Previous == bound.Previous || raw.Next == bound.Next {
		t.Errorf("channel binding must change every slot token")
	}
}

func TestRedactionInStringAndGoString(t *testing.T) {
	secret := "TopSecret!SharedKey!99"
	material := []byte("SECRET_EXPORTER_MATERIAL_32BYTES")
	opts := totp.NewOptions(secret).WithTLSExporterMaterial(material)
	totps, err := totp.GenerateTOTPsAt(opts, testTimestamp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, formatted := range []string{opts.String(), fmt.Sprintf("%#v", opts)} {
		if strings.Contains(formatted, secret) || strings.Contains(formatted, "SECRET_EXPORTER_MATERIAL") {
			t.Errorf("Options leaked secret: %s", formatted)
		}
	}
	for _, formatted := range []string{totps.String(), fmt.Sprintf("%#v", totps)} {
		if strings.Contains(formatted, totps.Current) || strings.Contains(formatted, totps.Previous) || strings.Contains(formatted, totps.Next) {
			t.Errorf("TOTPs leaked token: %s", formatted)
		}
	}

	creds := totp.Credentials{Login: "alice", TOTP: totps.Current}
	if strings.Contains(creds.String(), totps.Current) {
		t.Errorf("Credentials leaked token: %s", creds.String())
	}

	hdr := totp.Header{Type: totp.HeaderTypeRaw, Value: totps.Current}
	if strings.Contains(hdr.String(), totps.Current) {
		t.Errorf("Header leaked token: %s", hdr.String())
	}

	cfg := totp.Config{SharedSecret: secret}
	if strings.Contains(cfg.String(), secret) {
		t.Errorf("Config leaked secret: %s", cfg.String())
	}
}

func TestSystemClockAndTimeOverload(t *testing.T) {
	opts := totp.NewOptions(testSecret)
	now := time.Now()
	got, err := totp.GenerateTOTPsAtTime(opts, now)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got.Current) != totp.DefaultTOTPLength {
		t.Fatalf("unexpected token length: %d", len(got.Current))
	}
	if _, err := totp.GenerateTOTPs(opts); err != nil {
		t.Fatalf("GenerateTOTPs failed: %v", err)
	}
}

func TestWhitespaceMatchesSpecAcrossEntireBMP(t *testing.T) {
	specWS := map[rune]bool{}
	for _, r := range totp.SpecWhitespace {
		specWS[r] = true
	}

	baseline, err := totp.GenerateTOTPsAt(totp.NewOptions(testSecret), testTimestamp)
	if err != nil {
		t.Fatalf("baseline failed: %v", err)
	}

	for cp := rune(0); cp <= 0xFFFF; cp++ {
		if cp >= 0xD800 && cp <= 0xDFFF {
			continue
		}
		ch := string(cp)
		res, err := totp.GenerateTOTPsAt(totp.NewOptions(ch+testSecret+ch), testTimestamp)
		switch {
		case specWS[cp]:
			if err != nil || res.Current != baseline.Current {
				t.Fatalf("U+%04X should be trimmed, got err=%v", cp, err)
			}
		case cp == 0x0085 || cp == 0xFEFF:
			if err == nil || err.Error() != totp.ErrMsgSecretWhitespace {
				t.Fatalf("U+%04X should be rejected as whitespace, got err=%v", cp, err)
			}
		default:
			if err != nil {
				t.Fatalf("U+%04X should be accepted as secret char, got err=%v", cp, err)
			}
			if res.Current == baseline.Current {
				t.Fatalf("U+%04X was unexpectedly trimmed", cp)
			}
		}
	}
}
