// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

package totp_test

import (
	"encoding/json"
	"testing"

	totp "github.com/Vanaheimr/TOTP.GO"
)

func TestConfigJSONRoundTripAndLegacyAlias(t *testing.T) {
	validity := int64(60)
	length := 8
	alphabet := "0123456789"
	binding := true
	alg := totp.HashSHA3_256

	cfg := totp.Config{
		SharedSecret:      testSecret,
		ValidityTime:      &validity,
		Length:            &length,
		Alphabet:          &alphabet,
		TLSChannelBinding: &binding,
		HashAlgorithm:     &alg,
	}

	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	parsed, err := totp.ParseConfigJSON(string(raw))
	if err != nil {
		t.Fatalf("ParseConfigJSON failed: %v", err)
	}
	if parsed.SharedSecret != cfg.SharedSecret ||
		*parsed.ValidityTime != validity ||
		*parsed.Length != length ||
		*parsed.Alphabet != alphabet ||
		*parsed.TLSChannelBinding != binding ||
		*parsed.HashAlgorithm != alg {
		t.Fatalf("round-trip mismatch: %+v", parsed)
	}

	// Legacy totpLength alias + floating-point whole validityTime.
	legacy, err := totp.ParseConfigJSON(`{"sharedSecret":"secure!Charging!","validityTime":30.0,"totpLength":8}`)
	if err != nil {
		t.Fatalf("legacy config failed: %v", err)
	}
	if *legacy.ValidityTime != 30 || *legacy.Length != 8 {
		t.Fatalf("legacy fields mismatch: %+v", legacy)
	}

	// Both length and totpLength MUST be rejected.
	if _, err := totp.ParseConfigJSON(`{"sharedSecret":"secure!Charging!","length":8,"totpLength":8}`); err == nil {
		t.Fatalf("both length and totpLength must be rejected")
	}

	// ToOptions generates valid tokens.
	got, err := totp.GenerateTOTPsAt(legacy.ToOptions(), testTimestamp)
	if err != nil || len(got.Current) != 8 {
		t.Fatalf("ToOptions generation failed: len=%d err=%v", len(got.Current), err)
	}
}

func TestURLTemplateExpansion(t *testing.T) {
	tmpl := "https://pay.example.org/{version}/{CHARGINGSTATIONID}/{evseid}/{totp}?cur={CURRENCY}&max={maxPower}"
	res, err := totp.GenerateURLAt(tmpl, totp.NewOptions(testSecret), testTimestamp, &totp.URLTemplateValues{
		Version:           "v1",
		ChargingStationID: "CS-001",
		EVSEID:            "1",
		Currency:          "EUR",
		MaxPower:          "22",
	})
	if err != nil {
		t.Fatalf("GenerateURLAt failed: %v", err)
	}
	totps, _ := totp.GenerateTOTPsAt(totp.NewOptions(testSecret), testTimestamp)
	want := "https://pay.example.org/v1/CS-001/1/" + totps.Current + "?cur=EUR&max=22"
	if res.Current != want {
		t.Errorf("URL = %q, want %q", res.Current, want)
	}
	if res.RemainingTime != totps.RemainingTime || res.EndTime != totps.EndTime {
		t.Errorf("timing mismatch: (%d,%d) vs (%d,%d)", res.RemainingTime, res.EndTime, totps.RemainingTime, totps.EndTime)
	}
}
