// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

package totp

import (
	"crypto/subtle"
	"time"
)

func isOneOf(presented string, totps TOTPs) bool {
	p := []byte(presented)
	// Evaluate all three slots unconditionally in constant time so neither
	// which slot matched nor partial prefix guesses leak via timing.
	matched := subtle.ConstantTimeCompare([]byte(totps.Previous), p) |
		subtle.ConstantTimeCompare([]byte(totps.Current), p) |
		subtle.ConstantTimeCompare([]byte(totps.Next), p)
	return matched == 1
}

// VerifyTOTP checks whether token matches the previous, current, or next slot
// at the current system time.
func VerifyTOTP(token string, opts Options) (bool, error) {
	return VerifyTOTPAt(token, opts, time.Now().UnixMilli())
}

// VerifyTOTPAtTime checks whether token matches the previous, current, or next
// slot at t.
func VerifyTOTPAtTime(token string, opts Options, t time.Time) (bool, error) {
	return VerifyTOTPAt(token, opts, t.UnixMilli())
}

// VerifyTOTPAt checks whether token matches the previous, current, or next slot
// at unixTimestampMillis (token format specification, section 7).
//
// When opts.TLSChannelBinding is true and opts.TLSExporterMaterial is empty,
// every token is rejected after validating opts — a channel-bound login is
// never silently downgraded to raw verification.
func VerifyTOTPAt(token string, opts Options, unixTimestampMillis int64) (bool, error) {
	totps, err := GenerateTOTPsAt(opts, unixTimestampMillis)
	if err != nil {
		return false, err
	}

	cannotBind := opts.TLSChannelBinding && len(opts.TLSExporterMaterial) == 0
	matched := isOneOf(token, totps)
	return !cannotBind && matched, nil
}
