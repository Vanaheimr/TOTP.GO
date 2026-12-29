// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

package totp

// TotpError is returned when TOTP generation, verification, or configuration
// input violates section 5 of the token format specification.
type TotpError struct {
	Message string
}

func (e *TotpError) Error() string { return e.Message }

// AuthorizationError is returned when an "Authorization: TOTP" header value
// or credential pair violates section 5 of the TOTP HTTP authentication spec.
type AuthorizationError struct {
	Message string
}

func (e *AuthorizationError) Error() string { return e.Message }

// HeaderError is returned when a standalone "TOTP" request header value or
// input violates section 6.1 of the TOTP HTTP authentication specification.
type HeaderError struct {
	Message string
}

func (e *HeaderError) Error() string { return e.Message }

// TLSExporterError is returned when TLS v1.3 exporter material cannot be
// derived from a TLS connection (section 6 of the token format specification).
type TLSExporterError struct {
	Message string
	Cause   error
}

func (e *TLSExporterError) Error() string { return e.Message }
func (e *TLSExporterError) Unwrap() error { return e.Cause }

// Canonical error messages shared across all implementations (spec section 5).
const (
	ErrMsgSecretEmpty      = "The given shared secret must not be null or empty!"
	ErrMsgSecretWhitespace = "The given shared secret must not contain any whitespace characters!"
	ErrMsgSecretShort      = "The length of the given shared secret must be at least 16 characters!"
	ErrMsgLength           = "The expected length of the TOTP must be between 4 and 255 characters!"
	ErrMsgValidity         = "The validity time must be a positive integer number of seconds!"
	ErrMsgTimestamp        = "The timestamp must be a non-negative Unix timestamp in milliseconds!"
	ErrMsgHashAlgorithm    = "The hash algorithm must be one of: sha256, sha384, sha512, sha3-256, sha3-384, sha3-512!"
	ErrMsgAlphabetEmpty    = "The given alphabet must not be null or empty!"
	ErrMsgAlphabetSize     = "The given alphabet must contain at least 4 characters!"
	ErrMsgAlphabetDup      = "The given alphabet must not contain duplicate characters!"
	ErrMsgAlphabetBMP      = "The given alphabet must not contain any characters outside the Basic Multilingual Plane!"
	ErrMsgAlphabetWS       = "The given alphabet must not contain any whitespace characters!"
)
