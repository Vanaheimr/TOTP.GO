// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

package totp

import "fmt"

// HeaderType is the type digit of a standalone "TOTP" HTTP request header
// (totp-http-authentication.md, section 6.1).
type HeaderType uint8

const (
	// HeaderTypeRaw denotes a raw token ("0").
	HeaderTypeRaw HeaderType = 0
	// HeaderTypeTLSChannelBinding denotes a TLS v1.3 channel-bound token ("1").
	HeaderTypeTLSChannelBinding HeaderType = 1
)

// Header holds a parsed standalone "TOTP" HTTP request header.
type Header struct {
	Type  HeaderType
	Value string
}

// String redacts the token value so credentials do not leak into logs.
func (h Header) String() string {
	return fmt.Sprintf("Header{Type:%d, Value:<redacted>}", h.Type)
}

// GoString redacts the token value for %#v formatting.
func (h Header) GoString() string {
	return h.String()
}

func isVCharString(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

// FormatHeader formats a standalone "TOTP" HTTP request header value
// ("0 <token>" or "1 <token>", section 6.1).
func FormatHeader(headerType HeaderType, value string) (string, error) {
	if headerType != HeaderTypeRaw && headerType != HeaderTypeTLSChannelBinding {
		return "", &HeaderError{Message: "The TOTP HTTP header type must be 0 or 1!"}
	}
	if !isVCharString(value) {
		return "", &HeaderError{Message: "The TOTP HTTP header value must be a non-empty visible ASCII (VCHAR) string!"}
	}
	return fmt.Sprintf("%d %s", headerType, value), nil
}

// ParseHeader parses a standalone "TOTP" HTTP request header value (section 6.1).
func ParseHeader(header string) (Header, error) {
	text := trimHTTPOws(header)
	if len(text) < 3 {
		return Header{}, &HeaderError{Message: "The TOTP HTTP header value is empty or too short!"}
	}

	var headerType HeaderType
	switch text[0] {
	case '0':
		headerType = HeaderTypeRaw
	case '1':
		headerType = HeaderTypeTLSChannelBinding
	default:
		return Header{}, &HeaderError{Message: "The TOTP HTTP header type must be 0 or 1!"}
	}

	if text[1] != ' ' {
		return Header{}, &HeaderError{Message: "The TOTP HTTP header must separate type and value with a single space!"}
	}

	value := text[2:]
	if !isVCharString(value) {
		return Header{}, &HeaderError{Message: "The TOTP HTTP header value must be a non-empty visible ASCII (VCHAR) string!"}
	}

	return Header{Type: headerType, Value: value}, nil
}
