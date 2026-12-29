// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

package totp

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Credentials holds the parsed login and token of an "Authorization: TOTP" header.
type Credentials struct {
	Login string
	TOTP  string
}

// String redacts the TOTP token so credentials do not leak into logs.
func (c Credentials) String() string {
	return fmt.Sprintf("Credentials{Login:%q, TOTP:<redacted>}", c.Login)
}

// GoString redacts the TOTP token for %#v formatting.
func (c Credentials) GoString() string {
	return c.String()
}

const base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

var base64Index = func() [256]int8 {
	var table [256]int8
	for i := range table {
		table[i] = -1
	}
	for i := 0; i < len(base64Alphabet); i++ {
		table[base64Alphabet[i]] = int8(i)
	}
	return table
}()

func isHTTPOws(b byte) bool {
	return b == ' ' || b == '\t'
}

// RFC 9110 section 5.6.2 token character (tchar).
func isTChar(b byte) bool {
	if (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') {
		return true
	}
	switch b {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

func trimHTTPOws(s string) string {
	start := 0
	for start < len(s) && isHTTPOws(s[start]) {
		start++
	}
	end := len(s)
	for end > start && isHTTPOws(s[end-1]) {
		end--
	}
	return s[start:end]
}

// Strict RFC 4648 section 4 Base64 decoder accepting both padded and unpadded
// forms while rejecting empty inputs, malformed padding, non-Base64 characters,
// and non-zero trailing unused bits (RFC 4648 section 3.5).
func decodeBase64Strict(text string) ([]byte, bool) {
	data := text
	switch {
	case strings.HasSuffix(text, "=="):
		data = text[:len(text)-2]
	case strings.HasSuffix(text, "="):
		data = text[:len(text)-1]
	}

	if len(data) == 0 || len(data)%4 == 1 {
		return nil, false
	}
	if len(data) != len(text) && len(text)%4 != 0 {
		return nil, false
	}

	out := make([]byte, 0, (len(data)*3)/4)
	var buffer uint32
	var bits uint

	for i := 0; i < len(data); i++ {
		v := base64Index[data[i]]
		if v < 0 {
			return nil, false
		}
		buffer = (buffer << 6) | uint32(v)
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte((buffer>>bits)&0xFF))
		}
	}

	if bits > 0 && (buffer&((uint32(1)<<bits)-1)) != 0 {
		return nil, false
	}

	return out, true
}

func decodeBase64UTF8(text string) (string, bool) {
	raw, ok := decodeBase64Strict(text)
	if !ok || !utf8.Valid(raw) {
		return "", false
	}
	return string(raw), true
}

func parseAuthParams(text string) (map[string]string, error) {
	params := make(map[string]string)
	i := 0
	n := len(text)

	for i < n && isHTTPOws(text[i]) {
		i++
	}
	if i >= n {
		return nil, &AuthorizationError{Message: "The TOTP authorization header contains an auth-param without a name!"}
	}

	for {
		nameStart := i
		for i < n && isTChar(text[i]) {
			i++
		}
		name := text[nameStart:i]
		if name == "" {
			return nil, &AuthorizationError{Message: "The TOTP authorization header contains an auth-param without a name!"}
		}

		for i < n && isHTTPOws(text[i]) {
			i++
		}
		if i >= n || text[i] != '=' {
			return nil, &AuthorizationError{Message: fmt.Sprintf("The auth-param '%s' of the TOTP authorization header has no value!", name)}
		}
		i++

		for i < n && isHTTPOws(text[i]) {
			i++
		}

		var value string
		if i < n && text[i] == '"' {
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				ch := text[i]
				i++
				if ch == '\\' {
					if i >= n {
						break
					}
					sb.WriteByte(text[i])
					i++
				} else if ch == '"' {
					closed = true
					break
				} else {
					sb.WriteByte(ch)
				}
			}
			if !closed {
				return nil, &AuthorizationError{Message: fmt.Sprintf("The quoted value of the auth-param '%s' of the TOTP authorization header is not terminated!", name)}
			}
			value = sb.String()
		} else {
			valueStart := i
			for i < n && isTChar(text[i]) {
				i++
			}
			value = text[valueStart:i]
			if value == "" {
				return nil, &AuthorizationError{Message: fmt.Sprintf("The auth-param '%s' of the TOTP authorization header has no value!", name)}
			}
		}

		lowered := strings.ToLower(name)
		if _, exists := params[lowered]; exists {
			return nil, &AuthorizationError{Message: fmt.Sprintf("The TOTP authorization header contains the auth-param '%s' more than once!", name)}
		}
		params[lowered] = value

		for i < n && isHTTPOws(text[i]) {
			i++
		}
		if i >= n {
			break
		}
		if text[i] != ',' {
			return nil, &AuthorizationError{Message: "The auth-params of the TOTP authorization header must be separated by commas!"}
		}
		i++

		for i < n && isHTTPOws(text[i]) {
			i++
		}
		if i >= n {
			return nil, &AuthorizationError{Message: "The TOTP authorization header contains an auth-param without a name!"}
		}
	}

	return params, nil
}

// FormatAuthorization builds the canonical "Authorization: TOTP" header value:
// TOTP login="<b64>", totp="<b64>" (totp-http-authentication.md, section 5).
func FormatAuthorization(login, token string) (string, error) {
	if !utf8.ValidString(login) || !utf8.ValidString(token) {
		return "", &AuthorizationError{Message: "The login and TOTP must be valid Unicode!"}
	}

	trimmedLogin := TrimWhitespace(login)
	if trimmedLogin == "" {
		return "", &AuthorizationError{Message: "The given login must not be null or empty!"}
	}
	if ContainsAmbiguousWhitespace(trimmedLogin) {
		return "", &AuthorizationError{Message: "The login must not contain U+0085 or U+FEFF!"}
	}
	if token == "" {
		return "", &AuthorizationError{Message: "The given TOTP must not be null or empty!"}
	}

	loginB64 := base64.StdEncoding.EncodeToString([]byte(trimmedLogin))
	totpB64 := base64.StdEncoding.EncodeToString([]byte(token))
	return fmt.Sprintf(`TOTP login="%s", totp="%s"`, loginB64, totpB64), nil
}

// ParseAuthorization parses an "Authorization: TOTP" header value
// (totp-http-authentication.md, section 5).
func ParseAuthorization(header string) (Credentials, error) {
	text := trimHTTPOws(header)
	schemeEnd := -1
	for i := 0; i < len(text); i++ {
		if isHTTPOws(text[i]) {
			schemeEnd = i
			break
		}
	}

	if schemeEnd < 0 || !strings.EqualFold(text[:schemeEnd], "totp") {
		return Credentials{}, &AuthorizationError{Message: "The given header is not a TOTP authorization header!"}
	}

	params, err := parseAuthParams(text[schemeEnd:])
	if err != nil {
		return Credentials{}, err
	}

	loginB64, ok := params["login"]
	if !ok {
		return Credentials{}, &AuthorizationError{Message: "The TOTP authorization header has no login!"}
	}
	totpB64, ok := params["totp"]
	if !ok {
		return Credentials{}, &AuthorizationError{Message: "The TOTP authorization header has no totp!"}
	}

	decodedLogin, ok := decodeBase64UTF8(loginB64)
	if !ok {
		return Credentials{}, &AuthorizationError{Message: "The login of the TOTP authorization header is not the Base64 of a non-empty UTF-8 text!"}
	}

	login := TrimWhitespace(decodedLogin)
	if login == "" {
		return Credentials{}, &AuthorizationError{Message: "The login of the TOTP authorization header is not the Base64 of a non-empty UTF-8 text!"}
	}
	if ContainsAmbiguousWhitespace(login) {
		return Credentials{}, &AuthorizationError{Message: "The login must not contain U+0085 or U+FEFF!"}
	}

	decodedTOTP, ok := decodeBase64UTF8(totpB64)
	if !ok {
		return Credentials{}, &AuthorizationError{Message: "The totp of the TOTP authorization header is not the Base64 of a non-empty UTF-8 text!"}
	}

	return Credentials{Login: login, TOTP: decodedTOTP}, nil
}
