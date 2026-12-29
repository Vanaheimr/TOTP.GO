// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

package totp

import "strings"

// SpecWhitespace lists the exact 24 whitespace characters defined in section 3
// of the token format specification. Trimmed from both ends of a shared secret,
// an alphabet, and a login.
//
// Deliberately NOT unicode.IsSpace: Go's unicode.IsSpace treats U+0085 (NEL) as
// whitespace while JavaScript trims U+FEFF (BOM) instead.
const SpecWhitespace = "\u0009\u000A\u000B\u000C\u000D\u0020\u00A0\u1680" +
	"\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A" +
	"\u2028\u2029\u202F\u205F\u3000"

// AmbiguousWhitespace lists U+0085 (next line) and U+FEFF (byte order mark),
// which are never trimmed and always rejected wherever they appear.
const AmbiguousWhitespace = "\u0085\uFEFF"

func isSpecWhitespace(r rune) bool {
	switch r {
	case '\u0009', '\u000A', '\u000B', '\u000C', '\u000D', '\u0020', '\u00A0', '\u1680',
		'\u2000', '\u2001', '\u2002', '\u2003', '\u2004', '\u2005', '\u2006', '\u2007',
		'\u2008', '\u2009', '\u200A', '\u2028', '\u2029', '\u202F', '\u205F', '\u3000':
		return true
	default:
		return false
	}
}

func isAmbiguousWhitespace(r rune) bool {
	return r == '\u0085' || r == '\uFEFF'
}

// TrimWhitespace removes all 24 specification whitespace characters from both ends of s.
func TrimWhitespace(s string) string {
	return strings.TrimFunc(s, isSpecWhitespace)
}

// ContainsWhitespace reports whether s contains any specification whitespace
// character, U+0085 (next line), or U+FEFF (byte order mark).
func ContainsWhitespace(s string) bool {
	for _, r := range s {
		if isSpecWhitespace(r) || isAmbiguousWhitespace(r) {
			return true
		}
	}
	return false
}

// ContainsAmbiguousWhitespace reports whether s contains U+0085 or U+FEFF.
func ContainsAmbiguousWhitespace(s string) bool {
	for _, r := range s {
		if isAmbiguousWhitespace(r) {
			return true
		}
	}
	return false
}
