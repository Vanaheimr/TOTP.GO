// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

package totp

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// DefaultValiditySeconds is the default token validity duration in seconds (30s).
	DefaultValiditySeconds int64 = 30

	// DefaultValidityTime is the default token validity duration (30s).
	DefaultValidityTime = 30 * time.Second

	// DefaultTOTPLength is the default token length in characters (12).
	DefaultTOTPLength = 12

	// DefaultAlphabet is the default Base62 alphabet (0-9, a-z, A-Z).
	DefaultAlphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

// HashAlgorithm identifies the HMAC hash algorithm of the TOTP token format.
// SHA-1 and MD5 are intentionally not part of the format.
type HashAlgorithm string

const (
	// HashSHA256 selects HMAC-SHA256 (the default and OCPP 2.1 profile).
	HashSHA256 HashAlgorithm = "sha256"
	// HashSHA384 selects HMAC-SHA384.
	HashSHA384 HashAlgorithm = "sha384"
	// HashSHA512 selects HMAC-SHA512.
	HashSHA512 HashAlgorithm = "sha512"
	// HashSHA3_256 selects HMAC-SHA3-256.
	HashSHA3_256 HashAlgorithm = "sha3-256"
	// HashSHA3_384 selects HMAC-SHA3-384.
	HashSHA3_384 HashAlgorithm = "sha3-384"
	// HashSHA3_512 selects HMAC-SHA3-512.
	HashSHA3_512 HashAlgorithm = "sha3-512"

	// DefaultHashAlgorithm is HMAC-SHA256.
	DefaultHashAlgorithm = HashSHA256
)

// ParseHashAlgorithm parses a canonical algorithm name:
// sha256, sha384, sha512, sha3-256, sha3-384, or sha3-512.
func ParseHashAlgorithm(name string) (HashAlgorithm, error) {
	switch HashAlgorithm(name) {
	case HashSHA256, HashSHA384, HashSHA512, HashSHA3_256, HashSHA3_384, HashSHA3_512:
		return HashAlgorithm(name), nil
	default:
		return "", &TotpError{Message: ErrMsgHashAlgorithm}
	}
}

func (a HashAlgorithm) String() string {
	return string(a)
}

func (a HashAlgorithm) hashFunc() (func() hash.Hash, error) {
	switch a {
	case HashSHA256:
		return sha256.New, nil
	case HashSHA384:
		return sha512.New384, nil
	case HashSHA512:
		return sha512.New, nil
	case HashSHA3_256:
		return func() hash.Hash { return sha3.New256() }, nil
	case HashSHA3_384:
		return func() hash.Hash { return sha3.New384() }, nil
	case HashSHA3_512:
		return func() hash.Hash { return sha3.New512() }, nil
	default:
		return nil, &TotpError{Message: ErrMsgHashAlgorithm}
	}
}

// MarshalJSON encodes the canonical algorithm name.
func (a HashAlgorithm) MarshalJSON() ([]byte, error) {
	if _, err := ParseHashAlgorithm(string(a)); err != nil {
		return nil, err
	}
	return json.Marshal(string(a))
}

// UnmarshalJSON parses a canonical algorithm name.
func (a *HashAlgorithm) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return &TotpError{Message: ErrMsgHashAlgorithm}
	}
	parsed, err := ParseHashAlgorithm(raw)
	if err != nil {
		return err
	}
	*a = parsed
	return nil
}

// Options configures TOTP generation and verification.
//
// Optional pointer fields default when nil (30s validity, length 12, Base62
// alphabet, sha256). Explicitly setting them via With* methods allows testing
// and validating zero or invalid values distinctly from omitted defaults.
type Options struct {
	SharedSecret        string
	ValidityTime        *time.Duration
	TOTPLength          *int
	Alphabet            *string
	HashAlgorithm       *HashAlgorithm
	TLSExporterMaterial []byte
	TLSChannelBinding   bool
}

// NewOptions creates Options with the given shared secret and all specification defaults.
func NewOptions(sharedSecret string) Options {
	return Options{SharedSecret: sharedSecret}
}

// WithValidityTime sets the token validity duration (must be a positive whole number of seconds).
func (o Options) WithValidityTime(d time.Duration) Options {
	o.ValidityTime = &d
	return o
}

// WithValiditySeconds sets the token validity duration in whole seconds.
func (o Options) WithValiditySeconds(seconds int64) Options {
	d := time.Duration(seconds) * time.Second
	o.ValidityTime = &d
	return o
}

// WithLength sets the token length in characters (4..255).
func (o Options) WithLength(length int) Options {
	o.TOTPLength = &length
	return o
}

// WithAlphabet sets the token alphabet (at least 4 unique BMP characters, no whitespace).
func (o Options) WithAlphabet(alphabet string) Options {
	o.Alphabet = &alphabet
	return o
}

// WithHashAlgorithm sets the HMAC hash algorithm.
func (o Options) WithHashAlgorithm(alg HashAlgorithm) Options {
	o.HashAlgorithm = &alg
	return o
}

// WithTLSExporterMaterial attaches RFC 8446 TLS v1.3 exporter keying material.
func (o Options) WithTLSExporterMaterial(material []byte) Options {
	o.TLSExporterMaterial = material
	return o
}

// WithTLSChannelBinding requires tokens to be bound to a TLS v1.3 session during verification.
func (o Options) WithTLSChannelBinding(required bool) Options {
	o.TLSChannelBinding = required
	return o
}

// String redacts SharedSecret and TLSExporterMaterial so secrets do not leak into logs.
func (o Options) String() string {
	validity := DefaultValidityTime
	if o.ValidityTime != nil {
		validity = *o.ValidityTime
	}
	length := DefaultTOTPLength
	if o.TOTPLength != nil {
		length = *o.TOTPLength
	}
	alphabet := DefaultAlphabet
	if o.Alphabet != nil {
		alphabet = *o.Alphabet
	}
	alg := DefaultHashAlgorithm
	if o.HashAlgorithm != nil {
		alg = *o.HashAlgorithm
	}
	material := "none"
	if len(o.TLSExporterMaterial) > 0 {
		material = "<redacted>"
	}
	return fmt.Sprintf(
		"Options{SharedSecret:<redacted>, ValidityTime:%s, TOTPLength:%d, Alphabet:%q, HashAlgorithm:%s, TLSExporterMaterial:%s, TLSChannelBinding:%t}",
		validity, length, alphabet, alg, material, o.TLSChannelBinding,
	)
}

// GoString redacts SharedSecret and TLSExporterMaterial for %#v formatting.
func (o Options) GoString() string {
	return o.String()
}

// TOTPs holds the tokens of three adjacent time slots along with remaining
// validity time and window end (Unix seconds).
type TOTPs struct {
	Previous      string
	Current       string
	Next          string
	RemainingTime int64
	EndTime       int64
}

// String omits tokens so credentials do not leak into logs.
func (t TOTPs) String() string {
	return fmt.Sprintf("TOTPs{RemainingTime:%d, EndTime:%d, ...}", t.RemainingTime, t.EndTime)
}

// GoString omits tokens for %#v formatting.
func (t TOTPs) GoString() string {
	return t.String()
}

func utf16Length(s string) int {
	n := 0
	for _, r := range s {
		if r > 0xFFFF {
			n += 2
		} else {
			n++
		}
	}
	return n
}

func totpOfSlot(
	slot uint64,
	secretBytes []byte,
	totpLength int,
	alphabetRunes []rune,
	newHash func() hash.Hash,
	exporterMaterial []byte,
) string {
	var slotBytes [8]byte
	binary.BigEndian.PutUint64(slotBytes[:], slot)

	mac := hmac.New(newHash, secretBytes)
	mac.Write(slotBytes[:])
	digest := mac.Sum(nil)
	defer clear(digest)

	// TLS channel binding: a second HMAC over the first digest, keyed with the
	// exporter material, using the same hash algorithm. Empty material means
	// "no binding", never an HMAC with an empty key.
	if len(exporterMaterial) > 0 {
		cbMac := hmac.New(newHash, exporterMaterial)
		cbMac.Write(digest)
		bound := cbMac.Sum(nil)
		defer clear(bound)
		digest = bound
	}

	offset := int(digest[len(digest)-1] & 0x0F)
	digestLen := len(digest)
	alphabetLen := len(alphabetRunes)

	// Frozen format properties (spec section 4.2):
	//  * "% alphabetLen" keeps modulo bias (no rejection sampling).
	//  * "% digestLen" reads the hash as a ring buffer.
	var sb strings.Builder
	sb.Grow(totpLength)
	for i := 0; i < totpLength; i++ {
		sb.WriteRune(alphabetRunes[int(digest[(offset+i)%digestLen])%alphabetLen])
	}
	return sb.String()
}

// GenerateTOTPs generates previous, current, and next tokens for the current system time.
func GenerateTOTPs(opts Options) (TOTPs, error) {
	return GenerateTOTPsAt(opts, time.Now().UnixMilli())
}

// GenerateTOTPsAtTime generates previous, current, and next tokens for t.
func GenerateTOTPsAtTime(opts Options, t time.Time) (TOTPs, error) {
	return GenerateTOTPsAt(opts, t.UnixMilli())
}

// GenerateTOTPsAt generates previous, current, and next tokens for unixTimestampMillis.
func GenerateTOTPsAt(opts Options, unixTimestampMillis int64) (TOTPs, error) {
	if !utf8.ValidString(opts.SharedSecret) {
		return TOTPs{}, &TotpError{Message: "The given shared secret must be valid Unicode!"}
	}

	sharedSecret := TrimWhitespace(opts.SharedSecret)
	if sharedSecret == "" {
		return TOTPs{}, &TotpError{Message: ErrMsgSecretEmpty}
	}
	if ContainsWhitespace(sharedSecret) {
		return TOTPs{}, &TotpError{Message: ErrMsgSecretWhitespace}
	}
	if utf16Length(sharedSecret) < 16 {
		return TOTPs{}, &TotpError{Message: ErrMsgSecretShort}
	}

	validitySeconds := DefaultValiditySeconds
	if opts.ValidityTime != nil {
		d := *opts.ValidityTime
		if d <= 0 || d%time.Second != 0 {
			return TOTPs{}, &TotpError{Message: ErrMsgValidity}
		}
		validitySeconds = int64(d / time.Second)
	}

	totpLength := DefaultTOTPLength
	if opts.TOTPLength != nil {
		totpLength = *opts.TOTPLength
		if totpLength < 4 || totpLength > 255 {
			return TOTPs{}, &TotpError{Message: ErrMsgLength}
		}
	}

	if unixTimestampMillis < 0 {
		return TOTPs{}, &TotpError{Message: ErrMsgTimestamp}
	}

	alg := DefaultHashAlgorithm
	if opts.HashAlgorithm != nil {
		alg = *opts.HashAlgorithm
	}
	newHash, err := alg.hashFunc()
	if err != nil {
		return TOTPs{}, err
	}

	rawAlphabet := DefaultAlphabet
	if opts.Alphabet != nil {
		rawAlphabet = *opts.Alphabet
	}
	if !utf8.ValidString(rawAlphabet) {
		return TOTPs{}, &TotpError{Message: "The given alphabet must be valid Unicode!"}
	}

	alphabet := TrimWhitespace(rawAlphabet)
	if alphabet == "" {
		return TOTPs{}, &TotpError{Message: ErrMsgAlphabetEmpty}
	}
	if utf16Length(alphabet) < 4 {
		return TOTPs{}, &TotpError{Message: ErrMsgAlphabetSize}
	}

	alphabetRunes := []rune(alphabet)
	seen := make(map[rune]struct{}, len(alphabetRunes))
	for _, r := range alphabetRunes {
		if r > 0xFFFF || (r >= 0xD800 && r <= 0xDFFF) {
			return TOTPs{}, &TotpError{Message: ErrMsgAlphabetBMP}
		}
	}
	for _, r := range alphabetRunes {
		if _, dup := seen[r]; dup {
			return TOTPs{}, &TotpError{Message: ErrMsgAlphabetDup}
		}
		seen[r] = struct{}{}
	}
	if ContainsWhitespace(alphabet) {
		return TOTPs{}, &TotpError{Message: ErrMsgAlphabetWS}
	}

	secretBytes := []byte(sharedSecret)
	defer clear(secretBytes)

	unixTime := unixTimestampMillis / 1000
	slot := uint64(unixTime / validitySeconds)
	remainingTime := validitySeconds - (unixTime % validitySeconds)
	endTime := unixTime + remainingTime

	return TOTPs{
		// Unsigned 64-bit wraparound is part of the frozen format: at slot 0,
		// previous slot is 2^64 - 1.
		Previous:      totpOfSlot(slot-1, secretBytes, totpLength, alphabetRunes, newHash, opts.TLSExporterMaterial),
		Current:       totpOfSlot(slot, secretBytes, totpLength, alphabetRunes, newHash, opts.TLSExporterMaterial),
		Next:          totpOfSlot(slot+1, secretBytes, totpLength, alphabetRunes, newHash, opts.TLSExporterMaterial),
		RemainingTime: remainingTime,
		EndTime:       endTime,
	}, nil
}
