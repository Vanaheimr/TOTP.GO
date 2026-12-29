// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

package totp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"time"
)

// Config represents the Appendix B JSON configuration object of the token
// format specification.
type Config struct {
	SharedSecret      string
	ValidityTime      *int64
	Length            *int
	Alphabet          *string
	TLSChannelBinding *bool
	HashAlgorithm     *HashAlgorithm
}

// String redacts SharedSecret so secrets do not leak into logs.
func (c Config) String() string {
	return fmt.Sprintf(
		"Config{SharedSecret:<redacted>, ValidityTime:%v, Length:%v, Alphabet:%v, TLSChannelBinding:%v, HashAlgorithm:%v}",
		c.ValidityTime, c.Length, c.Alphabet, c.TLSChannelBinding, c.HashAlgorithm,
	)
}

// GoString redacts SharedSecret for %#v formatting.
func (c Config) GoString() string {
	return c.String()
}

// ToOptions converts this Config into Options, optionally attaching TLS exporter material.
func (c Config) ToOptions(tlsExporterMaterial ...[]byte) Options {
	opts := NewOptions(c.SharedSecret)
	if c.ValidityTime != nil {
		d := time.Duration(*c.ValidityTime) * time.Second
		opts.ValidityTime = &d
	}
	if c.Length != nil {
		l := *c.Length
		opts.TOTPLength = &l
	}
	if c.Alphabet != nil {
		a := *c.Alphabet
		opts.Alphabet = &a
	}
	if c.HashAlgorithm != nil {
		alg := *c.HashAlgorithm
		opts.HashAlgorithm = &alg
	}
	if c.TLSChannelBinding != nil {
		opts.TLSChannelBinding = *c.TLSChannelBinding
	}
	if len(tlsExporterMaterial) > 0 && len(tlsExporterMaterial[0]) > 0 {
		opts.TLSExporterMaterial = tlsExporterMaterial[0]
	}
	return opts
}

type canonicalConfigJSON struct {
	SharedSecret      string         `json:"sharedSecret"`
	ValidityTime      *int64         `json:"validityTime,omitempty"`
	Length            *int           `json:"length,omitempty"`
	Alphabet          *string        `json:"alphabet,omitempty"`
	TLSChannelBinding *bool          `json:"tlsChannelBinding,omitempty"`
	HashAlgorithm     *HashAlgorithm `json:"hashAlgorithm,omitempty"`
}

// MarshalJSON serializes Config into the canonical Appendix B JSON format.
func (c Config) MarshalJSON() ([]byte, error) {
	return json.Marshal(canonicalConfigJSON{
		SharedSecret:      c.SharedSecret,
		ValidityTime:      c.ValidityTime,
		Length:            c.Length,
		Alphabet:          c.Alphabet,
		TLSChannelBinding: c.TLSChannelBinding,
		HashAlgorithm:     c.HashAlgorithm,
	})
}

func parseJSONPositiveInt64(raw json.RawMessage) (int64, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var tok any
	if err := dec.Decode(&tok); err != nil {
		return 0, &TotpError{Message: ErrMsgValidity}
	}
	num, ok := tok.(json.Number)
	if !ok {
		return 0, &TotpError{Message: ErrMsgValidity}
	}
	if i, err := strconv.ParseInt(num.String(), 10, 64); err == nil {
		if i <= 0 {
			return 0, &TotpError{Message: ErrMsgValidity}
		}
		return i, nil
	}
	// Older Hermod deployments wrote TimeSpan.TotalSeconds as a JSON float (e.g. 30.0).
	f, err := strconv.ParseFloat(num.String(), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f || f <= 0 || f > float64(math.MaxInt64) {
		return 0, &TotpError{Message: ErrMsgValidity}
	}
	return int64(f), nil
}

func isJSONNull(raw json.RawMessage) bool {
	return len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// UnmarshalJSON parses an Appendix B JSON configuration object, including the
// legacy "totpLength" alias (rejecting objects that contain both "length" and
// "totpLength").
func (c *Config) UnmarshalJSON(data []byte) error {
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil || rawMap == nil {
		return &TotpError{Message: "The given TOTP config must be a JSON object!"}
	}

	rawSecret, ok := rawMap["sharedSecret"]
	if !ok || isJSONNull(rawSecret) {
		return &TotpError{Message: ErrMsgSecretEmpty}
	}
	var secretStr string
	if err := json.Unmarshal(rawSecret, &secretStr); err != nil {
		return &TotpError{Message: ErrMsgSecretEmpty}
	}
	if ContainsAmbiguousWhitespace(secretStr) {
		return &TotpError{Message: ErrMsgSecretWhitespace}
	}
	sharedSecret := TrimWhitespace(secretStr)
	if sharedSecret == "" {
		return &TotpError{Message: ErrMsgSecretEmpty}
	}

	var validityTime *int64
	if rawValidity, exists := rawMap["validityTime"]; exists && !isJSONNull(rawValidity) {
		v, err := parseJSONPositiveInt64(rawValidity)
		if err != nil {
			return err
		}
		validityTime = &v
	}

	rawLen, hasLen := rawMap["length"]
	hasLen = hasLen && !isJSONNull(rawLen)
	rawLegacyLen, hasLegacyLen := rawMap["totpLength"]
	hasLegacyLen = hasLegacyLen && !isJSONNull(rawLegacyLen)

	if hasLen && hasLegacyLen {
		return &TotpError{Message: "The given JSON object must not contain both 'length' and 'totpLength'!"}
	}

	var length *int
	if hasLen || hasLegacyLen {
		chosen := rawLen
		if hasLegacyLen {
			chosen = rawLegacyLen
		}
		var l int
		if err := json.Unmarshal(chosen, &l); err != nil || l < 4 || l > 255 {
			return &TotpError{Message: ErrMsgLength}
		}
		length = &l
	}

	var alphabet *string
	if rawAlpha, exists := rawMap["alphabet"]; exists && !isJSONNull(rawAlpha) {
		var a string
		if err := json.Unmarshal(rawAlpha, &a); err != nil {
			return &TotpError{Message: "The given alphabet must be a string!"}
		}
		alphabet = &a
	}

	var tlsBinding *bool
	if rawBinding, exists := rawMap["tlsChannelBinding"]; exists && !isJSONNull(rawBinding) {
		var b bool
		if err := json.Unmarshal(rawBinding, &b); err != nil {
			return &TotpError{Message: "The tlsChannelBinding field must be a boolean!"}
		}
		tlsBinding = &b
	}

	var hashAlg *HashAlgorithm
	if rawAlg, exists := rawMap["hashAlgorithm"]; exists && !isJSONNull(rawAlg) {
		var alg HashAlgorithm
		if err := json.Unmarshal(rawAlg, &alg); err != nil {
			return &TotpError{Message: ErrMsgHashAlgorithm}
		}
		hashAlg = &alg
	}

	*c = Config{
		SharedSecret:      sharedSecret,
		ValidityTime:      validityTime,
		Length:            length,
		Alphabet:          alphabet,
		TLSChannelBinding: tlsBinding,
		HashAlgorithm:     hashAlg,
	}
	return nil
}

// ParseConfigJSON parses an Appendix B JSON string into a Config.
func ParseConfigJSON(jsonText string) (Config, error) {
	var cfg Config
	if err := json.Unmarshal([]byte(jsonText), &cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}
