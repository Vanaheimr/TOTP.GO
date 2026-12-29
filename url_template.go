// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

package totp

import (
	"strings"
	"time"
)

// URLTemplateValues holds optional OCPP 2.1 / Open Charging Cloud placeholder
// values for ProcessURLTemplate and GenerateURL.
type URLTemplateValues struct {
	Version           string
	ChargingStationID string
	EVSEID            string
	ConnectorID       string
	EVRoamingEVSEID   string
	MaxPower          string
	MaxEnergy         string
	MaxTime           string
	MaxSoC            string
	MaxCost           string
	TariffID          string
	ChargingProfile   string
	EndTime           string
	UILanguage        string
	Currency          string
	Signature         string
}

// URLResult holds the expanded dynamic URL together with the token's remaining
// validity time and window end (Unix seconds).
type URLResult struct {
	Current       string
	RemainingTime int64
	EndTime       int64
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func replaceCaseInsensitive(text, placeholder, replacement string) string {
	pLen := len(placeholder)
	if pLen == 0 || len(text) < pLen {
		return text
	}

	var sb strings.Builder
	last := 0
	for i := 0; i <= len(text)-pLen; {
		if asciiEqualFold(text[i:i+pLen], placeholder) {
			if last == 0 && sb.Len() == 0 {
				sb.Grow(len(text))
			}
			sb.WriteString(text[last:i])
			sb.WriteString(replacement)
			i += pLen
			last = i
		} else {
			i++
		}
	}
	if last == 0 {
		return text
	}
	sb.WriteString(text[last:])
	return sb.String()
}

// ProcessURLTemplate substitutes {TOTP} and optional OCPP / Open Charging Cloud
// placeholders case-insensitively.
func ProcessURLTemplate(urlTemplate, token string, values *URLTemplateValues) string {
	var v URLTemplateValues
	if values != nil {
		v = *values
	}

	pairs := [][2]string{
		{"{TOTP}", token},
		{"{version}", v.Version},
		{"{chargingstationid}", v.ChargingStationID},
		{"{evseId}", v.EVSEID},
		{"{evse}", v.EVSEID},
		{"{connectorId}", v.ConnectorID},
		{"{evRoamingEVSEId}", v.EVRoamingEVSEID},
		{"{roamingevseid}", v.EVRoamingEVSEID},
		{"{maxPower}", v.MaxPower},
		{"{maxEnergy}", v.MaxEnergy},
		{"{maxTime}", v.MaxTime},
		{"{maxSoC}", v.MaxSoC},
		{"{maxCost}", v.MaxCost},
		{"{tariffId}", v.TariffID},
		{"{chargingProfile}", v.ChargingProfile},
		{"{endTime}", v.EndTime},
		{"{uiLanguage}", v.UILanguage},
		{"{currency}", v.Currency},
		{"{signature}", v.Signature},
	}

	result := urlTemplate
	for _, pair := range pairs {
		result = replaceCaseInsensitive(result, pair[0], pair[1])
	}
	return result
}

// GenerateURL generates the current TOTP for the current system time and
// substitutes it into urlTemplate.
func GenerateURL(urlTemplate string, opts Options, values *URLTemplateValues) (URLResult, error) {
	return GenerateURLAt(urlTemplate, opts, time.Now().UnixMilli(), values)
}

// GenerateURLAt generates the current TOTP at unixTimestampMillis and
// substitutes it into urlTemplate.
func GenerateURLAt(urlTemplate string, opts Options, unixTimestampMillis int64, values *URLTemplateValues) (URLResult, error) {
	totps, err := GenerateTOTPsAt(opts, unixTimestampMillis)
	if err != nil {
		return URLResult{}, err
	}
	return URLResult{
		Current:       ProcessURLTemplate(urlTemplate, totps.Current, values),
		RemainingTime: totps.RemainingTime,
		EndTime:       totps.EndTime,
	}, nil
}
