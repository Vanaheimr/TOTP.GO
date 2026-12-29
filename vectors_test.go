// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

package totp_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	totp "github.com/Vanaheimr/TOTP.GO"
)

type generationFile struct {
	Vectors []generationVector `json:"vectors"`
}

type generationVector struct {
	ID          string          `json:"id"`
	Description string          `json:"description"`
	Requires    []string        `json:"requires"`
	Input       generationInput `json:"input"`
	Expected    struct {
		Previous             string `json:"previous"`
		Current              string `json:"current"`
		Next                 string `json:"next"`
		RemainingTimeSeconds int64  `json:"remainingTimeSeconds"`
		EndTimeUnixSeconds   int64  `json:"endTimeUnixSeconds"`
	} `json:"expected"`
}

type generationInput struct {
	SharedSecret           string   `json:"sharedSecret"`
	UnixTimestampMillis    int64    `json:"unixTimestampMillis"`
	ValidityTimeSeconds    *float64 `json:"validityTimeSeconds"`
	TOTPLength             *float64 `json:"totpLength"`
	Alphabet               *string  `json:"alphabet"`
	HashAlgorithm          *string  `json:"hashAlgorithm"`
	TLSExporterMaterialHex *string  `json:"tlsExporterMaterialHex"`
}

type invalidFile struct {
	Vectors []struct {
		ID              string          `json:"id"`
		Description     string          `json:"description"`
		Input           generationInput `json:"input"`
		ExpectedError   string          `json:"expectedError"`
		NotApplicable   []string        `json:"notApplicable"`
		KnownDeviations []string        `json:"knownDeviations"`
	} `json:"vectors"`
}

type httpAuthFile struct {
	Vectors []struct {
		ID    string `json:"id"`
		Input struct {
			Login string `json:"login"`
			TOTP  string `json:"totp"`
		} `json:"input"`
		Expected struct {
			Header string `json:"header"`
		} `json:"expected"`
	} `json:"vectors"`
	ParseVectors []struct {
		ID       string `json:"id"`
		Header   string `json:"header"`
		Expected struct {
			Login string `json:"login"`
			TOTP  string `json:"totp"`
		} `json:"expected"`
	} `json:"parseVectors"`
	InvalidHeaders []struct {
		ID     string `json:"id"`
		Header string `json:"header"`
	} `json:"invalidHeaders"`
	InvalidInputs []struct {
		ID    string `json:"id"`
		Input struct {
			Login string `json:"login"`
			TOTP  string `json:"totp"`
		} `json:"input"`
	} `json:"invalidInputs"`
}

type httpHeaderFile struct {
	Vectors []struct {
		ID    string `json:"id"`
		Input struct {
			Type  uint8  `json:"type"`
			Value string `json:"value"`
		} `json:"input"`
		Expected struct {
			Header string `json:"header"`
		} `json:"expected"`
	} `json:"vectors"`
	ParseVectors []struct {
		ID       string `json:"id"`
		Header   string `json:"header"`
		Expected struct {
			Type  uint8  `json:"type"`
			Value string `json:"value"`
		} `json:"expected"`
	} `json:"parseVectors"`
	InvalidHeaders []struct {
		ID     string `json:"id"`
		Header string `json:"header"`
	} `json:"invalidHeaders"`
	InvalidInputs []struct {
		ID    string `json:"id"`
		Input struct {
			Type  uint8  `json:"type"`
			Value string `json:"value"`
		} `json:"input"`
	} `json:"invalidInputs"`
}

func loadVendoredJSON(t *testing.T, name string, target any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("tests", "vectors", name))
	if err != nil {
		t.Fatalf("failed to read vendored vector file %s: %v", name, err)
	}
	if err := json.Unmarshal(raw, target); err != nil {
		t.Fatalf("failed to decode %s: %v", name, err)
	}
}

func optionsFromInput(t *testing.T, inp generationInput) totp.Options {
	t.Helper()
	opts := totp.NewOptions(inp.SharedSecret)
	if inp.ValidityTimeSeconds != nil {
		d := time.Duration(math.Round(*inp.ValidityTimeSeconds * float64(time.Second)))
		opts.ValidityTime = &d
	}
	if inp.TOTPLength != nil {
		l := int(*inp.TOTPLength)
		opts.TOTPLength = &l
	}
	if inp.Alphabet != nil {
		a := *inp.Alphabet
		opts.Alphabet = &a
	}
	if inp.HashAlgorithm != nil {
		alg := totp.HashAlgorithm(*inp.HashAlgorithm)
		opts.HashAlgorithm = &alg
	}
	if inp.TLSExporterMaterialHex != nil {
		material, err := hex.DecodeString(*inp.TLSExporterMaterialHex)
		if err != nil {
			t.Fatalf("invalid hex exporter material %q: %v", *inp.TLSExporterMaterialHex, err)
		}
		opts.TLSExporterMaterial = material
	}
	return opts
}

func TestVendoredGenerationVectors(t *testing.T) {
	var file generationFile
	loadVendoredJSON(t, "totp-test-vectors.json", &file)
	if len(file.Vectors) < 30 {
		t.Fatalf("expected at least 30 generation vectors, got %d", len(file.Vectors))
	}

	for _, v := range file.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			got, err := totp.GenerateTOTPsAt(optionsFromInput(t, v.Input), v.Input.UnixTimestampMillis)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Previous != v.Expected.Previous {
				t.Errorf("previous = %q, want %q", got.Previous, v.Expected.Previous)
			}
			if got.Current != v.Expected.Current {
				t.Errorf("current = %q, want %q", got.Current, v.Expected.Current)
			}
			if got.Next != v.Expected.Next {
				t.Errorf("next = %q, want %q", got.Next, v.Expected.Next)
			}
			if got.RemainingTime != v.Expected.RemainingTimeSeconds {
				t.Errorf("remainingTime = %d, want %d", got.RemainingTime, v.Expected.RemainingTimeSeconds)
			}
			if got.EndTime != v.Expected.EndTimeUnixSeconds {
				t.Errorf("endTime = %d, want %d", got.EndTime, v.Expected.EndTimeUnixSeconds)
			}
		})
	}
}

func TestVendoredInvalidInputVectors(t *testing.T) {
	var file invalidFile
	loadVendoredJSON(t, "totp-invalid-inputs.json", &file)
	if len(file.Vectors) < 15 {
		t.Fatalf("expected at least 15 invalid-input vectors, got %d", len(file.Vectors))
	}

	for _, v := range file.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			if slices.Contains(v.NotApplicable, "totp.go") {
				t.Skip("not representable in Go's typed API")
			}
			if v.Input.TOTPLength != nil && math.Trunc(*v.Input.TOTPLength) != *v.Input.TOTPLength {
				t.Skip("fractional length is not representable as int")
			}
			_, err := totp.GenerateTOTPsAt(optionsFromInput(t, v.Input), v.Input.UnixTimestampMillis)
			if err == nil {
				t.Fatalf("expected error %q, got nil", v.ExpectedError)
			}
			var totpErr *totp.TotpError
			if !errors.As(err, &totpErr) {
				t.Fatalf("expected *totp.TotpError, got %T (%v)", err, err)
			}
			if err.Error() != v.ExpectedError {
				t.Errorf("error = %q, want %q", err.Error(), v.ExpectedError)
			}
		})
	}
}

func TestVendoredHTTPAuthVectors(t *testing.T) {
	var file httpAuthFile
	loadVendoredJSON(t, "totp-http-auth-vectors.json", &file)

	for _, v := range file.Vectors {
		t.Run("roundtrip/"+v.ID, func(t *testing.T) {
			header, err := totp.FormatAuthorization(v.Input.Login, v.Input.TOTP)
			if err != nil {
				t.Fatalf("FormatAuthorization failed: %v", err)
			}
			if header != v.Expected.Header {
				t.Errorf("header = %q, want %q", header, v.Expected.Header)
			}
			parsed, err := totp.ParseAuthorization(header)
			if err != nil {
				t.Fatalf("ParseAuthorization failed: %v", err)
			}
			if parsed.Login != v.Input.Login || parsed.TOTP != v.Input.TOTP {
				t.Errorf("parsed = (%q, %q), want (%q, %q)", parsed.Login, parsed.TOTP, v.Input.Login, v.Input.TOTP)
			}
		})
	}

	for _, v := range file.ParseVectors {
		t.Run("parse/"+v.ID, func(t *testing.T) {
			parsed, err := totp.ParseAuthorization(v.Header)
			if err != nil {
				t.Fatalf("ParseAuthorization failed: %v", err)
			}
			if parsed.Login != v.Expected.Login || parsed.TOTP != v.Expected.TOTP {
				t.Errorf("parsed = (%q, %q), want (%q, %q)", parsed.Login, parsed.TOTP, v.Expected.Login, v.Expected.TOTP)
			}
		})
	}

	for _, v := range file.InvalidHeaders {
		t.Run("reject/"+v.ID, func(t *testing.T) {
			_, err := totp.ParseAuthorization(v.Header)
			var authErr *totp.AuthorizationError
			if !errors.As(err, &authErr) {
				t.Fatalf("expected *totp.AuthorizationError for %q, got %v", v.Header, err)
			}
		})
	}

	for _, v := range file.InvalidInputs {
		t.Run("reject-input/"+v.ID, func(t *testing.T) {
			_, err := totp.FormatAuthorization(v.Input.Login, v.Input.TOTP)
			var authErr *totp.AuthorizationError
			if !errors.As(err, &authErr) {
				t.Fatalf("expected *totp.AuthorizationError, got %v", err)
			}
		})
	}
}

func TestVendoredHTTPHeaderVectors(t *testing.T) {
	var file httpHeaderFile
	loadVendoredJSON(t, "totp-http-header-vectors.json", &file)

	for _, v := range file.Vectors {
		t.Run("roundtrip/"+v.ID, func(t *testing.T) {
			header, err := totp.FormatHeader(totp.HeaderType(v.Input.Type), v.Input.Value)
			if err != nil {
				t.Fatalf("FormatHeader failed: %v", err)
			}
			if header != v.Expected.Header {
				t.Errorf("header = %q, want %q", header, v.Expected.Header)
			}
			parsed, err := totp.ParseHeader(header)
			if err != nil {
				t.Fatalf("ParseHeader failed: %v", err)
			}
			if parsed.Type != totp.HeaderType(v.Input.Type) || parsed.Value != v.Input.Value {
				t.Errorf("parsed = (%d, %q), want (%d, %q)", parsed.Type, parsed.Value, v.Input.Type, v.Input.Value)
			}
		})
	}

	for _, v := range file.ParseVectors {
		t.Run("parse/"+v.ID, func(t *testing.T) {
			parsed, err := totp.ParseHeader(v.Header)
			if err != nil {
				t.Fatalf("ParseHeader failed: %v", err)
			}
			if parsed.Type != totp.HeaderType(v.Expected.Type) || parsed.Value != v.Expected.Value {
				t.Errorf("parsed = (%d, %q), want (%d, %q)", parsed.Type, parsed.Value, v.Expected.Type, v.Expected.Value)
			}
		})
	}

	for _, v := range file.InvalidHeaders {
		t.Run("reject/"+v.ID, func(t *testing.T) {
			_, err := totp.ParseHeader(v.Header)
			var hdrErr *totp.HeaderError
			if !errors.As(err, &hdrErr) {
				t.Fatalf("expected *totp.HeaderError for %q, got %v", v.Header, err)
			}
		})
	}

	for _, v := range file.InvalidInputs {
		t.Run("reject-input/"+v.ID, func(t *testing.T) {
			_, err := totp.FormatHeader(totp.HeaderType(v.Input.Type), v.Input.Value)
			var hdrErr *totp.HeaderError
			if !errors.As(err, &hdrErr) {
				t.Fatalf("expected *totp.HeaderError, got %v", err)
			}
		})
	}
}

func TestVendoredConfigVectors(t *testing.T) {
	var file struct {
		Vectors []struct {
			ID       string         `json:"id"`
			JSON     string         `json:"json"`
			Expected map[string]any `json:"expected"`
		} `json:"vectors"`
	}
	loadVendoredJSON(t, "totp-config-vectors.json", &file)
	if len(file.Vectors) < 10 {
		t.Fatalf("expected at least 10 config vectors, got %d", len(file.Vectors))
	}

	for _, v := range file.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			cfg, err := totp.ParseConfigJSON(v.JSON)
			if v.Expected == nil {
				if err == nil {
					t.Fatalf("expected error for %q, got %+v", v.JSON, cfg)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseConfigJSON failed: %v", err)
			}
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatalf("Marshal failed: %v", err)
			}
			var actual map[string]any
			if err := json.Unmarshal(raw, &actual); err != nil {
				t.Fatalf("Unmarshal failed: %v", err)
			}
			if !reflect.DeepEqual(actual, v.Expected) {
				t.Errorf("got %v, want %v", actual, v.Expected)
			}
		})
	}
}

func TestVendoredURLTemplateAndOCPPV1Vectors(t *testing.T) {
	type urlVector struct {
		ID        string                 `json:"id"`
		Template  string                 `json:"template"`
		Expected  string                 `json:"expected"`
		Params    totp.URLTemplateValues `json:"params"`
		Config    json.RawMessage        `json:"config"`
		Timestamp int64                  `json:"timestamp"`
	}
	var urlFile, ocppFile struct {
		Vectors []urlVector `json:"vectors"`
	}
	loadVendoredJSON(t, "totp-url-template-vectors.json", &urlFile)
	loadVendoredJSON(t, "totp-ocpp-v1-vectors.json", &ocppFile)
	if len(urlFile.Vectors) < 3 || len(ocppFile.Vectors) < 2 {
		t.Fatalf("unexpected vector counts: url=%d ocpp=%d", len(urlFile.Vectors), len(ocppFile.Vectors))
	}

	for _, v := range append(urlFile.Vectors, ocppFile.Vectors...) {
		t.Run(v.ID, func(t *testing.T) {
			cfg, err := totp.ParseConfigJSON(string(v.Config))
			if err != nil {
				t.Fatalf("ParseConfigJSON failed: %v", err)
			}
			res, err := totp.GenerateURLAt(v.Template, cfg.ToOptions(), v.Timestamp, &v.Params)
			if err != nil {
				t.Fatalf("GenerateURLAt failed: %v", err)
			}
			if res.Current != v.Expected {
				t.Errorf("URL = %q, want %q", res.Current, v.Expected)
			}
		})
	}
}
