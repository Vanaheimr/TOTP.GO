// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

package totp

import (
	"crypto/tls"
	"fmt"
)

const (
	// TLSExporterLabel is the frozen RFC 8446 section 7.5 exporter label for
	// TOTP TLS v1.3 channel binding (token format specification, section 6).
	TLSExporterLabel = "EXPORTER-Time-Based-One-Time-Password-v1"

	// TLSExporterLength is the RECOMMENDED length of the TLS exporter material in bytes (32).
	TLSExporterLength = 32
)

// TLSExporterMaterialOf derives TLSExporterLength (32) bytes of TLS v1.3
// exporter keying material from state for channel-bound TOTPs.
func TLSExporterMaterialOf(state tls.ConnectionState) ([]byte, error) {
	return TLSExporterMaterialOfLength(state, TLSExporterLength)
}

// TLSExporterMaterialOfLength derives length bytes of TLS v1.3 exporter keying
// material from state using TLSExporterLabel and an empty context.
//
// Returns a *TLSExporterError unless state negotiated TLS 1.3 and completed
// its handshake.
func TLSExporterMaterialOfLength(state tls.ConnectionState, length int) ([]byte, error) {
	if length <= 0 {
		return nil, &TLSExporterError{
			Message: "The length of the TLS exporter material must be a positive integer number of bytes!",
		}
	}

	if !state.HandshakeComplete {
		return nil, &TLSExporterError{
			Message: "TLS channel binding requires a completed TLS v1.3 handshake!",
		}
	}

	if state.Version != tls.VersionTLS13 {
		return nil, &TLSExporterError{
			Message: fmt.Sprintf("TLS channel binding requires TLS v1.3, but the connection uses %s!", tls.VersionName(state.Version)),
		}
	}

	// nil context = empty context under RFC 8446 section 7.5.
	material, err := state.ExportKeyingMaterial(TLSExporterLabel, nil, length)
	if err != nil {
		return nil, &TLSExporterError{
			Message: fmt.Sprintf("The TLS exporter material could not be derived: %v", err),
			Cause:   err,
		}
	}

	if len(material) != length {
		return nil, &TLSExporterError{
			Message: fmt.Sprintf("The TLS exporter returned %d bytes instead of the requested %d!", len(material), length),
		}
	}

	return material, nil
}

// TLSExporterMaterialOfConn derives TLSExporterLength (32) bytes of TLS v1.3
// exporter keying material from an established *tls.Conn.
func TLSExporterMaterialOfConn(conn *tls.Conn) ([]byte, error) {
	if conn == nil {
		return nil, &TLSExporterError{
			Message: "TLS channel binding requires a non-nil TLS connection!",
		}
	}
	return TLSExporterMaterialOf(conn.ConnectionState())
}
