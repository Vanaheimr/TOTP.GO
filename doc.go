// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTP.GO <https://github.com/Vanaheimr/TOTP.GO>
// SPDX-License-Identifier: Apache-2.0

// Package totp implements the Open Charging Technology TOTP token format v1.0
// and HTTP authentication binding v1.0 (as used in OCPP 2.1 dynamic QR codes,
// HTTP/WebSocket authentication, and OCPI token hardening).
//
// The library uses only the Go 1.24+ standard library (crypto/hmac, crypto/sha256,
// crypto/sha512, crypto/sha3, crypto/subtle, crypto/tls) with zero external
// dependencies.
//
// Sibling implementations held to the same canonical conformance vectors:
//   - TOTP.NET / Hermod (C#): https://github.com/Vanaheimr/TOTP.NET
//   - TOTP.TS (TypeScript):   https://github.com/Vanaheimr/TOTP.TS
//   - TOTP.RS (Rust):         https://github.com/Vanaheimr/TOTP.RS
//   - TOTP.PY (Python):       https://github.com/Vanaheimr/TOTP.PY
//   - Conformance suite:      https://github.com/Vanaheimr/TOTPConformanceTests
package totp
