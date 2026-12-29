# Changelog

All notable changes to **TOTP.GO** are documented in this file.

## [0.1.0] - 2026-12-29

### Added
- Initial Go 1.24+ zero-dependency implementation of the Open Charging Technology TOTP token format v1.0 and HTTP authentication binding v1.0 (`github.com/Vanaheimr/TOTP.GO`).
- Token generation (`GenerateTOTPs`, `GenerateTOTPsAt`, `GenerateTOTPsAtTime`) supporting `sha256`, `sha384`, `sha512`, `sha3-256`, `sha3-384`, and `sha3-512` via Go's standard library (`crypto/hmac`, `crypto/sha256`, `crypto/sha512`, `crypto/sha3`).
- Constant-time three-slot verification (`VerifyTOTP`, `VerifyTOTPAt`, `VerifyTOTPAtTime`) with fail-closed `TLSChannelBinding` enforcement.
- Native RFC 8446 TLS v1.3 channel binding helpers (`TLSExporterMaterialOf`, `TLSExporterMaterialOfLength`, `TLSExporterMaterialOfConn`) over `crypto/tls.ConnectionState`.
- `Authorization: TOTP` formatting & strict RFC 9110 auth-param parsing (`FormatAuthorization`, `ParseAuthorization`).
- Standalone §6 `TOTP` request header formatting & parsing (`FormatHeader`, `ParseHeader`).
- Appendix B JSON configuration (`Config`, `ParseConfigJSON`, `ToOptions`) including legacy `totpLength` alias support.
- OCPP 2.1 / Open Charging Cloud URL template expansion (`ProcessURLTemplate`, `GenerateURL`, `GenerateURLAt`).
- Vendored canonical conformance test vectors (`tests/vectors/*.json`) and full unit, BMP whitespace, and live in-memory TLS 1.3 handshake tests.
