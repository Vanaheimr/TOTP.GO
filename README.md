# TOTP.GO

Go implementation of the **Open Charging Technology TOTP token format v1.0** and **HTTP authentication binding v1.0** (as used in OCPP 2.1 dynamic QR codes, HTTP/WebSocket authentication, and OCPI token hardening).

* **Zero external dependencies** — pure Go 1.24+ standard library (`crypto/hmac`, `crypto/sha256`, `crypto/sha512`, `crypto/sha3`, `crypto/subtle`, `crypto/tls`).
* **All six canonical hash algorithms** — `sha256`, `sha384`, `sha512`, `sha3-256`, `sha3-384`, `sha3-512`.
* **All three HTTP bindings & Appendix B config** — `Authorization: TOTP` (`FormatAuthorization` / `ParseAuthorization`), standalone `TOTP` request header (`FormatHeader` / `ParseHeader`), `Config` JSON marshaling (including legacy `totpLength`), and OCPP 2.1 URL template expansion (`ProcessURLTemplate` / `GenerateURL`).
* **Native TLS v1.3 channel binding** — derives RFC 8446 exporter material directly from `crypto/tls.ConnectionState` (`TLSExporterMaterialOf`, `TLSExporterMaterialOfConn`).
* **Cross-implementation conformance** — verified against the canonical test vectors alongside [TOTP.NET](https://github.com/Vanaheimr/TOTP.NET) / [Hermod](https://github.com/Vanaheimr/Hermod) (C#), [TOTP.TS](https://github.com/Vanaheimr/TOTP.TS) (TypeScript), [TOTP.RS](https://github.com/Vanaheimr/TOTP.RS) (Rust), and [TOTP.PY](https://github.com/Vanaheimr/TOTP.PY) (Python) in [TOTPConformanceTests](https://github.com/Vanaheimr/TOTPConformanceTests).

## Installation

```bash
go get github.com/Vanaheimr/TOTP.GO
```

Requires **Go 1.24+**.

## Quick start

### Generating & verifying tokens

```go
package main

import (
	"fmt"
	totp "github.com/Vanaheimr/TOTP.GO"
)

func main() {
	opts := totp.NewOptions("secure!Charging!")

	totps, err := totp.GenerateTOTPs(opts)
	if err != nil {
		panic(err)
	}
	fmt.Printf("remaining=%ds end=%d\n", totps.RemainingTime, totps.EndTime)

	ok, err := totp.VerifyTOTP(totps.Current, opts)
	if err != nil {
		panic(err)
	}
	fmt.Println("verified:", ok)
}
```

### `Authorization: TOTP` & standalone `TOTP` request header

```go
header, err := totp.FormatAuthorization("chargingstation-0001", totps.Current)
creds, err := totp.ParseAuthorization(header)

standalone, err := totp.FormatHeader(totp.HeaderTypeRaw, totps.Current)
parsed, err := totp.ParseHeader(standalone)
```

### TLS v1.3 channel binding

```go
material, err := totp.TLSExporterMaterialOfConn(tlsConn)
if err != nil {
	// Not TLS 1.3 or handshake incomplete -> fail closed
	return err
}

opts := totp.NewOptions("secure!Charging!").
	WithTLSChannelBinding(true).
	WithTLSExporterMaterial(material)

ok, err := totp.VerifyTOTP(creds.TOTP, opts)
```

### Configuration JSON (Appendix B) & URL templates

```go
cfg, err := totp.ParseConfigJSON(`{"sharedSecret":"secure!Charging!","validityTime":30,"length":12}`)
res, err := totp.GenerateURL("https://pay.example.org/{evseId}/{TOTP}", cfg.ToOptions(), &totp.URLTemplateValues{
	EVSEID: "DE*GEF*E1234*1",
})
```

## Testing

```bash
go vet ./...
go test -race -v ./...
```

## Specifications & sibling libraries

* Specifications & canonical test vectors: [OpenChargingTechnology/Whitepapers — TimeBasedOneTimePasswords](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/TimeBasedOneTimePasswords)
* Conformance suite: [Vanaheimr/TOTPConformanceTests](https://github.com/Vanaheimr/TOTPConformanceTests)
* Sibling libraries: [TOTP.NET](https://github.com/Vanaheimr/TOTP.NET) (C#), [TOTP.TS](https://github.com/Vanaheimr/TOTP.TS) (TypeScript), [TOTP.RS](https://github.com/Vanaheimr/TOTP.RS) (Rust), [TOTP.PY](https://github.com/Vanaheimr/TOTP.PY) (Python)

## License

Apache License 2.0 — see [LICENSE](LICENSE).
