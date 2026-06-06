# go-ms-wcce

Go implementation of the core protocol types, constants, algorithms, and server-side processing rules from the **Windows Client Certificate Enrollment Protocol** ([MS-WCCE](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/)).

This module provides the building blocks for implementing a WCCE-compatible certificate authority or enrollment service. It does **not** include a transport layer (DCOM/RPC); your backend CA plugs in via the types and processing logic.

## Package Layout

| Package | Description |
|---------|-------------|
| `wcce` (root) | Core types: `CERTTRANSBLOB`, `CATRANSPROP`, disposition constants |
| `wcce/template` | Certificate template ADM struct and processing rules (§3.1.2) |
| `wcce/server` | Server ADM types (request table, signing cert table, CRL table, config), authority validation, standalone CA processing |

## Key Features

- **OID constants** — all protocol OIDs from the spec
- **Flag constants** — `dwFlags` layout, `CT_FLAG_*`, private key flags, certificate name flags, CA property IDs
- **CN sanitization** — complete algorithm (§3.1.1.4.1.1) with disallowed-character replacement and rotate-left hash
- **Request helpers** — request type enum, `dwFlags` parsing, format support matrix
- **Certificate template types** — full ADM fields with processing rule helpers
- **Server ADM** — request table, signing cert table, CRL table, configuration list

## Usage

```go
import "github.com/exonical/go-ms-wcce"

// Sanitize a CA common name
short := wcce.SanitizeCN("My Long CA Name With Special Characters!")

// Parse dwFlags from a request
parsed := wcce.ParseDwFlags(0x00000100)

// Check disposition
if disp == wcce.CRDispIssued {
    // certificate was issued
}
```

## Go Version

Requires Go 1.26.1+.

## License

See LICENSE file.
