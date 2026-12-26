# RivoCP Check (`check.rivocp.com`)

**Free, Zero-Dependency Go Mail, DNS, TLS, HTTP/3 & Blacklist Inspector for the [RivoCP](https://github.com/RivoCP/rivocp) Ecosystem — `v0.0.1`**

[![License](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Support](https://img.shields.io/badge/Support-donate.goover.dev-ff69b4?logo=ko-fi&logoColor=white)](https://donate.goover.dev)

---

## Features

- **10 Parallel Live Checks (`GET /api/v1/check/domain?domain=<host>&selector=default`):**
  - **Mail Authentication:** MX, SPF (RFC 7208 + duplicate detection), DKIM (RSA key-bit inspection), DMARC (RFC 7489), rDNS / PTR, MTA-STS (RFC 8461 DNS + live HTTPS policy), TLS-RPT (RFC 8460), and **8 live DNSBL Blacklists**.
  - **Web & Transport Security:** Live TLS 1.2/1.3 handshake & certificate expiry, HSTS, Clickjacking/X-Content-Type-Options headers, and HTTP/3 QUIC (`Alt-Svc`) detection.
- **Built-in Non-Relaying SMTP Test Receiver (`POST /api/v1/mailtest/session`):**
  - Generates disposable 30-minute test inboxes (`check-<id>@check.rivocp.com`), inspects Peer IP, PTR, HELO, `MAIL FROM`, and `DKIM-Signature` headers, and strictly rejects unknown recipients.
- **Security by Design:**
  - SSRF guard blocking all loopback, RFC 1918, CGNAT, link-local, and cloud-metadata IPs.
  - Per-IP rate limiting (`30 req/min`), security headers, non-root Debian 13 (`trixie-slim`) container.

## Quick Start

```bash
# Run locally
go run ./cmd/rivocp-check

# Run with Docker (Debian 13 Trixie)
docker compose up -d --build
```

## Contributors

See [CONTRIBUTORS.md](CONTRIBUTORS.md).

## License

Licensed under **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** — see [LICENSE](LICENSE).
