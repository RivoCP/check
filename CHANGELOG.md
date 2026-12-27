# Changelog

All notable changes to **RivoCP Check** (`check.rivocp.com`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Added
- **Full 20-Point Mail & Website Security Inspector (`internal/checker/checker.go`, `cmd/rivocp-check/web/index.html`):**
  - **12 E-Mail & Deliverability Checks:** Added live **Mail-TLS / STARTTLS (Port 25)** handshake verification, **DANE / TLSA (RFC 7672)** cryptographic SHA-256 SPKI hash verification against the live STARTTLS certificate + DNSSEC `AD` validation, **DNSSEC Validation**, **BIMI (`default._bimi`)**, **Forward-Confirmed rDNS (FCrDNS)**, duplicate DMARC detection, and MTA-STS mode (`testing` vs `enforce`) reporting.
  - **8 Website, TLS & Security Checks:** Added **DNS A / AAAA (IPv4 & IPv6 Dual-Stack)**, **HTTPS / TLS Certificate** (TLS version, key algorithm ECDSA/RSA, cipher suite, issuer, days valid), **HTTP → HTTPS Redirect (Port 80)**, **HTTP/2 & HTTP/3 (QUIC)**, **HSTS (`max-age`)**, **Security Headers (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)**, **CAA Record (RFC 8659)**, and **Compression (`br`/`zstd`/`gzip`) & TTFB** — each with actionable improvement hints.
  - **Separated Mail & Website UI Sections + Filter Bar:** Split the report into dedicated **E-Mail & Deliverability (12)** and **Website, TLS & Security (8)** sections with per-category sub-scores/grades and 1-click filters (`Alle`, `Tipps & Probleme`, `Nur E-Mail`, `Nur Website`).

### Changed
- **Strictly Separated Mail Check & Website Check (`internal/checker/checker.go`, `cmd/rivocp-check/main.go`, `web/index.html`):**
  - Added dedicated `/api/v1/check/mail` (`mode=mail`, 12 Mail checks only) and `/api/v1/check/web` (`mode=web`, 8 Website checks only) endpoints while keeping `/api/v1/check/domain` backwards-compatible.
  - Replaced the uneven 2-column card grid with a clean, single-column status-grouped audit list (**Critical / Warnings / Passed / Optional**) with collapsible long DNS records (e.g. CAA) for instant scannability.
  - Split the UI into 3 strictly separate top-level tabs (**✉️ E-Mail-Check**, **🌐 Webseiten-Check**, **📬 Live SMTP Test Inbox**) with independent forms, scores, grades, and quick-test chips so Mail-only and Website-only domains never penalize each other's scores.
- **Go 1.27 Toolchain (`go.mod`, `Dockerfile`):** Upgraded `RivoCP/check` to **Go 1.27** (`golang:1.27-trixie` builder).
- **Vibrant Modern Web UI & Auto-Polling Live SMTP Inbox (`cmd/rivocp-check/web/index.html`):**
  - Redesigned the web interface with a colorful aurora dark/light theme (cyan, violet, emerald, amber, and rose accents), animated SVG circular score gauge, 2-column color-coded audit cards, quick-test chips, and Light/Dark switcher.
  - Added automatic 2-second live polling, 1-click Copy Address, live countdown timer, SMTP health status indicator, and a full interactive Incoming Email Analysis Report (MAIL FROM, Subject, IP/rDNS/PTR match, HELO, DKIM signature, raw headers, and 1-click sender domain DNS audit).

### Added
- **Initial `v0.0.1` Go Service (`cmd/rivocp-check`, `internal/checker`, `internal/smtpreceiver`):**
  - 10 parallel live domain, mail, TLS, HTTP/3, security-header, and 8-DNSBL blacklist checks with 0–10 scoring (`GET /api/v1/check/domain`).
  - Optional non-relaying SMTP test inbox receiver (`POST /api/v1/mailtest/session`, `GET /api/v1/mailtest/session/{id}`) with 30-minute TTL.
  - Embedded TweakCN / Shadcn Dark Web UI, SSRF public-IP guard, per-IP rate limiting, and non-root Debian 13 (`trixie-slim`) multi-stage `Dockerfile`.
