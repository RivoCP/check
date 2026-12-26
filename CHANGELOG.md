# Changelog

All notable changes to **RivoCP Check** (`check.rivocp.com`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Changed
- **Vibrant Modern Web UI & Auto-Polling Live SMTP Inbox (`cmd/rivocp-check/web/index.html`):**
  - Redesigned the web interface with a colorful aurora dark/light theme (cyan, violet, emerald, amber, and rose accents), animated SVG circular score gauge, 2-column color-coded audit cards, quick-test chips, and Light/Dark switcher.
  - Added automatic 2-second live polling, 1-click Copy Address, live countdown timer, SMTP health status indicator, and a full interactive Incoming Email Analysis Report (MAIL FROM, Subject, IP/rDNS/PTR match, HELO, DKIM signature, raw headers, and 1-click sender domain DNS audit).

### Added
- **Initial `v0.0.1` Go Service (`cmd/rivocp-check`, `internal/checker`, `internal/smtpreceiver`):**
  - 10 parallel live domain, mail, TLS, HTTP/3, security-header, and 8-DNSBL blacklist checks with 0–10 scoring (`GET /api/v1/check/domain`).
  - Optional non-relaying SMTP test inbox receiver (`POST /api/v1/mailtest/session`, `GET /api/v1/mailtest/session/{id}`) with 30-minute TTL.
  - Embedded TweakCN / Shadcn Dark Web UI, SSRF public-IP guard, per-IP rate limiting, and non-root Debian 13 (`trixie-slim`) multi-stage `Dockerfile`.
