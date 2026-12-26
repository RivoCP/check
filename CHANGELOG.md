# Changelog

All notable changes to **RivoCP Check** (`check.rivocp.com`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Added
- **Initial `v0.0.1` Go Service (`cmd/rivocp-check`, `internal/checker`, `internal/smtpreceiver`):**
  - 10 parallel live domain, mail, TLS, HTTP/3, security-header, and 8-DNSBL blacklist checks with 0–10 scoring (`GET /api/v1/check/domain`).
  - Optional non-relaying SMTP test inbox receiver (`POST /api/v1/mailtest/session`, `GET /api/v1/mailtest/session/{id}`) with 30-minute TTL.
  - Embedded TweakCN / Shadcn Dark Web UI, SSRF public-IP guard, per-IP rate limiting, and non-root Debian 13 (`trixie-slim`) multi-stage `Dockerfile`.
