# syntax=docker/dockerfile:1
FROM golang:1.24-trixie AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/rivocp-check ./cmd/rivocp-check

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tzdata && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -s /usr/sbin/nologin rivocp
COPY --from=builder /out/rivocp-check /usr/local/bin/rivocp-check
USER rivocp
EXPOSE 8080 2525
ENV PORT=8080 MAIL_DOMAIN=check.rivocp.com
ENTRYPOINT ["/usr/local/bin/rivocp-check"]
