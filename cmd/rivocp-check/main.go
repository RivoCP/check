package main

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/RivoCP/check/internal/checker"
	"github.com/RivoCP/check/internal/smtpreceiver"
)

//go:embed web/*
var webFS embed.FS

type rateBucket struct {
	count   int
	resetAt time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rateBucket
	limit   int
	window  time.Duration
}

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	return &rateLimiter{buckets: make(map[string]*rateBucket), limit: limit, window: window}
}

func (rl *rateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	b, ok := rl.buckets[ip]
	if !ok || now.After(b.resetAt) {
		rl.buckets[ip] = &rateBucket{count: 1, resetAt: now.Add(rl.window)}
		return true
	}
	if b.count >= rl.limit {
		return false
	}
	b.count++
	return true
}

func main() {
	port := envOr("PORT", "8080")
	mailDomain := envOr("MAIL_DOMAIN", "check.rivocp.com")
	smtpAddr := os.Getenv("SMTP_ADDR") // e.g. ":25" or ":2525" (optional)

	store := smtpreceiver.NewStore(mailDomain)
	limiter := newRateLimiter(30, time.Minute)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if smtpAddr != "" {
		go func() {
			if err := smtpreceiver.ListenAndServe(ctx, smtpAddr, mailDomain, store); err != nil {
				log.Printf("SMTP receiver stopped: %v", err)
			}
		}()
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":       "ok",
			"service":      "rivocp-check",
			"version":      "0.0.1",
			"mail_domain":  mailDomain,
			"smtp_enabled": smtpAddr != "",
		})
	})

	handleAudit := func(forcedMode string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !limiter.allow(clientIP(r)) {
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded (30 req/min)"})
				return
			}
			domain := r.URL.Query().Get("domain")
			selector := r.URL.Query().Get("selector")
			mode := forcedMode
			if mode == "" {
				mode = r.URL.Query().Get("mode")
			}
			auditCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			defer cancel()

			report, err := checker.RunDomainAuditWithMode(auditCtx, domain, selector, mode)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, report)
		}
	}

	mux.HandleFunc("GET /api/v1/check/domain", handleAudit(""))
	mux.HandleFunc("GET /api/v1/check/mail", handleAudit("mail"))
	mux.HandleFunc("GET /api/v1/check/web", handleAudit("web"))

	mux.HandleFunc("POST /api/v1/mailtest/session", func(w http.ResponseWriter, r *http.Request) {
		if !limiter.allow(clientIP(r)) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
			return
		}
		sess := store.Create()
		writeJSON(w, http.StatusCreated, sess)
	})

	mux.HandleFunc("GET /api/v1/mailtest/session/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		sess, ok := store.Get(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "session not found or expired"})
			return
		}
		writeJSON(w, http.StatusOK, sess)
	})

	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		log.Fatal(err)
	}
	mux.Handle("/", http.FileServer(http.FS(sub)))

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           withSecurityHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	log.Printf("RivoCP Check listening on :%s (domain: %s)", port, mailDomain)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func clientIP(r *http.Request) string {
	if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
		return cf
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}
