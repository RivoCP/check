package smtpreceiver

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

type MailTestSession struct {
	ID         string     `json:"id"`
	Address    string     `json:"address"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	Received   bool       `json:"received"`
	ReceivedAt *time.Time `json:"received_at,omitempty"`
	PeerIP     string     `json:"peer_ip,omitempty"`
	PeerPTR    string     `json:"peer_ptr,omitempty"`
	HELO       string     `json:"helo,omitempty"`
	MailFrom   string     `json:"mail_from,omitempty"`
	Subject    string     `json:"subject,omitempty"`
	HasDKIM    bool       `json:"has_dkim"`
	DKIMDomain string     `json:"dkim_domain,omitempty"`
	RawHeaders string     `json:"raw_headers,omitempty"`
}

type Store struct {
	mu       sync.RWMutex
	domain   string
	sessions map[string]*MailTestSession
}

func NewStore(domain string) *Store {
	return &Store{
		domain:   strings.ToLower(strings.TrimSpace(domain)),
		sessions: make(map[string]*MailTestSession),
	}
}

func (s *Store) Create() *MailTestSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()

	b := make([]byte, 5)
	_, _ = rand.Read(b)
	id := "check-" + hex.EncodeToString(b)
	now := time.Now().UTC()
	sess := &MailTestSession{
		ID:        id,
		Address:   fmt.Sprintf("%s@%s", id, s.domain),
		CreatedAt: now,
		ExpiresAt: now.Add(30 * time.Minute),
	}
	s.sessions[id] = sess
	return sess
}

func (s *Store) Get(id string) (*MailTestSession, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[strings.ToLower(strings.TrimSpace(id))]
	if !ok || time.Now().UTC().After(sess.ExpiresAt) {
		return nil, false
	}
	cp := *sess
	return &cp, true
}

func (s *Store) pruneLocked() {
	now := time.Now().UTC()
	for k, v := range s.sessions {
		if now.After(v.ExpiresAt) {
			delete(s.sessions, k)
		}
	}
}

// ListenAndServe starts a minimal, non-relaying SMTP test receiver on addr (e.g. ":2525" or ":25").
func ListenAndServe(ctx context.Context, addr, hostname string, store *Store) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	log.Printf("SMTP test receiver listening on %s (host: %s)", addr, hostname)

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				continue
			}
		}
		go handleConn(conn, hostname, store)
	}
}

func handleConn(conn net.Conn, hostname string, store *Store) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	peerIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	w := bufio.NewWriter(conn)
	r := bufio.NewScanner(conn)
	r.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)

	writeLine := func(s string) {
		_, _ = w.WriteString(s + "\r\n")
		_ = w.Flush()
	}

	writeLine("220 " + hostname + " ESMTP RivoCP Check Receiver")

	var helo, mailFrom, targetID string
	for r.Scan() {
		line := strings.TrimRight(r.Text(), "\r\n")
		upper := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(upper, "EHLO "):
			helo = strings.TrimSpace(line[5:])
			writeLine("250-" + hostname)
			writeLine("250-SIZE 2097152")
			writeLine("250 8BITMIME")
		case strings.HasPrefix(upper, "HELO "):
			helo = strings.TrimSpace(line[5:])
			writeLine("250 " + hostname)
		case strings.HasPrefix(upper, "MAIL FROM:"):
			rawFrom := strings.TrimSpace(line[10:])
			if lt := strings.IndexByte(rawFrom, '<'); lt >= 0 {
				if gt := strings.IndexByte(rawFrom[lt+1:], '>'); gt >= 0 {
					rawFrom = rawFrom[lt+1 : lt+1+gt]
				}
			} else if sp := strings.IndexByte(rawFrom, ' '); sp >= 0 {
				rawFrom = rawFrom[:sp]
			}
			mailFrom = strings.TrimSpace(rawFrom)
			writeLine("250 2.1.0 Ok")
		case strings.HasPrefix(upper, "RCPT TO:"):
			rawRcpt := strings.TrimSpace(line[8:])
			if lt := strings.IndexByte(rawRcpt, '<'); lt >= 0 {
				if gt := strings.IndexByte(rawRcpt[lt+1:], '>'); gt >= 0 {
					rawRcpt = rawRcpt[lt+1 : lt+1+gt]
				}
			} else if sp := strings.IndexByte(rawRcpt, ' '); sp >= 0 {
				rawRcpt = rawRcpt[:sp]
			}
			rcpt := strings.ToLower(strings.TrimSpace(rawRcpt))
			local := strings.SplitN(rcpt, "@", 2)[0]
			if _, ok := store.Get(local); !ok {
				writeLine("550 5.1.1 Unknown test inbox (no open relay)")
				continue
			}
			targetID = local
			writeLine("250 2.1.5 Ok")
		case upper == "DATA":
			if targetID == "" {
				writeLine("503 5.5.1 Need RCPT TO first")
				continue
			}
			writeLine("354 End data with <CR><LF>.<CR><LF>")
			var headers []string
			inHeaders := true
			for r.Scan() {
				dl := strings.TrimRight(r.Text(), "\r\n")
				if dl == "." {
					break
				}
				if inHeaders {
					if dl == "" {
						inHeaders = false
						continue
					}
					if len(headers) < 120 {
						headers = append(headers, dl)
					}
				}
			}
			recordReceived(store, targetID, peerIP, helo, mailFrom, strings.Join(headers, "\n"))
			writeLine("250 2.0.0 Ok: test email analyzed")
		case upper == "RSET":
			mailFrom, targetID = "", ""
			writeLine("250 2.0.0 Ok")
		case upper == "QUIT":
			writeLine("221 2.0.0 Bye")
			return
		default:
			writeLine("250 Ok")
		}
	}
}

func recordReceived(store *Store, id, peerIP, helo, mailFrom, rawHeaders string) {
	now := time.Now().UTC()
	var ptr string
	if names, err := net.LookupAddr(peerIP); err == nil && len(names) > 0 {
		ptr = strings.TrimSuffix(strings.ToLower(names[0]), ".")
	}
	var subject, dkimDom string
	hasDKIM := false
	for _, line := range strings.Split(rawHeaders, "\n") {
		low := strings.ToLower(line)
		if strings.HasPrefix(low, "subject:") && subject == "" {
			subject = strings.TrimSpace(line[8:])
		}
		if strings.HasPrefix(low, "dkim-signature:") {
			hasDKIM = true
		}
		if hasDKIM && dkimDom == "" && strings.Contains(low, "d=") {
			if idx := strings.Index(low, "d="); idx >= 0 {
				rest := line[idx+2:]
				if semi := strings.IndexByte(rest, ';'); semi >= 0 {
					dkimDom = strings.TrimSpace(rest[:semi])
				}
			}
		}
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	if sess, ok := store.sessions[id]; ok {
		sess.Received = true
		sess.ReceivedAt = &now
		sess.PeerIP = peerIP
		sess.PeerPTR = ptr
		sess.HELO = helo
		sess.MailFrom = mailFrom
		sess.Subject = subject
		sess.HasDKIM = hasDKIM
		sess.DKIMDomain = dkimDom
		sess.RawHeaders = rawHeaders
	}
}
