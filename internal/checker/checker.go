package checker

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	domainRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	selectorRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,63}$`)
	dmarcPolRe = regexp.MustCompile(`(?i)\bp=(none|quarantine|reject)\b`)
	dkimPubRe  = regexp.MustCompile(`(?i)\bp=([A-Za-z0-9+/=\s]+)`)
	maxAgeRe   = regexp.MustCompile(`(?i)max-age=(\d+)`)
)

type CheckItem struct {
	Key      string  `json:"key"`
	Category string  `json:"category"` // mail | web
	Label    string  `json:"label"`
	Status   string  `json:"status"` // pass | warn | fail | info
	Weight   float64 `json:"weight"`
	Earned   float64 `json:"earned"`
	Detail   string  `json:"detail"`
	Hint     string  `json:"hint,omitempty"`
}

type CategorySummary struct {
	Score    float64 `json:"score"`
	Grade    string  `json:"grade"`
	Passed   int     `json:"passed"`
	Warnings int     `json:"warnings"`
	Failed   int     `json:"failed"`
	Info     int     `json:"info"`
}

type DomainReport struct {
	Domain    string          `json:"domain"`
	Mode      string          `json:"mode"` // mail | web | all
	Selector  string          `json:"selector"`
	Score     float64         `json:"score"`
	MaxScore  float64         `json:"max_score"`
	Grade     string          `json:"grade"`
	Passed    int             `json:"passed"`
	Warnings  int             `json:"warnings"`
	Failed    int             `json:"failed"`
	Info      int             `json:"info"`
	Mail      CategorySummary `json:"mail"`
	Web       CategorySummary `json:"web"`
	IPv4      []string        `json:"ipv4"`
	IPv6      []string        `json:"ipv6"`
	MXHosts   []string        `json:"mx_hosts"`
	CheckedAt string          `json:"checked_at"`
	Duration  string          `json:"duration"`
	Checks    []CheckItem     `json:"checks"`
}

type dohResponse struct {
	Status int  `json:"Status"`
	AD     bool `json:"AD"`
	Answer []struct {
		Name string `json:"name"`
		Type int    `json:"type"`
		TTL  int    `json:"TTL"`
		Data string `json:"data"`
	} `json:"Answer"`
}

var dnsblZones = []struct {
	Name string
	Zone string
}{
	{"Spamhaus ZEN", "zen.spamhaus.org"},
	{"SpamCop", "bl.spamcop.net"},
	{"Barracuda", "b.barracudacentral.org"},
	{"SORBS", "dnsbl.sorbs.net"},
	{"UCEPROTECT L1", "dnsbl-1.uceprotect.net"},
	{"PSBL", "psbl.surriel.com"},
	{"Mailspike BL", "bl.mailspike.net"},
	{"Truncate", "truncate.gbudb.net"},
}

func NormalizeDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if idx := strings.IndexByte(d, '/'); idx >= 0 {
		d = d[:idx]
	}
	if idx := strings.IndexByte(d, ':'); idx >= 0 {
		d = d[:idx]
	}
	d = strings.TrimSuffix(d, ".")
	if d == "" || len(d) > 253 || net.ParseIP(d) != nil || !domainRe.MatchString(d) {
		return "", fmt.Errorf("invalid domain name")
	}
	return d, nil
}

func IsPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	// Block CGNAT 100.64.0.0/10
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return false
		}
	}
	return true
}

func scoreToGrade(score float64) string {
	switch {
	case score >= 9.5:
		return "A+"
	case score >= 8.5:
		return "A"
	case score >= 7.0:
		return "B"
	case score >= 5.0:
		return "C"
	default:
		return "F"
	}
}

func summarizeCategory(items []CheckItem, category string) CategorySummary {
	var maxScore, earned float64
	var sum CategorySummary
	for _, c := range items {
		if category != "" && c.Category != category {
			continue
		}
		maxScore += c.Weight
		earned += c.Earned
		switch c.Status {
		case "pass":
			sum.Passed++
		case "warn":
			sum.Warnings++
		case "fail":
			sum.Failed++
		case "info":
			sum.Info++
		}
	}
	if maxScore > 0 {
		sum.Score = float64(int((earned/maxScore)*100+0.5)) / 10.0
	}
	sum.Grade = scoreToGrade(sum.Score)
	return sum
}

func RunDomainAudit(ctx context.Context, rawDomain, rawSelector string) (*DomainReport, error) {
	return RunDomainAuditWithMode(ctx, rawDomain, rawSelector, "all")
}

func RunDomainAuditWithMode(ctx context.Context, rawDomain, rawSelector, rawMode string) (*DomainReport, error) {
	start := time.Now()
	domain, err := NormalizeDomain(rawDomain)
	if err != nil {
		return nil, err
	}
	selector := strings.TrimSpace(rawSelector)
	if !selectorRe.MatchString(selector) {
		selector = "default"
	}
	mode := strings.ToLower(strings.TrimSpace(rawMode))
	if mode != "mail" && mode != "web" {
		mode = "all"
	}
	doMail := mode == "mail" || mode == "all"
	doWeb := mode == "web" || mode == "all"

	resolver := &net.Resolver{}
	ips, _ := resolver.LookupIPAddr(ctx, domain)
	var ipv4s, ipv6s []string
	var primaryPublicIPv4 string
	for _, ipa := range ips {
		if !IsPublicIP(ipa.IP) {
			continue
		}
		if v4 := ipa.IP.To4(); v4 != nil {
			ipv4s = append(ipv4s, v4.String())
			if primaryPublicIPv4 == "" {
				primaryPublicIPv4 = v4.String()
			}
		} else {
			ipv6s = append(ipv6s, ipa.IP.String())
		}
	}

	// MX Lookup (only needed for mail or all mode)
	var mxRecs []*net.MX
	var mxHosts []string
	var mailIPv4 string
	primaryMX := ""
	if doMail {
		mxRecs, _ = resolver.LookupMX(ctx, domain)
		for _, mx := range mxRecs {
			host := strings.TrimSuffix(strings.ToLower(mx.Host), ".")
			if host != "" {
				mxHosts = append(mxHosts, host)
			}
		}
		if len(mxHosts) > 0 {
			primaryMX = mxHosts[0]
			if mIPs, err := resolver.LookupIPAddr(ctx, primaryMX); err == nil {
				for _, ipa := range mIPs {
					if v4 := ipa.IP.To4(); v4 != nil && IsPublicIP(v4) {
						mailIPv4 = v4.String()
						break
					}
				}
			}
		}
		if mailIPv4 == "" {
			mailIPv4 = primaryPublicIPv4
		}
	}

	// Pre-fetch HTTPS HEAD/GET once for web checks so we don't hit the origin 4 times
	var (
		webResp     *http.Response
		webRespErr  error
		webTTFB     time.Duration
		webRespOnce sync.Once
	)
	getWebResp := func() (*http.Response, time.Duration, error) {
		webRespOnce.Do(func() {
			if primaryPublicIPv4 == "" {
				webRespErr = fmt.Errorf("no public IPv4")
				return
			}
			client := safeHTTPClient(6 * time.Second)
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain+"/", nil)
			req.Header.Set("User-Agent", "RivoCP-Check/1.0 (+https://check.rivocp.com)")
			req.Header.Set("Accept-Encoding", "br, zstd, gzip")
			t0 := time.Now()
			resp, err := client.Do(req)
			webTTFB = time.Since(t0).Round(time.Millisecond)
			if err != nil {
				webRespErr = err
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			webResp = resp
		})
		return webResp, webTTFB, webRespErr
	}

	// Pre-fetch SMTP STARTTLS once so both Mail-TLS and DANE can verify the live SPKI hash
	var (
		smtpTLSState *tls.ConnectionState
		smtpTLSErr   error
		smtpTLSOnce  sync.Once
	)
	getSMTPTLS := func() (*tls.ConnectionState, error) {
		smtpTLSOnce.Do(func() {
			if primaryMX == "" || mailIPv4 == "" {
				smtpTLSErr = fmt.Errorf("no MX host resolved")
				return
			}
			smtpTLSState, smtpTLSErr = probeSMTPStartTLS(ctx, primaryMX, mailIPv4)
		})
		return smtpTLSState, smtpTLSErr
	}

	type task struct {
		fn func() CheckItem
	}
	var tasks []task
	if doMail {
		tasks = append(tasks,
			task{func() CheckItem { return checkMX(mxRecs) }},
			task{func() CheckItem { return checkSPF(ctx, resolver, domain) }},
			task{func() CheckItem { return checkDKIM(ctx, resolver, domain, selector) }},
			task{func() CheckItem { return checkDMARC(ctx, resolver, domain) }},
			task{func() CheckItem { return checkRDNS(ctx, resolver, mailIPv4, mxHosts) }},
			task{func() CheckItem { return checkMailTLS(primaryMX, getSMTPTLS) }},
			task{func() CheckItem { return checkDANE(ctx, primaryMX, getSMTPTLS) }},
			task{func() CheckItem { return checkMTASTS(ctx, resolver, domain) }},
			task{func() CheckItem { return checkTLSRPT(ctx, resolver, domain) }},
			task{func() CheckItem { return checkDNSSEC(ctx, domain) }},
			task{func() CheckItem { return checkBIMI(ctx, resolver, domain) }},
			task{func() CheckItem { return checkDNSBL(ctx, resolver, mailIPv4) }},
		)
	}
	if doWeb {
		tasks = append(tasks,
			task{func() CheckItem { return checkWebDNS(ipv4s, ipv6s) }},
			task{func() CheckItem { return checkHTTPSandTLS(ctx, domain, primaryPublicIPv4) }},
			task{func() CheckItem { return checkHTTPRedirect(ctx, domain, primaryPublicIPv4) }},
			task{func() CheckItem { return checkHTTPProtocols(getWebResp) }},
			task{func() CheckItem { return checkHSTS(getWebResp) }},
			task{func() CheckItem { return checkSecurityHeaders(getWebResp) }},
			task{func() CheckItem { return checkCAA(ctx, domain) }},
			task{func() CheckItem { return checkCompressionAndTTFB(getWebResp) }},
		)
	}

	results := make([]CheckItem, len(tasks))
	var wg sync.WaitGroup
	for i, t := range tasks {
		wg.Add(1)
		go func(idx int, fn func() CheckItem) {
			defer wg.Done()
			results[idx] = fn()
		}(i, t.fn)
	}

	wg.Wait()

	overall := summarizeCategory(results, "")
	mailSum := summarizeCategory(results, "mail")
	webSum := summarizeCategory(results, "web")

	return &DomainReport{
		Domain:    domain,
		Mode:      mode,
		Selector:  selector,
		Score:     overall.Score,
		MaxScore:  10.0,
		Grade:     overall.Grade,
		Passed:    overall.Passed,
		Warnings:  overall.Warnings,
		Failed:    overall.Failed,
		Info:      overall.Info,
		Mail:      mailSum,
		Web:       webSum,
		IPv4:      ipv4s,
		IPv6:      ipv6s,
		MXHosts:   mxHosts,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
		Duration:  time.Since(start).Round(time.Millisecond).String(),
		Checks:    results,
	}, nil
}

// queryDoH queries Cloudflare's public DoH JSON API for DNSSEC AD flag, TLSA, and CAA records.
func queryDoH(ctx context.Context, name, qtype string) (*dohResponse, error) {
	u := fmt.Sprintf("https://cloudflare-dns.com/dns-query?name=%s&type=%s", url.QueryEscape(name), url.QueryEscape(qtype))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	var out dohResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ===========================
// MAIL & DELIVERABILITY CHECKS
// ===========================

func checkMX(recs []*net.MX) CheckItem {
	if len(recs) == 0 {
		return CheckItem{Key: "mx", Category: "mail", Label: "MX Record", Status: "fail", Weight: 1.0, Detail: "No MX records found in DNS.", Hint: "Add an MX record pointing to your mail server hostname (e.g. 10 mail.example.com)."}
	}
	var parts []string
	for i, r := range recs {
		if i >= 3 {
			break
		}
		parts = append(parts, fmt.Sprintf("%d %s", r.Pref, strings.TrimSuffix(r.Host, ".")))
	}
	return CheckItem{Key: "mx", Category: "mail", Label: "MX Record", Status: "pass", Weight: 1.0, Earned: 1.0, Detail: strings.Join(parts, ", ")}
}

func checkSPF(ctx context.Context, r *net.Resolver, domain string) CheckItem {
	txts, _ := r.LookupTXT(ctx, domain)
	var spfs []string
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
			spfs = append(spfs, strings.TrimSpace(t))
		}
	}
	if len(spfs) == 0 {
		return CheckItem{Key: "spf", Category: "mail", Label: "SPF (RFC 7208)", Status: "fail", Weight: 1.5, Detail: "No SPF TXT record found.", Hint: "Publish a single TXT record: v=spf1 mx a -all (or include your mail server IP)."}
	}
	if len(spfs) > 1 {
		return CheckItem{Key: "spf", Category: "mail", Label: "SPF (RFC 7208)", Status: "fail", Weight: 1.5, Earned: 0.3, Detail: fmt.Sprintf("%d SPF records found (RFC 7208 allows only 1!).", len(spfs)), Hint: "Merge all duplicate v=spf1 TXT records into a single record."}
	}
	spf := spfs[0]
	if strings.Contains(spf, "+all") {
		return CheckItem{Key: "spf", Category: "mail", Label: "SPF (RFC 7208)", Status: "fail", Weight: 1.5, Earned: 0.2, Detail: spf, Hint: "Never use +all (allows anyone to spoof your domain). Change to -all or ~all."}
	}
	if !strings.Contains(spf, "-all") && !strings.Contains(spf, "~all") {
		return CheckItem{Key: "spf", Category: "mail", Label: "SPF (RFC 7208)", Status: "warn", Weight: 1.5, Earned: 1.0, Detail: spf, Hint: "End your SPF record with -all (strict) or ~all (softfail) to reject spoofed senders."}
	}
	return CheckItem{Key: "spf", Category: "mail", Label: "SPF (RFC 7208)", Status: "pass", Weight: 1.5, Earned: 1.5, Detail: spf}
}

func checkDKIM(ctx context.Context, r *net.Resolver, domain, selector string) CheckItem {
	host := fmt.Sprintf("%s._domainkey.%s", selector, domain)
	txts, _ := r.LookupTXT(ctx, host)
	for _, t := range txts {
		if strings.Contains(strings.ToLower(t), "v=dkim1") || strings.Contains(strings.ToLower(t), "p=") {
			bits := detectRSABitsFromDKIM(t)
			if bits > 0 && bits < 2048 {
				return CheckItem{Key: "dkim", Category: "mail", Label: fmt.Sprintf("DKIM (%s._domainkey)", selector), Status: "warn", Weight: 1.5, Earned: 1.0, Detail: fmt.Sprintf("%d-bit RSA key found at %s", bits, host), Hint: "Rotate your DKIM key to at least 2048-bit RSA (or Ed25519)."}
			}
			detail := fmt.Sprintf("Valid DKIM record at %s", host)
			if bits > 0 {
				detail = fmt.Sprintf("%d-bit RSA DKIM key active at %s", bits, host)
			}
			return CheckItem{Key: "dkim", Category: "mail", Label: fmt.Sprintf("DKIM (%s._domainkey)", selector), Status: "pass", Weight: 1.5, Earned: 1.5, Detail: detail}
		}
	}
	return CheckItem{Key: "dkim", Category: "mail", Label: fmt.Sprintf("DKIM (%s._domainkey)", selector), Status: "fail", Weight: 1.5, Detail: fmt.Sprintf("No DKIM TXT record at %s", host), Hint: "Publish your 2048-bit DKIM public key TXT record or test with the exact active selector."}
}

func detectRSABitsFromDKIM(txt string) int {
	m := dkimPubRe.FindStringSubmatch(txt)
	if len(m) < 2 {
		return 0
	}
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, m[1])
	der, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return 0
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return 0
	}
	if rsaPub, ok := pub.(*rsa.PublicKey); ok {
		return rsaPub.N.BitLen()
	}
	return 0
}

func checkDMARC(ctx context.Context, r *net.Resolver, domain string) CheckItem {
	txts, _ := r.LookupTXT(ctx, "_dmarc."+domain)
	var dmarcs []string
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
			dmarcs = append(dmarcs, strings.TrimSpace(t))
		}
	}
	if len(dmarcs) == 0 {
		return CheckItem{Key: "dmarc", Category: "mail", Label: "DMARC (RFC 7489)", Status: "fail", Weight: 1.5, Detail: fmt.Sprintf("No DMARC record at _dmarc.%s", domain), Hint: fmt.Sprintf("Add TXT _dmarc.%s: v=DMARC1; p=quarantine; rua=mailto:postmaster@%s", domain, domain)}
	}
	if len(dmarcs) > 1 {
		return CheckItem{Key: "dmarc", Category: "mail", Label: "DMARC (RFC 7489)", Status: "fail", Weight: 1.5, Earned: 0.3, Detail: fmt.Sprintf("%d DMARC records found (only 1 allowed!).", len(dmarcs)), Hint: "Remove duplicate _dmarc TXT records so only a single policy remains."}
	}
	t := dmarcs[0]
	pol := "none"
	if m := dmarcPolRe.FindStringSubmatch(t); len(m) >= 2 {
		pol = strings.ToLower(m[1])
	}
	if pol == "none" {
		return CheckItem{Key: "dmarc", Category: "mail", Label: "DMARC (RFC 7489)", Status: "warn", Weight: 1.5, Earned: 1.0, Detail: fmt.Sprintf("Policy: p=none · %s", t), Hint: "Upgrade DMARC policy from p=none to p=quarantine or p=reject for active spoofing protection."}
	}
	return CheckItem{Key: "dmarc", Category: "mail", Label: "DMARC (RFC 7489)", Status: "pass", Weight: 1.5, Earned: 1.5, Detail: fmt.Sprintf("Policy: p=%s · %s", pol, t)}
}

func checkRDNS(ctx context.Context, r *net.Resolver, mailIP string, mxHosts []string) CheckItem {
	if mailIP == "" {
		return CheckItem{Key: "rdns", Category: "mail", Label: "rDNS / PTR (FCrDNS)", Status: "warn", Weight: 1.0, Earned: 0.5, Detail: "No public IPv4 resolved for MX/domain.", Hint: "Ensure your MX hostname resolves to a public IPv4 address with a matching PTR record."}
	}
	names, err := r.LookupAddr(ctx, mailIP)
	if err != nil || len(names) == 0 {
		return CheckItem{Key: "rdns", Category: "mail", Label: "rDNS / PTR (FCrDNS)", Status: "fail", Weight: 1.0, Detail: fmt.Sprintf("No PTR record found for %s", mailIP), Hint: "Configure a Reverse DNS (PTR) record at your hosting provider matching your mail server hostname."}
	}
	ptr := strings.TrimSuffix(strings.ToLower(names[0]), ".")
	fwdIPs, _ := r.LookupHost(ctx, ptr)
	fcrdns := false
	for _, f := range fwdIPs {
		if f == mailIP {
			fcrdns = true
			break
		}
	}
	if !fcrdns {
		return CheckItem{Key: "rdns", Category: "mail", Label: "rDNS / PTR (FCrDNS)", Status: "warn", Weight: 1.0, Earned: 0.6, Detail: fmt.Sprintf("%s → %s (forward A record mismatch)", mailIP, ptr), Hint: fmt.Sprintf("Ensure an A record for %s points back to %s (Forward-Confirmed rDNS).", ptr, mailIP)}
	}
	return CheckItem{Key: "rdns", Category: "mail", Label: "rDNS / PTR (FCrDNS)", Status: "pass", Weight: 1.0, Earned: 1.0, Detail: fmt.Sprintf("%s ↔ %s (Forward-Confirmed)", mailIP, ptr)}
}

func probeSMTPStartTLS(ctx context.Context, mxHost, mailIP string) (*tls.ConnectionState, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(mailIP, "25"))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))

	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)
	readResp := func() (string, error) {
		var lines []string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return "", err
			}
			lines = append(lines, strings.TrimSpace(line))
			if len(line) < 4 || line[3] == ' ' {
				break
			}
		}
		return strings.Join(lines, "\n"), nil
	}

	if _, err := readResp(); err != nil {
		return nil, fmt.Errorf("banner read failed: %w", err)
	}
	_, _ = w.WriteString("EHLO check.rivocp.com\r\n")
	_ = w.Flush()
	ehloResp, err := readResp()
	if err != nil {
		return nil, fmt.Errorf("EHLO failed: %w", err)
	}
	if !strings.Contains(strings.ToUpper(ehloResp), "STARTTLS") {
		return nil, fmt.Errorf("MX server does not advertise STARTTLS")
	}

	_, _ = w.WriteString("STARTTLS\r\n")
	_ = w.Flush()
	stResp, err := readResp()
	if err != nil || !strings.HasPrefix(stResp, "220") {
		return nil, fmt.Errorf("STARTTLS rejected: %s", stResp)
	}

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: mxHost,
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("TLS handshake failed: %w", err)
	}
	state := tlsConn.ConnectionState()
	_, _ = tlsConn.Write([]byte("QUIT\r\n"))
	return &state, nil
}

func checkMailTLS(mxHost string, getSMTPTLS func() (*tls.ConnectionState, error)) CheckItem {
	if mxHost == "" {
		return CheckItem{Key: "mail_tls", Category: "mail", Label: "Mail-TLS / STARTTLS (Port 25)", Status: "warn", Weight: 1.0, Earned: 0.0, Detail: "Skipped (no MX host found).", Hint: "Configure an MX record and enable STARTTLS (TLS 1.2/1.3) on Postfix/SMTP."}
	}
	state, err := getSMTPTLS()
	if err != nil {
		return CheckItem{Key: "mail_tls", Category: "mail", Label: "Mail-TLS / STARTTLS (Port 25)", Status: "fail", Weight: 1.0, Earned: 0.0, Detail: fmt.Sprintf("%s: %v", mxHost, err), Hint: "Enable STARTTLS with a valid Let's Encrypt TLS 1.2/1.3 certificate matching your MX hostname on port 25."}
	}
	tlsVer := tlsVersionName(state.Version)
	if len(state.PeerCertificates) == 0 {
		return CheckItem{Key: "mail_tls", Category: "mail", Label: "Mail-TLS / STARTTLS (Port 25)", Status: "fail", Weight: 1.0, Detail: "No certificate presented during STARTTLS."}
	}
	cert := state.PeerCertificates[0]
	days := int(time.Until(cert.NotAfter).Hours() / 24)
	issuer := certIssuerName(cert)
	if days < 14 {
		return CheckItem{Key: "mail_tls", Category: "mail", Label: "Mail-TLS / STARTTLS (Port 25)", Status: "warn", Weight: 1.0, Earned: 0.6, Detail: fmt.Sprintf("%s · %s · expires in %d days", tlsVer, issuer, days), Hint: "Renew your mail server TLS certificate soon."}
	}
	return CheckItem{Key: "mail_tls", Category: "mail", Label: "Mail-TLS / STARTTLS (Port 25)", Status: "pass", Weight: 1.0, Earned: 1.0, Detail: fmt.Sprintf("%s · %s · %d days valid · SAN OK (%s)", tlsVer, issuer, days, mxHost)}
}

func checkDANE(ctx context.Context, mxHost string, getSMTPTLS func() (*tls.ConnectionState, error)) CheckItem {
	if mxHost == "" {
		return CheckItem{Key: "dane", Category: "mail", Label: "DANE / TLSA (RFC 7672)", Status: "info", Weight: 0.5, Earned: 0.25, Detail: "Skipped (no MX host found)."}
	}
	tlsaName := "_25._tcp." + mxHost
	doh, err := queryDoH(ctx, tlsaName, "TLSA")
	if err != nil {
		return CheckItem{Key: "dane", Category: "mail", Label: "DANE / TLSA (RFC 7672)", Status: "warn", Weight: 0.5, Earned: 0.25, Detail: "TLSA lookup failed.", Hint: "Verify DNSSEC and publish a 3 1 1 TLSA record at " + tlsaName}
	}
	var records []string
	for _, a := range doh.Answer {
		if a.Type == 52 { // TLSA
			records = append(records, strings.TrimSpace(a.Data))
		}
	}
	if len(records) == 0 {
		return CheckItem{
			Key: "dane", Category: "mail", Label: "DANE / TLSA (RFC 7672)", Status: "warn", Weight: 0.5, Earned: 0.25,
			Detail: fmt.Sprintf("No TLSA record at %s (optional, requires DNSSEC).", tlsaName),
			Hint:   fmt.Sprintf("Enable DNSSEC on the MX domain and publish a 3 1 1 SPKI SHA-256 TLSA record at %s.", tlsaName),
		}
	}

	// Verify 3 1 1 SPKI hash against live STARTTLS cert if available
	matched := false
	certSPKI := ""
	if state, err := getSMTPTLS(); err == nil && len(state.PeerCertificates) > 0 {
		sum := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
		certSPKI = strings.ToLower(hex.EncodeToString(sum[:]))
		for _, rec := range records {
			compact := strings.ToLower(strings.ReplaceAll(rec, " ", ""))
			if certSPKI != "" && strings.Contains(compact, certSPKI) {
				matched = true
				break
			}
		}
	}

	if !doh.AD {
		return CheckItem{
			Key: "dane", Category: "mail", Label: "DANE / TLSA (RFC 7672)", Status: "warn", Weight: 0.5, Earned: 0.3,
			Detail: fmt.Sprintf("%d TLSA record(s) at %s, but DNSSEC AD flag is NOT set!", len(records), tlsaName),
			Hint:   "DANE requires DNSSEC! Enable DNSSEC at your DNS provider and registrar for the MX domain.",
		}
	}
	if certSPKI != "" && !matched {
		return CheckItem{
			Key: "dane", Category: "mail", Label: "DANE / TLSA (RFC 7672)", Status: "fail", Weight: 0.5, Earned: 0.0,
			Detail: fmt.Sprintf("TLSA mismatch at %s! Live cert SPKI hash %s… does not match DNS TLSA.", tlsaName, certSPKI[:16]),
			Hint:   fmt.Sprintf("Update your 3 1 1 TLSA record at %s to: 3 1 1 %s", tlsaName, certSPKI),
		}
	}
	if matched {
		return CheckItem{
			Key: "dane", Category: "mail", Label: "DANE / TLSA (RFC 7672)", Status: "pass", Weight: 0.5, Earned: 0.5,
			Detail: fmt.Sprintf("DNSSEC valid · 3 1 1 SPKI hash verified against live STARTTLS cert (%s)", tlsaName),
		}
	}
	return CheckItem{
		Key: "dane", Category: "mail", Label: "DANE / TLSA (RFC 7672)", Status: "pass", Weight: 0.5, Earned: 0.5,
		Detail: fmt.Sprintf("DNSSEC valid · %d TLSA record(s) published at %s", len(records), tlsaName),
	}
}

func checkMTASTS(ctx context.Context, r *net.Resolver, domain string) CheckItem {
	txts, _ := r.LookupTXT(ctx, "_mta-sts."+domain)
	hasDNS := false
	for _, t := range txts {
		if strings.Contains(strings.ToLower(t), "v=stsv1") {
			hasDNS = true
			break
		}
	}
	if !hasDNS {
		return CheckItem{Key: "mta_sts", Category: "mail", Label: "MTA-STS (RFC 8461)", Status: "warn", Weight: 0.5, Earned: 0.2, Detail: "No _mta-sts TXT record found (optional).", Hint: "Publish _mta-sts TXT (v=STSv1; id=...) and host https://mta-sts." + domain + "/.well-known/mta-sts.txt."}
	}
	client := safeHTTPClient(5 * time.Second)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://mta-sts."+domain+"/.well-known/mta-sts.txt", nil)
	resp, err := client.Do(req)
	if err != nil {
		return CheckItem{Key: "mta_sts", Category: "mail", Label: "MTA-STS (RFC 8461)", Status: "warn", Weight: 0.5, Earned: 0.3, Detail: "DNS record exists, but HTTPS policy file is unreachable.", Hint: "Verify TLS certificate and HTTPS vhost for mta-sts." + domain}
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	body := string(bodyBytes)
	if resp.StatusCode == 200 && strings.Contains(body, "version: STSv1") {
		mode := "unknown"
		for _, line := range strings.Split(body, "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(strings.ToLower(l), "mode:") {
				mode = strings.TrimSpace(l[5:])
			}
		}
		hint := ""
		if strings.EqualFold(mode, "testing") {
			hint = "Policy is in testing mode — once TLS-RPT reports look clean, switch mode to 'enforce'."
		}
		return CheckItem{Key: "mta_sts", Category: "mail", Label: "MTA-STS (RFC 8461)", Status: "pass", Weight: 0.5, Earned: 0.5, Detail: fmt.Sprintf("DNS + HTTPS policy active (200 OK · mode: %s)", mode), Hint: hint}
	}
	return CheckItem{Key: "mta_sts", Category: "mail", Label: "MTA-STS (RFC 8461)", Status: "warn", Weight: 0.5, Earned: 0.3, Detail: fmt.Sprintf("Policy endpoint returned HTTP %d", resp.StatusCode), Hint: "Serve a valid text/plain STSv1 policy at https://mta-sts." + domain + "/.well-known/mta-sts.txt"}
}

func checkTLSRPT(ctx context.Context, r *net.Resolver, domain string) CheckItem {
	txts, _ := r.LookupTXT(ctx, "_smtp._tls."+domain)
	for _, t := range txts {
		if strings.Contains(strings.ToLower(t), "v=tlsrptv1") {
			return CheckItem{Key: "tls_rpt", Category: "mail", Label: "TLS-RPT (RFC 8460)", Status: "pass", Weight: 0.5, Earned: 0.5, Detail: t}
		}
	}
	return CheckItem{Key: "tls_rpt", Category: "mail", Label: "TLS-RPT (RFC 8460)", Status: "warn", Weight: 0.5, Earned: 0.2, Detail: "No _smtp._tls TXT record found (optional).", Hint: fmt.Sprintf("Add TXT _smtp._tls.%s: v=TLSRPTv1; rua=mailto:postmaster@%s", domain, domain)}
}

func checkDNSSEC(ctx context.Context, domain string) CheckItem {
	doh, err := queryDoH(ctx, domain, "A")
	if err != nil {
		return CheckItem{Key: "dnssec", Category: "mail", Label: "DNSSEC Validation", Status: "info", Weight: 0.5, Earned: 0.25, Detail: "Could not verify DNSSEC status via DoH."}
	}
	if doh.AD {
		return CheckItem{Key: "dnssec", Category: "mail", Label: "DNSSEC Validation", Status: "pass", Weight: 0.5, Earned: 0.5, Detail: fmt.Sprintf("DNSSEC signed & validated (AD=true) for %s", domain)}
	}
	return CheckItem{Key: "dnssec", Category: "mail", Label: "DNSSEC Validation", Status: "warn", Weight: 0.5, Earned: 0.2, Detail: fmt.Sprintf("DNSSEC not enabled for %s (AD=false).", domain), Hint: "Enable DNSSEC at your DNS provider & registrar to prevent DNS spoofing and unlock DANE."}
}

func checkBIMI(ctx context.Context, r *net.Resolver, domain string) CheckItem {
	txts, _ := r.LookupTXT(ctx, "default._bimi."+domain)
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=bimi1") {
			return CheckItem{Key: "bimi", Category: "mail", Label: "BIMI (Brand Logo)", Status: "pass", Weight: 0.0, Earned: 0.0, Detail: strings.TrimSpace(t)}
		}
	}
	return CheckItem{Key: "bimi", Category: "mail", Label: "BIMI (Brand Logo)", Status: "info", Weight: 0.0, Earned: 0.0, Detail: "No BIMI record at default._bimi." + domain + " (optional).", Hint: "Optional: Publish v=BIMI1; l=https://.../logo.svg (requires DMARC p=quarantine or p=reject)."}
}

func checkDNSBL(ctx context.Context, r *net.Resolver, ip string) CheckItem {
	if ip == "" {
		return CheckItem{Key: "dnsbl", Category: "mail", Label: "DNSBL Blacklists (8×)", Status: "warn", Weight: 1.0, Earned: 0.5, Detail: "No public IPv4 resolved to check against DNSBLs."}
	}
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return CheckItem{Key: "dnsbl", Category: "mail", Label: "DNSBL Blacklists (8×)", Status: "warn", Weight: 1.0, Earned: 0.5, Detail: "Invalid IPv4 format."}
	}
	rev := fmt.Sprintf("%s.%s.%s.%s", parts[3], parts[2], parts[1], parts[0])
	var listed []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, bl := range dnsblZones {
		wg.Add(1)
		go func(name, zone string) {
			defer wg.Done()
			addrs, err := r.LookupHost(ctx, rev+"."+zone)
			if err != nil {
				return
			}
			for _, a := range addrs {
				if strings.HasPrefix(a, "127.") && !strings.HasPrefix(a, "127.255.255.") {
					mu.Lock()
					listed = append(listed, name)
					mu.Unlock()
					break
				}
			}
		}(bl.Name, bl.Zone)
	}
	wg.Wait()

	if len(listed) > 0 {
		return CheckItem{Key: "dnsbl", Category: "mail", Label: "DNSBL Blacklists (8×)", Status: "fail", Weight: 1.0, Detail: fmt.Sprintf("%s listed on: %s", ip, strings.Join(listed, ", ")), Hint: "Inspect outgoing mail queues for spam and request delisting at the listed DNSBL operators."}
	}
	return CheckItem{Key: "dnsbl", Category: "mail", Label: "DNSBL Blacklists (8×)", Status: "pass", Weight: 1.0, Earned: 1.0, Detail: fmt.Sprintf("Clean! %s listed on 0 / %d blacklists.", ip, len(dnsblZones))}
}

// ===========================
// WEBSITE, TLS & SECURITY CHECKS
// ===========================

func checkWebDNS(ipv4s, ipv6s []string) CheckItem {
	if len(ipv4s) == 0 && len(ipv6s) == 0 {
		return CheckItem{Key: "web_dns", Category: "web", Label: "DNS A / AAAA (IPv4 & IPv6)", Status: "fail", Weight: 1.0, Detail: "No public A or AAAA records found on root domain.", Hint: "Add an A (IPv4) and optionally AAAA (IPv6) record pointing to your web server."}
	}
	if len(ipv4s) > 0 && len(ipv6s) > 0 {
		return CheckItem{Key: "web_dns", Category: "web", Label: "DNS A / AAAA (IPv4 & IPv6)", Status: "pass", Weight: 1.0, Earned: 1.0, Detail: fmt.Sprintf("Dual-Stack · IPv4: %s · IPv6: %s", strings.Join(ipv4s, ", "), strings.Join(ipv6s, ", "))}
	}
	if len(ipv4s) > 0 {
		return CheckItem{Key: "web_dns", Category: "web", Label: "DNS A / AAAA (IPv4 & IPv6)", Status: "pass", Weight: 1.0, Earned: 0.9, Detail: fmt.Sprintf("IPv4 only: %s (no AAAA record)", strings.Join(ipv4s, ", ")), Hint: "Optional: Add an AAAA record if your server has IPv6 enabled for dual-stack reachability."}
	}
	return CheckItem{Key: "web_dns", Category: "web", Label: "DNS A / AAAA (IPv4 & IPv6)", Status: "pass", Weight: 1.0, Earned: 0.9, Detail: fmt.Sprintf("IPv6 only: %s", strings.Join(ipv6s, ", "))}
}

func checkHTTPSandTLS(ctx context.Context, domain, publicIP string) CheckItem {
	if publicIP == "" {
		return CheckItem{Key: "tls", Category: "web", Label: "HTTPS / TLS Certificate", Status: "warn", Weight: 2.0, Earned: 0.5, Detail: "No public IPv4 A record on root domain.", Hint: "Configure an A record and provision a valid Let's Encrypt ECDSA/RSA certificate."}
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config:    &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}},
	}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(publicIP, "443"))
	if err != nil {
		return CheckItem{Key: "tls", Category: "web", Label: "HTTPS / TLS Certificate", Status: "fail", Weight: 2.0, Earned: 0.0, Detail: fmt.Sprintf("Port 443 TLS check failed: %v", err), Hint: "Ensure NGINX/Caddy/Apache serves a valid Let's Encrypt certificate matching " + domain + " on port 443."}
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	tlsVer := tlsVersionName(state.Version)
	cipher := tls.CipherSuiteName(state.CipherSuite)
	if len(state.PeerCertificates) == 0 {
		return CheckItem{Key: "tls", Category: "web", Label: "HTTPS / TLS Certificate", Status: "fail", Weight: 2.0, Detail: "No peer certificate presented."}
	}
	cert := state.PeerCertificates[0]
	days := int(time.Until(cert.NotAfter).Hours() / 24)
	issuer := certIssuerName(cert)
	keyAlgo := certKeyAlgo(cert)
	if days < 0 {
		return CheckItem{Key: "tls", Category: "web", Label: "HTTPS / TLS Certificate", Status: "fail", Weight: 2.0, Detail: fmt.Sprintf("Expired certificate (%s)", issuer), Hint: "Renew your TLS certificate immediately!"}
	}
	hint := ""
	if state.Version < tls.VersionTLS13 {
		hint = "Enable TLS 1.3 in your webserver configuration for faster handshakes and modern cryptography."
	} else if days < 14 {
		hint = "Certificate expires in under 14 days — verify automatic ACME renewal."
	}
	status := "pass"
	earned := 2.0
	if days < 14 {
		status = "warn"
		earned = 1.4
	}
	return CheckItem{Key: "tls", Category: "web", Label: "HTTPS / TLS Certificate", Status: status, Weight: 2.0, Earned: earned, Detail: fmt.Sprintf("%s · %s · %s · %d days valid (%s)", tlsVer, keyAlgo, issuer, days, cipher), Hint: hint}
}

func checkHTTPRedirect(ctx context.Context, domain, publicIP string) CheckItem {
	if publicIP == "" {
		return CheckItem{Key: "http_redirect", Category: "web", Label: "HTTP → HTTPS Redirect (Port 80)", Status: "warn", Weight: 1.0, Earned: 0.5, Detail: "Skipped (no public web A record)."}
	}
	client := safeHTTPClient(5 * time.Second)
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+domain+"/", nil)
	req.Header.Set("User-Agent", "RivoCP-Check/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return CheckItem{Key: "http_redirect", Category: "web", Label: "HTTP → HTTPS Redirect (Port 80)", Status: "warn", Weight: 1.0, Earned: 0.4, Detail: "Port 80 unreachable.", Hint: "Open port 80 and redirect all HTTP traffic via 301/308 to https://" + domain + "/."}
	}
	defer resp.Body.Close()
	loc := resp.Header.Get("Location")
	if (resp.StatusCode == 301 || resp.StatusCode == 308 || resp.StatusCode == 302 || resp.StatusCode == 307) && strings.HasPrefix(strings.ToLower(loc), "https://") {
		if resp.StatusCode == 302 || resp.StatusCode == 307 {
			return CheckItem{Key: "http_redirect", Category: "web", Label: "HTTP → HTTPS Redirect (Port 80)", Status: "warn", Weight: 1.0, Earned: 0.8, Detail: fmt.Sprintf("HTTP %d → %s (temporary redirect)", resp.StatusCode, loc), Hint: "Use a permanent 301 or 308 redirect from HTTP to HTTPS for better SEO & caching."}
		}
		return CheckItem{Key: "http_redirect", Category: "web", Label: "HTTP → HTTPS Redirect (Port 80)", Status: "pass", Weight: 1.0, Earned: 1.0, Detail: fmt.Sprintf("HTTP %d → %s", resp.StatusCode, loc)}
	}
	return CheckItem{Key: "http_redirect", Category: "web", Label: "HTTP → HTTPS Redirect (Port 80)", Status: "fail", Weight: 1.0, Earned: 0.0, Detail: fmt.Sprintf("Port 80 returned HTTP %d without HTTPS redirect.", resp.StatusCode), Hint: "Configure an automatic 301 redirect from http://" + domain + " to https://" + domain + "."}
}

func checkHTTPProtocols(getWebResp func() (*http.Response, time.Duration, error)) CheckItem {
	resp, _, err := getWebResp()
	if err != nil || resp == nil {
		return CheckItem{Key: "http_proto", Category: "web", Label: "HTTP/2 & HTTP/3 (QUIC)", Status: "warn", Weight: 1.0, Earned: 0.2, Detail: "HTTPS endpoint unreachable.", Hint: "Ensure HTTPS is reachable on port 443."}
	}
	hasH2 := resp.ProtoMajor >= 2
	altSvc := resp.Header.Get("Alt-Svc")
	hasH3 := strings.Contains(strings.ToLower(altSvc), "h3")

	var protos []string
	protos = append(protos, resp.Proto)
	if hasH3 {
		protos = append(protos, "HTTP/3 QUIC (Alt-Svc)")
	}
	if hasH2 && hasH3 {
		return CheckItem{Key: "http_proto", Category: "web", Label: "HTTP/2 & HTTP/3 (QUIC)", Status: "pass", Weight: 1.0, Earned: 1.0, Detail: strings.Join(protos, " · ")}
	}
	if hasH2 {
		return CheckItem{Key: "http_proto", Category: "web", Label: "HTTP/2 & HTTP/3 (QUIC)", Status: "pass", Weight: 1.0, Earned: 0.85, Detail: "HTTP/2 active · HTTP/3 (QUIC) not advertised", Hint: "Optional: Enable HTTP/3 (QUIC, UDP port 443 + Alt-Svc header) in NGINX/Caddy/Cloudflare for faster mobile loads."}
	}
	return CheckItem{Key: "http_proto", Category: "web", Label: "HTTP/2 & HTTP/3 (QUIC)", Status: "warn", Weight: 1.0, Earned: 0.4, Detail: "Only " + resp.Proto + " negotiated.", Hint: "Enable HTTP/2 (http2 on;) and HTTP/3 (QUIC) in your webserver."}
}

func checkHSTS(getWebResp func() (*http.Response, time.Duration, error)) CheckItem {
	resp, _, err := getWebResp()
	if err != nil || resp == nil {
		return CheckItem{Key: "hsts", Category: "web", Label: "HSTS (Strict-Transport-Security)", Status: "warn", Weight: 1.0, Earned: 0.2, Detail: "HTTPS endpoint unreachable."}
	}
	hsts := resp.Header.Get("Strict-Transport-Security")
	if hsts == "" {
		return CheckItem{Key: "hsts", Category: "web", Label: "HSTS (Strict-Transport-Security)", Status: "warn", Weight: 1.0, Earned: 0.2, Detail: "No Strict-Transport-Security header sent.", Hint: "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains"}
	}
	maxAge := 0
	if m := maxAgeRe.FindStringSubmatch(hsts); len(m) >= 2 {
		maxAge, _ = strconv.Atoi(m[1])
	}
	if maxAge < 15768000 { // < 6 months
		return CheckItem{Key: "hsts", Category: "web", Label: "HSTS (Strict-Transport-Security)", Status: "warn", Weight: 1.0, Earned: 0.7, Detail: hsts, Hint: "Increase HSTS max-age to at least 31536000 (1 year)."}
	}
	return CheckItem{Key: "hsts", Category: "web", Label: "HSTS (Strict-Transport-Security)", Status: "pass", Weight: 1.0, Earned: 1.0, Detail: hsts}
}

func checkSecurityHeaders(getWebResp func() (*http.Response, time.Duration, error)) CheckItem {
	resp, _, err := getWebResp()
	if err != nil || resp == nil {
		return CheckItem{Key: "headers", Category: "web", Label: "Security Headers (CSP / XFO / XCTO)", Status: "warn", Weight: 1.5, Earned: 0.2, Detail: "HTTPS endpoint unreachable."}
	}

	var present, missing []string
	if resp.Header.Get("X-Content-Type-Options") != "" {
		present = append(present, "X-Content-Type-Options")
	} else {
		missing = append(missing, "X-Content-Type-Options: nosniff")
	}
	if resp.Header.Get("X-Frame-Options") != "" || strings.Contains(strings.ToLower(resp.Header.Get("Content-Security-Policy")), "frame-ancestors") {
		present = append(present, "Clickjacking (XFO/CSP)")
	} else {
		missing = append(missing, "X-Frame-Options: SAMEORIGIN")
	}
	if resp.Header.Get("Content-Security-Policy") != "" {
		present = append(present, "CSP")
	} else {
		missing = append(missing, "Content-Security-Policy")
	}
	if resp.Header.Get("Referrer-Policy") != "" {
		present = append(present, "Referrer-Policy")
	} else {
		missing = append(missing, "Referrer-Policy: strict-origin-when-cross-origin")
	}
	if resp.Header.Get("Permissions-Policy") != "" {
		present = append(present, "Permissions-Policy")
	} else {
		missing = append(missing, "Permissions-Policy")
	}

	detail := fmt.Sprintf("%d / 5 active: %s", len(present), strings.Join(present, " · "))
	if len(present) == 0 {
		detail = "0 / 5 security headers detected."
	}
	hint := ""
	if len(missing) > 0 {
		hint = "Recommended to add: " + strings.Join(missing, ", ")
	}
	if len(present) >= 4 {
		return CheckItem{Key: "headers", Category: "web", Label: "Security Headers (CSP / XFO / XCTO)", Status: "pass", Weight: 1.5, Earned: 1.5, Detail: detail, Hint: hint}
	}
	if len(present) >= 2 {
		return CheckItem{Key: "headers", Category: "web", Label: "Security Headers (CSP / XFO / XCTO)", Status: "warn", Weight: 1.5, Earned: 1.0, Detail: detail, Hint: hint}
	}
	return CheckItem{Key: "headers", Category: "web", Label: "Security Headers (CSP / XFO / XCTO)", Status: "fail", Weight: 1.5, Earned: 0.3, Detail: detail, Hint: hint}
}

func checkCAA(ctx context.Context, domain string) CheckItem {
	doh, err := queryDoH(ctx, domain, "CAA")
	if err != nil {
		return CheckItem{Key: "caa", Category: "web", Label: "CAA Record (RFC 8659)", Status: "info", Weight: 0.5, Earned: 0.25, Detail: "Could not query CAA records."}
	}
	var caas []string
	for _, a := range doh.Answer {
		if a.Type == 257 { // CAA
			caas = append(caas, strings.TrimSpace(a.Data))
		}
	}
	if len(caas) == 0 {
		return CheckItem{Key: "caa", Category: "web", Label: "CAA Record (RFC 8659)", Status: "warn", Weight: 0.5, Earned: 0.25, Detail: "No CAA record found (any CA can issue certificates).", Hint: `Add CAA record: 0 issue "letsencrypt.org" to restrict certificate issuance.`}
	}
	return CheckItem{Key: "caa", Category: "web", Label: "CAA Record (RFC 8659)", Status: "pass", Weight: 0.5, Earned: 0.5, Detail: strings.Join(caas, " · ")}
}

func checkCompressionAndTTFB(getWebResp func() (*http.Response, time.Duration, error)) CheckItem {
	resp, ttfb, err := getWebResp()
	if err != nil || resp == nil {
		return CheckItem{Key: "perf", Category: "web", Label: "Compression & TTFB", Status: "warn", Weight: 0.5, Earned: 0.2, Detail: "HTTPS endpoint unreachable."}
	}
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	serverHdr := resp.Header.Get("Server")
	encLabel := "none"
	if enc != "" {
		encLabel = enc
	}
	detail := fmt.Sprintf("HTTP %d · TTFB: %s · Compression: %s", resp.StatusCode, ttfb.String(), encLabel)
	if serverHdr != "" {
		detail += " · Server: " + serverHdr
	}
	var hints []string
	if enc == "" {
		hints = append(hints, "Enable Brotli (br) or Gzip compression for faster page loads.")
	}
	if ttfb > 800*time.Millisecond {
		hints = append(hints, "TTFB is above 800ms — consider OPcache, Redis page caching, or Cloudflare CDN.")
	}
	if len(hints) == 0 {
		return CheckItem{Key: "perf", Category: "web", Label: "Compression & TTFB", Status: "pass", Weight: 0.5, Earned: 0.5, Detail: detail}
	}
	return CheckItem{Key: "perf", Category: "web", Label: "Compression & TTFB", Status: "warn", Weight: 0.5, Earned: 0.3, Detail: detail, Hint: strings.Join(hints, " ")}
}

// ===========================
// HELPERS
// ===========================

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	default:
		return fmt.Sprintf("TLS 0x%x", v)
	}
}

func certIssuerName(cert *x509.Certificate) string {
	if len(cert.Issuer.Organization) > 0 {
		return cert.Issuer.Organization[0]
	}
	return cert.Issuer.CommonName
}

func certKeyAlgo(cert *x509.Certificate) string {
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA P-%d", pub.Curve.Params().BitSize)
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d-bit", pub.N.BitLen())
	default:
		return cert.PublicKeyAlgorithm.String()
	}
}

func safeHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableCompression: true, // Allow inspecting Content-Encoding header directly
			ForceAttemptHTTP2:  true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
				if err != nil || len(ips) == 0 {
					return nil, fmt.Errorf("DNS resolution failed for %s", host)
				}
				for _, ipa := range ips {
					if IsPublicIP(ipa.IP) {
						return dialer.DialContext(ctx, network, net.JoinHostPort(ipa.IP.String(), port))
					}
				}
				return nil, fmt.Errorf("blocked non-public IP for %s", host)
			},
		},
	}
}
