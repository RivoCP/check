package checker

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	domainRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	selectorRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,63}$`)
	dmarcPolRe = regexp.MustCompile(`(?i)\bp=(none|quarantine|reject)\b`)
	dkimPubRe  = regexp.MustCompile(`(?i)\bp=([A-Za-z0-9+/=\s]+)`)
)

type CheckItem struct {
	Key      string  `json:"key"`
	Category string  `json:"category"`
	Label    string  `json:"label"`
	Status   string  `json:"status"` // pass | warn | fail | info
	Weight   float64 `json:"weight"`
	Earned   float64 `json:"earned"`
	Detail   string  `json:"detail"`
	Hint     string  `json:"hint,omitempty"`
}

type DomainReport struct {
	Domain    string      `json:"domain"`
	Selector  string      `json:"selector"`
	Score     float64     `json:"score"`
	MaxScore  float64     `json:"max_score"`
	Grade     string      `json:"grade"`
	Passed    int         `json:"passed"`
	Warnings  int         `json:"warnings"`
	Failed    int         `json:"failed"`
	IPv4      []string    `json:"ipv4"`
	IPv6      []string    `json:"ipv6"`
	MXHosts   []string    `json:"mx_hosts"`
	CheckedAt string      `json:"checked_at"`
	Duration  string      `json:"duration"`
	Checks    []CheckItem `json:"checks"`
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

func RunDomainAudit(ctx context.Context, rawDomain, rawSelector string) (*DomainReport, error) {
	start := time.Now()
	domain, err := NormalizeDomain(rawDomain)
	if err != nil {
		return nil, err
	}
	selector := strings.TrimSpace(rawSelector)
	if !selectorRe.MatchString(selector) {
		selector = "default"
	}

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

	// MX Lookup
	mxRecs, _ := resolver.LookupMX(ctx, domain)
	var mxHosts []string
	var mailIPv4 string
	for _, mx := range mxRecs {
		host := strings.TrimSuffix(strings.ToLower(mx.Host), ".")
		if host != "" {
			mxHosts = append(mxHosts, host)
		}
	}
	if len(mxHosts) > 0 {
		if mIPs, err := resolver.LookupIPAddr(ctx, mxHosts[0]); err == nil {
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

	results := make([]CheckItem, 10)
	var wg sync.WaitGroup
	run := func(idx int, fn func() CheckItem) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[idx] = fn()
		}()
	}

	run(0, func() CheckItem { return checkMX(mxRecs) })
	run(1, func() CheckItem { return checkSPF(ctx, resolver, domain) })
	run(2, func() CheckItem { return checkDKIM(ctx, resolver, domain, selector) })
	run(3, func() CheckItem { return checkDMARC(ctx, resolver, domain) })
	run(4, func() CheckItem { return checkRDNS(ctx, resolver, mailIPv4, mxHosts) })
	run(5, func() CheckItem { return checkMTASTS(ctx, resolver, domain) })
	run(6, func() CheckItem { return checkTLSRPT(ctx, resolver, domain) })
	run(7, func() CheckItem { return checkDNSBL(ctx, resolver, mailIPv4) })
	run(8, func() CheckItem { return checkHTTPSandTLS(ctx, domain, primaryPublicIPv4) })
	run(9, func() CheckItem { return checkSecurityHeaders(ctx, domain, primaryPublicIPv4) })

	wg.Wait()

	var maxScore, earned float64
	var passed, warnings, failed int
	for _, c := range results {
		maxScore += c.Weight
		earned += c.Earned
		switch c.Status {
		case "pass":
			passed++
		case "warn":
			warnings++
		case "fail":
			failed++
		}
	}

	score := 0.0
	if maxScore > 0 {
		score = float64(int((earned/maxScore)*100+0.5)) / 10.0
	}
	grade := "F"
	switch {
	case score >= 9.5:
		grade = "A+"
	case score >= 8.5:
		grade = "A"
	case score >= 7.0:
		grade = "B"
	case score >= 5.0:
		grade = "C"
	}

	return &DomainReport{
		Domain:    domain,
		Selector:  selector,
		Score:     score,
		MaxScore:  10.0,
		Grade:     grade,
		Passed:    passed,
		Warnings:  warnings,
		Failed:    failed,
		IPv4:      ipv4s,
		IPv6:      ipv6s,
		MXHosts:   mxHosts,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
		Duration:  time.Since(start).Round(time.Millisecond).String(),
		Checks:    results,
	}, nil
}

func checkMX(recs []*net.MX) CheckItem {
	if len(recs) == 0 {
		return CheckItem{Key: "mx", Category: "mail", Label: "MX Record", Status: "fail", Weight: 1.0, Detail: "No MX records found in DNS.", Hint: "Add an MX record pointing to your mail server hostname."}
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
		return CheckItem{Key: "spf", Category: "mail", Label: "SPF (RFC 7208)", Status: "fail", Weight: 1.5, Detail: "No SPF TXT record found.", Hint: "Publish a single v=spf1 record ending in -all or ~all."}
	}
	if len(spfs) > 1 {
		return CheckItem{Key: "spf", Category: "mail", Label: "SPF (RFC 7208)", Status: "fail", Weight: 1.5, Earned: 0.3, Detail: fmt.Sprintf("%d SPF records found (RFC 7208 allows only 1!).", len(spfs)), Hint: "Merge duplicate SPF TXT records into one."}
	}
	spf := spfs[0]
	if !strings.Contains(spf, "-all") && !strings.Contains(spf, "~all") {
		return CheckItem{Key: "spf", Category: "mail", Label: "SPF (RFC 7208)", Status: "warn", Weight: 1.5, Earned: 1.0, Detail: spf, Hint: "End SPF record with -all or ~all."}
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
				return CheckItem{Key: "dkim", Category: "mail", Label: fmt.Sprintf("DKIM (%s._domainkey)", selector), Status: "warn", Weight: 1.5, Earned: 1.0, Detail: fmt.Sprintf("%d-bit RSA key found at %s", bits, host), Hint: "Upgrade to 2048-bit RSA DKIM key."}
			}
			detail := fmt.Sprintf("Valid DKIM record at %s", host)
			if bits > 0 {
				detail = fmt.Sprintf("%d-bit RSA DKIM key active at %s", bits, host)
			}
			return CheckItem{Key: "dkim", Category: "mail", Label: fmt.Sprintf("DKIM (%s._domainkey)", selector), Status: "pass", Weight: 1.5, Earned: 1.5, Detail: detail}
		}
	}
	return CheckItem{Key: "dkim", Category: "mail", Label: fmt.Sprintf("DKIM (%s._domainkey)", selector), Status: "fail", Weight: 1.5, Detail: fmt.Sprintf("No DKIM TXT record at %s", host), Hint: "Publish your DKIM public key TXT record or specify the active selector."}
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
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
			pol := "none"
			if m := dmarcPolRe.FindStringSubmatch(t); len(m) >= 2 {
				pol = strings.ToLower(m[1])
			}
			if pol == "none" {
				return CheckItem{Key: "dmarc", Category: "mail", Label: "DMARC (RFC 7489)", Status: "warn", Weight: 1.5, Earned: 1.0, Detail: fmt.Sprintf("Policy: p=none (%s)", t), Hint: "Upgrade to p=quarantine or p=reject for active spoofing protection."}
			}
			return CheckItem{Key: "dmarc", Category: "mail", Label: "DMARC (RFC 7489)", Status: "pass", Weight: 1.5, Earned: 1.5, Detail: fmt.Sprintf("Policy: p=%s (%s)", pol, t)}
		}
	}
	return CheckItem{Key: "dmarc", Category: "mail", Label: "DMARC (RFC 7489)", Status: "fail", Weight: 1.5, Detail: fmt.Sprintf("No DMARC record at _dmarc.%s", domain), Hint: fmt.Sprintf("Add v=DMARC1; p=quarantine; rua=mailto:postmaster@%s", domain)}
}

func checkRDNS(ctx context.Context, r *net.Resolver, mailIP string, mxHosts []string) CheckItem {
	if mailIP == "" {
		return CheckItem{Key: "rdns", Category: "mail", Label: "rDNS / PTR", Status: "warn", Weight: 1.0, Earned: 0.5, Detail: "No public IPv4 resolved for MX/domain."}
	}
	names, err := r.LookupAddr(ctx, mailIP)
	if err != nil || len(names) == 0 {
		return CheckItem{Key: "rdns", Category: "mail", Label: "rDNS / PTR", Status: "fail", Weight: 1.0, Detail: fmt.Sprintf("No PTR record found for %s", mailIP), Hint: "Configure reverse DNS (PTR) at your hosting provider."}
	}
	ptr := strings.TrimSuffix(strings.ToLower(names[0]), ".")
	return CheckItem{Key: "rdns", Category: "mail", Label: "rDNS / PTR", Status: "pass", Weight: 1.0, Earned: 1.0, Detail: fmt.Sprintf("%s ↔ %s", mailIP, ptr)}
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
		return CheckItem{Key: "mta_sts", Category: "mail", Label: "MTA-STS (RFC 8461)", Status: "warn", Weight: 0.5, Earned: 0.2, Detail: "No _mta-sts TXT record found (optional).", Hint: "Publish _mta-sts TXT and https://mta-sts." + domain + "/.well-known/mta-sts.txt."}
	}
	client := safeHTTPClient(5 * time.Second)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://mta-sts."+domain+"/.well-known/mta-sts.txt", nil)
	resp, err := client.Do(req)
	if err != nil {
		return CheckItem{Key: "mta_sts", Category: "mail", Label: "MTA-STS (RFC 8461)", Status: "warn", Weight: 0.5, Earned: 0.3, Detail: "DNS record exists, but HTTPS policy file is unreachable.", Hint: "Verify TLS certificate and HTTPS vhost for mta-sts." + domain}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == 200 && strings.Contains(string(body), "version: STSv1") {
		return CheckItem{Key: "mta_sts", Category: "mail", Label: "MTA-STS (RFC 8461)", Status: "pass", Weight: 0.5, Earned: 0.5, Detail: "DNS + HTTPS policy active (200 OK)"}
	}
	return CheckItem{Key: "mta_sts", Category: "mail", Label: "MTA-STS (RFC 8461)", Status: "warn", Weight: 0.5, Earned: 0.3, Detail: fmt.Sprintf("Policy endpoint returned HTTP %d", resp.StatusCode)}
}

func checkTLSRPT(ctx context.Context, r *net.Resolver, domain string) CheckItem {
	txts, _ := r.LookupTXT(ctx, "_smtp._tls."+domain)
	for _, t := range txts {
		if strings.Contains(strings.ToLower(t), "v=tlsrptv1") {
			return CheckItem{Key: "tls_rpt", Category: "mail", Label: "TLS-RPT (RFC 8460)", Status: "pass", Weight: 0.5, Earned: 0.5, Detail: t}
		}
	}
	return CheckItem{Key: "tls_rpt", Category: "mail", Label: "TLS-RPT (RFC 8460)", Status: "warn", Weight: 0.5, Earned: 0.2, Detail: "No _smtp._tls TXT record found (optional).", Hint: fmt.Sprintf("Add v=TLSRPTv1; rua=mailto:postmaster@%s", domain)}
}

func checkDNSBL(ctx context.Context, r *net.Resolver, ip string) CheckItem {
	if ip == "" {
		return CheckItem{Key: "dnsbl", Category: "mail", Label: "DNSBL Blacklists", Status: "warn", Weight: 1.0, Earned: 0.5, Detail: "No public IPv4 resolved to check against DNSBLs."}
	}
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return CheckItem{Key: "dnsbl", Category: "mail", Label: "DNSBL Blacklists", Status: "warn", Weight: 1.0, Earned: 0.5, Detail: "Invalid IPv4 format."}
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
		return CheckItem{Key: "dnsbl", Category: "mail", Label: "DNSBL Blacklists", Status: "fail", Weight: 1.0, Detail: fmt.Sprintf("%s listed on: %s", ip, strings.Join(listed, ", ")), Hint: "Request delisting at the listed DNSBL operators."}
	}
	return CheckItem{Key: "dnsbl", Category: "mail", Label: "DNSBL Blacklists", Status: "pass", Weight: 1.0, Earned: 1.0, Detail: fmt.Sprintf("Clean! %s listed on 0 / %d blacklists.", ip, len(dnsblZones))}
}

func checkHTTPSandTLS(ctx context.Context, domain, publicIP string) CheckItem {
	if publicIP == "" {
		return CheckItem{Key: "tls", Category: "web", Label: "HTTPS / TLS Certificate", Status: "warn", Weight: 1.0, Earned: 0.5, Detail: "No public IPv4 A record on root domain."}
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config:    &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12},
	}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(publicIP, "443"))
	if err != nil {
		return CheckItem{Key: "tls", Category: "web", Label: "HTTPS / TLS Certificate", Status: "warn", Weight: 1.0, Earned: 0.4, Detail: fmt.Sprintf("Port 443 TLS check failed: %v", err)}
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	tlsVer := "TLS 1.2"
	if state.Version == tls.VersionTLS13 {
		tlsVer = "TLS 1.3"
	}
	if len(state.PeerCertificates) == 0 {
		return CheckItem{Key: "tls", Category: "web", Label: "HTTPS / TLS Certificate", Status: "fail", Weight: 1.0, Detail: "No peer certificate presented."}
	}
	cert := state.PeerCertificates[0]
	days := int(time.Until(cert.NotAfter).Hours() / 24)
	issuer := cert.Issuer.CommonName
	if len(cert.Issuer.Organization) > 0 {
		issuer = cert.Issuer.Organization[0]
	}
	if days < 0 {
		return CheckItem{Key: "tls", Category: "web", Label: "HTTPS / TLS Certificate", Status: "fail", Weight: 1.0, Detail: fmt.Sprintf("Expired certificate (%s)", issuer)}
	}
	return CheckItem{Key: "tls", Category: "web", Label: "HTTPS / TLS Certificate", Status: "pass", Weight: 1.0, Earned: 1.0, Detail: fmt.Sprintf("%s · %s · %d days valid", tlsVer, issuer, days)}
}

func checkSecurityHeaders(ctx context.Context, domain, publicIP string) CheckItem {
	if publicIP == "" {
		return CheckItem{Key: "headers", Category: "web", Label: "HTTP/3 & Security Headers", Status: "warn", Weight: 0.5, Earned: 0.25, Detail: "Skipped (no public web A record)."}
	}
	client := safeHTTPClient(5 * time.Second)
	req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+domain, nil)
	resp, err := client.Do(req)
	if err != nil {
		return CheckItem{Key: "headers", Category: "web", Label: "HTTP/3 & Security Headers", Status: "warn", Weight: 0.5, Earned: 0.2, Detail: "HTTPS endpoint unreachable."}
	}
	defer resp.Body.Close()

	var present []string
	if resp.Header.Get("Strict-Transport-Security") != "" {
		present = append(present, "HSTS")
	}
	if resp.Header.Get("X-Content-Type-Options") != "" {
		present = append(present, "X-Content-Type-Options")
	}
	if resp.Header.Get("X-Frame-Options") != "" || strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors") {
		present = append(present, "Clickjacking")
	}
	if strings.Contains(resp.Header.Get("Alt-Svc"), "h3") {
		present = append(present, "HTTP/3 QUIC")
	}

	if len(present) >= 2 {
		return CheckItem{Key: "headers", Category: "web", Label: "HTTP/3 & Security Headers", Status: "pass", Weight: 0.5, Earned: 0.5, Detail: strings.Join(present, " · ")}
	}
	return CheckItem{Key: "headers", Category: "web", Label: "HTTP/3 & Security Headers", Status: "warn", Weight: 0.5, Earned: 0.25, Detail: fmt.Sprintf("Only %d security header(s): %s", len(present), strings.Join(present, ", ")), Hint: "Enable HSTS, X-Content-Type-Options, X-Frame-Options, and HTTP/3."}
}

func safeHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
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
