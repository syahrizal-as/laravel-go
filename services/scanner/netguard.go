package scanner

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var (
	ErrInvalidDomain    = errors.New("domain tidak valid atau tidak diizinkan")
	ErrBlockedAddress   = errors.New("alamat IP privat, loopback, atau metadata cloud ditolak")
	ErrMethodNotAllowed = errors.New("hanya request GET dan HEAD yang diizinkan")
)

var domainLabelRegex = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// NormalizeDomain memvalidasi dan menormalkan nama domain agar tidak menerima IP, localhost, atau host internal.
func NormalizeDomain(raw string) (string, error) {
	d := strings.TrimSpace(strings.ToLower(raw))
	d = strings.TrimSuffix(d, ".")
	if d == "" || len(d) > 253 {
		return "", ErrInvalidDomain
	}
	if strings.ContainsAny(d, "/\\:@?# ") {
		return "", ErrInvalidDomain
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", ErrInvalidDomain
	}
	if d == "localhost" || strings.HasSuffix(d, ".localhost") || strings.HasSuffix(d, ".local") || strings.HasSuffix(d, ".internal") {
		return "", ErrInvalidDomain
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", ErrInvalidDomain
	}
	for _, label := range labels {
		if !domainLabelRegex.MatchString(label) {
			return "", ErrInvalidDomain
		}
	}
	return d, nil
}

// IsBlockedIP menolak loopback, private network, link-local / cloud metadata, unspecified, dan multicast.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	// CGNAT 100.64.0.0/10
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	return cgnat.Contains(addr)
}

func NewSafeDialer(cfg Config) *net.Dialer {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	d := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
	}
	if !cfg.AllowPrivateNetworks {
		d.Control = func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return ErrBlockedAddress
			}
			ip := net.ParseIP(host)
			if IsBlockedIP(ip) {
				return fmt.Errorf("%w: %s", ErrBlockedAddress, host)
			}
			return nil
		}
	}
	return d
}

func NewSafeHTTPClient(cfg Config) *http.Client {
	dialer := NewSafeDialer(cfg)
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	return &http.Client{
		Timeout: cfg.Timeout,
		Transport: &readOnlyTransport{
			base:      transport,
			userAgent: cfg.UserAgent,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("terlalu banyak redirect")
			}
			if req.Method != http.MethodGet && req.Method != http.MethodHead {
				return ErrMethodNotAllowed
			}
			return nil
		},
	}
}

func NewDefaultResolver() Resolver {
	return netResolver{}
}

type netResolver struct{}

func (netResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

func (netResolver) LookupCAA(ctx context.Context, name string) ([]string, error) {
	qname, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, err
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x2026, RecursionDesired: true},
		Questions: []dnsmessage.Question{
			{
				Name:  qname,
				Type:  dnsmessage.Type(257), // CAA
				Class: dnsmessage.ClassINET,
			},
		},
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "udp", "1.1.1.1:53")
	if err != nil {
		conn, err = dialer.DialContext(ctx, "udp", "8.8.8.8:53")
		if err != nil {
			return nil, err
		}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Write(packed); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}

	var p dnsmessage.Parser
	if _, err := p.Start(buf[:n]); err != nil {
		return nil, err
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, err
	}
	var out []string
	for {
		hdr, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return out, err
		}
		if hdr.Type == dnsmessage.Type(257) {
			raw, err := p.UnknownResource()
			if err == nil && len(raw.Data) > 2 {
				out = append(out, string(raw.Data[2:]))
			}
		} else {
			_ = p.SkipAnswer()
		}
	}
	return out, nil
}
