package scanner

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"app/models"
)

type TargetSpec struct {
	Domain       string
	HTTPSBaseURL string
	HTTPBaseURL  string
	TLSAddr      string
	PortHost     string
	PortSpecs    []PortSpec
	TLSConfig    *tls.Config
	HTTPClient   *http.Client
	Resolver     Resolver
	Config       Config
}

func NewTargetSpec(domain string, cfg Config) TargetSpec {
	return TargetSpec{
		Domain:       domain,
		HTTPSBaseURL: "https://" + domain,
		HTTPBaseURL:  "http://" + domain,
		TLSAddr:      domain + ":443",
		PortHost:     domain,
		PortSpecs:    DefaultPortSpecs,
		HTTPClient:   NewSafeHTTPClient(cfg),
		Resolver:     NewDefaultResolver(),
		Config:       cfg,
	}
}

func CheckTLS(ctx context.Context, spec TargetSpec) LayerResult {
	res := LayerResult{
		Layer:  models.LayerTLS,
		Status: LayerStatusPass,
	}

	dialer := NewSafeDialer(spec.Config)
	tlsCfg := &tls.Config{
		ServerName: spec.Domain,
		MinVersion: tls.VersionTLS10,
	}
	if spec.TLSConfig != nil {
		tlsCfg = spec.TLSConfig.Clone()
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = spec.Domain
		}
	}

	conn, err := tls.DialWithDialer(dialer, "tcp", spec.TLSAddr, tlsCfg)
	if err != nil {
		res.Status = LayerStatusUnknown
		res.Error = fmt.Sprintf("gagal koneksi TLS ke %s: %v", spec.TLSAddr, err)
		return res
	}
	state := conn.ConnectionState()
	_ = conn.Close()

	now := time.Now()
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		if now.After(leaf.NotAfter) {
			res.Findings = append(res.Findings, FindingInput{
				Layer:       models.LayerTLS,
				Severity:    models.SeverityCritical,
				Title:       "Sertifikat TLS sudah kedaluwarsa",
				Evidence:    fmt.Sprintf("Sertifikat %s kedaluwarsa pada %s", leaf.Subject.CommonName, leaf.NotAfter.Format(time.RFC3339)),
				Remediation: "Perbarui sertifikat TLS segera (misalnya via Let's Encrypt / Certbot atau panel hosting).",
			})
		} else if leaf.NotAfter.Sub(now) < 30*24*time.Hour {
			days := int(leaf.NotAfter.Sub(now).Hours() / 24)
			res.Findings = append(res.Findings, FindingInput{
				Layer:       models.LayerTLS,
				Severity:    models.SeverityLow,
				Title:       "Sertifikat TLS akan segera kedaluwarsa (< 30 hari)",
				Evidence:    fmt.Sprintf("Sertifikat berlaku hingga %s (%d hari lagi)", leaf.NotAfter.Format(time.RFC3339), days),
				Remediation: "Aktifkan perpanjangan otomatis sertifikat TLS sebelum masa berlaku habis.",
			})
		}

		if err := leaf.VerifyHostname(spec.Domain); err != nil {
			res.Findings = append(res.Findings, FindingInput{
				Layer:       models.LayerTLS,
				Severity:    models.SeverityCritical,
				Title:       "Hostname sertifikat TLS tidak cocok dengan domain",
				Evidence:    fmt.Sprintf("VerifyHostname(%s) gagal: %v", spec.Domain, err),
				Remediation: fmt.Sprintf("Terbitkan sertifikat TLS yang mencakup SAN untuk %s.", spec.Domain),
			})
		}
	}

	if isWeakCipher(state.CipherSuite) {
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerTLS,
			Severity:    models.SeverityHigh,
			Title:       "Cipher suite TLS lemah terdeteksi",
			Evidence:    fmt.Sprintf("Server menegosiasikan cipher %s", tls.CipherSuiteName(state.CipherSuite)),
			Remediation: "Nonaktifkan cipher RC4, 3DES, dan NULL pada konfigurasi TLS server.",
		})
	}

	// Uji apakah server masih menerima TLS 1.0 atau TLS 1.1
	legacyCfg := tlsCfg.Clone()
	legacyCfg.MinVersion = tls.VersionTLS10
	legacyCfg.MaxVersion = tls.VersionTLS11
	if legacyConn, lerr := tls.DialWithDialer(dialer, "tcp", spec.TLSAddr, legacyCfg); lerr == nil {
		ver := tlsVersionName(legacyConn.ConnectionState().Version)
		_ = legacyConn.Close()
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerTLS,
			Severity:    models.SeverityHigh,
			Title:       "Protokol TLS usang (1.0 / 1.1) masih aktif",
			Evidence:    fmt.Sprintf("Handshake berhasil menggunakan %s ke %s", ver, spec.TLSAddr),
			Remediation: "Batasi konfigurasi server hanya ke TLS 1.2 dan TLS 1.3 (contoh nginx: ssl_protocols TLSv1.2 TLSv1.3;).",
		})
	}

	// Cek HSTS dari respons HTTPS
	if spec.HTTPClient != nil && spec.HTTPSBaseURL != "" {
		req, _ := http.NewRequestWithContext(ctx, http.MethodHead, spec.HTTPSBaseURL, nil)
		if resp, rerr := spec.HTTPClient.Do(req); rerr == nil {
			_ = resp.Body.Close()
			hsts := resp.Header.Get("Strict-Transport-Security")
			if hsts == "" || !hasAdequateMaxAge(hsts) {
				res.Findings = append(res.Findings, FindingInput{
					Layer:       models.LayerTLS,
					Severity:    models.SeverityMedium,
					Title:       "Header HSTS tidak ada atau max-age terlalu pendek",
					Evidence:    fmt.Sprintf("Strict-Transport-Security: %q", hsts),
					Remediation: "Tambahkan header: Strict-Transport-Security: max-age=31536000; includeSubDomains",
				})
			}
		}
	}

	// Cek redirect HTTP ke HTTPS
	if spec.HTTPClient != nil && spec.HTTPBaseURL != "" {
		noRedirectClient := *spec.HTTPClient
		noRedirectClient.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodHead, spec.HTTPBaseURL, nil)
		if resp, rerr := noRedirectClient.Do(req); rerr == nil {
			_ = resp.Body.Close()
			loc := resp.Header.Get("Location")
			if resp.StatusCode < 300 || resp.StatusCode >= 400 || !strings.HasPrefix(strings.ToLower(loc), "https://") {
				res.Findings = append(res.Findings, FindingInput{
					Layer:       models.LayerTLS,
					Severity:    models.SeverityMedium,
					Title:       "HTTP tidak diarahkan (redirect) ke HTTPS",
					Evidence:    fmt.Sprintf("HEAD %s -> status %d, Location: %q", spec.HTTPBaseURL, resp.StatusCode, loc),
					Remediation: "Tambahkan redirect 301 dari port 80 (HTTP) ke https://$host$request_uri.",
				})
			}
		}
	}

	if len(res.Findings) > 0 {
		res.Status = LayerStatusFail
	}
	return res
}

func isWeakCipher(id uint16) bool {
	name := strings.ToUpper(tls.CipherSuiteName(id))
	return strings.Contains(name, "RC4") || strings.Contains(name, "3DES") || strings.Contains(name, "NULL")
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%x", v)
	}
}

func hasAdequateMaxAge(hsts string) bool {
	for _, part := range strings.Split(hsts, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), "max-age") {
			if n, err := strconv.Atoi(strings.TrimSpace(kv[1])); err == nil {
				return n >= 15552000 // minimal 180 hari
			}
		}
	}
	return false
}
