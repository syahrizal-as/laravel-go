package scanner

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"app/models"
)

type fakeResolver struct {
	txt map[string][]string
	caa map[string][]string
	err error
}

func (f fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.txt[name], nil
}

func (f fakeResolver) LookupCAA(_ context.Context, name string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.caa[name], nil
}

func TestNormalizeDomainAndBlockedIPs(t *testing.T) {
	if _, err := NormalizeDomain("127.0.0.1"); err == nil {
		t.Fatal("expected IP literal to be rejected")
	}
	if _, err := NormalizeDomain("localhost"); err == nil {
		t.Fatal("expected localhost to be rejected")
	}
	if _, err := NormalizeDomain("app.internal"); err == nil {
		t.Fatal("expected .internal to be rejected")
	}
	d, err := NormalizeDomain(" Contoh.ID. ")
	if err != nil || d != "contoh.id" {
		t.Fatalf("expected contoh.id, got %q (%v)", d, err)
	}

	for _, ipStr := range []string{"127.0.0.1", "10.0.0.1", "172.16.0.5", "192.168.1.1", "169.254.169.254", "::1"} {
		if !IsBlockedIP(net.ParseIP(ipStr)) {
			t.Fatalf("expected %s to be blocked", ipStr)
		}
	}
	if IsBlockedIP(net.ParseIP("93.184.216.34")) {
		t.Fatal("expected public IP not to be blocked")
	}
}

func TestReadOnlyMethodEnforcement(t *testing.T) {
	cfg := DefaultConfig("TestScanner/1.0")
	cfg.AllowPrivateNetworks = true
	client := NewSafeHTTPClient(cfg)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader("payload=1"))
	if _, err := client.Do(req); err == nil {
		t.Fatal("expected POST request to be rejected by readOnlyTransport")
	}
}

func TestCheckSensitiveFilesDetectsEnvAndIgnoresHTML404(t *testing.T) {
	var seenRange string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			seenRange = r.Header.Get("Range")
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("APP_ENV=production\nAPP_KEY=base64:secret\n"))
			return
		}
		// Soft-404 HTML on other paths must NOT trigger findings
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<!doctype html><html><body>404 Not Found</body></html>"))
	}))
	defer srv.Close()

	cfg := DefaultConfig("TestScanner/1.0")
	cfg.AllowPrivateNetworks = true
	spec := TargetSpec{
		Domain:       "contoh.id",
		HTTPSBaseURL: srv.URL,
		HTTPClient:   NewSafeHTTPClient(cfg),
		Config:       cfg,
	}

	res := CheckSensitiveFiles(context.Background(), spec)
	if seenRange != "bytes=0-1023" {
		t.Fatalf("expected Range bytes=0-1023, got %q", seenRange)
	}
	if res.Status != LayerStatusFail {
		t.Fatalf("expected fail status, got %s", res.Status)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected exactly 1 finding (.env), got %d: %+v", len(res.Findings), res.Findings)
	}
	if res.Findings[0].Severity != models.SeverityCritical {
		t.Fatalf("expected critical severity, got %s", res.Findings[0].Severity)
	}
}

func TestCheckHeadersAndCookies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "abc"})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := DefaultConfig("TestScanner/1.0")
	cfg.AllowPrivateNetworks = true
	spec := TargetSpec{
		Domain:       "contoh.id",
		HTTPSBaseURL: srv.URL,
		HTTPClient:   NewSafeHTTPClient(cfg),
		Config:       cfg,
	}

	res := CheckHeaders(context.Background(), spec)
	if res.Status != LayerStatusFail || len(res.Findings) < 6 {
		t.Fatalf("expected missing headers and insecure cookie findings, got %+v", res.Findings)
	}
}

func TestCheckDNS(t *testing.T) {
	spec := TargetSpec{
		Domain: "contoh.id",
		Resolver: fakeResolver{
			txt: map[string][]string{
				"contoh.id":        {"txt-unrelated"},
				"_dmarc.contoh.id": {},
			},
			caa: map[string][]string{},
		},
	}

	res := CheckDNS(context.Background(), spec)
	if res.Status != LayerStatusFail || len(res.Findings) != 3 {
		t.Fatalf("expected 3 DNS findings (SPF, DMARC, CAA), got %d", len(res.Findings))
	}
}

func TestCheckMixedContentAndLibraries(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head>
			<script src="http://cdn.example.com/jquery-3.4.1.min.js"></script>
			<img src="http://img.example.com/a.png">
		</head></html>`))
	}))
	defer targetSrv.Close()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulns": []map[string]any{
				{
					"id":      "GHSA-jpcq-cgw6-v4j6",
					"summary": "Prototype Pollution in jQuery",
					"database_specific": map[string]string{
						"severity": "MEDIUM",
					},
				},
			},
		})
	}))
	defer osvSrv.Close()

	cfg := DefaultConfig("TestScanner/1.0")
	cfg.AllowPrivateNetworks = true
	cfg.OSVEndpoint = osvSrv.URL
	cfg.Timeout = 5 * time.Second
	spec := TargetSpec{
		Domain:       "contoh.id",
		HTTPSBaseURL: targetSrv.URL,
		HTTPClient:   NewSafeHTTPClient(cfg),
		Config:       cfg,
	}

	mixed := CheckMixedContent(context.Background(), spec)
	if len(mixed.Findings) != 2 {
		t.Fatalf("expected 2 mixed content findings, got %d", len(mixed.Findings))
	}

	libs := CheckLibraries(context.Background(), spec)
	if len(libs.Findings) != 1 || libs.Findings[0].CVEID == nil {
		t.Fatalf("expected 1 library CVE finding, got %+v", libs.Findings)
	}
}

func TestScoreComputationAndLayerCap(t *testing.T) {
	layers := []LayerResult{
		{
			Layer:  models.LayerSensitiveFiles,
			Status: LayerStatusFail,
			Findings: []FindingInput{
				{Severity: models.SeverityCritical},
				{Severity: models.SeverityCritical}, // 50 raw -> capped at 30
			},
		},
		{
			Layer:  models.LayerHeaders,
			Status: LayerStatusFail,
			Findings: []FindingInput{
				{Severity: models.SeverityMedium}, // -5
			},
		},
	}

	total, scored := ComputeScores(layers)
	if scored[0].Score != 70 {
		t.Fatalf("expected layer score 70 after cap 30, got %d", scored[0].Score)
	}
	if total != 65 {
		t.Fatalf("expected total score 65 (100 - 30 - 5), got %d", total)
	}
	if ScoreBand(total) != "Berisiko" {
		t.Fatalf("expected Berisiko band, got %s", ScoreBand(total))
	}
}

func TestCheckPortsDetectsOpenSensitivePort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var openPort int
	for _, ch := range portStr {
		openPort = openPort*10 + int(ch-'0')
	}

	cfg := DefaultConfig("TestScanner/1.0")
	cfg.AllowPrivateNetworks = true
	spec := TargetSpec{
		Domain:   "contoh.id",
		PortHost: "127.0.0.1",
		PortSpecs: []PortSpec{
			{openPort, "Redis", models.SeverityCritical, "Tutup port"},
		},
		Config: cfg,
	}

	res := CheckPorts(context.Background(), spec)
	if res.Status != LayerStatusFail || len(res.Findings) != 1 || res.Findings[0].Severity != models.SeverityCritical {
		t.Fatalf("expected 1 critical port finding, got %+v", res)
	}
}

func TestCheckHeadersDetectsCORSAndServerVersionLeak(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		w.Header().Set("X-Powered-By", "PHP/8.2.0")
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := DefaultConfig("TestScanner/1.0")
	cfg.AllowPrivateNetworks = true
	spec := TargetSpec{
		Domain:       "contoh.id",
		HTTPSBaseURL: srv.URL,
		HTTPClient:   NewSafeHTTPClient(cfg),
		Config:       cfg,
	}

	res := CheckHeaders(context.Background(), spec)
	var hasCORS, hasXPB, hasServer bool
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "CORS") {
			hasCORS = true
		}
		if strings.Contains(f.Title, "X-Powered-By") {
			hasXPB = true
		}
		if strings.Contains(f.Title, "Header Server") {
			hasServer = true
		}
	}
	if !hasCORS || !hasXPB || !hasServer {
		t.Fatalf("expected CORS, X-Powered-By, and Server findings, got %+v", res.Findings)
	}
}

func TestCheckMixedContentDetectsFormAndIframe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>
			<form action="http://contoh.id/login"></form>
			<iframe src="http://embed.contoh.id/widget"></iframe>
		</body></html>`))
	}))
	defer srv.Close()

	cfg := DefaultConfig("TestScanner/1.0")
	cfg.AllowPrivateNetworks = true
	spec := TargetSpec{
		Domain:       "contoh.id",
		HTTPSBaseURL: srv.URL,
		HTTPClient:   NewSafeHTTPClient(cfg),
		Config:       cfg,
	}

	res := CheckMixedContent(context.Background(), spec)
	if len(res.Findings) != 2 {
		t.Fatalf("expected 2 mixed content findings (form + iframe), got %+v", res.Findings)
	}
}
