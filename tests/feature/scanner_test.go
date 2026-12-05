package feature_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.laravel.com/laraveltest"
	"go.laravel.com/model"

	"app/models"
	"app/services"
	"app/services/scanner"
	"app/tests"
)

type testResolver struct {
	txt map[string][]string
}

func (r testResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return r.txt[name], nil
}

func (r testResolver) LookupCAA(_ context.Context, _ string) ([]string, error) {
	return []string{"0 issue \"letsencrypt.org\""}, nil
}

func TestUnverifiedDomainIsRejectedAndVerifiedScanSucceedsWithRateLimit(t *testing.T) {
	client := tests.New(t)

	// 1. Tolak domain tanpa consent
	client.PostJSON("/api/targets", map[string]any{
		"domain":  "contoh.id",
		"consent": false,
	}).AssertStatus(http.StatusUnprocessableEntity)

	// 2. Tolak IP / localhost
	client.PostJSON("/api/targets", map[string]any{
		"domain":  "127.0.0.1",
		"consent": true,
	}).AssertStatus(http.StatusUnprocessableEntity)

	// 3. Daftarkan domain valid
	res := client.PostJSON("/api/targets", map[string]any{
		"domain":  "contoh.id",
		"consent": true,
	}).AssertStatus(http.StatusCreated)

	var created struct {
		Target    models.Target `json:"target"`
		TXTRecord string        `json:"txt_record"`
	}
	if err := json.Unmarshal([]byte(res.Body), &created); err != nil {
		t.Fatalf("decode target response: %v", err)
	}

	// 4. Scan sebelum verifikasi DNS harus ditolak 403
	client.PostJSON("/api/scans", map[string]any{
		"target_id": created.Target.ID,
	}).AssertStatus(http.StatusForbidden)

	// 5. Siapkan server target lokal & fake DNS resolver
	targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("APP_KEY=base64:exposed\n"))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><h1>OK</h1><script src="http://cdn.contoh.id/app.js"></script></body></html>`))
	}))
	defer targetSrv.Close()

	svc := services.From(client.Context())
	svc.Scanner.Resolver = testResolver{
		txt: map[string][]string{
			"contoh.id":        {created.TXTRecord, "v=spf1 -all"},
			"_dmarc.contoh.id": {"v=DMARC1; p=reject"},
		},
	}
	svc.Scanner.SpecBuilder = func(domain string, cfg scanner.Config) scanner.TargetSpec {
		cfg.AllowPrivateNetworks = true
		httpClient := targetSrv.Client()
		return scanner.TargetSpec{
			Domain:       domain,
			HTTPSBaseURL: targetSrv.URL,
			HTTPBaseURL:  targetSrv.URL,
			TLSAddr:      strings.TrimPrefix(targetSrv.URL, "https://"),
			TLSConfig:    targetSrv.TLS,
			HTTPClient:   httpClient,
			Resolver:     svc.Scanner.Resolver,
			Config:       cfg,
		}
	}

	// 6. Verifikasi DNS berhasil
	client.PostJSON("/api/targets/"+itoa(created.Target.ID)+"/verify", map[string]any{}).AssertOK()

	// 7. Jalankan scan
	scanRes := client.PostJSON("/api/scans", map[string]any{
		"target_id": created.Target.ID,
	}).AssertStatus(http.StatusCreated)

	var scanBody struct {
		Scan models.Scan `json:"scan"`
	}
	if err := json.Unmarshal([]byte(scanRes.Body), &scanBody); err != nil {
		t.Fatalf("decode scan response: %v", err)
	}
	if scanBody.Scan.Score == nil {
		t.Fatal("expected sync test queue to compute scan score")
	}

	// 8. Rate limit 429 pada scan kedua dalam 5 menit
	client.PostJSON("/api/scans", map[string]any{
		"target_id": created.Target.ID,
	}).AssertStatus(http.StatusTooManyRequests)

	// 9. Cek findings & audit log
	findingsRes := client.Get("/api/scans/" + itoa(scanBody.Scan.ID) + "/findings").AssertOK()
	if !strings.Contains(findingsRes.Body, ".env dapat diunduh publik") {
		t.Fatalf("expected .env finding in response, got %s", findingsRes.Body)
	}

	auditCount, err := model.Query[models.AuditLog]().Count(client.Context())
	if err != nil || auditCount < 3 {
		t.Fatalf("expected audit logs recorded, got %d (%v)", auditCount, err)
	}

	// 10. Health & report page
	client.Get("/health").AssertOK()
	client.Get("/health/worker").AssertOK()
	client.Get("/scans/" + itoa(scanBody.Scan.ID)).AssertOK().AssertInertia("scans/Show")
}

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestInternalModeRequiresAllowlistAdminAuthAndPrivateHost(t *testing.T) {
	// 1. Jika INTERNAL_MODE=true tapi TARGET_ALLOWLIST kosong -> tolak
	cNoAllowlist := tests.New(t, laraveltest.Env(map[string]string{
		"INTERNAL_MODE":    "true",
		"TARGET_ALLOWLIST": "",
		"ADMIN_TOKEN":      "secret-admin",
		"HOST":             "127.0.0.1",
	}))
	cNoAllowlist.WithHeader("X-Admin-Token", "secret-admin").
		PostJSON("/api/targets", map[string]any{"domain": "nadibursa.my.id", "consent": true}).
		AssertStatus(http.StatusForbidden)

	// 2. Jika semua 3 kontrol aktif: allowlist + 127.0.0.1 + admin token -> domain di allowlist bisa discan tanpa TXT
	client := tests.New(t, laraveltest.Env(map[string]string{
		"INTERNAL_MODE":    "true",
		"TARGET_ALLOWLIST": "nadibursa.my.id",
		"ADMIN_TOKEN":      "secret-admin",
		"HOST":             "127.0.0.1",
	}))

	// Tanpa token admin -> 401
	client.PostJSON("/api/targets", map[string]any{
		"domain":  "nadibursa.my.id",
		"consent": true,
	}).AssertStatus(http.StatusUnauthorized)

	// Domain di luar allowlist -> 403
	client.WithHeader("X-Admin-Token", "secret-admin").
		PostJSON("/api/targets", map[string]any{
			"domain":  "other.example.com",
			"consent": true,
		}).AssertStatus(http.StatusForbidden)

	// Domain dalam allowlist -> 201
	res := client.WithHeader("X-Admin-Token", "secret-admin").
		PostJSON("/api/targets", map[string]any{
			"domain":  "nadibursa.my.id",
			"consent": true,
		}).AssertStatus(http.StatusCreated)

	var created struct {
		Target models.Target `json:"target"`
	}
	if err := json.Unmarshal([]byte(res.Body), &created); err != nil {
		t.Fatalf("decode target: %v", err)
	}

	targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	svc := services.From(client.Context())
	svc.Scanner.Resolver = testResolver{}
	svc.Scanner.SpecBuilder = func(domain string, cfg scanner.Config) scanner.TargetSpec {
		cfg.AllowPrivateNetworks = true
		return scanner.TargetSpec{
			Domain:       domain,
			HTTPSBaseURL: targetSrv.URL,
			HTTPBaseURL:  targetSrv.URL,
			TLSAddr:      strings.TrimPrefix(targetSrv.URL, "https://"),
			TLSConfig:    targetSrv.TLS,
			HTTPClient:   targetSrv.Client(),
			Resolver:     svc.Scanner.Resolver,
			Config:       cfg,
		}
	}

	// Scan tanpa TXT berhasil karena memenuhi 3 kontrol mode internal
	client.WithHeader("X-Admin-Token", "secret-admin").
		PostJSON("/api/scans", map[string]any{
			"target_id": created.Target.ID,
		}).AssertStatus(http.StatusCreated)
}
