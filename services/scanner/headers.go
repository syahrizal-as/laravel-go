package scanner

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"app/models"
)

var serverVersionRe = regexp.MustCompile(`/\d+\.\d+`)

func CheckHeaders(ctx context.Context, spec TargetSpec) LayerResult {
	res := LayerResult{
		Layer:  models.LayerHeaders,
		Status: LayerStatusPass,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.HTTPSBaseURL, nil)
	if err != nil {
		res.Status = LayerStatusUnknown
		res.Error = err.Error()
		return res
	}
	resp, err := spec.HTTPClient.Do(req)
	if err != nil {
		res.Status = LayerStatusUnknown
		res.Error = fmt.Sprintf("gagal mengambil header dari %s: %v", spec.HTTPSBaseURL, err)
		return res
	}
	_ = resp.Body.Close()

	requiredHeaders := []struct {
		name        string
		severity    string
		remediation string
	}{
		{"Content-Security-Policy", models.SeverityMedium, "Tambahkan Content-Security-Policy yang membatasi sumber script dan object."},
		{"Strict-Transport-Security", models.SeverityMedium, "Tambahkan Strict-Transport-Security: max-age=31536000; includeSubDomains"},
		{"X-Content-Type-Options", models.SeverityLow, "Tambahkan header: X-Content-Type-Options: nosniff"},
		{"X-Frame-Options", models.SeverityLow, "Tambahkan header: X-Frame-Options: SAMEORIGIN (atau gunakan frame-ancestors di CSP)."},
		{"Referrer-Policy", models.SeverityLow, "Tambahkan header: Referrer-Policy: strict-origin-when-cross-origin"},
		{"Permissions-Policy", models.SeverityLow, "Tambahkan header Permissions-Policy untuk membatasi fitur browser (camera, microphone, geolocation)."},
	}

	for _, h := range requiredHeaders {
		val := strings.TrimSpace(resp.Header.Get(h.name))
		if val == "" {
			res.Findings = append(res.Findings, FindingInput{
				Layer:       models.LayerHeaders,
				Severity:    h.severity,
				Title:       fmt.Sprintf("Header keamanan %s tidak ada", h.name),
				Evidence:    fmt.Sprintf("GET %s -> %d, header %s tidak ditemukan", spec.HTTPSBaseURL, resp.StatusCode, h.name),
				Remediation: h.remediation,
			})
		}
	}

	for _, c := range resp.Cookies() {
		lowerName := strings.ToLower(c.Name)
		if !c.Secure {
			res.Findings = append(res.Findings, FindingInput{
				Layer:       models.LayerHeaders,
				Severity:    models.SeverityHigh,
				Title:       fmt.Sprintf("Cookie %q tidak memiliki flag Secure", c.Name),
				Evidence:    fmt.Sprintf("Set-Cookie untuk %s tidak menyertakan atribut Secure", c.Name),
				Remediation: "Aktifkan atribut Secure pada semua cookie agar hanya dikirim melalui HTTPS.",
			})
		}
		if isSessionCookie(lowerName) && !c.HttpOnly {
			res.Findings = append(res.Findings, FindingInput{
				Layer:       models.LayerHeaders,
				Severity:    models.SeverityHigh,
				Title:       fmt.Sprintf("Cookie sesi %q tidak memiliki flag HttpOnly", c.Name),
				Evidence:    fmt.Sprintf("Set-Cookie untuk %s tidak menyertakan atribut HttpOnly", c.Name),
				Remediation: "Aktifkan atribut HttpOnly pada cookie sesi untuk mencegah pencurian via XSS.",
			})
		}
		if c.SameSite != http.SameSiteLaxMode && c.SameSite != http.SameSiteStrictMode {
			res.Findings = append(res.Findings, FindingInput{
				Layer:       models.LayerHeaders,
				Severity:    models.SeverityLow,
				Title:       fmt.Sprintf("Cookie %q belum memakai SameSite=Lax/Strict", c.Name),
				Evidence:    fmt.Sprintf("Set-Cookie untuk %s memiliki SameSite=%v", c.Name, c.SameSite),
				Remediation: "Setel SameSite=Lax atau SameSite=Strict pada cookie untuk mitigasi CSRF.",
			})
		}
		if leaksStack(lowerName) {
			res.Findings = append(res.Findings, FindingInput{
				Layer:       models.LayerHeaders,
				Severity:    models.SeverityLow,
				Title:       fmt.Sprintf("Nama cookie %q membocorkan teknologi backend", c.Name),
				Evidence:    fmt.Sprintf("Cookie default framework terdeteksi: %s", c.Name),
				Remediation: "Ubah nama cookie sesi menjadi nama generik (misalnya __Host-sid).",
			})
		}
	}

	if xpb := strings.TrimSpace(resp.Header.Get("X-Powered-By")); xpb != "" {
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerHeaders,
			Severity:    models.SeverityLow,
			Title:       "Header X-Powered-By membocorkan teknologi server",
			Evidence:    fmt.Sprintf("X-Powered-By: %s", xpb),
			Remediation: "Sembunyikan header X-Powered-By (misalnya expose_php = Off di PHP atau app.disable('x-powered-by') di Express).",
		})
	}

	if srvHeader := strings.TrimSpace(resp.Header.Get("Server")); serverVersionRe.MatchString(srvHeader) {
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerHeaders,
			Severity:    models.SeverityLow,
			Title:       "Header Server membocorkan versi software",
			Evidence:    fmt.Sprintf("Server: %s", srvHeader),
			Remediation: "Sembunyikan versi di header Server (contoh nginx: server_tokens off; atau Apache: ServerTokens Prod).",
		})
	}

	// Cek CORS misconfiguration (wildcard + credentials atau refleksi Origin sembarang)
	corsReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, spec.HTTPSBaseURL, nil)
	corsReq.Header.Set("Origin", "https://evil.example")
	if corsResp, cerr := spec.HTTPClient.Do(corsReq); cerr == nil {
		_ = corsResp.Body.Close()
		acao := strings.TrimSpace(corsResp.Header.Get("Access-Control-Allow-Origin"))
		acac := strings.EqualFold(strings.TrimSpace(corsResp.Header.Get("Access-Control-Allow-Credentials")), "true")
		if (acao == "*" || acao == "https://evil.example") && acac {
			res.Findings = append(res.Findings, FindingInput{
				Layer:       models.LayerHeaders,
				Severity:    models.SeverityHigh,
				Title:       "Konfigurasi CORS berbahaya (Origin permisif + Allow-Credentials)",
				Evidence:    fmt.Sprintf("Origin: https://evil.example -> Access-Control-Allow-Origin: %q, Allow-Credentials: true", acao),
				Remediation: "Batasi Access-Control-Allow-Origin hanya ke daftar domain tepercaya, jangan refleksikan Origin sembarang bersama Allow-Credentials.",
			})
		}
	}

	if len(res.Findings) > 0 {
		res.Status = LayerStatusFail
	}
	return res
}

func isSessionCookie(lowerName string) bool {
	for _, kw := range []string{"session", "sess", "sid", "token", "auth", "jwt"} {
		if strings.Contains(lowerName, kw) {
			return true
		}
	}
	return false
}

func leaksStack(lowerName string) bool {
	for _, name := range []string{"phpsessid", "jsessionid", "asp.net_sessionid", "laravel_session", "ci_session", "rack.session"} {
		if lowerName == name {
			return true
		}
	}
	return false
}
