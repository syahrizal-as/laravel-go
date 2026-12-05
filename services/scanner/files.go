package scanner

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"app/models"
)

type sensitivePathSpec struct {
	path        string
	severity    string
	title       string
	remediation string
	match       func(contentType string, body []byte) bool
}

var sensitivePaths = []sensitivePathSpec{
	{
		path:        "/.env",
		severity:    models.SeverityCritical,
		title:       ".env dapat diunduh publik",
		remediation: `Blokir dotfile di nginx: location ~ /\.(?!well-known) { deny all; }`,
		match:       looksLikeEnv,
	},
	{
		path:        "/.env.local",
		severity:    models.SeverityCritical,
		title:       ".env.local dapat diunduh publik",
		remediation: `Blokir dotfile di nginx: location ~ /\.(?!well-known) { deny all; }`,
		match:       looksLikeEnv,
	},
	{
		path:        "/.git/config",
		severity:    models.SeverityCritical,
		title:       "Direktori .git/config terekspos publik",
		remediation: `Blokir akses ke direktori .git di web server: location ~ /\.git { deny all; }`,
		match: func(ct string, body []byte) bool {
			if isHTMLSoft404(ct, body) {
				return false
			}
			s := string(body)
			return strings.Contains(s, "[core]") || strings.Contains(s, "[remote")
		},
	},
	{
		path:        "/.git/HEAD",
		severity:    models.SeverityCritical,
		title:       "Direktori .git/HEAD terekspos publik",
		remediation: `Blokir akses ke direktori .git di web server: location ~ /\.git { deny all; }`,
		match: func(ct string, body []byte) bool {
			if isHTMLSoft404(ct, body) {
				return false
			}
			s := strings.TrimSpace(string(body))
			return strings.HasPrefix(s, "ref: refs/")
		},
	},
	{
		path:        "/backup.zip",
		severity:    models.SeverityCritical,
		title:       "File arsip backup.zip dapat diunduh publik",
		remediation: "Hapus file backup dari webroot dan simpan di storage privat.",
		match: func(ct string, body []byte) bool {
			if isHTMLSoft404(ct, body) {
				return false
			}
			return bytes.HasPrefix(body, []byte("PK\x03\x04")) || strings.Contains(strings.ToLower(ct), "application/zip")
		},
	},
	{
		path:        "/database.sql",
		severity:    models.SeverityCritical,
		title:       "Dump database.sql dapat diunduh publik",
		remediation: "Hapus file SQL dump dari webroot segera dan rotasi kredensial database.",
		match: func(ct string, body []byte) bool {
			if isHTMLSoft404(ct, body) {
				return false
			}
			upper := strings.ToUpper(string(body))
			return strings.Contains(upper, "CREATE TABLE") || strings.Contains(upper, "INSERT INTO") || strings.Contains(upper, "-- MYSQL") || strings.Contains(upper, "-- POSTGRESQL")
		},
	},
	{
		path:        "/storage/logs/laravel.log",
		severity:    models.SeverityHigh,
		title:       "File log aplikasi dapat diakses publik",
		remediation: "Pastikan document root mengarah ke /public dan blokir akses langsung ke /storage.",
		match: func(ct string, body []byte) bool {
			if isHTMLSoft404(ct, body) {
				return false
			}
			s := string(body)
			return strings.Contains(s, "Stack trace:") || strings.Contains(s, ".ERROR:") || strings.Contains(s, "[20")
		},
	},
	{
		path:        "/app.js.map",
		severity:    models.SeverityLow,
		title:       "Source map app.js.map tersedia publik",
		remediation: "Nonaktifkan pembuatan source map di build produksi atau batasi aksesnya.",
		match:       looksLikeSourceMap,
	},
	{
		path:        "/main.js.map",
		severity:    models.SeverityLow,
		title:       "Source map main.js.map tersedia publik",
		remediation: "Nonaktifkan pembuatan source map di build produksi atau batasi aksesnya.",
		match:       looksLikeSourceMap,
	},
	{
		path:        "/phpinfo.php",
		severity:    models.SeverityHigh,
		title:       "Halaman phpinfo.php terekspos publik",
		remediation: "Hapus file phpinfo.php dari server produksi.",
		match: func(_ string, body []byte) bool {
			s := string(body)
			return strings.Contains(s, "phpinfo()") || strings.Contains(s, "PHP Version")
		},
	},
	{
		path:        "/server-status",
		severity:    models.SeverityMedium,
		title:       "Apache server-status terekspos publik",
		remediation: "Batasi /server-status hanya untuk 127.0.0.1 pada konfigurasi Apache.",
		match: func(_ string, body []byte) bool {
			s := string(body)
			return strings.Contains(s, "Apache Server Status") || strings.Contains(s, "Total Accesses:")
		},
	},
	{
		path:        "/metrics",
		severity:    models.SeverityMedium,
		title:       "Endpoint Prometheus /metrics terekspos publik",
		remediation: "Lindungi endpoint /metrics dengan autentikasi atau batasi hanya ke jaringan internal.",
		match: func(ct string, body []byte) bool {
			if isHTMLSoft404(ct, body) {
				return false
			}
			s := string(body)
			return strings.Contains(s, "# HELP ") || strings.Contains(s, "# TYPE ")
		},
	},
	{
		path:        "/debug/pprof/",
		severity:    models.SeverityHigh,
		title:       "Endpoint Go /debug/pprof/ terekspos publik",
		remediation: "Jangan ekspos net/http/pprof di listener publik; pindahkan ke port internal khusus admin.",
		match: func(_ string, body []byte) bool {
			return strings.Contains(string(body), "Types of profiles available:")
		},
	},
	{
		path:        "/_debugbar/open",
		severity:    models.SeverityHigh,
		title:       "Laravel Debugbar terekspos publik",
		remediation: "Setel APP_DEBUG=false dan nonaktifkan Laravel Debugbar di lingkungan produksi.",
		match: func(ct string, body []byte) bool {
			if isHTMLSoft404(ct, body) {
				return false
			}
			return strings.Contains(strings.ToLower(ct), "application/json") && strings.Contains(string(body), `"id"`)
		},
	},
	{
		path:        "/telescope",
		severity:    models.SeverityHigh,
		title:       "Laravel Telescope dapat diakses publik",
		remediation: "Batasi akses /telescope dengan gate otorisasi admin atau nonaktifkan di produksi.",
		match: func(_ string, body []byte) bool {
			return strings.Contains(string(body), "Laravel Telescope")
		},
	},
	{
		path:        "/actuator/env",
		severity:    models.SeverityCritical,
		title:       "Spring Boot /actuator/env terekspos publik",
		remediation: "Nonaktifkan eksposur endpoint actuator sensitif di application.properties.",
		match: func(ct string, body []byte) bool {
			if isHTMLSoft404(ct, body) {
				return false
			}
			s := string(body)
			return strings.Contains(s, `"propertySources"`) || strings.Contains(s, `"activeProfiles"`)
		},
	},
	{
		path:        "/.DS_Store",
		severity:    models.SeverityLow,
		title:       "File .DS_Store macOS terekspos publik",
		remediation: `Hapus file .DS_Store dan blokir dotfile di web server: location ~ /\.(?!well-known) { deny all; }`,
		match: func(ct string, body []byte) bool {
			if isHTMLSoft404(ct, body) {
				return false
			}
			return bytes.Contains(body, []byte("Bud1"))
		},
	},
}

func CheckSensitiveFiles(ctx context.Context, spec TargetSpec) LayerResult {
	res := LayerResult{
		Layer:  models.LayerSensitiveFiles,
		Status: LayerStatusPass,
	}

	base := strings.TrimRight(spec.HTTPSBaseURL, "/")
	successRequests := 0

	for _, item := range sensitivePaths {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+item.path, nil)
		if err != nil {
			continue
		}
		req.Header.Set("Range", "bytes=0-1023")

		resp, err := spec.HTTPClient.Do(req)
		if err != nil {
			continue
		}
		successRequests++

		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
			continue
		}

		ct := resp.Header.Get("Content-Type")
		if item.match(ct, body) {
			res.Findings = append(res.Findings, FindingInput{
				Layer:       models.LayerSensitiveFiles,
				Severity:    item.severity,
				Title:       item.title,
				Evidence:    fmt.Sprintf("GET %s -> %d, %s, %d bytes", item.path, resp.StatusCode, ct, len(body)),
				Remediation: item.remediation,
			})
		}
	}

	if successRequests == 0 {
		res.Status = LayerStatusUnknown
		res.Error = fmt.Sprintf("semua request pemeriksaan file sensitif ke %s gagal", base)
		return res
	}

	if len(res.Findings) > 0 {
		res.Status = LayerStatusFail
	}
	return res
}

func isHTMLSoft404(contentType string, body []byte) bool {
	lowerCT := strings.ToLower(contentType)
	lowerBody := strings.ToLower(string(body))
	if strings.Contains(lowerCT, "text/html") {
		return true
	}
	return strings.Contains(lowerBody, "<!doctype html") || strings.Contains(lowerBody, "<html")
}

func looksLikeEnv(ct string, body []byte) bool {
	if isHTMLSoft404(ct, body) {
		return false
	}
	s := string(body)
	for _, marker := range []string{"APP_KEY=", "DB_PASSWORD=", "DB_HOST=", "APP_ENV=", "DATABASE_URL=", "AWS_SECRET"} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

func looksLikeSourceMap(ct string, body []byte) bool {
	if isHTMLSoft404(ct, body) {
		return false
	}
	s := string(body)
	return strings.Contains(s, `"version":3`) || strings.Contains(s, `"version": 3`) && strings.Contains(s, `"mappings"`)
}
