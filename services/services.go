package services

import (
	"context"
	"net"
	"net/url"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"app/services/scanner"
)

type Services struct {
	Scanner          *scanner.Service
	ScanEnabled      bool
	MaxDomains       int
	InternalMode     bool
	TargetAllowlist  map[string]bool
	AdminToken       string
	ListenHost       string
	InternalModeSafe bool
}

func New(env *config.Env, app *laravel.App) Services {
	enabled := env.Bool("SCAN_ENABLED", true)
	maxDomains := env.Int("MAX_DOMAINS", 5)
	if maxDomains <= 0 {
		maxDomains = 5
	}
	ua := env.String("SCANNER_USER_AGENT", "")

	internalMode := env.Bool("INTERNAL_MODE", false)
	allowlist := parseAllowlist(env.List("TARGET_ALLOWLIST"))
	adminToken := strings.TrimSpace(env.String("ADMIN_TOKEN", ""))
	listenHost := resolveListenHost(env)

	internalSafe := internalMode &&
		len(allowlist) > 0 &&
		adminToken != "" &&
		isLoopbackOrPrivateHost(listenHost)

	return Services{
		Scanner:          scanner.NewService(scanner.DefaultConfig(ua)),
		ScanEnabled:      enabled,
		MaxDomains:       maxDomains,
		InternalMode:     internalMode,
		TargetAllowlist:  allowlist,
		AdminToken:       adminToken,
		ListenHost:       listenHost,
		InternalModeSafe: internalSafe,
	}
}

func From(ctx context.Context) *Services {
	return laravel.ServicesOf[*Services](ctx)
}

func (s *Services) IsDomainAllowlisted(domain string) bool {
	return s.TargetAllowlist[strings.ToLower(strings.TrimSpace(domain))]
}

func parseAllowlist(items []string) map[string]bool {
	out := make(map[string]bool)
	for _, part := range items {
		d := strings.ToLower(strings.TrimSpace(part))
		if d != "" {
			out[d] = true
		}
	}
	return out
}

func resolveListenHost(env *config.Env) string {
	if h := strings.TrimSpace(env.String("HOST", "")); h != "" {
		return h
	}
	if rawURL := strings.TrimSpace(env.String("APP_URL", "")); rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	return "127.0.0.1"
}

func isLoopbackOrPrivateHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "127.0.0.1" || h == "localhost" || h == "::1" {
		return true
	}
	if h == "0.0.0.0" || h == "::" || h == "" {
		return false
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}
