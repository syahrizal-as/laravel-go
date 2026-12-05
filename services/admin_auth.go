package services

import (
	"crypto/subtle"
	"strings"

	"go.laravel.com/web"
)

// IsInternalAdminToken memeriksa header X-Admin-Token atau Authorization Bearer (aman untuk API route tanpa session).
func IsInternalAdminToken(r *web.Request, svc *Services) bool {
	if svc.AdminToken == "" {
		return false
	}
	if token := strings.TrimSpace(r.Header.Get("X-Admin-Token")); token != "" {
		if subtle.ConstantTimeCompare([]byte(token), []byte(svc.AdminToken)) == 1 {
			return true
		}
	}
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		token := strings.TrimSpace(authz[7:])
		if subtle.ConstantTimeCompare([]byte(token), []byte(svc.AdminToken)) == 1 {
			return true
		}
	}
	return false
}

// IsInternalAdminWeb memeriksa token header atau session admin pada web route.
func IsInternalAdminWeb(r *web.Request, svc *Services) bool {
	if IsInternalAdminToken(r, svc) {
		return true
	}
	if v, ok := r.Session().Get("internal_admin").(bool); ok && v {
		return true
	}
	return false
}
