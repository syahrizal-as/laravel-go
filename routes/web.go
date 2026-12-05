package routes

import (
	"net/http"

	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"app/handlers/dashboard"
	"app/handlers/health"
)

func Web(route *routing.Router, cfg *config.Config) {
	route.Get("/", dashboard.Index)
	route.Post("/admin/login", dashboard.AdminLogin)
	route.Get("/scans/{scan}", dashboard.ShowScan)

	route.Get("/health", health.App)
	route.Get("/health/worker", health.Worker)

	route.Fallback(func(*web.Request) *web.Response {
		return web.Abort(http.StatusNotFound)
	})
}
