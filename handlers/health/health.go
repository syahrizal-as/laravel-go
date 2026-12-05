package health

import (
	"go.laravel.com/web"

	"app/services"
)

func App(r *web.Request) *web.Response {
	return web.JSON(map[string]any{"status": "ok"})
}

func Worker(r *web.Request) *web.Response {
	svc := services.From(r)
	return web.JSON(map[string]any{
		"status":       "ok",
		"scan_enabled": svc.ScanEnabled,
	})
}
