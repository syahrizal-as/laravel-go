package routes

import (
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"app/handlers/findings"
	"app/handlers/scans"
	"app/handlers/target_verifications"
	"app/handlers/targets"
)

func API(route *routing.Router, cfg *config.Config) {
	route.Get("/version", version)

	route.Get("/targets", targets.Index)
	route.Post("/targets", targets.Store)
	route.Get("/targets/{target}", targets.Show)
	route.Post("/targets/{target}/verify", target_verifications.Store)

	route.Get("/scans", scans.Index)
	route.Post("/scans", scans.Store)
	route.Get("/scans/{scan}", scans.Show)
	route.Get("/scans/{scan}/findings", findings.Index)
}

func version(*web.Request) *web.Response {
	return web.JSON(map[string]string{"laravel": laravel.Version})
}
