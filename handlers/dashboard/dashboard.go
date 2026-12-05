package dashboard

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"sort"

	"go.laravel.com/inertia"
	"go.laravel.com/model"
	"go.laravel.com/web"

	"app/models"
	"app/services"
	"app/services/scanner"
)

type adminLoginInput struct {
	Token string `json:"token"`
}

func AdminLogin(r *web.Request) *web.Response {
	svc := services.From(r)
	input, err := r.Bind[adminLoginInput]()
	if err != nil || svc.AdminToken == "" || subtle.ConstantTimeCompare([]byte(input.Token), []byte(svc.AdminToken)) != 1 {
		resp := web.JSON(map[string]any{"error": "Token admin tidak valid."})
		resp.Status = http.StatusUnauthorized
		return resp
	}
	r.Session().Put("internal_admin", true)
	return web.JSON(map[string]any{"ok": true})
}

func Index(r *web.Request) *web.Response {
	svc := services.From(r)
	targets, _ := model.Query[models.Target]().OrderByDesc("id").Get(r)
	scans, _ := model.Query[models.Scan]().With("target").OrderByDesc("id").Limit(20).Get(r)

	type targetView struct {
		models.Target
		TXTRecord   string `json:"txt_record"`
		Allowlisted bool   `json:"allowlisted"`
	}
	targetViews := make([]targetView, 0, len(targets))
	for _, t := range targets {
		targetViews = append(targetViews, targetView{
			Target:      t,
			TXTRecord:   scanner.ExpectedTXTRecord(t.Token),
			Allowlisted: svc.IsDomainAllowlisted(t.Domain),
		})
	}

	return inertia.Render("Dashboard", inertia.Props{
		"targets":            targetViews,
		"scans":              scans,
		"internal_mode":      svc.InternalMode,
		"internal_mode_safe": svc.InternalModeSafe,
		"admin_authorized":   !svc.InternalMode || services.IsInternalAdminWeb(r, svc),
	})
}

func ShowScan(r *web.Request) *web.Response {
	scan, err := model.FromRoute[models.Scan](r, "scan")
	if err != nil {
		return web.Fail(err)
	}
	target, _ := model.Find[models.Target](r, scan.TargetID)
	findings, _ := model.Query[models.Finding]().Where("scan_id", "=", scan.ID).Get(r)

	sort.SliceStable(findings, func(i, j int) bool {
		ri := models.SeverityRank(findings[i].Severity)
		rj := models.SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return findings[i].ID < findings[j].ID
	})

	var layers []scanner.LayerResult
	if scan.LayerStatuses != nil && *scan.LayerStatuses != "" {
		_ = json.Unmarshal([]byte(*scan.LayerStatuses), &layers)
	}

	band := ""
	if scan.Score != nil {
		band = scanner.ScoreBand(int(*scan.Score))
	}

	return inertia.Render("scans/Show", inertia.Props{
		"scan":     scan,
		"target":   target,
		"layers":   layers,
		"findings": findings,
		"band":     band,
	})
}
