package scans

import (
	"encoding/json"
	"net/http"
	"time"

	"go.laravel.com/model"
	"go.laravel.com/queue"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"app/jobs"
	"app/models"
	"app/services"
	"app/services/scanner"
)

const scanCooldown = 1 * time.Minute

type StoreInput struct {
	TargetID int64 `json:"target_id"`
}

func (f *StoreInput) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.TargetID, rule.Required),
	)
}

func Index(r *web.Request) *web.Response {
	items, err := model.Query[models.Scan]().With("target").OrderByDesc("id").Limit(25).Get(r)
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(map[string]any{"scans": items})
}

func Store(r *web.Request) *web.Response {
	svc := services.From(r)
	if !svc.ScanEnabled {
		resp := web.JSON(map[string]any{"error": "Pemindaian sedang dinonaktifkan melalui kill switch (SCAN_ENABLED=false)."})
		resp.Status = http.StatusServiceUnavailable
		return resp
	}

	input, err := r.Validate[StoreInput]()
	if err != nil {
		return web.Fail(err)
	}

	target, err := model.Find[models.Target](r, input.TargetID)
	if err != nil {
		return web.Fail(err)
	}

	if svc.InternalMode {
		if !svc.InternalModeSafe {
			resp := web.JSON(map[string]any{
				"error": "Mode internal tidak valid: pastikan TARGET_ALLOWLIST, ADMIN_TOKEN, dan listen 127.0.0.1/privat terpenuhi.",
			})
			resp.Status = http.StatusForbidden
			return resp
		}
		if !services.IsInternalAdminToken(r, svc) {
			resp := web.JSON(map[string]any{"error": "Autentikasi admin diperlukan pada mode internal."})
			resp.Status = http.StatusUnauthorized
			return resp
		}
		if !svc.IsDomainAllowlisted(target.Domain) {
			resp := web.JSON(map[string]any{"error": "Domain tidak termasuk dalam TARGET_ALLOWLIST."})
			resp.Status = http.StatusForbidden
			return resp
		}
	} else if !target.IsVerified() {
		resp := web.JSON(map[string]any{
			"error": "Domain belum terverifikasi kepemilikannya melalui DNS TXT.",
		})
		resp.Status = http.StatusForbidden
		return resp
	}

	cutoff := time.Now().UTC().Add(-scanCooldown)
	recent, _ := model.Query[models.Scan]().
		Where("target_id", "=", target.ID).
		Where("created_at", ">=", cutoff).
		OrderByDesc("id").
		First(r)
	if recent.ID != 0 {
		resp := web.JSON(map[string]any{
			"error": "Rate limit tercapai: maksimal 1 scan per domain setiap 1 menit.",
		})
		resp.Status = http.StatusTooManyRequests
		return resp
	}

	scan := models.Scan{
		TargetID: target.ID,
		Status:   models.ScanStatusQueued,
	}
	if err := model.Create(r, &scan); err != nil {
		return web.Fail(err)
	}

	actor := "internal"
	_ = scanner.RecordAudit(r, actor, "request_scan", target.Domain, r.IP(), "scan queued")

	if _, err := queue.Dispatch(r, jobs.ScanTarget{ScanID: scan.ID}); err != nil {
		return web.Fail(err)
	}

	fresh, err := model.Find[models.Scan](r, scan.ID)
	if err != nil {
		fresh = scan
	}

	resp := web.JSON(map[string]any{"scan": fresh})
	resp.Status = http.StatusCreated
	return resp
}

func Show(r *web.Request) *web.Response {
	scan, err := model.FromRoute[models.Scan](r, "scan")
	if err != nil {
		return web.Fail(err)
	}
	target, _ := model.Find[models.Target](r, scan.TargetID)

	var layers []scanner.LayerResult
	if scan.LayerStatuses != nil && *scan.LayerStatuses != "" {
		_ = json.Unmarshal([]byte(*scan.LayerStatuses), &layers)
	}

	var band string
	if scan.Score != nil {
		band = scanner.ScoreBand(int(*scan.Score))
	}

	return web.JSON(map[string]any{
		"scan":   scan,
		"target": target,
		"layers": layers,
		"band":   band,
	})
}
