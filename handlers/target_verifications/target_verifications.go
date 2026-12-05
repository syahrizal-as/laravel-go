package target_verifications

import (
	"net/http"
	"time"

	"go.laravel.com/model"
	"go.laravel.com/web"

	"app/models"
	"app/services"
	"app/services/scanner"
)

func Store(r *web.Request) *web.Response {
	target, err := model.FromRoute[models.Target](r, "target")
	if err != nil {
		return web.Fail(err)
	}

	svc := services.From(r)
	ok, reason, _ := scanner.VerifyOwnership(r, svc.Scanner.Resolver, target.Domain, target.Token)
	actor := "internal"

	if !ok {
		_ = scanner.RecordAudit(r, actor, "verify_target_failed", target.Domain, r.IP(), reason)
		resp := web.JSON(map[string]any{
			"verified": false,
			"error":    reason,
		})
		resp.Status = http.StatusUnprocessableEntity
		return resp
	}

	now := time.Now().UTC()
	target.VerifiedAt = &now
	if err := model.Save(r, &target); err != nil {
		return web.Fail(err)
	}

	_ = scanner.RecordAudit(r, actor, "verify_target", target.Domain, r.IP(), reason)
	return web.JSON(map[string]any{
		"verified": true,
		"target":   target,
	})
}
