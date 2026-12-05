package targets

import (
	"net/http"
	"time"

	"go.laravel.com/model"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"app/models"
	"app/services"
	"app/services/scanner"
)

type StoreInput struct {
	Domain  string `json:"domain"`
	Consent bool   `json:"consent"`
}

func (f *StoreInput) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Domain, rule.Required, rule.Max(253)),
	)
}

func Index(r *web.Request) *web.Response {
	items, err := model.Query[models.Target]().OrderByDesc("id").Get(r)
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(map[string]any{"targets": items})
}

func Store(r *web.Request) *web.Response {
	input, err := r.Validate[StoreInput]()
	if err != nil {
		return web.Fail(err)
	}

	if !input.Consent {
		resp := web.JSON(map[string]any{
			"error": "Anda wajib menyetujui pernyataan kepemilikan atau kewenangan atas domain ini.",
		})
		resp.Status = http.StatusUnprocessableEntity
		return resp
	}

	domain, err := scanner.NormalizeDomain(input.Domain)
	if err != nil {
		resp := web.JSON(map[string]any{"error": err.Error()})
		resp.Status = http.StatusUnprocessableEntity
		return resp
	}

	svc := services.From(r)
	if svc.InternalMode {
		if !svc.InternalModeSafe {
			resp := web.JSON(map[string]any{
				"error": "Mode internal tidak aktif: pastikan TARGET_ALLOWLIST, ADMIN_TOKEN, dan listen host privat/127.0.0.1 terpenuhi.",
			})
			resp.Status = http.StatusForbidden
			return resp
		}
		if !services.IsInternalAdminToken(r, svc) {
			resp := web.JSON(map[string]any{"error": "Autentikasi admin diperlukan pada mode internal."})
			resp.Status = http.StatusUnauthorized
			return resp
		}
		if !svc.IsDomainAllowlisted(domain) {
			resp := web.JSON(map[string]any{"error": "Domain tidak ada di TARGET_ALLOWLIST."})
			resp.Status = http.StatusForbidden
			return resp
		}
	}

	countQuery := model.Query[models.Target]()
	actor := "internal"
	var userID *int64

	count, err := countQuery.Count(r)
	if err != nil {
		return web.Fail(err)
	}
	if int(count) >= svc.MaxDomains {
		resp := web.JSON(map[string]any{
			"error": "Batas maksimal domain tercapai",
			"limit": svc.MaxDomains,
		})
		resp.Status = http.StatusForbidden
		return resp
	}

	existing, _ := model.Query[models.Target]().Where("domain", "=", domain).First(r)
	if existing.ID != 0 {
		resp := web.JSON(map[string]any{"error": "Domain sudah terdaftar"})
		resp.Status = http.StatusConflict
		return resp
	}

	token, err := scanner.GenerateVerificationToken()
	if err != nil {
		return web.Fail(err)
	}

	target := models.Target{
		UserID:            userID,
		Domain:            domain,
		Token:             token,
		ConsentAcceptedAt: time.Now().UTC(),
	}
	if err := model.Create(r, &target); err != nil {
		return web.Fail(err)
	}

	_ = scanner.RecordAudit(r, actor, "create_target", domain, r.IP(), "target created")

	resp := web.JSON(map[string]any{
		"target":     target,
		"txt_record": scanner.ExpectedTXTRecord(target.Token),
	})
	resp.Status = http.StatusCreated
	return resp
}

func Show(r *web.Request) *web.Response {
	target, err := model.FromRoute[models.Target](r, "target")
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(map[string]any{
		"target":     target,
		"txt_record": scanner.ExpectedTXTRecord(target.Token),
	})
}
