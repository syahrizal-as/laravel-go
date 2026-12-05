package findings

import (
	"sort"

	"go.laravel.com/model"
	"go.laravel.com/web"

	"app/models"
)

func Index(r *web.Request) *web.Response {
	scan, err := model.FromRoute[models.Scan](r, "scan")
	if err != nil {
		return web.Fail(err)
	}

	items, err := model.Query[models.Finding]().Where("scan_id", "=", scan.ID).Get(r)
	if err != nil {
		return web.Fail(err)
	}

	sort.SliceStable(items, func(i, j int) bool {
		ri := models.SeverityRank(items[i].Severity)
		rj := models.SeverityRank(items[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return items[i].ID < items[j].ID
	})

	return web.JSON(map[string]any{"findings": items})
}
