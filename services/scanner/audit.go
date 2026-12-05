package scanner

import (
	"context"

	"go.laravel.com/model"

	"app/models"
)

func RecordAudit(ctx context.Context, actor, action, target, ip, summary string) error {
	var sum *string
	if summary != "" {
		sum = &summary
	}
	entry := models.AuditLog{
		Actor:   actor,
		Action:  action,
		Target:  target,
		IP:      ip,
		Summary: sum,
	}
	return model.Create(ctx, &entry)
}
