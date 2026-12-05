package jobs

import (
	"context"

	"app/services"
)

type ScanTarget struct {
	ScanID int64 `json:"scan_id"`
}

func (j ScanTarget) Handle(ctx context.Context) error {
	return services.From(ctx).Scanner.ExecuteScan(ctx, j.ScanID)
}
