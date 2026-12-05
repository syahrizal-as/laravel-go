package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createAuditLogsTable(ctx context.Context) error {
	return schema.Create(ctx, "audit_logs", func(table *schema.Blueprint) {
		table.ID()
		table.String("actor")
		table.String("action")
		table.String("target")
		table.String("ip")
		table.Text("summary").Nullable()
		table.Timestamps()

		table.Index("action", "created_at")
		table.Index("target")
	})
}
