package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createScansTable(ctx context.Context) error {
	return schema.Create(ctx, "scans", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("target_id").Constrained().CascadeOnDelete()
		table.String("status")
		table.Integer("score").Nullable()
		table.Text("layer_statuses").Nullable()
		table.Timestamp("started_at").Nullable()
		table.Timestamp("finished_at").Nullable()
		table.Text("error").Nullable()
		table.Timestamps()

		table.Index("target_id", "created_at")
		table.Index("status")
	})
}
