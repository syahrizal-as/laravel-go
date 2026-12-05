package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createFindingsTable(ctx context.Context) error {
	return schema.Create(ctx, "findings", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("scan_id").Constrained().CascadeOnDelete()
		table.String("layer")
		table.String("severity")
		table.String("title")
		table.Text("evidence")
		table.Text("remediation")
		table.String("cve_id").Nullable()
		table.Timestamps()

		table.Index("scan_id", "severity")
		table.Index("layer")
	})
}
