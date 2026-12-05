package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createTargetsTable(ctx context.Context) error {
	return schema.Create(ctx, "targets", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("user_id").Nullable().Constrained().NullOnDelete()
		table.String("domain").Unique()
		table.String("token")
		table.Timestamp("consent_accepted_at")
		table.Timestamp("verified_at").Nullable()
		table.Timestamps()

		table.Index("user_id")
	})
}
