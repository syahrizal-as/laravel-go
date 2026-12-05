package models

import "time"

const (
	ScanStatusQueued    = "queued"
	ScanStatusRunning   = "running"
	ScanStatusCompleted = "completed"
	ScanStatusPartial   = "partial"
	ScanStatusFailed    = "failed"
)

type Scan struct {
	ID            int64      `json:"id"`
	TargetID      int64      `json:"target_id"`
	Status        string     `json:"status"`
	Score         *int64     `json:"score"`
	LayerStatuses *string    `json:"layer_statuses"`
	StartedAt     *time.Time `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at"`
	Error         *string    `json:"error"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`

	Target   *Target   `json:"target,omitzero" model:"belongs_to"`
	Findings []Finding `json:"findings,omitzero" model:"has_many"`
}
