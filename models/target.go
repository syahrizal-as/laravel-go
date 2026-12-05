package models

import "time"

type Target struct {
	ID                int64      `json:"id"`
	UserID            *int64     `json:"user_id"`
	Domain            string     `json:"domain"`
	Token             string     `json:"token"`
	ConsentAcceptedAt time.Time  `json:"consent_accepted_at"`
	VerifiedAt        *time.Time `json:"verified_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`

	Scans []Scan `json:"scans,omitzero" model:"has_many"`
}

func (t Target) IsVerified() bool {
	return t.VerifiedAt != nil
}
