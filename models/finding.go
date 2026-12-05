package models

import "time"

const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
)

const (
	LayerTLS            = "tls"
	LayerHeaders        = "headers"
	LayerDNS            = "dns"
	LayerSensitiveFiles = "sensitive_files"
	LayerMixedContent   = "mixed_content"
	LayerLibraries      = "libraries"
	LayerPorts          = "ports"
)

type Finding struct {
	ID          int64     `json:"id"`
	ScanID      int64     `json:"scan_id"`
	Layer       string    `json:"layer"`
	Severity    string    `json:"severity"`
	Title       string    `json:"title"`
	Evidence    string    `json:"evidence"`
	Remediation string    `json:"remediation"`
	CVEID       *string   `json:"cve_id" db:"cve_id"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`

	Scan *Scan `json:"scan,omitzero" model:"belongs_to"`
}

func SeverityRank(severity string) int {
	switch severity {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 3
	default:
		return 4
	}
}
