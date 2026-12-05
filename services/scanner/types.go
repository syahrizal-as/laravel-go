package scanner

import (
	"context"
	"net/http"
	"time"
)

const (
	LayerStatusPass    = "pass"
	LayerStatusFail    = "fail"
	LayerStatusUnknown = "unknown"
)

type FindingInput struct {
	Layer       string
	Severity    string
	Title       string
	Evidence    string
	Remediation string
	CVEID       *string
}

type LayerResult struct {
	Layer    string         `json:"layer"`
	Status   string         `json:"status"`
	Score    int            `json:"score"`
	Error    string         `json:"error,omitempty"`
	Findings []FindingInput `json:"-"`
}

type Config struct {
	UserAgent            string
	Timeout              time.Duration
	OSVEndpoint          string
	AllowPrivateNetworks bool // Hanya untuk unit/integration test dengan server lokal
}

func DefaultConfig(userAgent string) Config {
	if userAgent == "" {
		userAgent = "LaravelGoSecurityScanner/1.0 (+mailto:security@localhost)"
	}
	return Config{
		UserAgent:   userAgent,
		Timeout:     10 * time.Second,
		OSVEndpoint: "https://api.osv.dev/v1/query",
	}
}

type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupCAA(ctx context.Context, name string) ([]string, error)
}

type readOnlyTransport struct {
	base      http.RoundTripper
	userAgent string
}

func (t *readOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return nil, ErrMethodNotAllowed
	}
	cloned := req.Clone(req.Context())
	if cloned.Header.Get("User-Agent") == "" {
		cloned.Header.Set("User-Agent", t.userAgent)
	}
	return t.base.RoundTrip(cloned)
}
