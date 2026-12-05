package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"go.laravel.com/model"

	"app/models"
)

type Service struct {
	Config      Config
	Resolver    Resolver
	SpecBuilder func(domain string, cfg Config) TargetSpec
}

func NewService(cfg Config) *Service {
	return &Service{
		Config:   cfg,
		Resolver: NewDefaultResolver(),
		SpecBuilder: func(domain string, c Config) TargetSpec {
			return NewTargetSpec(domain, c)
		},
	}
}

func (s *Service) RunAllLayers(ctx context.Context, domain string) (int, []LayerResult, []FindingInput) {
	spec := s.SpecBuilder(domain, s.Config)
	if s.Resolver != nil {
		spec.Resolver = s.Resolver
	}

	results := []LayerResult{
		CheckTLS(ctx, spec),
		CheckHeaders(ctx, spec),
		CheckDNS(ctx, spec),
		CheckSensitiveFiles(ctx, spec),
		CheckMixedContent(ctx, spec),
		CheckLibraries(ctx, spec),
		CheckPorts(ctx, spec),
	}

	score, scored := ComputeScores(results)
	var allFindings []FindingInput
	for _, r := range scored {
		allFindings = append(allFindings, r.Findings...)
	}

	sort.SliceStable(allFindings, func(i, j int) bool {
		return models.SeverityRank(allFindings[i].Severity) < models.SeverityRank(allFindings[j].Severity)
	})

	return score, scored, allFindings
}

func (s *Service) ExecuteScan(ctx context.Context, scanID int64) error {
	scan, err := model.Find[models.Scan](ctx, scanID)
	if err != nil {
		return err
	}
	target, err := model.Find[models.Target](ctx, scan.TargetID)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	scan.Status = models.ScanStatusRunning
	scan.StartedAt = &now
	if err := model.Save(ctx, &scan); err != nil {
		return err
	}

	totalScore, layers, findings := s.RunAllLayers(ctx, target.Domain)

	unknownCount := 0
	for _, l := range layers {
		if l.Status == LayerStatusUnknown {
			unknownCount++
		}
	}

	for _, f := range findings {
		row := models.Finding{
			ScanID:      scan.ID,
			Layer:       f.Layer,
			Severity:    f.Severity,
			Title:       f.Title,
			Evidence:    f.Evidence,
			Remediation: f.Remediation,
			CVEID:       f.CVEID,
		}
		if err := model.Create(ctx, &row); err != nil {
			return err
		}
	}

	layerJSONBytes, _ := json.Marshal(layers)
	layerJSON := string(layerJSONBytes)
	finished := time.Now().UTC()
	score64 := int64(totalScore)

	scan.Score = &score64
	scan.LayerStatuses = &layerJSON
	scan.FinishedAt = &finished

	switch {
	case unknownCount == len(layers):
		scan.Status = models.ScanStatusFailed
		msg := "semua 6 lapis pemeriksaan gagal dijalankan"
		scan.Error = &msg
	case unknownCount > 0:
		scan.Status = models.ScanStatusPartial
	default:
		scan.Status = models.ScanStatusCompleted
	}

	if err := model.Save(ctx, &scan); err != nil {
		return err
	}

	summary := fmt.Sprintf("status=%s score=%d findings=%d", scan.Status, totalScore, len(findings))
	_ = RecordAudit(ctx, "worker", "scan_completed", target.Domain, "127.0.0.1", summary)
	return nil
}
