package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"app/models"
)

type DetectedLibrary struct {
	Name    string
	Package string
	Version string
}

var libraryPatterns = []struct {
	name string
	pkg  string
	re   *regexp.Regexp
}{
	{"jQuery", "jquery", regexp.MustCompile(`(?i)jquery[.-](\d+\.\d+\.\d+)`)},
	{"Bootstrap", "bootstrap", regexp.MustCompile(`(?i)bootstrap[.-](\d+\.\d+\.\d+)`)},
	{"Vue", "vue", regexp.MustCompile(`(?i)vue(?:@|[.-])(\d+\.\d+\.\d+)`)},
	{"React", "react", regexp.MustCompile(`(?i)react(?:-dom)?(?:@|[.-])(\d+\.\d+\.\d+)`)},
	{"Angular", "@angular/core", regexp.MustCompile(`(?i)angular(?:@|[.-])(\d+\.\d+\.\d+)`)},
	{"Lodash", "lodash", regexp.MustCompile(`(?i)lodash[.-](\d+\.\d+\.\d+)`)},
}

var unversionedHintRe = regexp.MustCompile(`(?i)(jquery|bootstrap|vue|react|angular|lodash)`)

func DetectLibraries(html string) (detected []DetectedLibrary, unversioned bool) {
	seen := map[string]bool{}
	for _, pat := range libraryPatterns {
		for _, m := range pat.re.FindAllStringSubmatch(html, -1) {
			key := pat.pkg + "@" + m[1]
			if !seen[key] {
				seen[key] = true
				detected = append(detected, DetectedLibrary{
					Name:    pat.name,
					Package: pat.pkg,
					Version: m[1],
				})
			}
		}
	}
	if len(detected) == 0 && unversionedHintRe.MatchString(html) {
		unversioned = true
	}
	return detected, unversioned
}

type osvQueryReq struct {
	Version string     `json:"version"`
	Package osvPackage `json:"package"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvQueryResp struct {
	Vulns []struct {
		ID       string `json:"id"`
		Summary  string `json:"summary"`
		Severity []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		} `json:"severity"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	} `json:"vulns"`
}

func CheckLibraries(ctx context.Context, spec TargetSpec) LayerResult {
	res := LayerResult{
		Layer:  models.LayerLibraries,
		Status: LayerStatusPass,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.HTTPSBaseURL, nil)
	if err != nil {
		res.Status = LayerStatusUnknown
		res.Error = err.Error()
		return res
	}
	resp, err := spec.HTTPClient.Do(req)
	if err != nil {
		res.Status = LayerStatusUnknown
		res.Error = fmt.Sprintf("gagal mengambil HTML dari %s: %v", spec.HTTPSBaseURL, err)
		return res
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	_ = resp.Body.Close()

	detected, unversioned := DetectLibraries(string(body))
	if unversioned && len(detected) == 0 {
		res.Status = LayerStatusUnknown
		res.Error = "library frontend terdeteksi namun versinya tidak dapat dipastikan"
		return res
	}
	if len(detected) == 0 {
		return res
	}

	osvEndpoint := spec.Config.OSVEndpoint
	if osvEndpoint == "" {
		osvEndpoint = "https://api.osv.dev/v1/query"
	}
	osvClient := &http.Client{Timeout: spec.Config.Timeout}

	for _, lib := range detected {
		payload, _ := json.Marshal(osvQueryReq{
			Version: lib.Version,
			Package: osvPackage{Name: lib.Package, Ecosystem: "npm"},
		})
		osvReq, err := http.NewRequestWithContext(ctx, http.MethodPost, osvEndpoint, bytes.NewReader(payload))
		if err != nil {
			continue
		}
		osvReq.Header.Set("Content-Type", "application/json")
		osvResp, err := osvClient.Do(osvReq)
		if err != nil {
			res.Status = LayerStatusUnknown
			res.Error = fmt.Sprintf("gagal query OSV untuk %s@%s: %v", lib.Package, lib.Version, err)
			return res
		}
		var parsed osvQueryResp
		_ = json.NewDecoder(io.LimitReader(osvResp.Body, 256*1024)).Decode(&parsed)
		_ = osvResp.Body.Close()

		for _, v := range parsed.Vulns {
			sev := mapOSVSeverity(v.DatabaseSpecific.Severity, v.Severity)
			cveID := v.ID
			title := fmt.Sprintf("%s %s rentan (%s)", lib.Name, lib.Version, v.ID)
			if v.Summary != "" {
				title = fmt.Sprintf("%s %s: %s", lib.Name, lib.Version, v.Summary)
			}
			res.Findings = append(res.Findings, FindingInput{
				Layer:       models.LayerLibraries,
				Severity:    sev,
				Title:       title,
				Evidence:    fmt.Sprintf("Terdeteksi %s versi %s pada %s (OSV: %s)", lib.Package, lib.Version, spec.HTTPSBaseURL, v.ID),
				Remediation: fmt.Sprintf("Upgrade %s ke versi terbaru yang sudah menambal %s.", lib.Package, v.ID),
				CVEID:       &cveID,
			})
		}
	}

	if len(res.Findings) > 0 {
		res.Status = LayerStatusFail
	}
	return res
}

func mapOSVSeverity(dbSev string, severities []struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}) string {
	switch strings.ToUpper(strings.TrimSpace(dbSev)) {
	case "CRITICAL":
		return models.SeverityCritical
	case "HIGH":
		return models.SeverityHigh
	case "MODERATE", "MEDIUM":
		return models.SeverityMedium
	case "LOW":
		return models.SeverityLow
	}
	for _, s := range severities {
		if score, err := strconv.ParseFloat(s.Score, 64); err == nil {
			switch {
			case score >= 9.0:
				return models.SeverityCritical
			case score >= 7.0:
				return models.SeverityHigh
			case score >= 4.0:
				return models.SeverityMedium
			default:
				return models.SeverityLow
			}
		}
	}
	return models.SeverityMedium
}
