package scanner

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"

	"app/models"
)

var (
	mixedScriptRe = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["'](http://[^"']+)["']`)
	mixedLinkRe   = regexp.MustCompile(`(?i)<link[^>]+href\s*=\s*["'](http://[^"']+)["']`)
	mixedImgRe    = regexp.MustCompile(`(?i)<img[^>]+src\s*=\s*["'](http://[^"']+)["']`)
	mixedFormRe   = regexp.MustCompile(`(?i)<form[^>]+action\s*=\s*["'](http://[^"']+)["']`)
	mixedIframeRe = regexp.MustCompile(`(?i)<iframe[^>]+src\s*=\s*["'](http://[^"']+)["']`)
)

func CheckMixedContent(ctx context.Context, spec TargetSpec) LayerResult {
	res := LayerResult{
		Layer:  models.LayerMixedContent,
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

	html := string(body)
	for _, m := range mixedScriptRe.FindAllStringSubmatch(html, 10) {
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerMixedContent,
			Severity:    models.SeverityHigh,
			Title:       "Mixed content: script dimuat melalui HTTP",
			Evidence:    fmt.Sprintf("Ditemukan <script src=%q> pada %s", m[1], spec.HTTPSBaseURL),
			Remediation: "Ubah URL script menjadi https:// atau gunakan path relatif.",
		})
	}
	for _, m := range mixedLinkRe.FindAllStringSubmatch(html, 10) {
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerMixedContent,
			Severity:    models.SeverityLow,
			Title:       "Mixed content: stylesheet/link dimuat melalui HTTP",
			Evidence:    fmt.Sprintf("Ditemukan <link href=%q> pada %s", m[1], spec.HTTPSBaseURL),
			Remediation: "Ubah URL stylesheet menjadi https:// atau gunakan path relatif.",
		})
	}
	for _, m := range mixedImgRe.FindAllStringSubmatch(html, 10) {
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerMixedContent,
			Severity:    models.SeverityLow,
			Title:       "Mixed content: gambar dimuat melalui HTTP",
			Evidence:    fmt.Sprintf("Ditemukan <img src=%q> pada %s", m[1], spec.HTTPSBaseURL),
			Remediation: "Ubah URL gambar menjadi https:// atau host aset secara lokal.",
		})
	}
	for _, m := range mixedFormRe.FindAllStringSubmatch(html, 10) {
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerMixedContent,
			Severity:    models.SeverityHigh,
			Title:       "Mixed content: form mengirim data melalui HTTP tidak terenkripsi",
			Evidence:    fmt.Sprintf("Ditemukan <form action=%q> pada %s", m[1], spec.HTTPSBaseURL),
			Remediation: "Ubah action form menjadi https:// atau path relatif agar data tidak dikirim plaintext.",
		})
	}
	for _, m := range mixedIframeRe.FindAllStringSubmatch(html, 10) {
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerMixedContent,
			Severity:    models.SeverityMedium,
			Title:       "Mixed content: iframe dimuat melalui HTTP",
			Evidence:    fmt.Sprintf("Ditemukan <iframe src=%q> pada %s", m[1], spec.HTTPSBaseURL),
			Remediation: "Ubah URL iframe menjadi https://.",
		})
	}

	if len(res.Findings) > 0 {
		res.Status = LayerStatusFail
	}
	return res
}
