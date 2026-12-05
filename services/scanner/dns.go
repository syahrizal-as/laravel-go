package scanner

import (
	"context"
	"fmt"
	"strings"

	"app/models"
)

func CheckDNS(ctx context.Context, spec TargetSpec) LayerResult {
	res := LayerResult{
		Layer:  models.LayerDNS,
		Status: LayerStatusPass,
	}
	resolver := spec.Resolver
	if resolver == nil {
		resolver = NewDefaultResolver()
	}

	txtRecords, err := resolver.LookupTXT(ctx, spec.Domain)
	if err != nil {
		res.Status = LayerStatusUnknown
		res.Error = fmt.Sprintf("gagal lookup TXT %s: %v", spec.Domain, err)
		return res
	}

	var spfRecords []string
	for _, r := range txtRecords {
		trimmed := strings.TrimSpace(r)
		if strings.HasPrefix(strings.ToLower(trimmed), "v=spf1") {
			spfRecords = append(spfRecords, trimmed)
		}
	}
	switch {
	case len(spfRecords) == 0:
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerDNS,
			Severity:    models.SeverityMedium,
			Title:       "Record SPF tidak ditemukan",
			Evidence:    fmt.Sprintf("TXT lookup pada %s tidak mengandung v=spf1", spec.Domain),
			Remediation: "Tambahkan TXT record SPF, contoh: v=spf1 include:_spf.provider.com -all",
		})
	case len(spfRecords) > 1:
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerDNS,
			Severity:    models.SeverityMedium,
			Title:       "Terdapat lebih dari satu record SPF",
			Evidence:    fmt.Sprintf("Ditemukan %d record v=spf1 pada %s", len(spfRecords), spec.Domain),
			Remediation: "Gabungkan seluruh mekanisme pengiriman email ke dalam satu TXT record v=spf1.",
		})
	case strings.Contains(spfRecords[0], "+all") || strings.Contains(spfRecords[0], "?all"):
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerDNS,
			Severity:    models.SeverityMedium,
			Title:       "Konfigurasi SPF terlalu permisif (+all atau ?all)",
			Evidence:    fmt.Sprintf("SPF record: %s", spfRecords[0]),
			Remediation: "Ganti +all/?all menjadi -all (atau minimal ~all selama masa transisi).",
		})
	}

	dmarcName := "_dmarc." + spec.Domain
	dmarcRecords, dmarcErr := resolver.LookupTXT(ctx, dmarcName)
	var dmarcVal string
	if dmarcErr == nil {
		for _, r := range dmarcRecords {
			if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(r)), "V=DMARC1") {
				dmarcVal = strings.TrimSpace(r)
				break
			}
		}
	}
	if dmarcVal == "" {
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerDNS,
			Severity:    models.SeverityMedium,
			Title:       "Record DMARC tidak ditemukan",
			Evidence:    fmt.Sprintf("TXT lookup pada %s tidak menemukan v=DMARC1", dmarcName),
			Remediation: fmt.Sprintf("Tambahkan TXT record pada %s: v=DMARC1; p=quarantine; rua=mailto:dmarc@%s", dmarcName, spec.Domain),
		})
	} else if strings.Contains(strings.ToLower(dmarcVal), "p=none") {
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerDNS,
			Severity:    models.SeverityLow,
			Title:       "Kebijakan DMARC masih p=none (hanya monitoring)",
			Evidence:    fmt.Sprintf("DMARC record: %s", dmarcVal),
			Remediation: "Tingkatkan kebijakan DMARC secara bertahap ke p=quarantine lalu p=reject.",
		})
	}

	caaRecords, caaErr := resolver.LookupCAA(ctx, spec.Domain)
	if caaErr == nil && len(caaRecords) == 0 {
		res.Findings = append(res.Findings, FindingInput{
			Layer:       models.LayerDNS,
			Severity:    models.SeverityLow,
			Title:       "Record CAA tidak ditemukan",
			Evidence:    fmt.Sprintf("CAA lookup pada %s kosong", spec.Domain),
			Remediation: "Tambahkan record CAA untuk membatasi CA yang berhak menerbitkan sertifikat (misal: 0 issue \"letsencrypt.org\").",
		})
	}

	if len(res.Findings) > 0 {
		res.Status = LayerStatusFail
	}
	return res
}
