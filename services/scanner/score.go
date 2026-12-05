package scanner

import "app/models"

const MaxDeductionPerLayer = 30

func SeverityDeduction(severity string) int {
	switch severity {
	case models.SeverityCritical:
		return 25
	case models.SeverityHigh:
		return 12
	case models.SeverityMedium:
		return 5
	case models.SeverityLow:
		return 1
	default:
		return 0
	}
}

func ScoreBand(score int) string {
	switch {
	case score >= 90:
		return "Baik"
	case score >= 70:
		return "Perlu perhatian"
	case score >= 50:
		return "Berisiko"
	default:
		return "Kritis"
	}
}

// ComputeScores menghitung skor per lapis (maks pengurangan 30 per lapis) dan skor total (0-100).
func ComputeScores(layers []LayerResult) (int, []LayerResult) {
	totalDeduction := 0
	out := make([]LayerResult, len(layers))

	for i, l := range layers {
		deduction := 0
		for _, f := range l.Findings {
			deduction += SeverityDeduction(f.Severity)
		}
		if deduction > MaxDeductionPerLayer {
			deduction = MaxDeductionPerLayer
		}
		l.Score = 100 - deduction
		if l.Score < 0 {
			l.Score = 0
		}
		totalDeduction += deduction
		out[i] = l
	}

	total := 100 - totalDeduction
	if total < 0 {
		total = 0
	}
	return total, out
}
