package report

import (
	"fmt"
	"strconv"
	"strings"

	"vulnera/internal/model"
)

// Report visual system shared by the HTML and PDF renderers. The design follows
// the user's SAST report generator: light paper pages, a deep navy brand band,
// severity badges and summary cards, and a detailed findings register.

const defaultBrandColor = "#1a365d"

func brandColor(doc *Document) string {
	if doc != nil && doc.Branding.Color != "" {
		if _, _, _, ok := hexRGB(doc.Branding.Color); ok {
			return strings.ToLower(doc.Branding.Color)
		}
	}
	return defaultBrandColor
}

func brandOrg(doc *Document) string {
	if doc != nil && strings.TrimSpace(doc.Branding.OrgName) != "" {
		return strings.TrimSpace(doc.Branding.OrgName)
	}
	return "Vulnera"
}

func reportTitle(doc *Document) string {
	if doc.Kind == KindExecutive {
		return "Executive Summary Report"
	}
	return "Technical Vulnerability Report"
}

func reportSubtitle(doc *Document) string {
	if doc.Kind == KindExecutive {
		return "Risk overview and remediation priorities for decision makers"
	}
	return "Detailed findings, evidence and remediation guidance for engineering teams"
}

func hexRGB(hex string) (r, g, b float64, ok bool) {
	h := strings.TrimPrefix(strings.TrimSpace(hex), "#")
	if len(h) == 3 {
		h = string([]byte{h[0], h[0], h[1], h[1], h[2], h[2]})
	}
	if len(h) != 6 {
		return 0, 0, 0, false
	}
	v, err := strconv.ParseUint(h, 16, 32)
	if err != nil {
		return 0, 0, 0, false
	}
	return float64((v>>16)&0xff) / 255, float64((v>>8)&0xff) / 255, float64(v&0xff) / 255, true
}

// mixHex blends hex toward white by amount (0 keeps the color, 1 is white).
func mixHex(hex string, amount float64) string {
	r, g, b, ok := hexRGB(hex)
	if !ok {
		return hex
	}
	if amount < 0 {
		amount = 0
	}
	if amount > 1 {
		amount = 1
	}
	m := func(c float64) uint8 { return uint8((c+(1-c)*amount)*255 + 0.5) }
	return fmt.Sprintf("#%02x%02x%02x", m(r), m(g), m(b))
}

func severityColor(sev string) string {
	switch strings.ToLower(sev) {
	case model.SeverityCritical:
		return "#7f1d1d"
	case model.SeverityHigh:
		return "#c0392b"
	case model.SeverityMedium:
		return "#b45309"
	case model.SeverityLow:
		return "#2f6f4f"
	default:
		return "#4b5563"
	}
}

func severitySoft(sev string) string {
	return mixHex(severityColor(sev), 0.88)
}

func postureColor(posture string) string {
	switch strings.ToLower(posture) {
	case "critical":
		return "#7f1d1d"
	case "high":
		return "#c0392b"
	case "moderate":
		return "#b45309"
	case "low":
		return "#2f6f4f"
	default:
		return "#4b5563"
	}
}

func statusChipClass(status string) string {
	switch strings.ToLower(status) {
	case model.StatusConfirmed:
		return "st-confirmed"
	case model.StatusHighConfidence:
		return "st-high"
	case model.StatusPotential, model.StatusNeedsInvestigation:
		return "st-potential"
	case model.StatusRejected, model.StatusFixed:
		return "st-closed"
	default:
		return "st-other"
	}
}

func statusLabel(status string) string {
	return strings.ReplaceAll(status, "_", " ")
}
