package evidence

import (
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/localzet/cra-gate/internal/config"
	"github.com/localzet/cra-gate/internal/scan"
)

type Result struct {
	Passed        bool            `json:"passed"`
	Threshold     string          `json:"threshold"`
	ProductErrors []string        `json:"product_errors"`
	Controls      []ControlResult `json:"controls"`
	BlockingVulns []scan.Finding  `json:"blocking_vulnerabilities"`
	Totals        Totals          `json:"totals"`
}

type Totals struct {
	RequiredControls int `json:"required_controls"`
	PassedControls   int `json:"passed_controls"`
	BlockingVulns    int `json:"blocking_vulnerabilities"`
}

type ControlResult struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Required bool     `json:"required"`
	Passed   bool     `json:"passed"`
	Missing  []string `json:"missing_evidence,omitempty"`
}

func Check(root string, p config.Product, controls config.Controls, findings []scan.Finding) Result {
	result := Result{Passed: true, Threshold: strings.ToLower(p.Gate.BlockAtSeverity)}
	if result.Threshold == "" {
		result.Threshold = "high"
	}

	result.ProductErrors = validateProduct(p)
	if len(result.ProductErrors) > 0 {
		result.Passed = false
	}

	for _, c := range controls.Controls {
		cr := ControlResult{ID: c.ID, Title: c.Title, Required: c.Required, Passed: true}
		if c.Required {
			result.Totals.RequiredControls++
		}
		for _, rel := range c.Evidence {
			path := filepath.Join(root, filepath.FromSlash(rel))
			b, err := os.ReadFile(path)
			if err != nil || len(strings.TrimSpace(string(b))) == 0 || strings.Contains(string(b), "CRA-GATE-TODO") {
				cr.Passed = false
				cr.Missing = append(cr.Missing, rel)
			}
		}
		if cr.Passed && c.Required {
			result.Totals.PassedControls++
		}
		if c.Required && !cr.Passed {
			result.Passed = false
		}
		result.Controls = append(result.Controls, cr)
	}

	thresholdRank := SeverityRank(result.Threshold)
	for _, f := range findings {
		if SeverityRank(f.Severity) >= thresholdRank && thresholdRank > 0 {
			result.BlockingVulns = append(result.BlockingVulns, f)
		}
	}
	result.Totals.BlockingVulns = len(result.BlockingVulns)
	if len(result.BlockingVulns) > 0 {
		result.Passed = false
	}
	return result
}

func validateProduct(p config.Product) []string {
	var errs []string
	if strings.TrimSpace(p.Name) == "" || p.Name == "CHANGE-ME" {
		errs = append(errs, "product.name is not configured")
	}
	if strings.TrimSpace(p.Manufacturer) == "" || p.Manufacturer == "CHANGE-ME" {
		errs = append(errs, "product.manufacturer is not configured")
	}
	if _, err := mail.ParseAddress(p.Security.Contact); err != nil {
		errs = append(errs, "security.contact is not a valid email address")
	}
	if p.SupportUntil == "" {
		errs = append(errs, "support_until is empty")
	} else if t, err := time.Parse("2006-01-02", p.SupportUntil); err != nil {
		errs = append(errs, "support_until must be YYYY-MM-DD")
	} else if t.Before(time.Now().AddDate(0, 0, -1)) {
		errs = append(errs, "support_until is in the past")
	}
	if SeverityRank(p.Gate.BlockAtSeverity) == 0 {
		errs = append(errs, fmt.Sprintf("unsupported gate.block_at_severity %q", p.Gate.BlockAtSeverity))
	}
	return errs
}

func SeverityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "negligible":
		return 1
	case "low":
		return 2
	case "medium":
		return 3
	case "high":
		return 4
	case "critical":
		return 5
	default:
		return 0
	}
}
