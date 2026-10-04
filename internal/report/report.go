package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/localzet/cra-gate/internal/evidence"
	"github.com/localzet/cra-gate/internal/scan"
)

func ScanSummary(w io.Writer, s scan.Summary) {
	fmt.Fprintf(w, "Target:          %s\n", s.Target)
	fmt.Fprintf(w, "Packages:        %d\n", s.Packages)
	fmt.Fprintf(w, "Vulnerabilities: %d\n", s.Vulnerabilities)
	keys := make([]string, 0, len(s.Severities))
	for k := range s.Severities {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "  %-10s %d\n", strings.ToUpper(k), s.Severities[k])
	}
	fmt.Fprintf(w, "SBOM:            %s\n", s.Paths.CycloneDXSBOM)
	fmt.Fprintf(w, "Findings:        %s\n", s.Paths.Vulnerabilities)
}

func CheckSummary(w io.Writer, r evidence.Result) {
	status := "PASS"
	if !r.Passed {
		status = "BLOCKED"
	}
	fmt.Fprintf(w, "CRA release gate: %s\n", status)
	fmt.Fprintf(w, "Severity gate:    %s+\n", strings.ToUpper(r.Threshold))
	fmt.Fprintf(w, "Controls:         %d/%d required passed\n", r.Totals.PassedControls, r.Totals.RequiredControls)
	fmt.Fprintf(w, "Blocking vulns:   %d\n", r.Totals.BlockingVulns)
	if len(r.ProductErrors) > 0 {
		fmt.Fprintln(w, "\nProduct configuration:")
		for _, e := range r.ProductErrors {
			fmt.Fprintf(w, "  ✗ %s\n", e)
		}
	}
	if len(r.Controls) > 0 {
		fmt.Fprintln(w, "\nEvidence controls:")
		for _, c := range r.Controls {
			mark := "✓"
			if !c.Passed {
				mark = "✗"
			}
			suffix := ""
			if len(c.Missing) > 0 {
				suffix = " missing: " + strings.Join(c.Missing, ", ")
			}
			fmt.Fprintf(w, "  %s %-18s %s%s\n", mark, c.ID, c.Title, suffix)
		}
	}
	if len(r.BlockingVulns) > 0 {
		fmt.Fprintln(w, "\nBlocking vulnerabilities:")
		limit := len(r.BlockingVulns)
		if limit > 20 {
			limit = 20
		}
		for _, f := range r.BlockingVulns[:limit] {
			fmt.Fprintf(w, "  %-10s %-18s %s@%s\n", strings.ToUpper(f.Severity), f.ID, f.Package, f.Version)
		}
		if len(r.BlockingVulns) > limit {
			fmt.Fprintf(w, "  ... and %d more\n", len(r.BlockingVulns)-limit)
		}
	}
}
