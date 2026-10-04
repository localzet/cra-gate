package evidence

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/localzet/cra-gate/internal/config"
	"github.com/localzet/cra-gate/internal/scan"
)

func TestSeverityRank(t *testing.T) {
	if SeverityRank("critical") <= SeverityRank("high") {
		t.Fatal("critical must rank above high")
	}
	if SeverityRank("medium") <= SeverityRank("low") {
		t.Fatal("medium must rank above low")
	}
}

func TestCheck(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "SECURITY.md"), []byte("security"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := config.DefaultProduct()
	p.Name = "Demo"
	p.Manufacturer = "ACME"
	controls := config.Controls{Controls: []config.Control{{ID: "CVD", Required: true, Evidence: []string{"SECURITY.md"}}}}
	findings := []scan.Finding{{ID: "CVE-1", Severity: "medium"}}
	got := Check(root, p, controls, findings)
	if !got.Passed {
		t.Fatalf("expected pass: %#v", got)
	}

	findings = append(findings, scan.Finding{ID: "CVE-2", Severity: "high"})
	got = Check(root, p, controls, findings)
	if got.Passed || got.Totals.BlockingVulns != 1 {
		t.Fatalf("expected blocked high vuln: %#v", got)
	}
}
