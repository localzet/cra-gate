package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/localzet/cra-gate/internal/execx"
)

type Paths struct {
	Dir             string `json:"dir"`
	SyftSBOM        string `json:"syft_sbom"`
	CycloneDXSBOM   string `json:"cyclonedx_sbom"`
	Vulnerabilities string `json:"vulnerabilities"`
}

type Summary struct {
	Target          string         `json:"target"`
	Packages        int            `json:"packages"`
	Vulnerabilities int            `json:"vulnerabilities"`
	Severities      map[string]int `json:"severities"`
	Paths           Paths          `json:"paths"`
}

type grypeDocument struct {
	Matches []struct {
		Vulnerability struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
		} `json:"vulnerability"`
		Artifact struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Type    string `json:"type"`
		} `json:"artifact"`
	} `json:"matches"`
}

type syftDocument struct {
	Artifacts []json.RawMessage `json:"artifacts"`
}

func Run(r execx.Runner, root, target, outDir string) (Summary, error) {
	if _, err := r.LookPath("syft"); err != nil {
		return Summary{}, fmt.Errorf("syft not found in PATH (install from https://github.com/anchore/syft)")
	}
	if _, err := r.LookPath("grype"); err != nil {
		return Summary{}, fmt.Errorf("grype not found in PATH (install from https://github.com/anchore/grype)")
	}

	if outDir == "" {
		outDir = filepath.Join(root, ".cra", "work")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return Summary{}, err
	}
	paths := Paths{
		Dir:             outDir,
		SyftSBOM:        filepath.Join(outDir, "sbom.syft.json"),
		CycloneDXSBOM:   filepath.Join(outDir, "sbom.cdx.json"),
		Vulnerabilities: filepath.Join(outDir, "vulnerabilities.json"),
	}

	// We intentionally keep Syft's native JSON for Grype input and emit CycloneDX
	// separately for interoperability/evidence. Scanning the shipped image/artifact
	// is preferable to scanning only source manifests.
	if _, err := r.Run("syft", target,
		"-o", "syft-json="+paths.SyftSBOM,
		"-o", "cyclonedx-json="+paths.CycloneDXSBOM,
	); err != nil {
		return Summary{}, err
	}

	vulnJSON, err := r.Run("grype", "sbom:"+paths.SyftSBOM, "-o", "json")
	if err != nil {
		return Summary{}, err
	}
	if err := os.WriteFile(paths.Vulnerabilities, vulnJSON, 0o644); err != nil {
		return Summary{}, err
	}

	packages, _ := countPackages(paths.SyftSBOM)
	vulns, severities, err := ParseGrype(vulnJSON)
	if err != nil {
		return Summary{}, err
	}

	return Summary{
		Target:          target,
		Packages:        packages,
		Vulnerabilities: vulns,
		Severities:      severities,
		Paths:           paths,
	}, nil
}

func ParseGrype(b []byte) (int, map[string]int, error) {
	var doc grypeDocument
	if err := json.Unmarshal(b, &doc); err != nil {
		return 0, nil, fmt.Errorf("parse grype json: %w", err)
	}
	sev := map[string]int{}
	for _, m := range doc.Matches {
		key := strings.ToLower(strings.TrimSpace(m.Vulnerability.Severity))
		if key == "" {
			key = "unknown"
		}
		sev[key]++
	}
	return len(doc.Matches), sev, nil
}

func LoadGrype(path string) ([]Finding, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc grypeDocument
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	out := make([]Finding, 0, len(doc.Matches))
	for _, m := range doc.Matches {
		out = append(out, Finding{
			ID:       m.Vulnerability.ID,
			Severity: strings.ToLower(m.Vulnerability.Severity),
			Package:  m.Artifact.Name,
			Version:  m.Artifact.Version,
			Type:     m.Artifact.Type,
		})
	}
	return out, nil
}

type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Package  string `json:"package"`
	Version  string `json:"version"`
	Type     string `json:"type"`
}

func countPackages(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var doc syftDocument
	if err := json.Unmarshal(b, &doc); err != nil {
		return 0, err
	}
	return len(doc.Artifacts), nil
}
