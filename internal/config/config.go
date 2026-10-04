package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

const DirName = ".cra"

type Product struct {
	SchemaVersion int      `json:"schema_version"`
	Name          string   `json:"name"`
	Manufacturer  string   `json:"manufacturer"`
	Version       string   `json:"version,omitempty"`
	SupportUntil  string   `json:"support_until"`
	Security      Security `json:"security"`
	Gate          Gate     `json:"gate"`
}

type Security struct {
	Contact string `json:"contact"`
}

type Gate struct {
	BlockAtSeverity string `json:"block_at_severity"`
	RequireCleanGit bool   `json:"require_clean_git"`
}

type Controls struct {
	SchemaVersion int       `json:"schema_version"`
	Controls      []Control `json:"controls"`
}

type Control struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Required    bool     `json:"required"`
	Evidence    []string `json:"evidence"`
}

func DefaultProduct() Product {
	return Product{
		SchemaVersion: 1,
		Name:          "CHANGE-ME",
		Manufacturer:  "CHANGE-ME",
		SupportUntil:  "2029-12-31",
		Security:      Security{Contact: "security@example.com"},
		Gate: Gate{
			BlockAtSeverity: "high",
			RequireCleanGit: false,
		},
	}
}

func DefaultControls() Controls {
	return Controls{
		SchemaVersion: 1,
		Controls: []Control{
			{ID: "CRA-RISK", Title: "Cybersecurity risk assessment", Description: "Document the product-specific cybersecurity risk assessment and assumptions.", Required: true, Evidence: []string{".cra/evidence/risk-assessment.md"}},
			{ID: "CRA-CVD", Title: "Coordinated vulnerability disclosure", Description: "Document how external researchers/users can report vulnerabilities.", Required: true, Evidence: []string{"SECURITY.md"}},
			{ID: "CRA-UPDATES", Title: "Security update process", Description: "Document how security fixes are built, delivered, authenticated and communicated.", Required: true, Evidence: []string{".cra/evidence/security-updates.md"}},
			{ID: "CRA-SECURE-DEFAULT", Title: "Secure-by-default rationale", Description: "Document important secure-default decisions for this product.", Required: true, Evidence: []string{".cra/evidence/secure-defaults.md"}},
			{ID: "CRA-TEST", Title: "Security verification", Description: "Point to repeatable security tests or review evidence.", Required: true, Evidence: []string{".cra/evidence/security-testing.md"}},
		},
	}
}

func LoadProduct(root string) (Product, error) {
	var p Product
	if err := readJSON(filepath.Join(root, DirName, "product.json"), &p); err != nil {
		return p, err
	}
	return p, nil
}

func LoadControls(root string) (Controls, error) {
	var c Controls
	if err := readJSON(filepath.Join(root, DirName, "controls.json"), &c); err != nil {
		return c, err
	}
	return c, nil
}

func WriteDefaults(root string) error {
	craDir := filepath.Join(root, DirName)
	if err := os.MkdirAll(filepath.Join(craDir, "evidence"), 0o755); err != nil {
		return err
	}
	if err := writeJSONIfMissing(filepath.Join(craDir, "product.json"), DefaultProduct()); err != nil {
		return err
	}
	if err := writeJSONIfMissing(filepath.Join(craDir, "controls.json"), DefaultControls()); err != nil {
		return err
	}
	return nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	return nil
}

func WriteJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o644)
}

func writeJSONIfMissing(path string, v any) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	return WriteJSON(path, v)
}
