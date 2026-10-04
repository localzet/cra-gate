package snapshot

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/localzet/cra-gate/internal/config"
	"github.com/localzet/cra-gate/internal/evidence"
	"github.com/localzet/cra-gate/internal/gitx"
	"github.com/localzet/cra-gate/internal/scan"
)

type Release struct {
	SchemaVersion int             `json:"schema_version"`
	Version       string          `json:"version"`
	CreatedAt     time.Time       `json:"created_at"`
	Status        string          `json:"status"`
	Product       config.Product  `json:"product"`
	Git           gitx.Meta       `json:"git"`
	Scan          scan.Summary    `json:"scan"`
	Check         evidence.Result `json:"check"`
}

type Manifest struct {
	Algorithm string         `json:"algorithm"`
	Files     []ManifestFile `json:"files"`
}

type ManifestFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

func Create(root, version string, p config.Product, s scan.Summary, check evidence.Result, git gitx.Meta) (string, error) {
	if strings.TrimSpace(version) == "" {
		return "", fmt.Errorf("release version is required")
	}
	safe := sanitize(version)
	dir := filepath.Join(root, ".cra", "releases", safe)
	if _, err := os.Stat(dir); err == nil {
		return "", fmt.Errorf("release snapshot already exists: %s", dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}

	copies := map[string]string{
		filepath.Join(root, ".cra", "product.json"):  "product.json",
		filepath.Join(root, ".cra", "controls.json"): "controls.json",
		s.Paths.SyftSBOM:        "sbom.syft.json",
		s.Paths.CycloneDXSBOM:   "sbom.cdx.json",
		s.Paths.Vulnerabilities: "vulnerabilities.json",
	}
	for src, dst := range copies {
		if err := copyFile(src, filepath.Join(dir, dst)); err != nil {
			return "", err
		}
	}

	status := "ready"
	if !check.Passed {
		status = "blocked"
	}
	rel := Release{
		SchemaVersion: 1,
		Version:       version,
		CreatedAt:     time.Now().UTC(),
		Status:        status,
		Product:       p,
		Git:           git,
		Scan:          s,
		Check:         check,
	}
	if err := writeJSON(filepath.Join(dir, "release.json"), rel); err != nil {
		return "", err
	}
	if err := writeJSON(filepath.Join(dir, "check.json"), check); err != nil {
		return "", err
	}

	manifest, err := hashDir(dir)
	if err != nil {
		return "", err
	}
	if err := writeJSON(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		return "", err
	}
	return dir, nil
}

func sanitize(s string) string {
	s = strings.TrimSpace(s)
	replacer := strings.NewReplacer("/", "_", "\\", "_", "..", "_")
	return replacer.Replace(s)
}

func hashDir(dir string) (Manifest, error) {
	var files []ManifestFile
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Base(path) == "manifest.json" {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		h := sha256.New()
		n, err := io.Copy(h, f)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		files = append(files, ManifestFile{Path: filepath.ToSlash(rel), SHA256: hex.EncodeToString(h.Sum(nil)), Size: n})
		return nil
	})
	if err != nil {
		return Manifest{}, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return Manifest{Algorithm: "sha256", Files: files}, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o644)
}
