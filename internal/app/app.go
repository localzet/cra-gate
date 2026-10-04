package app

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/localzet/cra-gate/internal/config"
	"github.com/localzet/cra-gate/internal/evidence"
	"github.com/localzet/cra-gate/internal/execx"
	"github.com/localzet/cra-gate/internal/gitx"
	"github.com/localzet/cra-gate/internal/report"
	"github.com/localzet/cra-gate/internal/scan"
	"github.com/localzet/cra-gate/internal/snapshot"
)

const version = "0.1.0"

func Run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		usage(stdout)
		return nil
	}
	switch args[0] {
	case "help", "-h", "--help":
		usage(stdout)
		return nil
	case "version", "--version":
		fmt.Fprintln(stdout, version)
		return nil
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "doctor":
		return cmdDoctor(args[1:], stdout, stderr)
	case "scan":
		return cmdScan(args[1:], stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "release":
		return cmdRelease(args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown command %q (try: cra help)", args[0])
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `cra-gate - CRA-oriented release evidence gate

Usage:
  cra init [--root .]
  cra doctor [--root .]
  cra scan [--root .] [--target .] [--out .cra/work]
  cra check [--root .] [--work .cra/work] [--json]
  cra release --version v1.2.3 [--root .] [--target .]

What it does:
  scan     Syft -> SBOM; Grype -> known-vulnerability findings
  check    validates product metadata, required evidence, severity gate
  release  scan + check + immutable-ish SHA-256 evidence snapshot

This is a readiness/evidence tool, not a conformity certificate.
`)
}

func cmdInit(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "project root")
	if err := fs.Parse(args); err != nil {
		return err
	}
	abs, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	if err := config.WriteDefaults(abs); err != nil {
		return err
	}
	writeEvidenceTemplates(abs)
	fmt.Fprintf(stdout, "Initialized %s\n", filepath.Join(abs, ".cra"))
	fmt.Fprintln(stdout, "Edit .cra/product.json, then run: cra doctor && cra scan && cra check")
	return nil
}

func writeEvidenceTemplates(root string) {
	templates := map[string]string{
		".cra/evidence/risk-assessment.md":  "# Cybersecurity risk assessment\n\nDescribe assets, trust boundaries, threats, assumptions, risks, decisions and residual risk.\n",
		".cra/evidence/security-updates.md": "# Security update process\n\nDescribe how fixes are built, signed/authenticated, distributed, rolled back and communicated.\n",
		".cra/evidence/secure-defaults.md":  "# Secure-by-default decisions\n\nRecord security-relevant defaults and why they are safe for intended/foreseeable use.\n",
		".cra/evidence/security-testing.md": "# Security verification\n\nLink repeatable tests/reviews here (SAST, fuzzing, integration tests, threat-specific tests, etc.).\n",
		"SECURITY.md":                       "# Security Policy\n\nReport vulnerabilities to security@example.com.\n",
	}
	for rel, body := range templates {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if _, err := os.Stat(path); err == nil {
			continue
		}
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		_ = os.WriteFile(path, []byte(body), 0o644)
	}
}

func cmdDoctor(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	_ = fs.String("root", ".", "project root")
	if err := fs.Parse(args); err != nil {
		return err
	}
	r := execx.OSRunner{}
	ok := true
	for _, name := range []string{"git", "syft", "grype"} {
		if p, err := r.LookPath(name); err == nil {
			fmt.Fprintf(stdout, "✓ %-6s %s\n", name, p)
		} else {
			fmt.Fprintf(stdout, "✗ %-6s not found\n", name)
			if name != "git" {
				ok = false
			}
		}
	}
	if !ok {
		return errors.New("missing required scanner(s): install syft and grype")
	}
	return nil
}

func cmdScan(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "project root")
	target := fs.String("target", ".", "Syft target: source dir, artifact dir, container image, etc.")
	out := fs.String("out", "", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	abs, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	targetValue := *target
	if *target == "." {
		targetValue = abs
	}
	s, err := scan.Run(execx.OSRunner{}, abs, targetValue, *out)
	if err != nil {
		return err
	}
	report.ScanSummary(stdout, s)
	return nil
}

func cmdCheck(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "project root")
	work := fs.String("work", "", "scan work directory")
	jsonOut := fs.Bool("json", false, "print JSON result")
	if err := fs.Parse(args); err != nil {
		return err
	}
	abs, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	p, err := config.LoadProduct(abs)
	if err != nil {
		return err
	}
	c, err := config.LoadControls(abs)
	if err != nil {
		return err
	}
	workDir := *work
	if workDir == "" {
		workDir = filepath.Join(abs, ".cra", "work")
	}
	findings, err := scan.LoadGrype(filepath.Join(workDir, "vulnerabilities.json"))
	if err != nil {
		return fmt.Errorf("load scan results: %w (run cra scan first)", err)
	}
	res := evidence.Check(abs, p, c, findings)
	_ = os.MkdirAll(workDir, 0o755)
	_ = config.WriteJSON(filepath.Join(workDir, "check.json"), res)
	if *jsonOut {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(stdout, string(b))
	} else {
		report.CheckSummary(stdout, res)
	}
	if !res.Passed {
		return errors.New("release gate blocked")
	}
	return nil
}

func cmdRelease(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("release", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "project root")
	target := fs.String("target", ".", "shippable scan target")
	relVersion := fs.String("version", "", "release version")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *relVersion == "" {
		return errors.New("--version is required")
	}
	abs, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	p, err := config.LoadProduct(abs)
	if err != nil {
		return err
	}
	p.Version = *relVersion
	c, err := config.LoadControls(abs)
	if err != nil {
		return err
	}
	targetValue := *target
	if *target == "." {
		targetValue = abs
	}
	s, err := scan.Run(execx.OSRunner{}, abs, targetValue, "")
	if err != nil {
		return err
	}
	findings, err := scan.LoadGrype(s.Paths.Vulnerabilities)
	if err != nil {
		return err
	}
	res := evidence.Check(abs, p, c, findings)
	git := gitx.Read(execx.OSRunner{}, abs)
	if p.Gate.RequireCleanGit && git.Dirty {
		res.Passed = false
		res.ProductErrors = append(res.ProductErrors, "git working tree is dirty but gate.require_clean_git=true")
	}
	dir, err := snapshot.Create(abs, *relVersion, p, s, res, git)
	if err != nil {
		return err
	}
	report.ScanSummary(stdout, s)
	fmt.Fprintln(stdout)
	report.CheckSummary(stdout, res)
	fmt.Fprintf(stdout, "\nSnapshot: %s\n", dir)
	if !res.Passed {
		return errors.New("release snapshot created, but gate is blocked")
	}
	return nil
}
