package execx

import (
	"bytes"
	"fmt"
	"os/exec"
)

type Runner interface {
	Run(name string, args ...string) ([]byte, error)
	LookPath(name string) (string, error)
}

type OSRunner struct{}

func (OSRunner) Run(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if stderr.Len() > 0 {
			return stdout.Bytes(), fmt.Errorf("%s %v: %w: %s", name, args, err, stderr.String())
		}
		return stdout.Bytes(), fmt.Errorf("%s %v: %w", name, args, err)
	}
	return stdout.Bytes(), nil
}

func (OSRunner) LookPath(name string) (string, error) { return exec.LookPath(name) }
