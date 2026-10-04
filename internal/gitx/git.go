package gitx

import (
	"strings"

	"github.com/localzet/cra-gate/internal/execx"
)

type Meta struct {
	Commit string `json:"commit,omitempty"`
	Branch string `json:"branch,omitempty"`
	Dirty  bool   `json:"dirty"`
}

func Read(r execx.Runner, root string) Meta {
	// git -C keeps this independent from the CLI's current working directory.
	commit, _ := r.Run("git", "-C", root, "rev-parse", "HEAD")
	branch, _ := r.Run("git", "-C", root, "rev-parse", "--abbrev-ref", "HEAD")
	status, _ := r.Run("git", "-C", root, "status", "--porcelain")
	return Meta{
		Commit: strings.TrimSpace(string(commit)),
		Branch: strings.TrimSpace(string(branch)),
		Dirty:  strings.TrimSpace(string(status)) != "",
	}
}
