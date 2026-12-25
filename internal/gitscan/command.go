package gitscan

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type Repository struct {
	Root string
}

func Open(ctx context.Context, path string) (Repository, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return Repository{}, err
	}
	if info, err := os.Stat(absolute); err != nil {
		return Repository{}, err
	} else if !info.IsDir() {
		return Repository{}, fmt.Errorf("%s is not a folder", path)
	}
	opened := Repository{Root: absolute}
	top, err := opened.run(ctx, "rev-parse", "--show-toplevel")
	if err == nil && top != "" {
		opened.Root = filepath.FromSlash(top)
		return opened, nil
	}
	bare, bareErr := opened.run(ctx, "rev-parse", "--is-bare-repository")
	if bareErr == nil && bare == "true" {
		return opened, nil
	}
	return Repository{}, err
}

func (r Repository) command(ctx context.Context, arguments ...string) *exec.Cmd {
	safe := []string{
		"--no-pager", "--no-replace-objects",
		"-c", "core.fsmonitor=false",
		"-c", "core.quotePath=false",
		"-c", "log.showRoot=true",
		"-c", "log.showSignature=false",
	}
	command := exec.CommandContext(ctx, "git", append(safe, arguments...)...)
	command.Dir = r.Root
	command.Env = append(os.Environ(), "GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C")
	return command
}

func (r Repository) output(ctx context.Context, arguments ...string) ([]byte, error) {
	command := r.command(ctx, arguments...)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	stdout, err := command.Output()
	if err != nil {
		return nil, describeFailure(arguments[0], err, stderr.String())
	}
	return stdout, nil
}

func (r Repository) run(ctx context.Context, arguments ...string) (string, error) {
	stdout, err := r.output(ctx, arguments...)
	return strings.TrimRight(string(stdout), "\r\n"), err
}

func (r Repository) HooksDirectory(ctx context.Context) (string, error) {
	return r.absolutePath(ctx, "--git-path", "hooks")
}

func (r Repository) CommonDirectory(ctx context.Context) (string, error) {
	return r.absolutePath(ctx, "--git-common-dir")
}

func (r Repository) absolutePath(ctx context.Context, arguments ...string) (string, error) {
	path, err := r.run(ctx, append([]string{"rev-parse"}, arguments...)...)
	if err != nil {
		return "", err
	}
	path = filepath.FromSlash(path)
	if !filepath.IsAbs(path) {
		path = filepath.Join(r.Root, path)
	}
	return filepath.Clean(path), nil
}

func describeFailure(name string, err error, stderr string) error {
	detail := strings.TrimSpace(stderr)
	if first, _, found := strings.Cut(detail, "\n"); found {
		detail = first
	}
	if detail == "" {
		return fmt.Errorf("git %s: %w", name, err)
	}
	return fmt.Errorf("git %s: %s", name, detail)
}
