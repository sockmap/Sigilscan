package hook

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/sockmap/Sigilscan/internal/gitscan"
)

const marker = "SIGILSCAN_HOOK=1"

type State string

const (
	Absent  State = "absent"
	Ours    State = "installed"
	Foreign State = "foreign"
)

type Location struct {
	Path  string
	State State
}

func Script(executable string) string {
	quoted := "'" + strings.ReplaceAll(filepath.ToSlash(executable), "'", `'\''`) + "'"
	return "#!/bin/sh\n" + marker + "\nexec " + quoted + " staged\n"
}

func Inspect(ctx context.Context, repository gitscan.Repository) (Location, error) {
	directory, err := repository.HooksDirectory(ctx)
	if err != nil {
		return Location{}, err
	}
	location := Location{Path: filepath.Join(directory, "pre-commit"), State: Absent}
	content, err := os.ReadFile(location.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return location, nil
	}
	if err != nil {
		return Location{}, err
	}
	location.State = Foreign
	if strings.Contains(string(content), "\n"+marker+"\n") {
		location.State = Ours
	}
	return location, nil
}

func Install(ctx context.Context, repository gitscan.Repository, executable string) (Location, error) {
	location, err := Inspect(ctx, repository)
	if err != nil {
		return Location{}, err
	}
	if location.State == Foreign {
		return location, fmt.Errorf("%s already exists and was not written by Sigilscan; add this line to it instead:\n  %s staged || exit 1",
			location.Path, filepath.ToSlash(executable))
	}
	if err := requireOwnHooks(ctx, repository, location.Path); err != nil {
		return location, err
	}
	if err := os.MkdirAll(filepath.Dir(location.Path), 0o755); err != nil {
		return location, err
	}
	if err := os.WriteFile(location.Path, []byte(Script(executable)), 0o755); err != nil {
		return location, err
	}
	location.State = Ours
	return location, nil
}

func Uninstall(ctx context.Context, repository gitscan.Repository) (Location, error) {
	location, err := Inspect(ctx, repository)
	if err != nil {
		return Location{}, err
	}
	switch location.State {
	case Absent:
		return location, nil
	case Foreign:
		return location, fmt.Errorf("%s was not written by Sigilscan, so it was left alone", location.Path)
	}
	if err := requireOwnHooks(ctx, repository, location.Path); err != nil {
		return location, err
	}
	if err := os.Remove(location.Path); err != nil {
		return location, err
	}
	location.State = Absent
	return location, nil
}

func requireOwnHooks(ctx context.Context, repository gitscan.Repository, path string) error {
	common, err := repository.CommonDirectory(ctx)
	if err != nil {
		return err
	}
	if isInside(common, path) || isInside(repository.Root, path) {
		return nil
	}
	return fmt.Errorf("core.hooksPath points at %s, which other repositories may share; Sigilscan only changes hooks inside this repository", filepath.Dir(path))
}

func isInside(directory, path string) bool {
	relative, err := filepath.Rel(resolve(directory), filepath.Join(resolve(filepath.Dir(path)), filepath.Base(path)))
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative)
}

func resolve(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}
