package ignore

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const OwnFileName = ".sigilscanignore"

var fileNames = []string{".gitignore", OwnFileName}

type layer struct {
	base     string
	patterns []pattern
}

type Stack struct {
	parent *Stack
	layer  layer
	fold   bool
}

func DefaultFold() bool {
	return runtime.GOOS == "windows" || runtime.GOOS == "darwin"
}

func NewStack(fold bool) *Stack {
	return &Stack{fold: fold}
}

func (s *Stack) With(base string, content []byte) *Stack {
	var patterns []pattern
	content = bytes.TrimPrefix(content, []byte{0xEF, 0xBB, 0xBF})
	for line := range strings.SplitSeq(string(content), "\n") {
		if p, ok := parsePattern(line, s.fold); ok {
			patterns = append(patterns, p)
		}
	}
	if len(patterns) == 0 {
		return s
	}
	return &Stack{parent: s, layer: layer{base: base, patterns: patterns}, fold: s.fold}
}

func (s *Stack) WithDirectory(directory, base string) (*Stack, error) {
	stack := s
	for _, name := range fileNames {
		next, err := stack.withFile(filepath.Join(directory, name), base)
		if err != nil {
			return stack, err
		}
		stack = next
	}
	return stack, nil
}

func (s *Stack) withFile(path, base string) (*Stack, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		if info, statErr := os.Stat(path); statErr == nil && info.IsDir() {
			return s, nil
		}
		return s, err
	}
	return s.With(base, content), nil
}

func (s *Stack) Ignored(path string, isDirectory bool) bool {
	if s.fold {
		path = strings.ToLower(path)
	}
	for current := s; current != nil; current = current.parent {
		relative, ok := relativeTo(current.base(), path)
		if !ok {
			continue
		}
		for i := len(current.layer.patterns) - 1; i >= 0; i-- {
			if p := current.layer.patterns[i]; p.matches(relative, isDirectory) {
				return !p.negated
			}
		}
	}
	return false
}

func (s *Stack) IgnoredWithParents(path string) bool {
	for i := 0; i < len(path); i++ {
		if path[i] == '/' && s.Ignored(path[:i], true) {
			return true
		}
	}
	return s.Ignored(path, false)
}

func (s *Stack) base() string {
	if s.fold {
		return strings.ToLower(s.layer.base)
	}
	return s.layer.base
}

func relativeTo(base, path string) (string, bool) {
	if base == "" {
		return path, true
	}
	if len(path) > len(base) && path[len(base)] == '/' && path[:len(base)] == base {
		return path[len(base)+1:], true
	}
	return "", false
}

func ForTarget(root string, fold bool) (*Stack, string, error) {
	stack := NewStack(fold)
	repository := enclosingRepository(root)
	if repository == "" {
		return stack, "", nil
	}
	if info, err := os.Stat(filepath.Join(repository, ".git")); err == nil && info.IsDir() {
		if stack, err = stack.withFile(filepath.Join(repository, ".git", "info", "exclude"), ""); err != nil {
			return stack, "", err
		}
	}
	relative, err := filepath.Rel(repository, root)
	if err != nil {
		return stack, "", err
	}
	prefix := filepath.ToSlash(relative)
	if prefix == "." {
		return stack, "", nil
	}
	directory, base := repository, ""
	for _, part := range strings.Split(prefix, "/") {
		if stack, err = stack.WithDirectory(directory, base); err != nil {
			return stack, "", err
		}
		directory = filepath.Join(directory, part)
		base = strings.TrimPrefix(base+"/"+part, "/")
	}
	return stack, prefix, nil
}

func enclosingRepository(directory string) string {
	for {
		if _, err := os.Stat(filepath.Join(directory, ".git")); err == nil {
			return directory
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return ""
		}
		directory = parent
	}
}
