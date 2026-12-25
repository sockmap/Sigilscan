package testgit

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type Repo struct {
	t    testing.TB
	Path string
}

func Isolate(t testing.TB) {
	t.Helper()
	config := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(config, []byte("[core]\n\tautocrlf = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"GIT_CONFIG_GLOBAL": config, "GIT_CONFIG_NOSYSTEM": "1",
		"GIT_AUTHOR_NAME": "Test Author", "GIT_AUTHOR_EMAIL": "author@test.invalid",
		"GIT_COMMITTER_NAME": "Test Author", "GIT_COMMITTER_EMAIL": "author@test.invalid",
	} {
		t.Setenv(name, value)
	}
}

func New(t testing.TB) Repo {
	t.Helper()
	Isolate(t)
	repo := Repo{t: t, Path: t.TempDir()}
	repo.Git("init", "-q", "-b", "main")
	return repo
}

func (r Repo) TryGit(arguments ...string) (string, error) {
	command := exec.Command("git", arguments...)
	command.Dir = r.Path
	output, err := command.CombinedOutput()
	return strings.TrimSpace(string(output)), err
}

func (r Repo) Git(arguments ...string) string {
	r.t.Helper()
	output, err := r.TryGit(arguments...)
	if err != nil {
		r.t.Fatalf("git %s: %v\n%s", strings.Join(arguments, " "), err, output)
	}
	return output
}

func (r Repo) Write(path, content string) {
	r.t.Helper()
	WriteFile(r.t, r.Path, path, content)
}

func (r Repo) Commit(message string) string {
	r.t.Helper()
	r.Git("add", "-A")
	r.Git("commit", "-q", "--allow-empty", "-m", message)
	return r.Git("rev-parse", "HEAD")
}

func WriteFile(t testing.TB, root, path, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
