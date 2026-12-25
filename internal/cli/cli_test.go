package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sockmap/Sigilscan/internal/cli"
	"github.com/sockmap/Sigilscan/internal/corpus"
	"github.com/sockmap/Sigilscan/internal/report"
	"github.com/sockmap/Sigilscan/internal/testgit"
)

type result struct {
	code           int
	stdout, stderr string
}

func run(arguments ...string) result {
	var stdout, stderr bytes.Buffer
	code := cli.Run(context.Background(), arguments, cli.Environment{
		Stdout: &stdout, Stderr: &stderr, Now: time.Now,
		Executable: func() (string, error) { return "/opt/it's/sigilscan", nil },
	})
	return result{code, stdout.String(), stderr.String()}
}

func want(t *testing.T, got result, code int, fragment string) {
	t.Helper()
	if got.code != code || !strings.Contains(got.stdout+got.stderr, fragment) {
		t.Fatalf("want code %d with %q, got %+v", code, fragment, got)
	}
}

func TestExitCodesAndFilters(t *testing.T) {
	root := t.TempDir()
	want(t, run("dir", root), cli.ExitClean, "No secrets found")
	b := corpus.NewBuilder(1)
	testgit.WriteFile(t, root, "a.txt", b.StripeKey("test")+"\npostgres://postgres:postgres@localhost/x")
	want(t, run("dir", root), cli.ExitFindings, "1 hidden by the confidence filter")
	want(t, run("dir", root, "--exit-zero"), cli.ExitClean, "1 secret found")
	want(t, run("dir", "--min-severity", "medium", root), cli.ExitClean, "1 hidden by the severity filter")
	want(t, run("dir", "--min-confidence=low", root), cli.ExitFindings, "2 secrets found")
	want(t, run("dir", filepath.Join(root, "absent")), cli.ExitFailure, "sigilscan:")
}

func TestUsageErrors(t *testing.T) {
	for _, arguments := range [][]string{
		{}, {"scan"}, {"dir", "a", "b"}, {"dir", "--nope"}, {"dir", "--report", "pdf"}, {"dir", "--report", "json="},
		{"dir", "--report", "json", "--report", "text"}, {"dir", "--reveal", "--report", "html=x.html"},
		{"dir", "--workers", "0"}, {"dir", "--max-file-size", "2gb"}, {"dir", "--max-file-size", "9999999mb"},
		{"dir", "--config", "x", "--no-config"}, {"dir", "--range", "a..b"}, {"staged", "--write-baseline", "x"},
		{"dir", "--baseline", "a", "--write-baseline", "b"}, {"hook"}, {"hook", "explode"}, {"rules", "x"},
	} {
		if got := run(arguments...); got.code != cli.ExitFailure || got.stderr == "" {
			t.Errorf("%v: got %+v", arguments, got)
		}
	}
	want(t, run("help"), cli.ExitClean, "Exit codes")
	want(t, run("dir", "--help"), cli.ExitClean, "Exit codes")
	want(t, run("version"), cli.ExitClean, cli.Version)
	want(t, run("rules"), cli.ExitClean, "github-token")
}

func TestReportsRevealAndBaseline(t *testing.T) {
	root, out := t.TempDir(), t.TempDir()
	b := corpus.NewBuilder(2)
	first, second := b.GitHubToken(), b.NPMToken()
	testgit.WriteFile(t, root, "a.txt", first)
	jsonPath, sarifPath, basePath := filepath.Join(out, "r.json"), filepath.Join(out, "r.sarif"), filepath.Join(out, "base.json")
	got := run("dir", root, "--report", "text", "--report", "json="+jsonPath, "--report", "sarif="+sarifPath)
	want(t, got, cli.ExitFindings, "GitHub token")
	for _, path := range []string{jsonPath, sarifPath} {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !json.Valid(content) || strings.Contains(string(content), first) || strings.Contains(got.stdout, first) {
			t.Fatalf("%s is invalid or leaks", path)
		}
		if strings.Contains(string(content), filepath.ToSlash(root)) {
			t.Fatalf("%s holds the full local path", path)
		}
	}
	want(t, run("dir", root, "--reveal"), cli.ExitFindings, first)

	want(t, run("dir", root, "--write-baseline", basePath), cli.ExitClean, "Recorded 1 findings")
	want(t, run("dir", root, "--baseline", basePath), cli.ExitClean, "1 in the baseline")
	testgit.WriteFile(t, root, "b.txt", second)
	want(t, run("dir", root, "--baseline", basePath), cli.ExitFindings, "npm access token")
}

func TestHTMLReportNeedsTheBuiltUI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.html")
	got := run("dir", t.TempDir(), "--report", "html="+path)
	_, err := report.HTML(report.Document{})
	if errors.Is(err, report.ErrNoReportUI) {
		want(t, got, cli.ExitFailure, "npm run build")
		return
	}
	want(t, got, cli.ExitClean, "")
	page, readErr := os.ReadFile(path)
	if readErr != nil || !strings.Contains(string(page), "Content-Security-Policy") {
		t.Fatalf("the page is incomplete: %v", readErr)
	}
}

func TestConfigFromTheTarget(t *testing.T) {
	root := t.TempDir()
	testgit.WriteFile(t, root, "vendor/a.txt", corpus.NewBuilder(3).GitHubToken())
	testgit.WriteFile(t, root, ".sigilscan.json", `{"exclude": ["vendor/"]}`)
	want(t, run("dir", root), cli.ExitClean, "the config file excludes paths: vendor/")
	want(t, run("dir", root, "--no-config"), cli.ExitFindings, "1 secret found")
	testgit.WriteFile(t, root, ".sigilscan.json", `{"oops": 1}`)
	want(t, run("dir", root), cli.ExitFailure, "oops")
}

func TestUnreadableFileMakesTheScanIncomplete(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and an ordinary user")
	}
	root := t.TempDir()
	testgit.WriteFile(t, root, "a.txt", "x")
	if err := os.Chmod(filepath.Join(root, "a.txt"), 0); err != nil {
		t.Fatal(err)
	}
	want(t, run("dir", root), cli.ExitIncomplete, "not scanned: a.txt")
}

func TestHookBlocksARealCommit(t *testing.T) {
	repo := testgit.New(t)
	binary := filepath.Join(t.TempDir(), "it's here", "sigilscan.exe")
	build := exec.Command("go", "build", "-o", binary, "github.com/sockmap/Sigilscan/cmd/sigilscan")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	hook := func(action string) string {
		output, err := exec.Command(binary, "hook", action, repo.Path).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", action, err, output)
		}
		return string(output)
	}
	if got := hook("status"); !strings.HasPrefix(got, "absent") {
		t.Fatalf("got %s", got)
	}
	hook("install")
	hook("install")
	token := corpus.NewBuilder(4).GitHubToken()
	repo.Write("a.txt", token)
	repo.Git("add", "-A")
	output, err := repo.TryGit("commit", "-m", "leak")
	if err == nil || !strings.Contains(output, "GitHub token") || strings.Contains(output, token) {
		t.Fatalf("the commit was not blocked properly: %v\n%s", err, output)
	}
	repo.Write("a.txt", "clean")
	repo.Commit("clean")
	repo.Write("a.txt", token)
	if _, err := repo.TryGit("commit", "-a", "-m", "leak through -a"); err == nil {
		t.Fatal("commit -a went through")
	}
	if got := hook("uninstall"); !strings.HasPrefix(got, "absent") {
		t.Fatalf("got %s", got)
	}
	repo.Commit("no hook any more")
}

func TestHookLeavesOtherHooksAlone(t *testing.T) {
	repo := testgit.New(t)
	repo.Write(".git/hooks/pre-commit", "#!/bin/sh\nexit 0\n")
	want(t, run("hook", "install", repo.Path), cli.ExitFailure, "not written by Sigilscan")
	want(t, run("hook", "uninstall", repo.Path), cli.ExitFailure, "left alone")
	want(t, run("hook", "status", repo.Path), cli.ExitClean, "foreign")

	shared := t.TempDir()
	repo.Git("config", "core.hooksPath", filepath.ToSlash(shared))
	want(t, run("hook", "install", repo.Path), cli.ExitFailure, "other repositories may share")
	if entries, _ := os.ReadDir(shared); len(entries) != 0 {
		t.Fatal("the shared hooks folder was changed")
	}
	repo.Git("config", "core.hooksPath", ".husky")
	want(t, run("hook", "install", repo.Path), cli.ExitClean, "installed")
	content, err := os.ReadFile(filepath.Join(repo.Path, ".husky", "pre-commit"))
	if err != nil || !strings.Contains(string(content), `'/opt/it'\''s/sigilscan' staged`) {
		t.Fatalf("got %s %v", content, err)
	}
}

func TestNothingLinksTheNetworkPackages(t *testing.T) {
	output, err := exec.Command("go", "list", "-deps", "github.com/sockmap/Sigilscan/cmd/sigilscan").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"net", "net/http", "crypto/tls"} {
		if slices.Contains(strings.Fields(string(output)), banned) {
			t.Errorf("the program depends on %s", banned)
		}
	}
}
