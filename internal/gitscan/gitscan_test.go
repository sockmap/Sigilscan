package gitscan_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sockmap/Sigilscan/internal/corpus"
	"github.com/sockmap/Sigilscan/internal/detect"
	"github.com/sockmap/Sigilscan/internal/finding"
	"github.com/sockmap/Sigilscan/internal/gitscan"
	"github.com/sockmap/Sigilscan/internal/rules"
	"github.com/sockmap/Sigilscan/internal/scan"
	"github.com/sockmap/Sigilscan/internal/testgit"
)

func options() gitscan.Options {
	return gitscan.Options{Detector: detect.New(detect.Options{Rules: rules.Builtin()}), Workers: 4, MaxFileSize: 1 << 20}
}

func open(t *testing.T, path string) gitscan.Repository {
	t.Helper()
	repository, err := gitscan.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	return repository
}

func history(t *testing.T, path string, o gitscan.Options) scan.Outcome {
	t.Helper()
	outcome, err := gitscan.History(context.Background(), open(t, path), o)
	if err != nil {
		t.Fatal(err)
	}
	return outcome
}

func staged(t *testing.T, path string) scan.Outcome {
	t.Helper()
	outcome, err := gitscan.Staged(context.Background(), open(t, path), options())
	if err != nil {
		t.Fatal(err)
	}
	return outcome
}

func bySecret(outcome scan.Outcome, secret string) *finding.Finding {
	for _, found := range outcome.Findings {
		if found.Secret == secret {
			return &found
		}
	}
	return nil
}

func TestHistoryFindsDeletedSecretsAndTheirFirstCommit(t *testing.T) {
	repo := testgit.New(t)
	b := corpus.NewBuilder(1)
	removed, kept := b.GitHubToken(), b.NPMToken()
	repo.Write("readme.md", "hello")
	repo.Commit("start")
	repo.Write("s\u00e4 fe.txt", "a\n"+removed+"\n")
	first := repo.Commit("add token")
	repo.Write("s\u00e4 fe.txt", "b\nc\n"+removed+"\n")
	repo.Write("kept.txt", kept)
	second := repo.Commit("edit")
	repo.Git("rm", "-q", "s\u00e4 fe.txt")
	repo.Commit("remove token")

	outcome := history(t, repo.Path, options())
	gone := bySecret(outcome, removed)
	if gone == nil || gone.Commit.Hash != first || gone.Line != 2 || gone.Occurrences != 2 || gone.Commit.InHead || gone.Path != "s\u00e4 fe.txt" {
		t.Fatalf("got %+v", gone)
	}
	if still := bySecret(outcome, kept); still == nil || still.Commit.Hash != second || !still.Commit.InHead {
		t.Fatalf("got %+v", still)
	}
	if outcome.Stats.CommitsScanned != 4 || len(outcome.Findings) != 2 {
		t.Fatalf("got %+v", outcome.Stats)
	}
}

func TestHistoryCoversBranchesStashesMergesTagsAndMessages(t *testing.T) {
	repo := testgit.New(t)
	b := corpus.NewBuilder(2)
	branch, stash, merge, tag, message := b.GitHubToken(), b.GitHubToken(), b.GitHubToken(), b.GitHubToken(), b.GitHubToken()
	repo.Write("a.txt", "base")
	repo.Commit("start\n\nused " + message)
	repo.Git("checkout", "-q", "-b", "side")
	repo.Write("side.txt", branch)
	repo.Commit("side")
	repo.Git("checkout", "-q", "main")
	repo.Write("main.txt", "x")
	repo.Commit("main")
	repo.Git("merge", "-q", "--no-ff", "--no-commit", "side")
	repo.Write("a.txt", merge)
	repo.Commit("merge with an extra edit")
	repo.Write("a.txt", stash)
	repo.Git("stash", "-q")
	repo.Git("checkout", "-q", "--detach")
	repo.Write("tagged.txt", tag)
	repo.Commit("tagged")
	repo.Git("tag", "v1")
	repo.Git("checkout", "-q", "main")

	outcome := history(t, repo.Path, options())
	for name, secret := range map[string]string{"branch": branch, "stash": stash, "merge": merge, "tag": tag, "message": message} {
		if bySecret(outcome, secret) == nil {
			t.Errorf("missed the secret in the %s", name)
		}
	}
	if len(outcome.Findings) != 5 {
		t.Errorf("got %d findings", len(outcome.Findings))
	}
}

func TestHistoryRangeAndEmptyRepository(t *testing.T) {
	repo := testgit.New(t)
	if outcome := history(t, repo.Path, options()); outcome.Stats.CommitsScanned != 0 {
		t.Fatalf("got %+v", outcome.Stats)
	}
	b := corpus.NewBuilder(3)
	old, fresh := b.GitHubToken(), b.GitHubToken()
	repo.Write("old.txt", old)
	repo.Commit("old")
	repo.Write("new.txt", fresh)
	repo.Commit("new")
	o := options()
	o.Range = "HEAD~1..HEAD"
	outcome := history(t, repo.Path, o)
	if len(outcome.Findings) != 1 || bySecret(outcome, fresh) == nil {
		t.Fatalf("got %+v", outcome.Findings)
	}
	for _, bad := range []string{"nonsense", "--output=owned.txt"} {
		o.Range = bad
		if _, err := gitscan.History(context.Background(), open(t, repo.Path), o); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
	if _, err := os.Stat(filepath.Join(repo.Path, "owned.txt")); err == nil {
		t.Error("a range was treated as an option")
	}
}

func TestHistoryDoesNotRunConfiguredPrograms(t *testing.T) {
	repo := testgit.New(t)
	repo.Write(".gitattributes", "* diff=evil\n")
	repo.Write("a.txt", "one")
	repo.Commit("one")
	script := "touch owned.txt; cat"
	for _, name := range []string{"diff.evil.textconv", "diff.evil.command", "diff.external", "core.fsmonitor", "core.pager", "gpg.program"} {
		repo.Git("config", name, script)
	}
	repo.Git("config", "log.showSignature", "true")
	history(t, repo.Path, options())
	staged(t, repo.Path)
	if _, err := os.Stat(filepath.Join(repo.Path, "owned.txt")); err == nil {
		t.Fatal("a program from the repository config was executed")
	}
}

func TestShallowCloneIsReported(t *testing.T) {
	repo := testgit.New(t)
	for _, text := range []string{"one", "two", "three"} {
		repo.Write("a.txt", text)
		repo.Commit(text)
	}
	clone := filepath.Join(t.TempDir(), "clone")
	repo.Git("clone", "-q", "--depth", "1", "file://"+filepath.ToSlash(repo.Path), clone)
	outcome := history(t, clone, options())
	if len(outcome.Stats.Warnings) != 1 || !strings.Contains(outcome.Stats.Warnings[0], "shallow") {
		t.Fatalf("got %v", outcome.Stats.Warnings)
	}
}

func TestPartialCloneReportsMissingObjectsInsteadOfFetching(t *testing.T) {
	repo := testgit.New(t)
	repo.Git("config", "uploadpack.allowFilter", "true")
	repo.Write("a.txt", "old version")
	repo.Commit("one")
	repo.Write("a.txt", "new version")
	repo.Commit("two")
	clone := filepath.Join(t.TempDir(), "clone")
	repo.Git("clone", "-q", "--filter=blob:none", "file://"+filepath.ToSlash(repo.Path), clone)
	outcome := history(t, clone, options())
	if len(outcome.Stats.Problems) != 1 || outcome.Stats.Problems[0].Path != "a.txt" {
		t.Fatalf("got %+v", outcome.Stats)
	}
}

func TestStagedReportsOnlyNewSecrets(t *testing.T) {
	repo := testgit.New(t)
	b := corpus.NewBuilder(4)
	old, fresh, unstaged := b.GitHubToken(), b.GitHubToken(), b.GitHubToken()
	repo.Write("a.txt", old+"\n")
	if outcome := staged(t, repo.Path); len(outcome.Findings) != 0 {
		t.Fatal("nothing is staged yet")
	}
	repo.Git("add", "a.txt")
	if outcome := staged(t, repo.Path); bySecret(outcome, old) == nil {
		t.Fatal("missed a secret in the first commit")
	}
	repo.Commit("old")
	repo.Write("a.txt", "moved\n"+old+"\n"+fresh+"\n")
	repo.Git("add", "a.txt")
	repo.Write("a.txt", unstaged)
	outcome := staged(t, repo.Path)
	if len(outcome.Findings) != 1 || outcome.Findings[0].Secret != fresh || outcome.Findings[0].Line != 3 {
		t.Fatalf("got %+v", outcome.Findings)
	}
	repo.Git("rm", "-q", "-f", "a.txt")
	if outcome := staged(t, repo.Path); len(outcome.Findings) != 0 {
		t.Fatal("removing a secret must not be blocked")
	}
}

func TestOpenRejectsFoldersOutsideGit(t *testing.T) {
	testgit.Isolate(t)
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(t.TempDir()))
	if _, err := gitscan.Open(context.Background(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "not a git repository") {
		t.Fatalf("got %v", err)
	}
}

func TestBareRepository(t *testing.T) {
	repo := testgit.New(t)
	token := corpus.NewBuilder(5).GitHubToken()
	repo.Write("a.txt", token)
	repo.Commit("one")
	bare := filepath.Join(t.TempDir(), "bare.git")
	repo.Git("clone", "-q", "--bare", repo.Path, bare)
	if bySecret(history(t, bare, options()), token) == nil {
		t.Fatal("missed the secret in a bare repository")
	}
}
