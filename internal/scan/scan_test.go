package scan_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sockmap/Sigilscan/internal/corpus"
	"github.com/sockmap/Sigilscan/internal/detect"
	"github.com/sockmap/Sigilscan/internal/ignore"
	"github.com/sockmap/Sigilscan/internal/rules"
	"github.com/sockmap/Sigilscan/internal/scan"
	"github.com/sockmap/Sigilscan/internal/testgit"
)

func options(root string) scan.FolderOptions {
	return scan.FolderOptions{
		Root: root, Detector: detect.New(detect.Options{Rules: rules.Builtin()}),
		HonourIgnoreFiles: true, Workers: 4, MaxFileSize: 1 << 20,
	}
}

func run(t *testing.T, o scan.FolderOptions) scan.Outcome {
	t.Helper()
	outcome, err := scan.Folder(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return outcome
}

func paths(outcome scan.Outcome) string {
	var found []string
	for _, item := range outcome.Findings {
		found = append(found, item.Path)
	}
	return strings.Join(found, " ")
}

func TestFolderHonoursIgnoreFilesAndExcludes(t *testing.T) {
	root := t.TempDir()
	b := corpus.NewBuilder(1)
	for _, path := range []string{"a.txt", "skipped/b.txt", "own/c.txt", "own/d.txt", "vendor/e.txt", ".git/f.txt", ".hidden/g.txt"} {
		testgit.WriteFile(t, root, path, b.GitHubToken())
	}
	testgit.WriteFile(t, root, ".gitignore", "skipped/\n")
	testgit.WriteFile(t, root, "own/.sigilscanignore", "c.txt\n")
	o := options(root)
	o.Exclude = ignore.NewStack(false).With("", []byte("vendor/"))
	if got := paths(run(t, o)); got != ".hidden/g.txt a.txt own/d.txt" {
		t.Fatalf("got %s", got)
	}
	o.HonourIgnoreFiles = false
	if got := paths(run(t, o)); got != ".hidden/g.txt a.txt own/c.txt own/d.txt skipped/b.txt" {
		t.Fatalf("got %s", got)
	}
}

func TestFolderGroupsRepeatsAndCountsSkips(t *testing.T) {
	root := t.TempDir()
	token := corpus.NewBuilder(2).GitHubToken()
	testgit.WriteFile(t, root, "twice.txt", "\n"+token+"\n"+token+"\n")
	testgit.WriteFile(t, root, "binary.bin", "a\x00"+token)
	testgit.WriteFile(t, root, "large.txt", strings.Repeat("a", 1<<20)+token)
	testgit.WriteFile(t, root, "empty.txt", "")
	outcome := run(t, options(root))
	if len(outcome.Findings) != 1 || outcome.Findings[0].Occurrences != 2 || outcome.Findings[0].Line != 2 {
		t.Fatalf("got %+v", outcome.Findings)
	}
	stats := outcome.Stats
	if stats.FilesScanned != 2 || stats.SkippedBinary != 1 || len(stats.SkippedLarge) != 1 || stats.SkippedLarge[0] != "large.txt" {
		t.Fatalf("got %+v", stats)
	}
}

func TestSingleFileAndMissingTarget(t *testing.T) {
	root := t.TempDir()
	testgit.WriteFile(t, root, "one.txt", corpus.NewBuilder(3).NPMToken())
	if got := paths(run(t, options(filepath.Join(root, "one.txt")))); got != "one.txt" {
		t.Fatalf("got %s", got)
	}
	if _, err := scan.Folder(context.Background(), options(filepath.Join(root, "absent"))); !os.IsNotExist(err) {
		t.Fatalf("got %v", err)
	}
}

func TestResultsDoNotDependOnWorkerCount(t *testing.T) {
	root := t.TempDir()
	b := corpus.NewBuilder(4)
	for i := range 300 {
		testgit.WriteFile(t, root, fmt.Sprintf("d%d/e%d/f%d.txt", i%7, i%13, i), "x\n"+b.GitHubToken())
	}
	o := options(root)
	o.Workers = 1
	want := run(t, o)
	o.Workers = 16
	got := run(t, o)
	if len(want.Findings) != 300 || fmt.Sprint(want) != fmt.Sprint(got) {
		t.Fatalf("results differ: %d and %d findings", len(want.Findings), len(got.Findings))
	}
}

func TestCancelledScanReturnsAnError(t *testing.T) {
	root := t.TempDir()
	for i := range 50 {
		testgit.WriteFile(t, root, fmt.Sprintf("%d.txt", i), "text")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := scan.Folder(ctx, options(root)); err == nil {
		t.Fatal("a cancelled scan must not look complete")
	}
}
