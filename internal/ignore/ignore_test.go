package ignore

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/sockmap/Sigilscan/internal/testgit"
)

var oraclePatterns = []string{
	"*.log", "/build", "docs/", "!keep.log", "a/**/z", "**/deep", "logs/**", "foo/*", "[abc].txt", "[!a-c]?.md",
	"\\!bang", "\\#hash", "trailing\\ ", "space   ", "*a*b*c", "x**y", "/*.cfg", "**", "sub/dir/", "!sub/dir/keep",
	"[[:digit:]]*.dat", "[]x]", "[a-", "a\\*b", "*/two", "/", "//", "!", "deep/**/end/", "?", "**/", "a/**", "***", "b/***/c",
	"\\", "[\\]]", "one/**/two/*.txt", "[a-c-]x",
}

var oraclePaths = []string{
	"app.log", "keep.log", "build", "src/build", "docs/index", "src/docs/x", "a/z", "a/b/z", "a/b/c/z", "deep", "q/deep",
	"logs/one", "logs/two/three", "foo/bar", "foo/bar/baz", "a.txt", "d.txt", "zz.md", "ab.md", "!bang", "#hash",
	"xaybzc", "abc", "xy", "x-y", "x/y", "main.cfg", "src/main.cfg", "sub/dir/keep", "sub/dir/other", "7x.dat", "x.dat",
	"]", "x", "aZb", "one/two", "one/x/two/n.txt", "one/two/n.txt", "deep/end/f", "deep/m/end/f", "q", "b/m/c", "-x", "cx",
}

func TestMatchesGitForEveryPattern(t *testing.T) {
	repo := testgit.New(t)
	repo.Git("config", "core.ignorecase", "false")
	agreed := 0
	for _, pattern := range oraclePatterns {
		agreed += compareWithGit(t, repo, pattern)
	}
	if agreed < 100 {
		t.Fatalf("git ignored only %d paths, so the comparison proves little", agreed)
	}
	for i := range oraclePatterns {
		for j := range oraclePatterns {
			if (i*7+j)%11 == 0 {
				compareWithGit(t, repo, oraclePatterns[i]+"\n"+oraclePatterns[j])
			}
		}
	}
}

func compareWithGit(t *testing.T, repo testgit.Repo, patterns string) int {
	t.Helper()
	repo.Write(".gitignore", patterns+"\n")
	output, _ := repo.TryGit(append([]string{"-c", "core.quotePath=false", "check-ignore", "--no-index", "--"}, oraclePaths...)...)
	ignored := map[string]bool{}
	for line := range strings.SplitSeq(output, "\n") {
		ignored[strings.TrimSpace(line)] = true
	}
	stack := NewStack(false).With("", []byte(patterns))
	agreed := 0
	for _, path := range oraclePaths {
		got := stack.IgnoredWithParents(path)
		if got != ignored[path] {
			t.Errorf("patterns %q, path %q: got %v, git says %v", patterns, path, got, ignored[path])
		} else if got {
			agreed++
		}
	}
	return agreed
}

func TestNestedFilesOverrideTheirParents(t *testing.T) {
	stack := NewStack(false).With("", []byte("*.key\n")).With("pkg", []byte("!public.key\n/local\n"))
	for path, want := range map[string]bool{
		"a.key": true, "public.key": true, "pkg/public.key": false, "pkg/x/public.key": false,
		"pkg/a.key": true, "pkg/local": true, "local": false, "pkgs/public.key": true,
	} {
		if got := stack.Ignored(path, false); got != want {
			t.Errorf("%s: got %v", path, got)
		}
	}
}

func TestFoldIgnoresCase(t *testing.T) {
	stack := NewStack(true).With("Src", []byte("*.LOG\n"))
	if !stack.Ignored("src/App.log", false) {
		t.Error("case should not matter")
	}
}

func TestForTargetReadsParentFiles(t *testing.T) {
	repo := testgit.New(t)
	repo.Write(".gitignore", "*.tmp\n")
	repo.Write("a/.gitignore", "/b/hidden\n")
	repo.Write(".git/info/exclude", "private\n")
	repo.Write("a/b/file", "")
	stack, prefix, err := ForTarget(filepath.Join(repo.Path, "a", "b"), false)
	if err != nil || prefix != "a/b" {
		t.Fatalf("prefix %q, err %v", prefix, err)
	}
	for _, path := range []string{"a/b/x.tmp", "a/b/hidden", "a/b/private"} {
		if !stack.Ignored(path, false) {
			t.Errorf("%s should be ignored", path)
		}
	}
}

func FuzzMatch(f *testing.F) {
	for i, pattern := range oraclePatterns {
		f.Add(pattern, oraclePaths[i])
	}
	f.Fuzz(func(t *testing.T, patterns, path string) {
		stack := NewStack(false).With("", []byte(patterns))
		stack.IgnoredWithParents(path)
		negated := NewStack(false).With("", []byte(patterns+"\n!**"))
		if path != "" && !strings.HasPrefix(path, "/") && !strings.HasSuffix(path, "/") && !strings.Contains(path, "//") && negated.Ignored(path, false) {
			t.Fatalf("a final negation must win for %q", path)
		}
	})
}
