package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/sockmap/Sigilscan/internal/corpus"
	"github.com/sockmap/Sigilscan/internal/detect"
	"github.com/sockmap/Sigilscan/internal/finding"
	"github.com/sockmap/Sigilscan/internal/rules"
	"github.com/sockmap/Sigilscan/internal/scan"
)

func main() {
	seed := flag.Uint64("seed", 1, "seed of the generated corpus")
	rounds := flag.Int("rounds", 40, "how many times each case is generated")
	keep := flag.String("keep", "", "write the corpus to this new folder and keep it")
	flag.Parse()
	if err := evaluate(*seed, *rounds, *keep); err != nil {
		fmt.Fprintln(os.Stderr, "sigileval:", err)
		os.Exit(2)
	}
}

func evaluate(seed uint64, rounds int, keep string) error {
	root := keep
	if root == "" {
		temporary, err := os.MkdirTemp("", "sigilscan-corpus-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(temporary)
		root = temporary
	} else if err := os.Mkdir(root, 0o755); err != nil {
		return err
	}
	files := corpus.Generate(seed, rounds)
	for _, file := range files {
		path := filepath.Join(root, filepath.FromSlash(file.Path))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, file.Content, 0o600); err != nil {
			return err
		}
	}
	outcome, err := scan.Folder(context.Background(), scan.FolderOptions{
		Root: root, Detector: detect.New(detect.Options{Rules: rules.Builtin()}),
		Workers: runtime.NumCPU(), MaxFileSize: 10 << 20,
	})
	if err != nil {
		return err
	}
	var visible []finding.Finding
	for _, found := range outcome.Findings {
		if found.Confidence >= finding.ConfidenceMedium {
			visible = append(visible, found)
		}
	}
	fmt.Printf("synthetic corpus: seed %d, %d files, default confidence filter\n", seed, len(files))
	fmt.Print(corpus.Evaluate(files, visible))
	return nil
}
