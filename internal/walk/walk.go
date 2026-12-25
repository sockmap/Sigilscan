package walk

import (
	"context"
	"os"
	"path/filepath"
	"sync"

	"github.com/sockmap/Sigilscan/internal/ignore"
)

type File struct {
	Path     string
	Absolute string
}

type Options struct {
	HonourIgnoreFiles bool
	Exclude           *ignore.Stack
	Parallelism       int
	Visit             func(File)
	Fail              func(path string, err error)
}

type walker struct {
	options Options
	prefix  string
	slots   chan struct{}
	pending sync.WaitGroup
}

type directory struct {
	absolute string
	relative string
	stack    *ignore.Stack
}

func Walk(ctx context.Context, root string, options Options) error {
	absolute, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		options.Visit(File{Path: filepath.Base(absolute), Absolute: absolute})
		return nil
	}
	w := &walker{options: options, slots: make(chan struct{}, max(1, options.Parallelism))}
	stack := ignore.NewStack(ignore.DefaultFold())
	if options.HonourIgnoreFiles {
		if stack, w.prefix, err = ignore.ForTarget(absolute, ignore.DefaultFold()); err != nil {
			return err
		}
	}
	w.enter(ctx, directory{absolute: absolute, stack: stack})
	w.pending.Wait()
	return ctx.Err()
}

func (w *walker) enter(ctx context.Context, d directory) {
	w.pending.Add(1)
	select {
	case w.slots <- struct{}{}:
		go func() {
			defer func() { <-w.slots }()
			w.list(ctx, d)
		}()
	default:
		w.list(ctx, d)
	}
}

func (w *walker) list(ctx context.Context, d directory) {
	defer w.pending.Done()
	if ctx.Err() != nil {
		return
	}
	entries, err := os.ReadDir(d.absolute)
	if err != nil {
		w.options.Fail(displayPath(d.relative), err)
	}
	stack := d.stack
	if w.options.HonourIgnoreFiles {
		if stack, err = d.stack.WithDirectory(d.absolute, join(w.prefix, d.relative)); err != nil {
			w.options.Fail(displayPath(d.relative), err)
		}
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		w.consider(ctx, d, stack, entry)
	}
}

func (w *walker) consider(ctx context.Context, d directory, stack *ignore.Stack, entry os.DirEntry) {
	relative := join(d.relative, entry.Name())
	isDirectory := entry.IsDir()
	if entry.Name() == ".git" || !isDirectory && !entry.Type().IsRegular() {
		return
	}
	if stack.Ignored(join(w.prefix, relative), isDirectory) {
		return
	}
	if w.options.Exclude != nil && w.options.Exclude.Ignored(relative, isDirectory) {
		return
	}
	absolute := filepath.Join(d.absolute, entry.Name())
	if isDirectory {
		w.enter(ctx, directory{absolute: absolute, relative: relative, stack: stack})
		return
	}
	w.options.Visit(File{Path: relative, Absolute: absolute})
}

func join(base, name string) string {
	switch {
	case base == "":
		return name
	case name == "":
		return base
	default:
		return base + "/" + name
	}
}

func displayPath(relative string) string {
	if relative == "" {
		return "."
	}
	return relative
}
