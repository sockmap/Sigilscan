package gitscan

import (
	"bytes"
	"context"
	"strings"
	"sync"

	"github.com/sockmap/Sigilscan/internal/detect"
	"github.com/sockmap/Sigilscan/internal/finding"
	"github.com/sockmap/Sigilscan/internal/ignore"
	"github.com/sockmap/Sigilscan/internal/scan"
)

const CommitMessagePath = "(commit message)"

type Options struct {
	Detector    *detect.Detector
	Exclude     *ignore.Stack
	Workers     int
	MaxFileSize int64
	Range       string
}

type origin struct {
	path   string
	commit commit
}

type history struct {
	origins  map[string][]origin
	order    []string
	messages []commit
	commits  int
}

type job struct {
	blob    blob
	origins []origin
}

func History(ctx context.Context, repository Repository, options Options) (scan.Outcome, error) {
	collector := scan.NewCollector()
	if err := warnWhenShallow(ctx, repository, collector); err != nil {
		return scan.Outcome{}, err
	}
	recorded, err := repository.readHistory(ctx, options)
	if err != nil {
		return scan.Outcome{}, err
	}
	collector.SetCommits(recorded.commits)
	head, err := repository.headBlobs(ctx)
	if err != nil {
		return scan.Outcome{}, err
	}
	scanMessages(collector, options, recorded.messages)

	jobs := make(chan job, 2*options.Workers)
	var workers sync.WaitGroup
	for range options.Workers {
		workers.Go(func() {
			for item := range jobs {
				scanBlob(collector, options, item, head)
			}
		})
	}
	err = repository.readBlobs(ctx, recorded.order, options.MaxFileSize, func(item blob) error {
		select {
		case jobs <- job{blob: item, origins: recorded.origins[item.hash]}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	close(jobs)
	workers.Wait()
	if err != nil {
		return scan.Outcome{}, err
	}
	return collector.Outcome(), nil
}

func warnWhenShallow(ctx context.Context, repository Repository, collector *scan.Collector) error {
	shallow, err := repository.run(ctx, "rev-parse", "--is-shallow-repository")
	if err != nil {
		return err
	}
	if shallow == "true" {
		collector.Warn("this is a shallow clone, so older commits were not scanned")
	}
	return nil
}

func (r Repository) readHistory(ctx context.Context, options Options) (history, error) {
	recorded := history{origins: map[string][]origin{}}
	arguments := []string{
		"log", "--raw", "-z", "--no-abbrev", "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color",
		"--diff-merges=first-parent", "--topo-order", "--reverse", "--no-show-signature", "--no-notes", "--no-mailmap",
		"--ignore-submodules=none", logFormat,
	}
	if options.Range == "" {
		hasCommits, err := r.output(ctx, "rev-list", "--all", "--max-count=1")
		if err != nil {
			return recorded, err
		}
		if len(hasCommits) == 0 {
			return recorded, nil
		}
		arguments = append(arguments, "--all", "--")
	} else {
		arguments = append(arguments, "--end-of-options", options.Range, "--")
	}
	command := r.command(ctx, arguments...)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	stdout, err := command.StdoutPipe()
	if err != nil {
		return recorded, err
	}
	if err := command.Start(); err != nil {
		return recorded, err
	}
	var current commit
	seen := map[string]bool{}
	parseErr := parseLog(stdout, func(c commit) {
		recorded.commits++
		recorded.messages = append(recorded.messages, c)
		c.message = ""
		current = c
	}, func(c change) {
		if !c.hasContent() || seen[c.newBlob+c.path] {
			return
		}
		seen[c.newBlob+c.path] = true
		if options.Exclude != nil && options.Exclude.IgnoredWithParents(c.path) {
			return
		}
		if len(recorded.origins[c.newBlob]) == 0 {
			recorded.order = append(recorded.order, c.newBlob)
		}
		recorded.origins[c.newBlob] = append(recorded.origins[c.newBlob], origin{path: c.path, commit: current})
	})
	if parseErr != nil {
		_ = stdout.Close()
	}
	waitErr := command.Wait()
	if parseErr != nil {
		return recorded, parseErr
	}
	if waitErr != nil {
		return recorded, describeFailure("log", waitErr, stderr.String())
	}
	return recorded, nil
}

func (r Repository) headBlobs(ctx context.Context) (map[string]string, error) {
	blobs := map[string]string{}
	if _, err := r.run(ctx, "rev-parse", "--verify", "--quiet", "HEAD^{commit}"); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return blobs, nil
	}
	listing, err := r.output(ctx, "ls-tree", "-r", "-z", "--full-tree", "HEAD")
	if err != nil {
		return nil, err
	}
	for entry := range strings.SplitSeq(string(listing), "\x00") {
		description, path, found := strings.Cut(entry, "\t")
		fields := strings.Fields(description)
		if found && len(fields) == 3 {
			blobs[path] = fields[2]
		}
	}
	return blobs, nil
}

func scanMessages(collector *scan.Collector, options Options, commits []commit) {
	for _, c := range commits {
		result := options.Detector.Scan(CommitMessagePath, []byte(c.message))
		attach(result.Findings, c, false)
		collector.Add(result, scan.EarliestCommit)
	}
}

func scanBlob(collector *scan.Collector, options Options, item job, head map[string]string) {
	first := item.origins[0]
	if item.blob.problem != nil {
		collector.Fail(first.path, item.blob.problem)
		return
	}
	if item.blob.content == nil && item.blob.size > 0 {
		collector.SkipLarge(first.path)
		return
	}
	content, isText := detect.DecodeText(item.blob.content)
	if !isText {
		collector.SkipBinary()
		return
	}
	collector.CountFile(len(item.blob.content))
	for _, from := range item.origins {
		result := options.Detector.Scan(from.path, content)
		attach(result.Findings, from.commit, head[from.path] == item.blob.hash)
		collector.Add(result, scan.EarliestCommit)
	}
}

func attach(findings []finding.Finding, c commit, inHead bool) {
	for i := range findings {
		findings[i].Commit = &finding.Commit{
			Hash:   c.hash,
			Author: detect.Printable(c.author),
			Date:   detect.Printable(c.date),
			InHead: inHead,
			Order:  c.order,
		}
	}
}
