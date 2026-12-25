package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"sync"

	"github.com/sockmap/Sigilscan/internal/detect"
	"github.com/sockmap/Sigilscan/internal/finding"
	"github.com/sockmap/Sigilscan/internal/ignore"
	"github.com/sockmap/Sigilscan/internal/walk"
)

type Problem struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

type Suppressed struct {
	Baseline      int `json:"baseline"`
	Inline        int `json:"inline"`
	Config        int `json:"config"`
	LowConfidence int `json:"lowConfidence"`
	LowSeverity   int `json:"lowSeverity"`
}

type Stats struct {
	FilesScanned   int        `json:"filesScanned"`
	BytesScanned   int64      `json:"bytesScanned"`
	CommitsScanned int        `json:"commitsScanned"`
	SkippedBinary  int        `json:"skippedBinary"`
	SkippedLarge   []string   `json:"skippedLarge"`
	Problems       []Problem  `json:"problems"`
	Warnings       []string   `json:"warnings"`
	Suppressed     Suppressed `json:"suppressed"`
}

type Outcome struct {
	Findings []finding.Finding
	Stats    Stats
}

type key struct {
	rule, path, secret string
}

type Collector struct {
	mutex    sync.Mutex
	findings map[key]*finding.Finding
	stats    Stats
}

func NewCollector() *Collector {
	return &Collector{
		findings: map[key]*finding.Finding{},
		stats:    Stats{SkippedLarge: []string{}, Problems: []Problem{}, Warnings: []string{}},
	}
}

type Preference func(candidate, current finding.Finding) bool

func EarliestLine(candidate, current finding.Finding) bool {
	return candidate.Line < current.Line || candidate.Line == current.Line && candidate.Column < current.Column
}

func EarliestCommit(candidate, current finding.Finding) bool {
	if candidate.Commit.Order != current.Commit.Order {
		return candidate.Commit.Order < current.Commit.Order
	}
	return EarliestLine(candidate, current)
}

func (c *Collector) Add(result detect.Result, prefer Preference) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.stats.Suppressed.Inline += result.InlineAllowed
	c.stats.Suppressed.Config += result.ConfigAllowed
	for _, found := range result.Findings {
		id := key{found.RuleID, found.Path, found.Secret}
		current, seen := c.findings[id]
		if !seen {
			c.findings[id] = &found
			continue
		}
		occurrences := current.Occurrences + 1
		inHead := current.Commit != nil && current.Commit.InHead || found.Commit != nil && found.Commit.InHead
		if prefer(found, *current) {
			*current = found
		}
		current.Occurrences = occurrences
		if current.Commit != nil {
			commit := *current.Commit
			commit.InHead = inHead
			current.Commit = &commit
		}
	}
}

func (c *Collector) CountFile(size int) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.stats.FilesScanned++
	c.stats.BytesScanned += int64(size)
}

func (c *Collector) SkipBinary() {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.stats.SkippedBinary++
}

func (c *Collector) SkipLarge(path string) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.stats.SkippedLarge = append(c.stats.SkippedLarge, detect.Printable(path))
}

func (c *Collector) Fail(path string, err error) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	var pathError *fs.PathError
	if errors.As(err, &pathError) {
		err = pathError.Err
	}
	c.stats.Problems = append(c.stats.Problems, Problem{Path: detect.Printable(path), Message: detect.Printable(err.Error())})
}

func (c *Collector) Warn(message string) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.stats.Warnings = append(c.stats.Warnings, message)
}

func (c *Collector) SetCommits(count int) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.stats.CommitsScanned = count
}

func (c *Collector) Outcome() Outcome {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	findings := make([]finding.Finding, 0, len(c.findings))
	for _, found := range c.findings {
		findings = append(findings, *found)
	}
	slices.SortFunc(findings, func(a, b finding.Finding) int {
		return cmp.Or(
			cmp.Compare(b.Severity, a.Severity),
			cmp.Compare(a.Path, b.Path),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Column, b.Column),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Secret, b.Secret),
		)
	})
	stats := c.stats
	slices.Sort(stats.SkippedLarge)
	slices.SortFunc(stats.Problems, func(a, b Problem) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Message, b.Message))
	})
	return Outcome{Findings: findings, Stats: stats}
}

type FolderOptions struct {
	Root              string
	Detector          *detect.Detector
	Exclude           *ignore.Stack
	HonourIgnoreFiles bool
	Workers           int
	MaxFileSize       int64
}

func Folder(ctx context.Context, options FolderOptions) (Outcome, error) {
	collector := NewCollector()
	files := make(chan walk.File, 4*options.Workers)
	var workers sync.WaitGroup
	for range options.Workers {
		workers.Go(func() {
			for file := range files {
				scanFile(collector, options, file)
			}
		})
	}
	err := walk.Walk(ctx, options.Root, walk.Options{
		HonourIgnoreFiles: options.HonourIgnoreFiles,
		Exclude:           options.Exclude,
		Parallelism:       options.Workers,
		Visit: func(file walk.File) {
			select {
			case files <- file:
			case <-ctx.Done():
			}
		},
		Fail: collector.Fail,
	})
	close(files)
	workers.Wait()
	if err != nil {
		return Outcome{}, err
	}
	return collector.Outcome(), nil
}

func scanFile(collector *Collector, options FolderOptions, file walk.File) {
	raw, err := readLimited(file.Absolute, options.MaxFileSize)
	if errors.Is(err, errTooLarge) {
		collector.SkipLarge(file.Path)
		return
	}
	if err != nil {
		collector.Fail(file.Path, err)
		return
	}
	content, isText := detect.DecodeText(raw)
	if !isText {
		collector.SkipBinary()
		return
	}
	collector.CountFile(len(raw))
	collector.Add(options.Detector.Scan(file.Path, content), EarliestLine)
}

var errTooLarge = errors.New("file is larger than the limit")

func readLimited(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > limit {
		return nil, errTooLarge
	}
	content := make([]byte, 0, info.Size()+1)
	reader := io.LimitReader(file, limit+1)
	for {
		read, err := reader.Read(content[len(content):cap(content)])
		content = content[:len(content)+read]
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read: %w", err)
		}
		if len(content) == cap(content) {
			content = slices.Grow(content, 4096)
		}
	}
	if int64(len(content)) > limit {
		return nil, errTooLarge
	}
	return content, nil
}
