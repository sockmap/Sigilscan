package gitscan

import (
	"context"
	"strings"

	"github.com/sockmap/Sigilscan/internal/detect"
	"github.com/sockmap/Sigilscan/internal/finding"
	"github.com/sockmap/Sigilscan/internal/scan"
)

type identity struct {
	rule, secret string
}

func Staged(ctx context.Context, repository Repository, options Options) (scan.Outcome, error) {
	collector := scan.NewCollector()
	changes, err := repository.stagedChanges(ctx)
	if err != nil {
		return scan.Outcome{}, err
	}
	var selected []change
	var hashes []string
	for _, c := range changes {
		if !c.hasContent() || options.Exclude != nil && options.Exclude.IgnoredWithParents(c.path) {
			continue
		}
		selected = append(selected, c)
		hashes = append(hashes, c.newBlob)
		if !isZero(c.oldBlob) {
			hashes = append(hashes, c.oldBlob)
		}
	}
	contents := map[string]blob{}
	err = repository.readBlobs(ctx, hashes, options.MaxFileSize, func(item blob) error {
		contents[item.hash] = item
		return nil
	})
	if err != nil {
		return scan.Outcome{}, err
	}
	for _, c := range selected {
		scanStagedChange(collector, options.Detector, c, contents)
	}
	return collector.Outcome(), nil
}

func scanStagedChange(collector *scan.Collector, detector *detect.Detector, c change, contents map[string]blob) {
	staged := contents[c.newBlob]
	switch {
	case staged.problem != nil:
		collector.Fail(c.path, staged.problem)
		return
	case staged.content == nil && staged.size > 0:
		collector.SkipLarge(c.path)
		return
	}
	content, isText := detect.DecodeText(staged.content)
	if !isText {
		collector.SkipBinary()
		return
	}
	collector.CountFile(len(staged.content))
	result := detector.Scan(c.path, content)
	result.Findings = withoutKnown(result.Findings, knownBefore(detector, c, contents))
	collector.Add(result, scan.EarliestLine)
}

func knownBefore(detector *detect.Detector, c change, contents map[string]blob) map[identity]bool {
	known := map[identity]bool{}
	previous, ok := contents[c.oldBlob]
	if !ok || previous.content == nil {
		return known
	}
	content, isText := detect.DecodeText(previous.content)
	if !isText {
		return known
	}
	for _, found := range detector.Scan(c.path, content).Findings {
		known[identity{found.RuleID, found.Secret}] = true
	}
	return known
}

func withoutKnown(findings []finding.Finding, known map[identity]bool) []finding.Finding {
	var fresh []finding.Finding
	for _, found := range findings {
		if !known[identity{found.RuleID, found.Secret}] {
			fresh = append(fresh, found)
		}
	}
	return fresh
}

func (r Repository) stagedChanges(ctx context.Context) ([]change, error) {
	listing, err := r.output(ctx, "diff", "--cached", "--raw", "-z", "--no-abbrev", "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color")
	if err != nil {
		return nil, err
	}
	var changes []change
	err = parseLog(strings.NewReader(string(listing)), func(commit) {}, func(c change) { changes = append(changes, c) })
	return changes, err
}
