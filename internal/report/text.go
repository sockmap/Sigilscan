package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/sockmap/Sigilscan/internal/detect"
	"github.com/sockmap/Sigilscan/internal/finding"
)

const (
	reset = "\x1b[0m"
	bold  = "\x1b[1m"
	dim   = "\x1b[2m"
)

var severityColors = map[finding.Severity]string{
	finding.SeverityCritical: "\x1b[1;31m",
	finding.SeverityHigh:     "\x1b[33m",
	finding.SeverityMedium:   "\x1b[36m",
	finding.SeverityLow:      "\x1b[2m",
}

type painter struct {
	enabled bool
}

func (p painter) paint(code, text string) string {
	if !p.enabled {
		return text
	}
	return code + text + reset
}

func Text(document Document, color bool) []byte {
	p := painter{enabled: color}
	var out strings.Builder
	names := map[string]string{}
	for _, rule := range document.Rules {
		names[rule.ID] = rule.Name
	}
	for _, found := range document.Findings {
		writeFinding(&out, p, names[found.RuleID], found)
	}
	writeSummary(&out, p, document)
	return []byte(out.String())
}

func writeFinding(out *strings.Builder, p painter, name string, found finding.Finding) {
	severity := p.paint(severityColors[found.Severity], fmt.Sprintf("%-8s", found.Severity))
	fmt.Fprintf(out, "%s  %s\n", severity, p.paint(bold, name))
	fmt.Fprintf(out, "          %s:%d:%d\n", detect.Printable(found.Path), found.Line, found.Column)
	fmt.Fprintf(out, "          %s\n", found.Snippet)
	if found.Revealed != "" {
		for line := range strings.SplitSeq(found.Revealed, "\n") {
			fmt.Fprintf(out, "          secret: %s\n", detect.Printable(line))
		}
	}
	details := []string{found.RuleID, found.Confidence.String() + " confidence"}
	if found.Checksum != finding.ChecksumNone {
		details = append(details, "checksum "+string(found.Checksum))
	}
	if found.Occurrences > 1 {
		details = append(details, fmt.Sprintf("seen %d times", found.Occurrences))
	}
	if found.Commit != nil {
		state := "gone from HEAD, still in history"
		if found.Commit.InHead {
			state = "still in HEAD"
		}
		details = append(details, fmt.Sprintf("since %s by %s", shortHash(found.Commit.Hash), found.Commit.Author), state)
	}
	fmt.Fprintf(out, "          %s\n\n", p.paint(dim, strings.Join(details, ", ")))
}

func writeSummary(out *strings.Builder, p painter, document Document) {
	stats := document.Scan
	verdict := "No secrets found"
	if count := len(document.Findings); count > 0 {
		verdict = fmt.Sprintf("%s found", plural(count, "secret"))
	}
	scope := plural(stats.FilesScanned, "file")
	if stats.Mode == "git" {
		scope = fmt.Sprintf("%s and %s", plural(stats.CommitsScanned, "commit"), plural(stats.FilesScanned, "file version"))
	}
	fmt.Fprintf(out, "%s in %s (%s) in %s\n", p.paint(bold, verdict), scope, byteSize(stats.BytesScanned),
		(time.Duration(stats.DurationMs) * time.Millisecond).String())
	var notes []string
	notes = appendCount(notes, stats.SkippedBinary, "binary skipped")
	notes = appendCount(notes, len(stats.SkippedLarge), "too large, skipped")
	notes = appendCount(notes, stats.Suppressed.Baseline, "in the baseline")
	notes = appendCount(notes, stats.Suppressed.Inline, "allowed inline")
	notes = appendCount(notes, stats.Suppressed.Config, "allowed by config")
	notes = appendCount(notes, stats.Suppressed.LowConfidence, "hidden by the confidence filter")
	notes = appendCount(notes, stats.Suppressed.LowSeverity, "hidden by the severity filter")
	if len(notes) > 0 {
		fmt.Fprintf(out, "%s\n", p.paint(dim, strings.Join(notes, ", ")))
	}
	for _, path := range stats.SkippedLarge {
		fmt.Fprintf(out, "skipped: %s is larger than the size limit\n", path)
	}
	for _, warning := range stats.Warnings {
		fmt.Fprintf(out, "note: %s\n", warning)
	}
	for _, problem := range stats.Problems {
		fmt.Fprintf(out, "not scanned: %s: %s\n", problem.Path, problem.Message)
	}
}

func appendCount(notes []string, count int, label string) []string {
	if count == 0 {
		return notes
	}
	return append(notes, fmt.Sprintf("%d %s", count, label))
}

func plural(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", count, noun)
}

func byteSize(size int64) string {
	switch {
	case size >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(size)/(1<<20))
	case size >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(size)/(1<<10))
	default:
		return fmt.Sprintf("%d B", size)
	}
}
