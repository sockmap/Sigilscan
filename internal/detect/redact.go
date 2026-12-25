package detect

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sockmap/Sigilscan/internal/rules"
)

const Mask = "••••••••"

const (
	snippetMargin     = 60
	snippetNeighbours = 40
	opaqueEntropy     = 3.3
	opaqueLookaround  = 256
	opaquePattern     = `[A-Za-z0-9+/=_-]{20,}`
	minSearchBytes    = 4
)

var opaqueRun = regexp.MustCompile(opaquePattern)

type span struct {
	start, end, visible int
}

func Printable(text string) string {
	text = strings.ToValidUTF8(text, "\uFFFD")
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return '\uFFFD'
		}
		return r
	}, text)
}

func maskSecret(secret string, visible int) string {
	return Printable(secret[:min(visible, len(secret))]) + Mask
}

func buildSnippet(content []byte, focus span, spans []span, secrets [][]byte) string {
	from, to := snippetBounds(content, focus)
	wideFrom, wideTo := max(0, from-opaqueLookaround), min(len(content), to+opaqueLookaround)
	masked := withOpaqueRuns(content, wideFrom, wideTo, collectMasked(content, wideFrom, wideTo, spans, secrets))
	var out strings.Builder
	position := from
	for _, s := range masked {
		if s.end <= position || s.start >= to {
			continue
		}
		if s.start > position {
			out.Write(content[position:s.start])
			position = s.start
		}
		if s.start == position && s.visible > 0 {
			out.Write(content[s.start:min(s.start+s.visible, s.end, to)])
		}
		out.WriteString(Mask)
		position = s.end
	}
	if position < to {
		out.Write(content[position:to])
	}
	return strings.TrimSpace(Printable(out.String()))
}

func snippetBounds(content []byte, focus span) (int, int) {
	lineStart := bytes.LastIndexByte(content[:focus.start], '\n') + 1
	lineEnd := len(content)
	if next := bytes.IndexByte(content[focus.start:], '\n'); next >= 0 {
		lineEnd = focus.start + next
	}
	from := max(lineStart, focus.start-snippetMargin)
	to := min(lineEnd, focus.end+snippetMargin)
	for from > lineStart && !utf8.RuneStart(content[from]) {
		from--
	}
	for to < lineEnd && !utf8.RuneStart(content[to]) {
		to++
	}
	return from, max(from, to)
}

func collectMasked(content []byte, from, to int, spans []span, secrets [][]byte) []span {
	var masked []span
	for _, s := range spans {
		if s.end > from && s.start < to {
			masked = append(masked, s)
		}
	}
	for _, secret := range secrets {
		if len(secret) < minSearchBytes {
			continue
		}
		low := max(0, from-len(secret))
		high := min(len(content), to+len(secret))
		for offset := low; offset < high; {
			found := bytes.Index(content[offset:high], secret)
			if found < 0 {
				break
			}
			start := offset + found
			if start < to && start+len(secret) > from {
				masked = append(masked, span{start: start, end: start + len(secret)})
			}
			offset = start + 1
		}
	}
	slices.SortStableFunc(masked, func(a, b span) int { return a.start - b.start })
	return masked
}

func withOpaqueRuns(content []byte, from, to int, masked []span) []span {
	all := masked
	position := from
	for _, s := range append(slices.Clone(masked), span{start: to, end: to}) {
		if s.start > position {
			all = append(all, opaqueRuns(content[position:s.start], position)...)
		}
		position = max(position, s.end)
	}
	slices.SortStableFunc(all, func(a, b span) int { return a.start - b.start })
	return all
}

func opaqueRuns(text []byte, offset int) []span {
	var runs []span
	for _, bounds := range opaqueRun.FindAllIndex(text, -1) {
		run := string(text[bounds[0]:bounds[1]])
		if strings.ContainsAny(run, "0123456789") && rules.Entropy(run) >= opaqueEntropy {
			runs = append(runs, span{start: offset + bounds[0], end: offset + bounds[1]})
		}
	}
	return runs
}
