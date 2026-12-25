package detect

import (
	"bytes"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sockmap/Sigilscan/internal/finding"
	"github.com/sockmap/Sigilscan/internal/rules"
)

type Options struct {
	Rules         []*rules.Rule
	AllowPatterns []*regexp.Regexp
}

type Detector struct {
	rules         []*rules.Rule
	owner         []int
	machine       *automaton
	allowPatterns []*regexp.Regexp
}

type Result struct {
	Findings      []finding.Finding
	InlineAllowed int
	ConfigAllowed int
}

type window struct {
	start, end int
}

type candidate struct {
	rule    *rules.Rule
	span    span
	secret  string
	verdict rules.Verdict
	entropy float64
}

func New(options Options) *Detector {
	d := &Detector{rules: options.Rules, allowPatterns: options.AllowPatterns}
	var keywords []string
	for index, rule := range options.Rules {
		for _, keyword := range rule.Keywords {
			keywords = append(keywords, keyword)
			d.owner = append(d.owner, index)
		}
	}
	d.machine = newAutomaton(keywords)
	return d
}

func (d *Detector) Scan(path string, content []byte) Result {
	windows := d.findWindows(content)
	claimed := claims{}
	var accepted []candidate
	for index, rule := range d.rules {
		for _, w := range windows[index] {
			accepted = matchWindow(accepted, claimed, rule, path, content, w)
		}
	}
	if len(accepted) == 0 {
		return Result{}
	}
	return d.describe(path, content, accepted)
}

func (d *Detector) findWindows(content []byte) map[int][]window {
	windows := map[int][]window{}
	d.machine.scan(content, func(h hit) {
		index := d.owner[h.keyword]
		rule := d.rules[index]
		if rule.CanFollow != nil && !rule.CanFollow(content[h.end:min(len(content), h.end+rule.Reach)]) {
			return
		}
		start := max(0, h.end-len(longestKeyword(rule))-rule.Lead)
		end := min(len(content), h.end+rule.Reach)
		existing := windows[index]
		if last := len(existing) - 1; last >= 0 && start <= existing[last].end {
			existing[last].start = min(existing[last].start, start)
			existing[last].end = max(existing[last].end, end)
			return
		}
		windows[index] = append(existing, window{start: start, end: end})
	})
	return windows
}

func longestKeyword(rule *rules.Rule) string {
	longest := ""
	for _, keyword := range rule.Keywords {
		if len(keyword) > len(longest) {
			longest = keyword
		}
	}
	return longest
}

func matchWindow(accepted []candidate, claimed claims, rule *rules.Rule, path string, content []byte, w window) []candidate {
	offset := w.start
	for offset < w.end {
		groups := rule.Pattern.FindSubmatchIndex(content[offset:w.end])
		if groups == nil {
			return accepted
		}
		found, ok := evaluate(rule, path, content, offset, groups)
		advance := offset + groups[1]
		if ok {
			if claimed.take(found.span) {
				accepted = append(accepted, found)
			}
			advance = max(advance, found.span.end)
		} else {
			advance = min(advance, retryPoint(rule, content, offset, groups))
		}
		offset = max(advance, offset+1)
	}
	return accepted
}

func retryPoint(rule *rules.Rule, content []byte, offset int, groups []int) int {
	start, _ := secretBounds(rule, groups)
	if start > groups[0] {
		return offset + start
	}
	return offset + groups[1]
}

func secretBounds(rule *rules.Rule, groups []int) (int, int) {
	for _, group := range rule.SecretGroups {
		if group*2+1 < len(groups) && groups[group*2] >= 0 {
			return groups[group*2], groups[group*2+1]
		}
	}
	return groups[0], groups[1]
}

func evaluate(rule *rules.Rule, path string, content []byte, offset int, groups []int) (candidate, bool) {
	relativeStart, relativeEnd := secretBounds(rule, groups)
	start, end := offset+relativeStart, offset+relativeEnd
	complete := true
	if rule.Extend != nil {
		start, end, complete = rule.Extend(content, start, end)
	}
	if start == end || rule.TokenBytes != nil && touchesToken(rule.TokenBytes, content, start, end) {
		return candidate{}, false
	}
	secret := string(content[start:end])
	entropy := rules.Entropy(secret)
	if entropy < rule.MinEntropy {
		return candidate{}, false
	}
	if rule.TokenBytes != nil && rules.LooksLikeTokenPlaceholder(secret) {
		return candidate{}, false
	}
	verdict := rules.Unchecked
	if rule.Check != nil {
		verdict = rule.Check(rules.Match{Path: path, Secret: secret, Groups: groupStrings(content[offset:], groups)})
	}
	if verdict == rules.Rejected {
		return candidate{}, false
	}
	if !complete {
		verdict = rules.Weak
	}
	return candidate{
		rule:    rule,
		span:    span{start: start, end: end, visible: rule.VisiblePrefix},
		secret:  secret,
		verdict: verdict,
		entropy: math.Round(entropy*100) / 100,
	}, true
}

func touchesToken(set *rules.ByteSet, content []byte, start, end int) bool {
	return start > 0 && content[start-1] != '=' && set.Has(content[start-1]) || end < len(content) && set.Has(content[end])
}

func groupStrings(content []byte, groups []int) []string {
	texts := make([]string, len(groups)/2)
	for i := range texts {
		if groups[i*2] >= 0 {
			texts[i] = string(content[groups[i*2]:groups[i*2+1]])
		}
	}
	return texts
}

const claimBlockBits = 6

type claims map[int][]span

func (c claims) take(s span) bool {
	first, last := s.start>>claimBlockBits, (s.end-1)>>claimBlockBits
	for block := first; block <= last; block++ {
		for _, other := range c[block] {
			if s.start < other.end && other.start < s.end {
				return false
			}
		}
	}
	for block := first; block <= last; block++ {
		c[block] = append(c[block], s)
	}
	return true
}

func (d *Detector) describe(path string, content []byte, accepted []candidate) Result {
	slices.SortFunc(accepted, func(a, b candidate) int { return a.span.start - b.span.start })
	spans := make([]span, len(accepted))
	secrets := make([][]byte, len(accepted))
	for i, found := range accepted {
		spans[i] = found.span
		secrets[i] = []byte(found.secret)
	}
	allow := newInlineAllow(content)
	var result Result
	line, counted := 1, 0
	for i, found := range accepted {
		line += bytes.Count(content[counted:found.span.start], []byte{'\n'})
		counted = found.span.start
		if allow.covers(found.span.start, found.rule.ID) {
			result.InlineAllowed++
			continue
		}
		if d.allowedByConfig(found.secret) {
			result.ConfigAllowed++
			continue
		}
		lineStart := bytes.LastIndexByte(content[:found.span.start], '\n') + 1
		near, far := max(0, i-snippetNeighbours), min(len(accepted), i+snippetNeighbours+1)
		result.Findings = append(result.Findings, finding.Finding{
			Fingerprint: finding.Fingerprint(found.rule.ID, path, found.secret, found.rule.Guessable),
			RuleID:      found.rule.ID,
			Severity:    found.rule.Severity,
			Confidence:  found.rule.ConfidenceFor(found.verdict),
			Path:        path,
			Line:        line,
			Column:      utf8.RuneCount(content[lineStart:found.span.start]) + 1,
			Redacted:    maskSecret(found.secret, found.rule.VisiblePrefix),
			Snippet:     buildSnippet(content, found.span, spans[near:far], secrets[near:far]),
			Entropy:     found.entropy,
			Checksum:    rules.ChecksumStatus(found.verdict),
			Occurrences: 1,
			Secret:      found.secret,
		})
	}
	return result
}

func (d *Detector) allowedByConfig(secret string) bool {
	return slices.ContainsFunc(d.allowPatterns, func(pattern *regexp.Regexp) bool { return pattern.MatchString(secret) })
}

const (
	allowMarker     = "sigilscan:allow"
	allowNextSuffix = "-next-line"
)

type inlineAllow struct {
	content []byte
	present bool
}

func newInlineAllow(content []byte) inlineAllow {
	return inlineAllow{content: content, present: bytes.Contains(content, []byte(allowMarker))}
}

func (a inlineAllow) covers(position int, ruleID string) bool {
	if !a.present {
		return false
	}
	lineStart := bytes.LastIndexByte(a.content[:position], '\n') + 1
	lineEnd := len(a.content)
	if next := bytes.IndexByte(a.content[position:], '\n'); next >= 0 {
		lineEnd = position + next
	}
	if markerAllows(string(a.content[lineStart:lineEnd]), false, ruleID) {
		return true
	}
	if lineStart == 0 {
		return false
	}
	previousStart := bytes.LastIndexByte(a.content[:lineStart-1], '\n') + 1
	return markerAllows(string(a.content[previousStart:lineStart-1]), true, ruleID)
}

func markerAllows(line string, nextLine bool, ruleID string) bool {
	_, rest, found := strings.Cut(line, allowMarker)
	if !found {
		return false
	}
	rest, isNext := strings.CutPrefix(rest, allowNextSuffix)
	if isNext != nextLine {
		return false
	}
	list, scoped := strings.CutPrefix(rest, "=")
	if !scoped {
		return rest == "" || !isRuleByte(rest[0])
	}
	end := strings.IndexFunc(list, func(r rune) bool { return r != ',' && (r > 127 || !isRuleByte(byte(r))) })
	if end >= 0 {
		list = list[:end]
	}
	return slices.Contains(strings.Split(list, ","), ruleID)
}

func isRuleByte(b byte) bool {
	return b == '-' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z'
}
