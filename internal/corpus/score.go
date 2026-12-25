package corpus

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sockmap/Sigilscan/internal/finding"
)

type KindScore struct {
	Kind    string
	Planted int
	Found   int
}

type Score struct {
	Planted     int
	Found       int
	FalseAlarms []finding.Finding
	Kinds       []KindScore
	CleanFiles  int
	NoisyFiles  int
}

func (s Score) Recall() float64 {
	return ratio(s.Found, s.Planted)
}

func (s Score) Precision() float64 {
	return ratio(s.Found, s.Found+len(s.FalseAlarms))
}

func ratio(part, whole int) float64 {
	if whole == 0 {
		return 0
	}
	return float64(part) / float64(whole)
}

type place struct {
	path string
	line int
}

func Evaluate(files []File, findings []finding.Finding) Score {
	planted := map[place]string{}
	kinds := map[string]*KindScore{}
	var score Score
	clean := map[string]bool{}
	for _, file := range files {
		if len(file.Planted) == 0 {
			clean[file.Path] = true
		}
		for _, item := range file.Planted {
			planted[place{file.Path, item.Line}] = item.Kind
			if kinds[item.Kind] == nil {
				kinds[item.Kind] = &KindScore{Kind: item.Kind}
			}
			kinds[item.Kind].Planted++
			score.Planted++
		}
	}
	score.CleanFiles = len(clean)
	matched := map[place]bool{}
	noisy := map[string]bool{}
	for _, found := range findings {
		at := place{found.Path, found.Line}
		kind, ok := planted[at]
		if !ok || matched[at] {
			score.FalseAlarms = append(score.FalseAlarms, found)
			if clean[found.Path] {
				noisy[found.Path] = true
			}
			continue
		}
		matched[at] = true
		score.Found++
		kinds[kind].Found++
	}
	score.NoisyFiles = len(noisy)
	for _, kind := range kinds {
		score.Kinds = append(score.Kinds, *kind)
	}
	slices.SortFunc(score.Kinds, func(a, b KindScore) int { return strings.Compare(a.Kind, b.Kind) })
	return score
}

func (s Score) String() string {
	var out strings.Builder
	fmt.Fprintf(&out, "precision %.4f  recall %.4f\n", s.Precision(), s.Recall())
	fmt.Fprintf(&out, "planted %d, found %d, false alarms %d, clean files with a false alarm %d of %d\n\n",
		s.Planted, s.Found, len(s.FalseAlarms), s.NoisyFiles, s.CleanFiles)
	fmt.Fprintf(&out, "%-28s %8s %8s\n", "kind", "planted", "found")
	for _, kind := range s.Kinds {
		fmt.Fprintf(&out, "%-28s %8d %8d\n", kind.Kind, kind.Planted, kind.Found)
	}
	for _, alarm := range s.FalseAlarms[:min(len(s.FalseAlarms), 20)] {
		fmt.Fprintf(&out, "false alarm: %s:%d %s %s\n", alarm.Path, alarm.Line, alarm.RuleID, alarm.Snippet)
	}
	return out.String()
}
