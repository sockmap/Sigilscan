package rules

import (
	"regexp"

	"github.com/sockmap/Sigilscan/internal/finding"
)

type Verdict int

const (
	Unchecked Verdict = iota
	Verified
	WellFormed
	Mismatch
	Weak
	Rejected
)

type Match struct {
	Path   string
	Secret string
	Groups []string
}

type Rule struct {
	ID            string
	Name          string
	Description   string
	Remediation   string
	Severity      finding.Severity
	Confidence    finding.Confidence
	Keywords      []string
	Pattern       *regexp.Regexp
	SecretGroups  []int
	Lead          int
	Reach         int
	CanFollow     func(rest []byte) bool
	TokenBytes    *ByteSet
	MinEntropy    float64
	VisiblePrefix int
	Guessable     bool
	ChecksumNote  string
	Check         func(Match) Verdict
	Extend        func(content []byte, start, end int) (int, int, bool)
}

type ByteSet [256]bool

func NewByteSet(chars string) *ByteSet {
	var set ByteSet
	for i := 0; i < len(chars); i++ {
		set[chars[i]] = true
	}
	return &set
}

func (s *ByteSet) Has(b byte) bool { return s[b] }

func (r *Rule) ConfidenceFor(verdict Verdict) finding.Confidence {
	switch verdict {
	case Verified, WellFormed:
		return finding.ConfidenceHigh
	case Mismatch, Weak:
		return finding.ConfidenceLow
	default:
		return r.Confidence
	}
}

func ChecksumStatus(verdict Verdict) finding.Checksum {
	switch verdict {
	case Verified:
		return finding.ChecksumValid
	case Mismatch:
		return finding.ChecksumInvalid
	default:
		return finding.ChecksumNone
	}
}
