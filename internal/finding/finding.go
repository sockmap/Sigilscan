package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

type Severity int

const (
	SeverityLow Severity = iota + 1
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

type Confidence int

const (
	ConfidenceLow Confidence = iota + 1
	ConfidenceMedium
	ConfidenceHigh
)

var severityNames = map[Severity]string{
	SeverityLow:      "low",
	SeverityMedium:   "medium",
	SeverityHigh:     "high",
	SeverityCritical: "critical",
}

var confidenceNames = map[Confidence]string{
	ConfidenceLow:    "low",
	ConfidenceMedium: "medium",
	ConfidenceHigh:   "high",
}

func (s Severity) String() string               { return severityNames[s] }
func (c Confidence) String() string             { return confidenceNames[c] }
func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

func (c Confidence) MarshalJSON() ([]byte, error) { return json.Marshal(c.String()) }

func ParseSeverity(text string) (Severity, error) {
	for severity, name := range severityNames {
		if strings.EqualFold(name, text) {
			return severity, nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q: use low, medium, high or critical", text)
}

func ParseConfidence(text string) (Confidence, error) {
	for confidence, name := range confidenceNames {
		if strings.EqualFold(name, text) {
			return confidence, nil
		}
	}
	return 0, fmt.Errorf("unknown confidence %q: use low, medium or high", text)
}

type Checksum string

const (
	ChecksumNone    Checksum = "none"
	ChecksumValid   Checksum = "valid"
	ChecksumInvalid Checksum = "invalid"
)

type Commit struct {
	Hash   string `json:"hash"`
	Author string `json:"author"`
	Date   string `json:"date"`
	InHead bool   `json:"inHead"`
	Order  int    `json:"-"`
}

type Finding struct {
	Fingerprint string     `json:"fingerprint"`
	RuleID      string     `json:"ruleId"`
	Severity    Severity   `json:"severity"`
	Confidence  Confidence `json:"confidence"`
	Path        string     `json:"path"`
	Line        int        `json:"line"`
	Column      int        `json:"column"`
	Redacted    string     `json:"redacted"`
	Snippet     string     `json:"snippet"`
	Entropy     float64    `json:"entropy"`
	Checksum    Checksum   `json:"checksum"`
	Occurrences int        `json:"occurrences"`
	Commit      *Commit    `json:"commit,omitempty"`
	Revealed    string     `json:"secret,omitempty"`
	Secret      string     `json:"-"`
}

const (
	guessableDigestBytes = 2
	tokenDigestBytes     = 8
)

func Fingerprint(ruleID, path, secret string, guessable bool) string {
	digest := sha256.Sum256([]byte(secret))
	kept := digest[:tokenDigestBytes]
	if guessable {
		kept = digest[:guessableDigestBytes]
	}
	combined := sha256.Sum256([]byte(ruleID + "\x00" + path + "\x00" + hex.EncodeToString(kept)))
	return hex.EncodeToString(combined[:12])
}
