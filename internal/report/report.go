package report

import (
	"encoding/json"
	"time"

	"github.com/sockmap/Sigilscan/internal/finding"
	"github.com/sockmap/Sigilscan/internal/rules"
	"github.com/sockmap/Sigilscan/internal/scan"
)

const SchemaVersion = 1

type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Scan struct {
	Mode       string `json:"mode"`
	Target     string `json:"target"`
	StartedAt  string `json:"startedAt"`
	DurationMs int64  `json:"durationMs"`
	Redacted   bool   `json:"redacted"`
	scan.Stats
}

type Rule struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Severity    finding.Severity `json:"severity"`
	Description string           `json:"description"`
	Remediation string           `json:"remediation"`
	Checksum    string           `json:"checksum,omitempty"`
}

type Document struct {
	SchemaVersion int               `json:"schemaVersion"`
	Tool          Tool              `json:"tool"`
	Scan          Scan              `json:"scan"`
	Rules         []Rule            `json:"rules"`
	Findings      []finding.Finding `json:"findings"`
}

type Input struct {
	Version   string
	Mode      string
	Target    string
	StartedAt time.Time
	Duration  time.Duration
	Rules     []*rules.Rule
	Outcome   scan.Outcome
}

func NewDocument(input Input) Document {
	return Document{
		SchemaVersion: SchemaVersion,
		Tool:          Tool{Name: "sigilscan", Version: input.Version},
		Scan: Scan{
			Mode:       input.Mode,
			Target:     input.Target,
			StartedAt:  input.StartedAt.UTC().Format(time.RFC3339),
			DurationMs: input.Duration.Milliseconds(),
			Redacted:   true,
			Stats:      input.Outcome.Stats,
		},
		Rules:    DescribeRules(input.Rules),
		Findings: input.Outcome.Findings,
	}
}

func DescribeRules(source []*rules.Rule) []Rule {
	described := make([]Rule, 0, len(source))
	for _, rule := range source {
		described = append(described, Rule{
			ID: rule.ID, Name: rule.Name, Severity: rule.Severity,
			Description: rule.Description, Remediation: rule.Remediation, Checksum: rule.ChecksumNote,
		})
	}
	return described
}

func (d Document) Reveal() Document {
	revealed := make([]finding.Finding, len(d.Findings))
	for i, found := range d.Findings {
		found.Revealed = found.Secret
		revealed[i] = found
	}
	d.Findings = revealed
	d.Scan.Redacted = false
	return d
}

func JSON(document Document) ([]byte, error) {
	encoded, err := json.MarshalIndent(document, "", "  ")
	return append(encoded, '\n'), err
}
