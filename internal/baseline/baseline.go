package baseline

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"slices"

	"github.com/sockmap/Sigilscan/internal/finding"
)

const currentVersion = 1

type Entry struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"ruleId"`
	Path        string `json:"path"`
}

type document struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
}

type Baseline struct {
	fingerprints map[string]bool
}

func Load(path string) (*Baseline, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var parsed document
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("baseline %s: %w", path, err)
	}
	if parsed.Version != currentVersion {
		return nil, fmt.Errorf("baseline %s: version %d is not supported", path, parsed.Version)
	}
	loaded := &Baseline{fingerprints: map[string]bool{}}
	for _, entry := range parsed.Entries {
		loaded.fingerprints[entry.Fingerprint] = true
	}
	return loaded, nil
}

func (b *Baseline) Filter(findings []finding.Finding) ([]finding.Finding, int) {
	fresh := make([]finding.Finding, 0, len(findings))
	for _, found := range findings {
		if !b.fingerprints[found.Fingerprint] {
			fresh = append(fresh, found)
		}
	}
	return fresh, len(findings) - len(fresh)
}

func Encode(findings []finding.Finding) ([]byte, error) {
	entries := make([]Entry, 0, len(findings))
	for _, found := range findings {
		entries = append(entries, Entry{Fingerprint: found.Fingerprint, RuleID: found.RuleID, Path: found.Path})
	}
	slices.SortFunc(entries, func(a, b Entry) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Fingerprint, b.Fingerprint))
	})
	entries = slices.Compact(entries)
	encoded, err := json.MarshalIndent(document{Version: currentVersion, Entries: entries}, "", "  ")
	return append(encoded, '\n'), err
}
