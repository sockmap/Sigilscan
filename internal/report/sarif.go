package report

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/sockmap/Sigilscan/internal/finding"
)

type sarifText struct {
	Text string `json:"text"`
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
	ColumnKind  string            `json:"columnKind"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	SemanticVersion string      `json:"semanticVersion"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	Help                 sarifText      `json:"help"`
	DefaultConfiguration sarifLevel     `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifLevel struct {
	Level string `json:"level"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool                `json:"executionSuccessful"`
	Notifications       []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int       `json:"startLine"`
	StartColumn int       `json:"startColumn"`
	Snippet     sarifText `json:"snippet"`
}

func SARIF(document Document) ([]byte, error) {
	run := sarifRun{
		Tool:        sarifTool{Driver: sarifDriver{Name: "Sigilscan", SemanticVersion: document.Tool.Version, Rules: []sarifRule{}}},
		Invocations: []sarifInvocation{sarifInvocationFor(document)},
		Results:     []sarifResult{},
		ColumnKind:  "unicodeCodePoints",
	}
	indexes := map[string]int{}
	names := map[string]string{}
	for index, rule := range document.Rules {
		indexes[rule.ID] = index
		names[rule.ID] = rule.Name
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
			ID: rule.ID, Name: rule.Name,
			ShortDescription:     sarifText{rule.Name},
			FullDescription:      sarifText{rule.Description},
			Help:                 sarifText{rule.Remediation},
			DefaultConfiguration: sarifLevel{levelFor(rule.Severity)},
			Properties:           map[string]any{"security-severity": scoreFor(rule.Severity), "tags": []string{"security", "secret"}},
		})
	}
	for _, found := range document.Findings {
		run.Results = append(run.Results, sarifResultFor(found, indexes[found.RuleID], names[found.RuleID]))
	}
	encoded, err := json.MarshalIndent(sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}, "", "  ")
	return append(encoded, '\n'), err
}

func sarifInvocationFor(document Document) sarifInvocation {
	invocation := sarifInvocation{ExecutionSuccessful: len(document.Scan.Problems) == 0}
	for _, problem := range document.Scan.Problems {
		invocation.Notifications = append(invocation.Notifications, sarifNotification{
			Level: "error", Message: sarifText{fmt.Sprintf("%s: %s", problem.Path, problem.Message)},
		})
	}
	for _, warning := range document.Scan.Warnings {
		invocation.Notifications = append(invocation.Notifications, sarifNotification{Level: "warning", Message: sarifText{warning}})
	}
	return invocation
}

func sarifResultFor(found finding.Finding, index int, name string) sarifResult {
	message := fmt.Sprintf("%s found: %s", name, found.Redacted)
	properties := map[string]any{
		"confidence": found.Confidence.String(), "checksum": string(found.Checksum), "occurrences": found.Occurrences,
	}
	if found.Commit != nil {
		message += fmt.Sprintf(" (introduced in commit %s)", shortHash(found.Commit.Hash))
		properties["commit"] = found.Commit.Hash
		properties["inHead"] = found.Commit.InHead
	}
	return sarifResult{
		RuleID: found.RuleID, RuleIndex: index, Level: levelFor(found.Severity), Message: sarifText{message},
		Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
			ArtifactLocation: sarifArtifact{URI: encodePath(found.Path)},
			Region:           sarifRegion{StartLine: found.Line, StartColumn: found.Column, Snippet: sarifText{found.Snippet}},
		}}},
		PartialFingerprints: map[string]string{"sigilscan/v1": found.Fingerprint},
		Properties:          properties,
	}
}

func encodePath(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func levelFor(severity finding.Severity) string {
	switch severity {
	case finding.SeverityLow:
		return "note"
	case finding.SeverityMedium:
		return "warning"
	default:
		return "error"
	}
}

func scoreFor(severity finding.Severity) string {
	switch severity {
	case finding.SeverityLow:
		return "3.0"
	case finding.SeverityMedium:
		return "5.5"
	case finding.SeverityHigh:
		return "8.0"
	default:
		return "9.5"
	}
}

func shortHash(hash string) string {
	return hash[:min(len(hash), 10)]
}
