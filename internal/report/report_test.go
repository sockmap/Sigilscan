package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sockmap/Sigilscan/internal/corpus"
	"github.com/sockmap/Sigilscan/internal/detect"
	"github.com/sockmap/Sigilscan/internal/finding"
	"github.com/sockmap/Sigilscan/internal/rules"
	"github.com/sockmap/Sigilscan/internal/scan"
)

func sampleDocument() (Document, []string) {
	b := corpus.NewBuilder(1)
	secrets := []string{b.GitHubToken(), b.Password()}
	content := "a = " + secrets[0] + "\npassword: \"" + secrets[1] + "\" </script><script>alert(1)</script>\n"
	result := detect.New(detect.Options{Rules: rules.Builtin()}).Scan("dir/a b#1.txt", []byte(content))
	result.Findings[0].Commit = &finding.Commit{Hash: strings.Repeat("ab", 20), Author: "Ann", Date: "2026-01-01T00:00:00Z"}
	return NewDocument(Input{
		Version: "1.0.0", Mode: "dir", Target: "x", StartedAt: time.Unix(0, 0), Rules: rules.Builtin(),
		Outcome: scan.Outcome{Findings: result.Findings, Stats: scan.Stats{Problems: []scan.Problem{{Path: "p", Message: "denied"}}}},
	}), secrets
}

const template = `<html><head><meta name="sigilscan-policy"><script type="module" crossorigin>run()</script></head><body><script id="sigilscan-report" type="application/json"></script></body></html>`

func TestNoFormatContainsASecret(t *testing.T) {
	document, secrets := sampleDocument()
	if len(document.Findings) != 2 {
		t.Fatalf("got %d findings", len(document.Findings))
	}
	encodedJSON, _ := JSON(document)
	encodedSARIF, _ := SARIF(document)
	encodedHTML, err := renderHTML(template, document)
	if err != nil {
		t.Fatal(err)
	}
	for name, output := range map[string][]byte{"json": encodedJSON, "sarif": encodedSARIF, "html": encodedHTML, "text": Text(document, true)} {
		for _, secret := range secrets {
			if strings.Contains(string(output), secret) {
				t.Errorf("%s contains a secret", name)
			}
		}
	}
	revealed, _ := JSON(document.Reveal())
	if !strings.Contains(string(revealed), secrets[0]) || !strings.Contains(string(revealed), `"redacted": false`) {
		t.Error("reveal should show the secret and say so")
	}
	if document.Findings[0].Revealed != "" {
		t.Error("reveal must not change the original document")
	}
}

func TestHTMLEscapesDataAndPinsScripts(t *testing.T) {
	document, _ := sampleDocument()
	page, err := renderHTML(template, document)
	if err != nil {
		t.Fatal(err)
	}
	text := string(page)
	if strings.Count(text, "</script>") != 2 || strings.Contains(text, "alert(1)</") {
		t.Fatalf("data can break out of its element: %s", text)
	}
	if !strings.Contains(text, "script-src 'sha256-") || strings.Contains(text, "sigilscan-policy") {
		t.Fatal("the content policy is missing")
	}
	_, data, _ := strings.Cut(text, `type="application/json">`)
	data, _, _ = strings.Cut(data, "</script>")
	var decoded map[string]any
	if err := json.Unmarshal([]byte(data), &decoded); err != nil {
		t.Fatal(err)
	}
	if _, err := renderHTML("<html></html>", document); err == nil {
		t.Error("a template without slots must be refused")
	}
}

func TestSARIFStructure(t *testing.T) {
	document, _ := sampleDocument()
	encoded, err := SARIF(document)
	if err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(encoded, &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if log.Version != "2.1.0" || len(run.Results) != 2 || run.Invocations[0].ExecutionSuccessful {
		t.Fatalf("got %+v", run)
	}
	for _, result := range run.Results {
		if run.Tool.Driver.Rules[result.RuleIndex].ID != result.RuleID {
			t.Errorf("rule index of %s is wrong", result.RuleID)
		}
		if uri := result.Locations[0].PhysicalLocation.ArtifactLocation.URI; uri != "dir/a%20b%231.txt" {
			t.Errorf("got uri %s", uri)
		}
	}
}

func TestTextColorIsOptional(t *testing.T) {
	document, _ := sampleDocument()
	if strings.Contains(string(Text(document, false)), "\x1b") || !strings.Contains(string(Text(document, true)), "\x1b") {
		t.Fatal("colour does not follow the setting")
	}
	document.Findings = nil
	if !strings.Contains(string(Text(document, false)), "No secrets found") {
		t.Fatal("the empty result is not stated")
	}
}
