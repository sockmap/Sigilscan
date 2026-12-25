package config

import (
	"strings"
	"testing"

	"github.com/sockmap/Sigilscan/internal/detect"
	"github.com/sockmap/Sigilscan/internal/rules"
)

func TestCustomRuleIsUsed(t *testing.T) {
	loaded, err := Parse([]byte(`{
		"exclude": ["vendor/"], "disableRules": ["jwt"], "allowPatterns": ["^tst_"],
		"rules": [{"id": "acme-key", "keywords": ["ACME-"], "pattern": "ACME-([0-9]{8})", "secretGroup": 1, "severity": "medium"}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Rules) != len(rules.Builtin()) || len(loaded.Notes) != 2 || !loaded.Exclude.Ignored("vendor", true) {
		t.Fatalf("got %+v", loaded.Notes)
	}
	result := detect.New(detect.Options{Rules: loaded.Rules, AllowPatterns: loaded.AllowPatterns}).Scan("a", []byte("id ACME-40718293"))
	if len(result.Findings) != 1 || result.Findings[0].RuleID != "acme-key" || strings.Contains(result.Findings[0].Snippet, "40718293") {
		t.Fatalf("got %+v", result.Findings)
	}
}

func TestInvalidConfigs(t *testing.T) {
	for name, text := range map[string]string{
		"not json":         `{`,
		"unknown field":    `{"exlude": []}`,
		"unknown rule":     `{"disableRules": ["nope"]}`,
		"bad allow":        `{"allowPatterns": ["("]}`,
		"allow all":        `{"allowPatterns": [".*"]}`,
		"bad id":           `{"rules": [{"id": "A B", "keywords": ["ab"], "pattern": "ab"}]}`,
		"duplicate id":     `{"rules": [{"id": "jwt", "keywords": ["ab"], "pattern": "ab"}]}`,
		"no keywords":      `{"rules": [{"id": "x", "pattern": "ab"}]}`,
		"short keyword":    `{"rules": [{"id": "x", "keywords": ["a"], "pattern": "ab"}]}`,
		"bad pattern":      `{"rules": [{"id": "x", "keywords": ["ab"], "pattern": "("}]}`,
		"empty pattern":    `{"rules": [{"id": "x", "keywords": ["ab"], "pattern": "a*"}]}`,
		"bad group":        `{"rules": [{"id": "x", "keywords": ["ab"], "pattern": "ab", "secretGroup": 1}]}`,
		"unknown severity": `{"rules": [{"id": "x", "keywords": ["ab"], "pattern": "ab", "severity": "huge"}]}`,
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
