package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/sockmap/Sigilscan/internal/finding"
	"github.com/sockmap/Sigilscan/internal/ignore"
	"github.com/sockmap/Sigilscan/internal/rules"
)

const FileName = ".sigilscan.json"

type customRule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	Severity    string   `json:"severity"`
	Keywords    []string `json:"keywords"`
	Pattern     string   `json:"pattern"`
	SecretGroup int      `json:"secretGroup"`
	MinEntropy  float64  `json:"minEntropy"`
}

type document struct {
	Exclude       []string     `json:"exclude"`
	DisableRules  []string     `json:"disableRules"`
	AllowPatterns []string     `json:"allowPatterns"`
	Rules         []customRule `json:"rules"`
}

type Config struct {
	Rules         []*rules.Rule
	Exclude       *ignore.Stack
	AllowPatterns []*regexp.Regexp
	Notes         []string
}

func Default() Config {
	return Config{Rules: rules.Builtin()}
}

func Load(path string, required bool) (Config, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) && !required {
		return Default(), nil
	}
	if err != nil {
		return Config{}, err
	}
	loaded, err := Parse(content)
	if err != nil {
		return Config{}, fmt.Errorf("config %s: %w", path, err)
	}
	return loaded, nil
}

func Parse(content []byte) (Config, error) {
	var parsed document
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&parsed); err != nil {
		return Config{}, err
	}
	loaded := Default()
	if err := loaded.disable(parsed.DisableRules); err != nil {
		return Config{}, err
	}
	for _, custom := range parsed.Rules {
		if err := loaded.add(custom); err != nil {
			return Config{}, err
		}
	}
	for _, text := range parsed.AllowPatterns {
		pattern, err := regexp.Compile(text)
		if err != nil {
			return Config{}, fmt.Errorf("allowPatterns: %w", err)
		}
		if pattern.MatchString("") {
			return Config{}, fmt.Errorf("allowPatterns: %q matches everything", text)
		}
		loaded.AllowPatterns = append(loaded.AllowPatterns, pattern)
	}
	if len(parsed.Exclude) > 0 {
		loaded.Exclude = ignore.NewStack(ignore.DefaultFold()).With("", []byte(strings.Join(parsed.Exclude, "\n")))
		loaded.Notes = append(loaded.Notes, fmt.Sprintf("the config file excludes paths: %s", strings.Join(parsed.Exclude, ", ")))
	}
	if len(parsed.DisableRules) > 0 {
		loaded.Notes = append(loaded.Notes, fmt.Sprintf("the config file turns off rules: %s", strings.Join(parsed.DisableRules, ", ")))
	}
	return loaded, nil
}

func (c *Config) disable(ids []string) error {
	for _, id := range ids {
		index := slices.IndexFunc(c.Rules, func(rule *rules.Rule) bool { return rule.ID == id })
		if index < 0 {
			return fmt.Errorf("disableRules: there is no rule %q", id)
		}
		c.Rules = slices.Delete(c.Rules, index, index+1)
	}
	return nil
}

var ruleID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

const (
	customLead  = 256
	customReach = 1024
)

func (c *Config) add(custom customRule) error {
	if !ruleID.MatchString(custom.ID) {
		return fmt.Errorf("rules: %q is not a valid id: use lowercase letters, digits and dashes", custom.ID)
	}
	if slices.ContainsFunc(c.Rules, func(rule *rules.Rule) bool { return rule.ID == custom.ID }) {
		return fmt.Errorf("rules: %q is already defined", custom.ID)
	}
	keywords := make([]string, 0, len(custom.Keywords))
	for _, keyword := range custom.Keywords {
		if len(keyword) < 2 {
			return fmt.Errorf("rules: %s needs keywords of at least two characters", custom.ID)
		}
		keywords = append(keywords, strings.ToLower(keyword))
	}
	if len(keywords) == 0 {
		return fmt.Errorf("rules: %s needs at least one keyword", custom.ID)
	}
	pattern, err := regexp.Compile(custom.Pattern)
	if err != nil {
		return fmt.Errorf("rules: %s: %w", custom.ID, err)
	}
	if custom.Pattern == "" || pattern.MatchString("") {
		return fmt.Errorf("rules: the pattern of %s matches empty text", custom.ID)
	}
	if custom.SecretGroup < 0 || custom.SecretGroup > pattern.NumSubexp() {
		return fmt.Errorf("rules: %s has no group %d", custom.ID, custom.SecretGroup)
	}
	severity := finding.SeverityHigh
	if custom.Severity != "" {
		if severity, err = finding.ParseSeverity(custom.Severity); err != nil {
			return fmt.Errorf("rules: %s: %w", custom.ID, err)
		}
	}
	rule := &rules.Rule{
		ID: custom.ID, Name: orDefault(custom.Name, custom.ID),
		Description: orDefault(custom.Description, "A rule from the config file."),
		Remediation: orDefault(custom.Remediation, "Revoke the credential, issue a new one and keep it out of the repository."),
		Severity:    severity, Confidence: finding.ConfidenceMedium,
		Keywords: keywords, Pattern: pattern, SecretGroups: []int{custom.SecretGroup},
		Lead: customLead, Reach: customReach, MinEntropy: custom.MinEntropy, Guessable: true,
	}
	c.Rules = append([]*rules.Rule{rule}, c.Rules...)
	return nil
}

func orDefault(text, fallback string) string {
	if text == "" {
		return fallback
	}
	return text
}
