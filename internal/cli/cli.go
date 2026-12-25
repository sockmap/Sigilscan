package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/sockmap/Sigilscan/internal/baseline"
	"github.com/sockmap/Sigilscan/internal/config"
	"github.com/sockmap/Sigilscan/internal/detect"
	"github.com/sockmap/Sigilscan/internal/finding"
	"github.com/sockmap/Sigilscan/internal/gitscan"
	"github.com/sockmap/Sigilscan/internal/hook"
	"github.com/sockmap/Sigilscan/internal/report"
	"github.com/sockmap/Sigilscan/internal/scan"
)

const Version = "1.0.0"

const (
	ExitClean      = 0
	ExitFindings   = 1
	ExitFailure    = 2
	ExitIncomplete = 3
)

type Environment struct {
	Stdout     io.Writer
	Stderr     io.Writer
	Color      bool
	Executable func() (string, error)
	Now        func() time.Time
}

func Run(ctx context.Context, arguments []string, env Environment) int {
	code, err := dispatch(ctx, arguments, env)
	if err == nil {
		return code
	}
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(env.Stdout, usage)
		return ExitClean
	}
	if errors.Is(err, context.Canceled) {
		err = errors.New("the scan was interrupted")
	}
	fmt.Fprintf(env.Stderr, "sigilscan: %v\n", err)
	return ExitFailure
}

func dispatch(ctx context.Context, arguments []string, env Environment) (int, error) {
	if len(arguments) == 0 {
		fmt.Fprint(env.Stderr, usage)
		return ExitFailure, nil
	}
	command, rest := arguments[0], arguments[1:]
	switch command {
	case "dir", "git", "staged":
		return runScan(ctx, command, rest, env)
	case "hook":
		return runHook(ctx, rest, env)
	case "rules":
		return runRules(rest, env)
	case "version", "--version":
		fmt.Fprintf(env.Stdout, "sigilscan %s\n", Version)
		return ExitClean, nil
	case "help", "--help", "-h":
		return ExitClean, flag.ErrHelp
	default:
		return ExitFailure, fmt.Errorf("unknown command %q: run sigilscan help", command)
	}
}

func runScan(ctx context.Context, command string, arguments []string, env Environment) (int, error) {
	flags, err := parseScanFlags(command, arguments)
	if err != nil {
		return ExitFailure, err
	}
	started := env.Now()
	target, repository, err := openTarget(ctx, command, flags.target)
	if err != nil {
		return ExitFailure, err
	}
	settings, err := loadConfig(flags, target)
	if err != nil {
		return ExitFailure, err
	}
	var known *baseline.Baseline
	if flags.baseline != "" {
		if known, err = baseline.Load(flags.baseline); err != nil {
			return ExitFailure, err
		}
	}
	outcome, err := scanTarget(ctx, command, flags, settings, target, repository)
	if err != nil {
		return ExitFailure, err
	}
	outcome.Stats.Warnings = append(outcome.Stats.Warnings, settings.Notes...)
	applyFilters(&outcome, flags, known)
	if flags.writeBaseline != "" {
		return writeBaseline(flags.writeBaseline, outcome, env)
	}
	document := report.NewDocument(report.Input{
		Version: Version, Mode: command, Target: filepath.Base(target),
		StartedAt: started, Duration: env.Now().Sub(started), Rules: settings.Rules, Outcome: outcome,
	})
	if flags.reveal {
		document = document.Reveal()
	}
	if err := writeReports(document, flags.reports, env); err != nil {
		return ExitFailure, err
	}
	return exitCode(outcome, flags.exitZero), nil
}

func openTarget(ctx context.Context, command, target string) (string, gitscan.Repository, error) {
	absolute, err := filepath.Abs(target)
	if err != nil {
		return "", gitscan.Repository{}, err
	}
	if command == "dir" {
		_, err := os.Stat(absolute)
		return absolute, gitscan.Repository{}, err
	}
	repository, err := gitscan.Open(ctx, absolute)
	return repository.Root, repository, err
}

func loadConfig(flags scanFlags, target string) (config.Config, error) {
	if flags.noConfig {
		return config.Default(), nil
	}
	if flags.configPath != "" {
		return config.Load(flags.configPath, true)
	}
	if info, err := os.Stat(target); err == nil && !info.IsDir() {
		target = filepath.Dir(target)
	}
	return config.Load(filepath.Join(target, config.FileName), false)
}

func scanTarget(ctx context.Context, command string, flags scanFlags, settings config.Config, target string, repository gitscan.Repository) (scan.Outcome, error) {
	detector := detect.New(detect.Options{Rules: settings.Rules, AllowPatterns: settings.AllowPatterns})
	if command == "dir" {
		return scan.Folder(ctx, scan.FolderOptions{
			Root: target, Detector: detector, Exclude: settings.Exclude,
			HonourIgnoreFiles: !flags.noIgnore, Workers: flags.workers, MaxFileSize: int64(flags.maxFileSize),
		})
	}
	options := gitscan.Options{
		Detector: detector, Exclude: settings.Exclude, Workers: flags.workers,
		MaxFileSize: int64(flags.maxFileSize), Range: flags.commitRange,
	}
	if command == "staged" {
		return gitscan.Staged(ctx, repository, options)
	}
	return gitscan.History(ctx, repository, options)
}

func applyFilters(outcome *scan.Outcome, flags scanFlags, known *baseline.Baseline) {
	kept := make([]finding.Finding, 0, len(outcome.Findings))
	for _, found := range outcome.Findings {
		switch {
		case found.Confidence < flags.minConfidence:
			outcome.Stats.Suppressed.LowConfidence++
		case found.Severity < flags.minSeverity:
			outcome.Stats.Suppressed.LowSeverity++
		default:
			kept = append(kept, found)
		}
	}
	if known != nil {
		kept, outcome.Stats.Suppressed.Baseline = known.Filter(kept)
	}
	outcome.Findings = kept
}

func writeBaseline(path string, outcome scan.Outcome, env Environment) (int, error) {
	encoded, err := baseline.Encode(outcome.Findings)
	if err != nil {
		return ExitFailure, err
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		return ExitFailure, err
	}
	fmt.Fprintf(env.Stdout, "Recorded %d findings in %s\n", len(outcome.Findings), path)
	if len(outcome.Stats.Problems) > 0 {
		fmt.Fprintf(env.Stderr, "sigilscan: %d files could not be read, so the baseline may be incomplete\n", len(outcome.Stats.Problems))
		return ExitIncomplete, nil
	}
	return ExitClean, nil
}

func writeReports(document report.Document, reports destinations, env Environment) error {
	for _, target := range reports {
		encoded, err := encode(document, target.format, env.Color && target.path == "")
		if err != nil {
			return err
		}
		if target.path == "" {
			if _, err := env.Stdout.Write(encoded); err != nil {
				return err
			}
			continue
		}
		if err := os.WriteFile(target.path, encoded, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func encode(document report.Document, format string, color bool) ([]byte, error) {
	switch format {
	case "json":
		return report.JSON(document)
	case "sarif":
		return report.SARIF(document)
	case "html":
		return report.HTML(document)
	default:
		return report.Text(document, color), nil
	}
}

func exitCode(outcome scan.Outcome, exitZero bool) int {
	switch {
	case exitZero:
		return ExitClean
	case len(outcome.Findings) > 0:
		return ExitFindings
	case len(outcome.Stats.Problems) > 0:
		return ExitIncomplete
	default:
		return ExitClean
	}
}

func runHook(ctx context.Context, arguments []string, env Environment) (int, error) {
	if len(arguments) == 0 {
		return ExitFailure, errors.New("hook needs install, uninstall or status")
	}
	flags := newFlagSet("hook")
	positional, err := parseInterspersed(flags, arguments[1:])
	if err != nil {
		return ExitFailure, err
	}
	target := "."
	if len(positional) > 1 {
		return ExitFailure, errors.New("hook takes one path")
	}
	if len(positional) == 1 {
		target = positional[0]
	}
	var action func(context.Context, gitscan.Repository) (hook.Location, error)
	switch arguments[0] {
	case "install":
		executable, err := env.Executable()
		if err != nil {
			return ExitFailure, err
		}
		action = func(ctx context.Context, repository gitscan.Repository) (hook.Location, error) {
			return hook.Install(ctx, repository, executable)
		}
	case "uninstall":
		action = hook.Uninstall
	case "status":
		action = hook.Inspect
	default:
		return ExitFailure, fmt.Errorf("unknown hook action %q: use install, uninstall or status", arguments[0])
	}
	repository, err := gitscan.Open(ctx, target)
	if err != nil {
		return ExitFailure, err
	}
	location, err := action(ctx, repository)
	if err != nil {
		return ExitFailure, err
	}
	fmt.Fprintf(env.Stdout, "%s: %s\n", location.State, location.Path)
	return ExitClean, nil
}

func runRules(arguments []string, env Environment) (int, error) {
	flags := newFlagSet("rules")
	asJSON := flags.Bool("json", false, "")
	positional, err := parseInterspersed(flags, arguments)
	if err != nil {
		return ExitFailure, err
	}
	if len(positional) > 0 {
		return ExitFailure, errors.New("rules takes no path")
	}
	described := report.DescribeRules(config.Default().Rules)
	if *asJSON {
		encoded, err := json.MarshalIndent(described, "", "  ")
		if err != nil {
			return ExitFailure, err
		}
		fmt.Fprintf(env.Stdout, "%s\n", encoded)
		return ExitClean, nil
	}
	for _, rule := range described {
		fmt.Fprintf(env.Stdout, "%-27s %-9s %s\n", rule.ID, rule.Severity, rule.Description)
	}
	return ExitClean, nil
}
