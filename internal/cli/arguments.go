package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"

	"github.com/sockmap/Sigilscan/internal/finding"
)

type destination struct {
	format string
	path   string
}

var formats = map[string]bool{"text": true, "json": true, "sarif": true, "html": true}

type destinations []destination

func (d *destinations) String() string { return "" }

func (d *destinations) Set(value string) error {
	format, path, hasPath := strings.Cut(value, "=")
	if !formats[format] {
		return fmt.Errorf("unknown format %q: use text, json, sarif or html", format)
	}
	if hasPath && path == "" {
		return errors.New("the path after = is empty")
	}
	*d = append(*d, destination{format: format, path: path})
	return nil
}

type byteLimit int64

func (b *byteLimit) String() string { return strconv.FormatInt(int64(*b), 10) }

func (b *byteLimit) Set(value string) error {
	number, scale := strings.ToLower(value), int64(1)
	for _, unit := range []struct {
		suffix string
		scale  int64
	}{{"kb", 1 << 10}, {"mb", 1 << 20}, {"k", 1 << 10}, {"m", 1 << 20}} {
		if trimmed, found := strings.CutSuffix(number, unit.suffix); found {
			number, scale = trimmed, unit.scale
			break
		}
	}
	size, err := strconv.ParseInt(number, 10, 64)
	if err != nil || size <= 0 || size > 1<<30/scale {
		return errors.New("use a size from 1 to 1024mb, such as 500kb or 10mb")
	}
	*b = byteLimit(size * scale)
	return nil
}

type scanFlags struct {
	reports       destinations
	configPath    string
	noConfig      bool
	baseline      string
	writeBaseline string
	minConfidence finding.Confidence
	minSeverity   finding.Severity
	workers       int
	maxFileSize   byteLimit
	noIgnore      bool
	reveal        bool
	exitZero      bool
	commitRange   string
	target        string
}

func parseScanFlags(command string, arguments []string) (scanFlags, error) {
	parsed := scanFlags{
		minConfidence: finding.ConfidenceMedium,
		minSeverity:   finding.SeverityLow,
		workers:       runtime.NumCPU(),
		maxFileSize:   10 << 20,
		target:        ".",
	}
	flags := newFlagSet(command)
	flags.Var(&parsed.reports, "report", "")
	flags.StringVar(&parsed.configPath, "config", "", "")
	flags.BoolVar(&parsed.noConfig, "no-config", false, "")
	flags.StringVar(&parsed.baseline, "baseline", "", "")
	flags.Func("min-confidence", "", func(text string) (err error) {
		parsed.minConfidence, err = finding.ParseConfidence(text)
		return err
	})
	flags.Func("min-severity", "", func(text string) (err error) {
		parsed.minSeverity, err = finding.ParseSeverity(text)
		return err
	})
	flags.IntVar(&parsed.workers, "workers", parsed.workers, "")
	flags.Var(&parsed.maxFileSize, "max-file-size", "")
	flags.BoolVar(&parsed.reveal, "reveal", false, "")
	flags.BoolVar(&parsed.exitZero, "exit-zero", false, "")
	if command != "staged" {
		flags.StringVar(&parsed.writeBaseline, "write-baseline", "", "")
	}
	if command == "dir" {
		flags.BoolVar(&parsed.noIgnore, "no-ignore", false, "")
	}
	if command == "git" {
		flags.StringVar(&parsed.commitRange, "range", "", "")
	}
	positional, err := parseInterspersed(flags, arguments)
	if err != nil {
		return parsed, err
	}
	switch len(positional) {
	case 0:
	case 1:
		parsed.target = positional[0]
	default:
		return parsed, fmt.Errorf("%s takes one path, got %d", command, len(positional))
	}
	return parsed, parsed.validate()
}

func (f *scanFlags) validate() error {
	if f.workers < 1 || f.workers > 256 {
		return errors.New("--workers must be from 1 to 256")
	}
	if f.noConfig && f.configPath != "" {
		return errors.New("--config and --no-config cannot be used together")
	}
	if f.baseline != "" && f.writeBaseline != "" {
		return errors.New("--baseline and --write-baseline cannot be used together")
	}
	if len(f.reports) == 0 {
		f.reports = destinations{{format: "text"}}
	}
	toStdout := 0
	for _, report := range f.reports {
		if report.path == "" {
			toStdout++
		}
		if f.reveal && (report.format == "html" || report.format == "sarif") {
			return fmt.Errorf("--reveal does not work with %s, because those reports are made to be shared", report.format)
		}
	}
	if toStdout > 1 {
		return errors.New("only one report can go to standard output: give the others a path, such as --report json=scan.json")
	}
	return nil
}

func newFlagSet(name string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Usage = func() {}
	return flags
}

func parseInterspersed(flags *flag.FlagSet, arguments []string) ([]string, error) {
	var positional []string
	for {
		if err := flags.Parse(arguments); err != nil {
			return nil, err
		}
		rest := flags.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		consumed := len(arguments) - len(rest)
		if consumed > 0 && arguments[consumed-1] == "--" {
			return append(positional, rest...), nil
		}
		positional = append(positional, rest[0])
		arguments = rest[1:]
	}
}
