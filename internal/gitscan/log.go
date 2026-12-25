package gitscan

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

type commit struct {
	order   int
	hash    string
	author  string
	date    string
	message string
}

type change struct {
	mode    string
	oldBlob string
	newBlob string
	path    string
}

const (
	logFormat     = "--format=tformat:%x01%H%x00%an%x00%aI%x00%B%x00"
	submoduleMode = "160000"
	symlinkMode   = "120000"
)

var errMalformedLog = errors.New("unexpected output from git log")

func parseLog(source io.Reader, onCommit func(commit), onChange func(change)) error {
	reader := bufio.NewReaderSize(source, 64<<10)
	order := 0
	for {
		token, err := readToken(reader)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		token = strings.TrimLeft(token, "\n")
		switch {
		case token == "":
		case token[0] == '\x01':
			fields, err := readTokens(reader, 3)
			if err != nil {
				return err
			}
			onCommit(commit{order: order, hash: token[1:], author: fields[0], date: fields[1], message: fields[2]})
			order++
		case token[0] == ':':
			parsed, err := parseChange(token)
			if err != nil {
				return err
			}
			path, err := readTokens(reader, 1)
			if err != nil {
				return err
			}
			parsed.path = path[0]
			onChange(parsed)
		default:
			return errMalformedLog
		}
	}
}

func parseChange(token string) (change, error) {
	fields := strings.Fields(token)
	if len(fields) != 5 {
		return change{}, errMalformedLog
	}
	return change{mode: fields[1], oldBlob: fields[2], newBlob: fields[3]}, nil
}

func (c change) hasContent() bool {
	return c.mode != submoduleMode && c.mode != symlinkMode && !isZero(c.newBlob)
}

func isZero(hash string) bool {
	return strings.Trim(hash, "0") == ""
}

func readToken(reader *bufio.Reader) (string, error) {
	token, err := reader.ReadString(0)
	if err != nil {
		if errors.Is(err, io.EOF) && strings.Trim(token, "\n") != "" {
			return "", fmt.Errorf("%w: it ended early", errMalformedLog)
		}
		return "", err
	}
	return token[:len(token)-1], nil
}

func readTokens(reader *bufio.Reader, count int) ([]string, error) {
	tokens := make([]string, count)
	for i := range tokens {
		token, err := readToken(reader)
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: it ended early", errMalformedLog)
		}
		if err != nil {
			return nil, err
		}
		tokens[i] = token
	}
	return tokens, nil
}
