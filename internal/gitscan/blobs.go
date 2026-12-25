package gitscan

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

type blob struct {
	hash    string
	size    int64
	content []byte
	problem error
}

var errMissingObject = errors.New("object is not in this clone, and Sigilscan does not fetch it")

func (r Repository) readBlobs(ctx context.Context, hashes []string, maxSize int64, visit func(blob) error) error {
	if len(hashes) == 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	command := r.command(ctx, "cat-file", "--batch", "--buffer")
	var stderr bytes.Buffer
	command.Stderr = &stderr
	command.Stdin = strings.NewReader(strings.Join(hashes, "\n") + "\n")
	stdout, err := command.StdoutPipe()
	if err != nil {
		return err
	}
	if err := command.Start(); err != nil {
		return err
	}
	readErr := parseBatch(bufio.NewReaderSize(stdout, 256<<10), len(hashes), maxSize, visit)
	if readErr != nil {
		cancel()
	}
	waitErr := command.Wait()
	if readErr != nil {
		return readErr
	}
	if waitErr != nil {
		return describeFailure("cat-file", waitErr, stderr.String())
	}
	return nil
}

func parseBatch(reader *bufio.Reader, count int, maxSize int64, visit func(blob) error) error {
	for range count {
		header, err := reader.ReadString('\n')
		if err != nil {
			return fmt.Errorf("git cat-file ended early: %w", err)
		}
		fields := strings.Fields(header)
		if len(fields) == 2 && fields[1] == "missing" {
			if err := visit(blob{hash: fields[0], problem: errMissingObject}); err != nil {
				return err
			}
			continue
		}
		if len(fields) != 3 {
			return errors.New("unexpected output from git cat-file")
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size < 0 {
			return errors.New("unexpected size from git cat-file")
		}
		item := blob{hash: fields[0], size: size}
		if size > maxSize {
			_, err = io.CopyN(io.Discard, reader, size)
		} else {
			item.content = make([]byte, size)
			_, err = io.ReadFull(reader, item.content)
		}
		if err != nil {
			return fmt.Errorf("git cat-file ended early: %w", err)
		}
		if _, err := reader.ReadByte(); err != nil {
			return fmt.Errorf("git cat-file ended early: %w", err)
		}
		if err := visit(item); err != nil {
			return err
		}
	}
	return nil
}
