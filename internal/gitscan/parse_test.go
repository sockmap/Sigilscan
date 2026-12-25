package gitscan

import (
	"bufio"
	"strings"
	"testing"
)

const sampleLog = "\x01abc\x00Ann\x002026-01-01T00:00:00Z\x00subject\n\x00\x00\n" +
	":000000 100644 0000 1111 A\x00a b.txt\x00:000000 160000 0000 2222 A\x00module\x00\x01def\x00Bob\x002026-01-02T00:00:00Z\x00\x00\x00"

func TestParseLog(t *testing.T) {
	var commits []commit
	var changes []change
	err := parseLog(strings.NewReader(sampleLog), func(c commit) { commits = append(commits, c) }, func(c change) { changes = append(changes, c) })
	if err != nil {
		t.Fatal(err)
	}
	if len(commits) != 2 || commits[1].order != 1 || commits[0].author != "Ann" || commits[0].message != "subject\n" {
		t.Fatalf("got %+v", commits)
	}
	if len(changes) != 2 || changes[0].path != "a b.txt" || !changes[0].hasContent() || changes[1].hasContent() {
		t.Fatalf("got %+v", changes)
	}
}

func TestParseLogRejectsDamage(t *testing.T) {
	for _, text := range []string{"junk\x00", "\x01abc\x00Ann\x00", ":1 2 3\x00a\x00", ":1 2 3 4 A\x00", "\x01abc"} {
		if err := parseLog(strings.NewReader(text), func(commit) {}, func(change) {}); err == nil {
			t.Errorf("accepted %q", text)
		}
	}
}

func TestParseBatchHandlesMissingAndLargeObjects(t *testing.T) {
	var items []blob
	text := "aa missing\nbb blob 3\nxyz\ncc blob 9\n123456789\ndd blob 0\n\n"
	err := parseBatch(bufio.NewReader(strings.NewReader(text)), 4, 5, func(item blob) error {
		items = append(items, item)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if items[0].problem == nil || string(items[1].content) != "xyz" || items[2].content != nil || items[2].size != 9 || items[3].content == nil {
		t.Fatalf("got %+v", items)
	}
	for _, bad := range []string{"", "aa blob x\n", "aa blob 5\nab", "aa blob -1\n", "a b c d\n"} {
		if err := parseBatch(bufio.NewReader(strings.NewReader(bad)), 1, 100, func(blob) error { return nil }); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func FuzzParseLog(f *testing.F) {
	f.Add(sampleLog)
	f.Add("\x01\x00\x00\x00\x00")
	f.Add(":::::\x00")
	f.Fuzz(func(t *testing.T, text string) {
		_ = parseLog(strings.NewReader(text), func(commit) {}, func(c change) { c.hasContent() })
	})
}
