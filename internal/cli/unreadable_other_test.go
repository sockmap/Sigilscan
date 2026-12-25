//go:build !windows

package cli_test

import (
	"os"
	"testing"
)

func makeUnreadable(t *testing.T, path string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root can read every file")
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
}
