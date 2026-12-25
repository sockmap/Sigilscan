//go:build !windows

package main

import "os"

func enableColor(output *os.File) bool {
	info, err := output.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
