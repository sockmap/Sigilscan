package main

import (
	"os"
	"syscall"
)

const virtualTerminalProcessing = 0x0004

func enableColor(output *os.File) bool {
	handle := syscall.Handle(output.Fd())
	var mode uint32
	if syscall.GetConsoleMode(handle, &mode) != nil {
		return false
	}
	setConsoleMode := syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")
	succeeded, _, _ := setConsoleMode.Call(uintptr(handle), uintptr(mode|virtualTerminalProcessing))
	return succeeded != 0
}
