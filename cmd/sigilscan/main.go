package main

import (
	"context"
	"os"
	"os/signal"
	"time"

	"github.com/sockmap/Sigilscan/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(cli.Run(ctx, os.Args[1:], cli.Environment{
		Stdout:     os.Stdout,
		Stderr:     os.Stderr,
		Color:      os.Getenv("NO_COLOR") == "" && enableColor(os.Stdout),
		Executable: os.Executable,
		Now:        time.Now,
	}))
}
