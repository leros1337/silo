//go:build !darwin

// Command silo-notify is the macOS notification helper inside Silo Agent.app;
// other platforms post notifications from silo-agent itself.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "silo-notify: macOS only")
	os.Exit(2)
}
