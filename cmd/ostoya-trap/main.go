// Command ostoya-trap runs the ostoya decoy services as a separate process.
//
// At the current stage only the help and version commands exist.
package main

import (
	"io"
	"os"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `ostoya-trap: decoy services for ostoya (C0 skeleton, no decoys yet).

Usage:
  ostoya-trap help       Show this help.
  ostoya-trap version    Print the version.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command line and returns the process exit code:
// 0 on success, 1 if output cannot be written, 2 on a usage error.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 {
		switch args[0] {
		case "help", "-h", "--help":
			return write(stdout, usage, 0)
		case "version", "--version":
			return write(stdout, "ostoya-trap "+version+"\n", 0)
		}
	}
	return write(stderr, usage, 2)
}

// write sends s to w and returns code, or 1 if the write fails.
func write(w io.Writer, s string, code int) int {
	if _, err := io.WriteString(w, s); err != nil {
		return 1
	}
	return code
}
