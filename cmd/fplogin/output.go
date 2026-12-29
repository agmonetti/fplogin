package main

import (
	"fmt"
	"io"
	"os"

	"fplogin/internal/termui"
)

// Each stream has its own style, so redirecting one does not affect the other.
var (
	outStyle = termui.Detect(os.Stdout)
	errStyle = termui.Detect(os.Stderr)
)

// printError writes a uniform error, followed by optional next steps.
func printError(w io.Writer, style termui.Style, message string, hints ...string) {
	fmt.Fprintf(w, "%s %s\n", style.ErrorPrefix(), message)
	for _, hint := range hints {
		fmt.Fprintf(w, "  %s\n", termui.Hint(hint))
	}
}

func fail(code int, message string, hints ...string) {
	printError(os.Stderr, errStyle, message, hints...)
	os.Exit(code)
}
