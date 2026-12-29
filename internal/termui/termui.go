// Package termui is the single place that decides how CLI output looks: marks,
// colors, alignment, and wrapping. Text always carries the same meaning as color.
package termui

import (
	"os"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

// Level is the severity shown next to a row.
type Level int

const (
	None    Level = iota // no mark, for plain facts
	OK                   // nothing to do
	Check                // worth verifying
	Differs              // works, but not like before
	Problem              // needs fixing
)

const (
	bold   = "1"
	dim    = "2"
	red    = "31"
	green  = "32"
	yellow = "33"

	maxWidth     = 100
	defaultWidth = 80
	minTextWidth = 24
)

// marks holds the terminal symbol, the plain-text tag, and the color per level.
var marks = map[Level]struct{ symbol, tag, color string }{
	None:    {"", "", ""},
	OK:      {"✓", "[ok]", green},
	Check:   {"!", "[check]", yellow},
	Differs: {"!", "[differs]", yellow},
	Problem: {"✗", "[problem]", red},
}

// Style describes what one output stream can display. The zero value is plain
// text without colors, symbols, or wrapping, which is what pipes and files get.
type Style struct {
	Color   bool
	Symbols bool
	Width   int // 0 disables wrapping
}

// Detect inspects a stream and the environment to choose its style.
func Detect(f *os.File) Style {
	return detect(IsTerminal(f), columns(f), os.Getenv)
}

func detect(terminal bool, cols int, getenv func(string) string) Style {
	term := getenv("TERM")
	if !terminal {
		return Style{}
	}
	if cols <= 0 {
		cols = defaultWidth
	}
	s := Style{Width: min(cols, maxWidth)}
	if term == "" || term == "dumb" {
		return s
	}
	s.Color = getenv("NO_COLOR") == ""
	// The Linux console font may lack check marks, and it is where recovery happens.
	s.Symbols = term != "linux" && utf8Locale(getenv)
	return s
}

func utf8Locale(getenv func(string) string) bool {
	for _, name := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if value := strings.ToLower(getenv(name)); value != "" {
			return strings.Contains(value, "utf-8") || strings.Contains(value, "utf8")
		}
	}
	return false
}

// IsTerminal reports whether f is connected to a terminal.
func IsTerminal(f *os.File) bool {
	var termios syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&termios)))
	return errno == 0
}

func columns(f *os.File) int {
	var size struct{ rows, cols, xpixel, ypixel uint16 }
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&size)))
	if errno != 0 {
		return 0
	}
	return int(size.cols)
}

func (s Style) paint(code, text string) string {
	if !s.Color || code == "" || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

// Title formats the first line of a command or section.
func (s Style) Title(text string) string { return s.paint(bold, text) }

// Mark returns the symbol or tag for a level.
func (s Style) Mark(level Level) string {
	m := marks[level]
	return s.paint(m.color, s.rawMark(level))
}

func (s Style) rawMark(level Level) string {
	if s.Symbols {
		return marks[level].symbol
	}
	return marks[level].tag
}

// Highlight colors text by level without adding a mark.
func (s Style) Highlight(level Level, text string) string {
	return s.paint(marks[level].color, text)
}

// ErrorPrefix returns the label that starts every error message.
func (s Style) ErrorPrefix() string { return s.paint(red, "Error:") }

// Row is one aligned line; Notes continue under Text.
type Row struct {
	Level Level
	Label string
	Text  string
	Notes []string
}

// Rows aligns marks and labels, and wraps long text under its own column.
func (s Style) Rows(rows []Row) string {
	markWidth, labelWidth := 0, 0
	for _, r := range rows {
		markWidth = max(markWidth, utf8.RuneCountInString(s.rawMark(r.Level)))
		labelWidth = max(labelWidth, utf8.RuneCountInString(r.Label))
	}
	if markWidth > 0 {
		markWidth++
	}
	indent := 2 + markWidth + labelWidth + 3
	stacked := s.Width > 0 && s.Width-indent < minTextWidth
	if stacked {
		indent = 2 + markWidth
	}

	var b strings.Builder
	for _, r := range rows {
		mark := s.rawMark(r.Level)
		b.WriteString("  " + s.Mark(r.Level) + strings.Repeat(" ", markWidth-utf8.RuneCountInString(mark)) + r.Label)
		lines := s.wrap(r.Text, indent)
		if stacked {
			b.WriteString("\n")
		} else {
			b.WriteString(strings.Repeat(" ", labelWidth-utf8.RuneCountInString(r.Label)+3) + lines[0] + "\n")
			lines = lines[1:]
		}
		for _, note := range r.Notes {
			lines = append(lines, s.wrap(note, indent)...)
		}
		for _, line := range lines {
			b.WriteString(strings.Repeat(" ", indent) + line + "\n")
		}
	}
	return b.String()
}

// Para writes prefix and text as one paragraph, aligning wrapped lines with the
// start of the text.
func (s Style) Para(prefix, text string) string {
	indent := utf8.RuneCountInString(prefix)
	return prefix + strings.Join(s.wrap(text, indent), "\n"+strings.Repeat(" ", indent)) + "\n"
}

// Dim formats secondary text such as footers.
func (s Style) Dim(text string) string {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	for i, line := range lines {
		lines[i] = s.paint(dim, line)
	}
	return strings.Join(lines, "\n") + "\n"
}

// Hint formats a suggested next step.
func Hint(text string) string { return "→ " + text }

func (s Style) wrap(text string, indent int) []string {
	limit := s.Width - indent
	if s.Width <= 0 || utf8.RuneCountInString(text) <= limit {
		return []string{text}
	}
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" && utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > limit {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	return append(lines, line)
}
