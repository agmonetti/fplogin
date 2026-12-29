package termui

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDetect(t *testing.T) {
	const utf8Lang = "es_AR.UTF-8"
	for _, tc := range []struct {
		name     string
		terminal bool
		cols     int
		env      map[string]string
		want     Style
	}{
		{"pipe", false, 0, map[string]string{"TERM": "xterm-256color", "LANG": utf8Lang}, Style{}},
		{"terminal", true, 90, map[string]string{"TERM": "xterm-256color", "LANG": utf8Lang}, Style{Color: true, Symbols: true, Width: 90}},
		{"wide terminal is capped", true, 240, map[string]string{"TERM": "foot", "LANG": utf8Lang}, Style{Color: true, Symbols: true, Width: 100}},
		{"unknown width", true, 0, map[string]string{"TERM": "foot", "LANG": utf8Lang}, Style{Color: true, Symbols: true, Width: 80}},
		{"NO_COLOR", true, 80, map[string]string{"TERM": "foot", "LANG": utf8Lang, "NO_COLOR": "1"}, Style{Symbols: true, Width: 80}},
		{"recovery console", true, 80, map[string]string{"TERM": "linux", "LANG": utf8Lang}, Style{Color: true, Width: 80}},
		{"dumb", true, 80, map[string]string{"TERM": "dumb", "LANG": utf8Lang}, Style{Width: 80}},
		{"LC_ALL overrides LANG", true, 80, map[string]string{"TERM": "foot", "LANG": utf8Lang, "LC_ALL": "C"}, Style{Color: true, Width: 80}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := detect(tc.terminal, tc.cols, func(k string) string { return tc.env[k] }); got != tc.want {
				t.Fatalf("detect = %+v, want %+v", got, tc.want)
			}
		})
	}
}

var sampleRows = []Row{
	{Level: OK, Label: "Reader", Text: "Ready"},
	{Level: Problem, Label: "Enrolled prints", Text: "No fingerprints are enrolled for the inspected user, so login uses the password", Notes: []string{Hint("Run 'fprintd-enroll'")}},
	{Label: "Installed", Text: "2026-11-25"},
}

func TestRowsPlainKeepsEachEntryOnOneLine(t *testing.T) {
	want := "  [ok]      Reader            Ready\n" +
		"  [problem] Enrolled prints   No fingerprints are enrolled for the inspected user, so login uses the password\n" +
		"                              → Run 'fprintd-enroll'\n" +
		"            Installed         2026-11-25\n"
	if got := (Style{}).Rows(sampleRows); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestRowsWrapWithinWidth(t *testing.T) {
	for _, width := range []int{30, 40, 60, 100} {
		out := Style{Symbols: true, Width: width}.Rows(sampleRows)
		for _, line := range strings.Split(out, "\n") {
			if n := utf8.RuneCountInString(line); n > width {
				t.Errorf("width %d: line has %d columns: %q", width, n, line)
			}
		}
		if joined := strings.Join(strings.Fields(out), " "); !strings.Contains(joined, "so login uses the password → Run 'fprintd-enroll'") {
			t.Errorf("width %d lost text:\n%s", width, out)
		}
	}
}

func TestColorIsOptionalAndNeverTheOnlySignal(t *testing.T) {
	colored := Style{Color: true, Symbols: true}.Rows(sampleRows)
	if !strings.Contains(colored, "\x1b[31m✗\x1b[0m") {
		t.Fatalf("expected a red problem mark: %q", colored)
	}
	plain := Style{Symbols: true}
	out := plain.Rows(sampleRows) + plain.Title("t") + plain.ErrorPrefix() + plain.Dim("a\nb\n") + plain.Highlight(Problem, "x")
	if strings.ContainsRune(out, '\x1b') || !strings.Contains(out, "✗") {
		t.Fatalf("unexpected uncolored output: %q", out)
	}
}

func TestParaAlignsWrappedLinesWithText(t *testing.T) {
	got := Style{Width: 24}.Para("  - ", "one two three four five six")
	if want := "  - one two three four\n    five six\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
