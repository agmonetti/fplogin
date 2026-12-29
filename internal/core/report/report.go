// Package report formats analyzer reports for terminal display and machine-readable JSON export.
package report

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	analyzerv1 "fplogin/internal/protocol/analyzer/v1"
	"fplogin/internal/termui"
)

// FormatJSON serializes the analyzer report to indented JSON bytes.
func FormatJSON(r analyzerv1.Report) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, fmt.Errorf("validate report: %w", err)
	}
	return json.MarshalIndent(r, "", "  ")
}

// FormatTerminal lists every finding with its evidence. It avoids overstating
// certainty and separates login-session effects from later auth flows.
func FormatTerminal(r analyzerv1.Report, style termui.Style) string {
	var b strings.Builder

	b.WriteString(style.Title("Fingerprint login: full findings and evidence") + "\n")
	b.WriteString(style.Para("", "Scope: Display-manager login session only; independent auth flows (sudo, su, polkit, ssh, screen lockers) are unchanged."))

	if len(r.Findings) == 0 {
		b.WriteString("\n" + style.Para("", "No known PAM-coupled password-derived facilities were observed within the inspected scope."))
		b.WriteString(style.Para("", "Absence of findings does not guarantee identical behavior for every application; review Limitations below."))
	}
	for _, f := range sortedFindings(r.Findings) {
		field := func(name, value string) {
			b.WriteString(style.Para(fmt.Sprintf("  %-12s ", name+":"), value))
		}
		header := fmt.Sprintf("[%s / %s]", strings.ToUpper(f.Impact.Severity), f.Confidence)
		b.WriteString("\n" + style.Highlight(level(f), header) + " " + style.Title(f.Component.Label) + "\n")
		field("Component", f.Component.ID)
		field("Impact", f.FingerprintLoginImpact)
		field("Vs Password", f.PasswordLoginComparison)

		if len(f.Evidence) > 0 {
			b.WriteString("  Evidence:\n")
			seen := make(map[string]struct{}, len(f.Evidence))
			for _, ev := range f.Evidence {
				obs := strings.ReplaceAll(ev.ObservedValue, "\n", " | ")
				line := fmt.Sprintf("[%s] %s (%s): %s", ev.Source, ev.Subject, ev.Kind, obs)
				if ev.Error != "" {
					line += fmt.Sprintf(" (error: %s)", ev.Error)
				}
				if _, duplicate := seen[line]; !duplicate {
					seen[line] = struct{}{}
					b.WriteString(style.Para("    - ", line))
				}
			}
		}
		if f.SuggestedAction != nil {
			field("Action", f.SuggestedAction.Description)
			if f.SuggestedAction.NextStep != "" {
				field("Next Step", f.SuggestedAction.NextStep)
			}
		}
	}

	if len(r.Limitations) > 0 {
		b.WriteString("\n" + style.Title("Limitations / Unscanned Scope:") + "\n")
		for _, lim := range r.Limitations {
			b.WriteString(style.Para("  - ", fmt.Sprintf("[%s] %s", lim.Code, lim.Message)))
		}
	}
	return b.String()
}

// fixedLimitations apply to every report, so the summary states them once in
// its closing lines. Any other limitation is specific to this run and is listed.
var fixedLimitations = map[string]bool{"known_blind_spots": true, "login_scope_only": true}

// FormatSummary answers what changes with fingerprint login: findings that need
// attention get their own row and the rest share one.
func FormatSummary(r analyzerv1.Report, style termui.Style) string {
	var ready, attention []termui.Row
	var unaffected []string
	counts := map[string]int{}
	for _, f := range sortedFindings(r.Findings) {
		counts[f.Impact.Severity]++
		confidence := ""
		if f.Confidence != "confirmed" {
			confidence = " (" + f.Confidence + ")"
		}
		row := termui.Row{Level: level(f), Label: f.Component.Label, Text: f.FingerprintLoginImpact + confidence}
		switch {
		case f.Impact.Severity != "none":
			if f.SuggestedAction != nil {
				row.Notes = []string{termui.Hint(f.SuggestedAction.Description)}
			}
			attention = append(attention, row)
		case f.FindingID == "fprintd_ready":
			ready = append(ready, row)
		default:
			if name := f.Component.Label + confidence; !slices.Contains(unaffected, name) {
				unaffected = append(unaffected, name)
			}
		}
	}
	rows := append(ready, attention...)
	if len(unaffected) > 0 {
		rows = append(rows, termui.Row{Level: termui.OK, Label: "No impact", Text: strings.Join(unaffected, ", ")})
	}

	var b strings.Builder
	b.WriteString(style.Title("Fingerprint login: "+headline(counts)) + "\n")
	if len(rows) > 0 {
		b.WriteString("\n" + style.Rows(rows))
	}

	var limits []string
	for _, lim := range r.Limitations {
		if !fixedLimitations[lim.Code] && !slices.Contains(limits, lim.Message) {
			limits = append(limits, lim.Message)
		}
	}
	if len(limits) > 0 {
		b.WriteString("\nLimits of this check:\n")
		for _, message := range limits {
			b.WriteString(style.Para("  - ", message))
		}
	}
	b.WriteString("\n" + style.Dim(
		style.Para("", "Covers display-manager login only; sudo, su, polkit, ssh and screen lockers are unchanged.")+
			style.Para("", "Wallet contents and custom secret stores are not inspected, so this does not guarantee identical behavior for every application.")))
	b.WriteString("Evidence: fplogin analyze --verbose\n")
	return b.String()
}

func headline(counts map[string]int) string {
	var parts []string
	add := func(n int, one, many string) {
		if n == 1 {
			parts = append(parts, "1 "+one)
		} else if n > 1 {
			parts = append(parts, fmt.Sprintf("%d %s", n, many))
		}
	}
	add(counts["blocked"], "problem", "problems")
	add(counts["degraded"], "difference", "differences")
	add(counts["informational"], "to check", "to check")
	add(counts["none"], "with no impact", "with no impact")
	if len(parts) == 0 {
		return "no findings in the inspected scope"
	}
	return strings.Join(parts, ", ")
}

func level(f analyzerv1.Finding) termui.Level {
	switch f.Impact.Severity {
	case "blocked":
		return termui.Problem
	case "degraded":
		return termui.Differs
	case "informational":
		return termui.Check
	default:
		return termui.OK
	}
}

// sortedFindings puts what may affect login first and keeps the original order
// within each severity.
func sortedFindings(findings []analyzerv1.Finding) []analyzerv1.Finding {
	order := []string{"blocked", "degraded", "informational", "none"}
	sorted := slices.Clone(findings)
	slices.SortStableFunc(sorted, func(a, b analyzerv1.Finding) int {
		return slices.Index(order, a.Impact.Severity) - slices.Index(order, b.Impact.Severity)
	})
	return sorted
}
