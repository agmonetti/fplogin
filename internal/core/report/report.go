// Package report formats analyzer reports for terminal display and machine-readable JSON export.
package report

import (
	"encoding/json"
	"fmt"
	"strings"

	analyzerv1 "fplogin/internal/protocol/analyzer/v1"
)

// FormatJSON serializes the analyzer report to indented JSON bytes.
func FormatJSON(r analyzerv1.Report) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, fmt.Errorf("validate report: %w", err)
	}
	return json.MarshalIndent(r, "", "  ")
}

// FormatTerminal produces a clear, evidence-scoped terminal summary that avoids
// overstating certainty and separates login-session effects from later auth flows.
func FormatTerminal(r analyzerv1.Report) string {
	var b strings.Builder

	b.WriteString("─────────────────────────────────────────────────────────────\n")
	b.WriteString("System Analysis: Password-Derived Facilities\n")
	b.WriteString("─────────────────────────────────────────────────────────────\n")
	b.WriteString("Scope: Display-manager login session only; independent auth flows (sudo, su, polkit, ssh, screen lockers) are unchanged.\n\n")

	if len(r.Findings) == 0 {
		b.WriteString("No known PAM-coupled password-derived facilities were observed within the inspected scope.\n")
		b.WriteString("Absence of findings does not guarantee identical behavior for every application; review Limitations below.\n")
	} else {
		for i, f := range r.Findings {
			if i > 0 {
				b.WriteString("\n")
			}
			b.WriteString(fmt.Sprintf("[%s / %s] %s\n",
				strings.ToUpper(f.Impact.Severity), f.Confidence, f.Component.Label))
			b.WriteString(fmt.Sprintf("  Component:   %s (%s)\n", f.Component.Label, f.Component.ID))
			b.WriteString(fmt.Sprintf("  Impact:      %s\n", f.FingerprintLoginImpact))
			b.WriteString(fmt.Sprintf("  Vs Password: %s\n", f.PasswordLoginComparison))

			if len(f.Evidence) > 0 {
				b.WriteString("  Evidence:\n")
				seen := make(map[string]struct{}, len(f.Evidence))
				for _, ev := range f.Evidence {
					obs := strings.ReplaceAll(ev.ObservedValue, "\n", " | ")
					line := fmt.Sprintf("    - [%s] %s (%s): %s", ev.Source, ev.Subject, ev.Kind, obs)
					if ev.Error != "" {
						line += fmt.Sprintf(" (error: %s)", ev.Error)
					}
					if _, duplicate := seen[line]; !duplicate {
						seen[line] = struct{}{}
						fmt.Fprintln(&b, line)
					}
				}
			}

			writeAction(&b, f.SuggestedAction)
		}
	}

	writeLimitations(&b, r.Limitations)
	b.WriteString("─────────────────────────────────────────────────────────────\n")
	return b.String()
}

// FormatSummary puts findings that may affect login or session setup first.
func FormatSummary(r analyzerv1.Report) string {
	var b strings.Builder
	b.WriteString("Fingerprint login summary — display-manager session only\n")
	if len(r.Findings) == 0 {
		b.WriteString("\nNo findings in the inspected scope; this does not guarantee identical behavior.\n")
	}
	for _, severity := range []string{"blocked", "degraded", "informational", "none"} {
		for _, f := range r.Findings {
			if f.Impact.Severity != severity {
				continue
			}
			if severity == "none" {
				fmt.Fprintf(&b, "\n[NO IMPACT / %s] %s: %s\n", f.Confidence, f.Component.Label, f.FingerprintLoginImpact)
			} else {
				fmt.Fprintf(&b, "\n[%s / %s] %s\n", strings.ToUpper(severity), f.Confidence, f.Component.Label)
				fmt.Fprintf(&b, "  Fingerprint: %s\n  Vs Password: %s\n", f.FingerprintLoginImpact, f.PasswordLoginComparison)
			}
			writeAction(&b, f.SuggestedAction)
		}
	}
	writeLimitations(&b, r.Limitations)
	b.WriteString("\nRun without --summary for full findings and evidence.\n")
	return b.String()
}

func writeAction(b *strings.Builder, action *analyzerv1.SuggestedAction) {
	if action != nil {
		fmt.Fprintf(b, "  Action:      %s\n", action.Description)
		if action.NextStep != "" {
			fmt.Fprintf(b, "  Next Step:   %s\n", action.NextStep)
		}
	}
}

func writeLimitations(b *strings.Builder, limitations []analyzerv1.Limitation) {
	if len(limitations) > 0 {
		b.WriteString("\nLimitations / Unscanned Scope:\n")
		for _, lim := range limitations {
			fmt.Fprintf(b, "  - [%s] %s\n", lim.Code, lim.Message)
		}
	}
}
