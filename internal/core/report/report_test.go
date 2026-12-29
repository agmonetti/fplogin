package report

import (
	"strings"
	"testing"
	"time"

	"fplogin/internal/protocol"
	analyzerv1 "fplogin/internal/protocol/analyzer/v1"
	"fplogin/internal/termui"
)

func sampleReport() analyzerv1.Report {
	now := time.Now().UTC().Format(time.RFC3339)
	targetAdapter := "org.fplogin.adapter.sddm"
	targetInstance := "sddm-inst"

	return analyzerv1.Report{
		SchemaVersion:   analyzerv1.SchemaVersion,
		AnalyzerVersion: "0.2.0",
		GeneratedAt:     now,
		PlatformProvider: analyzerv1.ProviderIdentity{
			ID:               "org.fplogin.platform.arch",
			Version:          "1.0.0",
			DescriptorSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		Target: analyzerv1.Target{
			AdapterID:  &targetAdapter,
			InstanceID: &targetInstance,
		},
		Findings: []analyzerv1.Finding{
			{
				FindingID: "kwallet5_pam_autounlock",
				Component: analyzerv1.Component{
					ID:    "kwallet5",
					Label: "KWallet Secret Storage",
				},
				Evidence: []protocol.Evidence{
					{
						Source:        "core",
						Kind:          "path",
						Subject:       "/etc/pam.d/sddm",
						ObservedValue: "session optional pam_kwallet5.so",
						Timestamp:     now,
					},
				},
				FingerprintLoginImpact:  "KWallet remains locked",
				PasswordLoginComparison: "KWallet auto-unlocks on password",
				Impact: analyzerv1.Impact{
					Severity:    "degraded",
					Description: "Unlock does not occur",
				},
				Confidence: "confirmed",
				SuggestedAction: &analyzerv1.SuggestedAction{
					ActionID:    "suggest_kwallet_prompt",
					Description: "Unlock manually",
				},
			},
		},
		Limitations: []analyzerv1.Limitation{
			{
				Code:     "known_blind_spots",
				Message:  "Does not inspect wallet contents or process memory.",
				Evidence: []protocol.Evidence{},
			},
			{
				Code:     "unscanned_user_sessions",
				Message:  "User home not scanned",
				Evidence: []protocol.Evidence{},
			},
		},
	}
}

func TestFormatJSON(t *testing.T) {
	r := sampleReport()
	data, err := FormatJSON(r)
	if err != nil {
		t.Fatalf("FormatJSON failed: %v", err)
	}

	decoded, err := analyzerv1.DecodeReport(data)
	if err != nil {
		t.Fatalf("DecodeReport on formatted JSON failed: %v", err)
	}
	if len(decoded.Findings) != 1 {
		t.Errorf("expected 1 finding, got %d", len(decoded.Findings))
	}
}

func TestFormatTerminal(t *testing.T) {
	r := sampleReport()
	out := FormatTerminal(r, termui.Style{})

	if !strings.Contains(out, "[DEGRADED / confirmed] KWallet Secret Storage") {
		t.Errorf("expected header with DEGRADED / confirmed, got:\n%s", out)
	}
	if !strings.Contains(out, "KWallet remains locked") {
		t.Errorf("expected impact description in output, got:\n%s", out)
	}
	if !strings.Contains(out, "Limitations / Unscanned Scope") {
		t.Errorf("expected limitations section, got:\n%s", out)
	}
	if !strings.Contains(out, "sudo, su, polkit, ssh, screen lockers") {
		t.Errorf("expected login vs independent auth scope distinction, got:\n%s", out)
	}
}

func TestFormatTerminal_DeduplicatesDisplayOnly(t *testing.T) {
	r := sampleReport()
	first := r.Findings[0].Evidence[0]
	repeated, failed := first, first
	repeated.Timestamp = "2026-11-25T12:00:00Z"
	failed.Error = "permission denied"
	r.Findings[0].Evidence = append(r.Findings[0].Evidence, repeated, failed)

	out := FormatTerminal(r, termui.Style{})
	if strings.Count(out, "session optional pam_kwallet5.so\n") != 1 || !strings.Contains(out, "(error: permission denied)") {
		t.Fatalf("expected one identical visible line and separate error: %q", out)
	}
	data, err := FormatJSON(r)
	if err != nil || strings.Count(string(data), "session optional pam_kwallet5.so") != 3 {
		t.Fatalf("structured evidence changed: %v (%q)", err, data)
	}
}

func TestFormatSummary(t *testing.T) {
	r := sampleReport()
	impact := r.Findings[0]
	info := analyzerv1.Finding{
		Component:              analyzerv1.Component{Label: "Encrypted home"},
		Impact:                 analyzerv1.Impact{Severity: "informational"},
		Confidence:             "unknown",
		FingerprintLoginImpact: "Could not confirm the login-time unlock method",
	}
	ready := analyzerv1.Finding{
		FindingID:              "fprintd_ready",
		Component:              analyzerv1.Component{Label: "Fingerprint reader"},
		Impact:                 analyzerv1.Impact{Severity: "none"},
		Confidence:             "confirmed",
		FingerprintLoginImpact: "Reader and enrolled prints detected",
	}
	blocked := analyzerv1.Finding{
		Component:              analyzerv1.Component{Label: "Required volume"},
		Impact:                 analyzerv1.Impact{Severity: "blocked"},
		Confidence:             "likely",
		FingerprintLoginImpact: "Requires login password",
	}
	unaffected := func(label, confidence string) analyzerv1.Finding {
		return analyzerv1.Finding{
			Component:              analyzerv1.Component{Label: label},
			Impact:                 analyzerv1.Impact{Severity: "none"},
			Confidence:             confidence,
			FingerprintLoginImpact: "No change",
			SuggestedAction:        &analyzerv1.SuggestedAction{Description: "No action needed"},
		}
	}
	r.Findings = []analyzerv1.Finding{unaffected("GNOME Keyring", "confirmed"), impact, info, unaffected("Encrypted home", "likely"), ready, blocked}
	r.Limitations = append(r.Limitations, analyzerv1.Limitation{Code: "storage_read_error", Message: "Permission denied reading /etc/crypttab"})

	out := FormatSummary(r, termui.Style{})
	previous := -1
	for _, want := range []string{
		"Fingerprint login: 1 problem, 1 difference, 1 to check, 3 with no impact",
		"[ok]      Fingerprint reader", "Reader and enrolled prints detected",
		"[problem] Required volume", "Requires login password (likely)",
		"[differs] KWallet", "KWallet remains locked", "→ Unlock manually",
		"[check]   Encrypted home", "(unknown)",
		"[ok]      No impact", "GNOME Keyring, Encrypted home (likely)",
		"User home not scanned", "Permission denied reading /etc/crypttab",
		"display-manager login only", "does not guarantee identical behavior", "fplogin analyze --verbose",
	} {
		at := strings.Index(out, want)
		if at <= previous {
			t.Fatalf("missing or out-of-order %q in summary:\n%s", want, out)
		}
		previous = at
	}
	for _, hidden := range []string{"pam_kwallet5.so", "No action needed", "\x1b"} {
		if strings.Contains(out, hidden) {
			t.Fatalf("summary should not contain %q:\n%s", hidden, out)
		}
	}

	r.Findings = nil
	if out := FormatSummary(r, termui.Style{}); !strings.Contains(out, "does not guarantee identical behavior") || !strings.Contains(out, "Permission denied reading /etc/crypttab") {
		t.Fatalf("empty summary must still disclose uncertainty and limitations: %q", out)
	}
}

// The summary may state the two fixed limitations in its own words, but any
// limitation specific to a run must reach the user.
func TestFormatSummary_ListsEveryRunSpecificLimitation(t *testing.T) {
	r := sampleReport()
	r.Limitations = nil
	for _, code := range []string{"known_blind_spots", "login_scope_only", "pam_read_error", "platform_provider_unavailable", "a_future_code"} {
		r.Limitations = append(r.Limitations, analyzerv1.Limitation{Code: code, Message: "message for " + code})
	}
	out := FormatSummary(r, termui.Style{})
	for _, lim := range r.Limitations {
		if shown := strings.Contains(out, lim.Message); shown == fixedLimitations[lim.Code] {
			t.Errorf("limitation %q shown=%t:\n%s", lim.Code, shown, out)
		}
	}
}

func TestFormatTerminal_CleanSystemNoFalseSafetyOverclaim(t *testing.T) {
	r := sampleReport()
	r.Findings = []analyzerv1.Finding{}

	out := FormatTerminal(r, termui.Style{})
	lower := strings.ToLower(out + FormatSummary(r, termui.Style{}))

	banned := []string{
		"fingerprint login is safe",
		"without expected secret unlock issues",
		"guaranteed safe",
	}
	for _, phrase := range banned {
		if strings.Contains(lower, phrase) {
			t.Errorf("clean terminal output must not contain overclaim phrase %q:\n%s", phrase, out)
		}
	}

	required := []string{
		"No known PAM-coupled password-derived facilities were observed within the inspected scope",
		"Absence of findings does not guarantee identical behavior",
		"sudo, su, polkit, ssh, screen lockers",
		"Limitations / Unscanned Scope",
	}
	for _, phrase := range required {
		if !strings.Contains(out, phrase) {
			t.Errorf("clean terminal output missing required phrase %q:\n%s", phrase, out)
		}
	}

	data, err := FormatJSON(r)
	if err != nil {
		t.Fatalf("FormatJSON clean report failed: %v", err)
	}
	if _, err := analyzerv1.DecodeReport(data); err != nil {
		t.Fatalf("DecodeReport clean report failed: %v", err)
	}
}
