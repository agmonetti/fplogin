package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_ConfigSettingsOutput(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "fplogin")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build fplogin: %v\n%s", err, out)
	}
	path := filepath.Join(dir, "90-fplogin.conf")
	run := func(action string, flags ...string) string {
		t.Helper()
		args := append([]string{"config", action, "--path", path}, flags...)
		out, err := exec.Command(bin, args...).Output()
		if err != nil {
			t.Fatalf("config %s: %v (%q)", action, err, out)
		}
		if strings.ContainsRune(string(out), '\x1b') {
			t.Fatalf("redirected config output contains escape sequences: %q", out)
		}
		return string(out)
	}
	if got := run("show"); !strings.Contains(got, "not found; showing defaults") || !strings.Contains(got, "30 s") {
		t.Fatalf("missing-file output: %q", got)
	}
	flags := []string{"--overlay", "true", "--retry-key", "F8", "--timeout", "30"}
	if got := run("set", flags...); !strings.Contains(got, "Off → On") || !strings.Contains(got, "F4 → F8") || strings.Contains(got, "Scan timeout") {
		t.Fatalf("expected only changed settings, got %q", got)
	}
	if got := run("show"); strings.Contains(got, "showing defaults") || !strings.Contains(got, "F8 (default: F4)") || strings.Contains(got, "30 s (default") || !strings.Contains(got, "Keep existing theme") {
		t.Fatalf("saved settings output: %q", got)
	}
	if got := run("set", flags...); !strings.Contains(got, "No settings changed.") || strings.Contains(got, "Status overlay") {
		t.Fatalf("unchanged settings output: %q", got)
	}
}

func TestPersistentConfigRoundTripAndSymlinkRejection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "90-fplogin.conf")

	// Default when absent
	cfg, exists, err := loadPersistentConfig(path)
	if err != nil || exists || !cfg.AutoLegacy || cfg.Overlay || cfg.RetryKey != "F4" || cfg.Timeout != 30 || cfg.Theme != "preserve" {
		t.Fatalf("unexpected default config: %+v exists=%v err=%v", cfg, exists, err)
	}

	// Save custom persistent settings
	want := persistentConfig{AutoLegacy: false, Overlay: true, RetryKey: "Ctrl+R", Timeout: 45, Theme: "fplogin"}
	if err := savePersistentConfig(path, want); err != nil {
		t.Fatalf("save failed: %v", err)
	}
	got, exists, err := loadPersistentConfig(path)
	if err != nil || !exists || got != want {
		t.Fatalf("round-trip mismatch: got=%+v want=%+v exists=%v err=%v", got, want, exists, err)
	}

	// Switch back to preserve theme
	want2 := persistentConfig{AutoLegacy: true, Overlay: false, RetryKey: "F4", Timeout: 30, Theme: "preserve"}
	if err := savePersistentConfig(path, want2); err != nil {
		t.Fatalf("save preserve failed: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "[General]\nAutoFingerprintForLegacyThemes=true\n" {
		t.Fatalf("unexpected canonical content: %q", string(raw))
	}

	// Reject symlink target
	sym := filepath.Join(dir, "sym.conf")
	if err := os.Symlink(path, sym); err != nil {
		t.Fatal(err)
	}
	if err := savePersistentConfig(sym, want2); err == nil {
		t.Fatal("expected symlink rejection on save")
	}
	if _, _, err := loadPersistentConfig(sym); err == nil {
		t.Fatal("expected symlink rejection on load")
	}

	// Reject unsafe theme names and retry keys
	for _, bad := range []string{"../etc", "a/b", "bad\n[General]", ""} {
		if validateThemeName(bad) == nil {
			t.Fatalf("expected theme name %q to be rejected", bad)
		}
	}
	for _, bad := range []string{"F4\n[Theme]", "Ctrl R", "", "a/b"} {
		if validateRetryKey(bad) == nil {
			t.Fatalf("expected retry key %q to be rejected", bad)
		}
	}
}
