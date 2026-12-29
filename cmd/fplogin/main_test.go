package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fplogin/internal/core/install"
	"fplogin/internal/core/manifest"
	adapterv1 "fplogin/internal/protocol/adapter/v1"
	analyzerv1 "fplogin/internal/protocol/analyzer/v1"
	platformv1 "fplogin/internal/protocol/platform/v1"
)

func TestCLISafeguardsAndHelp(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("non-root CLI safeguard tests require an unprivileged user")
	}
	bin := filepath.Join(t.TempDir(), "fplogin")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build fplogin: %v\n%s", err, out)
	}

	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"install"}, 1, "To preview without making changes: fplogin install --dry-run"},
		{[]string{"install", "--artifacts-dir", "/nonexistent"}, 1, "Error: install requires root privileges"},
		{[]string{"install", "--yes", "--adapter-dir", "/nonexistent"}, 2, "flag provided but not defined"},
		{[]string{"uninstall"}, 1, "Error: uninstall requires root privileges"},
		{[]string{"uninstall", "--yes"}, 1, "Error: uninstall requires root privileges"},
		{[]string{"uninstall", "--force", "--manifest", "/nonexistent"}, 2, "flag provided but not defined"},
		{[]string{"recover"}, 1, "Error: recover requires root privileges"},
		{[]string{"update"}, 1, "To check without installing: fplogin update --check"},
		{[]string{"update", "--help"}, 0, "Example: fplogin update --check --verbose"},
		{[]string{"config", "set", "--overlay", "true"}, 1, "To inspect without changing settings: fplogin config show"},
		{[]string{"install", "--dry-run", "--yes"}, 2, "flag provided but not defined"},
		{[]string{"install", "--dry-run", "--adapter-dir=/nonexistent"}, 2, "flag provided but not defined"},
		{[]string{"help"}, 0, "Maintain (requires sudo)"},
		{[]string{"--help"}, 0, "Inspect (read-only)"},
		{[]string{"components", "--help"}, 0, "Run without sudo"},
		{[]string{"config", "--help"}, 0, "fplogin config set --help"},
		{[]string{"config", "show", "--help"}, 0, "show defaults if the file is missing"},
		{[]string{"config", "set", "--help"}, 0, "Example: sudo fplogin config set --overlay true --retry-key F8"},
		{[]string{"install", "--help"}, 0, "--artifacts-dir"},
		{[]string{"install", "--dry-run", "--help"}, 0, "run without sudo"},
		{[]string{"uninstall", "--help"}, 0, "-modified-files"},
		{[]string{"recover", "--help"}, 0, "Reconciles any interrupted"},
		{[]string{"status", "--help"}, 0, "The system manifest normally requires root: sudo fplogin status"},
		{[]string{"analyze", "--help"}, 0, "fplogin analyze [--verbose | --json]"},
		{[]string{"analyze", "--summary", "--json"}, 2, "choose only one of --summary, --verbose or --json"},
		{[]string{"analyze", "--verbose", "--json"}, 2, "choose only one of --summary, --verbose or --json"},
		{[]string{"install", "--dry-run", "--verbose", "--help"}, 0, "full package, service and target inventory"},
		{[]string{"nonsense"}, 1, "See the available commands with: fplogin help"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, tc.args...)
			cmd.Dir = t.TempDir()
			out, err := cmd.CombinedOutput()
			if err != nil && cmd.ProcessState == nil {
				t.Fatal(err)
			}
			code := cmd.ProcessState.ExitCode()
			if code != tc.code || !strings.Contains(string(out), tc.want) {
				t.Fatalf("exit %d, output %q; want exit %d and %q", code, out, tc.code, tc.want)
			}
			if entries, err := os.ReadDir(cmd.Dir); err != nil || len(entries) != 0 {
				t.Fatalf("unexpected files in working directory: %v (%v)", entries, err)
			}
		})
	}
}

func TestCLI_Status(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "fplogin")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build fplogin: %v\n%s", err, out)
	}
	m, err := manifest.Load("../../contracts/manifest/v1/examples/install-manifest.valid.json")
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("[General]\nFingerprintStatusOverlay=false\n")
	configPath := filepath.Join(dir, "90-fplogin.conf")
	m.InstalledFiles[0].Path = configPath
	m.InstalledFiles[0].SHA256 = sha256Hex(data)
	m.InstalledFiles[0].Size = int64(len(data))
	path := filepath.Join(dir, "manifest.json")
	checkError := func(want string) {
		t.Helper()
		cmd := exec.Command(bin, "status", "--manifest", path)
		out, err := cmd.CombinedOutput()
		if err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 ||
			!strings.Contains(string(out), want) || strings.Contains(string(out), "sudo fplogin") {
			t.Fatalf("expected status to exit 1 with %q and no sudo hint for a custom path: %v (%q)", want, err, out)
		}
	}
	checkError("No installation manifest found")
	if err := manifest.Publish(path, m); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	check := func(want string, unwanted ...string) {
		t.Helper()
		cmd := exec.Command(bin, "status", "--manifest", path)
		cmd.Env = append(os.Environ(), "TERM=xterm-256color", "LANG=en_US.UTF-8")
		out, err := cmd.Output()
		text := string(out)
		integrity, installed := strings.Index(text, "Integrity   "+want), strings.Index(text, "with fplogin "+m.FPLoginVersion)
		if want[0] == ' ' { // a note under the integrity row
			integrity = strings.Index(text, want)
		}
		if err != nil || !strings.HasPrefix(text, "fplogin "+version+", installed for ") || integrity < 0 || installed < integrity || strings.ContainsRune(text, '\x1b') {
			t.Fatalf("status should report %q above the installed version: %v (%q)", want, err, text)
		}
		for _, no := range unwanted {
			if strings.Contains(text, no) {
				t.Fatalf("status should not contain %q: %q", no, text)
			}
		}
	}
	details, err := func() ([]byte, error) {
		if err := os.WriteFile(configPath, data, 0o644); err != nil {
			return nil, err
		}
		return exec.Command(bin, "status", "--verbose", "--manifest", path).Output()
	}()
	if err != nil || !strings.Contains(string(details), "CLI version:          "+version) || !strings.Contains(string(details), "Install verification: "+m.Verification.ReportID) {
		t.Fatalf("status --verbose should keep every recorded field: %v (%q)", err, details)
	}
	check("Intact (all file checksums match)", "resets settings", "CLI version")
	if out, err := exec.Command(bin, "config", "set", "--path", configPath, "--overlay", "true").CombinedOutput(); err != nil {
		t.Fatalf("config set: %v (%q)", err, out)
	}
	check("Only your settings changed since install", "Mismatches", "Modified since")
	check(" Customized settings: " + configPath)
	check(" Note: 'sudo fplogin install' resets settings to their defaults")

	// Anything 'config set' would not write is still reported as a mismatch.
	customized, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"# note\n", "HaltCommand=/bin/true\n"} {
		if err := os.WriteFile(configPath, append(customized, extra...), 0o644); err != nil {
			t.Fatal(err)
		}
		check("Mismatches detected (1 modified or missing)", "Only your settings")
		check(" Modified since installation: " + configPath)
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(configPath, 0); err != nil {
			t.Fatal(err)
		}
		check("Not verified:")
	}
	if err := os.Remove(configPath); err != nil {
		t.Fatal(err)
	}
	check("Mismatches detected (1 modified or missing)")
	check(" Missing: " + configPath)

	m.InstalledFiles = m.InstalledFiles[:0]
	if err := manifest.Publish(path, m); err != nil {
		t.Fatal(err)
	}
	check("No files recorded in the installation manifest")
	if os.Geteuid() != 0 {
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		checkError("Permission denied reading installation manifest")
	}
}

func TestCLI_AnalyzeOfflineFixtureUsesPasswdAndNonZeroMetadata(t *testing.T) {
	tmpRoot := t.TempDir()
	pamDir := filepath.Join(tmpRoot, "etc", "pam.d")
	_ = os.MkdirAll(pamDir, 0o755)
	_ = os.WriteFile(filepath.Join(pamDir, "sddm"), []byte(
		"auth optional pam_gnome_keyring.so\nsession optional pam_gnome_keyring.so auto_start\n",
	), 0o644)

	// Non-standard home path in <root>/etc/passwd to prove passwd resolution is used (not /home/<user>).
	customHome := filepath.Join(tmpRoot, "srv", "users", "alice")
	krDir := filepath.Join(customHome, ".local", "share", "keyrings")
	_ = os.MkdirAll(krDir, 0o755)
	_ = os.WriteFile(filepath.Join(krDir, "login.keyring"), []byte("DO_NOT_LEAK_SECRET"), 0o600)
	_ = os.WriteFile(filepath.Join(tmpRoot, "etc", "passwd"), []byte(
		"alice:x:1000:1000:Alice:/srv/users/alice:/bin/bash\n",
	), 0o644)

	bin := filepath.Join(t.TempDir(), "fplogin")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build fplogin: %v\n%s", err, out)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	args := []string{"analyze", "--root", tmpRoot, "--service", "sddm", "--user", "alice"}
	out, err := exec.CommandContext(ctx, bin, append(args, "--json")...).CombinedOutput()
	if err != nil {
		t.Fatalf("fplogin analyze failed: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "DO_NOT_LEAK_SECRET") {
		t.Fatalf("secret content leaked in output")
	}

	rep, err := analyzerv1.DecodeReport(out)
	if err != nil {
		t.Fatalf("DecodeReport failed: %v\n%s", err, out)
	}
	if rep.PlatformProvider.ID != "org.fplogin.platform.offline" {
		t.Errorf("expected offline provider ID, got %q", rep.PlatformProvider.ID)
	}
	if rep.PlatformProvider.DescriptorSHA256 == strings.Repeat("0", 64) {
		t.Errorf("provider descriptor_sha256 must not be all zeros")
	}

	foundConfirmed := false
	for _, f := range rep.Findings {
		if f.FindingID == "gnome_keyring_pam_autounlock" && f.Confidence == "confirmed" && f.Impact.Severity == "degraded" {
			foundConfirmed = true
		}
	}
	if !foundConfirmed {
		t.Fatalf("expected confirmed gnome_keyring_pam_autounlock resolved via /etc/passwd, got %+v", rep.Findings)
	}

	hasOfflineLim := false
	for _, lim := range rep.Limitations {
		if lim.Code == "offline_root_mode" {
			hasOfflineLim = true
		}
	}
	if !hasOfflineLim {
		t.Errorf("expected offline_root_mode limitation, got %+v", rep.Limitations)
	}

	summary, err := exec.CommandContext(ctx, bin, args...).Output()
	text := string(summary)
	if err != nil || !strings.HasPrefix(text, "Fingerprint login: 1 difference") ||
		!strings.Contains(text, "[differs] GNOME Keyring") || !strings.Contains(text, "Offline filesystem root") ||
		strings.Contains(text, "  Evidence:") || strings.Contains(text, "DO_NOT_LEAK_SECRET") || strings.ContainsRune(text, '\x1b') {
		t.Fatalf("unexpected default analyze output: %v (%q)", err, text)
	}
	if out, err := exec.CommandContext(ctx, bin, append(args, "--summary")...).Output(); err != nil || string(out) != text {
		t.Fatalf("--summary should match the default output: %v (%q)", err, out)
	}
	out, err = exec.CommandContext(ctx, bin, append(args, "--verbose")...).Output()
	if text := string(out); err != nil || !strings.Contains(text, "[DEGRADED / confirmed] GNOME Keyring") ||
		!strings.Contains(text, "  Evidence:") || !strings.Contains(text, "[offline_root_mode]") || strings.Contains(text, "DO_NOT_LEAK_SECRET") {
		t.Fatalf("unexpected analyze --verbose output: %v (%q)", err, text)
	}
}

func TestRunInstallPostflight_NonFatalAndSUDOUserAware(t *testing.T) {
	t.Setenv("SUDO_USER", "")

	tmpDir := t.TempDir()
	manifestPath := filepath.Join(tmpDir, "manifest.json")
	origManifest := []byte(`{"sentinel":"untouched"}`)
	if err := os.WriteFile(manifestPath, origManifest, 0o600); err != nil {
		t.Fatal(err)
	}

	bridge := &cliLiveBridge{
		selectedTgt: adapterv1.DetectedTarget{
			InstanceID:  "sddm.service",
			DMID:        "org.freedesktop.DisplayManager.sddm",
			DisplayName: "SDDM",
		},
		lastPlan: adapterv1.ChangePlan{
			AdapterID: "org.fplogin.adapter.sddm",
		},
	}
	bridge.provider.Descriptor = platformv1.Descriptor{
		PlatformID:      "org.fplogin.platform.arch",
		PlatformVersion: "0.1.0",
	}
	bridge.provider.DescriptorSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	var stdout, stderr bytes.Buffer
	runInstallPostflight(context.Background(), bridge, &install.Result{ManifestPath: manifestPath}, &stdout, &stderr)

	out := stdout.String()
	if !strings.Contains(out, "Fingerprint login: ") {
		t.Fatalf("expected postflight summary, got stdout=%q stderr=%q", out, stderr.String())
	}
	if !strings.Contains(out, "Installer ran as root without SUDO_USER") {
		t.Errorf("expected the missing desktop user limitation when SUDO_USER is empty, got:\n%s", out)
	}
	if strings.Contains(strings.ToLower(out), "fingerprint login is safe") {
		t.Errorf("postflight output must not contain false safety claim:\n%s", out)
	}

	afterManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterManifest, origManifest) {
		t.Fatalf("postflight mutated committed manifest!")
	}
}
