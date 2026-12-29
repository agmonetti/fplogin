package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fplogin/internal/termui"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestUpdate_CheckApplyAndUpToDate(t *testing.T) {
	fploginBytes := []byte("fake-fplogin-pkg-v1.1.0")
	sddmBytes := []byte("fake-sddm-pkg-0.21.0-7")
	fploginSHA := sha256Hex(fploginBytes)
	sddmSHA := sha256Hex(sddmBytes)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/agmonetti/fplogin/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v1.1.0",
				Assets: []githubReleaseAsset{
					{Name: "SHA256SUMS", BrowserDownloadURL: srv.URL + "/assets/SHA256SUMS"},
					{Name: "fplogin-git-1.1.0-1-x86_64.pkg.tar.zst", BrowserDownloadURL: srv.URL + "/assets/fplogin.pkg.tar.zst"},
					{Name: "sddm-fplogin-0.21.0-7-x86_64.pkg.tar.zst", BrowserDownloadURL: srv.URL + "/assets/sddm.pkg.tar.zst"},
				},
			})
		case "/assets/SHA256SUMS":
			fmt.Fprintf(w, "%s  fplogin-git-1.1.0-1-x86_64.pkg.tar.zst\n%s  sddm-fplogin-0.21.0-7-x86_64.pkg.tar.zst\n", fploginSHA, sddmSHA)
		case "/assets/fplogin.pkg.tar.zst":
			_, _ = w.Write(fploginBytes)
		case "/assets/sddm.pkg.tar.zst":
			_, _ = w.Write(sddmBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	statePath := filepath.Join(t.TempDir(), "release-state.json")
	var installedPaths []string
	makeDeps := func(euid int, in string, out, errBuf *bytes.Buffer) updateDeps {
		return updateDeps{
			httpClient: srv.Client(),
			getEuid:    func() int { return euid },
			queryPacman: func(pkg string) (string, bool) {
				if pkg == "fplogin-git" {
					return "fplogin-git 1.0.0-1", true
				}
				if pkg == "sddm-fplogin" {
					return "sddm-fplogin 0.21.0-6", true
				}
				return "", false
			},
			installPkgs: func(paths []string) error {
				installedPaths = append([]string(nil), paths...)
				return nil
			},
			stdin:  strings.NewReader(in),
			stdout: out,
			stderr: errBuf,
		}
	}

	var out, errBuf bytes.Buffer
	check := func(t *testing.T, flags ...string) string {
		t.Helper()
		out.Reset()
		errBuf.Reset()
		args := append([]string{"--check", "--api-base", srv.URL, "--state", statePath}, flags...)
		if err := executeUpdate(args, makeDeps(1000, "", &out, &errBuf)); err != nil {
			t.Fatalf("--check failed: %v", err)
		}
		if len(installedPaths) != 0 || strings.ContainsAny(out.String(), "\t\x1b") {
			t.Fatalf("unexpected --check output=%q installed=%v", out.String(), installedPaths)
		}
		return out.String()
	}

	// 1. A missing baseline is not a reported update.
	if got := check(t); !strings.Contains(got, "1.0.0-1    Release has 1.1.0-1") || !strings.Contains(got, "0.21.0-6   Release has 0.21.0-7") || strings.Contains(got, "Up to date") || !strings.Contains(got, "no recorded checksum") {
		t.Fatalf("unexpected output without recorded SHAs: %q", got)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("check must not write release state: %v", err)
	}

	// 2. Root apply verifies both packages, confirms, installs, and records SHAs.
	out.Reset()
	err := executeUpdate([]string{"--api-base", srv.URL, "--state", statePath}, makeDeps(0, "y\n", &out, &errBuf))
	if err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if len(installedPaths) != 2 {
		t.Fatalf("expected 2 installed packages, got %v", installedPaths)
	}
	if !strings.Contains(out.String(), "Updated successfully to v1.1.0") {
		t.Fatalf("unexpected apply output: %q", out.String())
	}

	// 3. Re-running reports Already up to date and installs nothing.
	installedPaths = nil
	out.Reset()
	err = executeUpdate([]string{"--api-base", srv.URL, "--state", statePath}, makeDeps(0, "", &out, &errBuf))
	if err != nil {
		t.Fatalf("second run failed: %v", err)
	}
	if !strings.Contains(out.String(), "Already up to date (v1.1.0)") || len(installedPaths) != 0 {
		t.Fatalf("expected up-to-date, got output=%q installed=%v", out.String(), installedPaths)
	}
	if got := check(t); strings.Count(got, "Up to date") != 2 || strings.Contains(got, shortSHA(fploginSHA)) || strings.Contains(got, ".pkg.tar.zst") {
		t.Fatalf("unexpected compact check with matching SHAs: %q", got)
	}

	oldSHA := sha256Hex([]byte("previous sddm artifact"))
	state := releaseState{Packages: map[string]string{"fplogin-git": fploginSHA, "sddm-fplogin": oldSHA}}
	if err := saveReleaseState(statePath, state); err != nil {
		t.Fatal(err)
	}
	if got := check(t, "--verbose"); !strings.Contains(got, "Release has 0.21.0-7") || !strings.Contains(got, oldSHA) || !strings.Contains(got, sddmSHA) || !strings.Contains(got, "sddm-fplogin-0.21.0-7-x86_64.pkg.tar.zst") {
		t.Fatalf("unexpected verbose check with changed SHA: %q", got)
	}

	t.Run("unreadable state", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can read the fixture regardless of mode")
		}
		if err := os.Chmod(statePath, 0); err != nil {
			t.Fatal(err)
		}
		got := check(t)
		if strings.Count(got, "Release has ") != 2 || strings.Contains(got, "Up to date") {
			t.Fatalf("unexpected output for unreadable state: %q", got)
		}
		if !strings.Contains(got, "Checksums were not compared: permission denied") || strings.Contains(got, "sudo") {
			t.Fatalf("expected a note without a sudo command for custom state: %q", got)
		}
	})
}

func TestUpdate_RejectsSHA256MismatchBeforeInstall(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/agmonetti/fplogin/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v1.1.0",
				Assets: []githubReleaseAsset{
					{Name: "SHA256SUMS", BrowserDownloadURL: srv.URL + "/assets/SHA256SUMS"},
					{Name: "fplogin-git-1.1.0-1-x86_64.pkg.tar.zst", BrowserDownloadURL: srv.URL + "/assets/fplogin.pkg.tar.zst"},
				},
			})
		case "/assets/SHA256SUMS":
			fmt.Fprintf(w, "%s  fplogin-git-1.1.0-1-x86_64.pkg.tar.zst\n", sha256Hex([]byte("expected-content")))
		case "/assets/fplogin.pkg.tar.zst":
			_, _ = w.Write([]byte("tampered-content"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	calledInstall := false
	statePath := filepath.Join(t.TempDir(), "release-state.json")
	var out, errBuf bytes.Buffer
	err := executeUpdate([]string{"--yes", "--api-base", srv.URL, "--state", statePath}, updateDeps{
		httpClient:  srv.Client(),
		getEuid:     func() int { return 0 },
		queryPacman: func(string) (string, bool) { return "", false },
		installPkgs: func([]string) error { calledInstall = true; return nil },
		stdin:       strings.NewReader(""),
		stdout:      &out,
		stderr:      &errBuf,
	})
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
	if calledInstall {
		t.Fatal("pacman -U must never run on SHA-256 mismatch")
	}
	if _, statErr := os.Stat(statePath); !os.IsNotExist(statErr) {
		t.Fatalf("state file must not be written on failure: %v", statErr)
	}
}

func TestParseSHA256Sums_RejectsUnsafeEntries(t *testing.T) {
	validSum := sha256Hex([]byte("ok"))
	if _, err := parseSHA256Sums(validSum + "  ../evil.pkg.tar.zst\n"); err == nil {
		t.Fatal("expected traversal filename rejection")
	}
	if _, err := parseSHA256Sums("not-a-sha  fplogin-git-1.0.0.pkg.tar.zst\n"); err == nil {
		t.Fatal("expected invalid digest rejection")
	}
}

func TestUpdate_GenericLinuxTarballFlow(t *testing.T) {
	tarBytes := []byte("fake-linux-tarball-v1.0.1")
	tarSHA := sha256Hex(tarBytes)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/agmonetti/fplogin/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v1.0.1",
				Assets: []githubReleaseAsset{
					{Name: "SHA256SUMS", BrowserDownloadURL: srv.URL + "/assets/SHA256SUMS"},
					{Name: "fplogin-linux-x86_64.tar.gz", BrowserDownloadURL: srv.URL + "/assets/fplogin-linux-x86_64.tar.gz"},
				},
			})
		case "/assets/SHA256SUMS":
			fmt.Fprintf(w, "%s  fplogin-linux-x86_64.tar.gz\n", tarSHA)
		case "/assets/fplogin-linux-x86_64.tar.gz":
			_, _ = w.Write(tarBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	statePath := filepath.Join(t.TempDir(), "release-state.json")
	var installedTar string
	var out, errBuf bytes.Buffer
	err := executeUpdate([]string{"--yes", "--api-base", srv.URL, "--state", statePath}, updateDeps{
		httpClient:     srv.Client(),
		getEuid:        func() int { return 0 },
		hasPacman:      func() bool { return false },
		queryPacman:    func(string) (string, bool) { return "", false },
		installTarball: func(p string) error { installedTar = p; return nil },
		stdin:          strings.NewReader(""),
		stdout:         &out,
		stderr:         &errBuf,
	})
	if err != nil {
		t.Fatalf("generic linux update failed: %v", err)
	}
	if installedTar == "" || !strings.Contains(out.String(), "Updated successfully to v1.0.1") {
		t.Fatalf("expected tarball install, got tar=%q out=%q", installedTar, out.String())
	}
}

func TestSelectUpdateCandidatesForArch_FiltersMismatchedArch(t *testing.T) {
	assets := []githubReleaseAsset{
		{Name: "fplogin-git-1.0.1-1-x86_64.pkg.tar.zst", BrowserDownloadURL: "https://example.invalid/x86_64"},
		{Name: "sddm-fplogin-0.21.0-6-x86_64.pkg.tar.zst", BrowserDownloadURL: "https://example.invalid/sddm-x86_64"},
	}
	sums := map[string]string{
		"fplogin-git-1.0.1-1-x86_64.pkg.tar.zst":   sha256Hex([]byte("a")),
		"sddm-fplogin-0.21.0-6-x86_64.pkg.tar.zst": sha256Hex([]byte("b")),
	}
	query := func(pkg string) (string, bool) { return pkg + " 1.0.0-1", true }

	if got := selectUpdateCandidatesForArch(assets, sums, releaseState{Packages: map[string]string{}}, query, "aarch64"); len(got) != 0 {
		t.Fatalf("expected no Arch candidates on aarch64 for x86_64-only release, got %+v", got)
	}
	if got := selectUpdateCandidatesForArch(assets, sums, releaseState{Packages: map[string]string{}}, query, "x86_64"); len(got) != 2 {
		t.Fatalf("expected 2 Arch candidates on x86_64, got %+v", got)
	}
}

func TestUpdate_WebRedirectFlowWithoutAPI(t *testing.T) {
	fploginBytes := []byte("web-release-fplogin-v1.0.2")
	fploginSHA := sha256Hex(fploginBytes)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/agmonetti/fplogin/releases/latest":
			http.Redirect(w, r, "/agmonetti/fplogin/releases/tag/v1.0.2", http.StatusFound)
		case "/agmonetti/fplogin/releases/download/v1.0.2/SHA256SUMS":
			fmt.Fprintf(w, "%s  fplogin-git-1.0.2-1-x86_64.pkg.tar.zst\n", fploginSHA)
		case "/agmonetti/fplogin/releases/download/v1.0.2/fplogin-git-1.0.2-1-x86_64.pkg.tar.zst":
			_, _ = w.Write(fploginBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	statePath := filepath.Join(t.TempDir(), "release-state.json")
	var installed []string
	var out, errBuf bytes.Buffer
	err := executeUpdate([]string{"--yes", "--web-base", srv.URL, "--state", statePath}, updateDeps{
		httpClient:  srv.Client(),
		getEuid:     func() int { return 0 },
		hasPacman:   func() bool { return true },
		queryPacman: func(string) (string, bool) { return "fplogin-git 1.0.1-1", true },
		installPkgs: func(paths []string) error { installed = append([]string(nil), paths...); return nil },
		stdin:       strings.NewReader(""),
		stdout:      &out,
		stderr:      &errBuf,
	})
	if err != nil {
		t.Fatalf("web redirect update failed: %v", err)
	}
	if len(installed) != 1 || !strings.Contains(out.String(), "Updated successfully to v1.0.2") {
		t.Fatalf("unexpected web update result installed=%v out=%q", installed, out.String())
	}
}

func TestUpdateCandidateStatus(t *testing.T) {
	recorded, other := sha256Hex([]byte("recorded")), sha256Hex([]byte("other"))
	const asset = "fplogin-git-1.0.3.r292.4af21a4-1-x86_64.pkg.tar.zst"
	for _, tc := range []struct {
		name      string
		candidate updateCandidate
		level     termui.Level
		want      string
	}{
		{"matching checksum", updateCandidate{AssetName: asset, Installed: "fplogin-git 1.0.3.r292.4af21a4-1", LocalSHA: recorded}, termui.OK, "Up to date"},
		{"rebuilt release", updateCandidate{AssetName: asset, Installed: "fplogin-git 1.0.3.r292.4af21a4-1", LocalSHA: other, Changed: true}, termui.Check, "Same version, but the release checksum differs"},
		{"same version, no checksum", updateCandidate{AssetName: asset, Installed: "fplogin-git 1.0.3.r292.4af21a4-1", Changed: true}, termui.OK, "Same version as release"},
		{"other version, no checksum", updateCandidate{AssetName: asset, Installed: "fplogin-git 1.0.2-1", Changed: true}, termui.Check, "Release has 1.0.3.r292.4af21a4-1"},
		{"tarball differs", updateCandidate{AssetName: "fplogin-linux-x86_64.tar.gz", LocalSHA: other, Changed: true}, termui.Check, "Differs from release"},
		{"tarball without checksum", updateCandidate{AssetName: "fplogin-linux-x86_64.tar.gz", Changed: true}, termui.Check, "No recorded checksum to compare"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.candidate.PkgName = "fplogin-git"
			if level, got := tc.candidate.status(); level != tc.level || got != tc.want {
				t.Fatalf("status = %v %q, want %v %q", level, got, tc.level, tc.want)
			}
		})
	}
}
