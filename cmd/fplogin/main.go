// Command fplogin is the root CLI orchestrator for fingerprint-enabled display manager integration.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"fplogin/internal/core/manifest"
	manifestv1 "fplogin/internal/protocol/manifest/v1"
	"fplogin/internal/termui"
)

const version = "1.0.3"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	subcommand := os.Args[1]
	args := os.Args[2:]

	switch subcommand {
	case "version", "--version", "-v":
		fmt.Printf("fplogin v%s (Core Transaction Engine)\n", version)
	case "status":
		runStatus(args)
	case "analyze":
		runAnalyze(args)
	case "config":
		runConfig(args)
	case "components":
		fs := flag.NewFlagSet("components", flag.ExitOnError)
		verbose := fs.Bool("verbose", false, "Show executable and asset paths")
		setFlagUsage(fs, "Usage: fplogin components [--verbose]\n\nList packaged providers and adapters. Read-only. Run without sudo.\n")
		_ = fs.Parse(args)
		if fs.NArg() != 0 {
			fs.Usage()
			os.Exit(2)
		}
		if err := listComponents(*verbose); err != nil {
			fail(1, fmt.Sprintf("components: %v", err))
		}
	case "install":
		runInstall(args)
	case "uninstall":
		runUninstall(args)
	case "recover":
		runRecover(args)
	case "update":
		runUpdate(args)
	case "help", "--help", "-h":
		printUsage()
	default:
		fail(1, fmt.Sprintf("unknown command %q", subcommand), "See the available commands with: fplogin help")
	}
}

func printUsage() {
	title := errStyle.Title
	fmt.Fprintf(os.Stderr, `%s

Usage: fplogin <command> [flags]

%s
  analyze             Show what changes when you log in with a fingerprint
  status              Check the installed files (may need sudo)
  components          List packaged providers and adapters
  install --dry-run   Preview installation without sudo
  update --check      Compare the installed version with a release

%s
  config show         Read persistent fingerprint settings
  config set          Change system settings (requires sudo)

%s
  install             Install or repair fplogin
  update              Verify and apply release updates
  uninstall           Restore the state recorded before installation
  recover             Reconcile an interrupted install or uninstall

%s
  version             Show the CLI version
  help                Show this help

Most commands accept --verbose for full details. Set NO_COLOR=1 to disable colors.
Run 'fplogin <command> --help' for usage and examples.
`, title("fplogin — Fingerprint login for display managers"), title("Inspect (read-only)"),
		title("Configure SDDM"), title("Maintain (requires sudo)"), title("Other"))
}

func setFlagUsage(fs *flag.FlagSet, usage string) {
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fmt.Fprintln(fs.Output(), "\nFlags:")
		fs.PrintDefaults()
	}
}

func runStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	const systemManifest = systemStateRoot + "/manifest.json"
	manifestPath := fs.String("manifest", systemManifest, "Path to install manifest")
	verbose := fs.Bool("verbose", false, "Show everything recorded about the installation")
	setFlagUsage(fs, `Usage: fplogin status [--verbose] [--manifest FILE]

Check the checksums of files listed in the installation manifest. Read-only.
The system manifest normally requires root: sudo fplogin status
`)
	_ = fs.Parse(args)

	m, err := manifest.Load(*manifestPath)
	if err != nil {
		switch {
		case errors.Is(err, manifest.ErrManifestNotFound):
			fail(1, fmt.Sprintf("No installation manifest found at %q.", *manifestPath))
		case errors.Is(err, os.ErrPermission):
			var hints []string
			if *manifestPath == systemManifest && os.Geteuid() != 0 {
				hints = append(hints, "To verify without making changes: sudo fplogin status")
			}
			fail(1, fmt.Sprintf("Permission denied reading installation manifest at %q.", *manifestPath), hints...)
		default:
			fail(1, fmt.Sprintf("Cannot load installation manifest at %q: %v", *manifestPath, err))
		}
	}

	name, _, _ := strings.Cut(m.Target.DisplayName, " (")
	installed, _, _ := strings.Cut(m.InstalledAt, "T")
	fmt.Println(outStyle.Title(fmt.Sprintf("fplogin %s, installed for %s", version, name)))
	fmt.Println()
	fmt.Print(outStyle.Rows([]termui.Row{
		integrityRow(m),
		{Label: "Installed", Text: fmt.Sprintf("%s with fplogin %s", installed, m.FPLoginVersion)},
	}))
	if !*verbose {
		return
	}
	fmt.Printf(`
  CLI version:          %s
  Version at install:   %s
  Installed at:         %s
  Target DM:            %s (%s)
  Adapter:              %s v%s
  Platform:             %s v%s
  Install mode:         %s
  Files in manifest:    %d
  Install verification: %s (%s)
`, version, m.FPLoginVersion, m.InstalledAt, m.Target.DisplayName, m.Target.DMID,
		m.Adapter.ID, m.Adapter.Version, m.PlatformProvider.ID, m.PlatformProvider.Version,
		m.AcceptedPlan.Mode, len(m.InstalledFiles), m.Verification.ReportID, m.Verification.VerifiedAt)
}

// integrityRow separates settings changed the supported way from files that are
// missing or were altered by something else.
func integrityRow(m manifestv1.InstallManifest) termui.Row {
	row := termui.Row{Label: "Integrity"}
	mismatches, err := manifest.VerifyFiles(m)
	if err != nil {
		row.Level, row.Text = termui.Check, fmt.Sprintf("Not verified: %v", err)
		return row
	}
	if len(m.InstalledFiles) == 0 {
		row.Level, row.Text = termui.Check, "No files recorded in the installation manifest"
		return row
	}

	var settings, damaged []string
	for _, mm := range mismatches {
		switch {
		case mm.Kind != "modified":
			damaged = append(damaged, "Missing: "+mm.Path)
		case filepath.Base(mm.Path) == filepath.Base(defaultConfigDropIn) && isCustomizedConfig(mm.Path):
			settings = append(settings, mm.Path)
		default:
			damaged = append(damaged, "Modified since installation: "+mm.Path)
		}
	}
	switch {
	case len(damaged) > 0:
		row.Level = termui.Problem
		row.Text = fmt.Sprintf("Mismatches detected (%d modified or missing)", len(damaged))
		row.Notes = append(damaged, termui.Hint("Repair with: sudo fplogin install"))
	case len(settings) > 0:
		row.Level, row.Text = termui.OK, "Only your settings changed since install"
	default:
		row.Level, row.Text = termui.OK, "Intact (all file checksums match)"
	}
	for _, path := range settings {
		row.Notes = append(row.Notes, "Customized settings: "+path, termui.Hint("Review with: fplogin config show"))
	}
	if len(damaged)+len(settings) > 0 {
		row.Notes = append(row.Notes, "Note: 'sudo fplogin install' resets settings to their defaults")
	}
	return row
}
