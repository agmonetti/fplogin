// Command fplogin is the root CLI orchestrator for fingerprint-enabled display manager integration.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"fplogin/internal/core/manifest"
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
		fs.Usage = func() {
			fmt.Fprint(fs.Output(), "Usage: fplogin components\n\nList packaged providers and adapters. Read-only. Run without sudo.\n")
		}
		_ = fs.Parse(args)
		if fs.NArg() != 0 {
			fs.Usage()
			os.Exit(2)
		}
		if err := listComponents(); err != nil {
			fmt.Fprintf(os.Stderr, "Error: components: %v\n", err)
			os.Exit(1)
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
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", subcommand)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `fplogin — Fingerprint login for display managers

Usage: fplogin <command> [flags]

Inspect (read-only)
  analyze --summary   Show login impacts, actions, and limitations
  status              Check recorded file checksums (may need sudo)
  components          List packaged providers and adapters
  install --dry-run   Preview installation without sudo
  update --check      Compare recorded checksums with a release

Configure SDDM
  config show         Read persistent fingerprint settings
  config set          Change system settings (requires sudo)

Maintain (requires sudo)
  install             Install or repair fplogin
  update              Verify and apply release updates
  uninstall           Restore the state recorded before installation
  recover             Reconcile an interrupted install or uninstall

Other
  version             Show the CLI version
  help                Show this help

Run 'fplogin <command> --help' for usage and examples.
`)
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
	setFlagUsage(fs, `Usage: fplogin status [--manifest FILE]

Check the checksums of files listed in the installation manifest. Read-only.
The system manifest normally requires root: sudo fplogin status
`)
	_ = fs.Parse(args)

	m, err := manifest.Load(*manifestPath)
	if err != nil {
		switch {
		case errors.Is(err, manifest.ErrManifestNotFound):
			fmt.Fprintf(os.Stderr, "No installation manifest found at %q.\n", *manifestPath)
		case errors.Is(err, os.ErrPermission):
			fmt.Fprintf(os.Stderr, "Permission denied reading installation manifest at %q.\n", *manifestPath)
			if *manifestPath == systemManifest && os.Geteuid() != 0 {
				fmt.Fprintln(os.Stderr, "To verify without making changes: sudo fplogin status")
			}
		default:
			fmt.Fprintf(os.Stderr, "Cannot load installation manifest at %q: %v\n", *manifestPath, err)
		}
		os.Exit(1)
	}

	fmt.Println("fplogin Installation Status")
	mismatches, err := manifest.VerifyFiles(m)
	switch {
	case err != nil:
		fmt.Printf("  Integrity:            Not verified: %v\n", err)
	case len(m.InstalledFiles) == 0:
		fmt.Println("  Integrity:            No files recorded in the installation manifest")
	case len(mismatches) == 0:
		fmt.Println("  Integrity:            Intact (all file checksums match)")
	default:
		fmt.Printf("  Integrity:            Mismatches detected (%d files modified or missing)\n", len(mismatches))
		for _, mm := range mismatches {
			label := "Missing"
			if mm.Kind == "modified" {
				label = "Modified since installation"
			}
			fmt.Printf("    - %s: %s\n", label, mm.Path)
		}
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
