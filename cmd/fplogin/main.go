// Command fplogin is the root CLI orchestrator for fingerprint-enabled display manager integration.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"fplogin/internal/core/manifest"
)

const version = "1.0.2"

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
	fmt.Fprintf(os.Stderr, `fplogin — Fingerprint display manager integration orchestrator

Usage:
  fplogin <subcommand> [flags]

Subcommands:
  install     Install/configure fplogin (--dry-run preview; root required for live install)
  uninstall   Transactionally restore the pre-fplogin baseline from manifest (root required)
  recover     Reconcile any interrupted install or uninstall transaction from disk (root required)
  update      Check or apply GitHub Release updates verified by SHA-256 (--check unprivileged; apply requires root)
  status      Display current installation state from manifest (read-only)
  analyze     Inspect password-derived facilities impacted by biometric login (read-only)
  config      Show or persistently update SDDM fingerprint drop-in settings
  components  List packaged providers and adapters (read-only, unprivileged)
  version     Show version information
  help        Show this help message

Run 'fplogin <subcommand> --help' for flags on a specific subcommand.
`)
}

func runStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	manifestPath := fs.String("manifest", "/var/lib/fplogin/manifest.json", "Path to install manifest")
	_ = fs.Parse(args)

	m, err := manifest.Load(*manifestPath)
	if err != nil {
		if errors.Is(err, manifest.ErrManifestNotFound) {
			fmt.Fprintf(os.Stderr, "No installation manifest found at %q.\n", *manifestPath)
		} else {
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
