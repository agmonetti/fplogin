package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	defaultConfigDropIn = "/etc/sddm.conf.d/90-fplogin.conf"
	systemSDDMConf      = "/etc/sddm.conf"
)

type persistentConfig struct {
	AutoLegacy bool
	Overlay    bool
	RetryKey   string // "F4" default; "none" disables shortcut
	Timeout    int
	Theme      string // "preserve" means no [Theme] override
}

func defaultPersistentConfig() persistentConfig {
	return persistentConfig{
		AutoLegacy: true,
		Overlay:    false,
		RetryKey:   "F4",
		Timeout:    30,
		Theme:      "preserve",
	}
}

func runConfig(args []string) {
	if len(args) == 0 || args[0] == "show" {
		subArgs := args
		if len(args) > 0 && args[0] == "show" {
			subArgs = args[1:]
		}
		runConfigShow(subArgs)
		return
	}
	switch args[0] {
	case "set":
		runConfigSet(args[1:])
	case "help", "-h", "--help":
		printConfigUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown config action %q\n\n", args[0])
		printConfigUsage()
		os.Exit(2)
	}
}

func printConfigUsage() {
	fmt.Fprintf(os.Stderr, `Usage:
  fplogin config [show] [--path FILE]   Read settings without writing
  sudo fplogin config set [flags]       Change system settings

Settings in %s survive reboots and package upgrades.

Examples:
  fplogin config show
  sudo fplogin config set --overlay true --retry-key F8

Run 'fplogin config set --help' for available settings.
`, defaultConfigDropIn)
}

func runConfigShow(args []string) {
	fs := flag.NewFlagSet("config show", flag.ExitOnError)
	path := fs.String("path", defaultConfigDropIn, "path to SDDM fplogin drop-in")
	setFlagUsage(fs, `Usage: fplogin config show [--path FILE]

Read persistent settings, or show defaults if the file is missing. No sudo needed for readable files.
`)
	_ = fs.Parse(args)
	if fs.NArg() != 0 {
		printConfigUsage()
		os.Exit(2)
	}

	cfg, exists, err := loadPersistentConfig(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("SDDM fingerprint settings")
	note := ""
	if !exists {
		note = " (not found; showing defaults)"
	}
	fmt.Printf("  Config file:                  %s%s\n\n", *path, note)
	printConfigSettings(os.Stdout, cfg, nil)
	printThemeOverride(cfg.Theme)
}

func runConfigSet(args []string) {
	fs := flag.NewFlagSet("config set", flag.ExitOnError)
	path := fs.String("path", defaultConfigDropIn, "path to SDDM fplogin drop-in")
	autoLegacy := fs.String("auto-legacy", "", "auto-start fingerprint on untouched Qt5/Qt6 themes (true|false)")
	overlay := fs.String("overlay", "", "show subtle scanning/retry/timeout status pill over legacy themes (true|false)")
	retryKey := fs.String("retry-key", "", "key shortcut to retry fingerprint scan on legacy themes (e.g. F4, F8, Ctrl+R, or none)")
	timeout := fs.Int("timeout", 0, "fingerprint scan deadline in seconds (5..120)")
	theme := fs.String("theme", "", "theme mode: preserve (keep existing theme), fplogin, or installed theme name")
	setFlagUsage(fs, `Usage: sudo fplogin config set [flags]

Change at least one fingerprint setting. The system drop-in requires root;
use --path FILE to operate on a different file.

Example: sudo fplogin config set --overlay true --retry-key F8
`)
	_ = fs.Parse(args)
	if fs.NArg() != 0 || (*autoLegacy == "" && *overlay == "" && *retryKey == "" && *timeout == 0 && *theme == "") {
		fs.Usage()
		os.Exit(2)
	}

	if *path == defaultConfigDropIn && os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "Error: modifying system configuration requires root privileges.\nTo inspect without changing settings: fplogin config show")
		os.Exit(1)
	}

	cfg, _, err := loadPersistentConfig(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	before := cfg
	if *autoLegacy != "" {
		v, err := strconv.ParseBool(*autoLegacy)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: invalid --auto-legacy value %q (want true or false)\n", *autoLegacy)
			os.Exit(2)
		}
		cfg.AutoLegacy = v
	}
	if *overlay != "" {
		v, err := strconv.ParseBool(*overlay)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: invalid --overlay value %q (want true or false)\n", *overlay)
			os.Exit(2)
		}
		cfg.Overlay = v
	}
	if *retryKey != "" {
		if err := validateRetryKey(*retryKey); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(2)
		}
		cfg.RetryKey = *retryKey
	}
	if *timeout != 0 {
		if *timeout < 5 || *timeout > 120 {
			fmt.Fprintf(os.Stderr, "Error: --timeout must be between 5 and 120 seconds (got %d)\n", *timeout)
			os.Exit(2)
		}
		cfg.Timeout = *timeout
	}
	if *theme != "" {
		if err := validateThemeName(*theme); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(2)
		}
		cfg.Theme = *theme
	}

	if err := savePersistentConfig(*path, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Saved SDDM fingerprint settings to %s\n", *path)
	printConfigSettings(os.Stdout, cfg, &before)
	printThemeOverride(cfg.Theme)
}

type configRow struct{ label, value string }

func configRows(c persistentConfig) [5]configRow {
	onOff := func(enabled bool) string {
		if enabled {
			return "Enabled"
		}
		return "Disabled"
	}
	retryKey, theme := c.RetryKey, c.Theme
	if strings.EqualFold(retryKey, "none") {
		retryKey = "None (disabled)"
	}
	if theme == "preserve" {
		theme = "Keep existing theme"
	}
	return [...]configRow{
		{"Auto-scan on legacy themes", onOff(c.AutoLegacy)},
		{"Status overlay", onOff(c.Overlay)},
		{"Retry key", retryKey},
		{"Scan timeout", fmt.Sprintf("%d s", c.Timeout)},
		{"Theme", theme},
	}
}

func printConfigSettings(w io.Writer, cfg persistentConfig, before *persistentConfig) {
	rows := configRows(cfg)
	previous := rows
	if before != nil {
		previous = configRows(*before)
		if previous == rows {
			fmt.Fprintln(w, "  No settings changed.")
			return
		}
	}
	for i, row := range rows {
		if before != nil {
			if previous[i].value == row.value {
				continue
			}
			row.value = previous[i].value + " → " + row.value
		}
		fmt.Fprintf(w, "  %-29s %s\n", row.label+":", row.value)
	}
}

func printThemeOverride(theme string) {
	if theme != "preserve" {
		if override := detectMainSDDMTheme(systemSDDMConf); override != "" && override != theme {
			fmt.Printf("  Note: %s sets Current=%q, which overrides drop-ins in /etc/sddm.conf.d/.\n", systemSDDMConf, override)
		}
	}
}

func validateRetryKey(key string) error {
	if strings.EqualFold(key, "none") {
		return nil
	}
	if key == "" || len(key) > 32 {
		return fmt.Errorf("invalid retry key %q (example: F4, F8, Ctrl+R, or none)", key)
	}
	for _, r := range key {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '+'
		if !ok {
			return fmt.Errorf("invalid character in retry key %q (example: F4, F8, Ctrl+R, or none)", key)
		}
	}
	return nil
}

func validateThemeName(name string) error {
	if name == "preserve" {
		return nil
	}
	if name == "" || len(name) > 128 || name == "." || name == ".." {
		return fmt.Errorf("invalid theme name %q", name)
	}
	for _, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.'
		if !ok {
			return fmt.Errorf("invalid character in theme name %q", name)
		}
	}
	return nil
}

func loadPersistentConfig(path string) (persistentConfig, bool, error) {
	cfg := defaultPersistentConfig()
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, false, nil
		}
		return cfg, false, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return cfg, false, fmt.Errorf("%s must be a regular file", path)
	}

	data, err := io.ReadAll(io.LimitReader(f, 64*1024))
	if err != nil {
		return cfg, false, fmt.Errorf("read %s: %w", path, err)
	}

	section := ""
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch section {
		case "General":
			if k == "AutoFingerprintForLegacyThemes" {
				if b, err := strconv.ParseBool(v); err == nil {
					cfg.AutoLegacy = b
				}
			} else if k == "FingerprintStatusOverlay" {
				if b, err := strconv.ParseBool(v); err == nil {
					cfg.Overlay = b
				}
			} else if k == "FingerprintRetryKey" {
				if validateRetryKey(v) == nil {
					cfg.RetryKey = v
				}
			} else if k == "FingerprintAuthTimeout" {
				if n, err := strconv.Atoi(v); err == nil && n >= 5 && n <= 120 {
					cfg.Timeout = n
				}
			}
		case "Theme":
			if k == "Current" && v != "" && validateThemeName(v) == nil {
				cfg.Theme = v
			}
		}
	}
	return cfg, true, nil
}

func formatPersistentConfig(cfg persistentConfig) string {
	var b strings.Builder
	b.WriteString("[General]\n")
	fmt.Fprintf(&b, "AutoFingerprintForLegacyThemes=%t\n", cfg.AutoLegacy)
	if cfg.Overlay {
		b.WriteString("FingerprintStatusOverlay=true\n")
	}
	if cfg.RetryKey != "" && cfg.RetryKey != "F4" {
		fmt.Fprintf(&b, "FingerprintRetryKey=%s\n", cfg.RetryKey)
	}
	if cfg.Timeout != 30 {
		fmt.Fprintf(&b, "FingerprintAuthTimeout=%d\n", cfg.Timeout)
	}
	if cfg.Theme != "" && cfg.Theme != "preserve" {
		b.WriteString("\n[Theme]\n")
		fmt.Fprintf(&b, "Current=%s\n", cfg.Theme)
	}
	return b.String()
}

func savePersistentConfig(path string, cfg persistentConfig) error {
	dir := filepath.Dir(path)
	if info, err := os.Lstat(dir); err != nil {
		return fmt.Errorf("config directory %s: %w", dir, err)
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("config directory %s must be a real directory", dir)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("%s must be a regular file (symlinks rejected)", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".90-fplogin.conf.tmp-*")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.WriteString(formatPersistentConfig(cfg)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false

	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func detectMainSDDMTheme(path string) string {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64*1024))
	if err != nil {
		return ""
	}
	section := ""
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if section == "Theme" {
			if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "Current" {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}
