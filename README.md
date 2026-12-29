# fplogin

**Concurrent fingerprint and password login for SDDM on Linux.**

The fingerprint reader activates as soon as SDDM appears and runs in parallel with the password field—no Enter-first gate, no waiting for timeouts. Your existing Qt5 or Qt6 theme stays untouched by default, and SDDM cancels and reaps the losing PAM helper before opening the session so lockers like `hyprlock` can claim the sensor afterwards.

**[Website & Field Notes](https://agmonetti.github.io/fplogin-page/)** · **[GitHub Releases](https://github.com/agmonetti/fplogin/releases)** · **[Technical Docs](https://agmonetti.github.io/fplogin-page/docs.html)**

---

## Install

Requires `systemd`, `fprintd` + `libfprint`, a supported fingerprint reader, and at least one enrolled finger (`fprintd-enroll`).

### Arch Linux (`x86_64`)

Download `fplogin-git-*.pkg.tar.zst`, `sddm-fplogin-*.pkg.tar.zst`, and `SHA256SUMS` from [GitHub Releases](https://github.com/agmonetti/fplogin/releases) into a clean directory:

```bash
sha256sum --ignore-missing -c SHA256SUMS
sudo pacman -U ./fplogin-git-*.pkg.tar.zst ./sddm-fplogin-*.pkg.tar.zst
fplogin analyze
sudo fplogin install
```

### Other `systemd` Linux (`x86_64` / `aarch64`)

The portable bundle installs the CLI, generic `systemd` provider, and SDDM adapter—it does **not** patch stock SDDM. Install a fingerprint-capable SDDM build first (patches: `adapters/sddm/patches/` + `platforms/arch/sddm-fplogin/`), then download `fplogin-linux-<arch>.tar.gz` and `SHA256SUMS` from [GitHub Releases](https://github.com/agmonetti/fplogin/releases):

```bash
sha256sum --ignore-missing -c SHA256SUMS
mkdir -p fplogin-linux && tar -xzf "fplogin-linux-$(uname -m).tar.gz" -C fplogin-linux
sudo ./fplogin-linux/scripts/install_linux.sh
fplogin install --dry-run
sudo fplogin install
```

---

## What to expect

- **Your theme stays yours.** Legacy Qt5 and Qt6 themes auto-start one bounded scan with zero QML edits (`AutoFingerprintForLegacyThemes=true`). Want a subtle status pill and retry shortcut? Run `sudo fplogin config set --overlay true --retry-key F8`.
- **Password always works.** Type your password at any point without waiting for a scan or timeout. TTY login, `sudo`, `polkit`, and SDDM's emergency fallback remain password-only.
- **Login is not wallet unlock.** `fplogin` never stores, caches, or synthesizes passwords—GNOME Keyring and KWallet may still ask for your password after a fingerprint login. Run `fplogin analyze` to inspect what's affected on your system.
- **Reversible by design.** Stock `/etc/pam.d/sddm` and `/etc/sddm.conf` are never edited in place. Configuration lives in `/etc/sddm.conf.d/90-fplogin.conf` and `/etc/pam.d/sddm-fingerprint`, with WAL-journaled rollback and `sudo fplogin uninstall`.

---

## Everyday commands

Run `fplogin --help` to find commands by task, or `fplogin <command> --help` for options and privilege requirements.

| Command | What it does |
|---|---|
| `fplogin analyze` | Show what changes when you log in with a fingerprint (read-only) |
| `sudo fplogin status` | Check the installed files against the installation manifest |
| `fplogin config show` | Show the persistent SDDM fingerprint settings |
| `sudo fplogin config set --overlay true --retry-key F8` | Change the status pill, retry key, timeout (5..120 s), or theme |
| `fplogin update --check` | Compare the installed version with the latest release |
| `sudo fplogin update` | Download, verify SHA-256, and apply updates |
| `sudo fplogin uninstall` | Restore the recorded pre-fplogin state |
| `sudo fplogin recover` | Reconcile an interrupted install or uninstall |

`✓` means nothing to do, `!` is worth checking, and `✗` needs fixing. Piped output and the Linux console use `[ok]`, `[check]`, `[differs]`, and `[problem]` instead.

- **More detail:** add `--verbose` to `analyze`, `status`, `components`, `update --check`, or `install --dry-run`. Use `fplogin analyze --json` for machine-readable output.
- **No colors:** set `NO_COLOR=1`. With sudo, use `sudo env NO_COLOR=1 fplogin status`.
- **Settings and `status`:** changes made with `config set` are reported as your settings, not as damage. Any other edit to a recorded file, or a missing one, is reported as a mismatch.
- **Reinstalling resets settings:** `sudo fplogin install` writes the default settings again and warns you before you approve the plan.
- **Update checks:** without sudo, `update --check` compares versions only. With sudo it also compares recorded checksums, not the files on disk.

---

## Documentation & License

- [Emergency Recovery Guide](docs/EMERGENCY_RECOVERY.md) — TTY fallback, `fplogin recover`, clean uninstall, and rollback to stock SDDM
- [Supported Versions & Hardware](docs/SUPPORTED_VERSIONS.md) — distros, SDDM/Qt versions, and reference Synaptics `06cb:00bd` notes
- [Project Dashboard (screenshot)](docs/assets/dashboard.png)
- [Threat Model](docs/security/THREAT_MODEL.md) · [Validation Review (v1.0.0)](docs/reviews/sprint-7.md) · [Upstream SDDM Proposal](adapters/sddm/upstream-pr/PR_DESCRIPTION.md)

`fplogin` CLI, core, workers, and contracts are **MIT** ([LICENSE](LICENSE)). The SDDM patch series and `sddm-fplogin` package are **GPL-2.0-or-later** (bundled theme assets include `CC-BY-3.0` where noted).
