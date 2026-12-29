package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"fplogin/internal/termui"
)

const (
	defaultUpdateRepo      = "agmonetti/fplogin"
	defaultGitHubWebBase   = "https://github.com"
	defaultGitHubAPIBase   = "https://api.github.com"
	defaultUpdateStatePath = "/var/lib/fplogin/release-state.json"
	maxSHA256SumsBytes     = 64 * 1024
	maxReleasePkgBytes     = 256 * 1024 * 1024
)

var (
	repoPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)
	sha256Pattern = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

type githubRelease struct {
	TagName string               `json:"tag_name"`
	HTMLURL string               `json:"html_url"`
	Assets  []githubReleaseAsset `json:"assets"`
}

type githubReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type releaseState struct {
	Tag       string            `json:"tag"`
	UpdatedAt string            `json:"updated_at"`
	Packages  map[string]string `json:"packages"`
}

type updateCandidate struct {
	PkgName     string
	AssetName   string
	DownloadURL string
	RemoteSHA   string
	LocalSHA    string
	Installed   string
	Changed     bool
}

type updateDeps struct {
	httpClient     *http.Client
	getEuid        func() int
	hasPacman      func() bool
	queryPacman    func(pkg string) (string, bool)
	installPkgs    func(paths []string) error
	installTarball func(tarPath string) error
	stdin          io.Reader
	stdout         io.Writer
	stderr         io.Writer
	style          termui.Style // for stdout; the zero value is plain text
}

func defaultUpdateDeps() updateDeps {
	return updateDeps{
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return errors.New("stopped after 10 redirects")
				}
				return validateURL(req.URL.String())
			},
		},
		getEuid: os.Geteuid,
		hasPacman: func() bool {
			_, err := exec.LookPath("pacman")
			return err == nil
		},
		queryPacman: func(pkg string) (string, bool) {
			out, err := exec.Command("pacman", "-Q", pkg).Output()
			if err != nil {
				return "", false
			}
			return strings.TrimSpace(string(out)), true
		},
		installPkgs: func(paths []string) error {
			args := append([]string{"-U", "--noconfirm"}, paths...)
			cmd := exec.Command("pacman", args...)
			cmd.Stdin = os.Stdin
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			return cmd.Run()
		},
		installTarball: installLinuxTarball,
		stdin:          os.Stdin,
		stdout:         os.Stdout,
		stderr:         os.Stderr,
		style:          outStyle,
	}
}

func installLinuxTarball(tarPath string) error {
	stage, err := os.MkdirTemp("", "fplogin-extract-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := os.Chmod(stage, 0o700); err != nil {
		return err
	}
	extract := exec.Command("tar", "-xzf", tarPath, "-C", stage)
	if out, err := extract.CombinedOutput(); err != nil {
		return fmt.Errorf("tar extract: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	installer := filepath.Join(stage, "scripts", "install_linux.sh")
	if _, err := os.Stat(installer); err != nil {
		return fmt.Errorf("release tarball missing scripts/install_linux.sh: %w", err)
	}
	cmd := exec.Command("/bin/bash", installer)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func runUpdate(args []string) {
	if err := executeUpdate(args, defaultUpdateDeps()); err != nil {
		var need needsRootError
		if errors.As(err, &need) {
			fail(1, err.Error(), "To check without installing: fplogin update --check")
		}
		fail(1, fmt.Sprintf("update: %v", err))
	}
}

// needsRootError marks the one update failure that has a read-only alternative.
type needsRootError struct{}

func (needsRootError) Error() string { return "applying updates requires root privileges" }

func executeUpdate(args []string, deps updateDeps) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	checkOnly := fs.Bool("check", false, "Compare release and recorded SHA-256 checksums without installing (unprivileged)")
	verbose := fs.Bool("verbose", false, "Show artifact names and SHA-256 checksums with --check")
	yes := fs.Bool("yes", false, "Skip interactive confirmation before installing verified artifacts")
	repo := fs.String("repo", defaultUpdateRepo, "GitHub owner/repo to query for releases")
	tag := fs.String("tag", "", "Specific release tag to fetch (default: latest)")
	webBase := fs.String("web-base", defaultGitHubWebBase, "GitHub web base URL (used by default to avoid REST API rate limits)")
	apiBase := fs.String("api-base", defaultGitHubAPIBase, "Optional GitHub REST API base URL override")
	statePath := fs.String("state", defaultUpdateStatePath, "Path to local release SHA-256 state file")
	setFlagUsage(fs, `Usage:
  fplogin update --check [--verbose] [flags]
  sudo fplogin update [flags]

Compares a GitHub Release with the installed version and its recorded SHA-256 checksums.
Checking does not install anything. Without root it compares versions only.
Applying an update requires root and verifies the downloads before installing.

Example: fplogin update --check --verbose
`)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		os.Exit(2)
	}
	if fs.NArg() != 0 {
		fs.Usage()
		os.Exit(2)
	}

	if *verbose && !*checkOnly {
		return errors.New("--verbose requires --check")
	}
	if !*checkOnly && deps.getEuid() != 0 {
		return needsRootError{}
	}
	if !repoPattern.MatchString(*repo) {
		return fmt.Errorf("invalid --repo %q (expected owner/repo)", *repo)
	}
	if err := validateURL(*webBase); err != nil {
		return fmt.Errorf("invalid --web-base: %w", err)
	}
	if err := validateURL(*apiBase); err != nil {
		return fmt.Errorf("invalid --api-base: %w", err)
	}

	var (
		rel  *githubRelease
		sums map[string]string
		err  error
	)
	if *apiBase != defaultGitHubAPIBase {
		rel, err = fetchGitHubRelease(deps.httpClient, strings.TrimRight(*apiBase, "/"), *repo, *tag)
		if err != nil {
			return err
		}
		sumsAsset, ok := findAssetByName(rel.Assets, "SHA256SUMS")
		if !ok {
			return fmt.Errorf("release %s does not include a SHA256SUMS asset", rel.TagName)
		}
		sums, err = fetchSHA256Sums(deps.httpClient, sumsAsset.BrowserDownloadURL)
		if err != nil {
			return fmt.Errorf("fetch SHA256SUMS: %w", err)
		}
	} else {
		rel, sums, err = fetchGitHubReleaseViaWeb(deps.httpClient, strings.TrimRight(*webBase, "/"), *repo, *tag)
		if err != nil {
			return err
		}
	}

	state, err := loadReleaseState(*statePath)
	stateUnreadable := *checkOnly && errors.Is(err, os.ErrPermission)
	if err != nil && !stateUnreadable {
		return fmt.Errorf("load state %s: %w", *statePath, err)
	}

	usePacman := deps.hasPacman == nil || deps.hasPacman()
	var candidates []updateCandidate
	if usePacman {
		candidates = selectUpdateCandidates(rel.Assets, sums, state, deps.queryPacman)
	} else {
		candidates = selectLinuxTarballCandidate(rel.Assets, sums, state)
	}
	if len(candidates) == 0 {
		return fmt.Errorf("release %s contains no matching packages in SHA256SUMS", rel.TagName)
	}
	heading := "Latest release: "
	if *tag != "" {
		heading = "Release: "
	}
	fmt.Fprintf(deps.stdout, "%s\n\n%s", deps.style.Title(heading+rel.TagName), updateTable(deps.style, candidates))
	if *checkOnly {
		if *verbose {
			printArtifacts(deps.stdout, candidates)
		}
		printCheckFootnote(deps, candidates, stateUnreadable, *statePath)
		return nil
	}

	var toUpdate []updateCandidate
	for _, c := range candidates {
		if c.Changed {
			toUpdate = append(toUpdate, c)
		}
	}
	fmt.Fprintln(deps.stdout)
	if len(toUpdate) == 0 {
		fmt.Fprintf(deps.stdout, "Already up to date (%s).\n", rel.TagName)
		return nil
	}
	if slices.ContainsFunc(toUpdate, updateCandidate.missingSHA) {
		fmt.Fprint(deps.stdout, deps.style.Para("", "Packages without a recorded checksum are downloaded and installed again."))
	}

	tmpDir, err := os.MkdirTemp("", "fplogin-update-*")
	if err != nil {
		return fmt.Errorf("create staging dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return fmt.Errorf("chmod staging dir: %w", err)
	}

	var downloaded []string
	for _, c := range toUpdate {
		dest := filepath.Join(tmpDir, c.AssetName)
		fmt.Fprintf(deps.stdout, "Downloading %s...\n", c.AssetName)
		gotSHA, err := downloadAndHash(deps.httpClient, c.DownloadURL, dest, maxReleasePkgBytes)
		if err != nil {
			return fmt.Errorf("download %s: %w", c.AssetName, err)
		}
		if !strings.EqualFold(gotSHA, c.RemoteSHA) {
			return fmt.Errorf("SHA-256 mismatch for %s: got %s, expected %s", c.AssetName, gotSHA, c.RemoteSHA)
		}
		fmt.Fprintf(deps.stdout, "Verified SHA-256 for %s (%s)\n", c.AssetName, shortSHA(gotSHA))
		downloaded = append(downloaded, dest)
	}

	if !*yes {
		action := "pacman -U"
		if !usePacman {
			action = "install_linux.sh"
		}
		fmt.Fprintf(deps.stdout, "Install %d verified artifact(s) via %s? [y/N]: ", len(downloaded), action)
		line, err := bufio.NewReader(deps.stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read confirmation: %w", err)
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans != "y" && ans != "yes" {
			return errors.New("aborted by user")
		}
	}

	if usePacman {
		if err := deps.installPkgs(downloaded); err != nil {
			return fmt.Errorf("pacman -U failed: %w", err)
		}
	} else {
		if err := deps.installTarball(downloaded[0]); err != nil {
			return fmt.Errorf("install_linux.sh failed: %w", err)
		}
	}

	newState := releaseState{
		Tag:       rel.TagName,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		Packages:  make(map[string]string, len(state.Packages)+len(toUpdate)),
	}
	for k, v := range state.Packages {
		newState.Packages[k] = v
	}
	for _, c := range toUpdate {
		newState.Packages[c.PkgName] = strings.ToLower(c.RemoteSHA)
	}
	if err := saveReleaseState(*statePath, newState); err != nil {
		return fmt.Errorf("save release state: %w", err)
	}

	fmt.Fprintf(deps.stdout, "Updated successfully to %s.\n", rel.TagName)
	return nil
}

// updateTable renders one row per package for both 'update' and 'update --check'.
func updateTable(style termui.Style, candidates []updateCandidate) string {
	width := 0
	versions := make([]string, len(candidates))
	for i, c := range candidates {
		if versions[i] = c.installedVersion(); versions[i] == "" {
			versions[i] = "unknown version"
		}
		width = max(width, len(versions[i]))
	}
	rows := make([]termui.Row, len(candidates))
	for i, c := range candidates {
		level, status := c.status()
		rows[i] = termui.Row{Level: level, Label: c.PkgName, Text: fmt.Sprintf("%-*s   %s", width, versions[i], status)}
	}
	return style.Rows(rows)
}

func (c updateCandidate) missingSHA() bool { return !sha256Pattern.MatchString(c.LocalSHA) }

func (c updateCandidate) installedVersion() string {
	return strings.TrimPrefix(c.Installed, c.PkgName+" ")
}

// releaseVersion reads the version from a pacman archive name, or returns "" for
// other artifacts.
func (c updateCandidate) releaseVersion() string {
	name, isPackage := strings.CutSuffix(strings.TrimPrefix(c.AssetName, c.PkgName+"-"), ".pkg.tar.zst")
	arch := strings.LastIndex(name, "-")
	if !isPackage || arch < 0 {
		return ""
	}
	return name[:arch]
}

// status describes a package. Versions are only compared for equality, and a
// matching version without a recorded checksum is never called up to date.
func (c updateCandidate) status() (termui.Level, string) {
	release := c.releaseVersion()
	sameVersion := release != "" && release == c.installedVersion()
	switch {
	case !c.missingSHA() && !c.Changed:
		return termui.OK, "Up to date"
	case !c.missingSHA() && sameVersion:
		return termui.Check, "Same version, but the release checksum differs"
	case sameVersion:
		return termui.OK, "Same version as release"
	case release != "":
		return termui.Check, "Release has " + release
	case !c.missingSHA():
		return termui.Check, "Differs from release"
	default:
		return termui.Check, "No recorded checksum to compare"
	}
}

func printArtifacts(w io.Writer, candidates []updateCandidate) {
	for _, c := range candidates {
		local := c.LocalSHA
		if !!c.missingSHA() {
			local = "Unavailable"
		}
		fmt.Fprintf(w, "\n%s\n  Artifact: %s\n  Recorded: %s\n  Release:  %s\n", c.PkgName, c.AssetName, local, c.RemoteSHA)
	}
}

// printCheckFootnote says when the table relies on versions alone and why.
func printCheckFootnote(deps updateDeps, candidates []updateCandidate, stateUnreadable bool, statePath string) {
	if stateUnreadable {
		note := fmt.Sprintf("Checksums were not compared: permission denied reading %s.", statePath)
		if statePath == defaultUpdateStatePath && deps.getEuid() != 0 {
			note = "Compared by version only. To compare checksums: sudo fplogin update --check"
		}
		fmt.Fprint(deps.stdout, "\n"+deps.style.Para("", note))
		return
	}
	if slices.ContainsFunc(candidates, updateCandidate.missingSHA) {
		fmt.Fprint(deps.stdout, "\n"+deps.style.Para("", "Some packages have no recorded checksum, so 'sudo fplogin update' would download and install them again."))
	}
}

func validateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme == "https" && u.Host != "" {
		return nil
	}
	// Allow loopback HTTP strictly for local test servers.
	if u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") {
		return nil
	}
	return fmt.Errorf("refusing non-HTTPS URL %q", raw)
}

func fetchGitHubReleaseViaWeb(client *http.Client, webBase, repo, tag string) (*githubRelease, map[string]string, error) {
	resolvedTag := strings.TrimSpace(tag)
	if resolvedTag == "" {
		var err error
		resolvedTag, err = resolveLatestTagViaRedirect(client, webBase, repo)
		if err != nil {
			return nil, nil, err
		}
	}
	if err := validateReleaseTag(resolvedTag); err != nil {
		return nil, nil, err
	}

	downloadBase := fmt.Sprintf("%s/%s/releases/download/%s", webBase, repo, url.PathEscape(resolvedTag))
	sums, err := fetchSHA256Sums(client, downloadBase+"/SHA256SUMS")
	if err != nil {
		return nil, nil, fmt.Errorf("fetch SHA256SUMS for %s: %w", resolvedTag, err)
	}

	names := make([]string, 0, len(sums))
	for name := range sums {
		names = append(names, name)
	}
	sort.Strings(names)

	assets := make([]githubReleaseAsset, 0, len(names))
	for _, name := range names {
		assets = append(assets, githubReleaseAsset{
			Name:               name,
			BrowserDownloadURL: downloadBase + "/" + url.PathEscape(name),
		})
	}
	return &githubRelease{
		TagName: resolvedTag,
		HTMLURL: fmt.Sprintf("%s/%s/releases/tag/%s", webBase, repo, url.PathEscape(resolvedTag)),
		Assets:  assets,
	}, sums, nil
}

func resolveLatestTagViaRedirect(client *http.Client, webBase, repo string) (string, error) {
	latestURL := fmt.Sprintf("%s/%s/releases/latest", webBase, repo)
	if err := validateURL(latestURL); err != nil {
		return "", err
	}
	noFollow := *client
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	req, err := http.NewRequest(http.MethodHead, latestURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "fplogin-updater")

	resp, err := noFollow.Do(req)
	if err != nil {
		return "", fmt.Errorf("resolve latest release: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return "", fmt.Errorf("expected redirect from %s, got HTTP %d", latestURL, resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", fmt.Errorf("redirect from %s missing Location header", latestURL)
	}
	resolved, err := req.URL.Parse(loc)
	if err != nil {
		return "", fmt.Errorf("invalid redirect Location %q: %w", loc, err)
	}
	if err := validateURL(resolved.String()); err != nil {
		return "", err
	}
	prefix := fmt.Sprintf("/%s/releases/tag/", repo)
	idx := strings.Index(resolved.Path, prefix)
	if idx < 0 {
		return "", fmt.Errorf("unexpected release redirect path %q", resolved.Path)
	}
	rawTag := resolved.Path[idx+len(prefix):]
	tag, err := url.PathUnescape(strings.TrimSuffix(rawTag, "/"))
	if err != nil {
		return "", fmt.Errorf("unescape release tag %q: %w", rawTag, err)
	}
	if err := validateReleaseTag(tag); err != nil {
		return "", err
	}
	return tag, nil
}

func validateReleaseTag(tag string) error {
	if tag == "" || strings.ContainsAny(tag, "/\\ \t\r\n") || strings.Contains(tag, "..") {
		return fmt.Errorf("unsafe release tag %q", tag)
	}
	return nil
}

func fetchGitHubRelease(client *http.Client, apiBase, repo, tag string) (*githubRelease, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, repo)
	if tag != "" {
		endpoint = fmt.Sprintf("%s/repos/%s/releases/tags/%s", apiBase, repo, url.PathEscape(tag))
	}
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "fplogin-updater")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("query GitHub release: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API %s returned HTTP %d", endpoint, resp.StatusCode)
	}
	var rel githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return nil, fmt.Errorf("decode GitHub release JSON: %w", err)
	}
	if rel.TagName == "" {
		return nil, errors.New("GitHub release response missing tag_name")
	}
	return &rel, nil
}

func findAssetByName(assets []githubReleaseAsset, name string) (githubReleaseAsset, bool) {
	for _, a := range assets {
		if a.Name == name {
			return a, true
		}
	}
	return githubReleaseAsset{}, false
}

func fetchSHA256Sums(client *http.Client, rawURL string) (map[string]string, error) {
	if err := validateURL(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "fplogin-updater")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSHA256SumsBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSHA256SumsBytes {
		return nil, errors.New("SHA256SUMS exceeds size limit")
	}
	return parseSHA256Sums(string(data))
}

func parseSHA256Sums(body string) (map[string]string, error) {
	sums := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(body))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("malformed SHA256SUMS line %q", line)
		}
		sum := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		if !sha256Pattern.MatchString(sum) {
			return nil, fmt.Errorf("invalid SHA-256 digest %q", fields[0])
		}
		if name == "" || strings.Contains(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "..") {
			return nil, fmt.Errorf("unsafe filename %q in SHA256SUMS", name)
		}
		sums[name] = sum
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(sums) == 0 {
		return nil, errors.New("SHA256SUMS is empty")
	}
	return sums, nil
}

func hostLinuxArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	default:
		return runtime.GOARCH
	}
}

func selectUpdateCandidates(
	assets []githubReleaseAsset,
	sums map[string]string,
	state releaseState,
	queryPacman func(pkg string) (string, bool),
) []updateCandidate {
	return selectUpdateCandidatesForArch(assets, sums, state, queryPacman, hostLinuxArch())
}

func selectUpdateCandidatesForArch(
	assets []githubReleaseAsset,
	sums map[string]string,
	state releaseState,
	queryPacman func(pkg string) (string, bool),
	arch string,
) []updateCandidate {
	type pkgRule struct {
		name          string
		prefix        string
		onlyIfPresent bool
	}
	rules := []pkgRule{
		{name: "fplogin-git", prefix: "fplogin-git-", onlyIfPresent: false},
		{name: "sddm-fplogin", prefix: "sddm-fplogin-", onlyIfPresent: true},
	}
	archSuffix := "-" + arch + ".pkg.tar.zst"
	anySuffix := "-any.pkg.tar.zst"

	var out []updateCandidate
	for _, r := range rules {
		installedVer, installed := queryPacman(r.name)
		localSHA := strings.ToLower(state.Packages[r.name])
		if r.onlyIfPresent && !installed && localSHA == "" {
			continue
		}
		for _, a := range assets {
			if !strings.HasPrefix(a.Name, r.prefix) ||
				(!strings.HasSuffix(a.Name, archSuffix) && !strings.HasSuffix(a.Name, anySuffix)) ||
				strings.Contains(a.Name, "-debug-") {
				continue
			}
			remoteSHA, ok := sums[a.Name]
			if !ok {
				continue
			}
			out = append(out, updateCandidate{
				PkgName:     r.name,
				AssetName:   a.Name,
				DownloadURL: a.BrowserDownloadURL,
				RemoteSHA:   remoteSHA,
				LocalSHA:    localSHA,
				Installed:   installedVer,
				Changed:     localSHA == "" || !strings.EqualFold(localSHA, remoteSHA),
			})
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PkgName < out[j].PkgName })
	return out
}

func selectLinuxTarballCandidate(assets []githubReleaseAsset, sums map[string]string, state releaseState) []updateCandidate {
	wantName := fmt.Sprintf("fplogin-linux-%s.tar.gz", hostLinuxArch())
	localSHA := strings.ToLower(state.Packages["fplogin-linux"])
	for _, a := range assets {
		if a.Name != wantName {
			continue
		}
		remoteSHA, ok := sums[a.Name]
		if !ok {
			continue
		}
		return []updateCandidate{{
			PkgName:     "fplogin-linux",
			AssetName:   a.Name,
			DownloadURL: a.BrowserDownloadURL,
			RemoteSHA:   remoteSHA,
			LocalSHA:    localSHA,
			Changed:     localSHA == "" || !strings.EqualFold(localSHA, remoteSHA),
		}}
	}
	return nil
}

func downloadAndHash(client *http.Client, rawURL, dest string, maxBytes int64) (string, error) {
	if err := validateURL(rawURL); err != nil {
		return "", err
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "fplogin-updater")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if n > maxBytes {
		return "", fmt.Errorf("asset exceeds max size (%d bytes)", maxBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func loadReleaseState(path string) (releaseState, error) {
	st := releaseState{Packages: map[string]string{}}
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return st, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return st, fmt.Errorf("refusing symlink state file %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, err
	}
	if st.Packages == nil {
		st.Packages = map[string]string{}
	}
	return st, nil
}

func saveReleaseState(path string, st releaseState) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink state file %s", path)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".release-state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
