package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"fplogin/internal/adapterclient"
	"fplogin/internal/core/discovery"
	"fplogin/internal/core/install"
	"fplogin/internal/core/manifest"
	"fplogin/internal/descriptortrust"
	"fplogin/internal/platformclient"
	"fplogin/internal/processrunner"
	"fplogin/internal/protocol"
	adapterv1 "fplogin/internal/protocol/adapter/v1"
	manifestv1 "fplogin/internal/protocol/manifest/v1"
	platformv1 "fplogin/internal/protocol/platform/v1"
	"fplogin/internal/termui"
)

const systemStateRoot = "/var/lib/fplogin"

type cliArtifactMeta struct {
	Package   string `json:"package"`
	Version   string `json:"version"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	MediaType string `json:"media_type"`
}

func requireRoot(cmd string) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return fmt.Errorf("%s requires root privileges (run with sudo)", cmd)
	}
	return nil
}

func newLiveClients() (platformclient.Client, adapterclient.Client, error) {
	const maxBytes = 2 << 20
	runner, err := processrunner.New(processrunner.Config{
		Timeout:        2 * time.Minute,
		MaxInputBytes:  maxBytes,
		MaxStdoutBytes: maxBytes,
		MaxStderrBytes: 65536,
	})
	if err != nil {
		return platformclient.Client{}, adapterclient.Client{}, err
	}
	pc, err := platformclient.New(platformclient.Config{
		Runner: runner, DescriptorMaxBytes: maxBytes, ProtocolMajor: 1, CoreVersion: version,
	})
	if err != nil {
		return platformclient.Client{}, adapterclient.Client{}, err
	}
	ac, err := adapterclient.New(adapterclient.Config{
		Runner: runner, DescriptorMaxBytes: maxBytes, ProtocolMajor: 1, CoreVersion: version,
	})
	if err != nil {
		return platformclient.Client{}, adapterclient.Client{}, err
	}
	return pc, ac, nil
}

func liveHostContext() protocol.HostContext {
	h := componentHost()
	h.DryRun = false
	h.Elevated = true
	h.Deadline = time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339)
	return h
}

func scanOfflineArtifacts(dir string) ([]cliArtifactMeta, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	st, err := os.Lstat(abs)
	if err != nil || !st.IsDir() {
		return nil, fmt.Errorf("artifacts directory %q is not an accessible directory", abs)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err != nil || resolved != abs {
		return nil, fmt.Errorf("artifacts directory %q must not traverse symlinks", abs)
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		return nil, err
	}
	var results []cliArtifactMeta
	seenPkg := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasSuffix(name, ".sig") || strings.HasSuffix(name, ".name") {
			continue
		}
		isPkg := strings.HasSuffix(name, ".pkg.tar.zst") || strings.HasSuffix(name, ".pkg.tar.xz")
		isDigest := protocol.ValidDigest(name) == nil
		if !isPkg && !isDigest {
			continue
		}
		full := filepath.Join(abs, name)
		f, err := os.OpenFile(full, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, fmt.Errorf("open artifact %q: %w", full, err)
		}
		info, statErr := f.Stat()
		const maxArchiveBytes = 512 << 20
		if statErr != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxArchiveBytes {
			f.Close()
			return nil, fmt.Errorf("artifact %q must be a non-empty regular file within size limit", full)
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, io.LimitReader(f, maxArchiveBytes+1))
		f.Close()
		if copyErr != nil || n > maxArchiveBytes {
			return nil, fmt.Errorf("hash artifact %q: %w", full, copyErr)
		}
		digest := fmt.Sprintf("%x", h.Sum(nil))
		if isDigest && digest != name {
			return nil, fmt.Errorf("content-addressed artifact %q digest mismatch", full)
		}
		sigInfo, err := os.Lstat(full + ".sig")
		if err != nil || !sigInfo.Mode().IsRegular() || sigInfo.Size() <= 0 || sigInfo.Size() > 65536 {
			return nil, fmt.Errorf("missing or invalid detached signature %q", full+".sig")
		}
		qCtx, qCancel := context.WithTimeout(context.Background(), 30*time.Second)
		c := exec.CommandContext(qCtx, "/usr/bin/pacman", "--config", "/dev/null", "-Qp", "--", full)
		c.Env = []string{"LC_ALL=C", "PATH=/usr/bin"}
		out, err := c.Output()
		qCancel()
		if err != nil {
			return nil, fmt.Errorf("inspect package archive %q via pacman -Qp: %w", full, err)
		}
		fields := strings.Fields(strings.TrimSpace(string(out)))
		if len(fields) != 2 {
			return nil, fmt.Errorf("unexpected pacman -Qp output for %q: %q", full, string(out))
		}
		if seenPkg[fields[0]] {
			return nil, fmt.Errorf("duplicate archive for package %q in %s", fields[0], abs)
		}
		seenPkg[fields[0]] = true
		mediaType := "application/octet-stream"
		if strings.HasSuffix(name, ".zst") {
			mediaType = "application/zstd"
		} else if strings.HasSuffix(name, ".xz") {
			mediaType = "application/x-xz"
		}
		results = append(results, cliArtifactMeta{
			Package:   fields[0],
			Version:   fields[1],
			SHA256:    digest,
			Size:      info.Size(),
			MediaType: mediaType,
		})
	}
	if len(results) == 0 {
		return nil, fmt.Errorf("no signed package archives found in %s", abs)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Package < results[j].Package })
	return results, nil
}

func queryLocalInstalledPackages() (map[string]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "/usr/bin/pacman", "--config", "/dev/null", "-Q")
	c.Env = []string{"LC_ALL=C", "PATH=/usr/bin"}
	out, err := c.Output()
	if err != nil {
		return nil, fmt.Errorf("query installed packages via pacman -Q: %w", err)
	}
	res := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if n, v, ok := strings.Cut(line, " "); ok && n != "" {
			res[n] = v
		}
	}
	return res, nil
}

// cliLiveBridge connects install.Run to real packaged platform and adapter subprocesses.
type cliLiveBridge struct {
	pc          platformclient.Client
	ac          adapterclient.Client
	provider    discovery.Provider
	artifacts   []cliArtifactMeta
	activate    bool
	adapterHost protocol.HostContext
	factsReady  bool
	candidates  []adapterv1.DisplayManagerCandidate
	selectedTgt adapterv1.DetectedTarget
	dmState     adapterv1.DisplayManagerState
	lastPlan    adapterv1.ChangePlan
	lastMode    string
}

func (b *cliLiveBridge) Discover(ctx context.Context, paths []string, host protocol.HostContext) ([]platformclient.Discovered, error) {
	providers, err := b.pc.Discover(ctx, paths, host)
	if err != nil {
		return nil, err
	}
	if len(providers) == 1 {
		b.provider = providers[0]
	}
	return providers, nil
}

func (b *cliLiveBridge) InspectHost(ctx context.Context, provider discovery.Provider, host protocol.HostContext) (platformv1.PlatformHostReport, error) {
	b.provider = provider
	return platformCall[platformv1.PlatformHostReport](ctx, b.pc, provider, host, "InspectHost", platformv1.InspectHostPayload{})
}

func (b *cliLiveBridge) ensureAdapterContext(ctx context.Context, adapter discovery.Adapter, host protocol.HostContext) (protocol.HostContext, error) {
	if b.factsReady {
		return b.adapterHost, nil
	}
	if b.provider.ExecutablePath == "" {
		return protocol.HostContext{}, fmt.Errorf("platform provider not discovered")
	}
	hostReport, err := b.InspectHost(ctx, b.provider, host)
	if err != nil {
		return protocol.HostContext{}, err
	}
	pHost := host
	pHost.Platform = protocol.Object{}
	for k, v := range hostReport.Platform {
		pHost.Platform[k] = v
	}
	pHost.Architecture = hostReport.Architecture
	pHost.PackageManager = hostReport.PackageManager
	pHost.ServiceManager = hostReport.ServiceManager

	services, err := platformCall[platformv1.ServiceCandidateReport](ctx, b.pc, b.provider, pHost, "ListServiceCandidates", platformv1.ListServiceCandidatesPayload{})
	if err != nil {
		return protocol.HostContext{}, err
	}
	var hints []string
	for _, d := range adapter.Descriptor.Prerequisites {
		if name, ok := strings.CutPrefix(d.ID, "package."); d.Kind == "package" && ok && name != "" {
			hints = append(hints, name)
		}
	}
	packages, err := platformCall[platformv1.PackageCandidateReport](ctx, b.pc, b.provider, pHost, "ListPackageCandidates", platformv1.ListPackageCandidatesPayload{PackageHints: hints})
	if err != nil {
		return protocol.HostContext{}, err
	}
	facts := adapterv1.PreflightFacts{Services: services.Services, Packages: packages.Packages}
	for _, s := range facts.Services {
		pkg := ""
		if len(s.PackageReferences) > 0 {
			pkg = s.PackageReferences[0]
		}
		b.candidates = append(b.candidates, adapterv1.DisplayManagerCandidate{
			CandidateID: s.ServiceReference,
			DisplayName: s.ServiceReference,
			ServiceName: s.ServiceReference,
			PackageName: pkg,
		})
	}
	installedPkgs := map[string]string{}
	if string(hostReport.Platform["distribution"]) == `"arch"` {
		var qErr error
		installedPkgs, qErr = queryLocalInstalledPackages()
		if qErr != nil {
			return protocol.HostContext{}, qErr
		}
	}

	aHost := pHost
	aHost.Elevated = false
	aHost.DryRun = false
	aHost.Platform = protocol.Object{}
	for k, v := range hostReport.Platform {
		aHost.Platform[k] = v
	}
	aHost.Platform["inventory"], _ = json.Marshal(facts)
	aHost.Platform["artifacts"], _ = json.Marshal(b.artifacts)
	aHost.Platform["installed_packages"], _ = json.Marshal(installedPkgs)
	aHost.Platform["activate"], _ = json.Marshal(b.activate)
	b.adapterHost = aHost
	b.factsReady = true
	return aHost, nil
}

func (b *cliLiveBridge) Detect(ctx context.Context, adapter discovery.Adapter, host protocol.HostContext) (adapterv1.DetectionReport, error) {
	aHost, err := b.ensureAdapterContext(ctx, adapter, host)
	if err != nil {
		return adapterv1.DetectionReport{}, err
	}
	rep, err := adapterCall[adapterv1.DetectionReport](ctx, b.ac, adapter, aHost, "Detect", adapterv1.DetectPayload{Candidates: b.candidates})
	if err != nil {
		return rep, err
	}
	for _, t := range rep.Targets {
		if t.Compatibility == "compatible" {
			b.selectedTgt = t
			break
		}
	}
	return rep, nil
}

func (b *cliLiveBridge) CheckPrerequisites(ctx context.Context, adapter discovery.Adapter, payload adapterv1.CheckPrerequisitesPayload, host protocol.HostContext) (adapterv1.PrerequisiteReport, error) {
	b.selectedTgt = payload.Target
	b.lastMode = payload.Mode
	aHost, err := b.ensureAdapterContext(ctx, adapter, host)
	if err != nil {
		return adapterv1.PrerequisiteReport{}, err
	}
	return adapterCall[adapterv1.PrerequisiteReport](ctx, b.ac, adapter, aHost, "CheckPrerequisites", payload)
}

func (b *cliLiveBridge) InspectState(ctx context.Context, adapter discovery.Adapter, host protocol.HostContext) (adapterv1.DisplayManagerState, error) {
	aHost, err := b.ensureAdapterContext(ctx, adapter, host)
	if err != nil {
		return adapterv1.DisplayManagerState{}, err
	}
	st, err := adapterCall[adapterv1.DisplayManagerState](ctx, b.ac, adapter, aHost, "InspectState", struct {
		Target adapterv1.DetectedTarget `json:"target"`
	}{Target: b.selectedTgt})
	if err == nil {
		b.dmState = st
	}
	return st, err
}

func (b *cliLiveBridge) PlanInstall(ctx context.Context, adapter discovery.Adapter, host protocol.HostContext) (adapterv1.ChangePlan, error) {
	aHost, err := b.ensureAdapterContext(ctx, adapter, host)
	if err != nil {
		return adapterv1.ChangePlan{}, err
	}
	mode := b.lastMode
	if mode == "" {
		mode = "fresh_install"
	}
	plan, err := adapterCall[adapterv1.ChangePlan](ctx, b.ac, adapter, aHost, "PlanInstall", adapterv1.PlanInstallPayload{
		Target:                b.selectedTgt,
		CurrentState:          b.dmState,
		Mode:                  mode,
		RequestedCapabilities: []string{"biometric_auth"},
		RemediationPolicy:     protocol.Object{},
		PrerequisiteReport:    protocol.Object{},
	})
	if err == nil {
		b.lastPlan = plan
	}
	return plan, err
}

func (b *cliLiveBridge) PrepareArtifacts(_ context.Context, _ discovery.Adapter, _ protocol.HostContext) (adapterv1.ArtifactSet, error) {
	return adapterv1.ArtifactSet{}, errors.New("PrepareArtifacts is handled by core staging")
}

func (b *cliLiveBridge) Verify(ctx context.Context, adapter discovery.Adapter, host protocol.HostContext) (adapterv1.VerificationReport, error) {
	aHost, err := b.ensureAdapterContext(ctx, adapter, host)
	if err != nil {
		return adapterv1.VerificationReport{}, err
	}
	return adapterCall[adapterv1.VerificationReport](ctx, b.ac, adapter, aHost, "Verify", adapterv1.VerifyPayload{
		Target:                 b.selectedTgt,
		Phase:                  "post_install",
		ExpectedCapabilities:   []string{"biometric_auth"},
		ExpectedPostconditions: []json.RawMessage{},
	})
}

func (b *cliLiveBridge) PrepareArtifactInstall(ctx context.Context, provider discovery.Provider, payload platformv1.PrepareArtifactInstallPayload, host protocol.HostContext) error {
	b.provider = provider
	_, err := platformCall[platformv1.ArtifactInstallPreparation](ctx, b.pc, provider, host, "PrepareArtifactInstall", payload)
	return err
}

func (b *cliLiveBridge) ApplyOperation(_ context.Context, op protocol.Operation) (manifestv1.OperationReceipt, error) {
	return manifestv1.OperationReceipt{}, fmt.Errorf("operation %q requires prepared platform invocation", op.OperationID)
}

func (b *cliLiveBridge) ApplyPreparedOperation(ctx context.Context, req install.PlatformOperationRequest) (manifestv1.OperationReceipt, error) {
	payload := platformv1.ApplyOperationPayload{
		Operation:  req.Operation,
		PlanDigest: req.PlanDigest,
	}
	if req.Operation.Kind == protocol.InstallPackageArtifact {
		var params protocol.PackageArtifactParameters
		if err := json.Unmarshal(req.Operation.Parameters, &params); err != nil {
			return manifestv1.OperationReceipt{}, err
		}
		refBytes, err := json.Marshal(map[string]string{
			"canonical_path": filepath.Join(req.StageDir, params.SHA256),
			"sha256":         params.SHA256,
		})
		if err != nil {
			return manifestv1.OperationReceipt{}, err
		}
		payload.PreparedArtifactReference = refBytes
	}
	pr, err := platformCall[platformv1.OperationReceipt](ctx, b.pc, b.provider, liveHostContext(), "ApplyOperation", payload)
	if err != nil {
		return manifestv1.OperationReceipt{}, err
	}
	return manifestv1.OperationReceipt{
		OperationID:  pr.OperationID,
		Kind:         pr.Kind,
		StartedAt:    pr.StartedAt,
		CompletedAt:  pr.CompletedAt,
		Status:       pr.Status,
		BeforeState:  pr.BeforeState,
		AfterState:   pr.AfterState,
		Compensation: pr.Compensation,
		Error:        pr.Error,
	}, nil
}

func discoverPackagedProvider(ctx context.Context, pc platformclient.Client, host protocol.HostContext) (discovery.Provider, error) {
	var paths []string
	for _, dir := range descriptortrust.PackagedDirs("platforms") {
		if err := descriptortrust.ValidatePackagedDir(dir); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return discovery.Provider{}, err
		}
		found, err := packagedDescriptors(dir)
		if err != nil {
			return discovery.Provider{}, err
		}
		paths = append(paths, found...)
	}
	if len(paths) == 0 {
		return discovery.Provider{}, discovery.ErrNoProvider
	}
	providers, err := pc.Discover(ctx, paths, host)
	if err != nil {
		return discovery.Provider{}, err
	}
	if len(providers) != 1 {
		return discovery.Provider{}, fmt.Errorf("expected 1 platform provider, found %d", len(providers))
	}
	return providers[0], nil
}

func printExecutablePlanSummary(plan adapterv1.ChangePlan, target adapterv1.DetectedTarget, dmState adapterv1.DisplayManagerState, planDigest string) {
	fmt.Printf("%s\n\n", outStyle.Title("Proposed fplogin installation plan"))
	fmt.Printf("  Target:          %s (%s/%s)\n", target.DisplayName, plan.AdapterID, target.InstanceID)
	fmt.Printf("  Mode:            %s\n", plan.Mode)
	fmt.Printf("  Plan SHA-256:    %s\n", planDigest)
	fmt.Printf("\n%s\n", outStyle.Title(fmt.Sprintf("Changes (%d)", len(plan.Operations))))
	for i, op := range plan.Operations {
		fmt.Print(outStyle.Para(fmt.Sprintf("  %2d. ", i+1), describeOperation(op)))
	}
	var warnings []termui.Row
	if len(dmState.ConflictingInstances) > 0 {
		warnings = append(warnings, termui.Row{Level: termui.Check, Label: "Conflicting DM", Text: strings.Join(dmState.ConflictingInstances, ", ") + " (requires separate explicit replacement approval)"})
	}
	if path := overwrittenSettings(plan.Operations); path != "" {
		warnings = append(warnings, termui.Row{Level: termui.Check, Label: "Your settings", Text: path + " will be replaced with default settings", Notes: []string{termui.Hint("Note your current values first: fplogin config show")}})
	}
	if len(warnings) > 0 {
		fmt.Printf("\n%s", outStyle.Rows(warnings))
	}
	fmt.Println()
}

// describeOperation says what an operation does in plain words. Anything it does
// not recognize keeps its kind and ID, so no operation is hidden from approval.
func describeOperation(op protocol.Operation) string {
	var p struct {
		Path        string `json:"path"`
		Destination string `json:"destination_path"`
		Package     string `json:"package_reference"`
		Service     string `json:"service_reference"`
		Enabled     any    `json:"enabled"`
		Active      any    `json:"active"`
	}
	fallback := fmt.Sprintf("[%s] %s", op.Kind, op.OperationID)
	if err := json.Unmarshal(op.Parameters, &p); err != nil {
		return fallback
	}
	enabled, hasEnabled := p.Enabled.(bool)
	active, hasActive := p.Active.(bool)
	switch {
	case op.Kind == protocol.CreateDirectory && p.Path != "":
		return "Create directory " + p.Path
	case op.Kind == protocol.WriteFileAtomic && p.Destination != "":
		return "Write " + p.Destination
	case op.Kind == protocol.RemoveOwnedFile && p.Path != "":
		return "Remove " + p.Path
	case op.Kind == protocol.InstallPackageArtifact && p.Package != "":
		return "Install package " + p.Package
	case op.Kind == protocol.RemoveOwnedPackage && p.Package != "":
		return "Remove package " + p.Package
	case op.Kind == protocol.SetServiceEnabled && p.Service != "" && hasEnabled:
		if enabled {
			return "Enable " + p.Service + " at boot"
		}
		return "Disable " + p.Service + " at boot"
	case op.Kind == protocol.SetServiceActive && p.Service != "" && hasActive:
		if active {
			return "Start " + p.Service + " now"
		}
		return "Stop " + p.Service + " now"
	}
	return fallback
}

// overwrittenSettings returns the settings file if the plan would replace its
// current content with something different.
func overwrittenSettings(operations []protocol.Operation) string {
	for _, op := range operations {
		var p struct {
			Destination string `json:"destination_path"`
			SHA256      string `json:"sha256"`
		}
		if op.Kind != protocol.WriteFileAtomic || json.Unmarshal(op.Parameters, &p) != nil || p.Destination != defaultConfigDropIn {
			continue
		}
		data, err := os.ReadFile(p.Destination)
		if err != nil {
			return ""
		}
		if sum := sha256.Sum256(data); !strings.EqualFold(hex.EncodeToString(sum[:]), p.SHA256) {
			return p.Destination
		}
	}
	return ""
}

func liveInstall(args []string) {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	artifactsDir := fs.String("artifacts-dir", "", "optional directory containing signed Arch package archives (.pkg.tar.zst/.xz + .sig) for offline package replacement")
	target := fs.String("target", "", "target DM ID or ADAPTER_ID/INSTANCE_ID")
	activate := fs.Bool("activate", false, "start sddm.service immediately (and stop active conflicting DM) instead of waiting for next boot")
	approvePlan := fs.String("approve-plan", "", "exact 64-hex SHA-256 plan digest to approve non-interactively")
	approveReplaceDM := fs.Bool("approve-replace-dm", false, "explicitly approve disabling/stopping a conflicting alternative display manager")
	setFlagUsage(fs, `Usage:
  fplogin install --dry-run [--target ADAPTER_ID/INSTANCE_ID]
  sudo fplogin install [--artifacts-dir DIR] [flags]

Preview as an ordinary user. A live install requires root and plan approval.
The flags below are for live installation; see 'fplogin install --dry-run --help' for preview flags.

Example: fplogin install --dry-run
`)
	_ = fs.Parse(args)
	if fs.NArg() != 0 {
		fs.Usage()
		os.Exit(2)
	}
	if err := requireRoot("install"); err != nil {
		fail(1, err.Error(), "To preview without making changes: fplogin install --dry-run")
	}
	var absArtifacts string
	var artifacts []cliArtifactMeta
	if *artifactsDir != "" {
		var err error
		absArtifacts, err = filepath.Abs(*artifactsDir)
		if err != nil {
			fail(1, fmt.Sprintf("install: %v", err))
		}
		artifacts, err = scanOfflineArtifacts(absArtifacts)
		if err != nil {
			fail(1, fmt.Sprintf("install: %v", err))
		}
	}
	pc, ac, err := newLiveClients()
	if err != nil {
		fail(1, fmt.Sprintf("install: %v", err))
	}
	bridge := &cliLiveBridge{
		pc:        pc,
		ac:        ac,
		artifacts: artifacts,
		activate:  *activate,
	}
	cfg := install.Config{
		AdapterDiscoverer:    ac,
		ProviderDiscoverer:   bridge,
		AdapterInvoker:       bridge,
		PlatformInvoker:      bridge,
		TargetDMID:           *target,
		DryRun:               false,
		JournalDir:           filepath.Join(systemStateRoot, "transactions"),
		ManifestPath:         filepath.Join(systemStateRoot, "manifest.json"),
		IsolatedArchiveCache: absArtifacts,
		Host:                 liveHostContext(),
		CoreVersion:          version,
		ApprovePlan: func(planDigest string, _ bool) error {
			printExecutablePlanSummary(bridge.lastPlan, bridge.selectedTgt, bridge.dmState, planDigest)
			needsReplaceApproval := len(bridge.dmState.ConflictingInstances) > 0
			if *approvePlan != "" {
				if !strings.EqualFold(strings.TrimSpace(*approvePlan), planDigest) {
					return fmt.Errorf("--approve-plan digest does not match computed plan %s", planDigest)
				}
				if needsReplaceApproval && !*approveReplaceDM {
					return fmt.Errorf("replacing conflicting display manager(s) %v requires --approve-replace-dm", bridge.dmState.ConflictingInstances)
				}
				return nil
			}
			if !termui.IsTerminal(os.Stdin) {
				extra := ""
				if needsReplaceApproval {
					extra = " --approve-replace-dm"
				}
				return fmt.Errorf("non-interactive run requires --approve-plan %s%s", planDigest, extra)
			}
			reader := bufio.NewReader(os.Stdin)
			fmt.Printf("Approve plan %s? [y/N]: ", planDigest[:12])
			ans, _ := reader.ReadString('\n')
			ans = strings.ToLower(strings.TrimSpace(ans))
			if ans != "y" && ans != "yes" {
				return errors.New("plan rejected by operator")
			}
			if needsReplaceApproval && !*approveReplaceDM {
				fmt.Printf("Type REPLACE to confirm disabling conflicting display manager(s) (%s): ", strings.Join(bridge.dmState.ConflictingInstances, ", "))
				repAns, _ := reader.ReadString('\n')
				if strings.TrimSpace(repAns) != "REPLACE" {
					return errors.New("display manager replacement rejected by operator")
				}
			}
			return nil
		},
	}

	res, err := install.Run(context.Background(), cfg)
	if err != nil {
		fail(1, fmt.Sprintf("install failed: %v", err))
	}
	fmt.Printf("%s\n\n", outStyle.Title("fplogin installation completed successfully."))
	fmt.Printf("  Transaction ID: %s\n", res.TransactionID)
	fmt.Printf("  Mode:           %s\n", res.Mode)
	fmt.Printf("  Manifest:       %s\n", res.ManifestPath)
	fmt.Printf("  Journal:        %s\n", res.JournalPath)
	fmt.Printf("\nPassword login remains available.\n%s\n", termui.Hint("Verify the reader and your enrolled prints with: fprintd-list <user>"))

	// Phase 13: Read-only, non-fatal postflight behavioral-difference report.
	runInstallPostflight(context.Background(), bridge, res, os.Stdout, os.Stderr)
}

func runUninstall(args []string) {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	modifiedPolicy := fs.String("modified-files", string(install.ModifiedFilePreserve), "policy for locally modified files: preserve, refuse, or restore")
	removeShared := fs.Bool("remove-shared-deps", false, "also remove shared dependencies (e.g. qt5-*) that were absent before installation")
	yes := fs.Bool("yes", false, "confirm uninstallation non-interactively")
	setFlagUsage(fs, `Usage: sudo fplogin uninstall [flags]

Restores the pre-fplogin baseline recorded in /var/lib/fplogin/manifest.json.
By default, locally modified files are preserved.

Example: sudo fplogin uninstall --modified-files preserve
`)
	_ = fs.Parse(args)
	if fs.NArg() != 0 {
		fs.Usage()
		os.Exit(2)
	}
	if err := requireRoot("uninstall"); err != nil {
		fail(1, err.Error())
	}
	pc, ac, err := newLiveClients()
	if err != nil {
		fail(1, fmt.Sprintf("uninstall: %v", err))
	}
	ctx := context.Background()
	host := liveHostContext()
	provider, err := discoverPackagedProvider(ctx, pc, host)
	if err != nil {
		fail(1, fmt.Sprintf("uninstall: %v", err))
	}
	bridge := &cliLiveBridge{pc: pc, ac: ac, provider: provider}

	manifestPath := filepath.Join(systemStateRoot, "manifest.json")
	if m, err := manifest.Load(manifestPath); err == nil {
		fmt.Printf("Loaded fplogin manifest (%s, target %s)\n", m.TransactionID, m.Target.DisplayName)
	}

	res, err := install.Uninstall(ctx, install.UninstallConfig{
		StateRoot:                systemStateRoot,
		ManifestPath:             manifestPath,
		JournalDir:               filepath.Join(systemStateRoot, "transactions"),
		Platform:                 bridge,
		ModifiedFiles:            install.ModifiedFilePolicy(*modifiedPolicy),
		RemoveSharedDependencies: *removeShared,
		ApproveUninstall: func(planDigest string) error {
			if *yes {
				return nil
			}
			if !termui.IsTerminal(os.Stdin) {
				return fmt.Errorf("non-interactive uninstall requires --yes (plan %s)", planDigest[:12])
			}
			reader := bufio.NewReader(os.Stdin)
			fmt.Printf("Proceed with uninstall (modified-files=%s, remove-shared-deps=%t)? [y/N]: ", *modifiedPolicy, *removeShared)
			ans, _ := reader.ReadString('\n')
			ans = strings.ToLower(strings.TrimSpace(ans))
			if ans != "y" && ans != "yes" {
				return errors.New("uninstall rejected by operator")
			}
			return nil
		},
	})
	if err != nil {
		fail(1, fmt.Sprintf("uninstall failed: %v", err))
	}
	fmt.Printf("%s\n\n", outStyle.Title("fplogin uninstallation completed successfully."))
	fmt.Printf("  Transaction ID: %s\n", res.TransactionID)
	fmt.Printf("  Journal:        %s\n", res.JournalPath)
	if len(res.PreservedFiles) > 0 {
		fmt.Printf("  Preserved:      %s\n", strings.Join(res.PreservedFiles, ", "))
	}
	if len(res.KeptSharedPackages) > 0 {
		fmt.Printf("  Kept shared:    %s\n", strings.Join(res.KeptSharedPackages, ", "))
	}
}

func runRecover(args []string) {
	fs := flag.NewFlagSet("recover", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: sudo fplogin recover\n\nReconciles any interrupted fplogin install or uninstall transaction from /var/lib/fplogin.\nRequires root; run after an interrupted transaction before attempting another install or uninstall.\n")
	}
	_ = fs.Parse(args)
	if fs.NArg() != 0 {
		fs.Usage()
		os.Exit(2)
	}
	if err := requireRoot("recover"); err != nil {
		fail(1, err.Error())
	}
	pc, ac, err := newLiveClients()
	if err != nil {
		fail(1, fmt.Sprintf("recover: %v", err))
	}
	ctx := context.Background()
	host := liveHostContext()
	provider, err := discoverPackagedProvider(ctx, pc, host)
	if err != nil {
		fail(1, fmt.Sprintf("recover: %v", err))
	}
	bridge := &cliLiveBridge{pc: pc, ac: ac, provider: provider}

	if err := install.RecoverPending(ctx, systemStateRoot, nil, bridge); err != nil {
		fail(1, fmt.Sprintf("recover failed: %v", err))
	}
	fmt.Println(outStyle.Title("Recovery completed cleanly."))
}
