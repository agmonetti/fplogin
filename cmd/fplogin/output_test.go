package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"fplogin/internal/core/selection"
	"fplogin/internal/protocol"
	adapterv1 "fplogin/internal/protocol/adapter/v1"
	platformv1 "fplogin/internal/protocol/platform/v1"
	"fplogin/internal/termui"
)

func TestPrintError(t *testing.T) {
	var b bytes.Buffer
	printError(&b, termui.Style{}, "it failed", "try this")
	if got, want := b.String(), "Error: it failed\n  → try this\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestDescribeOperationNeverHidesAnOperation(t *testing.T) {
	for _, tc := range []struct {
		kind   protocol.OperationKind
		params string
		want   string
	}{
		{protocol.WriteFileAtomic, `{"destination_path":"/etc/x.conf"}`, "Write /etc/x.conf"},
		{protocol.InstallPackageArtifact, `{"package_reference":"fprintd"}`, "Install package fprintd"},
		{protocol.SetServiceEnabled, `{"service_reference":"gdm.service","enabled":false}`, "Disable gdm.service at boot"},
		{protocol.SetServiceActive, `{"service_reference":"sddm.service","active":true}`, "Start sddm.service now"},
		{protocol.SetServiceActive, `{"service_reference":"sddm.service"}`, "[set_service_active] op-1"},
		{protocol.RestoreServiceState, `{"service_reference":"sddm.service","enabled":"yes","active":"no"}`, "[restore_service_state] op-1"},
		{"future_kind", `{"path":"/x"}`, "[future_kind] op-1"},
		{protocol.WriteFileAtomic, `not json`, "[write_file_atomic] op-1"},
	} {
		op := protocol.Operation{OperationID: "op-1", Kind: tc.kind, Parameters: json.RawMessage(tc.params)}
		if got := describeOperation(op); got != tc.want {
			t.Errorf("%s %s: got %q, want %q", tc.kind, tc.params, got, tc.want)
		}
	}
}

func TestDescribeChange(t *testing.T) {
	for _, tc := range []struct {
		change adapterv1.PreviewChange
		want   string
	}{
		{adapterv1.PreviewChange{Action: "install_package", Resource: "fprintd", Detail: "required dependency"}, "Install package fprintd: required dependency"},
		{adapterv1.PreviewChange{Action: "create_file", Resource: "/etc/x", Detail: "[General]\nA=true\n"}, "Create file /etc/x: [General] A=true"},
		{adapterv1.PreviewChange{Action: "stop_service", Resource: "gdm.service"}, "Stop gdm.service"},
		{adapterv1.PreviewChange{Action: "future_action", Resource: "thing"}, "future_action thing"},
	} {
		if got := describeChange(tc.change); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

func TestExplainNoTargetKeepsTheOriginalError(t *testing.T) {
	facts := func(installed string) adapterv1.PreflightFacts {
		return adapterv1.PreflightFacts{Packages: []platformv1.PackageCandidate{{PackageReference: patchedPackage, Installed: installed, Version: json.RawMessage(`"0.21.0-6"`)}}}
	}
	noTarget := selection.NoCompatibleError{Reason: "no_compatible_adapter", Message: "no compatible target"}
	var explained alreadyInstalledError
	if err := explainNoTarget(noTarget, facts("yes")); !errors.As(err, &explained) || explained.version != "0.21.0-6" ||
		!errors.Is(err, selection.ErrNoCompatibleTarget) || !strings.Contains(err.Error(), noTarget.Error()) {
		t.Fatalf("expected an explained error that keeps its cause: %#v", err)
	}
	if err := explainNoTarget(noTarget, facts("no")); errors.As(err, &explained) {
		t.Fatalf("package is not installed: %v", err)
	}
	if err := explainNoTarget(errors.New("other"), facts("yes")); errors.As(err, &explained) {
		t.Fatalf("unrelated errors must not be explained: %v", err)
	}
	if err := explainNoTarget(nil, facts("yes")); err != nil {
		t.Fatalf("success must stay a success: %v", err)
	}
}
