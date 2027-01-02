package main

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	"fplogin/internal/protocol"
	v1 "fplogin/internal/protocol/platform/v1"
)

func TestOnlyPackageOperationsNeedTrustRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("relies on the root check to stop before any change")
	}
	for _, dir := range []string{systemTrust, labTrust} {
		if _, err := os.Lstat(dir); err == nil {
			t.Skipf("%s exists on this host", dir)
		}
	}
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tc := range []struct {
		kind         protocol.OperationKind
		params, comp string
		want         string
	}{
		{protocol.SetServiceEnabled, `{"service_reference":"sddm.service","enabled":true}`, `{"kind":"set_service_enabled","service_reference":"sddm.service","enabled":true}`, "mutation_failed"},
		{protocol.SetServiceActive, `{"service_reference":"sddm.service","active":true}`, `{"kind":"set_service_active","service_reference":"sddm.service","active":true}`, "mutation_failed"},
		{protocol.InstallPackageArtifact, `{"package_reference":"sddm-fplogin","artifact_id":"sddm-fplogin","sha256":"` + digest + `"}`, `{"kind":"remove_package","package_reference":"sddm-fplogin"}`, "unsupported_operation"},
	} {
		payload, err := json.Marshal(v1.ApplyOperationPayload{Operation: protocol.Operation{
			OperationID: "op", Kind: tc.kind, Dependencies: []string{}, Preconditions: []json.RawMessage{},
			ExpectedBefore: protocol.Object{}, ExpectedAfter: protocol.Object{},
			Parameters: json.RawMessage(tc.params), Compensation: json.RawMessage(tc.comp),
		}})
		if err != nil {
			t.Fatal(err)
		}
		req := v1.Request{Operation: "ApplyOperation", Payload: payload}
		req.Context.Root = "/"
		_, err = applyLab(req)
		var got *opError
		if !errors.As(err, &got) || got.code != tc.want {
			t.Errorf("%s: got %v, want %s", tc.kind, err, tc.want)
		}
	}
}
