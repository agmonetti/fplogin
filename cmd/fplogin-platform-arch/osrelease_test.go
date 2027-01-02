package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOSReleaseIDAcceptsArchDerivatives(t *testing.T) {
	for content, want := range map[string]string{
		"ID=arch\n":                        "arch",
		"ID=cachyos\nID_LIKE=arch\n":       "arch",
		"ID_LIKE=\"foo arch\"\nID=other\n": "arch",
		"ID=ubuntu\nID_LIKE=debian\n":      "ubuntu",
		"ID=x\nID_LIKE=archish\n":          "x",
	} {
		path := filepath.Join(t.TempDir(), "os-release")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := osReleaseID(path); err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", content, got, err, want)
		}
	}
}
