package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckWintunRuntimeRequiresNonEmptySideBySideDLL(t *testing.T) {
	directory := t.TempDir()
	if err := checkWintunRuntime(directory); err == nil || !strings.Contains(err.Error(), "wintun.dll") {
		t.Fatalf("missing runtime should produce an actionable error, got %v", err)
	}

	dllPath := filepath.Join(directory, "wintun.dll")
	if err := os.WriteFile(dllPath, []byte{1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkWintunRuntime(directory); err != nil {
		t.Fatalf("non-empty side-by-side runtime was rejected: %v", err)
	}

	if err := os.WriteFile(dllPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkWintunRuntime(directory); err == nil || !strings.Contains(err.Error(), "non-empty regular file") {
		t.Fatalf("empty runtime should be rejected, got %v", err)
	}
}
