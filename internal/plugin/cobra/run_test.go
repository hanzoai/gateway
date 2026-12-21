package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveConfigFile(t *testing.T) {
	origCfg := cfgFile
	t.Cleanup(func() { cfgFile = origCfg })

	// Explicit -c wins over env and defaults.
	cfgFile = "/explicit/gateway.json"
	t.Setenv("GATEWAY_CONFIG", "/env/gateway.json")
	if got := resolveConfigFile(); got != "/explicit/gateway.json" {
		t.Fatalf("explicit cfgFile: got %q", got)
	}

	// GATEWAY_CONFIG wins when -c is empty.
	cfgFile = ""
	if got := resolveConfigFile(); got != "/env/gateway.json" {
		t.Fatalf("GATEWAY_CONFIG: got %q", got)
	}

	// Local ./gateway.json fallback in working directory.
	t.Setenv("GATEWAY_CONFIG", "")
	tmp := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll("configs/example", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("configs", "example", "gateway.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := resolveConfigFile(); got != "configs/example/gateway.json" {
		t.Fatalf("example fallback: got %q", got)
	}

	if err := os.WriteFile("gateway.json", []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := resolveConfigFile(); got != "gateway.json" {
		t.Fatalf("local gateway.json fallback: got %q", got)
	}
}
