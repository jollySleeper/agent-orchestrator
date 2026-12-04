package opencodev2

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/aoagents/agent-orchestrator/backend/internal/ports"
)

func TestOpenCodeConfigAuthStatusRecognizesJSONCProviders(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("OPENCODE_CONFIG", "")

	cfgDir := filepath.Join(home, ".config", "opencode")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	jsonc := `{
		// Custom gateway provider with URL containing // slashes
		"providers": {
			"custom-gateway": {
				"settings": {
					"baseURL": "https://gateway.example/v1",
					"apiKey": "cfg-key-123",
				},
			},
		},
	}`
	if err := os.WriteFile(filepath.Join(cfgDir, "opencode.jsonc"), []byte(jsonc), 0o600); err != nil {
		t.Fatal(err)
	}

	status, ok := opencodeConfigAuthStatus(context.Background())
	if !ok || status != ports.AgentAuthStatusConfigured {
		t.Fatalf("opencodeConfigAuthStatus() = (%q, %v), want (%q, true)", status, ok, ports.AgentAuthStatusConfigured)
	}
}

func TestOpenCodeConfigAuthStatusIgnoresEmptyProviders(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("OPENCODE_CONFIG", "")

	cfgDir := filepath.Join(home, ".config", "opencode")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "opencode.jsonc"), []byte(`{"providers":{"custom":{"settings":{"baseURL":"https://gateway.example"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if status, ok := opencodeConfigAuthStatus(context.Background()); ok || status != ports.AgentAuthStatusUnknown {
		t.Fatalf("opencodeConfigAuthStatus() = (%q, %v), want (unknown, false)", status, ok)
	}
}
