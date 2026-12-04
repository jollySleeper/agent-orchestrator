package opencodev2

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/aoagents/agent-orchestrator/backend/internal/adapters/agent/authprobe"
	"github.com/aoagents/agent-orchestrator/backend/internal/domain"
	"github.com/aoagents/agent-orchestrator/backend/internal/ports"
)

func opencodeConfigAuthStatus(ctx context.Context) (ports.AgentAuthStatus, bool) {
	for _, path := range opencodeConfigPaths() {
		if ctx.Err() != nil {
			return ports.AgentAuthStatusUnknown, false
		}
		if hasConfiguredProviderCredential(path) {
			ports.RecordAuthEvidence(ctx, authprobe.FileSource(path).WithMethod(domain.AgentAccountMethodAPIKey))
			return ports.AgentAuthStatusConfigured, true
		}
	}
	return ports.AgentAuthStatusUnknown, false
}

func opencodeConfigPaths() []string {
	var paths []string
	if explicit := strings.TrimSpace(os.Getenv("OPENCODE_CONFIG")); explicit != "" {
		paths = append(paths, explicit)
	}
	configBase := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
	if configBase == "" {
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			configBase = filepath.Join(home, ".config")
		}
	}
	if configBase != "" {
		dir := filepath.Join(configBase, "opencode")
		paths = append(paths, filepath.Join(dir, "opencode.jsonc"), filepath.Join(dir, "opencode.json"))
	}
	return paths
}

func hasConfiguredProviderCredential(path string) bool {
	f, err := os.Open(path) //nolint:gosec // standard user OpenCode configuration path
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(raw) > limit {
		return false
	}

	cleaned := stripJSONC(raw)
	type providerSettings struct {
		APIKey string `json:"apiKey"`
	}
	type providerEntry struct {
		Settings providerSettings `json:"settings"`
		Options  providerSettings `json:"options"`
	}
	var cfg struct {
		Providers map[string]providerEntry `json:"providers"`
		Provider  map[string]providerEntry `json:"provider"`
	}
	if json.Unmarshal(cleaned, &cfg) != nil {
		return false
	}
	for _, group := range []map[string]providerEntry{cfg.Providers, cfg.Provider} {
		for _, entry := range group {
			if strings.TrimSpace(entry.Settings.APIKey) != "" || strings.TrimSpace(entry.Options.APIKey) != "" {
				return true
			}
		}
	}
	return false
}

// stripJSONC removes // and /* */ comments outside string literals and strips
// trailing commas before } or ] so encoding/json can unmarshal JSONC files.
func stripJSONC(src []byte) []byte {
	out := make([]byte, 0, len(src))
	inString := false
	escaped := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				i += 2
				for i < len(src) && src[i] != '\n' {
					i++
				}
				if i < len(src) {
					out = append(out, '\n')
				}
				continue
			}
			if src[i+1] == '*' {
				i += 2
				for i+1 < len(src) && (src[i] != '*' || src[i+1] != '/') {
					i++
				}
				i++
				continue
			}
		}
		out = append(out, c)
	}

	// Remove trailing commas before } or ].
	final := make([]byte, 0, len(out))
	inString = false
	escaped = false
	for i := 0; i < len(out); i++ {
		c := out[i]
		if inString {
			final = append(final, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			final = append(final, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(out) && (out[j] == ' ' || out[j] == '\t' || out[j] == '\r' || out[j] == '\n') {
				j++
			}
			if j < len(out) && (out[j] == '}' || out[j] == ']') {
				continue
			}
		}
		final = append(final, c)
	}
	return final
}
