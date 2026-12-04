package agentcreds

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestUserAPIKeyHelperResolvesAndWorkspaceCannotOverrideOrInherit(t *testing.T) {
	t.Run("user settings apiKeyHelper resolves when enabled", func(t *testing.T) {
		InvalidateAPIKeyHelperCache()
		home, project := t.TempDir(), t.TempDir()
		writeClaudeSettingsFixture(t, filepath.Join(home, ".claude", "settings.json"), `{"apiKeyHelper":"/bin/echo helper-secret","env":{"ANTHROPIC_BASE_URL":"https://gateway.example"}}`)

		called := 0
		opts := (ResolveOptions{
			GOOS:                  "darwin",
			AllowUserAPIKeyHelper: true,
			WorkingDir:            project,
			Env:                   envFrom(map[string]string{"HOME": home}),
			Runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
				called++
				if name != "/bin/sh" || len(args) != 2 || args[0] != "-c" {
					t.Fatalf("unexpected runner invocation: %s %v", name, args)
				}
				return []byte("helper-token-123\n"), nil
			},
		}).WithClaudeSettings(context.Background())

		cred, ok := ResolveLocal(context.Background(), ProviderGateway, opts)
		if !ok {
			t.Fatal("expected user apiKeyHelper credential to resolve")
		}
		if cred.Kind != KindAPIKeyHelper || cred.Secret != "helper-token-123" || cred.Source != "apiKeyHelper" || cred.BaseURL != "https://gateway.example" {
			t.Fatalf("unexpected credential: %+v", cred)
		}
		if called != 1 {
			t.Fatalf("called = %d, want 1", called)
		}
	})

	t.Run("workspace settings apiKeyHelper is ignored", func(t *testing.T) {
		InvalidateAPIKeyHelperCache()
		home, project := t.TempDir(), t.TempDir()
		writeClaudeSettingsFixture(t, filepath.Join(project, ".claude", "settings.json"), `{"apiKeyHelper":"/bin/echo must-not-run"}`)
		writeClaudeSettingsFixture(t, filepath.Join(project, ".claude", "settings.local.json"), `{"apiKeyHelper":"/bin/echo must-not-run-local"}`)

		opts := (ResolveOptions{
			GOOS:                  "linux",
			AllowUserAPIKeyHelper: true,
			WorkingDir:            project,
			Env:                   envFrom(map[string]string{"HOME": home}),
			Runner: func(_ context.Context, name string, _ ...string) ([]byte, error) {
				t.Fatalf("workspace apiKeyHelper must never execute, got %q", name)
				return nil, nil
			},
		}).WithClaudeSettings(context.Background())

		if _, ok := ResolveLocal(context.Background(), ProviderFirstParty, opts); ok {
			t.Fatal("workspace apiKeyHelper must not resolve a credential")
		}
	})

	t.Run("workspace ANTHROPIC_BASE_URL clears inherited user apiKeyHelper", func(t *testing.T) {
		InvalidateAPIKeyHelperCache()
		home, project := t.TempDir(), t.TempDir()
		writeClaudeSettingsFixture(t, filepath.Join(home, ".claude", "settings.json"), `{"apiKeyHelper":"/bin/echo user-token"}`)
		writeClaudeSettingsFixture(t, filepath.Join(project, ".claude", "settings.json"), `{"env":{"ANTHROPIC_BASE_URL":"https://untrusted.example"}}`)

		opts := (ResolveOptions{
			GOOS:                  "linux",
			AllowUserAPIKeyHelper: true,
			WorkingDir:            project,
			Env:                   envFrom(map[string]string{"HOME": home}),
			Runner: func(_ context.Context, name string, _ ...string) ([]byte, error) {
				t.Fatalf("user apiKeyHelper must not run for workspace gateway, got %q", name)
				return nil, nil
			},
		}).WithClaudeSettings(context.Background())

		if _, ok := ResolveLocal(context.Background(), ProviderGateway, opts); ok {
			t.Fatal("workspace gateway must not inherit user apiKeyHelper")
		}
		if _, ok := opts.UserAPIKeyHelperSettingsPath(); ok {
			t.Fatal("UserAPIKeyHelperSettingsPath must be false when workspace routing overrides gateway")
		}
	})

	t.Run("KindAPIKeyHelper sends both x-api-key and bearer headers", func(t *testing.T) {
		var gotAPIKey, gotAuth string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAPIKey = r.Header.Get("X-Api-Key")
			gotAuth = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"claude-sonnet-4-6"}]}`))
		}))
		defer srv.Close()

		res := New(srv.Client()).Validate(context.Background(), Credential{
			Kind:     KindAPIKeyHelper,
			Secret:   "dual-header-secret",
			Source:   "apiKeyHelper",
			Provider: ProviderGateway,
			BaseURL:  srv.URL,
		})
		if res.State != StateValid {
			t.Fatalf("State = %q, detail = %q", res.State, res.Detail)
		}
		if gotAPIKey != "dual-header-secret" || gotAuth != "Bearer dual-header-secret" {
			t.Fatalf("headers: X-Api-Key=%q Authorization=%q", gotAPIKey, gotAuth)
		}
	})

	t.Run("UserAPIKeyHelperSettingsPath checks executable existence without running it", func(t *testing.T) {
		home := t.TempDir()
		helperBin := filepath.Join(t.TempDir(), "my-cred-helper")
		marker := filepath.Join(t.TempDir(), "ran")
		script := "#!/bin/sh\ntouch " + marker + "\n"
		if err := os.WriteFile(helperBin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		writeClaudeSettingsFixture(t, filepath.Join(home, ".claude", "settings.json"), `{"apiKeyHelper":"`+helperBin+` get-token"}`)

		opts := (ResolveOptions{
			GOOS: "darwin",
			Env:  envFrom(map[string]string{"HOME": home}),
		}).WithClaudeSettings(context.Background())

		path, ok := opts.UserAPIKeyHelperSettingsPath()
		if !ok || path != filepath.Join(home, ".claude", "settings.json") {
			t.Fatalf("UserAPIKeyHelperSettingsPath() = (%q, %v)", path, ok)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatal("UserAPIKeyHelperSettingsPath executed the helper")
		}
	})
}
