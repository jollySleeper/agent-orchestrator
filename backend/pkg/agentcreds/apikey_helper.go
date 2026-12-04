package agentcreds

import (
	"bytes"
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	aoprocess "github.com/aoagents/agent-orchestrator/backend/internal/process"
)

const (
	apiKeyHelperTimeout  = 10 * time.Second
	apiKeyHelperCacheTTL = 30 * time.Second
)

type apiKeyHelperCacheEntry struct {
	token     string
	expiresAt time.Time
}

var (
	apiKeyHelperCacheMu sync.Mutex
	apiKeyHelperCache   = map[string]apiKeyHelperCacheEntry{}
)

// InvalidateAPIKeyHelperCache drops any cached user apiKeyHelper tokens.
func InvalidateAPIKeyHelperCache() {
	apiKeyHelperCacheMu.Lock()
	clear(apiKeyHelperCache)
	apiKeyHelperCacheMu.Unlock()
}

// UserAPIKeyHelperSettingsPath returns the user-level settings.json path when
// a user-scoped apiKeyHelper is configured and its leading executable resolves.
func (o ResolveOptions) UserAPIKeyHelperSettingsPath() (string, bool) {
	if o.DisableStoredCredentials {
		return "", false
	}
	helper := strings.TrimSpace(o.userAPIKeyHelper)
	if helper == "" {
		return "", false
	}
	exe := firstCommandToken(helper)
	if exe == "" {
		return "", false
	}
	if _, err := exec.LookPath(exe); err != nil {
		return "", false
	}
	dir, err := claudeConfigDir(o)
	if err != nil {
		return "", false
	}
	return filepath.Join(dir, "settings.json"), true
}

func readUserAPIKeyHelper(ctx context.Context, opts ResolveOptions) (string, bool) {
	helper := strings.TrimSpace(opts.userAPIKeyHelper)
	if helper == "" || opts.DisableStoredCredentials || !opts.AllowUserAPIKeyHelper {
		return "", false
	}

	cacheKey := ""
	if opts.Runner == nil {
		dir, _ := claudeConfigDir(opts)
		cacheKey = dir + "\x00" + helper
		now := time.Now()
		apiKeyHelperCacheMu.Lock()
		entry, hit := apiKeyHelperCache[cacheKey]
		if hit && now.Before(entry.expiresAt) {
			apiKeyHelperCacheMu.Unlock()
			return entry.token, true
		}
		apiKeyHelperCacheMu.Unlock()
	}

	probeCtx, cancel := context.WithTimeout(ctx, apiKeyHelperTimeout)
	defer cancel()

	shell, flag := "/bin/sh", "-c"
	if opts.goos() == "windows" {
		shell, flag = "cmd", "/c"
	}

	var out []byte
	var err error
	if opts.Runner != nil {
		out, err = opts.Runner(probeCtx, shell, flag, helper)
	} else {
		exe := firstCommandToken(helper)
		if exe == "" {
			return "", false
		}
		if _, lookErr := exec.LookPath(exe); lookErr != nil {
			return "", false
		}
		cmd := aoprocess.CommandContext(probeCtx, shell, flag, helper)
		var stdout bytes.Buffer
		cmd.Stdout = &stdout
		err = cmd.Run()
		out = stdout.Bytes()
	}
	if err != nil || probeCtx.Err() != nil {
		return "", false
	}
	token := strings.TrimSpace(string(out))
	if !isSinglePrintableToken(token) {
		return "", false
	}

	if cacheKey != "" {
		apiKeyHelperCacheMu.Lock()
		apiKeyHelperCache[cacheKey] = apiKeyHelperCacheEntry{
			token:     token,
			expiresAt: time.Now().Add(apiKeyHelperCacheTTL),
		}
		apiKeyHelperCacheMu.Unlock()
	}
	return token, true
}

func firstCommandToken(command string) string {
	s := strings.TrimSpace(command)
	if s == "" {
		return ""
	}
	if s[0] == '"' || s[0] == '\'' {
		quote := s[0]
		end := strings.IndexByte(s[1:], quote)
		if end < 0 {
			return ""
		}
		return strings.TrimSpace(s[1 : 1+end])
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func isSinglePrintableToken(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] <= ' ' || value[i] >= 0x7f {
			return false
		}
	}
	return true
}
