package auth

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
)

// BindCodexSIWC explicitly replaces the SIWC partition of an existing file-backed
// Codex registration. Unlike ordinary persistence, a failed write never publishes
// credentials. expectedEpoch and expectedAccount must match the registration captured before OAuth.
func (m *Manager) BindCodexSIWC(ctx context.Context, id string, expectedEpoch uint64, expectedAccount string, tokenData *codex.CodexSIWCTokenData) (*Auth, error) {
	if m == nil || strings.TrimSpace(id) == "" || expectedEpoch == 0 || tokenData == nil || strings.TrimSpace(tokenData.AccessToken) == "" || strings.TrimSpace(tokenData.RefreshToken) == "" || strings.TrimSpace(tokenData.ClientID) == "" {
		return nil, fmt.Errorf("bind SIWC: invalid target or token data")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	release, err := m.lockAuthMutationContext(ctx, id)
	if err != nil {
		return nil, err
	}
	defer release()
	m.mu.RLock()
	base := m.auths[id].Clone()
	m.mu.RUnlock()
	if base == nil || base.RegistrationEpoch != expectedEpoch || !strings.EqualFold(strings.TrimSpace(base.Provider), "codex") || !codexBindingHasOuter(base.Metadata) {
		return nil, fmt.Errorf("bind SIWC: target is missing, changed, or not a Codex OAuth credential")
	}
	path, err := m.codexBindingPath(base)
	if err != nil {
		return nil, err
	}
	var committed *Auth
	cooldownChanged := false
	err = codex.WithFileLock(path, func() error {
		if errCtx := ctx.Err(); errCtx != nil {
			return errCtx
		}
		checkedPath, errPath := m.codexBindingPath(base)
		if errPath != nil || checkedPath != path {
			return fmt.Errorf("bind SIWC: backing file changed")
		}
		info, errStat := os.Lstat(path)
		if errStat != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("bind SIWC: backing file is not a regular file")
		}
		data, errRead := os.ReadFile(path)
		if errRead != nil {
			return fmt.Errorf("bind SIWC: read backing file: %w", errRead)
		}
		var disk map[string]any
		if json.Unmarshal(data, &disk) != nil || !codexBindingHasOuter(disk) {
			return fmt.Errorf("bind SIWC: invalid Codex OAuth file")
		}
		kind, _ := disk["type"].(string)
		if !strings.EqualFold(strings.TrimSpace(kind), "codex") {
			return fmt.Errorf("bind SIWC: backing file type changed")
		}
		if account, _ := base.Metadata["account_id"].(string); account != expectedAccount || (account != "" && disk["account_id"] != account) || (account == "" && disk["account_id"] != nil && disk["account_id"] != "") {
			return fmt.Errorf("bind SIWC: backing account changed")
		}
		// Keep arbitrary disk values (including large JSON numbers) losslessly. Only
		// the two explicitly bound fields are replaced; no metadata normalization runs.
		var raw map[string]json.RawMessage
		if errJSON := json.Unmarshal(data, &raw); errJSON != nil {
			return errJSON
		}
		replacement := tokenData.ToMap()
		siwc, errJSON := json.Marshal(replacement)
		if errJSON != nil {
			return errJSON
		}
		out := make(map[string]any, len(raw)+2)
		for key, value := range raw {
			out[key] = value
		}
		out["siwc"] = json.RawMessage(siwc)
		out["use_siwc"] = true
		if errCtx := ctx.Err(); errCtx != nil {
			return errCtx
		}
		latestInfo, errStat := os.Lstat(path)
		if errStat != nil || !os.SameFile(info, latestInfo) {
			return fmt.Errorf("bind SIWC: backing file changed during binding")
		}
		latestData, errReadLatest := os.ReadFile(path)
		if errReadLatest != nil || !bytes.Equal(data, latestData) {
			return fmt.Errorf("bind SIWC: backing file changed during binding")
		}
		if errWrite := codex.WriteJSONFileAtomic(path, out); errWrite != nil {
			return fmt.Errorf("bind SIWC: persist binding: %w", errWrite)
		}
		disk["siwc"] = replacement
		disk["use_siwc"] = true
		// The mutation gate fences Delete, reload, and refresh publication. Clone
		// only now so counters and request-time runtime changes during I/O survive.
		m.mu.Lock()
		current := m.auths[id]
		if current == nil || current.RegistrationEpoch != expectedEpoch {
			m.mu.Unlock()
			return fmt.Errorf("bind SIWC: registration changed before publication")
		}
		updated := current.Clone()
		updated.Metadata = disk
		updated.Storage = nil
		updated.CodexRefreshPatch = nil
		// The file owns this toggle; stale attribute overrides must not mask it
		// or prevent a later file edit from disabling SIWC.
		delete(updated.Attributes, "use_siwc")
		if disabled, ok := disk["disabled"].(bool); ok {
			updated.Disabled = disabled
		}
		if updated.Disabled {
			updated.Status = StatusDisabled
		} else if updated.Status == StatusDisabled {
			updated.Status = StatusActive
		}
		now := time.Now()
		if !updated.Disabled {
			applyPreservedRejectedTokens(current, updated, false)
			if updated.RejectedAccessToken == "" || authAccessToken(updated) != updated.RejectedAccessToken {
				updated.RefreshFailures = 0
				updated.NextRefreshAfter = time.Time{}
				if hasUnauthorizedAuthFailure(current) ||
					(updated.LastError != nil && (isUnauthorizedError(updated.LastError) || isInvalidGrantResultError(updated.LastError))) ||
					(updated.Unavailable && !updated.NextRetryAfter.After(now) && !updated.Quota.NextRecoverAt.After(now)) {
					updated.Unavailable = false
					updated.LastError = nil
					updated.StatusMessage = ""
					updated.Status = StatusActive
					updated.NextRetryAfter = time.Time{}
					cooldownChanged = true
				}
				clearUnauthorizedModelStates(updated, now)
			}
			// The helper can clear errors while preserving a model quota block.
			if len(updated.ModelStates) > 0 {
				cooldownChanged = true
			}
			if current.Quota.Exceeded && (current.Quota.NextRecoverAt.IsZero() || current.Quota.NextRecoverAt.After(now)) {
				updated.Quota = current.Quota.Clone()
				updated.Unavailable = current.Unavailable
				updated.NextRetryAfter = current.NextRetryAfter
				updated.Status = current.Status
			}
		}
		updated.Generation++
		updated.CredentialVersion = max(current.CredentialVersion, 1) + 1
		updated.UpdatedAt = now
		updated.ClearFileSnapshot()
		m.auths[id] = updated
		m.notifyAuthChangeLocked(id)
		committed = updated.Clone()
		m.mu.Unlock()
		return nil
	})
	if err != nil {
		return nil, err
	}
	release()
	m.finishAuthUpdate(ctx, committed, cooldownChanged)
	return committed, nil
}

func codexBindingHasOuter(metadata map[string]any) bool {
	access, _ := metadata["access_token"].(string)
	refresh, _ := metadata["refresh_token"].(string)
	return strings.TrimSpace(access) != "" && strings.TrimSpace(refresh) != ""
}

// Resolve confinement again at commit, not just when the management flow starts.
func (m *Manager) codexBindingPath(auth *Auth) (string, error) {
	source := strings.ToLower(authAttribute(auth, AttributeSource))
	if auth == nil || auth.AuthSourceKind() != AuthSourceFile || source == AuthSourceConfig || strings.HasPrefix(source, AuthSourceConfig+":") || auth.AuthKind() != AuthKindOAuth {
		return "", fmt.Errorf("bind SIWC: target is not a file-backed OAuth credential")
	}
	cfg, _ := m.runtimeConfig.Load().(*config.Config)
	if cfg == nil || strings.TrimSpace(cfg.AuthDir) == "" {
		return "", fmt.Errorf("bind SIWC: auth directory is not configured")
	}
	authDir, err := util.ResolveAuthDir(cfg.AuthDir)
	if err != nil {
		return "", fmt.Errorf("bind SIWC: resolve auth directory: %w", err)
	}
	authDir, err = filepath.Abs(authDir)
	if err != nil {
		return "", err
	}
	root, err := filepath.EvalSymlinks(authDir)
	if err != nil {
		return "", fmt.Errorf("bind SIWC: invalid auth directory")
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return "", err
	}
	path := strings.TrimSpace(auth.Attributes["path"])
	if path == "" {
		path = strings.TrimSpace(auth.Attributes["source"])
	}
	if path != "" && !filepath.IsAbs(path) {
		path, err = filepath.Abs(path)
		if err != nil {
			return "", err
		}
	}
	if path == "" && strings.TrimSpace(auth.FileName) != "" {
		fileName := strings.TrimSpace(auth.FileName)
		if filepath.IsAbs(fileName) {
			path = fileName
		} else {
			path = filepath.Join(root, fileName)
		}
	}
	if path == "" {
		return "", fmt.Errorf("bind SIWC: target is not file-backed")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("bind SIWC: backing file is missing or inaccessible")
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(root, resolved)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("bind SIWC: backing file is outside auth directory")
	}
	// Reject final-component symlinks rather than replacing their targets.
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("bind SIWC: backing file is not regular")
	}
	return resolved, nil
}

// CreateCodexSIWC persists and publishes a standalone Sign in with ChatGPT (SIWC)
// Codex credential file under cfg.AuthDir without requiring outer Codex OAuth tokens.
// If the canonical standalone SIWC file already exists, non-credential settings are
// preserved while the SIWC partition and identity fields are updated atomically.
func (m *Manager) CreateCodexSIWC(ctx context.Context, tokenData *codex.CodexSIWCTokenData, proxyURL string) (*Auth, error) {
	if m == nil || tokenData == nil || strings.TrimSpace(tokenData.AccessToken) == "" || strings.TrimSpace(tokenData.RefreshToken) == "" || strings.TrimSpace(tokenData.ClientID) == "" {
		return nil, fmt.Errorf("create SIWC: invalid token data")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cfg, _ := m.runtimeConfig.Load().(*config.Config)
	if cfg == nil || strings.TrimSpace(cfg.AuthDir) == "" {
		return nil, fmt.Errorf("create SIWC: auth directory is not configured")
	}
	if cfg.Home.Enabled {
		return nil, fmt.Errorf("create SIWC: standalone SIWC login is not supported in Home mode")
	}
	authDir, errResolve := util.ResolveAuthDir(cfg.AuthDir)
	if errResolve != nil {
		return nil, fmt.Errorf("create SIWC: resolve auth directory: %w", errResolve)
	}
	if errMkdir := os.MkdirAll(authDir, 0o700); errMkdir != nil {
		return nil, fmt.Errorf("create SIWC: create auth directory: %w", errMkdir)
	}
	authDir, errAbs := filepath.Abs(authDir)
	if errAbs != nil {
		return nil, errAbs
	}
	root, errReal := filepath.EvalSymlinks(authDir)
	if errReal != nil {
		return nil, fmt.Errorf("create SIWC: invalid auth directory")
	}
	root, errAbs = filepath.Abs(root)
	if errAbs != nil {
		return nil, errAbs
	}

	identity := codex.ExtractSIWCIdentity(tokenData)
	fileName := codex.SIWCCredentialFileName(identity.Email, identity.PlanType, identity.IdentityKey(tokenData.ClientID, tokenData.DeviceID))
	path := filepath.Join(root, fileName)
	relative, errRel := filepath.Rel(root, path)
	if errRel != nil || relative == "." || relative == ".." || filepath.IsAbs(relative) || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("create SIWC: credential path escapes auth directory")
	}

	id := fileName
	release, errLock := m.lockAuthMutationContext(ctx, id)
	if errLock != nil {
		return nil, errLock
	}
	defer release()

	trimmedProxy := strings.TrimSpace(proxyURL)
	var committed *Auth
	cooldownChanged := false
	errPersist := codex.WithFileLock(path, func() error {
		if errCtx := ctx.Err(); errCtx != nil {
			return errCtx
		}
		replacement := tokenData.ToMap()
		siwcRaw, errJSON := json.Marshal(replacement)
		if errJSON != nil {
			return errJSON
		}

		var disk map[string]any
		var out map[string]any
		if info, errLstat := os.Lstat(path); errLstat == nil {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("create SIWC: backing file is not regular")
			}
			data, errRead := os.ReadFile(path)
			if errRead != nil {
				return fmt.Errorf("create SIWC: read existing file: %w", errRead)
			}
			if json.Unmarshal(data, &disk) != nil || disk == nil {
				return fmt.Errorf("create SIWC: invalid existing credential JSON")
			}
			if kind, _ := disk["type"].(string); strings.TrimSpace(kind) != "" && !strings.EqualFold(strings.TrimSpace(kind), "codex") {
				return fmt.Errorf("create SIWC: existing file is not a codex credential")
			}
			var raw map[string]json.RawMessage
			if errRaw := json.Unmarshal(data, &raw); errRaw != nil {
				return errRaw
			}
			out = make(map[string]any, len(raw)+6)
			for key, value := range raw {
				out[key] = value
			}
		} else if os.IsNotExist(errLstat) {
			disk = make(map[string]any, 6)
			out = make(map[string]any, 6)
		} else {
			return fmt.Errorf("create SIWC: stat backing file: %w", errLstat)
		}

		out["type"] = "codex"
		out["use_siwc"] = true
		out["siwc"] = json.RawMessage(siwcRaw)
		disk["type"] = "codex"
		disk["use_siwc"] = true
		disk["siwc"] = replacement
		if identity.Email != "" {
			out["email"] = identity.Email
			disk["email"] = identity.Email
		}
		if identity.AccountID != "" {
			out["account_id"] = identity.AccountID
			disk["account_id"] = identity.AccountID
		}
		if identity.PlanType != "" {
			out["plan_type"] = identity.PlanType
			disk["plan_type"] = identity.PlanType
		}
		if trimmedProxy != "" {
			out["proxy_url"] = trimmedProxy
			disk["proxy_url"] = trimmedProxy
		}
		if errCtx := ctx.Err(); errCtx != nil {
			return errCtx
		}
		if errWrite := codex.WriteJSONFileAtomic(path, out); errWrite != nil {
			return fmt.Errorf("create SIWC: persist credential: %w", errWrite)
		}

		now := time.Now()
		m.mu.Lock()
		if m.authEpochs == nil {
			m.authEpochs = make(map[string]uint64)
		}
		current := m.auths[id]
		var updated *Auth
		if current != nil {
			updated = current.Clone()
			updated.Metadata = disk
			updated.Storage = nil
			updated.CodexRefreshPatch = nil
			if updated.Attributes == nil {
				updated.Attributes = make(map[string]string)
			}
			delete(updated.Attributes, "use_siwc")
			updated.Attributes[AttributePath] = path
			updated.Attributes[AttributeSource] = path
			updated.Attributes[AttributeSourceBackend] = AuthSourceFile
			if identity.PlanType != "" {
				updated.Attributes["plan_type"] = identity.PlanType
			}
			if identity.Email != "" {
				updated.Label = identity.Email
			}
			if trimmedProxy != "" {
				updated.ProxyURL = trimmedProxy
			} else if p, okProxy := disk["proxy_url"].(string); okProxy {
				updated.ProxyURL = strings.TrimSpace(p)
			}
			if disabled, okDis := disk["disabled"].(bool); okDis {
				updated.Disabled = disabled
			}
			if updated.Disabled {
				updated.Status = StatusDisabled
			} else if updated.Status == StatusDisabled || updated.Status == "" {
				updated.Status = StatusActive
			}
			if !updated.Disabled {
				applyPreservedRejectedTokens(current, updated, false)
				if updated.RejectedAccessToken == "" || authAccessToken(updated) != updated.RejectedAccessToken {
					updated.RefreshFailures = 0
					updated.NextRefreshAfter = time.Time{}
					updated.RequiresSignIn = false
					updated.RefreshError = nil
					if hasUnauthorizedAuthFailure(current) ||
						(updated.LastError != nil && (isUnauthorizedError(updated.LastError) || isInvalidGrantResultError(updated.LastError))) ||
						(updated.Unavailable && !updated.NextRetryAfter.After(now) && !updated.Quota.NextRecoverAt.After(now)) {
						updated.Unavailable = false
						updated.LastError = nil
						updated.StatusMessage = ""
						updated.Status = StatusActive
						updated.NextRetryAfter = time.Time{}
						cooldownChanged = true
					}
					clearUnauthorizedModelStates(updated, now)
				}
				if len(updated.ModelStates) > 0 {
					cooldownChanged = true
				}
			}
			updated.Generation++
			updated.CredentialVersion = max(current.CredentialVersion, 1) + 1
			updated.AdoptedAt = now
			updated.AdoptedGrantHash = AuthGrantFingerprint(updated)
			updated.UpdatedAt = now
			updated.ClearFileSnapshot()
		} else {
			label := "codex"
			if identity.Email != "" {
				label = identity.Email
			} else if emailMeta, _ := disk["email"].(string); strings.TrimSpace(emailMeta) != "" {
				label = strings.TrimSpace(emailMeta)
			}
			attrs := map[string]string{
				AttributePath:          path,
				AttributeSource:        path,
				AttributeSourceBackend: AuthSourceFile,
			}
			if identity.PlanType != "" {
				attrs["plan_type"] = identity.PlanType
			} else if ptMeta, _ := disk["plan_type"].(string); strings.TrimSpace(ptMeta) != "" {
				attrs["plan_type"] = strings.TrimSpace(ptMeta)
			}
			effectiveProxy := trimmedProxy
			if effectiveProxy == "" {
				if p, okProxy := disk["proxy_url"].(string); okProxy {
					effectiveProxy = strings.TrimSpace(p)
				}
			}
			disabled, _ := disk["disabled"].(bool)
			status := StatusActive
			if disabled {
				status = StatusDisabled
			}
			m.authEpochs[id]++
			updated = &Auth{
				ID:                id,
				FileName:          fileName,
				Provider:          "codex",
				Label:             label,
				Status:            status,
				Disabled:          disabled,
				ProxyURL:          effectiveProxy,
				Metadata:          disk,
				Attributes:        attrs,
				CreatedAt:         now,
				UpdatedAt:         now,
				AdoptedAt:         now,
				Generation:        1,
				CredentialVersion: 1,
				RegistrationEpoch: m.authEpochs[id],
			}
			updated.AdoptedGrantHash = AuthGrantFingerprint(updated)
			updated.EnsureIndex()
			cooldownChanged = true
		}
		m.auths[id] = updated
		m.notifyAuthChangeLocked(id)
		committed = updated.Clone()
		m.mu.Unlock()
		return nil
	})
	if errPersist != nil {
		return nil, errPersist
	}
	release()
	m.finishAuthUpdate(ctx, committed, cooldownChanged)
	return committed, nil
}
