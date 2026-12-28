package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/google/uuid"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
	log "github.com/sirupsen/logrus"
)

// SaveStandaloneSIWCCredential writes a standalone Sign in with ChatGPT (SIWC)
// Codex credential JSON file under cfg.AuthDir. If the target file already exists,
// non-credential settings are preserved while the SIWC partition is replaced.
func SaveStandaloneSIWCCredential(cfg *config.Config, siwcData *codex.CodexSIWCTokenData, proxyURL string) (string, error) {
	if siwcData == nil || strings.TrimSpace(siwcData.AccessToken) == "" || strings.TrimSpace(siwcData.RefreshToken) == "" || strings.TrimSpace(siwcData.ClientID) == "" {
		return "", fmt.Errorf("siwc-login: invalid SIWC token data")
	}
	if cfg == nil || strings.TrimSpace(cfg.AuthDir) == "" {
		return "", fmt.Errorf("siwc-login: auth-dir is not configured")
	}
	authDir, errResolve := util.ResolveAuthDir(cfg.AuthDir)
	if errResolve != nil {
		return "", fmt.Errorf("siwc-login: failed to resolve auth-dir: %w", errResolve)
	}
	if errMkdir := os.MkdirAll(authDir, 0o700); errMkdir != nil {
		return "", fmt.Errorf("siwc-login: failed to create auth-dir: %w", errMkdir)
	}
	authDir, errAbs := filepath.Abs(authDir)
	if errAbs != nil {
		return "", fmt.Errorf("siwc-login: failed to resolve auth-dir path: %w", errAbs)
	}
	realAuthDir, errRealDir := filepath.EvalSymlinks(authDir)
	if errRealDir != nil {
		return "", fmt.Errorf("siwc-login: failed to resolve real auth-dir: %w", errRealDir)
	}

	identity := codex.ExtractSIWCIdentity(siwcData)
	fileName := codex.SIWCCredentialFileName(identity.Email, identity.PlanType, identity.IdentityKey(siwcData.ClientID, siwcData.DeviceID))
	authFilePath := filepath.Join(realAuthDir, fileName)
	relative, errRel := filepath.Rel(realAuthDir, authFilePath)
	if errRel != nil || relative == "." || relative == ".." || filepath.IsAbs(relative) || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("siwc-login: resolved credential path escapes auth-dir")
	}

	misc.LogSavingCredentials(authFilePath)
	errSave := codex.WithFileLock(authFilePath, func() error {
		payload := codex.BuildStandaloneSIWCMetadata(siwcData, proxyURL)
		if info, errLstat := os.Lstat(authFilePath); errLstat == nil {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("siwc-login: credential path is not a regular file")
			}
			existingBytes, errRead := os.ReadFile(authFilePath)
			if errRead != nil {
				return fmt.Errorf("siwc-login: failed to read existing credential file: %w", errRead)
			}
			var diskMap map[string]any
			if errUnmarshal := json.Unmarshal(existingBytes, &diskMap); errUnmarshal != nil || diskMap == nil {
				return fmt.Errorf("siwc-login: invalid existing credential JSON")
			}
			if kind, _ := diskMap["type"].(string); strings.TrimSpace(kind) != "" && !strings.EqualFold(strings.TrimSpace(kind), "codex") {
				return fmt.Errorf("siwc-login: existing file is not a codex credential")
			}
			for key, val := range payload {
				diskMap[key] = val
			}
			payload = diskMap
		} else if !os.IsNotExist(errLstat) {
			return fmt.Errorf("siwc-login: failed to stat credential file: %w", errLstat)
		}
		return codex.WriteJSONFileAtomic(authFilePath, payload)
	})
	if errSave != nil {
		return "", errSave
	}
	return filepath.Clean(authFilePath), nil
}

// DoSIWCLogin runs the OpenAI Sign in with ChatGPT (SIWC) OAuth flow and creates a
// standalone SIWC Codex credential file without requiring an existing Codex OAuth credential.
func DoSIWCLogin(cfg *config.Config, options *LoginOptions) {
	if cfg == nil {
		cfg = &config.Config{}
	}
	if options == nil {
		options = &LoginOptions{}
	}
	loginProxyURL := strings.TrimSpace(options.ProxyURL)
	if loginProxyURL != "" && !proxyutil.ValidRequestProxy(loginProxyURL) {
		log.Errorf("siwc-login: invalid login proxy URL %q", proxyutil.Redact(loginProxyURL))
		return
	}

	deviceID := strings.ToLower(uuid.NewString())
	siwcData, errFlow := runSIWCOAuthFlow(cfg, "", deviceID, options)
	if errFlow != nil {
		if authErr, ok := errors.AsType[*codex.AuthenticationError](errFlow); ok && authErr.Type == codex.ErrPortInUse.Type {
			log.Error(codex.GetUserFriendlyMessage(authErr))
			os.Exit(codex.ErrPortInUse.Code)
		}
		fmt.Printf("%v\n", errFlow)
		return
	}

	savedPath, errSave := SaveStandaloneSIWCCredential(cfg, siwcData, loginProxyURL)
	if errSave != nil {
		fmt.Printf("Failed to save SIWC credentials: %v\n", errSave)
		return
	}

	fmt.Printf("SIWC credentials saved to %s\n", savedPath)
	fmt.Println("Sign in with ChatGPT authentication successful!")
}
