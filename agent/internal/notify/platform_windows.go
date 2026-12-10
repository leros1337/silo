package notify

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

//go:embed silo.png
var iconPNG []byte

// Platform returns the poster for this desktop: toasts under AppID, which it
// registers (per user) with Silo's name and icon.
func Platform() (Poster, error) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	ps := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(ps); err != nil {
		return nil, fmt.Errorf("%w: Windows PowerShell not found", ErrUnavailable)
	}
	if err := registerAppID(); err != nil {
		return nil, fmt.Errorf("notify: register %s: %w", AppID, err)
	}
	return toast{powershell: ps, run: runCommand}, nil
}

// registerAppID makes toasts from AppID show as "Silo" with its icon:
// HKCU\Software\Classes\AppUserModelId\<AppID> (no Start menu shortcut needed).
func registerAppID() error {
	dir, err := os.UserCacheDir() // %LocalAppData%
	if err != nil {
		return err
	}
	icon := filepath.Join(dir, "silo", "notify-icon.png")
	if b, err := os.ReadFile(icon); err != nil || !bytes.Equal(b, iconPNG) {
		if err := os.MkdirAll(filepath.Dir(icon), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(icon, iconPNG, 0o600); err != nil {
			return err
		}
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\AppUserModelId\`+AppID, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetStringValue("DisplayName", "Silo"); err != nil {
		return err
	}
	return k.SetStringValue("IconUri", icon)
}

// Unregister removes the toast registration and its icon (service
// uninstall). The agent registers again whenever it starts.
func Unregister() error {
	err := registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\AppUserModelId\`+AppID)
	if err == registry.ErrNotExist {
		err = nil
	}
	if dir, derr := os.UserCacheDir(); derr == nil {
		_ = os.Remove(filepath.Join(dir, "silo", "notify-icon.png"))
	}
	return err
}
