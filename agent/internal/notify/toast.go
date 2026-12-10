package notify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"strings"
)

// AppID is the AppUserModelID Windows shows toasts under ("Silo", with the
// Silo icon); registerAppID writes it to HKCU\Software\Classes\AppUserModelId.
const AppID = "pro.neechan.silo.agent"

// toastScript shows the toast in SILO_TOAST_XML under SILO_TOAST_APPID,
// tagged SILO_TOAST_TAG so the outcome replaces "sent". Data comes in through
// the environment, never the command line, so nothing needs quoting.
const toastScript = `$ErrorActionPreference = 'Stop'
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$x = New-Object Windows.Data.Xml.Dom.XmlDocument
$x.LoadXml($env:SILO_TOAST_XML)
$t = New-Object Windows.UI.Notifications.ToastNotification $x
$t.Tag = $env:SILO_TOAST_TAG
$t.Group = 'silo'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:SILO_TOAST_APPID).Show($t)`

// toast posts Windows toasts through Windows PowerShell 5.1 (WinRT).
type toast struct {
	powershell string
	run        runFunc
}

func (p toast) Post(m Message) error {
	_, err := p.run(context.Background(), p.powershell,
		[]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", toastScript},
		[]string{"SILO_TOAST_XML=" + toastXML(m), "SILO_TOAST_TAG=" + toastTag(m.ID), "SILO_TOAST_APPID=" + AppID})
	return err
}

// toastXML is the ToastGeneric payload; title and body are escaped.
func toastXML(m Message) string {
	var b strings.Builder
	b.WriteString(`<toast><visual><binding template="ToastGeneric"><text>`)
	_ = xml.EscapeText(&b, []byte(m.Title))
	b.WriteString(`</text><text>`)
	_ = xml.EscapeText(&b, []byte(m.Body))
	b.WriteString(`</text></binding></visual></toast>`)
	return b.String()
}

// toastTag fits a request id into a toast tag (at most 64 characters).
func toastTag(id string) string {
	if len(id) <= 64 && id != "" {
		return id
	}
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:16])
}
