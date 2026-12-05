package relay

import "encoding/json"

// MaxInlinePayload: above this APNs payload size the desktop uses the fetch
// path (PROTOCOL.md §6.3); APNs itself allows 4096 bytes.
const MaxInlinePayload = 3800

// APNSPayload renders the APNs payload the Worker sends (§6.2), carrying v
// under key ("silo" for an envelope, "silo_fetch" for fetch metadata).
func APNSPayload(key string, v any) []byte {
	raw, _ := json.Marshal(map[string]any{
		"aps": map[string]any{
			"alert":              map[string]string{"title": "Silo", "body": "Signature request — tap to review"},
			"mutable-content":    1,
			"interruption-level": "time-sensitive",
			"sound":              "default",
			"thread-id":          "silo",
		},
		key: v,
	})
	return raw
}

// APNSPayloadSize is the size of the payload that would carry env inline.
func APNSPayloadSize(env any) int { return len(APNSPayload("silo", env)) }
