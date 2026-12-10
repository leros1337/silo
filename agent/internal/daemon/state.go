package daemon

import (
	"encoding/json"
	"time"

	"github.com/leros1337/silo/agent/internal/fsutil"
)

// State is the running daemon's live view, written to agent-state.json for
// `silo-agent status` (removed on clean shutdown).
type State struct {
	PID       int      `json:"pid"`
	Endpoints []string `json:"endpoints"`
	// Relays: each relay's WebSocket, primary first (§6.8).
	Relays  []RelayState `json:"relays,omitempty"`
	Updated time.Time    `json:"updated"`
}

// ReadState reads the state file.
func ReadState(path string) (State, error) {
	raw, err := fsutil.ReadFile(path)
	if err != nil {
		return State{}, err
	}
	var s State
	err = json.Unmarshal(raw, &s)
	return s, err
}

func writeState(path string, s State) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, raw, 0o600)
}
