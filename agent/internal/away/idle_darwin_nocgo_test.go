//go:build darwin && !cgo

package away

import (
	"testing"
	"time"
)

func TestParseIoreg(t *testing.T) {
	out := "+-o IOHIDSystem  <class IOHIDSystem>\n    | {\n    |   \"HIDIdleTime\" = 61500000000\n    | }\n"
	d, err := parseIoreg(out)
	if err != nil || d != 61500*time.Millisecond {
		t.Fatalf("%v %v", d, err)
	}
	if _, err := parseIoreg("nothing"); err == nil {
		t.Fatal("no error without HIDIdleTime")
	}
}
