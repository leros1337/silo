package listener

import "testing"

func TestPipeSDDL(t *testing.T) {
	got := PipeSDDL("S-1-5-21-1-2-3-1001")
	want := "D:P(A;;GA;;;SY)(A;;GA;;;S-1-5-21-1-2-3-1001)"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
