package peer

import (
	"net"
	"testing"
)

func TestFromConnNeverPanicsOnOtherConns(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if p := FromConn(a); p != nil {
		t.Fatalf("expected nil, got %+v", p)
	}
	if p := FromConn(nil); p != nil {
		t.Fatal("nil conn")
	}
}

func TestDescribeUnknownPID(t *testing.T) {
	p := Describe(1 << 30)
	if p == nil || p.PID != 1<<30 || p.Name != "" {
		t.Fatalf("%+v", p)
	}
}
