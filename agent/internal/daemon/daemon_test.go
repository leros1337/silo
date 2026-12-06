package daemon

import (
	"context"
	"errors"
	"github.com/leros1337/silo/proto/go/proto"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/listener"
	"github.com/leros1337/silo/agent/internal/tailnet"
)

func discoverOK(context.Context) (tailnet.Info, error) {
	return tailnet.Info{IPs: []netip.Addr{netip.MustParseAddr("100.101.102.103")}, DNSName: "mac.ts.net"}, nil
}

func discoverNone(context.Context) (tailnet.Info, error) { return tailnet.Info{}, tailnet.ErrNoTailnet }

func TestResolveInbox(t *testing.T) {
	cfg := config.Defaults()
	in, err := ResolveInbox(context.Background(), cfg, discoverOK)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in.Listen, []string{"100.101.102.103:7465"}) ||
		!reflect.DeepEqual(in.Endpoints, []string{"http://100.101.102.103:7465", "http://mac.ts.net:7465"}) {
		t.Fatalf("%+v", in)
	}

	cfg.ListenAddr = "127.0.0.1"
	in, _ = ResolveInbox(context.Background(), cfg, discoverNone)
	if !reflect.DeepEqual(in.Endpoints, []string{"http://127.0.0.1:7465"}) {
		t.Fatalf("explicit: %+v", in)
	}

	cfg.Endpoints = []string{"http://override:1"}
	in, _ = ResolveInbox(context.Background(), cfg, discoverNone)
	if !reflect.DeepEqual(in.Endpoints, cfg.Endpoints) {
		t.Fatalf("override: %+v", in)
	}

	cfg = config.Defaults()
	cfg.ListenAddr = "0.0.0.0"
	in, _ = ResolveInbox(context.Background(), cfg, discoverOK)
	if in.Listen[0] != "0.0.0.0:7465" || in.Endpoints[0] != "http://100.101.102.103:7465" {
		t.Fatalf("wildcard: %+v", in)
	}
	if _, err := ResolveInbox(context.Background(), cfg, discoverNone); err == nil {
		t.Fatal("wildcard without discovery must fail")
	}

	if _, err := ResolveInbox(context.Background(), config.Defaults(), discoverNone); !errors.Is(err, tailnet.ErrNoTailnet) {
		t.Fatalf("no tailnet: %v", err)
	}
}

func TestSecondInstanceReportsAlreadyRunning(t *testing.T) {
	dir, err := os.MkdirTemp("", "silod")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg := config.Defaults()
	cfg.ListenAddr, cfg.Port = "127.0.0.1", port
	cfg.SocketPath, cfg.PipeName = filepath.Join(dir, "a.sock"), testPipe(t)
	id, _, _ := config.LoadOrCreateIdentity(filepath.Join(dir, "identity.json"))

	first, err := New(Options{Dir: dir, Config: cfg, Identity: id})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	go func() { // answer dials like a running agent would
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		_ = first.agent.Serve(ctx, first.agentL)
	}()
	_, err = New(Options{Dir: dir, Config: cfg, Identity: id})
	if !errors.Is(err, listener.ErrInUse) {
		t.Fatalf("got %v", err)
	}
}

// testPipe is a per-test Windows pipe name (unused elsewhere), so daemons in
// different tests and packages never collide on the default pipe.
func testPipe(t *testing.T) string {
	t.Helper()
	return `\\.\pipe\silo-test-` + proto.RandomID()
}
