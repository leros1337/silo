package server_test

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/proto/go/relayapi"
	"github.com/leros1337/silo/proto/go/relaytest"
	"github.com/leros1337/silo/relayd/internal/apns"
	"github.com/leros1337/silo/relayd/internal/config"
	"github.com/leros1337/silo/relayd/internal/server"
	"github.com/leros1337/silo/relayd/internal/store"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func hourly(burst int) config.Rule {
	return config.Rule{Rate: float64(burst), Per: config.Duration(time.Hour), Burst: burst}
}

// Bursts that the suite's own traffic stays under, low enough to probe.
func probeLimits() (config.Limits, relaytest.Limits) {
	l := config.Limits{
		PushPerDesktop:     hourly(30),
		PushPerPhone:       hourly(60),
		RegistrationsPerIP: hourly(120),
		WSPerDesktop:       hourly(5),
		StashPerDesktop:    hourly(20),
		UnauthPerIP:        hourly(500),
		ClaimsPerPhone:     hourly(3),
		StatusPerDevice:    config.Rule{Rate: 60, Per: config.Duration(time.Minute), Burst: 60},
		MaxBody:            64 << 10,
	}
	return l, relaytest.Limits{
		PushPerDesktop: 30, StashPerDesktop: 20, WSPerDesktop: 5, ClaimsPerPhone: 3, StatusPerDevice: 60,
		RegistrationsPerIP: 120, UnauthenticatedPerIP: 500,
	}
}

type relayOpts struct {
	mode, push string
	upstream   string
	limits     config.Limits
	bolt       bool
}

func startRelayd(t testing.TB, s relaytest.Setup, clk *fakeClock, ro relayOpts) string {
	t.Helper()
	var st store.Store = store.NewMemory()
	if ro.bolt {
		b, err := store.OpenBolt(filepath.Join(t.TempDir(), "relayd.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = b.Close() })
		st = b
	}
	o := server.Options{
		Mode: ro.mode, Push: ro.push, UpstreamURL: ro.upstream, Limits: ro.limits,
		Store: st, Now: clk.Now,
	}
	if ro.mode == relayapi.ModePrivate {
		o.AllowedDesktops = s.AllowedDesktops
	}
	if ro.push == relayapi.PushDirect {
		c, err := apns.New(apns.Config{
			KeyPEM: s.APNsKeyPEM, KeyID: s.APNsKeyID, TeamID: s.APNsTeamID,
			BaseURL: s.APNsURL, RootCAs: s.APNsRootCAs, Now: clk.Now,
		})
		if err != nil {
			t.Fatal(err)
		}
		o.APNs, o.Topics = c, []string{s.Topic}
	}
	srv, err := server.New(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go srv.Run(ctx)
	ts := httptest.NewServer(srv)
	t.Cleanup(func() { cancel(); ts.Close(); srv.Close() })
	return ts.URL
}

func target(clk *fakeClock, mode, push string, lim relaytest.Limits, start func(testing.TB, relaytest.Setup) string) relaytest.Target {
	return relaytest.Target{
		Start: start, Mode: mode, Push: push, APNsTLS: true,
		Now: clk.Now, Advance: clk.Advance, Limits: lim,
	}
}

func newClock() *fakeClock { return &fakeClock{t: time.Now()} }

func TestConformancePublicDirect(t *testing.T) {
	clk := newClock()
	cl, pl := probeLimits()
	relaytest.Run(t, target(clk, relayapi.ModePublic, relayapi.PushDirect, pl, func(t testing.TB, s relaytest.Setup) string {
		return startRelayd(t, s, clk, relayOpts{mode: relayapi.ModePublic, push: relayapi.PushDirect, limits: cl, bolt: true})
	}))
}

func TestConformancePrivateDirect(t *testing.T) {
	clk := newClock()
	cl, pl := probeLimits()
	relaytest.Run(t, target(clk, relayapi.ModePrivate, relayapi.PushDirect, pl, func(t testing.TB, s relaytest.Setup) string {
		return startRelayd(t, s, clk, relayOpts{mode: relayapi.ModePrivate, push: relayapi.PushDirect, limits: cl})
	}))
}

// TestConformanceUpstream: relayd in upstream mode forwarding to a second
// relayd in direct mode (no limits upstream; the forwarder's apply).
func TestConformanceUpstream(t *testing.T) {
	clk := newClock()
	cl, pl := probeLimits()
	relaytest.Run(t, target(clk, relayapi.ModePublic, relayapi.PushUpstream, pl, func(t testing.TB, s relaytest.Setup) string {
		up := startRelayd(t, s, clk, relayOpts{mode: relayapi.ModePublic, push: relayapi.PushDirect, limits: config.Limits{MaxBody: 64 << 10}, bolt: true})
		return startRelayd(t, s, clk, relayOpts{mode: relayapi.ModePublic, push: relayapi.PushUpstream, upstream: up, limits: cl})
	}))
}

func TestConformanceNoPush(t *testing.T) {
	clk := newClock()
	cl, pl := probeLimits()
	relaytest.Run(t, target(clk, relayapi.ModePublic, relayapi.PushNone, pl, func(t testing.TB, s relaytest.Setup) string {
		return startRelayd(t, s, clk, relayOpts{mode: relayapi.ModePublic, push: relayapi.PushNone, limits: cl})
	}))
}
