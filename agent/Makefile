# silo-agent builds. Binaries land in dist/<os>-<arch>/.
#
# macOS builds need cgo (Keychain via Security.framework); without it the
# agent falls back to a 0600 identity file. Windows builds produce two
# binaries: silo-agent.exe (console, for the CLI) and silo-agentw.exe
# (GUI subsystem, used by `service install` so no console window appears).
# Both carry the Silo icon and version details from cmd/silo-agent/winres/,
# compiled into rsrc_windows_<arch>.syso by go-winres (a tool in go.mod).

GO          ?= go
STATICCHECK ?= staticcheck
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS     := -s -w -X main.version=$(VERSION)
# -trimpath drops local paths so CI builds are reproducible and leak nothing.
GOBUILD      = $(GO) build -trimpath
DIST        := dist
# Windows resources need a numeric X.Y.Z: the release version, or 0.0.0 for dev builds.
WINVER      := $(or $(shell echo '$(VERSION)' | sed -nE 's/^(agent\/)?v?([0-9]+\.[0-9]+\.[0-9]+).*/\2/p'),0.0.0)
PKG         := ./cmd/silo-agent

# Per-arch targets (darwin-arm64, windows-amd64, ...) are pattern rules and must
# not be .PHONY: make skips implicit rules for phony targets.
.PHONY: all build test lint darwin windows linux clean

all: darwin windows linux

# Host build.
build:
	$(GOBUILD) -ldflags '$(LDFLAGS)' -o $(DIST)/silo-agent $(PKG)

test:
	$(GO) test -race ./...

lint:
	$(GO) vet ./...
	$(STATICCHECK) ./...

darwin: darwin-arm64 darwin-amd64
darwin-%:
	CGO_ENABLED=1 GOOS=darwin GOARCH=$* $(GOBUILD) -ldflags '$(LDFLAGS)' -o $(DIST)/darwin-$*/silo-agent $(PKG)

windows: windows-amd64 windows-arm64
windows-%:
	cd cmd/silo-agent && $(GO) tool go-winres make --arch $* --out rsrc --file-version $(WINVER).0 --product-version $(WINVER).0
	CGO_ENABLED=0 GOOS=windows GOARCH=$* $(GOBUILD) -ldflags '$(LDFLAGS)' -o $(DIST)/windows-$*/silo-agent.exe $(PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=$* $(GOBUILD) -ldflags '$(LDFLAGS) -H=windowsgui' -o $(DIST)/windows-$*/silo-agentw.exe $(PKG)

linux: linux-amd64 linux-arm64
linux-%:
	CGO_ENABLED=0 GOOS=linux GOARCH=$* $(GOBUILD) -ldflags '$(LDFLAGS)' -o $(DIST)/linux-$*/silo-agent $(PKG)

clean:
	rm -rf $(DIST) cmd/silo-agent/rsrc_windows_*.syso
