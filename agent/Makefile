# silo-agent builds. Binaries land in dist/<os>-<arch>/.
#
# macOS builds need cgo (Keychain via Security.framework); without it the
# agent falls back to a 0600 identity file. Windows builds produce two
# binaries: silo-agent.exe (console, for the CLI) and silo-agentw.exe
# (GUI subsystem, used by `service install` so no console window appears).

GO          ?= go
STATICCHECK ?= staticcheck
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS     := -s -w -X main.version=$(VERSION)
DIST        := dist
PKG         := ./cmd/silo-agent

# Per-arch targets (darwin-arm64, windows-amd64, ...) are pattern rules and must
# not be .PHONY: make skips implicit rules for phony targets.
.PHONY: all build test lint darwin windows linux clean

all: darwin windows linux

# Host build.
build:
	$(GO) build -ldflags '$(LDFLAGS)' -o $(DIST)/silo-agent $(PKG)

test:
	$(GO) test -race ./...

lint:
	$(GO) vet ./...
	$(STATICCHECK) ./...

darwin: darwin-arm64 darwin-amd64
darwin-%:
	CGO_ENABLED=1 GOOS=darwin GOARCH=$* $(GO) build -ldflags '$(LDFLAGS)' -o $(DIST)/darwin-$*/silo-agent $(PKG)

windows: windows-amd64 windows-arm64
windows-%:
	GOOS=windows GOARCH=$* $(GO) build -ldflags '$(LDFLAGS)' -o $(DIST)/windows-$*/silo-agent.exe $(PKG)
	GOOS=windows GOARCH=$* $(GO) build -ldflags '$(LDFLAGS) -H=windowsgui' -o $(DIST)/windows-$*/silo-agentw.exe $(PKG)

linux: linux-amd64 linux-arm64
linux-%:
	CGO_ENABLED=0 GOOS=linux GOARCH=$* $(GO) build -ldflags '$(LDFLAGS)' -o $(DIST)/linux-$*/silo-agent $(PKG)

clean:
	rm -rf $(DIST)
