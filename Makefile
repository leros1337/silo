# Silo — top-level tasks. Component details live in agent/Makefile and relay/package.json.
#
#   make test            all test suites (Go, Swift, Worker)
#   make ios-device      build, install and launch on $(DEVICE) (USB or Wi-Fi)
#   make ios-sim         build and run in the simulator
#   make scan            gitleaks + trufflehog
#
# Signing: ios/Config/Local.xcconfig (gitignored) sets DEVELOPMENT_TEAM / BUNDLE_ID_PREFIX.

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

IOS_DIR     := ios
PROJECT     := $(IOS_DIR)/Silo.xcodeproj
SCHEME      := Silo
CONFIG      ?= Debug
DERIVED     := $(IOS_DIR)/build
DEVICE      ?= iPhone Main
SIMULATOR   ?= iPhone 17
BUNDLE_ID   = $(shell sed -n 's/^BUNDLE_ID_PREFIX *= *//p' $(IOS_DIR)/Config/Local.xcconfig 2>/dev/null || true).silo
XCBEAUTIFY  := $(shell command -v xcbeautify >/dev/null && echo "| xcbeautify --quiet" || echo "")

# UDID of a paired physical device by name (devicectl JSON output).
device_udid = $(shell xcrun devicectl list devices --json-output /dev/stdout 2>/dev/null \
	| jq -r '.result.devices[] | select(.deviceProperties.name == "$(1)") | .hardwareProperties.udid' | head -1)

.PHONY: help
help: ## Show targets
	@awk 'BEGIN{FS=":.*## "} /^[a-zA-Z0-9_-]+:.*## /{printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# ---------- all ----------

.PHONY: test
test: proto-test agent-test relayd-test ios-test relay-test ## Run every test suite

GOVULNCHECK := go run golang.org/x/vuln/cmd/govulncheck@v1.10.0
GO_MODULES  := proto/go agent relayd

.PHONY: vuln
vuln: ## Known-vulnerability check of Go code and stdlib (govulncheck, all Go modules)
	@for m in $(GO_MODULES); do echo "==> govulncheck $$m"; (cd $$m && GOWORK=off $(GOVULNCHECK) ./...) || exit 1; done

.PHONY: audit
audit: scan vuln ## Secret scan + vulnerability check

.PHONY: scan
scan: ## Secret scan of working tree and git history (gitleaks + trufflehog)
	gitleaks dir . --config .gitleaks.toml --no-banner
	gitleaks git . --config .gitleaks.toml --no-banner
	trufflehog filesystem . --exclude-paths=.trufflehogignore --no-update --fail
	trufflehog git file://. --exclude-paths=.trufflehogignore --no-update --fail

# ---------- shared protocol module (Go) ----------

.PHONY: proto-test
proto-test: ## Shared Go protocol module tests (vectors, relayapi, conformance suite)
	cd proto/go && go test -race ./...

# ---------- agent (Go) ----------

.PHONY: agent-test agent-build agent-all
agent-test: ## Go tests (race)
	cd agent && go test -race ./...
agent-build: ## Build silo-agent for this machine
	$(MAKE) -C agent build
agent-all: ## Cross-compile darwin/windows/linux
	$(MAKE) -C agent all

# ---------- relayd (self-hosted Go relay) ----------

RELAYD_DIST := relayd/dist

.PHONY: relayd-test relayd-build relayd-all relayd-docker
relayd-test: ## relayd tests (runs the conformance suite in-process)
	cd relayd && go test -race ./...
relayd-build: ## Build relayd for this machine
	cd relayd && CGO_ENABLED=0 go build -trimpath -o dist/relayd ./cmd/relayd
relayd-all: ## Cross-compile relayd (linux/darwin/windows)
	@for t in linux/amd64 linux/arm64 darwin/arm64 windows/amd64; do \
		os=$${t%/*}; arch=$${t#*/}; ext=$$( [ $$os = windows ] && echo .exe ); \
		echo "==> $$t"; (cd relayd && CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -o dist/$$os-$$arch/relayd$$ext ./cmd/relayd); \
	done
relayd-docker: ## Build the relayd container image (context: repo root)
	docker build -f relayd/Dockerfile -t silo-relayd:dev .

# ---------- relay conformance ----------

CONFORMANCE_APNS := 127.0.0.1:8444

.PHONY: conformance-worker
conformance-worker: ## Run the relay conformance suite against the Worker (wrangler dev)
	@set -euo pipefail; \
	[ -f relay/.dev.vars ] && cp relay/.dev.vars relay/.dev.vars.bak || true; \
	(cd proto/go && go run ./relaytest/cmd/relaytest-env -format worker -apns-addr $(CONFORMANCE_APNS)) > relay/.dev.vars; \
	rm -rf relay/.wrangler/conformance; \
	(cd relay && exec bunx wrangler dev --local --ip 127.0.0.1 --port 8787 --persist-to .wrangler/conformance >/dev/null 2>&1) & pid=$$!; \
	trap 'kill $$pid 2>/dev/null; pkill -f "wrangler dev --local --ip 127.0.0.1 --port 8787" || true; rm -rf "$(CURDIR)/relay/.wrangler/conformance"; rm -f "$(CURDIR)/relay/.dev.vars"; [ -f "$(CURDIR)/relay/.dev.vars.bak" ] && mv "$(CURDIR)/relay/.dev.vars.bak" "$(CURDIR)/relay/.dev.vars" || true' EXIT; \
	for i in $$(seq 1 60); do curl -sf http://127.0.0.1:8787/v1/health >/dev/null && break; sleep 0.5; done; \
	cd proto/go && SILO_CONFORMANCE_URL=http://127.0.0.1:8787 SILO_CONFORMANCE_APNS_ADDR=$(CONFORMANCE_APNS) \
		go test ./relaytest -run External -count=1 -v

# ---------- relay (Worker) ----------

.PHONY: relay-test relay-dev
relay-test: ## Worker tests + typecheck
	cd relay && bun install --frozen-lockfile >/dev/null && bunx vitest run && bunx tsc --noEmit
relay-dev: ## Run the Worker locally (needs relay/.dev.vars)
	cd relay && bunx wrangler dev

# ---------- iOS ----------

$(IOS_DIR)/Config/Local.xcconfig:
	@echo "Missing $@ — copy $(IOS_DIR)/Config/Local.xcconfig.example and set DEVELOPMENT_TEAM" >&2; exit 1

.PHONY: ios-project
ios-project: $(IOS_DIR)/Config/Local.xcconfig ## Generate Silo.xcodeproj (xcodegen)
	cd $(IOS_DIR) && xcodegen generate --quiet

.PHONY: ios-test
ios-test: ## SiloKit unit tests (swift test)
	cd $(IOS_DIR)/SiloKit && swift test

.PHONY: ios-build
ios-build: ios-project ## Build for a generic simulator (compile check)
	xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration $(CONFIG) \
		-destination 'generic/platform=iOS Simulator' -derivedDataPath $(DERIVED) build $(XCBEAUTIFY)

# Full signing needs an Apple ID in Xcode > Settings > Accounts (automatic
# provisioning registers push, app group and time-sensitive capabilities).
# Preview signing uses the team wildcard profile and Config/Preview.entitlements.
PREVIEW_SIGNING := CODE_SIGN_STYLE=Automatic \
	CODE_SIGN_ENTITLEMENTS=$(abspath $(IOS_DIR)/Config/Preview.entitlements)

define install_on_device
	set -euo pipefail; \
	udid="$(call device_udid,$(DEVICE))"; \
	if [ -z "$$udid" ]; then echo "Device '$(DEVICE)' not found. Paired devices:"; xcrun devicectl list devices; exit 1; fi; \
	echo "==> $(DEVICE) ($$udid)"; \
	xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration $(CONFIG) \
		-destination "id=$$udid" -derivedDataPath $(DERIVED) $(1) build $(XCBEAUTIFY); \
	app="$(DERIVED)/Build/Products/$(CONFIG)-iphoneos/Silo.app"; \
	xcrun devicectl device install app --device "$$udid" "$(CURDIR)/$$app"; \
	xcrun devicectl device process launch --device "$$udid" --terminate-existing "$(BUNDLE_ID)"
endef

.PHONY: ios-device
ios-device: ios-project ## Full build (push, app group) → install + launch on DEVICE
	@$(call install_on_device,-allowProvisioningUpdates)

.PHONY: ios-preview
ios-preview: ios-project ## UI preview build (wildcard profile, no push) → DEVICE
	@$(call install_on_device,$(PREVIEW_SIGNING))

.PHONY: ios-sim
ios-sim: ios-project ## Build and run in SIMULATOR="iPhone 17"
	xcrun simctl boot "$(SIMULATOR)" 2>/dev/null || true
	open -a Simulator
	xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration $(CONFIG) \
		-destination "platform=iOS Simulator,name=$(SIMULATOR)" -derivedDataPath $(DERIVED) build $(XCBEAUTIFY)
	xcrun simctl install "$(SIMULATOR)" "$(DERIVED)/Build/Products/$(CONFIG)-iphonesimulator/Silo.app"
	xcrun simctl launch "$(SIMULATOR)" "$(BUNDLE_ID)"

.PHONY: ios-devices
ios-devices: ## List paired devices
	xcrun devicectl list devices

.PHONY: clean
clean: ## Remove build outputs
	rm -rf $(DERIVED) $(PROJECT)
	$(MAKE) -C agent clean
	rm -rf $(RELAYD_DIST)
