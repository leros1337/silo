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
test: agent-test ios-test relay-test ## Run every test suite

.PHONY: scan
scan: ## Secret scan (gitleaks + trufflehog)
	gitleaks dir . --config .gitleaks.toml --no-banner
	trufflehog filesystem . --exclude-paths=.trufflehogignore --no-update --fail

# ---------- agent (Go) ----------

.PHONY: agent-test agent-build agent-all
agent-test: ## Go tests (race)
	cd agent && go test -race ./...
agent-build: ## Build silo-agent for this machine
	$(MAKE) -C agent build
agent-all: ## Cross-compile darwin/windows/linux
	$(MAKE) -C agent all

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
