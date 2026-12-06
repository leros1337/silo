# Silo — top-level tasks. Component details live in agent/Makefile and relay/package.json.
#
#   make test            all test suites (Go, Swift, Worker)
#   make ios-device      build, install and launch on $(DEVICE) (USB or Wi-Fi)
#   make ios-sim         build and run in the simulator
#   make scan            gitleaks + trufflehog
#
# Signing: ios/Config/Local.xcconfig (gitignored) sets DEVELOPMENT_TEAM / BUNDLE_ID_PREFIX.
# Device:  local.mk (gitignored) can set DEVICE to your iPhone's name.

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

IOS_DIR     := ios
PROJECT     := $(IOS_DIR)/Silo.xcodeproj
SCHEME      := Silo
CONFIG      ?= Debug
DERIVED     := $(IOS_DIR)/build
-include local.mk             # personal overrides (gitignored), e.g. DEVICE = My iPhone
DEVICE      ?= iPhone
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

.PHONY: workflow-lint
workflow-lint: ## Lint GitHub workflows (actionlint + zizmor auditor persona)
	actionlint
	uvx zizmor --persona=auditor .github/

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

# Full signing without an Apple ID in Xcode: the App Store Connect API key in ios/Config/Local.xcconfig
# (ASC_KEY_ID, ASC_ISSUER_ID; file in ~/.appstoreconnect/private_keys/) lets xcodebuild create the
# profiles and use Apple's cloud signing. Needs the App IDs and App Group (local notes: ios/TESTFLIGHT.md, gitignored).
# Preview signing uses the team wildcard profile and Config/Preview.entitlements (no push).
LOCAL_XCCONFIG := $(IOS_DIR)/Config/Local.xcconfig
ASC_KEY_ID     := $(shell sed -nE 's/^ASC_KEY_ID *= *([A-Z0-9]+).*/\1/p' $(LOCAL_XCCONFIG) 2>/dev/null)
ASC_ISSUER_ID  := $(shell sed -nE 's/^ASC_ISSUER_ID *= *([0-9a-fA-F-]+).*/\1/p' $(LOCAL_XCCONFIG) 2>/dev/null)
ASC_KEY_PATH   ?= $(HOME)/.appstoreconnect/private_keys/AuthKey_$(ASC_KEY_ID).p8
ASC_AUTH        = -allowProvisioningUpdates -authenticationKeyPath $(ASC_KEY_PATH) \
                  -authenticationKeyID $(ASC_KEY_ID) -authenticationKeyIssuerID $(ASC_ISSUER_ID)
ASC_CHECK       = test -n "$(ASC_KEY_ID)" -a -n "$(ASC_ISSUER_ID)" || { echo "set ASC_KEY_ID and ASC_ISSUER_ID in $(LOCAL_XCCONFIG)"; exit 1; }; \
                  test -f "$(ASC_KEY_PATH)" || { echo "no API key file at $(ASC_KEY_PATH)"; exit 1; }
IOS_VERSION     = $(shell awk '$$1 == "MARKETING_VERSION:" { gsub(/"/, "", $$2); print $$2; exit }' $(IOS_DIR)/project.yml)
IOS_BUILD       = $(shell awk '$$1 == "CURRENT_PROJECT_VERSION:" { gsub(/"/, "", $$2); print $$2; exit }' $(IOS_DIR)/project.yml)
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
ios-device: ios-project ## Full build (push, app group) via the API key → install + launch on DEVICE
	@$(ASC_CHECK)
	@$(call install_on_device,$(ASC_AUTH) -allowProvisioningDeviceRegistration CODE_SIGN_STYLE=Automatic)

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

.PHONY: ios-version ios-bump-build ios-testflight
ios-version: ## Show the iOS marketing version and last build number
	@echo "version $(IOS_VERSION), last build $(IOS_BUILD)"

ios-bump-build: ## Raise CURRENT_PROJECT_VERSION in ios/project.yml by 1
	@awk '!done && $$1 == "CURRENT_PROJECT_VERSION:" { n = $$2; gsub(/"/, "", n); sub(/:.*/, ": \"" (n + 1) "\""); done = 1 } { print }' \
		$(IOS_DIR)/project.yml > $(IOS_DIR)/project.yml.tmp && mv $(IOS_DIR)/project.yml.tmp $(IOS_DIR)/project.yml
	@echo "build number raised to $$(awk '$$1 == "CURRENT_PROJECT_VERSION:" { gsub(/"/, "", $$2); print $$2; exit }' $(IOS_DIR)/project.yml)"

TF_ARCHIVE := $(IOS_DIR)/build/Silo-TestFlight.xcarchive
TF_EXPORT  := $(IOS_DIR)/build/TestFlight
ios-testflight: ## Bump build, archive Release, sign (cloud) and upload to App Store Connect / TestFlight
	@$(ASC_CHECK)
	@$(MAKE) --no-print-directory ios-bump-build
	@$(MAKE) --no-print-directory ios-project
	@rm -rf $(TF_ARCHIVE) $(TF_EXPORT)
	set -euo pipefail; xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration Release \
		-destination 'generic/platform=iOS' -archivePath $(TF_ARCHIVE) -derivedDataPath $(DERIVED)/TestFlight \
		$(ASC_AUTH) CODE_SIGN_STYLE=Automatic archive $(XCBEAUTIFY)
	set -euo pipefail; xcodebuild -exportArchive -archivePath $(TF_ARCHIVE) -exportPath $(TF_EXPORT) \
		-exportOptionsPlist $(IOS_DIR)/Config/ExportOptions-TestFlight.plist $(ASC_AUTH) $(XCBEAUTIFY)
	@build=$$(awk '$$1 == "CURRENT_PROJECT_VERSION:" { gsub(/"/, "", $$2); print $$2; exit }' $(IOS_DIR)/project.yml); \
		echo "uploaded Silo $(IOS_VERSION) ($$build): App Store Connect › TestFlight shows it once processed"

.PHONY: ios-archive-check
ios-archive-check: ios-project ## Compile a Release archive without signing (catches Release-only issues)
	set -euo pipefail; xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration Release \
		-destination 'generic/platform=iOS' -archivePath $(DERIVED)/check.xcarchive -derivedDataPath $(DERIVED)/ArchiveCheck \
		CODE_SIGNING_ALLOWED=NO archive $(XCBEAUTIFY)

.PHONY: ios-devices
ios-devices: ## List paired devices
	xcrun devicectl list devices

.PHONY: clean
clean: ## Remove build outputs
	rm -rf $(DERIVED) $(PROJECT)
	$(MAKE) -C agent clean
	rm -rf $(RELAYD_DIST)
