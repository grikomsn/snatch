SCHEME := Snatch
CONFIGURATION ?= Release
DERIVED := build/DerivedData
APP_SRC := $(DERIVED)/Build/Products/$(CONFIGURATION)/Snatch Dev.app
APP_DST := /Applications/Snatch Dev.app

.PHONY: generate build test install run release clean

generate:
	xcodegen generate

build: generate
	./scripts/build-wireguard-go.sh
	xcodebuild -project Snatch.xcodeproj -scheme $(SCHEME) -configuration $(CONFIGURATION) -derivedDataPath $(DERIVED) -allowProvisioningUpdates -allowProvisioningDeviceRegistration build

test: generate
	xcodebuild -project Snatch.xcodeproj -scheme SnatchCoreTests -derivedDataPath $(DERIVED) test

install: build
	@echo "Installing Snatch.app to $(APP_DST) (macOS requires System Extension host apps in /Applications)..."
	rm -rf "$(APP_DST).staging" "$(APP_DST).old"
	ditto "$(APP_SRC)" "$(APP_DST).staging"
	@if [ -d "$(APP_DST)" ]; then mv "$(APP_DST)" "$(APP_DST).old"; fi
	mv "$(APP_DST).staging" "$(APP_DST)"
	rm -rf "$(APP_DST).old"
	@echo "Installed: $(APP_DST)"

run: install
	open "$(APP_DST)"

release:
	./scripts/release.sh

clean:
	rm -rf build Snatch.xcodeproj
