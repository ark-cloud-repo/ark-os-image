TALOS_VERSION ?= v1.9.5
RELEASE_VERSION ?= v0.1.0
FACTORY_URL ?= https://factory.talos.dev
OUT_DIR ?= _out

.PHONY: iso metal-raw qcow2 all verify

iso:
	TALOS_VERSION=$(TALOS_VERSION) RELEASE_VERSION=$(RELEASE_VERSION) FACTORY_URL=$(FACTORY_URL) OUT_DIR=$(OUT_DIR) bash scripts/build-iso.sh iso

metal-raw:
	TALOS_VERSION=$(TALOS_VERSION) RELEASE_VERSION=$(RELEASE_VERSION) FACTORY_URL=$(FACTORY_URL) OUT_DIR=$(OUT_DIR) bash scripts/build-iso.sh metal-raw

qcow2:
	TALOS_VERSION=$(TALOS_VERSION) RELEASE_VERSION=$(RELEASE_VERSION) FACTORY_URL=$(FACTORY_URL) OUT_DIR=$(OUT_DIR) bash scripts/build-iso.sh qcow2

all:
	TALOS_VERSION=$(TALOS_VERSION) RELEASE_VERSION=$(RELEASE_VERSION) FACTORY_URL=$(FACTORY_URL) OUT_DIR=$(OUT_DIR) bash scripts/build-iso.sh all

verify:
	go test -count=1 -v ./...
	go run ./cmd/dagverify
