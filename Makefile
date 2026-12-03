TALOS_VERSION ?= v1.9.5
IMAGER_IMAGE ?= ghcr.io/siderolabs/imager:$(TALOS_VERSION)
SOURCE_DATE_EPOCH ?= 1740000000
OUT_DIR ?= _out

.PHONY: iso metal-raw qcow2 verify

iso:
	TALOS_VERSION=$(TALOS_VERSION) IMAGER_IMAGE=$(IMAGER_IMAGE) SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) OUT_DIR=$(OUT_DIR) bash scripts/build-iso.sh iso

metal-raw:
	TALOS_VERSION=$(TALOS_VERSION) IMAGER_IMAGE=$(IMAGER_IMAGE) SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) OUT_DIR=$(OUT_DIR) bash scripts/build-iso.sh metal-raw

qcow2:
	TALOS_VERSION=$(TALOS_VERSION) IMAGER_IMAGE=$(IMAGER_IMAGE) SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) OUT_DIR=$(OUT_DIR) bash scripts/build-iso.sh qcow2

verify:
	go test -count=1 -v ./...
	go run ./cmd/dagverify
