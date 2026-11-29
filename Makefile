include config/versions.env
export

ISO := out/$(ISO_OUTPUT_NAME)

.PHONY: help download build build-clean verify test test-unit test-qemu flash clean

help:
	@echo "Sparrow Wallet Air-Gapped Kiosk — Build & Verification Targets"
	@echo ""
	@echo "  make download    Download & PGP/SHA-256 verify Sparrow Wallet $(SPARROW_VERSION)"
	@echo "  make build       Build hybrid BIOS+UEFI ISO in Docker ($(ISO))"
	@echo "  make verify      Run static security audit on $(ISO)"
	@echo "  make test-unit   Run Python unit tests for vault daemon & USB lockdown"
	@echo "  make test-qemu   Boot $(ISO) in QEMU & verify lockdown + LUKS2 persistence E2E"
	@echo "  make flash DEV=/dev/sdX   Flash ISO + create LUKS2 persistence on USB"
	@echo "  make clean       Remove build/, out/, and temporary test files"

download:
	./scripts/download-sparrow.sh

build:
	./build.sh --docker

build-clean:
	./build.sh --docker --clean

verify:
	./scripts/verify-iso.sh "$(ISO)"

test-unit:
	python3 -m unittest discover -s tests -v

test-qemu:
	./tests/test_qemu_e2e.sh "$(ISO)"

test: test-unit verify

flash:
	@test -n "$(DEV)" || (echo "Usage: make flash DEV=/dev/sdX" >&2; exit 1)
	sudo ./scripts/flash-usb.sh --iso "$(ISO)" --device "$(DEV)"

clean:
	rm -rf build out
