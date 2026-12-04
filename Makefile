.PHONY: all deps check build release dev run test smoke package clean

ifeq ($(OS),Windows_NT)
PWSH := powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1

all: release

deps:
	$(PWSH) check

check:
	$(PWSH) check

build:
	$(PWSH) build

release:
	$(PWSH) release

dev:
	$(PWSH) run

run:
	$(PWSH) run

test:
	$(PWSH) test

smoke:
	$(PWSH) smoke

package:
	$(PWSH) package

clean:
	$(PWSH) clean

else
ZIP_NAME := 2024080903010_徐海洋_ForensicTool.zip

all: release

deps:
	@echo "Linux dependencies hint: pkg-config libfontconfig1-dev libxkbcommon-dev libgtk-3-dev"
	cargo fetch

check:
	cargo check --all-targets

build:
	cargo build

release:
	cargo build --release --bin SeaTool --bin seatool-mcp
	mkdir -p dist
	cp target/release/SeaTool dist/SeaTool
	cp target/release/seatool-mcp dist/seatool-mcp

dev:
	cargo run --bin SeaTool

run:
	cargo run --bin SeaTool

test:
	cargo test

smoke: release
	./dist/SeaTool --smoke-check

package: test release
	python3 -c "import subprocess, zipfile, os, hashlib; \
		files = os.fsdecode(subprocess.check_output(['git','ls-files','-z','--','Cargo.toml','Cargo.lock','build.rs','Makefile','src','ui','scripts','tests/*.rs','tests/mcp_multi_source_evaluation.xml'])).split('\0')[:-1]; \
		z = zipfile.ZipFile('$(ZIP_NAME).tmp', 'w', zipfile.ZIP_DEFLATED, compresslevel=9); \
		[z.write(f, 'SeaTool/' + f) for f in files]; z.close(); \
		z = zipfile.ZipFile('$(ZIP_NAME).tmp'); assert len(z.infolist()) == len(files) and all(hashlib.sha256(z.read('SeaTool/' + f)).digest() == hashlib.sha256(open(f,'rb').read()).digest() for f in files); \
		z.close(); os.replace('$(ZIP_NAME).tmp', '$(ZIP_NAME)')"

clean:
	cargo clean
	rm -f dist/SeaTool dist/seatool-mcp $(ZIP_NAME)
	rm -rf .build
endif
