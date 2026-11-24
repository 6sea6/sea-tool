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
	rm -f $(ZIP_NAME)
	python3 -c "import os, zipfile; root='.'; z=zipfile.ZipFile('$(ZIP_NAME)', 'w', zipfile.ZIP_DEFLATED); \
		[z.write(f, f'SeaTool/{f}') for f in ['Cargo.toml','Cargo.lock','build.rs','Makefile','README.md','.gitignore'] if os.path.isfile(f)]; \
		[z.write(os.path.join(r,fn), 'SeaTool/' + os.path.relpath(os.path.join(r,fn), root).replace(os.sep, '/')) for d in ['src','ui','tests','scripts'] for r,_,fs in os.walk(d) for fn in sorted(fs)]; \
		z.close()"

clean:
	cargo clean
	rm -f dist/SeaTool dist/seatool-mcp $(ZIP_NAME)
	rm -rf .build
endif
