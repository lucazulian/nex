# Thin wrapper around CMake so every common task is one command.
#
#   make            build with ASan + UBSan
#   make test       unit tests, property tests and fuzz smoke tests under ASan/UBSan, then TSan
#   make fuzz       run every fuzz target for FUZZ_SECONDS (default 30)
#   make properties every property test with PROP_SCALE times its cases (default 20)
#   make mutate     mutation testing: make mutate SRC=src/net/filter.c FILTER=filter_ [MUTATE_ARGS=...]
#   make sample     build/sample.pcap: two minutes of the demo's traffic as a capture file
#   make live-check  a real capture on the default adapter (needs the privilege to capture)
#   make smoke      drive the application with scripted input under ASan/UBSan (needs a display)
#   make screenshots  macOS: the README's pictures, taken again from the demo
#   make run        the optimised application; ARGS="--demo" or ARGS="--file x.pcap"
#   make demo       the optimised application on the demo's traffic
#   make app        macOS: build/Nex.app with its icon, for the Dock or /Applications
#   make release    optimised build
#   make format     clang-format the sources (the whole tree)
#   make format-check  fail if lines changed since BASE (default main) are not clang-formatted
#   make werror     the debug build with warnings as errors, as CI, in build/werror
#   make check      everything a change must pass: format-check, werror, test and smoke
#   make ci-linux   the Linux jobs of CI in a container (needs Docker): make test with clang
#                   and -Werror, then with gcc; CI_CC=gcc for one of them
#   make clean

FUZZ_SECONDS ?= 30
BASE ?= main
WERROR ?= OFF
ARGS ?= --demo
CMAKE_FLAGS := -DNEX_WERROR=$(WERROR)
FUZZ_TARGETS := packet pcap filter mmdb settings json telemetry dissect

.PHONY: mutate live-check all debug tsan sanopt release test fuzz properties sample smoke screenshots run demo app format format-check werror check ci-linux ci-linux-image clean

all: debug

build/%/build.ninja:
	cmake --preset $* $(CMAKE_FLAGS)

debug: build/debug/build.ninja
	cmake --build build/debug
	@ln -sf build/debug/compile_commands.json compile_commands.json

tsan: build/tsan/build.ninja
	cmake --build build/tsan

sanopt: build/sanopt/build.ninja
	cmake --build build/sanopt

release: build/release/build.ninja
	cmake --build build/release

test: debug tsan
	ctest --test-dir build/debug --output-on-failure
	ctest --test-dir build/tsan --output-on-failure

fuzz: sanopt
	@for t in $(FUZZ_TARGETS); do \
		echo "== fuzz_$$t ($(FUZZ_SECONDS)s)"; \
		build/sanopt/fuzz_$$t --seconds $(FUZZ_SECONDS) || exit 1; \
	done

# The property tests (tests/test_properties.c) with more cases than `make test` gives them.
PROP_SCALE ?= 20
properties: sanopt
	NEX_PROP_SCALE=$(PROP_SCALE) build/sanopt/nex_tests _prop_

# Mutants of SRC, each tested with `nex_tests FILTER`, in its own build folder build/mutate
# (configured like sanopt); see tools/mutate.py --help for MUTATE_ARGS.
SRC ?=
FILTER ?=
MUTATE_ARGS ?=
mutate:
	@test -n "$(SRC)" || (echo "usage: make mutate SRC=src/x/file.c FILTER=test_filter" && exit 2)
	python3 tools/mutate.py $(SRC) --filter '$(FILTER)' $(MUTATE_ARGS)

sample: debug
	build/debug/nex_sample build/sample.pcap 120

# The application, hidden, driven by tests/app/smoke.script: the demo, then a capture file,
# with a throwaway configuration folder. It checks itself (expect) and leaves a report and a
# recording, checked here.
SMOKE := build/smoke
smoke: debug
	@rm -rf $(SMOKE) && mkdir -p $(SMOKE)/config $(SMOKE)/export
	@build/debug/nex_sample $(SMOKE)/sample.pcap 60 > /dev/null
	@sed -e 's|@DIR@|$(CURDIR)/$(SMOKE)|g' tests/app/smoke.script > $(SMOKE)/smoke.script
	NEX_CONFIG_DIR=$(CURDIR)/$(SMOKE)/config build/debug/nex --hidden \
		--script $(SMOKE)/smoke.script
	@grep -q '^protocol,local_address' $(SMOKE)/export/*.csv \
		&& grep -q 'api.example.com' $(SMOKE)/export/*.csv \
		&& test -s $(SMOKE)/export/nex-capture-*.pcap \
		&& test -s $(SMOKE)/config/settings.json && echo "smoke: ok"

# The README's pictures, from the demo with a fixed clock (macOS: the window server draws them).
screenshots: debug
	@mkdir -p build/screenshots
	@build/debug/nex_sample build/screenshots/sample.pcap 120 > /dev/null
	@for s in tests/app/screenshots/*.script; do \
		name=$$(basename $$s .script); \
		sed -e 's|@DIR@|$(CURDIR)/build/screenshots|g' $$s > build/screenshots/$$name.script; \
		rm -rf build/screenshots/config; \
		NEX_CONFIG_DIR=$(CURDIR)/build/screenshots/config build/debug/nex --hidden \
			--script build/screenshots/$$name.script || exit 1; \
	done
	@# Every picture the scripts took: a script may take more than one.
	@for b in build/screenshots/*.bmp; do \
		sips -s format png $$b --out documentation/screenshots/$$(basename $$b .bmp).png \
			> /dev/null || exit 1; \
	done

run: release
	build/release/nex $(ARGS)

demo: release
	build/release/nex --demo

app: release
	@mkdir -p build/Nex.app/Contents/MacOS build/Nex.app/Contents/Resources build/nex.iconset
	@for s in 16 32 128 256 512; do \
		build/release/nex --write-icon build/nex.iconset/icon_$${s}x$${s}.png $$s; \
		build/release/nex --write-icon build/nex.iconset/icon_$${s}x$${s}@2x.png $$((s * 2)); \
	done
	@iconutil -c icns build/nex.iconset -o build/Nex.app/Contents/Resources/nex.icns
	@cp build/release/nex build/Nex.app/Contents/MacOS/nex
	@cp packaging/macos/Info.plist build/Nex.app/Contents/Info.plist
	@v=$$(build/release/nex --version | sed "s/^nex //; s/+.*//"); \
		plutil -replace CFBundleShortVersionString -string $$v build/Nex.app/Contents/Info.plist && \
		plutil -replace CFBundleVersion -string $$v build/Nex.app/Contents/Info.plist
	@# An ad-hoc signature of the whole bundle binds the Info.plist: without it macOS sees a
	@# process with no bundle identifier and refuses its notifications.
	@codesign --force --sign - build/Nex.app
	@touch build/Nex.app
	@echo "built build/Nex.app (open it, or drag it to /Applications or the Dock)"

format:
	clang-format -i $$(find src tests fuzz -name '*.c' -o -name '*.h' -o -name '*.m')

werror:
	@[ -f build/werror/build.ninja ] || cmake --preset debug -B build/werror -DNEX_WERROR=ON
	cmake --build build/werror

check:
	@$(MAKE) --no-print-directory format-check
	@$(MAKE) --no-print-directory werror
	@$(MAKE) --no-print-directory test
	@$(MAKE) --no-print-directory smoke
	@echo "check: everything passed"

# The Linux jobs of .github/workflows/ci.yml, in a container of the runner's Ubuntu
# (packaging/ci/Dockerfile): `make test` with each compiler of CI_CC, clang with -Werror and
# gcc without, each in build/ci-linux/<compiler>.
CI_CC ?= clang gcc
CI_IMAGE := nex-ci-linux
CI_RUN = docker run --rm $(2) --cap-add SYS_PTRACE -v $(CURDIR):/src -e CC=$(1) \
	-e NEX_BUILD_ROOT=build/ci-linux/$(1) $(CI_IMAGE)

ci-linux-image:
	@docker build -q -t $(CI_IMAGE) - < packaging/ci/Dockerfile > /dev/null

ci-linux: ci-linux-image
	@failed=""; for cc in $(CI_CC); do \
		[ $$cc = clang ] && werror=ON || werror=OFF; \
		echo "== ci-linux: $$cc (WERROR=$$werror)"; \
		$(call CI_RUN,$$cc) sh -c "cmake -S . -B build/ci-linux/$$cc -G Ninja \
			-DCMAKE_BUILD_TYPE=Debug -DNEX_SANITIZE=address,undefined -DNEX_APP=OFF \
			-DNEX_WERROR=$$werror && cmake --build build/ci-linux/$$cc && \
			ctest --test-dir build/ci-linux/$$cc --output-on-failure" || failed="$$failed $$cc"; \
	done; \
	if [ -n "$$failed" ]; then echo "ci-linux: failed with$$failed"; exit 1; fi; \
	echo "ci-linux: passed with $(CI_CC)"

format-check:
	@out=$$(git clang-format --diff --extensions c,h,m $(BASE) -- src tests fuzz 2>&1); status=$$?; \
	case "$$out" in \
	*"diff --git"*) echo "$$out"; \
		echo "Lines changed since $(BASE) are not formatted. Fix them with:"; \
		echo "    git clang-format $(BASE) -- src tests fuzz"; exit 1;; \
	esac; \
	if [ $$status -ne 0 ]; then echo "$$out"; exit $$status; fi; \
	echo "Lines changed since $(BASE) are formatted."

clean:
	rm -rf build compile_commands.json

# A real capture on the default adapter, five seconds, with some DNS and HTTPS traffic made
# meanwhile. Needs the privilege to capture: on macOS the access_bpf group (Wireshark's
# ChmodBPF) or root, on Linux CAP_NET_RAW.
live-check: debug
	@rm -rf build/live && mkdir -p build/live/config
	@(sleep 1; for i in 1 2 3; do curl -s -o /dev/null https://example.com; sleep 0.5; done) &
	NEX_CONFIG_DIR=$(CURDIR)/build/live/config build/debug/nex --hidden --script tests/app/live.script \
		&& echo "live-check: ok"
