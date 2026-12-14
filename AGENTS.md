# AGENTS.md

Instructions for coding agents working on Nex, and for anyone changing its code. Start from
[README.md](README.md) for what Nex is; this file is the operational version: the commands, the
layout, the rules and the recipes.

## What Nex is

A network traffic monitor written from scratch in C11. One executable (`nex`), plus `nex_sample`, which writes a capture of the demo.

- [documentation/](documentation/README.md) has one page per feature, with its keys, actions,
  settings and, under "Limits", what it does not do. Read the page of the area you touch.
- The README's "State" table says what each part has been checked with. Do not present a part
  as checked on something it was not run on (Linux live capture is not, yet).

## Commands

| Command | What it does |
| --- | --- |
| `make` | Debug build with ASan + UBSan in `build/debug`; refreshes `compile_commands.json` |
| `make test` | Unit, property and 3-second fuzz tests under ASan/UBSan, then under TSan |
| `build/debug/nex_tests [filter]` | Only the tests whose name contains `filter` |
| `make werror` | The debug build with `-Werror`, as CI, in `build/werror` |
| `make smoke` | The application, hidden, driven by `tests/app/smoke.script` (needs a display) |
| `make live-check` | A real capture of five seconds on the default adapter (needs the privilege) |
| `make screenshots` | macOS: the documentation's pictures, from `tests/app/screenshots/*.script` |
| `make fuzz` | Every fuzz target for `FUZZ_SECONDS` (default 30) on `build/sanopt` |
| `make properties PROP_SCALE=20` | Every property test with 20 times its cases |
| `make mutate SRC=src/x/f.c FILTER=f_` | Mutation testing of one file against the tests matching the filter (`tools/mutate.py`) |
| `make sample` | `build/sample.pcap`: two minutes of the demo as a capture file |
| `make release`, `make demo`, `make run ARGS=...` | The optimised application |
| `make app` | macOS: `build/Nex.app` |
| `make format` / `make format-check BASE=main` | clang-format the tree / check the changed lines |
| `make check` | format-check, werror, test and smoke, stopping at the first failure |
| `make ci-linux` | The Linux jobs of CI in a container (needs Docker) |

Presets: `debug` (ASan+UBSan), `tsan`, `sanopt`, `release`, `fuzz` (libFuzzer, upstream clang).
Options: `NEX_SANITIZE`, `NEX_WERROR`, `NEX_LIBFUZZER`, `NEX_APP`
(`AUTO`/`ON`/`OFF`), `NEX_RENDERER` (`AUTO`/`METAL`/`OPENGL`).

### What to run before calling a change done

1. `make format-check` and `make werror`: no new warnings, the changed lines formatted.
2. `build/debug/nex_tests <filter>` while iterating, then `make test`.
3. `make smoke` when `src/app` changed, and a line in `tests/app/smoke.script` for a behaviour a
   person can see. These need a window server (a macOS desktop session).
4. For a decoder of input from outside (`src/net`, settings): its fuzz target for at least 30 s.
5. For logic with its own tests (`src/net`, `src/traffic`): `make mutate` on the file changed
   (`MUTATE_ARGS="--diff main"` for the changed lines alone); a surviving mutant is a test to
   write, or a `mutate: ignore (reason)` when it is equivalent.
6. For `src/platform/capture.c`: `make live-check` where you have the privilege.
7. The feature's page in `documentation/` says what the code now does.

Report what you ran and what you could not run.

## Layout and dependencies

See the README's Layout. The CMake targets state the graph:

```
nex_base <- nex_os (platform: os, crash, capture) <- nex_telemetry
nex_base <- nex_net (addr, packet, pcap, filter, services, mmdb, dissect, craft)
nex_net + nex_os + nex_telemetry <- nex_traffic (traffic, settings, demo, engine, stream,
    look/theme)
nex_os + SDL3 <- nex_window      nex_base + FreeType/HarfBuzz/Metal or GL <- nex_gfx
everything <- nex (src/app)
```

Everything but `nex_window`, `nex_gfx` and `src/app` is headless and stays so: it is what the
tests and fuzzers link. Logic goes in a headless module with tests; only what is drawn goes in
`src/app`.

Threads: the capture engine reads and decodes on a thread of its own and hands batches over
under a lock (`traffic/engine.c`); reverse DNS runs on the pool, its answers posted to the main
thread; the traffic model is touched by the main thread alone.

## Rules that hold everywhere

- **Input from outside is hostile**: frames, capture files, MaxMind databases, settings files,
  filters typed by a person. Decoders read only inside what they are given and fail cleanly;
  each has a fuzz target. `ASSERT` is for invariants of our own code only.
- **Every command is a named action** (`k_actions` in `src/app/actions.c`), reachable from a
  button, a key, the menu bar and scripts.
- **Time comes from the packets and from the clock given**: the traffic model never reads the
  clock itself, so a capture file gives the same model everywhere and scripts are reproducible.
- **Almost everything is written by hand.** Allowed libraries: SDL3, FreeType, HarfBuzz, OpenGL
  (Metal on macOS). No libpcap, no capture library, no other dependency.
- **Nothing reaches the network but reverse DNS**, which the person can turn off. Scripted runs
  and the demo use made-up names and places (`traffic/demo.c`).

## C conventions

C11 with `_POSIX_C_SOURCE=200809L`, `_DARWIN_C_SOURCE`, `_DEFAULT_SOURCE`; `-Wall -Wextra
-Wshadow -Wstrict-prototypes -Wmissing-prototypes`; `.clang-format` (LLVM, 4 spaces, 100
columns). Types from `base/base.h`, `Str` strings, arenas and `Array(T)`, `snake_case`
functions prefixed by their module, `PascalCase` types, `k_` tables, `g_` globals. Headers open
with a comment saying what the module is for. Comments say why, in plain sentences. Platform
code stays in `src/platform`.

## Tests

`tests/test.h` (`TEST`, `CHECK`, `CHECK_EQ`, `CHECK_STR`) and `tests/prop.h` (`PROP`, generators
that shrink). Properties live in `tests/test_properties.c`; they print a
`NEX_PROP_REPLAY="..."` line for a failure. Mutation testing: `tools/mutate.py`, see
`documentation/property-and-mutation-tests.md`. Tests are hermetic: temporary files through
`os_temp_file`, no network, no adapter. A bug fixed is a test added.

Application scripts (`tests/app/*.script`): `nex --hidden --script FILE`, the commands at the top
of `src/app/script.c`, the queries in `app_query` there. A script's clock stands still until
`advance` moves it; the demo and files are read against it.

## Recipes

Source files are listed by hand in `CMakeLists.txt`.

- **A source file**: its module's `add_library`, or `add_executable(nex ...)` and the file map
  at the top of `src/app/app.h`.
- **A test file**: `add_executable(nex_tests ...)`.
- **A fuzz target**: `fuzz/fuzz_x.c`, and `x` in three lists that must stay equal: the
  `foreach` in `CMakeLists.txt`, `FUZZ_TARGETS` in the Makefile, the `fuzz` job in
  `.github/workflows/ci.yml`.
- **An action**: a function and a row in `k_actions` (`actions.c`), a key in `k_keys` if it
  deserves one, an item in `app_install_menus` if a person should find it, and a line in
  `documentation/keymap.md`.
- **A setting**: a field in `Settings` (`traffic/settings.h`), its default in
  `settings_default`, its parsing with clamping and its writing in `settings.c`, a test, and a
  line in `documentation/settings.example.jsonc` and `settings.md`.
- **A theme color**: `THEME_COLORS` in `src/look/theme.h`, a value in `theme_builtin`.
- **An icon**: an SVG in `icons/` (24-unit view box, strokes 1.8 wide with round ends, as the others), a name in `UiIcon` and
  in `k_ui_icons` (`src/app/icons.c`), in the same order.
- **A service**: a row in `k_services` (`net/services.c`), in port order (a test checks it).
