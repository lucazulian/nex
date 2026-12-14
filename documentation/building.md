# Building Nex

Nex is built with CMake and Ninja. A `Makefile` at the root wraps the CMake presets, so every
common task is one `make` command. This page lists what you need, the presets and options,
every `make` target, how to make the macOS application bundle, the Nix package, and what CI
runs. If you work on Nex itself, also read `AGENTS.md` at the root: it says which checks to run
before a change is done.

## What you need

| Needed for | What |
| --- | --- |
| Everything | A C11 compiler (clang or gcc), CMake 3.20 or later, Ninja |
| The window (`nex`) | SDL3, FreeType and HarfBuzz, found with `pkg-config`, and something to draw with: Metal on macOS (part of the system), OpenGL elsewhere |
| `make format`, `make format-check` | `clang-format` (not needed to build) |
| `make app`, `make screenshots` | macOS, with `iconutil`, `plutil`, `codesign` and `sips` (part of the system) |
| `make ci-linux` | Docker |

Nex needs no capture library (no libpcap: it reads BPF devices and packet sockets itself) and
no TLS library (no OpenSSL: it opens no connection of its own; the names of hosts come from the
system's resolver). Nothing is downloaded at build
time.

When SDL3, FreeType, HarfBuzz or OpenGL is missing, the build does not fail: it says
`building headless only` and builds everything but the window: the tests, the fuzz targets and
`nex_sample`. Set `NEX_APP=ON` (below) to make a missing library an error instead.

### macOS

```sh
brew install cmake ninja pkg-config sdl3 freetype harfbuzz clang-format
```

To capture, Nex needs access to the BPF devices: see [Capturing](capturing.md).

### Linux

The headless part needs only:

```sh
sudo apt-get install cmake ninja-build      # Debian, Ubuntu
sudo dnf install cmake ninja-build          # Fedora
```

For the window, also install `pkg-config` and the development packages of SDL3, FreeType,
HarfBuzz and OpenGL; CMake looks them up with `pkg-config` under the names `sdl3`, `freetype2`
and `harfbuzz`. Nex looks for its interface font under `/usr/share/fonts` (Noto Sans or DejaVu
Sans, and DejaVu Sans Mono or Liberation Mono for figures): install one of them.

To capture, give the program the capability once after each build:

```sh
sudo setcap cap_net_raw,cap_net_admin=eip build/release/nex
```

### Nix

Without Homebrew or a distribution's packages, Nix builds Nex on macOS and Linux from the
checkout, with every dependency taken from nixpkgs:

```sh
nix-build              # Nex in ./result: ./result/bin/nex
nix-env -if .          # or install it in your profile
```

`default.nix` at the root takes nixpkgs from `<nixpkgs>` (pass another with
`--arg pkgs 'import /path/to/nixpkgs {}'`) and calls `packaging/nix/package.nix`, an ordinary
`callPackage` derivation. It builds only `nex`, with `NEX_APP=ON`, and installs:

| System | What | Where |
| --- | --- | --- |
| macOS | The application bundle, as `make app` makes it (icons made with `png2icns`), with an ad-hoc signature | `result/Applications/Nex.app`, and `result/bin/nex` pointing into it |
| Linux | The program, its icon at seven sizes and a desktop entry (category Network, Monitor; opens pcap and pcapng files) | `result/bin/nex`, `result/share/icons`, `result/share/applications` |

The version is the one `CMakeLists.txt` states. On Linux the package points the DejaVu fonts at
nixpkgs' copy, since NixOS has no `/usr/share/fonts`. Capturing still needs the capability:
Nix's store is read-only, so copy the program elsewhere before `setcap`, or use the demo and
capture files.

## Presets and options

| Preset | Build | Folder |
| --- | --- | --- |
| `debug` | Debug, AddressSanitizer and UndefinedBehaviorSanitizer | `build/debug` |
| `tsan` | Debug, ThreadSanitizer, headless | `build/tsan` |
| `sanopt` | Optimised (`RelWithDebInfo`) with ASan and UBSan, headless, for long fuzz runs | `build/sanopt` |
| `release` | Optimised (`RelWithDebInfo`), no sanitizers | `build/release` |
| `fuzz` | Optimised, ASan and UBSan, fuzz targets linked against libFuzzer (upstream clang), headless | `build/fuzz` |

| Option | Values | Default | Meaning |
| --- | --- | --- | --- |
| `NEX_APP` | `AUTO`, `ON`, `OFF` | `AUTO` | Build the window: when its libraries are found, always (an error without them), never |
| `NEX_RENDERER` | `AUTO`, `METAL`, `OPENGL` | `AUTO` | Metal on macOS, OpenGL elsewhere; `METAL` needs macOS |
| `NEX_SANITIZE` | `address,undefined`, `thread`, `""` | `""` | Sanitizers |
| `NEX_WERROR` | `ON`, `OFF` | `OFF` | Warnings are errors |
| `NEX_LIBFUZZER` | `ON`, `OFF` | `OFF` | Link the fuzz targets against libFuzzer |

On macOS the window draws with Metal, and OpenGL is not needed. To build the OpenGL renderer on
a Mac, for example to compare the two, give it a folder of its own:

```sh
cmake --preset release -B build/opengl -DNEX_RENDERER=OPENGL
cmake --build build/opengl --target nex
```

What is built:

| Target | What it is |
| --- | --- |
| `nex` | The application |
| `nex_tests` | Unit and property tests; see [Testing](testing.md) |
| `nex_sample` | `nex_sample PATH [SECONDS] [SEED]`: a pcap file of the demo's traffic |
| `fuzz_packet`, `fuzz_pcap`, `fuzz_filter`, `fuzz_mmdb`, `fuzz_settings`, `fuzz_json` | The fuzz targets |

## Make targets

Each build goes to its own folder under `build/`. A target configures its folder the first time
it runs.

| Command | What it does | Output |
| --- | --- | --- |
| `make` (same as `make debug`) | Debug build with ASan and UBSan; links `compile_commands.json` at the root | `build/debug` |
| `make release` | Optimised build, no sanitizers. The one to use day to day | `build/release/nex` |
| `make run` | `make release`, then runs it with `ARGS` (default `--demo`): `make run ARGS="--file x.pcap"` | |
| `make demo` | `make release`, then `nex --demo` | |
| `make app` | macOS: `make release`, then the application bundle (below) | `build/Nex.app` |
| `make tsan`, `make sanopt` | The `tsan` and `sanopt` presets | `build/tsan`, `build/sanopt` |
| `make test` | Builds `debug` and `tsan`, then runs ctest in both: the unit and property tests and 3 seconds of every fuzz target | |
| `make properties` | The property tests in `sanopt` with `PROP_SCALE` (default 20) times their cases | |
| `make fuzz` | Every fuzz target in `sanopt` for `FUZZ_SECONDS` (default 30) | |
| `make sample` | Two minutes of the demo's traffic as a capture file | `build/sample.pcap` |
| `make smoke` | The application, hidden, driven by `tests/app/smoke.script`; needs a display | `build/smoke` |
| `make live-check` | A real capture of five seconds on the default adapter; needs the privilege to capture | `build/live` |
| `make screenshots` | macOS: the documentation's pictures, taken again from the demo | `documentation/screenshots/*.png` |
| `make format` | `clang-format -i` on every `.c`, `.h` and `.m` under `src`, `tests` and `fuzz` | |
| `make format-check` | Fails when the lines changed since `BASE` (default `main`) are not formatted, and prints how to fix them. CI uses `clang-format` 23.1.5 | |
| `make werror` | The debug build with warnings as errors, as CI builds, in a folder of its own | `build/werror` |
| `make check` | Everything a change must pass, stopping at the first failure: `format-check`, `werror`, `test`, `smoke` | |
| `make ci-linux` | The Linux jobs of CI in a container of CI's Ubuntu (`packaging/ci/Dockerfile`): `make test`'s ctest with clang and `-Werror`, then gcc; `CI_CC=gcc` for one | `build/ci-linux/CC` |
| `make clean` | Removes `build/` and `compile_commands.json` | |

Add `WERROR=ON` to a build target to turn warnings into errors: `make WERROR=ON`. It is passed
to CMake only when a folder is configured the first time; `make werror` keeps a folder of its
own instead.

## The macOS application

`make app` builds `build/Nex.app`: the release program, an icon drawn by `nex --write-icon` at
every size `iconutil` wants, `packaging/macos/Info.plist` with the version of the program, and
an ad-hoc signature of the whole bundle. The bundle declares `.pcap`, `.pcapng` and `.cap`
files. Open it, or drag it to `/Applications` or the Dock.

The bundle matters for one thing: macOS gives system notifications only to a program in a
signed bundle (see [Notifications](notifications.md)). Its privilege to capture is the same as
the program's: the `access_bpf` group.

## CI

`.github/workflows/ci.yml` runs on every push to `main` and every pull request:

| Job | What it runs |
| --- | --- |
| Linux clang, Linux gcc | `make test` on Ubuntu 24.04, headless, with `-Werror` for clang |
| macOS | `make test WERROR=ON`; `make smoke` (allowed to fail); the release build with `NEX_APP=ON`; the OpenGL renderer; `make app`, kept as an artifact |
| Format | `make format-check` against the base of the change |
| Fuzz | The `fuzz` preset with libFuzzer, a minute per target; crashes kept as artifacts |

## Limits

- macOS and Linux only.
- The Linux CI jobs build no window: the application is built and smoke-tested on macOS alone.
- The Linux build looks for fonts at fixed paths; a system without any of them gets
  `nex: no usable font found`.
