# Architecture

This page says how Nex's code is laid out: its modules and the order they depend on each other
in, and its threads. Each source file starts with a comment that says
what it is for; `src/app/app.h` has a map of the application's files.

## Modules

Each module is a folder of `src/` and a static library in `CMakeLists.txt`. A module uses only
those before it in this order; the headless ones never link graphics, so the tests and the fuzz
targets build without a display.

```
nex_base  <-  nex_os  <-  nex_telemetry
nex_base  <-  nex_net
nex_net, nex_os, nex_telemetry  <-  nex_traffic  <-  nex (src/app)
                                                        ^
nex_base  <-  nex_gfx;   nex_os  <-  nex_window  --------+
```

| Library | Folder | What it holds |
| --- | --- | --- |
| `nex_base` | `src/base` | Arenas, arrays, strings, hash maps, UTF-8 and graphemes, the thread pool, JSON, key names, PNG and SVG. No system calls beyond memory and threads |
| `nex_os` | `src/platform/os.c`, `crash.c`, `capture.c` | Files and the clock, crash reports, live capture: the adapters, BPF on macOS, `AF_PACKET` on Linux, reverse lookups |
| `nex_telemetry` | `src/telemetry` | What Nex measures about itself: latencies, counters and gauges with their histograms, the event log, the watchdog of the main thread and the crash and hang reports (see [Telemetry](telemetry.md)). Safe from any thread |
| `nex_net` | `src/net` | What the network says, as values: addresses (`addr`), frames (`packet`), capture files (`pcap`), filters (`filter`), the services of ports (`services`), MaxMind DB files (`mmdb`), what application messages say (`dissect`: DNS, HTTP, TLS, QUIC) and those messages written out for the demo and the tests (`craft`). Pure functions of bytes, fuzzed |
| `nex_traffic` | `src/traffic`, `src/look` | What a capture has seen (`traffic`: connections, hosts, services, the history, notices, the CSV), the settings (`settings`), the demo (`demo`), the engine that runs a source on its thread (`engine`), conversations put back together (`stream`), and the themes (`look/theme`) |
| `nex_window` | `src/platform/window_sdl.c`, `cocoa.m` | The window, events, menus, dialogs, the clipboard, notifications, through SDL3, with Cocoa on macOS for what SDL lacks |
| `nex_gfx` | `src/gfx` | The renderer (Metal on macOS, OpenGL elsewhere), batches of rectangles and glyphs, fonts through FreeType and HarfBuzz with one atlas |
| `nex` | `src/app` | The application: the event loop, the views, the actions, the session, scripts |

`nex_net` and `nex_os` do not know each other: capture hands raw frames upward, and only
`nex_traffic` puts the two together. `nex_traffic` knows nothing of the window: a capture runs,
and is tested, without one.

The application's files (`src/app`):

| File | What it does |
| --- | --- |
| `main.c` | Start-up, the arguments, the event loop, input routing |
| `ui.c` | The theme applied, text, and the widgets: buttons, switches, fields, cards, scroll bars |
| `icons.c`, `icon.c` | The interface's icons (`icons/*.svg`, embedded at build time); Nex's logo, drawn by code |
| `about.c` | The About panel |
| `panels.c` | The window's frame: sidebar, tab bar, status bar, tooltips, the thumbnail |
| `start.c`, `overview.c`, `inspect.c`, `notices.c`, `settings_view.c` | The start page and the four tabs |
| `actions.c` | The named actions, their keys, the menu bar |
| `session.c` | A capture: its engine and traffic, names and places of hosts, the blacklist, announcements, exports, the settings file |
| `script.c` | Scripted input and checks, and the queries |
| `perf.c` | The status bar's CPU, memory and frame meters, and the performance panel |
| `telemetry.c` | The Input button and the telemetry panel: metrics, events, reports |

The interface is immediate-mode: each frame lays out and draws everything, and
registers the rectangles the mouse acts on, each with an action's name. Nothing is kept between
frames but the application's state. Every command is an action by name (see
[Keymap](keymap.md)), so a button, a key, a menu item and a script do the same thing the same
way.

## Threads

| Thread | What runs on it |
| --- | --- |
| Main | Events, drawing, the model (`Traffic`), the settings, MaxMind lookups, notices. Everything that changes what is drawn |
| Capture | One per capture, in `engine.c`: reads the adapter, the file or the demo, decodes each frame, applies the filter, writes the recording, and queues the packets. It wakes the main thread when a batch is ready (not for every frame) |
| Pool | Four workers (`base/pool`), for reverse DNS: at most eight lookups outstanding. Answers come back to the main thread through the pool's queue, and are dropped when their capture is gone |

The capture thread and the main thread share only the engine's queue and status, under a lock.
A live source that gets more than two million packets ahead of the main thread drops the excess
and counts it; a file waits for room instead (three hundred thousand packets). The main thread
adds at most two hundred thousand packets a frame, so a large file never freezes the window.

The main loop sleeps until something happens: an event, a batch, the caret's blink, or, during
a live capture, the next quarter of a second. Traffic is drawn again at most ten times a second;
input is answered at once.

With `--script`, the engine is synchronous: no capture thread, frames read or made on the main
thread against the script's clock, so every run sees the same thing (see
[Testing](testing.md)). A live adapter cannot be read that way.

## Time

The model's time is the packets' time. Seconds of the history close when a packet of a later
second arrives, or, for a live source, when the clock moves on (`traffic_tick`). So a capture
file gives the same model on every machine, and a script's clock decides everything the demo
shows.
