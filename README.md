<img src="documentation/logo/nex.svg" alt="Nex logo" width="96">

# Nex

A network traffic monitor written from scratch in C11: what goes in and out of this machine,
who it talks to, over which services, as it happens.

![The Overview of the demo's traffic: totals, the chart in and out, the busiest hosts and services](documentation/screenshots/overview.png)

The Overview of the demo's traffic: the totals, the chart (in above the axis, out below), and
the busiest hosts and services, each a click away from its connections.

| | |
| --- | --- |
| ![The flow of a connection](documentation/screenshots/inspect.png) | ![The details of a connection](documentation/screenshots/details.png) |
| Inspect: every connection, and the one chosen with its last minute and its packets as they pass | The same connection's details: its flags, its timing, its host, country and network |
| ![A capture file read with a filter](documentation/screenshots/capture-file.png) | ![The start page](documentation/screenshots/start.png) |
| A capture file read with a filter, its HTTPS connections searched | The start page: an adapter of this machine, a filter checked as it is typed |

![The status bar's meters and the performance panel](documentation/screenshots/performance.png)

What Nex measures about itself: in the status bar the time from an input to the frame that
shows it, the processor and the memory with their last half minute, each frame's time; a
click opens the panel with their last two minutes.

| | |
| --- | --- |
| ![Notifications](documentation/screenshots/notifications.png) | ![The Overview in catppuccin-mocha](documentation/screenshots/overview-catppuccin.png) |
| Notifications raised by the alerts: rates over their thresholds, a favorite seen | Five minutes of the demo in catppuccin-mocha, one of the 26 themes |
| ![Settings in nex-light](documentation/screenshots/settings-light.png) | ![The thumbnail mode](documentation/screenshots/thumbnail.png) |
| Settings, in nex-light | The thumbnail mode: a small window over the others, the chart alone |
| ![The bytes of a TLS ClientHello](documentation/screenshots/packet-bytes.png) | ![An HTTP conversation](documentation/screenshots/conversation.png) |
| A packet's bytes: the server name of a TLS hello, readable in clear | A conversation in clear, put back together from its segments |
| ![DNS read in the flow](documentation/screenshots/dns-flow.png) | |
| DNS questions and answers, read in a connection's flow | |
| ![The telemetry's metrics](documentation/screenshots/telemetry.png) | ![The telemetry's events](documentation/screenshots/telemetry-events.png) |
| Telemetry: every series measured, the one chosen as a chart and a histogram | Its event log: captures started and read, drops, hangs |

The pictures are of the demo and of a capture of it, made by `make screenshots` from
`tests/app/screenshots/` (macOS).

- **Sources**: an adapter of this machine, live (BPF on macOS, packet sockets on Linux, no
  capture library), a capture file (pcap and pcapng), or the demo, made-up traffic to try Nex
  without the privilege a capture needs.
- **Filters**: pcap's language, in part (`tcp port 443`, `not arp`, `src net 10.0.0.0/8 or
  ip6`), checked as it is typed, the mistake shown at its column.
- **Overview**: bytes and packets in and out, the hosts and connections, what the filter left
  out and what was dropped; a chart of the last 30 seconds to the last hour, in bytes or
  packets; the busiest hosts and services, a click away from their connections.
- **Inspect**: every connection (protocol, local and remote address and port, service, host
  name, country, packets, bytes, last seen), sorted by any column, searched in all of them,
  narrowed to a protocol or to the favorites; one in detail, with its last minute as a
  chart and its packets one by one as they pass, and its flags, its timing and its host.
- **What packets carry**: the bytes of each packet as a hex dump; what DNS, HTTP, TLS and QUIC
  say in clear (the names asked for and their answers, requests and responses, the server name
  of each HTTPS connection and the protocols it uses); and whole TCP and UDP conversations put
  back together in order, as text or hex. Kept in memory only, with limits.
- **Hosts**: names by reverse DNS, countries and autonomous systems from MaxMind DB files
  (DB-IP's or GeoLite2's), favorites, and a blacklist of addresses and prefixes.
- **Services**: the service of each connection from its port, from a table of about 210 ports.
- **Notifications**: alerts over a rate of packets or bytes a second, when a favorite exchanges
  data, when a blacklisted host is seen; with a sound and a notification of the system.
- **Exports**: a recording of what the filter keeps, as a pcap file, started and stopped at any
  time; a report of every connection, as CSV.
- **The window**: a sidebar, a tab bar and a status bar, 26 themes (and one that follows the
  system), the thumbnail mode (a small window over the others with the chart alone), named
  actions with keys and a menu bar; in the status bar, Nex's own input latency, CPU, memory
  and frame times, with a panel of their last two minutes.
- **Telemetry**: what Nex measures about itself (latencies of inputs, frames, actions, the
  capture's batches, name lookups; counts and gauges), an event log, and crash and hang
  reports from a watchdog of the main thread, in a panel with a chart and a histogram of each
  series. Nothing leaves the machine.

## State

What each part has been checked with.

| Part | Documentation | State |
| --- | --- | --- |
| Frames, addresses, capture files, filters, services, MaxMind DB | [Filters](documentation/filters.md), [Capture files](documentation/capture-files.md), [Hosts](documentation/hosts.md) | done: unit, property and fuzz tests |
| The traffic model, alerts, settings | [Overview](documentation/overview.md), [Notifications](documentation/notifications.md), [Settings](documentation/settings.md) | done: unit and property tests |
| Live capture | [Capturing](documentation/capturing.md) | macOS checked on a real adapter (`make live-check`); Linux (AF_PACKET) written to the same interface, built in CI, not yet run on a real adapter |
| The application | [Inspect](documentation/inspect.md), [Thumbnail](documentation/thumbnail.md), [Keys and actions](documentation/keymap.md) | done on macOS (Metal), scripted by `make smoke`; the OpenGL build is compiled in CI |
| Reverse DNS, country and ASN databases | [Hosts](documentation/hosts.md) | the lookups are tested; real databases are the person's to download |

## Building

```sh
brew install cmake ninja pkg-config sdl3 freetype harfbuzz   # macOS
make release && build/release/nex --demo
```

On Linux: a C11 compiler, CMake, Ninja, pkg-config, SDL3, FreeType, HarfBuzz and OpenGL. No
capture library and no TLS library: Nex talks to BPF and to packet sockets itself.
[documentation/building.md](documentation/building.md) has the rest, Nix included.

Capturing needs a privilege: on macOS read access to `/dev/bpf*` (the `access_bpf` group that
Wireshark's ChmodBPF sets up, or root), on Linux `CAP_NET_RAW`
(`sudo setcap cap_net_raw,cap_net_admin=eip build/release/nex`). Capture files and the demo
need none.

```sh
nex                      # the start page
nex --demo               # made-up traffic
nex capture.pcapng       # a capture file
nex --device en0 --filter "tcp port 443"
```

## Development

[AGENTS.md](AGENTS.md) is the operational guide: commands, layout, rules and recipes.
`make check` runs what a change must pass: the format of the changed lines, a build with
warnings as errors, the unit, property and fuzz tests under ASan/UBSan and under TSan, and the
scripted smoke test of the application.

## Layout

```
src/base       arenas, strings, arrays, hash maps, UTF-8, graphemes, thread pool, JSON, keys,
               PNG, SVG
src/platform   os.c, crash.c; capture.c: adapters, BPF and packet sockets, reverse DNS;
               window_sdl.c and cocoa.m: the window, menus, notifications
src/net        addresses, frames (Ethernet, VLAN, loopback, Linux cooked, IPv4, IPv6, TCP, UDP,
               ICMP, ARP), pcap and pcapng, filters, services, MaxMind DB, what DNS, HTTP,
               TLS and QUIC say (dissect), those messages written out (craft)
src/traffic    the traffic model, the settings, the demo, the capture engine, conversations
               put back together (stream)
src/telemetry  metrics, the event log, the hang watchdog and crash reports
src/look       the themes
src/gfx        the renderer: Metal on macOS, OpenGL elsewhere; fonts and glyph atlas
src/app        the executable; its map of files is the comment at the top of app.h
tests          unit and property tests, the sample capture writer, application scripts
fuzz           one file per fuzz target
icons          the interface's icons, embedded at build time
documentation  one page per feature
packaging      macOS Info.plist, the Nix package, the image of `make ci-linux`
```

## Sponsoring

Nex is free software under the GPLv3, written and maintained in spare time. If it helps you see
what your machine sends and receives, you can
[sponsor its development](https://github.com/sponsors/lucazulian): it goes toward prebuilt
releases, more platforms and faster fixes.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
