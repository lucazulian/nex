# Nex documentation

Nex is a network traffic monitor: it reads the frames an adapter of this machine sees, or a
capture file, and shows what talks to what, how much, and since when. It is written from
scratch in C. These pages describe what it does and how to set it up, one feature per page, each
ending with its limits. How the code is laid out and the rules a change follows are in
`AGENTS.md` at the root of the repository, and in [Architecture](architecture.md).

Every page about a feature that has settings shows them as a `settings.json` excerpt, each key
with its default and the values it takes. All the keys together are in
[settings.example.jsonc](settings.example.jsonc).

![The Overview tab on the demo's traffic](screenshots/overview.png)

## Getting started

| Page | What it covers |
| --- | --- |
| [Building and running](building.md) | Dependencies, presets, `make` targets, the macOS app, Nix, CI |
| [Command line](command-line.md) | The arguments of `nex`, the environment variables it reads |
| [Settings](settings.md) | Where `settings.json` is, how it is read and written, every key |
| [Keymap](keymap.md) | Every key, every action by name, the menu bar |
| [Themes](themes.md) | The built-in themes, `system`, every color name |
| [Performance](performance.md) | The status bar's meters: input latency, CPU, memory, frame times; the performance panel |
| [Telemetry](telemetry.md) | The Input button and the telemetry panel: metrics, the event log, crash and hang reports |

## Capturing

| Page | What it covers |
| --- | --- |
| [Capturing](capturing.md) | The start page, adapters, the privilege to capture on macOS and Linux, promiscuous mode, the demo, stopping and closing |
| [Capture files](capture-files.md) | Opening pcap and pcapng files, what is read of them, recording to pcap, the CSV report |
| [Filters](filters.md) | The filter language, its error messages, its canonical form, what it does not take from pcap-filter |

## Looking at the traffic

| Page | What it covers |
| --- | --- |
| [Overview](overview.md) | The four cards, the chart in and out, the busiest hosts and services |
| [Inspect](inspect.md) | The table of connections: columns, sorting, search, protocols, favorites, the detail, the keyboard |
| [What packets carry](payloads.md) | Each packet's bytes, what DNS, HTTP, TLS and QUIC say in clear, conversations put back together |
| [Hosts](hosts.md) | Names by reverse DNS, countries and networks from MaxMind DB files, favorites, the blacklist |
| [Notifications](notifications.md) | Alerts on rates, favorites and the blacklist; sound, system notifications, the badge |
| [Thumbnail](thumbnail.md) | The chart alone, in a small window above the others |

## Working on Nex

| Page | What it covers |
| --- | --- |
| [Testing](testing.md) | Unit tests, property tests, fuzz targets, the smoke script, `make live-check`, the script language, screenshots |
| [Property tests and mutation testing](property-and-mutation-tests.md) | The `PROP` framework, its replay and shrinking, `make properties`; `make mutate` and `tools/mutate.py`, the scores |
| [Architecture](architecture.md) | Modules and their order, threads |

## Keeping this folder right

Each change to Nex that a person can see updates the page of its feature in the same change.
That covers an action, a key, a menu entry, a setting, a file Nex reads or writes, an argument
or a limit. A new feature gets a new page and a row above. The code is the reference when the
two disagree.
