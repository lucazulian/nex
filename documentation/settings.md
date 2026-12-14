# Settings

Nex keeps what you choose in one file, `settings.json`, in the configuration folder. Every
key is optional. Nearly every setting is also in the Settings tab, and a change made there is
written to the file at once and takes effect at once. This page says where the file is, how it
is read and written, and lists every key. The pages of the features say more about each one;
[settings.example.jsonc](settings.example.jsonc) has them all in one file.

## Where settings live

The configuration folder is the first of these that applies:

1. `$NEX_CONFIG_DIR`, when the variable is set and not empty;
2. `$XDG_CONFIG_HOME/nex`, when that variable is set and not empty;
3. `~/.config/nex`.

The Settings tab says where the file is, under its title (`Kept in PATH`). It opens with the
Settings tab, View > Settings, Nex > Settings…, Cmd+4 or Cmd+, (`tab-settings`); it can be
opened with no capture.

What the folder holds:

| Path | What it is |
| --- | --- |
| `settings.json` | The settings (this page), written by Nex |
| `crash.txt` | Written only when Nex crashes: the version, the signal and a backtrace |

Nothing else is written there. Reports and recordings go to the export folder (see
[Capture files](capture-files.md#the-export-folder)).

## How the file is read and written

- The file is read once, at start. It is JSON with two additions: comments (`//` and `/* */`)
  and trailing commas. The top level must be an object.
- A missing key keeps its default. An unknown key is ignored. A value of the wrong type is
  ignored. A number out of range is brought into range: a `font_size` of 100 becomes 24.
- A file that does not parse is reported on the terminal
  (`nex: PATH: REASON; the settings are the defaults`), and Nex starts with the defaults.
- Nex writes the whole file again each time a setting changes from the window, and when a
  capture starts (it keeps the adapter and the filter). It writes every key, with two spaces of
  indentation. Comments and unknown keys you wrote are not kept.
- Changes made by hand while Nex runs are not read, and are lost at its next write: quit Nex
  first.

## Every key

### Appearance

| Key | Values | Default | Meaning |
| --- | --- | --- | --- |
| `theme` | A built-in theme's name, or `"system"` | `"system"` | See [Themes](themes.md). An unknown name gives `nex-dark` |
| `font_size` | 9 to 24 | 13 | The interface's text size, in points. Cmd+= and Cmd+- change it by one |
| `sidebar` | `true`, `false` | `true` | Whether the sidebar shows. Cmd+B toggles it |
| `capture.payload_bytes` | 0..1024 | `256` | Bytes kept of each packet's payload (see [What packets carry](payloads.md)) |
| `capture.dissect` | `true`, `false` | `true` | DNS, HTTP, TLS and QUIC read |
| `capture.streams` | `true`, `false` | `true` | Conversations put back together |
| `capture.stream_kb` | 16..16384 | `256` | Kept of each direction of a conversation |
| `capture.streams_mb` | 8..2048 | `128` | Kept of all conversations together |
| `telemetry.metrics` | `true`, `false` | `true` | Latencies, counts and gauges, in memory (see [Telemetry](telemetry.md)) |
| `telemetry.diagnostics` | `true`, `false` | `true` | The event log, crash and hang reports on disk |
| `telemetry.hang_ms` | 0, 100..600000 | `2000` | The main thread busy this long is a hang; 0 for no hang reports |
| `frame_meter` | `true`, `false` | `true` | The meters at the right of the status bar: input latency, CPU and RAM, frame times (see [Performance](performance.md)) |

### `capture`

| Key | Values | Default | Meaning |
| --- | --- | --- | --- |
| `capture.device` | An adapter's name | `""` | The adapter chosen at start; `""` for the system's likely one. Written when a capture starts on an adapter |
| `capture.filter` | A filter | `""` | The filter in the start page's field at start. Written when a capture starts. See [Filters](filters.md) |
| `capture.promiscuous` | `true`, `false` | `false` | Ask the adapter for other machines' frames too. See [Capturing](capturing.md#promiscuous-mode) |
| `capture.snaplen` | 64 to 262144 | 262144 | Bytes kept of each frame read from an adapter and of each frame recorded |

### `notifications`

| Key | Values | Default | Meaning |
| --- | --- | --- | --- |
| `notifications.packets.enabled` | `true`, `false` | `false` | An alert when a second has more packets than the threshold |
| `notifications.packets.threshold` | 1 to 1000000000000 | 1000 | Packets in a second, in and out together |
| `notifications.bytes.enabled` | `true`, `false` | `false` | An alert when a second has more bytes than the threshold |
| `notifications.bytes.threshold` | 1 to 1000000000000 | 10000000 | Bytes in a second |
| `notifications.favorites` | `true`, `false` | `true` | An alert when a favorite exchanges data |
| `notifications.blacklisted` | `true`, `false` | `true` | An alert when a blacklisted host is seen |
| `notifications.sound` | `true`, `false` | `false` | The system's alert sound with notices |
| `notifications.system` | `true`, `false` | `true` | A notification of the system when Nex is not in front |

See [Notifications](notifications.md).

### `hosts`

| Key | Values | Default | Meaning |
| --- | --- | --- | --- |
| `hosts.reverse_dns` | `true`, `false` | `true` | Ask the system's resolver for hosts' names |
| `hosts.country_db` | A path, or `""` | `""` | A MaxMind DB file with countries |
| `hosts.asn_db` | A path, or `""` | `""` | A MaxMind DB file with autonomous systems |
| `hosts.blacklist` | A path, or `""` | `""` | A text file of addresses and networks |
| `hosts.favorites` | A list of addresses | `[]` | Favorite hosts, at most 64. Entries that are not addresses are dropped; addresses are written back in their usual form (`2001:DB8::1` becomes `2001:db8::1`) |

See [Hosts](hosts.md). Paths are taken as written: `~` is not expanded.

### `chart`

| Key | Values | Default | Meaning |
| --- | --- | --- | --- |
| `chart.seconds` | 30 to 3600 | 60 | How far back the chart goes |
| `chart.unit` | `"bytes"`, `"packets"` | `"bytes"` | What the chart and the busiest lists count |

See [Overview](overview.md).

### Exports

| Key | Values | Default | Meaning |
| --- | --- | --- | --- |
| `export_dir` | A folder, or `""` | `""` | Where reports and recordings go; `""` for `~/Downloads` |

See [Capture files](capture-files.md#the-export-folder).

## The whole file

This is the file Nex writes with the defaults:

```json
{
  "theme": "system",
  "font_size": 13,
  "sidebar": true,
  "frame_meter": true,
  "capture": {
    "device": "",
    "filter": "",
    "promiscuous": false,
    "snaplen": 262144
  },
  "notifications": {
    "packets": {
      "enabled": false,
      "threshold": 1000
    },
    "bytes": {
      "enabled": false,
      "threshold": 10000000
    },
    "favorites": true,
    "blacklisted": true,
    "sound": false,
    "system": true
  },
  "hosts": {
    "reverse_dns": true,
    "country_db": "",
    "asn_db": "",
    "blacklist": "",
    "favorites": []
  },
  "chart": {
    "seconds": 60,
    "unit": "bytes"
  },
  "export_dir": ""
}
```

## Limits

- The file is not watched: a change by hand needs a restart, and Nex writes over it at its next
  change.
- A file that does not parse is left alone: Nex starts with the defaults, says why on standard
  error, and keeps no change (the status bar says so) until the file is fixed.
- There are no per-capture or per-adapter settings, and no key bindings to change.
- Strings longer than their room are cut: 63 bytes for `theme` and `capture.device`, 511 for
  `capture.filter` and for paths.
