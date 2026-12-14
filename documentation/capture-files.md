# Capture files

Nex reads the files tcpdump, Wireshark and Nex itself write: classic pcap and pcapng. A file
is a capture like any other: the filter applies, and every tab shows what it holds. It is read
as fast as it can be, on the capture thread, to its end; the window keeps answering meanwhile.
Nex also writes pcap files (a recording of what a capture keeps) and a CSV report of the
connections.

![A capture file read with a filter, its HTTPS connections searched](screenshots/capture-file.png)

## Opening a file

| Where | What |
| --- | --- |
| Open capture file… on the start page, Open capture file… in the sidebar, Capture > Open Capture File…, Cmd+O | The system's file dialog. Several files may be chosen; each is opened in turn, so the last one stays |
| Dropping a file on the window | Opens it, from any page |
| `nex PATH`, `nex --file PATH` | Opens it at start; see [Command line](command-line.md) |
| The Finder (the application bundle) | `Nex.app` declares `.pcap`, `.pcapng` and `.cap` files, so it is offered in Open With |

The filter in the start page's field applies: type it before opening the file. While the file
is read the status bar shows `reading NAME: 42%`; at its end, `read NAME: N frames`, and the
sidebar shows `read`. The time in the status bar is then the time between the file's first and
last packet, and the chart ends at `end` instead of `now`.

The demo's own traffic as a file: `make sample` writes `build/sample.pcap` (two minutes), and
`build/debug/nex_sample PATH [SECONDS] [SEED]` writes any length.

## What is read

| Format | What Nex takes |
| --- | --- |
| pcap | Either byte order, microsecond or nanosecond timestamps (the two magic numbers), version 2 |
| pcapng | Section header, interface description, enhanced packet, simple packet and the old packet block. Several interfaces (up to 64), each with its own link type and time resolution (`if_tsresol`); several sections. Other blocks are skipped |

Link types decoded:

| Link type | Number | Shown as |
| --- | --- | --- |
| BSD loopback (`LINKTYPE_NULL`) | 0 | BSD loopback |
| Ethernet, with up to four 802.1Q or 802.1ad VLAN tags | 1 | Ethernet |
| Raw IP | 101 | Raw IP |
| OpenBSD loopback | 108 | OpenBSD loopback |
| Linux cooked capture, version 1 | 113 | Linux cooked |
| IPv4 | 228 | IPv4 |
| IPv6 | 229 | IPv6 |
| Linux cooked capture, version 2 | 276 | Linux cooked v2 |

Above the link: IPv4, IPv6 with its extension headers (hop-by-hop, routing, destination,
fragment, authentication), then TCP, UDP, ICMP and ICMPv6; ARP beside IP. A fragment after the
first has no ports. Other IP protocols count as `Other`. Frames that are none of these, or are
cut before their addresses, are counted in the DROPPED card's line `N frames not IP nor ARP`.

A classic pcap file of another link type is refused at once:
`the file's link type N is not one Nex can read`. In pcapng, the frames of an interface of
another link type are counted as not decoded, and the rest is read.

### Cut and malformed files

A file that ends in the middle of a record (a capture killed while it wrote) is read as far as
it goes and counts as read, without an error. A file that is malformed stops at the first bad
byte: what came before stays, the sidebar says `failed`, and the status bar gives the reason,
one of:

| Message | Meaning |
| --- | --- |
| `not a capture file` | Neither magic number |
| `the file is too short` | Shorter than a header |
| `unsupported pcap version`, `unsupported pcapng version` | A version other than pcap 2.x or pcapng 1.x |
| `a record is larger than any frame` | A record over 256 KB |
| `a timestamp is malformed` | A fraction of a second out of range |
| `a pcapng section has no byte-order mark`, `a pcapng block has an impossible length`, `a pcapng block's lengths disagree`, `a pcapng interface is malformed`, `a pcapng packet block is too short`, `a packet names an unknown interface`, `a packet is longer than its block` | A pcapng structure that does not hold together |

## Recording to a pcap file

A recording writes the frames the filter keeps to a classic pcap file (microsecond timestamps,
this machine's byte order, the source's link type), each cut to `capture.snaplen` bytes
(262144 by default). It works for every source: an adapter, the demo, and a file (which gives a
filtered copy of it).

| Where | What |
| --- | --- |
| Record to a pcap file, on the start page (`toggle-record-next`) | The next capture records from its first frame |
| Cmd+R, the record button in the status bar, Capture > Record to a pcap File (`toggle-record`) | While a capture runs: starts a recording from now on, or finishes the one running. When no capture runs: the same as the start page's switch |

While a recording runs, the sidebar shows `recording` in red and the status bar's record button
is red. The status bar says `recording to PATH` when one starts, and `recorded N frames to PATH`
or `recorded to PATH` when it ends. Stop Capture finishes it.

Recordings go to the export folder (below), however they start, as
`nex-capture-YYYYMMDD-HHMMSS.pcap` with the local date and time. A recording that cannot be
written (a folder that is gone, no permission) is said in the status bar and stops.

## The CSV report

Export Report writes every connection of the capture, one row each in the order they were first
seen, with a header row. It writes every connection, whatever the search, protocol or favorite
filter of Inspect shows.

| Where | Action |
| --- | --- |
| Export CSV in Inspect, Cmd+E, Capture > Export Report (CSV) | `export-report` |

The file is `nex-report-YYYYMMDD-HHMMSS.csv` in the export folder. The status bar says
`N connections written to PATH`, or `cannot write PATH`.

| Column | What it holds |
| --- | --- |
| `protocol` | `TCP`, `UDP`, `ICMP` (ICMP or ICMPv6), `ARP`, `Other` |
| `local_address`, `local_port` | This side; the port is 0 when the protocol has none |
| `remote_address`, `remote_port` | The other side |
| `service` | The service of the connection (`https`, `dns`, `ICMP`...), empty when none is known |
| `kind` | `unicast`, `multicast` or `broadcast`, from the destination of the first packet |
| `domain` | The remote host's name from reverse DNS, empty when none |
| `country` | Its ISO country code, empty when unknown |
| `asn`, `as_organization` | Its autonomous system, empty when unknown |
| `first_seen_ns`, `last_seen_ns` | Unix time in nanoseconds of its first and last packet |
| `packets_in`, `bytes_in`, `packets_out`, `bytes_out` | What it carried each way; bytes are frame lengths on the wire |
| `application`, `server_name` | What its application said of itself: `DNS`, `HTTP`, `TLS`, `QUIC`, and the name asked for (see [What packets carry](payloads.md)); empty when nothing was read |

Fields with a comma, a quote or a line break are quoted, with quotes doubled.

## The export folder

Reports and recordings go to `export_dir`, set in Settings > CAPTURE > Exports go to (Apply,
or Enter in the field). Empty means `~/Downloads`, or the home folder when there is no
`~/Downloads` (for a report and for the start page's recording; Cmd+R uses `~/Downloads`
alone). A path that is not a folder is kept anyway, and the status bar says `PATH is not a
folder`; the folder is not created.

```jsonc
"capture": {
    // Bytes kept of each frame recorded: 64 to 262144 (clamped).
    "snaplen": 262144
},
// Where reports and recordings go; "" for ~/Downloads.
"export_dir": ""
```

## Limits

- One file at a time; files are not merged.
- Nex writes classic pcap only, not pcapng: comments, interface names and the original
  timestamps' resolution are not kept.
- A recording has the link type of the source as it started. Recording a pcapng file whose
  interfaces have different link types writes frames of more than one link type into a file
  that names one.
- The CSV holds connections, not packets, and nothing of the payloads.
- A file is read whole into the model; there is no seeking, and no playback at the file's own
  pace.
- Records over 256 KB end the read as malformed.
