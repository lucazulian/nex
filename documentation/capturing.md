# Capturing

A capture is the traffic of one source, looked at as it comes: an adapter of this machine
(live), a capture file (read to its end, see [Capture files](capture-files.md)), or the demo
(made-up traffic, live). One capture is open at a time; starting another closes the first.

Nex reads adapters with no capture library: a BPF device (`/dev/bpf*`) on macOS, a packet
socket (`AF_PACKET`) on Linux. Frames are read and decoded on a thread of their own and handed
to the window in batches; the window draws the traffic at most ten times a second.

![The start page](screenshots/start.png)

## The start page

The start page is what Nex shows when no capture is open, and what New Capture brings back.
The tab bar then shows a `New capture` tab.

| Part | What it does |
| --- | --- |
| ADAPTER | Every adapter of the machine, one row each: its name, its addresses (or `no address`), and `up`, `down` or `loopback`. The likely ones come first: up, with an IPv4 address, not loopback. A click chooses one (the round button). Refresh looks for adapters again. When the window is short, the list shows as many as fit, at least two |
| FILTER | Which packets count. Checked as you type: a mistake turns the field red and says what is wrong and in which column. Under it, examples that a click puts in the field: `tcp`, `udp port 53`, `not arp`, `port https`, `ip6`, `net 192.168.0.0/16`. See [Filters](filters.md) |
| Record to a pcap file | The next capture writes the packets the filter keeps to a pcap file. See [Capture files](capture-files.md#recording-to-a-pcap-file) |
| Promiscuous mode (other machines' frames) | See [below](#promiscuous-mode) |
| Start capture | Starts on the chosen adapter. Greyed out until an adapter is chosen and the filter has no mistake |
| Open capture file… | The system's file dialog |
| Try the demo | Starts the demo |

Enter in the filter field starts the capture, as does Cmd+Enter (Ctrl+Enter on Linux) from
anywhere. When a source cannot be opened, the start page stays and shows why in a red box
under the buttons, and the status bar says `could not start: ...`.

The adapter chosen first is the one used last (`capture.device` in the settings), else the
system's likely one: the first that is up, not loopback, and has an IPv4 address. The filter
field starts with the last filter used (`capture.filter`), or with `--filter` from the
command line. Starting a capture writes the filter to the settings, and the adapter when it is one.

## Where else to start one

| Where | What |
| --- | --- |
| The sidebar, SOURCES | Demo traffic, Open capture file…, and the adapters that are up and have an address, each with its first IPv4 address. A click on an adapter chooses it on the start page. `N more adapters…` opens the start page, where the others are |
| Capture menu (macOS) | New Capture, Start Capture, Open Capture File…, Try the Demo, Look for Adapters Again |
| Keys | Cmd+N New Capture, Cmd+Enter Start Capture, Cmd+O Open Capture File…, Cmd+Shift+D Try the Demo |
| Command line | `--device NAME`, `--file PATH`, `--demo`; see [Command line](command-line.md) |
| A file dropped on the window | Opens it as a capture file |

Every source goes through the filter in the field, the demo and capture files included.

## The privilege to capture

Reading an adapter needs a privilege the system does not give every program. The demo and
capture files need none.

### macOS

Nex needs read access to the BPF devices, `/dev/bpf0` and up. The usual way is the group
`access_bpf`, which Wireshark's ChmodBPF sets up at each start of the system and puts you in:
install Wireshark and keep its ChmodBPF, or install it alone with
`brew install --cask wireshark-chmodbpf`, then log out and in again. Running Nex as root works
too.

Without it, Start capture fails with:

```
no permission to read /dev/bpf*: add yourself to the access_bpf group (Wireshark's ChmodBPF does it) or run as root
```

When every BPF device is taken by other programs, the message is `no BPF device free: ...`.

### Linux

Nex needs `CAP_NET_RAW`. Give it to the program once, after each build:

```sh
sudo setcap cap_net_raw,cap_net_admin=eip build/release/nex
```

A file's capabilities are lost when the file is replaced, so a rebuild needs the command again.
Running Nex as root works too. Without the capability, Start capture fails with
`Operation not permitted (capturing needs CAP_NET_RAW: run as root, or setcap)`.

## Promiscuous mode

An adapter normally hands the system only the frames addressed to this machine, and broadcast
and multicast ones. In promiscuous mode it asks for every frame on the wire, those meant for
other machines too. The switch is on the start page and in Settings > CAPTURE; it applies to
the next capture started (`capture.promiscuous`, off by default).

Nex asks the adapter and does not check the answer: an adapter or a driver that refuses keeps
capturing as before, without a message. On a switched network or on Wi-Fi, other machines'
frames rarely reach this adapter at all.

## The demo

The demo is traffic made up on the spot, to try Nex without the privilege a capture needs. It
is a small household: a laptop (`192.168.1.20` and `2001:db8:ffff::20`) on a home network,
talking to an API, a CDN with bursts of downloads, DNS, QUIC over IPv6, ssh, NTP, mail,
multicast discovery, DHCP broadcasts, ARP and pings, a router and a printer.

Every address is in the ranges set apart for documentation (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) or private: nothing is anybody's real
host. The demo gives its hosts their names (`api.example.com`, `cdn.example.net`...), countries
and networks itself, without reverse DNS or databases. The frames are real Ethernet frames,
decoded as captured ones are, made in slots of a tenth of a second against the clock. After a
long sleep (a laptop's lid closed) the demo does not make up the time it missed.

`make sample` writes two minutes of the demo's traffic as a capture file, `build/sample.pcap`.

## While it runs

The sidebar's CAPTURE section shows the source (its name, `Demo`, or the file's name), its state
(`capturing`, `read`, `failed`, `stopped`), the packets and bytes kept, the filter, `recording`
while a recording runs, and two buttons: Stop (Close once stopped) and New. The window's title
is `Nex — SOURCE`.

The status bar shows, on the right, the time the capture has run (`h:mm:ss`; for a file, the
time between its first and last packet), the rates of the last whole second in and out
(`↓ 1.20 MB/s  ↑ 80.0 KB/s`), and on the left the latest message, or `SOURCE · LINK` (for example
`en0 · Ethernet`), or `SOURCE: N frames dropped` once frames have been dropped.

### Dropped frames

Frames can be lost in two places, and the DROPPED card of the [Overview](overview.md) counts
both:

- the system dropped them before Nex could read them (its buffer was full); Nex asks the
  system for that count twice a second;
- Nex dropped them because the window fell behind: more than two million packets were waiting
  to be added. A capture file never drops: its reading waits instead.

When a filter is set, that card shows FILTERED OUT instead, and the status bar still says when
frames were dropped.

## Stopping, closing, starting again

| Action | Where | What it does |
| --- | --- | --- |
| `stop-capture` | Stop in the sidebar, Cmd+. , Capture > Stop Capture | Stops reading. What was captured stays, and every tab still shows it. A recording is finished and the status bar says how many frames it holds |
| `close-capture` | Close in the sidebar (once stopped), Capture > Close Capture | Forgets the capture and goes back to the start page |
| `new-capture` | New in the sidebar, Cmd+N, Capture > New Capture | Looks for adapters again and shows the start page with the filter field focused. The capture stays open until another one starts |
| `refresh-devices` | Refresh on the start page, Capture > Look for Adapters Again | Lists the adapters again; the status bar says how many |

A capture that fails while it runs (the adapter went away, `the adapter went away`) keeps what
it had, and shows `failed` and the reason.

## Settings

```jsonc
"capture": {
    // The adapter chosen last; "" for the system's likely one. Written when a capture starts.
    "device": "",
    // The last filter; "" keeps everything. Written when a capture starts.
    "filter": "",
    // Ask the adapter for other machines' frames too.
    "promiscuous": false,
    // Bytes kept of each frame read and recorded: 64 to 262144 (clamped).
    "snaplen": 262144
}
```

## Limits

- macOS and Linux. Not Windows.
- One adapter at a time; there is no "any" adapter.
- Nex lists at most 32 adapters, and eight addresses of each.
- The filter is applied by Nex to decoded packets, not handed to the kernel as BPF code: every
  frame is copied to Nex, kept or not.
- Only IP (v4 and v6) and ARP are understood; other frames are counted as "not IP nor ARP".
- Promiscuous mode is asked for, never checked. Monitor mode on Wi-Fi is not offered.
- On Linux an adapter that is not Ethernet-like is read without its link header (as raw IP).
  Frames are read in pieces of at most 64 KB.
- The privilege is not asked for: there is no password prompt. Nex says what is missing and
  stops there.
