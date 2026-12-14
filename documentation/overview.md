# Overview

The Overview tab is the capture at a glance: four cards with the totals, the chart of the
traffic in and out over the last seconds or minutes, and the busiest hosts and services, each a
click away from its connections in [Inspect](inspect.md). It is the tab a capture opens on.

![The Overview tab](screenshots/overview.png)

## Opening it

| Where | What |
| --- | --- |
| The Overview tab, View > Overview, Cmd+1 | Shows the tab (`tab-overview`) |
| The chart icon in the status bar | The same; it is in the accent color while the tab is in front |
| The capture's row in the sidebar | The same |

## The cards

| Card | Figure | Line under it |
| --- | --- | --- |
| RECEIVED | Bytes in | Packets in |
| SENT | Bytes out | Packets out |
| HOSTS | Remote addresses seen | Connections |
| DROPPED (no filter) | Frames dropped by the system or by Nex (see [Capturing](capturing.md#dropped-frames)); green at 0, red above | Frames that were neither IP nor ARP, or were malformed |
| FILTERED OUT (with a filter) | Packets the filter left out | Their share of every IP or ARP packet seen |

In and out are seen from this machine: see [Inspect](inspect.md#which-side-is-local) for how
Nex decides which side is local. Bytes are frame lengths on the wire, link header included.
Figures are written short, with three digits: `1.50 KB`, `23.0 MB`, `512 B` for bytes (powers of 1000), `1.50 k`, `230 k` for
counts.

## The chart

The chart draws each second of the traffic as a bar: what came in above the axis (in the
`chart_in` color, blue in most themes), what went out below it (`chart_out`, orange). The
newest second is at the right edge. While a capture runs, the second
under way is left out until it is over.

| Part | What it shows |
| --- | --- |
| Legend, top left | `in` and `out`: the rates of the newest second drawn |
| bytes, packets, top right | What the bars count (`chart-unit`). Cmd+Shift+P, View > Bytes or Packets, and a click on the rates in the status bar switch between the two (`toggle-chart-unit`) |
| 30 s, 1 min, 5 min, 15 min, 1 h, top right | How far back the chart goes (`chart-range`) |
| Scale | The top of the scale, written at the top and at the bottom: 1, 2 or 5 times a power of ten, at least the largest second shown. At least 1 KB/s, or 10 packets/s |
| Grid | The axis, and lines at half and full scale on each side |
| Under it | `N s ago` or `N min ago` at the left, `now` (while running) or `end` at the right |

The same choices are in Settings > CHART. Both are kept in the settings (`chart.seconds`,
`chart.unit`), and the busiest lists below and the thumbnail follow the unit too.

When the range has more seconds than the chart has pixels, a bar covers several seconds and
shows their average, so a short burst is flattened over a long range. A capture younger than
the range fills the right part only. A second with any traffic is at least one pixel high.

The history is kept for an hour (3600 seconds), whatever the range shown. A capture file's
seconds are those of its packets' timestamps; a silence longer than an hour in a file leaves an
empty hour.

## The busiest hosts and services

Two lists under the chart, side by side, as many rows as fit:

| List | One row per | Shown |
| --- | --- | --- |
| HOSTS | Remote address | Its name (reverse DNS) or its address, a star when it is a favorite, its country code, a bar and the total |
| SERVICES | Service (`https`, `dns`, `quic`... `ICMP`, `ARP`; `?` for traffic of no known service) | The name, a bar and the total |

They are sorted by bytes or by packets, as the chart counts. Each bar is as long as its row's
share of the first row, split in the in color and the out color. A click on a row opens
[Inspect](inspect.md) with the search set to the host's address (`inspect-host`) or the
service's name (`inspect-service`).

When the window is short, the chart goes first (below 80 points of room) and then the lists
(below 60).

## Settings

```jsonc
"chart": {
    // How many seconds the chart shows: 30 to 3600 (clamped). The buttons offer 30, 60,
    // 300, 900 and 3600; another value is drawn but no button is lit.
    "seconds": 60,
    // "bytes" or "packets": what the chart and the busiest lists count. Another value is
    // ignored.
    "unit": "bytes"
}
```

## Limits

- No history beyond an hour, and nothing kept once the capture is closed (export a report or
  record a pcap file to keep it; see [Capture files](capture-files.md)).
- The chart cannot be scrolled, zoomed or hovered for a value.
- The scale is linear: a burst makes the rest look flat.
- Clicking `?` in SERVICES clears the search and shows every connection, not only those of no
  known service.
- A click on a service searches its name as text, so `http` also lists `https`, and `dns`
  also lists `dns-over-tls`. A click on a host searches its address as text: `192.0.2.1` also
  lists `192.0.2.10`.
