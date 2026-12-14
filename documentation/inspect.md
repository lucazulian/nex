# Inspect

The Inspect tab lists every connection of the capture in a table that sorts by a click on a
column and narrows to what a search finds, to one protocol, or to the favorites. A connection
chosen opens in a detail panel beside the table, with its host.

A connection is one (protocol, local address and port, remote address and port). ICMP and ARP
have no ports: their connections are one per pair of addresses.

![The Inspect tab, one connection in detail](screenshots/inspect.png)

## Opening it

| Where | What |
| --- | --- |
| The Inspect tab, View > Inspect, Cmd+2 | Shows the tab (`tab-inspect`) |
| The list icon in the status bar | The same |
| Cmd+F, View > Search Connections | Shows the tab and puts the cursor in the search field (`focus-search`) |
| A row of the Overview's HOSTS or SERVICES, a notice about a host, a favorite in the sidebar | Shows the tab with the search set to that address or name |

## The toolbar

| Part | What it does |
| --- | --- |
| Search field | Keeps the connections in which the text appears, ignoring case (see below) |
| All, TCP, UDP, ICMP, ARP | Only that protocol (`filter-protocol`); All shows every one. ICMP covers ICMP and ICMPv6 |
| Star | Only connections whose remote host is a favorite (`toggle-favorites-only`) |
| `N of M` | Connections shown, of all |
| Export CSV | Every connection to a CSV file, Cmd+E (`export-report`); see [Capture files](capture-files.md#the-csv-report) |

The search matches, as a substring: the remote and local addresses (as text), the remote and
local ports, the service's name, the protocol's name, the server name its application asked
for, the remote host's name, its country code
and its network's organisation. `443`, `example.com`, `DE`, `udp` and `Example CDN` all work.
Two forms are exact: a whole address (`192.0.2.1` is that host, not `192.0.2.10`), which is
what Only this host and a click on a host of the Overview put there, and `service:NAME`
(`service:http` is not `https`; `service:?` is the connections of no known service), which a
click on a service of the Overview puts there.
The search does not change what the capture keeps; for that, see [Filters](filters.md).

## The table

| Column | What it shows | Sorts |
| --- | --- | --- |
| (none) | A star when the remote host is a favorite, a warning sign when it is on the blacklist | |
| Proto | `TCP`, `UDP`, `ICMP`, `ARP` or `Other`, each in a color of its own | |
| Local | This side's address and port (`[...]:port` for IPv6) | |
| Remote | The other side's address and port | By address, then port |
| Service | The service of the connection, from its server's port | By name, connections of no known service last |
| Host | The remote host's name from reverse DNS, else its network's organisation (dimmer) | |
| (none) | The remote host's country code | |
| Packets | Packets both ways | Most first |
| Bytes | Bytes both ways | Most first |
| Last seen | The time of its last packet (`12:04:05`, local time) | Newest first |

The table starts sorted by Last seen. A click on a column's title sorts by it; a second click
on the same title reverses the order. `▼` marks the column sorted by, `▲` when reversed.
Connections that tie keep the order they were first seen in. A connection that has carried
nothing for a minute is drawn dimmer.

When the table is narrow, columns go, least useful first, until Host has 150 points: Local,
then Last seen, then the country, then Packets.

Only the rows in view are drawn, so the table stays quick with any number of connections. The
wheel or the trackpad scrolls it.

## The detail

A click on a row opens the detail panel at the right (at most 340 points, or 45% of the
width). Its title is the host's name or address; the × button, or Escape, closes it
(`close-detail`). Under the title, three pages: Flow, which it opens on, Conversation, and Details
(`detail-page:0`, `:1`, `:2`). The panel is wider for the first two (at most 560 points, or
half the width), which show bytes.

### Flow

What the connection is doing now.

- **Last minute**: a chart of its traffic in each of the last 60 seconds, in above the axis and
  out below it, in bytes or packets as the Overview's chart is (Cmd+Shift+P switches both). While
  the capture runs, the second under way is left out; the line over it says how much went
  through in the last second.
- **Packets**: its packets one by one, the newest at the top: the time to the millisecond, the
  direction (↓ in, ↑ out), the size on the wire, and what the application says in it when a
  dissector read something (`TLS ClientHello api.example.com · h2, http/1.1`, `DNS query A
  api.example.com`); else for TCP its flags and the bytes of data it carried, for UDP the bytes
  of data, for ICMP its type, for ARP `request` or `reply`. At most the newest 500 are listed.
  A click on one shows its bytes under the list (see [What packets carry](payloads.md)).

### Conversation

The connection's data put back together, as text or as hex: see
[What packets carry](payloads.md#conversations).

The list follows the traffic, `live` in green over it while the capture runs. Scrolling it
down holds it still, `held` over it, so the rows stay where they are while packets go on
arriving; scrolling back to the top, or the Live button (`flow-live`), follows the traffic
again. Choosing another connection starts it live.

Packets are kept one by one in a log of the last 200,000 of the whole capture (about 5 MB), and
each connection's seconds for the last 120 seconds. A connection whose packets are older than
the log says `older packets have left the log` under its list; its counts in the table and in
Details are still whole.

### Details

![The details of a connection](screenshots/details.png)

| Section | Lines |
| --- | --- |
| CONNECTION | Protocol; Local; Remote; Service, with the port it was found on; Kind (`unicast`, `multicast`, `broadcast`); Began (`from here` or `from there`: the direction of its first packet); Seen (first and last time); In and Out (packets and bytes); TCP flags seen (FIN SYN RST PSH ACK URG) for TCP; ICMP types seen (those under 32) for ICMP; `request`, `reply` for ARP |
| APPLICATION | When a dissector read something: Protocol (`DNS`, `HTTP`, `TLS`, `QUIC`); Server name (or Asked for, for DNS); ALPN, the protocol chosen |
| HOST | Address; Name (or `looking it up…`, `none`, `not asked yet`, `reverse DNS is off`); Scope (`global`, `private`, `loopback`, `link-local`, `multicast`, `broadcast`, `unspecified`); Country and Network (`AS64500 Example Cloud`) when known; Connections; Exchanged (bytes both ways); `On the blacklist` in red when it is |

Buttons under the Details:

| Button | Action | What it does |
| --- | --- | --- |
| Add to favorites, Favorite | `toggle-favorite` | Makes the host a favorite, or no longer; see [Hosts](hosts.md#favorites) |
| Copy address | `copy-address` | Copies the host's address; the status bar says `copied ADDRESS` |
| Only this host | `inspect-host` | Puts the host's address in the search field |

## The keyboard

| Key | What it does |
| --- | --- |
| Down, Up | Choose the next or the previous row and keep it in view. With no row chosen, Down or Up chooses the first |
| Escape | Leaves the search field when it has the cursor; else closes the detail |
| Cmd+F | The search field |
| Cmd+E | Export the report |

The search field takes Left, Right, Home, End, Backspace, Delete; Cmd+Left and Cmd+Right go to
its start and end, Cmd+Backspace erases to its start, Cmd+C copies the whole field, Cmd+V pastes
the first line of the clipboard. Ctrl in place of Cmd on Linux.

## Which side is local

Each packet's two addresses are sorted into this side (local) and the other (remote), and the
packet into in or out:

1. A packet to a multicast or broadcast address goes out; so does an ARP request.
2. An address the adapter has is local. In a capture of an adapter Nex knows its addresses; in
   the demo, the laptop's. In a capture file there are none, and a private (`10/8`,
   `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7`), loopback or link-local address is
   local instead.
3. When one side is local and the other is not, that settles it.
4. When both are private but only one is the adapter's own, the adapter's is local.
5. When both sides are local, or neither: the side whose port is a known service is the
   remote one (it is the server). When both ports are known or neither is, the lower port is
   the remote one; with equal ports, the lower address.

A host is a remote address. So in a file captured on a server, the clients are the hosts, and
in a file of traffic between two public addresses, the rule on ports decides.

## Settings

Inspect has no settings of its own. Favorites are kept in `hosts.favorites`; see
[Hosts](hosts.md).

## Limits

- The flow lists packets as they were added to the log: a capture in the order they arrived,
  which for a capture file is the file's order. Only the newest 500 of a connection are listed,
  and only those still in the log of the last 200,000 packets.
- The flow has no payload: Nex keeps no bytes of the packets, only their headers' facts.

- Beyond a whole address and `service:NAME`, the search is a substring match: there are no
  operators, no regular expressions.
- There is no protocol chip for `Other`; type `other` in the search instead.
- Sorting by when a connection started exists as an action (`sort:3`) but has no column.
- Rows cannot be chosen several at a time, copied as text, or hidden.
- Connections are never forgotten while the capture is open, however old.
- Which side is local is a guess, made for each packet by the rules above; it can be wrong for
  traffic between two machines that are both remote or both local.
