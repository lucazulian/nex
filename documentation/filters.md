# Filters

A filter decides which packets a capture keeps. It is written as tcpdump's and Wireshark's
capture filters are (`tcp port 443`, `host 192.0.2.1 and not udp`), in a part of that
language. Nex does not compile it to BPF for the kernel: it reads the filter itself and asks it
about every decoded packet, so the same filter works on an adapter, a capture file and the
demo.

A packet the filter does not keep is still counted (the FILTERED OUT card of the
[Overview](overview.md)), but it makes no connection, no host, no history and no alert, and it
is not recorded.

## Where it is typed

The FILTER field of the start page (see [Capturing](capturing.md)). It is checked as you type:
a mistake turns the field red and shows the message under it, and Start capture stays greyed
out until it is fixed. An empty field keeps everything. The filter of a capture is shown in the
sidebar, under the capture's name, and it cannot change while the capture runs: start a new
one.

The last filter started with is kept in the settings (`capture.filter`) and is in the field at
the next start. `--filter TEXT` on the command line puts `TEXT` in the field instead.

## The language

```
expr      := and ("or" | "||") and ...
and       := not ("and" | "&&") not ...
not       := ("not" | "!") not | primary
primary   := "(" expr ")"
           | [proto] [dir] what
           | proto
           | "less" N | "greater" N
proto     := "ip" | "ip6" | "tcp" | "udp" | "icmp" | "icmp6" | "arp"
dir       := "src" | "dst" | "src or dst" | "src and dst"
what      := "host" ADDR | "net" ADDR/BITS | "port" PORT | "portrange" PORT-PORT
           | ADDR | ADDR/BITS | PORT
```

| Word | Keeps |
| --- | --- |
| `ip` | IPv4 packets (not ARP) |
| `ip6` | IPv6 packets |
| `tcp`, `udp` | TCP, UDP over either IP version |
| `icmp` | ICMP over IPv4 |
| `icmp6` | ICMPv6 |
| `arp` | ARP |
| `host A` | Packets from or to address `A` (IPv4 or IPv6) |
| `net A/B` | Packets from or to an address in the network `A/B`. `net A` alone is the address with all its bits |
| `port P` | TCP or UDP packets from or to port `P`. `P` is a number from 0 to 65535 or a service's name: `port https` is `port 443` |
| `portrange P-Q` | TCP or UDP packets from or to a port from `P` to `Q`, both included |
| `src`, `dst` before one of these | Only the source, only the destination. `src or dst` is either (the same as nothing), `src and dst` both |
| `less N`, `greater N` | Frames of at most, or at least, `N` bytes on the wire |
| `not`, `!` | The opposite |
| `and`, `&&`, `or`, `||`, parentheses | As usual; see the precedence below |

A protocol before a "what" is joined to it: `tcp port 80` is `tcp and port 80`. The kind of a
bare value is told by its form: `10.0.0.0/8` is a network, `192.0.2.1` and `2001:db8::1` are
hosts, `443` and `https` are ports. Words are not case-sensitive: `TCP Port 443` works.

### Examples

| Filter | Keeps |
| --- | --- |
| `tcp` | TCP only |
| `udp port 53` | DNS over UDP |
| `not arp` | Everything but ARP |
| `port https` | TCP and UDP on 443, both ways |
| `ip6` | IPv6 only |
| `net 192.168.0.0/16` | What comes from or goes to the home network |
| `host 192.0.2.1 and not udp` | That host, TCP, ICMP and other protocols |
| `src net 10.0.0.0/8 or ip6` | What comes from `10.x`, and all IPv6 |
| `tcp and (port 80 or port 443)` | Web traffic over TCP |
| `portrange 6000-6010` | X11's ports |
| `greater 1000` | Large frames |
| `! tcp && udp` | UDP (the same as `udp`) |

### Precedence

`not` binds tightest, then `and`, then `or`: `tcp or udp and port 53` is
`tcp or (udp and port 53)`. This is not pcap-filter's rule, where `and` and `or` have the same
precedence and group from the left (there the same text means `(tcp or udp) and port 53`).
Write the parentheses when it matters; both read them the same way.

## Error messages

A mistake is a message with the column, counted from 1, of the word that is wrong:

| Text | Message |
| --- | --- |
| `udp prt 53` | `column 5: expected a port or an address, not "prt"` |
| `tcp and` | `column 8: expected a protocol, host, net or port at the end` |
| `host 300.1.1.1` | `column 6: expected an address, not "300.1.1.1"` |
| `host example.com` | `column 6: expected an address, not "example.com"` |
| `port 70000` | `column 6: expected a port, not "70000"` |
| `net 10` | `column 5: expected a network such as 10.0.0.0/8, not "10"` |
| `portrange 10-5` | `column 11: expected the lower port first, not "10-5"` |
| `portrange 10` | `column 11: expected a range of ports such as 6000-6010, not "10"` |
| `(tcp` | `column 5: expected ')' at the end` |
| `tcp udp` | `column 5: expected and, or, or the end, not "udp"` |
| `tcp $` | `column 5: expected and, or, or the end, not "$"` |
| `less x` | `column 6: expected a length, not "x"` |

Other messages: `expected host, net, port or portrange` (after `src` or `dst`),
`too deeply nested` (more than 64 levels of parentheses or `not`).

## The canonical form

Nex reads a filter into a form where nothing is left implicit: lower case, every operator
spelled out, every qualifier written, ports as numbers, parentheses only where the grouping
needs them. Reading that form again gives the same filter, which keeps the same packets; the
tests and the fuzz target `fuzz_filter` check it. The form is not shown in the window; it
shows how Nex understood a text:

| Text | Canonical form |
| --- | --- |
| `TCP Port 443` | `tcp and port 443` |
| `src or dst host 10.0.0.1` | `host 10.0.0.1` |
| `src 10.0.0.1` | `src host 10.0.0.1` |
| `192.0.2.0/24` | `net 192.0.2.0/24` |
| `https` | `port 443` |
| `! tcp && udp` | `not tcp and udp` |
| `portrange 80-80` | `port 80` |
| `net 10.0.0.1` | `net 10.0.0.1/32` |
| `2001:DB8::1` | `host 2001:db8::1` |

## What pcap-filter has that Nex does not

- Host names: `host example.com` is refused. Addresses only.
- Link-layer primitives: `ether`, `ether host`, `ether proto`, `vlan`, `mpls`, `ppp`.
- Other protocols by name or number: `proto`, `ip proto`, `ip6 proto`, `sctp`, `igmp`, `esp`,
  `gateway`, `broadcast`, `multicast`.
- Byte offsets and arithmetic: `tcp[13] & 2 != 0`, `len < 100`, `ip[0] & 0xf`.
- Abbreviated networks (`net 10`, `net 192.168`) and `mask`.
- Port ranges written `port 1-2`: use `portrange`.
- `and` and `or` with the same precedence (see above).

## Limits

- A network whose address has bits set beyond its length (`net 10.0.0.1/8`) is taken as
  written, not refused: it matches the same addresses as `10.0.0.0/8`.
- `port` and `portrange` never match ICMP or ARP, which have no ports.
- A service's name is looked up in Nex's own table, not in `/etc/services`.
- The filter of a running capture cannot be changed; Inspect's search narrows what is shown
  without changing what is kept (see [Inspect](inspect.md)).
