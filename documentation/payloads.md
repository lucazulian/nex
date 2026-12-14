# What packets carry

![A TLS ClientHello in the flow of a connection, its bytes under it](screenshots/packet-bytes.png)

Besides who talks to whom and how much, Nex can show what packets carry: the bytes of each one,
what the application says in them, and whole conversations put back together. All of it is
in memory while the capture is open, and never written anywhere but by a recording.

Most traffic today is encrypted (HTTPS, QUIC, SSH after its banners, IMAP over TLS): of it, only
what the protocol sends in clear is readable. That is still a lot: the name of the server a TLS
connection is for, the protocols it asks for, the names DNS is asked about and its answers, and
everything of HTTP without TLS.

## The bytes of each packet

In Inspect, a connection's **Flow** lists its packets; a click on one shows its bytes under the
list, as a hex dump (an offset, the bytes in hexadecimal, the same as text), with when it went,
which way, its size on the wire and in data, and for TCP its sequence number. A second click
puts them away.

The first `capture.payload_bytes` bytes of each packet's payload are kept (256 by default,
`none`, 64, 256 or 1024 in the Settings tab, 0..1024 in the file). They are kept with the
packet in the log of the last 200,000 packets: about 50 MB with 256. A packet whose bytes were
not kept says why: it carries no data, nothing is kept, or it has left the log.

## What the application says

![DNS questions and answers read in the flow](screenshots/dns-flow.png)

With `capture.dissect` on (the default), the start of each packet's data is read by the
protocols that say something in clear, and what they say is the packet's line in the Flow:

| Protocol | When | What is read |
| --- | --- | --- |
| DNS | UDP or TCP on port 53, mDNS on 5353, LLMNR on 5355 | The question (`query A api.example.com`), the answers with their addresses and aliases (`answer A api.example.com: CNAME edge.example.net, 192.0.2.10`), `no such name` |
| HTTP/1.x | Data that begins with a method or `HTTP/1.`, on any port; SSDP over UDP | The request line and Host (`GET /pixel.gif?id=7381 · tracker.example.biz`), the status line and Content-Type (`HTTP/1.1 200 OK · image/gif`) |
| TLS | Data that begins with a handshake record, on any port | The ClientHello's server name (SNI) and the protocols it offers (ALPN): `ClientHello api.example.com · h2, http/1.1`; the ServerHello's version and choice: `ServerHello TLS 1.3 · h2` |
| QUIC | UDP on port 443 | The kind of packet and the version: `QUIC Initial v1`, `QUIC 1-RTT (encrypted)` |

What the application says also tells the connection about itself, in the **Details** page under
APPLICATION: its protocol, the server name it asked for (TLS's SNI, HTTP's Host, DNS's
question) and the protocol chosen. A TLS hello is often larger than one segment, its name in the
second: with conversations kept, the hello is read again from the start of the conversation
until its name is found. In the table, a host without a name from reverse DNS shows the server
name its connection asked for, and the search finds connections by it.

## Conversations

![An HTTP conversation in clear, put back together](screenshots/conversation.png)

With `capture.streams` on (the default), each connection's data is put back together as a
conversation, in its **Conversation** page: what each side sent, in the order it sent it, each
run of bytes under a header with its direction (↑ sent in the outgoing color, ↓ received in the
incoming one), its time and its size. **Text** shows the bytes as text, lines cut at their line
ends and at the width, what is not printable as `.`; **Hex** shows them as a hex dump.

For TCP, each direction's bytes are placed by their sequence numbers, whatever order the
segments arrived in: a retransmission adds nothing, overlapping segments add only their new
bytes, and a segment that arrives ahead of the bytes before it waits for them (up to 32 such
segments a direction). When what it waits for never comes, or a segment is more than 4 MB
ahead, the conversation records a gap, `N bytes never seen`, and goes on. For UDP, each
datagram is a run of its own.

At most `capture.stream_kb` KB of each direction of a conversation are kept (256 by default;
64 KB, 256 KB, 1 MB or 4 MB in the Settings tab, 16..16384 in the file), and `capture.streams_mb`
MB across all of them (128 by default, 8..2048). Past either, bytes are counted, not kept, and
the conversation says `only the first N KB of each direction are kept`.

## Settings

```jsonc
{
  "capture": {
    "payload_bytes": 256, // bytes kept of each packet's payload: 0..1024, 0 for none
    "dissect": true,      // read DNS, HTTP, TLS and QUIC
    "streams": true,      // put conversations back together
    "stream_kb": 256,     // kept of each direction of a conversation: 16..16384
    "streams_mb": 128     // kept of all conversations together: 8..2048
  }
}
```

They take effect at the next capture. The Settings tab has them under WHAT PACKETS CARRY.

| Action | What it does |
| --- | --- |
| `detail-page:0`, `:1`, `:2` | Inspect's detail on Flow, Conversation or Details |
| `flow-pick:N` | The bytes of the packet numbered N in the log (a click on its row) |
| `conversation-hex:0`, `:1` | The conversation as text, or as hex |
| `toggle-dissect`, `toggle-streams` | The settings above |
| `payload-bytes:N`, `stream-kb:N` | The settings above |

## Privacy

What packets carry may be private: HTTP without TLS carries passwords and cookies in clear,
DNS says every name looked up. Nex keeps it in memory for as long as the capture is open,
shows it to whoever looks at its window, and forgets it when the capture is closed. It never
writes it, but in a recording (a pcap file, which holds whole frames) and, for the server
names, in the CSV report (`application` and `server_name`). Turn `dissect` and `streams` off,
and `payload_bytes` to 0, to keep none of it.

## Limits

- Nothing encrypted is decrypted: there is no way to give Nex the keys of a TLS session.
- QUIC's server name is in its encrypted Initial, whose keys anyone can derive, but Nex has no
  cryptography: it is not read.
- HTTP/2 and HTTP/3 are inside TLS and QUIC: they are not read. Only HTTP/1.x is.
- A packet's line comes from that packet's data alone: an HTTP request or a DNS message split
  across segments is read only from its first one (the TLS hello is the exception, read again
  from the conversation).
- Notes are kept for the last 8192 packets that had one; an older packet's note is gone though
  its bytes may still be in the log.
- The conversation shows bytes, not messages: HTTP requests that follow each other on one
  connection run together in one run of the same direction.
- Out-of-order IPv4 or IPv6 fragments are not put together: the data of a fragmented datagram
  is only its first fragment's.
