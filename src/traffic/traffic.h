// traffic/traffic: what a capture has seen, built from its decoded packets one at a time.
//
//   - connections: one per (protocol, local address and port, remote address and port), with
//     what went in and out, when, and the service it is for;
//   - hosts: the remote addresses, with their name (reverse DNS), country and autonomous
//     system once those are known, and whether they are a favorite or on the blacklist;
//   - services: the traffic of each service ("https", "dns"...);
//   - the history: packets and bytes in and out for each second, the last hour of it;
//   - notices: what the alerts asked to be told about (a rate over its threshold, a favorite
//     host seen again, a blacklisted host seen).
//
// Time comes from the packets' timestamps, and from traffic_tick for the seconds in which no
// packet arrives, so the same capture file gives the same model on every machine. Everything
// here runs on the main thread; the capture thread only decodes (traffic/engine.c).
//
// Which side of a packet is "local": an address the adapter has (traffic_set_locals). A capture
// file has no adapter; there, private, loopback and link-local addresses are local. When both
// sides are local, or neither, the side whose port is a known service is the remote one.
#ifndef NEX_TRAFFIC_H
#define NEX_TRAFFIC_H

#include "base/array.h"
#include "base/base.h"
#include "base/str.h"
#include "net/addr.h"
#include "net/mmdb.h"
#include "net/packet.h"
#include "traffic/stream.h"

#define TRAFFIC_HISTORY 3600 // seconds
#define TRAFFIC_LOCALS 32
#define TRAFFIC_NOTICES 1000      // the oldest go when there are more
#define TRAFFIC_PACKET_LOG 200000 // packets kept one by one, the newest
#define CONN_SECONDS 120          // seconds of history kept for each connection
#define TRAFFIC_NOTES 8192        // what the dissectors said of the newest packets

typedef enum Dir { DIR_IN = 0, DIR_OUT = 1 } Dir;

typedef struct Counts {
    u64 packets[2], bytes[2]; // by Dir
} Counts;
static inline u64 counts_packets(Counts c) {
    return c.packets[0] + c.packets[1];
}
static inline u64 counts_bytes(Counts c) {
    return c.bytes[0] + c.bytes[1];
}

// A connection's traffic in one second: Counts, smaller, as there is one per second of each.
typedef struct ConnSecond {
    u32 packets[2], bytes[2]; // by Dir
} ConnSecond;

// A packet as the log keeps it: what the flow of a connection shows.
typedef struct LoggedPacket {
    u64 ts_ns;
    u64 seq;  // its number in the log: where its bytes and its note are
    u32 conn; // in Traffic.conns
    u32 wire_len;
    u16 payload_len;
    u16 bytes_len; // of its payload kept (Traffic.payload_keep at most)
    u32 tcp_seq;
    u8 dir; // Dir
    u8 tcp_flags;
    u8 icmp_type;
    u8 arp_op;
    bool noted; // a dissector said something of it: traffic_packet_note
} LoggedPacket;

// What a dissector said of a packet (net/dissect.h).
typedef struct PacketNote {
    u64 seq;
    u8 proto; // AppProto
    char text[150];
} PacketNote;

typedef enum TrafficKind { KIND_UNICAST, KIND_MULTICAST, KIND_BROADCAST, KIND_COUNT } TrafficKind;
const char *traffic_kind_name(TrafficKind k);

typedef struct Connection {
    IpAddr local, remote;
    u16 local_port, remote_port;
    u8 protocol;  // Protocol
    u8 kind;      // TrafficKind
    u8 first_dir; // the direction of its first packet: who began
    u8 tcp_flags; // every flag seen
    u64 first_ns, last_ns;
    Counts counts;
    u32 host;            // in Traffic.hosts
    const char *service; // a static name, or NULL
    u16 service_port;
    u16 arp_ops;    // bit n: ARP operation n was seen
    u32 icmp_types; // bit n: ICMP type n was seen (types under 32)
    // The last CONN_SECONDS seconds, a ring indexed by the Unix second; made with its first
    // packet. seconds_last is the newest second written.
    ConnSecond *seconds;
    u64 seconds_last;
    // What the application on it says of itself: the name it asks for (TLS's server name,
    // HTTP's Host, DNS's question), the protocols it offers, which one.
    u8 app_proto; // AppProto
    char app_host[96];
    char app_alpn[40];
    u8 app_tried;   // bytes of each direction's start were given to the dissectors: bit per Dir
    Stream *stream; // the conversation, when streams are kept; NULL before its first payload
} Connection;

typedef enum DnsState { DNS_NONE, DNS_PENDING, DNS_DONE, DNS_FAILED } DnsState;

typedef struct Host {
    IpAddr addr;
    u8 scope; // IpScope
    u8 dns;   // DnsState
    bool favorite, blacklisted;
    bool geo_done; // the databases were asked
    char domain[128];
    GeoInfo geo;
    Counts counts;
    u32 connections;
    u64 first_ns, last_ns;
    u64 favorite_notice_ns; // when a notice last said this favorite was seen
} Host;

typedef struct ServiceStat {
    const char *name; // "?" for traffic of no known service
    Counts counts;
} ServiceStat;

typedef enum NoticeKind {
    NOTICE_PACKETS,     // packets per second above the threshold
    NOTICE_BYTES,       // bytes per second above the threshold
    NOTICE_FAVORITE,    // a favorite host exchanged data
    NOTICE_BLACKLISTED, // a host on the blacklist was seen
    NOTICE_KIND_COUNT
} NoticeKind;
const char *notice_kind_name(NoticeKind k);

typedef struct Notice {
    u64 ts_ns;
    u8 kind; // NoticeKind
    u64 value, threshold;
    u32 host; // NOTICE_FAVORITE, NOTICE_BLACKLISTED
} Notice;

typedef struct Alerts {
    bool packets;
    u64 packets_per_s;
    bool bytes;
    u64 bytes_per_s;
    bool favorites;
    bool blacklisted;
} Alerts;

typedef struct Prefix {
    IpAddr net;
    u32 bits;
} Prefix;

typedef struct Traffic {
    Array(Connection) conns;
    u32 *conn_slots; // index + 1, 0 for an empty slot
    usize conn_cap;
    Array(Host) hosts;
    u32 *host_slots;
    usize host_cap;
    Array(ServiceStat) services;

    IpAddr locals[TRAFFIC_LOCALS];
    u32 local_count;

    Counts history[TRAFFIC_HISTORY]; // a ring; history_head is the second being filled
    u32 history_head, history_len;
    u64 current_s; // the Unix second history_head is; 0 before the first packet

    Counts total;     // packets the filter kept
    u64 seen_packets; // every IP or ARP packet, kept or not
    u64 seen_bytes;
    u64 undecoded;         // frames that were neither IP nor ARP, or malformed
    u64 first_ns, last_ns; // of the packets kept

    Array(Notice) notices;
    u64 notices_total; // ever raised, the ones dropped from the front included
    Alerts alerts;
    Array(IpAddr) favorites;
    Array(Prefix) blacklist;

    // Called once for each host when it is first seen, to fill in what other modules know
    // (country, ASN). May be NULL.
    void (*on_host)(void *user, Host *host);
    void *on_host_user;

    // The last TRAFFIC_PACKET_LOG packets kept, one by one, a ring; made with the first.
    LoggedPacket *log;
    u64 log_count; // packets ever logged: the newest is at (log_count - 1) % TRAFFIC_PACKET_LOG
    // The payloads' first bytes, payload_keep for each entry of the log, and the notes.
    u8 *log_bytes;
    PacketNote *notes;
    u64 notes_count;

    // What is kept of what packets carry (set before the first packet):
    u32 payload_keep;                 // bytes of each packet's payload in the log, 0 for none
    bool dissect;                     // the dissectors read DNS, HTTP, TLS and QUIC
    bool streams;                     // TCP conversations put back together, UDP datagrams in order
    u32 stream_limit;                 // bytes kept of each direction of a conversation
    usize stream_budget, stream_used; // bytes, across all of them

    u64 revision; // moves whenever anything above changes
} Traffic;

void traffic_init(Traffic *t);
void traffic_free(Traffic *t);
// Forgets every packet, keeping the locals, alerts, favorites and blacklist.
void traffic_clear(Traffic *t);

void traffic_set_locals(Traffic *t, const IpAddr *addrs, u32 count);
// Adds a decoded packet; `kept` is whether the filter kept it (one it did not is only counted).
void traffic_add(Traffic *t, const Packet *p, bool kept);
// The same with the first `len` bytes of its payload: kept in the log (payload_keep of them),
// read by the dissectors, added to its connection's conversation.
void traffic_add_bytes(Traffic *t, const Packet *p, bool kept, const u8 *payload, usize len);
// A logged packet's payload bytes as kept, while they are still in the log; empty otherwise.
Str traffic_packet_bytes(const Traffic *t, const LoggedPacket *lp);
// What a dissector said of it, or NULL.
const PacketNote *traffic_packet_note(const Traffic *t, const LoggedPacket *lp);
// A frame that could not be decoded.
void traffic_add_undecoded(Traffic *t);
// Time has moved on to now_ns without packets: the seconds in between are closed, with
// their alerts. A time before the current second changes nothing.
void traffic_tick(Traffic *t, u64 now_ns);

// The last `seconds` seconds of the history, oldest first, the current one last; fewer when
// the capture is younger. Returns how many were written.
u32 traffic_series(const Traffic *t, u32 seconds, Counts *out);
// The second before the current one: the last complete second's rates.
Counts traffic_last_second(const Traffic *t);

typedef enum ConnSort {
    SORT_RECENT,  // last packet, newest first
    SORT_BYTES,   // most bytes first
    SORT_PACKETS, // most packets first
    SORT_STARTED, // first packet, newest first
    SORT_REMOTE,  // remote address, then port
    SORT_SERVICE, // service name
    SORT_COUNT
} ConnSort;
const char *conn_sort_name(ConnSort s);

typedef struct ConnQuery {
    u8 sort;        // ConnSort
    bool reverse;   // the other way round
    Str search;     // matched, ignoring case, in addresses, ports, the service, the domain,
                    // the country and the organisation; empty matches all. A whole address
                    // matches that address exactly, "service:NAME" that service exactly.
    u8 protocol;    // PROTO_OTHER (0) for all, else only that protocol
    bool favorites; // only connections with a favorite host
} ConnQuery;
// The connections the query keeps, in its order, as indexes into t->conns.
void traffic_query(const Traffic *t, const ConnQuery *q, U32Array *out);
bool traffic_conn_matches(const Traffic *t, const Connection *c, Str search);

// The busiest hosts and services, at most n, by bytes or by packets.
void traffic_top_hosts(const Traffic *t, u32 n, bool by_bytes, U32Array *out);
void traffic_top_services(const Traffic *t, u32 n, bool by_bytes, U32Array *out);

// Favorites: hosts whose traffic is worth a notice. Kept for addresses not seen yet.
void traffic_set_favorite(Traffic *t, IpAddr addr, bool on);
bool traffic_is_favorite(const Traffic *t, IpAddr addr);

// The blacklist: one address or prefix per line, '#' starts a comment. Lines that are neither
// are counted in *bad (may be NULL). Hosts already seen are marked again.
u32 traffic_set_blacklist(Traffic *t, Str text, u32 *bad);
bool traffic_is_blacklisted(const Traffic *t, IpAddr addr);

// The index of the host with this address, or UINT32_MAX.
u32 traffic_find_host(const Traffic *t, IpAddr addr);

// A connection's traffic over the `seconds` seconds that end with Unix second now_s, oldest
// first; seconds without packets are zero, and so are those older than CONN_SECONDS.
void traffic_conn_series(const Traffic *t, u32 conn, u64 now_s, u32 seconds, ConnSecond *out);

// A connection's packets still in the log, newest first, at most max of them, among the log's
// packets numbered below `before` (log_count for all; a smaller number holds the list still
// while new packets arrive). Returns how many; *complete says whether every packet of the
// connection is there (none has left the log, and max was not the limit).
u32 traffic_conn_packets(const Traffic *t, u32 conn, u64 before, u32 max, LoggedPacket *out,
                         bool *complete);

// The connections as CSV, one row per connection in t->conns order, with a header row.
void traffic_write_csv(const Traffic *t, ByteBuf *out);

// "1.5 KB", "23 MB": bytes with a decimal unit. "1.5 k", "2.3 M" for counts.
void format_bytes(u64 bytes, char *out, usize cap);
void format_count(u64 n, char *out, usize cap);
// "12:04:05" in local time, from a Unix time in nanoseconds.
void format_clock(u64 ts_ns, char *out, usize cap);
// "12:04:05.123", with the milliseconds.
void format_clock_ms(u64 ts_ns, char *out, usize cap);

#endif
