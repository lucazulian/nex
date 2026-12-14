#include "traffic/demo.h"

#include "base/rng.h"
#include "net/craft.h"
#include "net/packet.h"

#include <stdio.h>

typedef struct DemoHost {
    const char *addr;
    const char *name;
    const char *country;
    u32 asn;
    const char *org;
} DemoHost;

// clang-format off
static const DemoHost k_hosts[] = {
    {"192.0.2.10", "api.example.com", "US", 64500, "Example Cloud"},
    {"198.51.100.7", "cdn.example.net", "DE", 64501, "Example CDN"},
    {"203.0.113.53", "dns.example.org", "CH", 64502, "Example Resolvers"},
    {"2001:db8:4860::8888", "quic.example.com", "NL", 64503, "Example Video"},
    {"203.0.113.22", "git.example.dev", "FR", 64504, "Example Forge"},
    {"192.0.2.123", "time.example.com", "IT", 64505, "Example Time"},
    {"198.51.100.200", "mail.example.org", "GB", 64506, "Example Mail"},
    {"192.0.2.99", "tracker.example.biz", "BR", 64507, "Example Ads"},
    {"192.168.1.1", "router.home.arpa", NULL, 0, NULL},
    {"192.168.1.42", "printer.home.arpa", NULL, 0, NULL},
    {"224.0.0.251", NULL, NULL, 0, NULL},
    {"239.255.255.250", NULL, NULL, 0, NULL},
    {"255.255.255.255", NULL, NULL, 0, NULL},
    {"2001:db8:1::5", "files.example.net", "JP", 64508, "Example Storage"},
};
// clang-format on

enum {
    H_API,
    H_CDN,
    H_DNS,
    H_QUIC,
    H_GIT,
    H_NTP,
    H_MAIL,
    H_TRACKER,
    H_ROUTER,
    H_PRINTER,
    H_MDNS,
    H_SSDP,
    H_BROADCAST,
    H_FILES,
};

static const char *const k_local4 = "192.168.1.20", *const k_local6 = "2001:db8:ffff::20";

static IpAddr addr(const char *text) {
    IpAddr ip = {0};
    bool ok = ip_parse(str_from_cstr(text), &ip);
    ASSERT(ok);
    return ip;
}

u32 demo_locals(IpAddr *out, u32 cap) {
    if (cap < 2) return 0;
    out[0] = addr(k_local4);
    out[1] = addr(k_local6);
    return 2;
}

static const DemoHost *host_of(IpAddr ip) {
    for (usize i = 0; i < ARRAY_LEN(k_hosts); i++)
        if (ip_eq(ip, addr(k_hosts[i].addr))) return &k_hosts[i];
    return NULL;
}

bool demo_name(IpAddr ip, char *out, usize cap) {
    const DemoHost *h = host_of(ip);
    if (!h || !h->name) return false;
    snprintf(out, cap, "%s", h->name);
    return true;
}

bool demo_geo(IpAddr ip, GeoInfo *out) {
    const DemoHost *h = host_of(ip);
    if (!h || !h->country) return false;
    snprintf(out->country, sizeof out->country, "%s", h->country);
    out->asn = h->asn;
    snprintf(out->as_org, sizeof out->as_org, "%s", h->org);
    return true;
}

void demo_init(Demo *d, u64 seed, u64 start_ns) {
    memset(d, 0, sizeof *d); // its conversations too: none has begun
    d->rng = rng_seed(seed);
    d->slot_ns = start_ns - start_ns % 100000000u;
    d->next_port = 50000;
}

static u32 rand_below(Demo *d, u32 n) {
    return rng_below(&d->rng, n);
}

// How many of something happen in a slot, at `per_s` a second on average.
static u32 events(Demo *d, f32 per_s) {
    f32 mean = per_s * 0.1f;
    u32 whole = (u32)mean;
    f32 rest = mean - (f32)whole;
    return whole + (rand_below(d, 1000) < (u32)(rest * 1000) ? 1 : 0);
}

typedef struct Emit {
    Demo *d;
    DemoFrame fn;
    void *user;
    u32 count;
    u64 last_ts; // frames come in the order of their times, as a capture gives them
    u8 frame[1600];
    u8 payload[1500];
} Emit;

// A time in the current slot, after the last frame's: random steps, never past the slot.
static u64 next_ts(Emit *e) {
    u64 end = e->d->slot_ns + 99999000u;
    u64 ts = MAX(e->last_ts, e->d->slot_ns) + 1000u + (u64)rand_below(e->d, 500) * 1000u;
    e->last_ts = MIN(ts, end);
    return e->last_ts;
}

// Bytes that look encrypted.
static void noise(Demo *d, u8 *out, usize n) {
    for (usize i = 0; i < n; i += 8) {
        u64 x = rng_next(&d->rng);
        memcpy(out + i, &x, MIN((usize)8, n - i));
    }
}

static void send_frame(Emit *e, Packet *p, const u8 *payload, usize len) {
    usize n = packet_build(LINK_ETHERNET, p, payload, MIN(len, 1400u), e->frame, sizeof e->frame);
    if (!n) return;
    e->fn(e->user, e->frame, (u32)n, next_ts(e));
    e->count++;
}

static void emit_bytes(Emit *e, IpAddr src, IpAddr dst, Protocol proto, u16 sport, u16 dport,
                       const u8 *payload, usize len) {
    Packet p = {0};
    p.protocol = (u8)proto;
    p.src = src, p.dst = dst;
    p.src_port = sport, p.dst_port = dport;
    send_frame(e, &p, payload, len);
}

static void emit_icmp(Emit *e, IpAddr src, IpAddr dst, bool reply) {
    Packet p = {0};
    p.protocol = PROTO_ICMP;
    p.src = src, p.dst = dst;
    p.icmp_type = reply ? 0 : 8;
    u8 data[56];
    for (int i = 0; i < 56; i++) data[i] = (u8)(0x10 + i); // ping's pattern
    send_frame(e, &p, data, sizeof data);
}

static void emit_arp(Emit *e, IpAddr src, IpAddr dst, u16 op) {
    Packet p = {0};
    p.protocol = PROTO_ARP;
    p.src = src, p.dst = dst;
    p.arp_op = op;
    p.has_mac = true;
    static const u8 me[6] = {0x02, 0x00, 0x5e, 0x10, 0x00, 0x14};
    static const u8 all[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    static const u8 router[6] = {0x02, 0x00, 0x5e, 0x10, 0x00, 0x01};
    memcpy(p.src_mac, op == ARP_REQUEST ? me : router, 6);
    memcpy(p.dst_mac, op == ARP_REQUEST ? all : me, 6);
    send_frame(e, &p, NULL, 0);
}

static DemoFlow *flow_get(Demo *d, u32 host, Protocol proto, u16 lport, u16 rport) {
    u32 n = MIN(d->flow_count, (u32)DEMO_FLOWS);
    for (u32 i = 0; i < n; i++) {
        DemoFlow *f = &d->flows[i];
        if (f->host == host && f->proto == proto && f->lport == lport && f->rport == rport)
            return f;
    }
    DemoFlow *f = &d->flows[d->flow_count++ % DEMO_FLOWS];
    *f = (DemoFlow){.host = (u8)host, .proto = (u8)proto, .lport = lport, .rport = rport};
    f->seq_out = (u32)rng_next(&d->rng);
    f->seq_in = (u32)rng_next(&d->rng);
    return f;
}

// A TCP segment of a flow, out or in, carrying `len` bytes, its numbers moving on.
static void tcp_send(Emit *e, DemoFlow *f, bool out, u8 flags, const u8 *payload, usize len) {
    IpAddr remote = addr(k_hosts[f->host].addr);
    IpAddr local = addr(remote.family == 6 ? k_local6 : k_local4);
    Packet p = {0};
    p.protocol = PROTO_TCP;
    p.src = out ? local : remote, p.dst = out ? remote : local;
    p.src_port = out ? f->lport : f->rport, p.dst_port = out ? f->rport : f->lport;
    p.tcp_flags = flags;
    p.tcp_seq = out ? f->seq_out : f->seq_in;
    p.tcp_ack = out ? f->seq_in : f->seq_out;
    len = MIN(len, 1400u);
    send_frame(e, &p, payload, len);
    u32 advance = (u32)len + ((flags & (TCP_SYN | TCP_FIN)) ? 1u : 0u);
    if (out)
        f->seq_out += advance;
    else
        f->seq_in += advance;
}

// A TLS record of application data: its header, then what encryption makes of the rest.
static usize tls_data(Demo *d, u8 *out, usize size) {
    size = CLAMP(size, (usize)6, (usize)1400);
    out[0] = 23, out[1] = 3, out[2] = 3;
    out[3] = (u8)((size - 5) >> 8), out[4] = (u8)(size - 5);
    noise(d, out + 5, size - 5);
    return size;
}

// The first messages of a conversation, after its handshake: what each service says first.
static void tcp_open(Emit *e, DemoFlow *f) {
    tcp_send(e, f, true, TCP_SYN, NULL, 0);
    tcp_send(e, f, false, TCP_SYN | TCP_ACK, NULL, 0);
    tcp_send(e, f, true, TCP_ACK, NULL, 0);
    const char *name = k_hosts[f->host].name ? k_hosts[f->host].name : "localhost";
    u8 *b = e->payload;
    usize n;
    switch (f->rport) {
    case 443:
    case 993: {
        const char *alpn = f->rport == 443 ? "h2,http/1.1" : "imap";
        // A modern hello is large: it goes as two segments, the name in the first.
        n = craft_tls_client_hello(b, sizeof e->payload, name, alpn, 1500 - 300);
        usize first = MIN(n, (usize)1400);
        tcp_send(e, f, true, TCP_ACK | TCP_PSH, b, first);
        if (n > first) tcp_send(e, f, true, TCP_ACK | TCP_PSH, b + first, n - first);
        n = craft_tls_server_hello(b, sizeof e->payload, f->rport == 443 ? "h2" : "imap");
        tcp_send(e, f, false, TCP_ACK | TCP_PSH, b, n);
        break;
    }
    case 22: {
        static const char client[] = "SSH-2.0-OpenSSH_9.6\r\n";
        static const char server[] = "SSH-2.0-OpenSSH_9.7 Example-Forge\r\n";
        tcp_send(e, f, false, TCP_ACK | TCP_PSH, (const u8 *)server, sizeof server - 1);
        tcp_send(e, f, true, TCP_ACK | TCP_PSH, (const u8 *)client, sizeof client - 1);
        break;
    }
    default:
        break;
    }
    f->open = true;
}

// One message of a conversation that is open: what it carries depends on the service.
static void tcp_message(Emit *e, DemoFlow *f, bool out, u32 size) {
    Demo *d = e->d;
    u8 *b = e->payload;
    usize n;
    const char *name = k_hosts[f->host].name ? k_hosts[f->host].name : "localhost";
    if (f->rport == 80) {
        static const char *const paths[] = {"/pixel.gif?id=7381", "/collect?ev=view&p=home",
                                            "/sync?uid=4f2a9c", "/t.js"};
        if (out)
            n = craft_http_request(b, sizeof e->payload, "GET",
                                   paths[rand_below(d, ARRAY_LEN(paths))], name);
        else
            n = craft_http_response(b, sizeof e->payload, 200, "OK", "image/gif",
                                    "GIF89a\x01\x00\x01\x00\x80\x00\x00");
    } else if (f->rport == 631) {
        n = out ? craft_http_request(b, sizeof e->payload, "POST", "/ipp/print", name)
                : craft_http_response(b, sizeof e->payload, 200, "OK", "application/ipp", "");
    } else if (f->rport == 22) {
        n = CLAMP(size, 48u, 1400u);
        noise(d, b, n); // what SSH encrypts after its banners
    } else {
        n = tls_data(d, b, size);
    }
    tcp_send(e, f, out, out ? TCP_ACK | TCP_PSH : TCP_ACK, b, n);
}

// A datagram of a QUIC flow: the first are long Initials, the rest short and encrypted.
static usize quic_datagram(Demo *d, DemoFlow *f, u8 *b, u32 size) {
    usize n = CLAMP(size, 24u, 1400u);
    noise(d, b, n);
    if (f->sent < 2) {
        b[0] = 0xc3;
        b[1] = 0, b[2] = 0, b[3] = 0, b[4] = 1;
        b[5] = 8;
        n = MAX(n, (usize)1200); // an Initial is padded to 1200 bytes
    } else {
        b[0] = (u8)(0x40 | (b[0] & 0x3f));
    }
    f->sent++;
    return n;
}

// A flow in both directions: requests out, answers in.
static void flow(Emit *e, u32 host, Protocol proto, u16 lport, u16 rport, f32 out_per_s,
                 u32 out_size, f32 in_per_s, u32 in_size) {
    Demo *d = e->d;
    DemoFlow *f = flow_get(d, host, proto, lport, rport);
    u32 n_out = events(d, out_per_s), n_in = events(d, in_per_s);
    if (!n_out && !n_in) return;
    if (proto == PROTO_TCP && !f->open) tcp_open(e, f);
    IpAddr remote = addr(k_hosts[host].addr);
    IpAddr local = addr(remote.family == 6 ? k_local6 : k_local4);
    for (u32 i = 0; i < n_out; i++) {
        u32 size = out_size / 2 + rand_below(d, out_size);
        if (proto == PROTO_TCP) {
            tcp_message(e, f, true, size);
        } else if (rport == 443) {
            usize n = quic_datagram(d, f, e->payload, size);
            emit_bytes(e, local, remote, proto, lport, rport, e->payload, n);
        } else {
            usize n = CLAMP(size, 48u, 1400u);
            memset(e->payload, 0, n);
            e->payload[0] = 0x23; // NTP version 4, a client
            emit_bytes(e, local, remote, proto, lport, rport, e->payload, n);
        }
    }
    for (u32 i = 0; i < n_in; i++) {
        u32 size = in_size / 2 + rand_below(d, in_size);
        if (proto == PROTO_TCP) {
            tcp_message(e, f, false, size);
        } else if (rport == 443) {
            usize n = quic_datagram(d, f, e->payload, size);
            emit_bytes(e, remote, local, proto, rport, lport, e->payload, n);
        } else {
            usize n = CLAMP(size, 48u, 1400u);
            memset(e->payload, 0, n);
            e->payload[0] = 0x24; // NTP version 4, a server
            emit_bytes(e, remote, local, proto, rport, lport, e->payload, n);
        }
    }
}

// A question to the resolver and its answer, for a host of the demo.
static void dns_lookup(Emit *e, u32 host) {
    Demo *d = e->d;
    IpAddr me = addr(k_local4), resolver = addr(k_hosts[H_DNS].addr);
    const DemoHost *h = &k_hosts[host];
    IpAddr target = addr(h->addr);
    u16 type = target.family == 6 ? 28 : 1, id = ++d->dns_id;
    u16 port = (u16)(52000 + rand_below(d, 9000));
    usize n = craft_dns_query(e->payload, sizeof e->payload, id, h->name, type);
    emit_bytes(e, me, resolver, PROTO_UDP, port, 53, e->payload, n);
    n = craft_dns_answer(e->payload, sizeof e->payload, id, h->name, type,
                         host == H_CDN ? "edge-7.cdn.example.net" : NULL, &target, 1, 0);
    emit_bytes(e, resolver, me, PROTO_UDP, 53, port, e->payload, n);
}

static void fill_slot(Emit *e) {
    Demo *d = e->d;
    u32 s = d->slots, second = s / 10;
    IpAddr me = addr(k_local4);
    // Steady: an app talking to its API, and video over QUIC.
    flow(e, H_API, PROTO_TCP, 50311, 443, 6, 300, 7, 900);
    flow(e, H_QUIC, PROTO_UDP, 61002, 443, 12, 120, 40, 1200);
    // A download from the CDN every 30 seconds, for 5 seconds: well over a megabyte a second.
    bool burst = second % 30 >= 10 && second % 30 < 15;
    flow(e, H_CDN, PROTO_TCP, 50420, 443, burst ? 220 : 2, 60, burst ? 900 : 3, 1400);
    // A new short connection to the API every 7 seconds, from a fresh port.
    if (s % 70 == 0) d->next_port = (u16)(d->next_port >= 60000 ? 50000 : d->next_port + 1);
    if (s % 70 < 8) flow(e, H_API, PROTO_TCP, d->next_port, 443, 10, 200, 12, 1100);
    // DNS before each of them, and now and then for the others.
    static const u32 asked[] = {H_CDN, H_QUIC, H_GIT, H_MAIL, H_FILES, H_TRACKER, H_NTP};
    if (s % 70 == 0) dns_lookup(e, H_API);
    if (rand_below(d, 100) < 4) dns_lookup(e, asked[rand_below(d, ARRAY_LEN(asked))]);
    flow(e, H_GIT, PROTO_TCP, 51022, 22, 1.5f, 90, 1.5f, 150);
    flow(e, H_MAIL, PROTO_TCP, 51993, 993, 0.3f, 100, 0.4f, 500);
    flow(e, H_FILES, PROTO_TCP, 52443, 443, 0.8f, 200, 2.5f, 1300);
    if (s % 640 == 5) flow(e, H_NTP, PROTO_UDP, 123, 123, 10, 48, 10, 48);
    if (s % 300 == 40) flow(e, H_TRACKER, PROTO_TCP, 53080, 80, 30, 400, 30, 300);
    // The router is pinged.
    if (s % 50 == 3) {
        emit_icmp(e, me, addr(k_hosts[H_ROUTER].addr), false);
        emit_icmp(e, addr(k_hosts[H_ROUTER].addr), me, true);
    }
    if (s % 90 == 11) flow(e, H_PRINTER, PROTO_TCP, 53631, 631, 10, 200, 10, 300);
    // Discovery: mDNS and SSDP to their groups, DHCP to everybody, ARP for the router.
    if (s % 25 == 7) {
        usize n = craft_dns_query(e->payload, sizeof e->payload, 0, "_googlecast._tcp.local", 12);
        emit_bytes(e, me, addr(k_hosts[H_MDNS].addr), PROTO_UDP, 5353, 5353, e->payload, n);
    }
    if (s % 60 == 17) {
        static const char ssdp[] = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                                   "MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
        emit_bytes(e, me, addr(k_hosts[H_SSDP].addr), PROTO_UDP, 58000, 1900, (const u8 *)ssdp,
                   sizeof ssdp - 1);
    }
    if (s % 200 == 31) {
        memset(e->payload, 0, 300);
        e->payload[0] = 1, e->payload[1] = 1, e->payload[2] = 6; // a DHCP discover
        emit_bytes(e, ip_v4(0, 0, 0, 0), addr(k_hosts[H_BROADCAST].addr), PROTO_UDP, 68, 67,
                   e->payload, 300);
    }
    if (s % 120 == 2) {
        emit_arp(e, me, addr(k_hosts[H_ROUTER].addr), ARP_REQUEST);
        emit_arp(e, addr(k_hosts[H_ROUTER].addr), me, ARP_REPLY);
    }
}

u32 demo_run(Demo *d, u64 now_ns, DemoFrame fn, void *user) {
    Emit e = {.d = d, .fn = fn, .user = user};
    while (d->slot_ns + 100000000u <= now_ns) {
        fill_slot(&e);
        d->slot_ns += 100000000u;
        d->slots++;
    }
    return e.count;
}

void demo_skip(Demo *d, u64 now_ns) {
    u64 slot = now_ns - now_ns % 100000000u;
    if (slot <= d->slot_ns) return;
    d->slots += (u32)((slot - d->slot_ns) / 100000000u);
    d->slot_ns = slot;
}
