// Properties: what must hold for every input, checked on generated ones (tests/prop.h).
#include "prop.h"

#include "net/addr.h"
#include "net/filter.h"
#include "net/mmdb.h"
#include "net/packet.h"
#include "net/pcap.h"
#include "traffic/settings.h"
#include "traffic/stream.h"
#include "traffic/traffic.h"

#include <stdlib.h>

static IpAddr gen_addr(Prop *p, bool v6) {
    IpAddr ip = {.family = v6 ? 6 : 4};
    u32 n = v6 ? 16 : 4;
    for (u32 i = 0; i < n; i++) {
        // Zeros often, so IPv6 runs of zeros are exercised.
        ip.bytes[i] = prop_chance(p, 40) ? 0 : (u8)prop_u32(p, 255);
    }
    return ip;
}

PROP(addr_prop_text_round_trips, 500) {
    IpAddr ip = gen_addr(p, prop_bool(p));
    char buf[IP_TEXT_MAX];
    usize n = ip_format(ip, buf, sizeof buf);
    prop_note(p, "%.*s", (int)n, buf);
    IpAddr back;
    PROP_CHECK(ip_parse((Str){buf, n}, &back));
    PROP_CHECK(ip_eq(ip, back));
}

PROP(addr_prop_prefix_contains_its_network, 300) {
    IpAddr ip = gen_addr(p, prop_bool(p));
    u32 max = ip.family == 4 ? 32 : 128, bits = prop_u32(p, max);
    PROP_CHECK(ip_in_prefix(ip, ip, bits));
    // Flipping a bit past the prefix keeps the address in it; flipping one inside does not.
    if (bits < max) {
        IpAddr other = ip;
        u32 bit = prop_range_u32(p, bits, max - 1);
        other.bytes[bit / 8] ^= (u8)(0x80 >> (bit % 8));
        PROP_CHECK(ip_in_prefix(other, ip, bits));
    }
    if (bits > 0) {
        IpAddr other = ip;
        u32 bit = prop_u32(p, bits - 1);
        other.bytes[bit / 8] ^= (u8)(0x80 >> (bit % 8));
        PROP_CHECK(!ip_in_prefix(other, ip, bits));
    }
}

static Packet gen_packet(Prop *p) {
    Packet pk = {0};
    static const u32 weights[] = {1, 4, 4, 2, 2};
    pk.protocol = (u8)prop_weighted(p, weights, PROTO_COUNT);
    bool v6 = pk.protocol != PROTO_ARP && prop_bool(p);
    pk.src = gen_addr(p, v6), pk.dst = gen_addr(p, v6);
    if (pk.protocol == PROTO_TCP || pk.protocol == PROTO_UDP) {
        pk.src_port = (u16)prop_u32(p, 65535);
        pk.dst_port = (u16)prop_u32(p, 65535);
    }
    if (pk.protocol == PROTO_TCP) {
        pk.tcp_flags = (u8)prop_u32(p, 63);
        pk.tcp_seq = (u32)prop_u64(p, 0xffffffffu);
        pk.tcp_ack = (u32)prop_u64(p, 0xffffffffu);
    }
    if (pk.protocol == PROTO_ICMP)
        pk.icmp_type = (u8)prop_u32(p, 255), pk.icmp_code = (u8)prop_u32(p, 255);
    if (pk.protocol == PROTO_ARP) pk.arp_op = (u16)prop_range_u32(p, 1, 2);
    if (pk.protocol == PROTO_OTHER) {
        static const u8 others[] = {47, 50, 89, 132};
        pk.ip_proto = others[prop_pick(p, ARRAY_LEN(others))];
    }
    return pk;
}

PROP(packet_prop_build_then_decode_gives_it_back, 1000) {
    Packet in = gen_packet(p);
    static const u32 links[] = {LINK_ETHERNET, LINK_RAW, LINK_NULL};
    u32 link = in.protocol == PROTO_ARP ? LINK_ETHERNET : links[prop_pick(p, 3)];
    u32 payload = prop_u32(p, 300);
    u8 bytes[300];
    for (u32 i = 0; i < payload; i++) bytes[i] = (u8)prop_u32(p, 255);
    u8 frame[512];
    usize n = packet_build(link, &in, bytes, payload, frame, sizeof frame);
    PROP_CHECK(n > 0);
    Packet out;
    PROP_CHECK(packet_decode(link, frame, n, (u32)n, 7, &out));
    PROP_CHECK_EQ(out.protocol, in.protocol);
    PROP_CHECK(ip_eq(out.src, in.src));
    PROP_CHECK(ip_eq(out.dst, in.dst));
    PROP_CHECK_EQ(out.src_port, in.src_port);
    PROP_CHECK_EQ(out.dst_port, in.dst_port);
    PROP_CHECK_EQ(out.wire_len, n);
    if (in.protocol == PROTO_TCP) {
        PROP_CHECK_EQ(out.tcp_flags, in.tcp_flags);
        PROP_CHECK_EQ(out.tcp_seq, in.tcp_seq);
        PROP_CHECK_EQ(out.tcp_ack, in.tcp_ack);
    }
    // The payload is where the decoder says it is.
    if ((in.protocol == PROTO_TCP || in.protocol == PROTO_UDP) && payload) {
        PROP_CHECK(out.payload_off + payload <= n);
        if (out.payload_off + payload <= n)
            PROP_CHECK(!memcmp(frame + out.payload_off, bytes, payload));
    }
    if (in.protocol == PROTO_ICMP) PROP_CHECK_EQ(out.icmp_type, in.icmp_type);
    if (in.protocol == PROTO_ARP) PROP_CHECK_EQ(out.arp_op, in.arp_op);
    if (in.protocol == PROTO_OTHER) PROP_CHECK_EQ(out.ip_proto, in.ip_proto);
    if (in.protocol != PROTO_ARP) PROP_CHECK_EQ(out.payload_len, payload);
    // Every prefix of the frame decodes or is refused, without reading past it.
    usize cut = prop_u32(p, (u32)n);
    Packet partial;
    packet_decode(link, frame, cut, (u32)n, 7, &partial);
}

PROP(pcap_prop_write_then_read_gives_the_records_back, 200) {
    ByteBuf b = {0};
    pcap_write_header(&b, LINK_ETHERNET, 65535);
    u32 count = 0;
    u64 ts[20];
    u32 lens[20];
    while (prop_more(p, &count, 5, 20)) {
        ts[count - 1] = prop_u64(p, 4000000000ull) * 1000000000ull + prop_u32(p, 999999) * 1000u;
        lens[count - 1] = prop_u32(p, 200);
        u8 data[200];
        memset(data, (int)count, sizeof data);
        pcap_write_record(&b, ts[count - 1], data, lens[count - 1], lens[count - 1] + 4);
    }
    CapReader r;
    capfile_reader_init(&r);
    usize at = 0;
    u32 got = 0;
    for (;;) {
        CapRecord rec;
        long n = capfile_next(&r, b.items + at, b.len - at, &rec);
        PROP_CHECK(n >= 0);
        if (n <= 0) break;
        at += (usize)n;
        if (!rec.data) continue;
        PROP_CHECK(got < count);
        if (got >= count) break;
        PROP_CHECK_EQ(rec.ts_ns, ts[got]);
        PROP_CHECK_EQ(rec.caplen, lens[got]);
        PROP_CHECK_EQ(rec.wire_len, lens[got] + 4);
        got++;
    }
    PROP_CHECK_EQ(got, count);
    PROP_CHECK_EQ(at, b.len);
    array_free(&b);
}

// A filter made of random parts, as text.
static void gen_filter(Prop *p, ByteBuf *out, u32 depth) {
    static const char *const atoms[] = {"tcp",
                                        "udp",
                                        "icmp",
                                        "icmp6",
                                        "arp",
                                        "ip",
                                        "ip6",
                                        "port 443",
                                        "src port 53",
                                        "dst portrange 1000-2000",
                                        "host 10.0.0.1",
                                        "dst host 2001:db8::1",
                                        "net 10.0.0.0/8",
                                        "src net 192.0.2.0/24",
                                        "less 200",
                                        "greater 60",
                                        "port https",
                                        "10.0.0.2"};
    u32 kind = depth > 3 ? 0 : prop_pick(p, 5);
    const char *s;
    switch (kind) {
    case 1:
    case 2:
        array_push(out, (u8)'(');
        gen_filter(p, out, depth + 1);
        s = kind == 1 ? " and " : " or ";
        array_append(out, (const u8 *)s, strlen(s));
        gen_filter(p, out, depth + 1);
        array_push(out, (u8)')');
        break;
    case 3:
        array_append(out, (const u8 *)"not ", 4);
        gen_filter(p, out, depth + 1);
        break;
    default:
        s = atoms[prop_pick(p, ARRAY_LEN(atoms))];
        array_append(out, (const u8 *)s, strlen(s));
        break;
    }
}

PROP(filter_prop_canonical_form_keeps_the_same_packets, 400) {
    Arena *a = prop_arena(p);
    ByteBuf text = {0};
    gen_filter(p, &text, 0);
    Str src = {(const char *)text.items, text.len};
    prop_note(p, "%.*s", STR_ARG(src));
    Str error;
    Filter *f = filter_compile(a, src, &error);
    PROP_CHECK(f != NULL);
    if (f) {
        Str canon = filter_format(a, f);
        prop_note(p, "canonical: %.*s", STR_ARG(canon));
        Filter *g = filter_compile(a, canon, &error);
        PROP_CHECK(g != NULL);
        if (g) {
            PROP_CHECK_STR(filter_format(a, g), canon);
            for (int i = 0; i < 20; i++) {
                Packet pk = gen_packet(p);
                pk.ip_version = pk.src.family;
                pk.wire_len = prop_u32(p, 400);
                PROP_CHECK(filter_match(f, &pk) == filter_match(g, &pk));
            }
        }
    }
    array_free(&text);
}

PROP(mmdb_prop_finds_what_was_written, 100) {
    MmdbEntry entries[8];
    char countries[8][3];
    u32 count = 0;
    // Disjoint IPv4 /24s: 10.k.x.0/24.
    while (prop_more(p, &count, 4, 8)) {
        MmdbEntry *e = &entries[count - 1];
        e->net = ip_v4(10, (u8)(count - 1), (u8)prop_u32(p, 255), 0);
        e->bits = 24;
        countries[count - 1][0] = (char)('A' + prop_u32(p, 25));
        countries[count - 1][1] = (char)('A' + prop_u32(p, 25));
        countries[count - 1][2] = 0;
        e->country = countries[count - 1];
        e->asn = prop_u32(p, 100000) + 1;
        e->as_org = prop_bool(p) ? "Org" : NULL;
    }
    ByteBuf b = {0};
    mmdb_write(&b, entries, count, "Prop");
    Mmdb db;
    Str error;
    PROP_CHECK(mmdb_open(&db, b.items, b.len, &error, prop_arena(p)));
    for (u32 i = 0; i < count; i++) {
        IpAddr inside = entries[i].net;
        inside.bytes[3] = (u8)prop_u32(p, 255);
        GeoInfo g = {0};
        PROP_CHECK(mmdb_geo(&db, inside, &g));
        PROP_CHECK_STR(str_from_cstr(g.country), str_from_cstr(entries[i].country));
        PROP_CHECK_EQ(g.asn, entries[i].asn);
        IpAddr outside = entries[i].net;
        outside.bytes[2] ^= 1;
        bool clash = false;
        for (u32 k = 0; k < count; k++) clash |= ip_in_prefix(outside, entries[k].net, 24);
        if (!clash) PROP_CHECK(!mmdb_geo(&db, outside, &g));
    }
    array_free(&b);
}

PROP(traffic_prop_totals_agree_with_the_parts, 200) {
    Traffic t;
    traffic_init(&t);
    u32 count = 0;
    u64 ts = 1700000000ull * 1000000000ull;
    while (prop_more(p, &count, 60, 300)) {
        Packet pk = gen_packet(p);
        pk.ip_version = pk.src.family;
        pk.wire_len = prop_range_u32(p, 40, 1500);
        ts += prop_u64(p, 300000000ull);
        pk.ts_ns = ts;
        traffic_add(&t, &pk, prop_chance(p, 90));
    }
    Counts conns = {0}, hosts = {0}, services = {0}, history = {0};
    for (usize i = 0; i < t.conns.len; i++)
        for (int d = 0; d < 2; d++) {
            conns.packets[d] += t.conns.items[i].counts.packets[d];
            conns.bytes[d] += t.conns.items[i].counts.bytes[d];
        }
    u32 host_conns = 0;
    for (usize i = 0; i < t.hosts.len; i++) {
        host_conns += t.hosts.items[i].connections;
        for (int d = 0; d < 2; d++) {
            hosts.packets[d] += t.hosts.items[i].counts.packets[d];
            hosts.bytes[d] += t.hosts.items[i].counts.bytes[d];
        }
    }
    for (usize i = 0; i < t.services.len; i++)
        for (int d = 0; d < 2; d++) {
            services.packets[d] += t.services.items[i].counts.packets[d];
            services.bytes[d] += t.services.items[i].counts.bytes[d];
        }
    Counts series[TRAFFIC_HISTORY];
    u32 n = traffic_series(&t, TRAFFIC_HISTORY, series);
    for (u32 i = 0; i < n; i++)
        for (int d = 0; d < 2; d++) {
            history.packets[d] += series[i].packets[d];
            history.bytes[d] += series[i].bytes[d];
        }
    PROP_CHECK_EQ(host_conns, t.conns.len);
    for (int d = 0; d < 2; d++) {
        PROP_CHECK_EQ(conns.packets[d], t.total.packets[d]);
        PROP_CHECK_EQ(conns.bytes[d], t.total.bytes[d]);
        PROP_CHECK_EQ(hosts.bytes[d], t.total.bytes[d]);
        PROP_CHECK_EQ(services.bytes[d], t.total.bytes[d]);
        PROP_CHECK_EQ(history.bytes[d], t.total.bytes[d]); // well under an hour of traffic
    }
    // Every connection is found again by its own address.
    for (usize i = 0; i < t.conns.len; i++) {
        u32 h = traffic_find_host(&t, t.conns.items[i].remote);
        PROP_CHECK_EQ(h, t.conns.items[i].host);
    }
    // Each connection's log and its seconds add up to its counts (the capture is shorter than
    // CONN_SECONDS and smaller than the log).
    LoggedPacket *logged = malloc(400 * sizeof *logged);
    for (usize i = 0; i < t.conns.len; i++) {
        const Connection *c = &t.conns.items[i];
        bool complete;
        u32 got = traffic_conn_packets(&t, (u32)i, t.log_count, 400, logged, &complete);
        PROP_CHECK(complete);
        PROP_CHECK_EQ(got, counts_packets(c->counts));
        u64 bytes = 0;
        for (u32 k = 0; k < got; k++) bytes += logged[k].wire_len;
        PROP_CHECK_EQ(bytes, counts_bytes(c->counts));
        ConnSecond secs[CONN_SECONDS];
        traffic_conn_series(&t, (u32)i, t.current_s, CONN_SECONDS, secs);
        u64 sp = 0;
        for (u32 k = 0; k < CONN_SECONDS; k++) sp += secs[k].packets[0] + secs[k].packets[1];
        PROP_CHECK_EQ(sp, counts_packets(c->counts));
    }
    free(logged);
    // Sorting by bytes gives a descending order.
    U32Array order = {0};
    ConnQuery q = {.sort = SORT_BYTES};
    traffic_query(&t, &q, &order);
    PROP_CHECK_EQ(order.len, t.conns.len);
    for (usize i = 1; i < order.len; i++)
        PROP_CHECK(counts_bytes(t.conns.items[order.items[i - 1]].counts) >=
                   counts_bytes(t.conns.items[order.items[i]].counts));
    array_free(&order);
    traffic_free(&t);
}

PROP(settings_prop_write_then_parse_gives_them_back, 200) {
    Settings s;
    settings_default(&s);
    static const char *const themes[] = {"system", "nex-dark", "nord-light", "a \"quoted\" one"};
    Str theme = prop_one_of(p, themes, ARRAY_LEN(themes));
    snprintf(s.theme, sizeof s.theme, "%.*s", STR_ARG(theme));
    Str filter = prop_utf8(p, 80);
    snprintf(s.filter, sizeof s.filter, "%.*s", STR_ARG(filter));
    s.font_size = (f32)prop_range_u32(p, 9, 24);
    s.promiscuous = prop_bool(p);
    s.snaplen = prop_range_u32(p, 64, 262144);
    s.notify_packets = prop_bool(p);
    s.packets_per_s = prop_u64(p, 1000000) + 1;
    s.notify_bytes = prop_bool(p);
    s.bytes_per_s = prop_u64(p, 1000000000) + 1;
    s.chart_seconds = prop_range_u32(p, 30, 3600);
    s.chart_packets = prop_bool(p);
    s.sidebar = prop_bool(p);
    while (prop_more(p, &s.favorite_count, 2, 5))
        snprintf(s.favorites[s.favorite_count - 1], IP_TEXT_MAX, "192.0.2.%u", prop_u32(p, 255));
    ByteBuf b = {0};
    settings_write(&s, &b);
    Settings back;
    settings_default(&back);
    Str error;
    PROP_CHECK(settings_parse(&back, (Str){(const char *)b.items, b.len}, prop_arena(p), &error));
    PROP_CHECK(settings_equal(&s, &back));
    array_free(&b);
}

PROP(stream_prop_reorders_duplicates_and_overlaps_give_the_text_back, 300) {
    // Two messages, cut into segments, delivered out of order (within the waiting room), some
    // twice, some overlapping: each direction reads back whole.
    char text[2][400];
    u32 len[2];
    u32 isn[2] = {(u32)prop_u64(p, 0xffffffffu), (u32)prop_u64(p, 0xffffffffu)};
    for (int d = 0; d < 2; d++) {
        len[d] = prop_range_u32(p, 1, 400);
        for (u32 i = 0; i < len[d]; i++) text[d][i] = (char)('a' + (i * 7 + (u32)d) % 26);
    }
    typedef struct Seg {
        u8 dir;
        u32 off, n;
    } Seg;
    // At most 400 segments a direction, and two extras for each: room for every one.
    static Seg segs[2400];
    u32 count = 0;
    for (int d = 0; d < 2; d++)
        for (u32 off = 0; off < len[d];) {
            u32 want = prop_range_u32(p, 1, 40); // MIN would draw it twice
            u32 n = MIN(want, len[d] - off);
            segs[count++] = (Seg){(u8)d, off, n};
            if (prop_chance(p, 10)) segs[count++] = (Seg){(u8)d, off, n}; // again
            if (prop_chance(p, 10) && off > 0) // overlapping the one before
                segs[count++] = (Seg){(u8)d, off - 1, MIN(n + 1, len[d] - off + 1)};
            off += n;
        }
    // Local shuffles: a segment moves back by fewer places than may wait.
    for (u32 i = 0; i < count; i++) {
        u32 j = i + prop_u32(p, MIN(8u, count - 1 - i));
        Seg t = segs[i];
        segs[i] = segs[j];
        segs[j] = t;
    }
    Stream s;
    stream_init(&s, 1 << 20);
    // A SYN first on each side fixes where each starts, whatever comes first after it.
    stream_tcp(&s, 0, isn[0] - 1, 2, NULL, 0, 0, (usize)1 << 30);
    stream_tcp(&s, 1, isn[1] - 1, 2, NULL, 0, 0, (usize)1 << 30);
    for (u32 i = 0; i < count; i++)
        stream_tcp(&s, segs[i].dir, isn[segs[i].dir] + segs[i].off, 16,
                   (const u8 *)text[segs[i].dir] + segs[i].off, segs[i].n, i, (usize)1 << 30);
    PROP_CHECK_EQ(s.gaps, 0);
    for (int d = 0; d < 2; d++) {
        char got[400];
        usize n = 0;
        for (usize i = 0; i < s.chunks.len; i++) {
            const StreamChunk *c = &s.chunks.items[i];
            if (c->dir != d || c->gap) continue;
            usize k = MIN((usize)c->len, sizeof got - n);
            memcpy(got + n, s.data.items + c->at, k);
            n += k;
        }
        PROP_CHECK_STR(((Str){got, n}), ((Str){text[d], len[d]}));
    }
    stream_free(&s);
}
