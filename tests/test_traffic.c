#include "test.h"

#include "traffic/traffic.h"
#include "net/craft.h"
#include "net/dissect.h"

#include <stdlib.h>

#define SEC 1000000000ull
#define T0 (1700000000ull * SEC)

static IpAddr parse(const char *s) {
    IpAddr ip = {0};
    CHECK(ip_parse(str_from_cstr(s), &ip));
    return ip;
}

static Packet pkt(Protocol proto, const char *src, u16 sport, const char *dst, u16 dport, u32 len,
                  u64 ts) {
    Packet p = {0};
    p.protocol = (u8)proto;
    p.src = parse(src), p.dst = parse(dst);
    p.ip_version = p.src.family;
    p.src_port = sport, p.dst_port = dport;
    p.wire_len = len;
    p.ts_ns = ts;
    return p;
}

TEST(traffic_groups_packets_into_connections) {
    Traffic t;
    traffic_init(&t);
    IpAddr me = parse("192.168.1.20");
    traffic_set_locals(&t, &me, 1);
    Packet out = pkt(PROTO_TCP, "192.168.1.20", 50311, "192.0.2.10", 443, 100, T0);
    Packet in = pkt(PROTO_TCP, "192.0.2.10", 443, "192.168.1.20", 50311, 1500, T0 + 1000);
    traffic_add(&t, &out, true);
    traffic_add(&t, &in, true);
    traffic_add(&t, &in, true);
    CHECK_EQ(t.conns.len, 1);
    Connection *c = &t.conns.items[0];
    CHECK(ip_eq(c->local, me));
    CHECK_EQ(c->local_port, 50311);
    CHECK_EQ(c->remote_port, 443);
    CHECK_EQ(c->counts.packets[DIR_OUT], 1);
    CHECK_EQ(c->counts.packets[DIR_IN], 2);
    CHECK_EQ(c->counts.bytes[DIR_IN], 3000);
    CHECK_EQ(c->first_dir, DIR_OUT);
    CHECK_STR(str_from_cstr(c->service), S("https"));
    CHECK_EQ(c->first_ns, T0);
    CHECK_EQ(c->last_ns, T0 + 1000);
    CHECK_EQ(t.hosts.len, 1);
    CHECK_EQ(t.hosts.items[0].connections, 1);
    CHECK_EQ(counts_bytes(t.hosts.items[0].counts), 3100);
    CHECK_EQ(counts_packets(t.total), 3);
    CHECK_EQ(t.services.len, 1);
    traffic_free(&t);
}

TEST(traffic_counts_what_the_filter_dropped_apart) {
    Traffic t;
    traffic_init(&t);
    Packet p = pkt(PROTO_UDP, "192.168.1.20", 5000, "203.0.113.53", 53, 80, T0);
    traffic_add(&t, &p, false);
    traffic_add(&t, &p, true);
    traffic_add_undecoded(&t);
    CHECK_EQ(t.seen_packets, 2);
    CHECK_EQ(t.seen_bytes, 160);
    CHECK_EQ(counts_packets(t.total), 1);
    CHECK_EQ(t.undecoded, 1);
    CHECK_EQ(t.conns.len, 1);
    traffic_free(&t);
}

TEST(traffic_without_locals_takes_private_addresses_as_local) {
    Traffic t;
    traffic_init(&t);
    Packet in = pkt(PROTO_TCP, "198.51.100.7", 443, "10.0.0.5", 40000, 60, T0);
    traffic_add(&t, &in, true);
    CHECK(ip_eq(t.conns.items[0].local, parse("10.0.0.5")));
    CHECK_EQ(t.conns.items[0].first_dir, DIR_IN);
    // Both private: the side of the known service is the remote one.
    Packet lan = pkt(PROTO_TCP, "10.0.0.5", 51000, "10.0.0.9", 22, 60, T0);
    traffic_add(&t, &lan, true);
    CHECK(ip_eq(t.conns.items[1].remote, parse("10.0.0.9")));
    CHECK_EQ(t.conns.items[1].first_dir, DIR_OUT);
    Packet back = pkt(PROTO_TCP, "10.0.0.9", 22, "10.0.0.5", 51000, 60, T0);
    traffic_add(&t, &back, true);
    CHECK_EQ(t.conns.len, 2);
    traffic_free(&t);
}

TEST(traffic_marks_multicast_and_broadcast) {
    Traffic t;
    traffic_init(&t);
    Packet m = pkt(PROTO_UDP, "192.168.1.20", 5353, "224.0.0.251", 5353, 100, T0);
    Packet b = pkt(PROTO_UDP, "0.0.0.0", 68, "255.255.255.255", 67, 300, T0);
    traffic_add(&t, &m, true);
    traffic_add(&t, &b, true);
    CHECK_EQ(t.conns.items[0].kind, KIND_MULTICAST);
    CHECK_EQ(t.conns.items[0].first_dir, DIR_OUT);
    CHECK_EQ(t.conns.items[1].kind, KIND_BROADCAST);
    CHECK_STR(str_from_cstr(t.conns.items[1].service), S("dhcp"));
    traffic_free(&t);
}

TEST(traffic_keeps_a_history_by_second) {
    Traffic t;
    traffic_init(&t);
    Packet p = pkt(PROTO_UDP, "192.168.1.20", 5000, "192.0.2.1", 53, 100, T0);
    traffic_add(&t, &p, true);
    p.ts_ns = T0 + SEC / 2;
    traffic_add(&t, &p, true);
    p.ts_ns = T0 + 3 * SEC;
    traffic_add(&t, &p, true);
    Counts s[10];
    u32 n = traffic_series(&t, 10, s);
    CHECK_EQ(n, 4);
    CHECK_EQ(s[0].packets[DIR_OUT], 2);
    CHECK_EQ(s[1].packets[DIR_OUT], 0);
    CHECK_EQ(s[3].bytes[DIR_OUT], 100);
    CHECK_EQ(traffic_last_second(&t).packets[DIR_OUT], 0);
    traffic_tick(&t, T0 + 5 * SEC);
    n = traffic_series(&t, 10, s);
    CHECK_EQ(n, 6);
    CHECK_EQ(s[3].bytes[DIR_OUT], 100);
    CHECK_EQ(traffic_series(&t, 2, s), 2);
    // A late packet counts in the current second.
    p.ts_ns = T0;
    traffic_add(&t, &p, true);
    CHECK_EQ(traffic_series(&t, 1, s), 1);
    CHECK_EQ(s[0].packets[DIR_OUT], 1);
    traffic_free(&t);
}

TEST(traffic_history_survives_a_long_silence) {
    Traffic t;
    traffic_init(&t);
    Packet p = pkt(PROTO_UDP, "192.168.1.20", 5000, "192.0.2.1", 53, 100, T0);
    traffic_add(&t, &p, true);
    p.ts_ns = T0 + 86400 * SEC;
    traffic_add(&t, &p, true);
    CHECK_EQ(t.history_len, TRAFFIC_HISTORY);
    Counts s[2];
    traffic_series(&t, 2, s);
    CHECK_EQ(s[1].packets[DIR_OUT], 1);
    CHECK_EQ(s[0].packets[DIR_OUT], 0);
    traffic_free(&t);
}

TEST(traffic_raises_notices_over_thresholds) {
    Traffic t;
    traffic_init(&t);
    t.alerts = (Alerts){.packets = true, .packets_per_s = 3, .bytes = true, .bytes_per_s = 10000};
    Packet p = pkt(PROTO_UDP, "192.168.1.20", 5000, "192.0.2.1", 53, 100, T0);
    for (int i = 0; i < 4; i++) traffic_add(&t, &p, true);
    CHECK_EQ(t.notices.len, 0); // the second is not over yet
    traffic_tick(&t, T0 + SEC);
    CHECK_EQ(t.notices.len, 1);
    CHECK_EQ(t.notices.items[0].kind, NOTICE_PACKETS);
    CHECK_EQ(t.notices.items[0].value, 4);
    CHECK_EQ(t.notices.items[0].threshold, 3);
    p.ts_ns = T0 + SEC;
    p.wire_len = 20000;
    traffic_add(&t, &p, true);
    traffic_tick(&t, T0 + 2 * SEC);
    CHECK_EQ(t.notices.len, 2);
    CHECK_EQ(t.notices.items[1].kind, NOTICE_BYTES);
    CHECK_EQ(t.notices_total, 2);
    traffic_free(&t);
}

TEST(traffic_announces_favorites_and_the_blacklist) {
    Traffic t;
    traffic_init(&t);
    t.alerts.favorites = t.alerts.blacklisted = true;
    traffic_set_favorite(&t, parse("192.0.2.10"), true);
    u32 bad;
    CHECK_EQ(traffic_set_blacklist(&t, S("# trackers\n192.0.2.99\n\n198.51.100.0/24 # CDN\nnope\n"),
                                   &bad),
             2);
    CHECK_EQ(bad, 1);
    Packet fav = pkt(PROTO_TCP, "192.168.1.20", 1, "192.0.2.10", 443, 60, T0);
    Packet bl = pkt(PROTO_TCP, "192.168.1.20", 2, "198.51.100.7", 443, 60, T0);
    traffic_add(&t, &fav, true);
    traffic_add(&t, &fav, true); // not again within a minute
    traffic_add(&t, &bl, true);
    traffic_add(&t, &bl, true); // only when it is first seen
    CHECK_EQ(t.notices.len, 2);
    CHECK_EQ(t.notices.items[0].kind, NOTICE_FAVORITE);
    CHECK_EQ(t.notices.items[1].kind, NOTICE_BLACKLISTED);
    CHECK(t.hosts.items[t.notices.items[1].host].blacklisted);
    fav.ts_ns = T0 + 61 * SEC;
    traffic_add(&t, &fav, true);
    CHECK_EQ(t.notices.len, 3);
    // Taking a favorite back, and marking a host seen already.
    traffic_set_favorite(&t, parse("192.0.2.10"), false);
    CHECK(!t.hosts.items[0].favorite);
    traffic_set_favorite(&t, parse("198.51.100.7"), true);
    CHECK(t.hosts.items[1].favorite);
    CHECK(traffic_is_favorite(&t, parse("198.51.100.7")));
    traffic_free(&t);
}

TEST(traffic_drops_the_oldest_notices) {
    Traffic t;
    traffic_init(&t);
    t.alerts = (Alerts){.packets = true, .packets_per_s = 1};
    Packet p = pkt(PROTO_UDP, "192.168.1.20", 5000, "192.0.2.1", 53, 100, T0);
    for (u32 s = 0; s < TRAFFIC_NOTICES + 10; s++) {
        p.ts_ns = T0 + s * SEC;
        traffic_add(&t, &p, true);
        traffic_add(&t, &p, true);
    }
    traffic_tick(&t, T0 + (TRAFFIC_NOTICES + 10) * SEC);
    CHECK_EQ(t.notices.len, TRAFFIC_NOTICES);
    CHECK_EQ(t.notices_total, TRAFFIC_NOTICES + 10);
    CHECK_EQ(t.notices.items[0].ts_ns, T0 + 10 * SEC);
    traffic_free(&t);
}

TEST(traffic_queries_sort_and_search) {
    Traffic t;
    traffic_init(&t);
    Packet a = pkt(PROTO_TCP, "192.168.1.20", 50000, "192.0.2.10", 443, 1000, T0);
    Packet b = pkt(PROTO_UDP, "192.168.1.20", 50001, "203.0.113.53", 53, 50, T0 + SEC);
    Packet c = pkt(PROTO_TCP, "192.168.1.20", 50002, "198.51.100.7", 22, 300, T0 + 2 * SEC);
    traffic_add(&t, &a, true);
    traffic_add(&t, &b, true);
    traffic_add(&t, &b, true);
    traffic_add(&t, &c, true);
    snprintf(t.hosts.items[1].domain, sizeof t.hosts.items[1].domain, "dns.example.org");
    U32Array out = {0};
    ConnQuery q = {.sort = SORT_RECENT};
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.len, 3);
    CHECK_EQ(out.items[0], 2);
    q.sort = SORT_BYTES;
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.items[0], 0);
    q.sort = SORT_PACKETS;
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.items[0], 1);
    q.reverse = true;
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.items[2], 1);
    q = (ConnQuery){.sort = SORT_REMOTE};
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.items[0], 0);
    CHECK_EQ(out.items[2], 1);
    q = (ConnQuery){.sort = SORT_SERVICE};
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.items[0], 1); // dns, https, ssh
    q = (ConnQuery){.search = S("EXAMPLE.org")};
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.len, 1);
    CHECK_EQ(out.items[0], 1);
    q = (ConnQuery){.search = S("ssh")};
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.len, 1);
    q = (ConnQuery){.search = S("50000")};
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.len, 1);
    q = (ConnQuery){.protocol = PROTO_TCP};
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.len, 2);
    q = (ConnQuery){.favorites = true};
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.len, 0);
    array_free(&out);
    traffic_free(&t);
}

TEST(traffic_tops_of_hosts_and_services) {
    Traffic t;
    traffic_init(&t);
    for (int i = 0; i < 5; i++) {
        char addr[32];
        snprintf(addr, sizeof addr, "192.0.2.%d", i + 1);
        for (int k = 0; k <= i; k++) {
            Packet p = pkt(PROTO_TCP, "192.168.1.20", 50000, addr, 443, (u32)(100 * (5 - i)), T0);
            traffic_add(&t, &p, true);
        }
    }
    U32Array out = {0};
    traffic_top_hosts(&t, 3, false, &out);
    CHECK_EQ(out.len, 3);
    CHECK_EQ(out.items[0], 4); // 5 packets
    CHECK_EQ(out.items[1], 3);
    CHECK_EQ(out.items[2], 2);
    traffic_top_hosts(&t, 10, true, &out);
    CHECK_EQ(out.len, 5);
    CHECK_EQ(out.items[0], 2); // 3 x 300 bytes
    traffic_top_services(&t, 5, true, &out);
    CHECK_EQ(out.len, 1);
    CHECK_STR(str_from_cstr(t.services.items[out.items[0]].name), S("https"));
    array_free(&out);
    traffic_free(&t);
}

TEST(traffic_clear_keeps_the_choices) {
    Traffic t;
    traffic_init(&t);
    traffic_set_favorite(&t, parse("192.0.2.10"), true);
    t.alerts.bytes = true;
    Packet p = pkt(PROTO_TCP, "192.168.1.20", 1, "192.0.2.10", 443, 60, T0);
    traffic_add(&t, &p, true);
    traffic_clear(&t);
    CHECK_EQ(t.conns.len, 0);
    CHECK_EQ(t.hosts.len, 0);
    CHECK_EQ(t.history_len, 0);
    CHECK(t.alerts.bytes);
    CHECK(traffic_is_favorite(&t, parse("192.0.2.10")));
    traffic_add(&t, &p, true);
    CHECK(t.hosts.items[0].favorite);
    traffic_free(&t);
}

static void geo_hook(void *user, Host *h) {
    (*(int *)user)++;
    snprintf(h->geo.country, sizeof h->geo.country, "IT");
}

TEST(traffic_tells_of_new_hosts) {
    Traffic t;
    traffic_init(&t);
    int calls = 0;
    t.on_host = geo_hook;
    t.on_host_user = &calls;
    Packet p = pkt(PROTO_TCP, "192.168.1.20", 1, "192.0.2.10", 443, 60, T0);
    traffic_add(&t, &p, true);
    traffic_add(&t, &p, true);
    CHECK_EQ(calls, 1);
    CHECK_STR(str_from_cstr(t.hosts.items[0].geo.country), S("IT"));
    traffic_free(&t);
}

TEST(traffic_writes_csv) {
    Traffic t;
    traffic_init(&t);
    Packet p = pkt(PROTO_TCP, "192.168.1.20", 50000, "192.0.2.10", 443, 60, T0);
    traffic_add(&t, &p, true);
    snprintf(t.hosts.items[0].domain, sizeof t.hosts.items[0].domain, "a,\"b\"");
    t.hosts.items[0].geo.asn = 64500;
    ByteBuf b = {0};
    traffic_write_csv(&t, &b);
    Str csv = {(const char *)b.items, b.len};
    CHECK(str_starts_with(csv, S("protocol,local_address")));
    CHECK(str_find(csv, S("\nTCP,192.168.1.20,50000,192.0.2.10,443,https,unicast,\"a,\"\"b\"\"\",,"
                          "64500,,1700000000000000000,1700000000000000000,0,0,1,60,,\n")) !=
          STR_NPOS);
    array_free(&b);
    traffic_free(&t);
}

TEST(traffic_formats_sizes) {
    char buf[32];
    format_bytes(999, buf, sizeof buf);
    CHECK_STR(str_from_cstr(buf), S("999 B"));
    format_bytes(1000, buf, sizeof buf);
    CHECK_STR(str_from_cstr(buf), S("1.00 KB"));
    format_bytes(15300, buf, sizeof buf);
    CHECK_STR(str_from_cstr(buf), S("15.3 KB"));
    format_bytes(999999, buf, sizeof buf);
    CHECK_STR(str_from_cstr(buf), S("1.00 MB"));
    format_bytes(123456789012ull, buf, sizeof buf);
    CHECK_STR(str_from_cstr(buf), S("123 GB"));
    format_count(42, buf, sizeof buf);
    CHECK_STR(str_from_cstr(buf), S("42"));
    format_count(4200, buf, sizeof buf);
    CHECK_STR(str_from_cstr(buf), S("4.20 k"));
}

TEST(traffic_search_by_whole_address_and_service_is_exact) {
    Traffic t;
    traffic_init(&t);
    Packet a = pkt(PROTO_TCP, "192.168.1.20", 50000, "192.0.2.1", 443, 60, T0);
    Packet b = pkt(PROTO_TCP, "192.168.1.20", 50001, "192.0.2.10", 80, 60, T0);
    Packet c = pkt(PROTO_TCP, "192.168.1.20", 50002, "192.0.2.11", 50003, 60, T0);
    traffic_add(&t, &a, true);
    traffic_add(&t, &b, true);
    traffic_add(&t, &c, true);
    U32Array out = {0};
    ConnQuery q = {.search = S("192.0.2.1")};
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.len, 1);
    q.search = S("192.0.2.");
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.len, 3);
    q.search = S("service:http");
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.len, 1);
    CHECK_EQ(out.items[0], 1);
    q.search = S("http");
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.len, 2);
    q.search = S("service:?");
    traffic_query(&t, &q, &out);
    CHECK_EQ(out.len, 1);
    CHECK_EQ(out.items[0], 2);
    array_free(&out);
    traffic_free(&t);
}

TEST(traffic_keeps_each_connections_seconds) {
    Traffic t;
    traffic_init(&t);
    Packet out = pkt(PROTO_TCP, "192.168.1.20", 50000, "192.0.2.10", 443, 100, T0);
    Packet in = pkt(PROTO_TCP, "192.0.2.10", 443, "192.168.1.20", 50000, 1500, T0 + SEC);
    traffic_add(&t, &out, true);
    traffic_add(&t, &in, true);
    traffic_add(&t, &in, true);
    ConnSecond s[5];
    traffic_conn_series(&t, 0, 1700000002, 5, s);
    CHECK_EQ(s[2].packets[DIR_OUT], 1);
    CHECK_EQ(s[3].packets[DIR_IN], 2);
    CHECK_EQ(s[3].bytes[DIR_IN], 3000);
    CHECK_EQ(s[4].packets[DIR_IN], 0); // a second with nothing
    CHECK_EQ(s[0].packets[DIR_OUT], 0);
    // Past CONN_SECONDS the old seconds are gone, and the gap is empty.
    in.ts_ns = T0 + (CONN_SECONDS + 10) * SEC;
    traffic_add(&t, &in, true);
    traffic_conn_series(&t, 0, 1700000000 + CONN_SECONDS + 10, 3, s);
    CHECK_EQ(s[2].packets[DIR_IN], 1);
    CHECK_EQ(s[1].packets[DIR_IN], 0);
    traffic_conn_series(&t, 0, 1700000001, 2, s);
    CHECK_EQ(s[1].packets[DIR_IN], 0);            // no longer kept
    traffic_conn_series(&t, 7, 1700000001, 2, s); // no such connection
    CHECK_EQ(s[0].packets[DIR_IN], 0);
    traffic_free(&t);
}

TEST(traffic_logs_packets_of_each_connection) {
    Traffic t;
    traffic_init(&t);
    Packet a = pkt(PROTO_TCP, "192.168.1.20", 50000, "192.0.2.10", 443, 100, T0);
    Packet b = pkt(PROTO_UDP, "192.168.1.20", 50001, "203.0.113.53", 53, 80, T0);
    a.tcp_flags = TCP_SYN;
    traffic_add(&t, &a, true);
    traffic_add(&t, &b, true);
    a.ts_ns = T0 + 5, a.tcp_flags = TCP_ACK, a.wire_len = 1500;
    traffic_add(&t, &a, true);
    traffic_add(&t, &b, false); // the filter dropped it: not logged
    LoggedPacket out[8];
    bool complete;
    u32 n = traffic_conn_packets(&t, 0, t.log_count, 8, out, &complete);
    CHECK_EQ(n, 2);
    CHECK(complete);
    CHECK_EQ(out[0].tcp_flags, TCP_ACK); // newest first
    CHECK_EQ(out[0].wire_len, 1500);
    CHECK_EQ(out[1].tcp_flags, TCP_SYN);
    CHECK_EQ(out[1].dir, DIR_OUT);
    // Held still: what came after `before` is not listed.
    n = traffic_conn_packets(&t, 0, 2, 8, out, &complete);
    CHECK_EQ(n, 1);
    CHECK(complete);
    n = traffic_conn_packets(&t, 0, t.log_count, 1, out, &complete);
    CHECK_EQ(n, 1);
    CHECK(!complete);
    traffic_free(&t);
}

TEST(traffic_log_forgets_the_oldest_packets) {
    Traffic t;
    traffic_init(&t);
    Packet a = pkt(PROTO_TCP, "192.168.1.20", 50000, "192.0.2.10", 443, 100, T0);
    Packet b = pkt(PROTO_UDP, "192.168.1.20", 50001, "203.0.113.53", 53, 80, T0);
    traffic_add(&t, &a, true);
    for (u32 i = 0; i < TRAFFIC_PACKET_LOG; i++) traffic_add(&t, &b, true);
    LoggedPacket out[4];
    bool complete = true;
    CHECK_EQ(traffic_conn_packets(&t, 0, t.log_count, 4, out, &complete), 0);
    CHECK(!complete);
    CHECK_EQ(traffic_conn_packets(&t, 1, t.log_count, 4, out, &complete), 4);
    CHECK_EQ(t.log_count, TRAFFIC_PACKET_LOG + 1);
    traffic_free(&t);
}

TEST(traffic_keeps_bytes_notes_and_conversations) {
    Traffic t;
    traffic_init(&t);
    t.payload_keep = 16;
    t.dissect = true;
    t.streams = true;
    t.stream_limit = 1 << 20;
    t.stream_budget = 1 << 20;
    static const char req[] = "GET /x HTTP/1.1\r\nHost: tracker.example.biz\r\n\r\n";
    static const char resp[] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhi";
    Packet out = pkt(PROTO_TCP, "192.168.1.20", 53080, "192.0.2.99", 80, 100, T0);
    out.tcp_seq = 1000, out.payload_len = sizeof req - 1;
    Packet in = pkt(PROTO_TCP, "192.0.2.99", 80, "192.168.1.20", 53080, 100, T0 + 1);
    in.tcp_seq = 5000, in.payload_len = sizeof resp - 1;
    traffic_add_bytes(&t, &out, true, (const u8 *)req, sizeof req - 1);
    traffic_add_bytes(&t, &in, true, (const u8 *)resp, sizeof resp - 1);
    const Connection *c = &t.conns.items[0];
    CHECK_EQ(c->app_proto, APP_HTTP);
    CHECK_STR(str_from_cstr(c->app_host), S("tracker.example.biz"));
    LoggedPacket lp[2];
    CHECK_EQ(traffic_conn_packets(&t, 0, t.log_count, 2, lp, NULL), 2);
    Str bytes = traffic_packet_bytes(&t, &lp[1]); // the request, oldest
    CHECK_STR(bytes, S("GET /x HTTP/1.1\r"));
    const PacketNote *n = traffic_packet_note(&t, &lp[1]);
    CHECK(n != NULL);
    if (n) CHECK_STR(str_from_cstr(n->text), S("HTTP GET /x · tracker.example.biz"));
    n = traffic_packet_note(&t, &lp[0]);
    if (n) CHECK_STR(str_from_cstr(n->text), S("HTTP HTTP/1.1 200 OK · text/plain"));
    CHECK(c->stream != NULL);
    if (c->stream) {
        CHECK_EQ(c->stream->chunks.len, 2);
        CHECK_EQ(c->stream->data.len, sizeof req - 1 + sizeof resp - 1);
        CHECK_EQ(t.stream_used, c->stream->data.len);
    }
    // Searching the name the application asked for.
    U32Array rows = {0};
    ConnQuery q = {.search = S("tracker.example")};
    traffic_query(&t, &q, &rows);
    CHECK_EQ(rows.len, 1);
    array_free(&rows);
    // With nothing kept, nothing is.
    Traffic plain;
    traffic_init(&plain);
    traffic_add_bytes(&plain, &out, true, (const u8 *)req, sizeof req - 1);
    CHECK_EQ(plain.conns.items[0].app_proto, APP_NONE);
    CHECK(plain.conns.items[0].stream == NULL);
    CHECK_EQ(traffic_conn_packets(&plain, 0, plain.log_count, 2, lp, NULL), 1);
    CHECK_EQ(traffic_packet_bytes(&plain, &lp[0]).len, 0);
    traffic_free(&plain);
    traffic_free(&t);
}

TEST(traffic_reads_a_hello_cut_across_segments) {
    Traffic t;
    traffic_init(&t);
    t.dissect = true;
    t.streams = true;
    t.stream_limit = 1 << 20;
    t.stream_budget = 1 << 20;
    u8 hello[4096];
    usize n = craft_tls_client_hello(hello, sizeof hello, "late.example.com", "h2", 0);
    // The name after the first 60 bytes: the first segment alone does not have it.
    Packet a = pkt(PROTO_TCP, "192.168.1.20", 50000, "192.0.2.10", 443, 100, T0);
    a.tcp_seq = 1;
    traffic_add_bytes(&t, &a, true, hello, 60);
    CHECK_STR(str_from_cstr(t.conns.items[0].app_host), S(""));
    a.tcp_seq = 61;
    traffic_add_bytes(&t, &a, true, hello + 60, n - 60);
    CHECK_STR(str_from_cstr(t.conns.items[0].app_host), S("late.example.com"));
    CHECK_STR(str_from_cstr(t.conns.items[0].app_alpn), S("h2"));
    traffic_free(&t);
}
