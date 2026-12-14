#include "test.h"

#include "net/packet.h"
#include "traffic/demo.h"
#include "traffic/traffic.h"
#include "net/dissect.h"

#define SEC 1000000000ull
#define T0 (1700000000ull * SEC)

typedef struct Seen {
    Traffic t;
    u32 frames, undecoded;
    u64 last_ts;
    bool ordered_by_slot;
} Seen;

static void on_frame(void *user, const u8 *frame, u32 len, u64 ts) {
    Seen *s = user;
    s->frames++;
    Packet p;
    if (packet_decode(LINK_ETHERNET, frame, len, len, ts, &p))
        traffic_add(&s->t, &p, true);
    else
        s->undecoded++;
}

TEST(demo_makes_frames_that_decode) {
    Seen s = {0};
    traffic_init(&s.t);
    IpAddr locals[4];
    traffic_set_locals(&s.t, locals, demo_locals(locals, 4));
    Demo d;
    demo_init(&d, 1, T0);
    u32 n = demo_run(&d, T0 + 60 * SEC, on_frame, &s);
    CHECK_EQ(n, s.frames);
    CHECK(n > 1000);
    CHECK_EQ(s.undecoded, 0);
    CHECK(s.t.hosts.len >= 10);
    // Every protocol is there.
    bool seen[PROTO_COUNT] = {0};
    for (usize i = 0; i < s.t.conns.len; i++) seen[s.t.conns.items[i].protocol] = true;
    CHECK(seen[PROTO_TCP] && seen[PROTO_UDP] && seen[PROTO_ICMP] && seen[PROTO_ARP]);
    // The CDN's bursts are over a megabyte a second.
    Counts series[60];
    u32 len = traffic_series(&s.t, 60, series);
    u64 peak = 0;
    for (u32 i = 0; i < len; i++) peak = MAX(peak, counts_bytes(series[i]));
    CHECK(peak > 1000000);
    traffic_free(&s.t);
}

TEST(demo_is_the_same_for_the_same_seed) {
    Seen a = {0}, b = {0};
    traffic_init(&a.t);
    traffic_init(&b.t);
    Demo da, db;
    demo_init(&da, 7, T0);
    demo_init(&db, 7, T0);
    demo_run(&da, T0 + 10 * SEC, on_frame, &a);
    // The same clock reached in two steps.
    demo_run(&db, T0 + 4 * SEC, on_frame, &b);
    demo_run(&db, T0 + 10 * SEC, on_frame, &b);
    CHECK_EQ(a.frames, b.frames);
    CHECK_EQ(counts_bytes(a.t.total), counts_bytes(b.t.total));
    CHECK_EQ(a.t.conns.len, b.t.conns.len);
    traffic_free(&a.t);
    traffic_free(&b.t);
}

TEST(demo_names_and_places_its_hosts) {
    IpAddr ip;
    CHECK(ip_parse(S("192.0.2.10"), &ip));
    char name[64];
    CHECK(demo_name(ip, name, sizeof name));
    CHECK_STR(str_from_cstr(name), S("api.example.com"));
    GeoInfo g = {0};
    CHECK(demo_geo(ip, &g));
    CHECK_STR(str_from_cstr(g.country), S("US"));
    CHECK_EQ(g.asn, 64500);
    CHECK(ip_parse(S("192.168.1.1"), &ip));
    CHECK(demo_name(ip, name, sizeof name));
    CHECK(!demo_geo(ip, &g));
    CHECK(ip_parse(S("8.8.8.8"), &ip));
    CHECK(!demo_name(ip, name, sizeof name));
}

static void in_order(void *user, const u8 *frame, u32 len, u64 ts) {
    UNUSED(frame), UNUSED(len);
    u64 *last = user;
    CHECK(ts >= *last);
    *last = ts;
}

TEST(demo_frames_come_in_the_order_of_their_times) {
    Demo d;
    demo_init(&d, 5, T0);
    u64 last = 0;
    demo_run(&d, T0 + 40 * SEC, in_order, &last);
    CHECK(last > T0 + 39 * SEC);
}

static void into_traffic(void *user, const u8 *frame, u32 len, u64 ts) {
    Traffic *t = user;
    Packet p;
    if (!packet_decode(LINK_ETHERNET, frame, len, len, ts, &p)) return;
    usize n = p.payload_len ? MIN((usize)p.payload_len, len - p.payload_off) : 0;
    traffic_add_bytes(t, &p, true, frame + p.payload_off, n);
}

TEST(demo_carries_what_the_dissectors_read) {
    Traffic t;
    traffic_init(&t);
    t.payload_keep = 64;
    t.dissect = t.streams = true;
    t.stream_limit = t.stream_budget = 1 << 24;
    IpAddr locals[4];
    traffic_set_locals(&t, locals, demo_locals(locals, 4));
    Demo d;
    demo_init(&d, 1, T0);
    demo_run(&d, T0 + 30 * SEC, into_traffic, &t);
    bool api = false, cdn = false, tracker = false, ssh = false, quic = false;
    for (usize i = 0; i < t.conns.len; i++) {
        const Connection *c = &t.conns.items[i];
        if (!strcmp(c->app_host, "api.example.com") && c->app_proto == APP_TLS &&
            !strcmp(c->app_alpn, "h2")) // the server's choice
            api = true;
        if (!strcmp(c->app_host, "cdn.example.net")) cdn = true;
        if (!strcmp(c->app_host, "tracker.example.biz") && c->app_proto == APP_HTTP) tracker = true;
        if (c->remote_port == 22 && c->stream && c->stream->data.len &&
            !memcmp(c->stream->data.items, "SSH-2.0-", 8))
            ssh = true;
        if (c->app_proto == APP_QUIC) quic = true;
        if (c->stream) CHECK_EQ(c->stream->gaps, 0); // in order, nothing lost
    }
    CHECK(api);
    CHECK(cdn);
    CHECK(tracker);
    CHECK(ssh);
    CHECK(quic);
    // DNS questions and answers are noted.
    u32 dns = 0;
    for (u64 k = 0; k < t.notes_count && k < TRAFFIC_NOTES; k++)
        if (t.notes[k].proto == APP_DNS) dns++;
    CHECK(dns >= 2);
    traffic_free(&t);
}
