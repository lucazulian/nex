#include "test.h"

#include "net/craft.h"
#include "net/dissect.h"

#include <stdio.h>
#include <stdlib.h>

static IpAddr parse(const char *s) {
    IpAddr ip = {0};
    CHECK(ip_parse(str_from_cstr(s), &ip));
    return ip;
}

TEST(dissect_dns_query_and_answer) {
    u8 buf[512];
    Dissection d;
    usize n = craft_dns_query(buf, sizeof buf, 0x1234, "api.example.com", 1);
    CHECK(n > 0);
    CHECK(dissect_dns(buf, n, &d));
    CHECK_EQ(d.proto, APP_DNS);
    CHECK(d.request);
    CHECK_STR(str_from_cstr(d.summary), S("query A api.example.com"));
    CHECK_STR(str_from_cstr(d.host), S("api.example.com"));
    IpAddr addrs[2] = {parse("192.0.2.10"), parse("192.0.2.11")};
    n = craft_dns_answer(buf, sizeof buf, 0x1234, "api.example.com", 1, "edge.example.net", addrs,
                         2, 0);
    CHECK(dissect_dns(buf, n, &d));
    CHECK(!d.request);
    CHECK_STR(str_from_cstr(d.summary),
              S("answer A api.example.com: CNAME edge.example.net, 192.0.2.10, 192.0.2.11"));
    IpAddr v6 = parse("2001:db8::1");
    n = craft_dns_answer(buf, sizeof buf, 1, "v6.example.com", 28, NULL, &v6, 1, 0);
    CHECK(dissect_dns(buf, n, &d));
    CHECK_STR(str_from_cstr(d.summary), S("answer AAAA v6.example.com: 2001:db8::1"));
    n = craft_dns_answer(buf, sizeof buf, 1, "nope.example", 1, NULL, NULL, 0, 3);
    CHECK(dissect_dns(buf, n, &d));
    CHECK_STR(str_from_cstr(d.summary), S("answer A nope.example: no such name"));
}

TEST(dissect_dns_refuses_loops_and_cuts) {
    // A name that points at itself.
    u8 loop[] = {0, 1, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1};
    Dissection d;
    CHECK(!dissect_dns(loop, sizeof loop, &d));
    u8 buf[512];
    usize n = craft_dns_query(buf, sizeof buf, 7, "a.example", 1);
    for (usize cut = 0; cut < n; cut++) dissect_dns(buf, cut, &d); // never past the end
    CHECK(!dissect_dns(buf, 11, &d));
    // Control characters in a label are shown as '?'.
    u8 odd[64];
    n = craft_dns_query(odd, sizeof odd, 7, "a.b", 1);
    odd[13] = '\n';
    CHECK(dissect_dns(odd, n, &d));
    CHECK_STR(str_from_cstr(d.host), S("?.b"));
}

TEST(dissect_tls_hellos) {
    u8 buf[2048];
    Dissection d;
    usize n = craft_tls_client_hello(buf, sizeof buf, "api.example.com", "h2,http/1.1", 0);
    CHECK(n > 0);
    CHECK(dissect_tls(buf, n, &d));
    CHECK_EQ(d.proto, APP_TLS);
    CHECK(d.request);
    CHECK_STR(str_from_cstr(d.host), S("api.example.com"));
    CHECK_STR(str_from_cstr(d.alpn), S("h2, http/1.1"));
    CHECK_STR(str_from_cstr(d.summary), S("ClientHello api.example.com · h2, http/1.1"));
    n = craft_tls_server_hello(buf, sizeof buf, "h2");
    CHECK(dissect_tls(buf, n, &d));
    CHECK(!d.request);
    CHECK_STR(str_from_cstr(d.summary), S("ServerHello TLS 1.3 · h2"));
    // A large hello, cut where its first segment ends: the name, early, is still read.
    n = craft_tls_client_hello(buf, sizeof buf, "big.example.com", "h2", 1500);
    CHECK(n > 1500);
    CHECK(dissect_tls(buf, 200, &d));
    CHECK_STR(str_from_cstr(d.host), S("big.example.com"));
    for (usize cut = 0; cut < n; cut += 3) dissect_tls(buf, cut, &d);
    u8 not_tls[] = {23, 3, 3, 0, 5, 1, 2, 3, 4, 5};
    CHECK(!dissect_tls(not_tls, sizeof not_tls, &d));
}

TEST(dissect_http_requests_and_responses) {
    u8 buf[512];
    Dissection d;
    usize n = craft_http_request(buf, sizeof buf, "GET", "/track?id=7", "tracker.example.biz");
    CHECK(dissect_http(buf, n, &d));
    CHECK(d.request);
    CHECK_STR(str_from_cstr(d.summary), S("GET /track?id=7 · tracker.example.biz"));
    CHECK_STR(str_from_cstr(d.host), S("tracker.example.biz"));
    n = craft_http_response(buf, sizeof buf, 200, "OK", "text/html; charset=utf-8", "<p>hi</p>");
    CHECK(dissect_http(buf, n, &d));
    CHECK(!d.request);
    CHECK_STR(str_from_cstr(d.summary), S("HTTP/1.1 200 OK · text/html"));
    // SSDP is HTTP over UDP.
    static const char ssdp[] = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n";
    CHECK(dissect(PROTO_UDP, 58000, 1900, (const u8 *)ssdp, sizeof ssdp - 1, &d));
    CHECK_STR(str_from_cstr(d.summary), S("M-SEARCH * · 239.255.255.250:1900"));
    CHECK(!dissect_http((const u8 *)"GETX / HTTP/1.1\r\n", 17, &d));
    CHECK(!dissect_http((const u8 *)"\x16\x03\x01", 3, &d));
}

TEST(dissect_quic_and_choice) {
    Dissection d;
    u8 initial[] = {0xc3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8};
    CHECK(dissect(PROTO_UDP, 61002, 443, initial, sizeof initial, &d));
    CHECK_STR(str_from_cstr(d.summary), S("QUIC Initial v1"));
    CHECK(d.request);
    u8 short_hdr[] = {0x43, 1, 2, 3};
    CHECK(dissect_quic(short_hdr, sizeof short_hdr, &d));
    CHECK_STR(str_from_cstr(d.summary), S("QUIC 1-RTT (encrypted)"));
    u8 no_fixed[] = {0x83, 0, 0, 0, 1};
    CHECK(!dissect_quic(no_fixed, sizeof no_fixed, &d));
    // DNS over TCP carries a length first.
    u8 buf[512];
    usize n = craft_dns_query(buf + 2, sizeof buf - 2, 9, "tcp.example", 1);
    buf[0] = (u8)(n >> 8), buf[1] = (u8)n;
    CHECK(dissect(PROTO_TCP, 50000, 53, buf, n + 2, &d));
    CHECK_STR(str_from_cstr(d.summary), S("query A tcp.example"));
    CHECK(!dissect(PROTO_ICMP, 0, 0, buf, n, &d));
    CHECK(!dissect(PROTO_TCP, 1, 2, buf, 0, &d));
}

// --- Messages written byte by byte, and decoders run on exact copies ------------------------

// Each decoder runs on a heap copy of exactly the bytes given, so a read one past them is an
// ASan error rather than a look at whatever follows in a larger buffer.
typedef bool (*Dissector)(const u8 *, usize, Dissection *);

static bool exact(Dissector f, const u8 *src, usize n, Dissection *d) {
    // No bytes at all is NULL, which nothing may read.
    u8 *copy = n ? malloc(n) : NULL;
    if (n) memcpy(copy, src, n);
    bool ok = f(copy, n, d);
    free(copy);
    return ok;
}

// The summary, or "(refused)".
static Str said(Dissector f, const u8 *src, usize n, Dissection *d) {
    return exact(f, src, n, d) ? str_from_cstr(d->summary) : S("(refused)");
}

static void every_cut(Dissector f, const u8 *src, usize n) {
    Dissection d;
    for (usize cut = 0; cut <= n; cut++) exact(f, src, cut, &d);
}

typedef struct Msg {
    u8 b[70000];
    usize n;
} Msg;

static Msg g_msg;

static Msg *msg_new(void) {
    g_msg.n = 0;
    return &g_msg;
}

static void put8(Msg *m, u32 v) {
    m->b[m->n++] = (u8)v;
}

static void put16(Msg *m, u32 v) {
    put8(m, v >> 8), put8(m, v);
}

static void put_bytes(Msg *m, const void *p, usize n) {
    memcpy(m->b + m->n, p, n);
    m->n += n;
}

static void put_text(Msg *m, const char *s) {
    put_bytes(m, s, strlen(s));
}

static void put_zeros(Msg *m, usize n) {
    memset(m->b + m->n, 0, n);
    m->n += n;
}

// "a.example" as labels; "" is the root.
static void put_name(Msg *m, const char *name) {
    for (const char *p = name; *p;) {
        const char *dot = strchr(p, '.');
        usize l = dot ? (usize)(dot - p) : strlen(p);
        put8(m, (u32)l);
        put_bytes(m, p, l);
        p += l + (dot ? 1 : 0);
    }
    put8(m, 0);
}

static void dns_header(Msg *m, u16 id, u16 flags, u16 qd, u16 an) {
    put16(m, id), put16(m, flags), put16(m, qd), put16(m, an), put16(m, 0), put16(m, 0);
}

static void dns_question(Msg *m, const char *name, u16 type) {
    put_name(m, name);
    put16(m, type), put16(m, 1);
}

// A record's fixed part after its name: type, class, TTL, rdata length.
static void dns_rr_fixed(Msg *m, u16 type, u16 rdlen) {
    put16(m, type), put16(m, 1), put16(m, 0), put16(m, 60), put16(m, rdlen);
}

static void dns_rr(Msg *m, const char *name, u16 type, const void *rdata, u16 rdlen) {
    put_name(m, name);
    dns_rr_fixed(m, type, rdlen);
    put_bytes(m, rdata, rdlen);
}

static Str dns_says(const Msg *m) {
    static Dissection d;
    return said(dissect_dns, m->b, m->n, &d);
}

TEST(dissect_protocol_names) {
    CHECK_STR(str_from_cstr(app_proto_name(APP_DNS)), S("DNS"));
    CHECK_STR(str_from_cstr(app_proto_name(APP_QUIC)), S("QUIC"));
    CHECK_STR(str_from_cstr(app_proto_name(APP_COUNT)), S(""));
    CHECK_STR(str_from_cstr(app_proto_name((AppProto)200)), S(""));
}

TEST(dissect_dns_names_every_type) {
    static const struct {
        u16 type;
        const char *name;
    } types[] = {{1, "A"},      {2, "NS"},    {5, "CNAME"},  {6, "SOA"},  {12, "PTR"},
                 {15, "MX"},    {16, "TXT"},  {28, "AAAA"},  {33, "SRV"}, {64, "SVCB"},
                 {65, "HTTPS"}, {255, "ANY"}, {99, "TYPE99"}};
    for (usize i = 0; i < ARRAY_LEN(types); i++) {
        Msg *m = msg_new();
        dns_header(m, 1, 0, 1, 0);
        dns_question(m, "x.example", types[i].type);
        char want[64];
        snprintf(want, sizeof want, "query %s x.example", types[i].name);
        CHECK_STR(dns_says(m), str_from_cstr(want));
    }
    Msg *m = msg_new();
    dns_header(m, 1, 0, 1, 0);
    dns_question(m, "", 2);
    CHECK_STR(dns_says(m), S("query NS ."));
}

TEST(dissect_dns_header_fields) {
    Msg *m = msg_new();
    dns_header(m, 1, 0, 0, 0);
    CHECK_STR(dns_says(m), S("query TYPE0 (none)"));
    m->n = 11;
    CHECK_STR(dns_says(m), S("(refused)"));
    // A query whose rcode bits are set is still a query.
    m = msg_new();
    dns_header(m, 1, 0x0001, 1, 0);
    dns_question(m, "x", 1);
    CHECK_STR(dns_says(m), S("query A x"));
    // Opcodes up to 5 are known.
    m = msg_new();
    dns_header(m, 1, 5 << 11, 1, 0);
    dns_question(m, "x", 1);
    CHECK_STR(dns_says(m), S("query A x"));
    m->b[2] = 6 << 3;
    CHECK_STR(dns_says(m), S("(refused)"));
    // At most 32 questions and 256 answers.
    m = msg_new();
    dns_header(m, 1, 0, 32, 0);
    for (int i = 0; i < 32; i++) dns_question(m, "", 1);
    CHECK_STR(dns_says(m), S("query A ."));
    m->b[5] = 33;
    dns_question(m, "", 1);
    CHECK_STR(dns_says(m), S("(refused)"));
    m = msg_new();
    dns_header(m, 1, 0x8180, 1, 256);
    dns_question(m, "x", 1);
    CHECK_STR(dns_says(m), S("answer A x: no address"));
    m->b[6] = 1, m->b[7] = 1;
    CHECK_STR(dns_says(m), S("(refused)"));
    m = msg_new();
    dns_header(m, 1, 0x8182, 1, 0);
    dns_question(m, "x", 1);
    CHECK_STR(dns_says(m), S("answer A x: error 2"));
}

TEST(dissect_dns_answers_of_each_kind) {
    static const u8 v4[] = {192, 0, 2, 1}, v4b[] = {192, 0, 2, 2}, v4c[] = {192, 0, 2, 3};
    static const u8 sixteen[16] = {0x20, 0x01, 0x0d, 0xb8, [15] = 1};
    // The second question is skipped over to reach the answer.
    Msg *m = msg_new();
    dns_header(m, 1, 0x8180, 2, 1);
    dns_question(m, "first.example", 1);
    dns_question(m, "second.example", 1);
    dns_rr(m, "first.example", 1, v4, 4);
    CHECK_STR(dns_says(m), S("answer A first.example: 192.0.2.1"));
    // Only as many answers as the header says.
    m = msg_new();
    dns_header(m, 1, 0x8180, 1, 1);
    dns_question(m, "x", 1);
    dns_rr(m, "x", 1, v4, 4);
    dns_rr(m, "x", 1, v4b, 4);
    CHECK_STR(dns_says(m), S("answer A x: 192.0.2.1"));
    // Three shown, then an ellipsis, once.
    m = msg_new();
    dns_header(m, 1, 0x8180, 1, 5);
    dns_question(m, "x", 1);
    dns_rr(m, "x", 1, v4, 4);
    dns_rr(m, "x", 1, v4b, 4);
    dns_rr(m, "x", 1, v4c, 4);
    dns_rr(m, "x", 1, v4, 4);
    dns_rr(m, "x", 1, v4b, 4);
    CHECK_STR(dns_says(m), S("answer A x: 192.0.2.1, 192.0.2.2, 192.0.2.3 …"));
    // Names as values: PTR and NS.
    Msg name = {0};
    put_name(&name, "host.example");
    m = msg_new();
    dns_header(m, 1, 0x8180, 1, 2);
    dns_question(m, "1.2.0.192.in-addr.arpa", 12);
    dns_rr(m, "1.2.0.192.in-addr.arpa", 12, name.b, (u16)name.n);
    dns_rr(m, "example", 2, name.b, (u16)name.n);
    CHECK_STR(dns_says(m),
              S("answer PTR 1.2.0.192.in-addr.arpa: PTR host.example, NS host.example"));
    // What is not shown: other types, whatever their data looks like, and addresses of the wrong
    // length.
    m = msg_new();
    dns_header(m, 1, 0x8180, 1, 6);
    dns_question(m, "x", 1);
    dns_rr(m, "x", 16, v4, 4);
    dns_rr(m, "x", 16, sixteen, 16);
    dns_rr(m, "x", 16, name.b, (u16)name.n);
    dns_rr(m, "x", 15, name.b, (u16)name.n);
    u8 five[5] = {192, 0, 2, 1, 9};
    dns_rr(m, "x", 1, five, 5);
    dns_rr(m, "x", 28, v4, 4);
    CHECK_STR(dns_says(m), S("answer A x: no address"));
}

TEST(dissect_dns_compression) {
    // Pointers to the question's name, from an answer's name and from its data.
    Msg *m = msg_new();
    dns_header(m, 1, 0x8180, 1, 2);
    dns_question(m, "x.example", 1);
    static const u8 ptr12[] = {0xc0, 12}, v4[] = {192, 0, 2, 1};
    put_bytes(m, ptr12, 2), dns_rr_fixed(m, 5, 2), put_bytes(m, ptr12, 2);
    put_bytes(m, ptr12, 2), dns_rr_fixed(m, 1, 4), put_bytes(m, v4, 4);
    CHECK_STR(dns_says(m), S("answer A x.example: CNAME x.example, 192.0.2.1"));
    every_cut(dissect_dns, m->b, m->n);
    // A pointer past offset 255: the name sits at 300, inside a TXT record's data.
    m = msg_new();
    dns_header(m, 1, 0x8180, 1, 2);
    dns_question(m, "x.example", 1);
    put_bytes(m, ptr12, 2);
    dns_rr_fixed(m, 16, 0);
    usize rdlen_at = m->n - 2, rdata = m->n;
    put_zeros(m, 300 - rdata);
    put_name(m, "far.example");
    put_zeros(m, 4);
    m->b[rdlen_at] = (u8)((m->n - rdata) >> 8), m->b[rdlen_at + 1] = (u8)(m->n - rdata);
    static const u8 ptr300[] = {0xc1, 0x2c};
    put_bytes(m, ptr12, 2), dns_rr_fixed(m, 5, 2), put_bytes(m, ptr300, 2);
    CHECK_STR(dns_says(m), S("answer A x.example: CNAME far.example"));
}

TEST(dissect_dns_refuses_bad_names) {
    // Label lengths 64 and up are not lengths (0x40, 0x80) unless both bits make a pointer.
    for (u32 bad = 0x40; bad <= 0x80; bad += 0x40) {
        Msg *m = msg_new();
        dns_header(m, 0, 0, 1, 0);
        put8(m, bad), put8(m, 0), put16(m, 1), put16(m, 1);
        CHECK_STR(dns_says(m), S("(refused)"));
    }
    // A label longer than what is left, a name with no end, a pointer cut, a question cut.
    static const u8 tails[][6] = {{5, 'a', 'b', 'c', 'd'}, {1, 'a'}, {0xc0}, {1, 'a', 0, 0, 1, 0}};
    static const usize tail_len[] = {5, 2, 1, 6};
    for (usize i = 0; i < ARRAY_LEN(tails); i++) {
        Msg *m = msg_new();
        dns_header(m, 1, 0, 1, 0);
        put_bytes(m, tails[i], tail_len[i]);
        CHECK_STR(dns_says(m), S("(refused)"));
    }
    // 31 labels are read, 32 are too many.
    char name[80] = "";
    for (int i = 0; i < 31; i++) strcat(name, i ? ".a" : "a");
    Msg *m = msg_new();
    dns_header(m, 1, 0, 1, 0);
    dns_question(m, name, 1);
    char want[100];
    snprintf(want, sizeof want, "query A %s", name);
    CHECK_STR(dns_says(m), str_from_cstr(want));
    strcat(name, ".a");
    m = msg_new();
    dns_header(m, 1, 0, 1, 0);
    dns_question(m, name, 1);
    CHECK_STR(dns_says(m), S("(refused)"));
}

TEST(dissect_dns_answers_that_are_cut_or_malformed) {
    static const u8 v4[] = {192, 0, 2, 1};
    // A CNAME whose data is a cut pointer, or a name with no end, at the end of the message.
    static const u8 cut_ptr[] = {0xc0}, no_end[] = {1, 'a'};
    const u8 *datas[] = {cut_ptr, no_end};
    u16 lens[] = {1, 2};
    for (int i = 0; i < 2; i++) {
        Msg *m = msg_new();
        dns_header(m, 1, 0x8180, 1, 1);
        dns_question(m, "x", 1);
        dns_rr(m, "x", 5, datas[i], lens[i]);
        CHECK_STR(dns_says(m), S("answer A x: no address"));
    }
    // An answer cut in its fixed part, or in its data.
    Msg *m = msg_new();
    dns_header(m, 1, 0x8180, 1, 1);
    dns_question(m, "x", 1);
    put_name(m, "x");
    put16(m, 1), put16(m, 1), put8(m, 0);
    CHECK_STR(dns_says(m), S("answer A x: no address"));
    m = msg_new();
    dns_header(m, 1, 0x8180, 1, 1);
    dns_question(m, "x", 1);
    put_name(m, "x");
    dns_rr_fixed(m, 1, 4);
    put8(m, 192), put8(m, 0);
    CHECK_STR(dns_says(m), S("answer A x: no address"));
    // A malformed name stops the answers, even when a good one follows.
    m = msg_new();
    dns_header(m, 1, 0x8180, 1, 2);
    dns_question(m, "x", 1);
    put8(m, 0x40), put_zeros(m, 9);
    dns_rr(m, "", 1, v4, 4);
    CHECK_STR(dns_says(m), S("answer A x: no address"));
}

TEST(dissect_dns_long_names_are_cut_cleanly) {
    char a63[64], b63[64];
    memset(a63, 'a', 63), memset(b63, 'b', 63);
    a63[63] = b63[63] = 0;
    char name[200], kept[200];
    snprintf(name, sizeof name, "%s.%s.c", a63, b63);
    snprintf(kept, sizeof kept, "%s.%s", a63, b63); // 127 characters: all a name holds
    Msg target = {0};
    put_name(&target, name);
    Msg *m = msg_new();
    dns_header(m, 1, 0x8180, 1, 1);
    dns_question(m, name, 1);
    dns_rr(m, name, 5, target.b, (u16)target.n);
    Dissection d;
    CHECK(exact(dissect_dns, m->b, m->n, &d));
    CHECK_STR(str_from_cstr(d.host), str_from_cstr(kept));
    char want[400];
    snprintf(want, sizeof want, "answer A %s: CNAME %s", kept, kept);
    want[sizeof d.summary - 1] = 0;
    CHECK_STR(str_from_cstr(d.summary), str_from_cstr(want));
}

TEST(dissect_dns_every_cut_of_an_answer) {
    u8 buf[512];
    IpAddr addrs[2] = {parse("192.0.2.10"), parse("2001:db8::1")};
    usize n =
        craft_dns_answer(buf, sizeof buf, 1, "api.example.com", 1, "edge.example.net", addrs, 1, 0);
    every_cut(dissect_dns, buf, n);
    n = craft_dns_answer(buf, sizeof buf, 1, "v6.example.com", 28, NULL, addrs + 1, 1, 0);
    every_cut(dissect_dns, buf, n);
}

// --- HTTP ----------------------------------------------------------------------------------

static Str http_says(const char *text, usize n, Dissection *d) {
    return said(dissect_http, (const u8 *)text, n, d);
}

TEST(dissect_http_first_lines_at_the_edges) {
    Dissection d;
    CHECK_STR(http_says("GET /\r", 6, &d), S("GET /?"));
    CHECK_STR(http_says("GET /a", 6, &d), S("GET /a"));
    CHECK_STR(http_says("HTTP/1.", 7, &d), S("HTTP/1."));
    CHECK_STR(http_says("HTTP/1", 6, &d), S("(refused)"));
    CHECK_STR(http_says("GET", 3, &d), S("(refused)"));
    CHECK_STR(http_says("GET ", 4, &d), S("GET "));
}

TEST(dissect_http_reads_host_only_from_its_header) {
    static const char req[] = "GET / HTTP/1.1\r\n"
                              "hOST:v\r\n"
                              "Host:\r\n"
                              "Hxst: 1\r\nHoxt: 2\r\nHosx: 3\r\nHosts: 4\r\nxost: 5\r\n"
                              "Date: today\r\n"
                              "\r\n"
                              "Host: body\r\n";
    Dissection d;
    CHECK_STR(http_says(req, sizeof req - 1, &d), S("GET / · v"));
    CHECK_STR(str_from_cstr(d.host), S("v"));
    every_cut(dissect_http, (const u8 *)req, sizeof req - 1);
}

TEST(dissect_http_reads_the_content_type_of_a_response) {
    static const char resp[] = "HTTP/1.1 200 OK\r\n"
                               "Host: x\r\n"
                               "Content-Type:\r\n"
                               "Content-Typex: no\r\n"
                               "Content-Type:text/plain\r\n"
                               "X-After: y\r\n"
                               "\r\n";
    Dissection d;
    CHECK_STR(http_says(resp, sizeof resp - 1, &d), S("HTTP/1.1 200 OK · text/plain"));
    static const char one[] = "HTTP/1.1 200 OK\r\nContent-Type:x\r\n\r\n";
    CHECK_STR(http_says(one, sizeof one - 1, &d), S("HTTP/1.1 200 OK · x"));
    every_cut(dissect_http, (const u8 *)resp, sizeof resp - 1);
}

TEST(dissect_text_keeps_printable_ascii_only) {
    static const char req[] = "GET / HTTP/1.1\r\nHost: a b~\x7f\x1f\x80\r\n\r\n";
    Dissection d;
    CHECK(exact(dissect_http, (const u8 *)req, sizeof req - 1, &d));
    CHECK_STR(str_from_cstr(d.host), S("a b~???"));
    // Text longer than its field is cut to what the field holds.
    char big[400];
    int n = snprintf(big, sizeof big, "GET / HTTP/1.1\r\nHost: %0200d\r\n\r\n", 7);
    CHECK(exact(dissect_http, (const u8 *)big, (usize)n, &d));
    CHECK_EQ(strlen(d.host), sizeof d.host - 1);
}

TEST(dissect_a_refusal_clears_what_was_there) {
    Dissection d;
    static const u8 junk[] = {0x01, 0x02, 0x03};
    Dissector all[] = {dissect_dns, dissect_http, dissect_tls, dissect_quic};
    for (usize i = 0; i < ARRAY_LEN(all); i++) {
        memset(&d, 0x5a, sizeof d);
        CHECK(!all[i](junk, i == 3 ? 0 : sizeof junk, &d));
        CHECK_EQ(d.proto, APP_NONE);
        CHECK_EQ(d.summary[0], 0);
        CHECK_EQ(d.host[0], 0);
    }
    memset(&d, 0x5a, sizeof d);
    CHECK(!dissect(PROTO_TCP, 1, 2, junk, 0, &d));
    CHECK_EQ(d.summary[0], 0);
}

// --- TLS -----------------------------------------------------------------------------------

// A record and a handshake header, their lengths patched by tls_end; then version and random.
static usize tls_begin(Msg *m, u8 type, u16 version) {
    put8(m, 22), put16(m, 0x0301), put16(m, 0);
    put8(m, type);
    usize hs = m->n;
    put8(m, 0), put16(m, 0);
    put16(m, version);
    put_zeros(m, 32);
    return hs;
}

static void tls_end(Msg *m, usize hs) {
    usize msg = m->n - hs - 3, rec = m->n - 5;
    m->b[hs] = (u8)(msg >> 16), m->b[hs + 1] = (u8)(msg >> 8), m->b[hs + 2] = (u8)msg;
    if (rec > 0xffff) rec = 0xffff;
    m->b[3] = (u8)(rec >> 8), m->b[4] = (u8)rec;
}

// After the random: an empty session id, one suite and no compression but "null".
static void client_middle(Msg *m) {
    put8(m, 0), put16(m, 2), put16(m, 0x1301), put8(m, 1), put8(m, 0);
}

static void ext_sni(Msg *m, const char *host, u8 name_type, int extra) {
    usize n = strlen(host);
    put16(m, 0), put16(m, (u32)(n + 5)), put16(m, (u32)(n + 3)), put8(m, name_type);
    put16(m, (u32)((int)n + extra));
    put_text(m, host);
}

static void ext_raw(Msg *m, u16 type, const void *data, u16 n) {
    put16(m, type), put16(m, n);
    put_bytes(m, data, n);
}

static Str tls_says(const Msg *m, Dissection *d) {
    return said(dissect_tls, m->b, m->n, d);
}

TEST(dissect_tls_smallest_hellos) {
    Dissection d;
    static const u8 nine[] = {22, 3, 1, 0, 4, 1, 0, 0, 0};
    CHECK_STR(said(dissect_tls, nine, 9, &d), S("ClientHello (no server name)"));
    CHECK_STR(said(dissect_tls, nine, 8, &d), S("(refused)"));
    static const u8 other[] = {22, 3, 3, 0, 4, 11, 0, 0, 0};
    CHECK_STR(said(dissect_tls, other, 9, &d), S("(refused)"));
    // A hello that ends right after its random.
    Msg *m = msg_new();
    usize hs = tls_begin(m, 1, 0x0303);
    tls_end(m, hs);
    CHECK_STR(tls_says(m, &d), S("ClientHello (no server name)"));
    // A ServerHello whose extensions are an empty list, or missing, or half a length.
    m = msg_new();
    hs = tls_begin(m, 2, 0x0303);
    put8(m, 0), put16(m, 0x1301), put8(m, 0), put16(m, 0);
    tls_end(m, hs);
    CHECK_STR(tls_says(m, &d), S("ServerHello TLS 1.2"));
    m->n -= 1;
    tls_end(m, hs);
    CHECK_STR(tls_says(m, &d), S("ServerHello"));
    m->n -= 1;
    tls_end(m, hs);
    CHECK_STR(tls_says(m, &d), S("ServerHello"));
}

TEST(dissect_tls_client_hello_fields) {
    Dissection d;
    // Two compression methods, a one-letter name and one-letter protocols.
    Msg *m = msg_new();
    usize hs = tls_begin(m, 1, 0x0303);
    put8(m, 0), put16(m, 2), put16(m, 0x1301), put8(m, 2), put8(m, 0), put8(m, 1);
    put16(m, 0);
    usize exts = m->n;
    ext_sni(m, "x", 0, 0);
    static const u8 ab[] = {0, 4, 1, 'a', 1, 'b'};
    ext_raw(m, 16, ab, sizeof ab);
    m->b[exts - 2] = (u8)((m->n - exts) >> 8), m->b[exts - 1] = (u8)(m->n - exts);
    tls_end(m, hs);
    CHECK_STR(tls_says(m, &d), S("ClientHello x · a, b"));
    every_cut(dissect_tls, m->b, m->n);
    // A name of another type, and one longer than its extension, are not names.
    for (int i = 0; i < 2; i++) {
        m = msg_new();
        hs = tls_begin(m, 1, 0x0303);
        client_middle(m);
        put16(m, 0xffff);
        ext_sni(m, "name.example", i == 0 ? 1 : 0, i == 0 ? 0 : 1);
        tls_end(m, hs);
        CHECK_STR(tls_says(m, &d), S("ClientHello (no server name)"));
    }
    // A second server_name, empty, replaces the first.
    m = msg_new();
    hs = tls_begin(m, 1, 0x0303);
    client_middle(m);
    put16(m, 0xffff);
    ext_sni(m, "x", 0, 0);
    ext_sni(m, "", 0, 0);
    tls_end(m, hs);
    CHECK_STR(tls_says(m, &d), S("ClientHello (no server name)"));
}

TEST(dissect_tls_alpn_lists) {
    Dissection d;
    static const struct {
        u8 data[8];
        u16 n;
        const char *want;
    } cases[] = {
        {{0, 3, 2, 'h', '2', 1, 'x'}, 7, " · h2"}, // bytes after the list
        {{0, 100, 2, 'h', '2'}, 5, " · h2"},       // a list longer than its extension
        {{0, 3, 3, 'h', '2', 'x'}, 6, ""},         // a name past the list's end
        {{0}, 1, ""},                              // half a length
        {{0, 2, 1, 'a'}, 4, " · a"},
        {{0, 4, 2, 'h', '2', 0}, 6, " · h2, "}, // an empty protocol last
    };
    for (usize i = 0; i < ARRAY_LEN(cases); i++) {
        Msg *m = msg_new();
        usize hs = tls_begin(m, 1, 0x0303);
        client_middle(m);
        put16(m, 0xffff);
        ext_raw(m, 16, cases[i].data, cases[i].n);
        tls_end(m, hs);
        char want[64];
        snprintf(want, sizeof want, "ClientHello (no server name)%s", cases[i].want);
        CHECK_STR(tls_says(m, &d), str_from_cstr(want));
    }
}

TEST(dissect_tls_server_hello_versions) {
    static const struct {
        u16 legacy;
        const char *want;
    } cases[] = {{0x0303, "ServerHello TLS 1.2"},
                 {0x0302, "ServerHello TLS 1.1"},
                 {0x0301, "ServerHello TLS 1.0"},
                 {0x0300, "ServerHello TLS"}};
    Dissection d;
    static const u8 key_share[] = {0, 29, 0, 1, 7}, one[] = {3};
    for (usize i = 0; i < ARRAY_LEN(cases); i++) {
        Msg *m = msg_new();
        usize hs = tls_begin(m, 2, cases[i].legacy);
        put8(m, 0), put16(m, 0x1301), put8(m, 0);
        put16(m, 0xffff);
        // Only supported_versions, whole, says the version: not key_share, not one byte.
        ext_raw(m, 51, key_share, sizeof key_share);
        ext_raw(m, 43, one, 1);
        tls_end(m, hs);
        CHECK_STR(tls_says(m, &d), str_from_cstr(cases[i].want));
    }
    u8 buf[512];
    usize n = craft_tls_server_hello(buf, sizeof buf, "h2");
    every_cut(dissect_tls, buf, n);
    n = craft_tls_client_hello(buf, sizeof buf, "api.example.com", "h2,http/1.1", 0);
    every_cut(dissect_tls, buf, n);
}

// The handshake's own length bounds what is read, though more bytes follow it.
TEST(dissect_tls_reads_only_inside_the_handshake) {
    Dissection d;
    static const u8 junk_alpn[] = {0, 16, 0, 5, 0, 3, 2, 'x', 'y'};
    // A message of 0x000203 bytes: the name at its end, extensions claiming more.
    Msg *m = msg_new();
    usize hs = tls_begin(m, 1, 0x0303);
    client_middle(m);
    put16(m, 0xffff);
    put16(m, 21), put16(m, 448), put_zeros(m, 448);
    ext_sni(m, "mid.example", 0, 0);
    tls_end(m, hs);
    CHECK_EQ(m->b[hs + 1], 2);
    CHECK_EQ(m->b[hs + 2], 3);
    put_bytes(m, junk_alpn, sizeof junk_alpn);
    CHECK_STR(tls_says(m, &d), S("ClientHello mid.example"));
    // One of 0x010007 bytes.
    m = msg_new();
    hs = tls_begin(m, 1, 0x0303);
    client_middle(m);
    put16(m, 0xffff);
    put16(m, 21), put16(m, 65476), put_zeros(m, 65476);
    ext_sni(m, "big.example", 0, 0);
    tls_end(m, hs);
    CHECK_EQ(m->b[hs], 1);
    CHECK_EQ(m->b[hs + 1], 0);
    CHECK_EQ(m->b[hs + 2], 7);
    put_bytes(m, junk_alpn, sizeof junk_alpn);
    CHECK_STR(tls_says(m, &d), S("ClientHello big.example"));
    // A last extension claiming one byte more than the message has, a zero after it.
    static const u8 list4[] = {0, 4, 2, 'h', '2'};
    m = msg_new();
    hs = tls_begin(m, 1, 0x0303);
    client_middle(m);
    put16(m, 0xffff);
    put16(m, 16), put16(m, 6), put_bytes(m, list4, sizeof list4);
    tls_end(m, hs);
    put8(m, 0);
    CHECK_STR(tls_says(m, &d), S("ClientHello (no server name) · h2"));
    // The same inside the message, past the extensions' own length.
    m = msg_new();
    hs = tls_begin(m, 1, 0x0303);
    client_middle(m);
    put16(m, 9);
    put16(m, 16), put16(m, 6), put_bytes(m, list4, sizeof list4);
    put8(m, 0);
    tls_end(m, hs);
    CHECK_STR(tls_says(m, &d), S("ClientHello (no server name) · h2"));
    // An extension's header cut by the end of the bytes.
    m = msg_new();
    hs = tls_begin(m, 1, 0x0303);
    client_middle(m);
    put16(m, 0xffff);
    ext_sni(m, "x", 0, 0);
    put8(m, 0), put8(m, 16), put8(m, 0);
    tls_end(m, hs);
    CHECK_STR(tls_says(m, &d), S("ClientHello x"));
    // An extension longer than what is left.
    m = msg_new();
    hs = tls_begin(m, 1, 0x0303);
    client_middle(m);
    put16(m, 0xffff);
    put16(m, 16), put16(m, 50), put16(m, 100), put8(m, 2), put_text(m, "h2");
    tls_end(m, hs);
    CHECK_STR(tls_says(m, &d), S("ClientHello (no server name) · h2"));
}

// --- QUIC and the choice -------------------------------------------------------------------

TEST(dissect_quic_kinds_and_versions) {
    static const struct {
        u8 b[5];
        const char *want;
    } cases[] = {
        {{0xc0, 0, 0, 0, 1}, "QUIC Initial v1"},
        {{0xd0, 0, 0, 0, 1}, "QUIC 0-RTT v1"},
        {{0xe0, 0, 0, 0, 1}, "QUIC Handshake v1"},
        {{0xf0, 0, 0, 0, 1}, "QUIC Retry v1"},
        {{0xd0, 0x6b, 0x33, 0x43, 0xcf}, "QUIC Initial v2"},
        {{0xe0, 0x6b, 0x33, 0x43, 0xcf}, "QUIC 0-RTT v2"},
        {{0xf0, 0x6b, 0x33, 0x43, 0xcf}, "QUIC Handshake v2"},
        {{0xc0, 0x6b, 0x33, 0x43, 0xcf}, "QUIC Retry v2"},
        {{0xc0, 0xff, 0, 0, 0x1d}, "QUIC Initial draft"},
        {{0xc0, 0x6b, 0x33, 0x43, 0xce}, "QUIC Initial draft"},
        {{0xc0, 0x6b, 0x33, 0x43, 0xd0}, "QUIC Initial draft"},
        {{0xc0, 0, 0, 0, 0}, "QUIC version negotiation"},
    };
    Dissection d;
    for (usize i = 0; i < ARRAY_LEN(cases); i++) {
        CHECK_STR(said(dissect_quic, cases[i].b, 5, &d), str_from_cstr(cases[i].want));
        CHECK_EQ(d.request, strstr(cases[i].want, "Initial") != NULL);
        CHECK_STR(said(dissect_quic, cases[i].b, 4, &d), S("(refused)"));
    }
    static const u8 short1[] = {0x40};
    CHECK_STR(said(dissect_quic, short1, 1, &d), S("QUIC 1-RTT (encrypted)"));
    CHECK_STR(said(dissect_quic, short1, 0, &d), S("(refused)"));
}

TEST(dissect_chooses_by_port) {
    u8 q[128];
    usize n = craft_dns_query(q, sizeof q, 1, "x.example", 1);
    Dissection d;
    static const u16 dns_ports[] = {53, 5353, 5355};
    for (usize i = 0; i < ARRAY_LEN(dns_ports); i++) {
        CHECK(dissect(PROTO_UDP, 40000, dns_ports[i], q, n, &d));
        CHECK_STR(str_from_cstr(d.summary), S("query A x.example"));
        CHECK(dissect(PROTO_UDP, dns_ports[i], 40000, q, n, &d));
    }
    static const u16 not_dns[] = {52, 54, 5352, 5354, 5356};
    for (usize i = 0; i < ARRAY_LEN(not_dns); i++)
        CHECK(!dissect(PROTO_UDP, 40000, not_dns[i], q, n, &d));
    // DNS over TCP whose length claims more than the segment holds: what is there is read.
    u8 t[130];
    t[0] = 0x01, t[1] = 0xf4;
    memcpy(t + 2, q, n);
    u8 *copy = malloc(n + 2);
    memcpy(copy, t, n + 2);
    CHECK(dissect(PROTO_TCP, 40000, 53, copy, n + 2, &d));
    CHECK_STR(str_from_cstr(d.summary), S("query A x.example"));
    // ...and nothing past it: a second question the segment does not hold is not looked for.
    copy[2 + 5] = 2;
    CHECK(!dissect(PROTO_TCP, 40000, 53, copy, n + 2, &d));
    free(copy);
    // One byte that could start a TLS record, and no more.
    copy = malloc(1);
    copy[0] = 22;
    CHECK(!dissect(PROTO_TCP, 40000, 443, copy, 1, &d));
    free(copy);
}
