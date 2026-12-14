#include "test.h"

#include "net/filter.h"

static Packet pkt(Protocol proto, const char *src, u16 sport, const char *dst, u16 dport) {
    Packet p = {0};
    p.protocol = (u8)proto;
    CHECK(ip_parse(str_from_cstr(src), &p.src));
    CHECK(ip_parse(str_from_cstr(dst), &p.dst));
    p.ip_version = p.src.family;
    p.src_port = sport, p.dst_port = dport;
    p.wire_len = 100;
    return p;
}

static bool keeps(const char *filter, const Packet *p) {
    Arena *a = arena_new(0);
    Str error;
    Filter *f = filter_compile(a, str_from_cstr(filter), &error);
    if (!f) test_fail(__FILE__, __LINE__, "%s: %.*s", filter, STR_ARG(error));
    bool r = f && filter_match(f, p);
    arena_free(a);
    return r;
}

static Str canonical(Arena *a, const char *filter) {
    Str error;
    Filter *f = filter_compile(a, str_from_cstr(filter), &error);
    if (!f) return error;
    return filter_format(a, f);
}

static Str error_of(Arena *a, const char *filter) {
    Str error;
    Filter *f = filter_compile(a, str_from_cstr(filter), &error);
    return f ? S("(compiled)") : error;
}

TEST(filter_empty_keeps_everything) {
    Packet p = pkt(PROTO_UDP, "10.0.0.1", 1, "10.0.0.2", 2);
    CHECK(keeps("", &p));
    CHECK(keeps("   ", &p));
    Arena *a = arena_new(0);
    Str error;
    CHECK(filter_is_all(filter_compile(a, S(""), &error)));
    CHECK(!filter_is_all(filter_compile(a, S("tcp"), &error)));
    // No text at all, as from a NULL string: NULL + 0 is undefined in C, so it must not be made.
    CHECK(filter_is_all(filter_compile(a, (Str){0}, &error)));
    arena_free(a);
}

TEST(filter_protocols) {
    Packet t = pkt(PROTO_TCP, "10.0.0.1", 1000, "192.0.2.1", 443);
    Packet u6 = pkt(PROTO_UDP, "2001:db8::1", 1000, "2001:db8::2", 53);
    Packet arp = pkt(PROTO_ARP, "10.0.0.1", 0, "10.0.0.2", 0);
    Packet icmp6 = pkt(PROTO_ICMP, "2001:db8::1", 0, "2001:db8::2", 0);
    CHECK(keeps("tcp", &t));
    CHECK(!keeps("udp", &t));
    CHECK(keeps("ip", &t));
    CHECK(!keeps("ip6", &t));
    CHECK(keeps("ip6 and udp", &u6));
    CHECK(keeps("arp", &arp));
    CHECK(!keeps("ip", &arp));
    CHECK(keeps("icmp6", &icmp6));
    CHECK(!keeps("icmp", &icmp6));
    CHECK(keeps("TCP", &t));
}

TEST(filter_hosts_nets_and_directions) {
    Packet p = pkt(PROTO_TCP, "10.0.0.1", 50000, "192.0.2.1", 443);
    CHECK(keeps("host 192.0.2.1", &p));
    CHECK(keeps("dst host 192.0.2.1", &p));
    CHECK(!keeps("src host 192.0.2.1", &p));
    CHECK(keeps("src or dst host 10.0.0.1", &p));
    CHECK(!keeps("src and dst host 10.0.0.1", &p));
    CHECK(keeps("src net 10.0.0.0/8", &p));
    CHECK(keeps("192.0.2.0/24", &p));
    CHECK(keeps("192.0.2.1", &p));
    CHECK(!keeps("net 2001:db8::/32", &p));
}

TEST(filter_ports_and_ranges) {
    Packet p = pkt(PROTO_TCP, "10.0.0.1", 50000, "192.0.2.1", 443);
    CHECK(keeps("port 443", &p));
    CHECK(keeps("port https", &p));
    CHECK(keeps("443", &p));
    CHECK(keeps("tcp port 443", &p));
    CHECK(!keeps("udp port 443", &p));
    CHECK(keeps("dst port 443", &p));
    CHECK(!keeps("src port 443", &p));
    CHECK(keeps("portrange 49152-65535", &p));
    CHECK(keeps("src portrange 49152-65535", &p));
    Packet icmp = pkt(PROTO_ICMP, "10.0.0.1", 0, "10.0.0.2", 0);
    CHECK(!keeps("port 0", &icmp)); // ICMP has no ports
}

TEST(filter_boolean_operators_and_precedence) {
    Packet p = pkt(PROTO_UDP, "10.0.0.1", 5353, "224.0.0.251", 5353);
    CHECK(keeps("udp and port 5353", &p));
    CHECK(keeps("tcp or udp", &p));
    CHECK(keeps("not tcp", &p));
    CHECK(keeps("! tcp && udp", &p));
    CHECK(keeps("tcp || udp", &p));
    // and binds tighter than or: tcp or (udp and port 1)
    CHECK(!keeps("tcp or udp and port 1", &p));
    CHECK(keeps("(tcp or udp) and port 5353", &p));
    CHECK(!keeps("not (udp and port 5353)", &p));
    CHECK(keeps("not not udp", &p));
}

TEST(filter_lengths) {
    Packet p = pkt(PROTO_UDP, "10.0.0.1", 1, "10.0.0.2", 2);
    CHECK(keeps("less 100", &p));
    CHECK(!keeps("less 99", &p));
    CHECK(keeps("greater 100", &p));
    CHECK(!keeps("greater 101", &p));
}

TEST(filter_says_where_a_mistake_is) {
    Arena *a = arena_new(0);
    CHECK_STR(error_of(a, "tcp and"),
              S("column 8: expected a protocol, host, net or port at the end"));
    CHECK_STR(error_of(a, "host 300.1.1.1"), S("column 6: expected an address, not \"300.1.1.1\""));
    CHECK_STR(error_of(a, "port 70000"), S("column 6: expected a port, not \"70000\""));
    CHECK_STR(error_of(a, "(tcp"), S("column 5: expected ')' at the end"));
    CHECK_STR(error_of(a, "tcp udp"), S("column 5: expected and, or, or the end, not \"udp\""));
    CHECK_STR(error_of(a, "portrange 10-5"),
              S("column 11: expected the lower port first, not \"10-5\""));
    CHECK_STR(error_of(a, "tcp $"), S("column 5: expected and, or, or the end, not \"$\""));
    arena_free(a);
}

TEST(filter_refuses_nesting_too_deep) {
    Arena *a = arena_new(0);
    char text[400];
    usize n = 0;
    for (int i = 0; i < 100; i++) text[n++] = '(';
    memcpy(text + n, "tcp", 3);
    n += 3;
    for (int i = 0; i < 100; i++) text[n++] = ')';
    text[n] = 0;
    CHECK(str_starts_with(error_of(a, text), S("column 65: too deeply nested")));
    arena_free(a);
}

TEST(filter_writes_its_canonical_form) {
    Arena *a = arena_new(0);
    CHECK_STR(canonical(a, "TCP port 443"), S("tcp and port 443"));
    CHECK_STR(canonical(a, "src or dst host 10.0.0.1"), S("host 10.0.0.1"));
    CHECK_STR(canonical(a, "src and dst 10.0.0.1"), S("src and dst host 10.0.0.1"));
    CHECK_STR(canonical(a, "! (tcp || udp) && 10.0.0.0/8"),
              S("not (tcp or udp) and net 10.0.0.0/8"));
    CHECK_STR(canonical(a, "(tcp or udp) and (port 53 or port 853)"),
              S("(tcp or udp) and (port 53 or port 853)"));
    CHECK_STR(canonical(a, "portrange 1-1"), S("port 1"));
    CHECK_STR(canonical(a, "port dns"), S("port 53"));
    CHECK_STR(canonical(a, ""), S(""));
    arena_free(a);
}

TEST(filter_reads_every_word_character_and_space) {
    Arena *a = arena_new(0);
    // Letters at both ends of the alphabet, both cases, and digits stay one token.
    CHECK_STR(error_of(a, "port az09AZ"), S("column 6: expected a port, not \"az09AZ\""));
    CHECK_STR(canonical(a, "\ttcp\r\n or\n udp\r"), S("tcp or udp"));
    CHECK_STR(canonical(a, "!tcp"), S("not tcp"));
    arena_free(a);
}

TEST(filter_operators_of_two_characters) {
    Arena *a = arena_new(0);
    CHECK_STR(error_of(a, "&& tcp"),
              S("column 1: expected a protocol, host, net or port, not \"&&\""));
    CHECK_STR(error_of(a, "tcp & udp"), S("column 5: expected and, or, or the end, not \"&\""));
    CHECK_STR(error_of(a, "tcp &| udp"), S("column 5: expected and, or, or the end, not \"&\""));
    // A single '&' at the very end of what is given, though the bytes after it hold another.
    Str error;
    CHECK(!filter_compile(a, str_sub(S("tcp &&"), 0, 5), &error));
    CHECK_STR(error, S("column 5: expected and, or, or the end, not \"&\""));
    arena_free(a);
}

TEST(filter_words_must_match_whole) {
    Arena *a = arena_new(0);
    CHECK_STR(error_of(a, "xcp"), S("column 1: expected a port or an address, not \"xcp\""));
    CHECK_STR(error_of(a, "ARP"), S("(compiled)"));
    // "ip" is a protocol, not a value: after another protocol it is a mistake of order.
    CHECK_STR(error_of(a, "tcp ip"), S("column 5: expected and, or, or the end, not \"ip\""));
    arena_free(a);
}

TEST(filter_numbers_and_their_limits) {
    Arena *a = arena_new(0);
    CHECK_STR(error_of(a, "port 65535"), S("(compiled)"));
    CHECK_STR(error_of(a, "port 65536"), S("column 6: expected a port, not \"65536\""));
    CHECK_STR(canonical(a, "less 4294967295"), S("less 4294967295"));
    CHECK_STR(error_of(a, "less 4294967296"), S("column 6: expected a length, not \"4294967296\""));
    CHECK_STR(error_of(a, "less 00000000001"),
              S("column 6: expected a length, not \"00000000001\""));
    CHECK_STR(error_of(a, "less x"), S("column 6: expected a length, not \"x\""));
    CHECK_STR(error_of(a, "portrange -5"),
              S("column 11: expected a range of ports such as 6000-6010, not \"-5\""));
    CHECK_STR(error_of(a, "portrange 5"),
              S("column 11: expected a range of ports such as 6000-6010, not \"5\""));
    arena_free(a);
}

TEST(filter_says_what_each_value_should_be) {
    Arena *a = arena_new(0);
    CHECK_STR(error_of(a, "net 300.0.0.0/8"),
              S("column 5: expected a network such as 10.0.0.0/8, not \"300.0.0.0/8\""));
    CHECK_STR(error_of(a, "300.0.0.0/8"),
              S("column 1: expected a network such as 10.0.0.0/8, not \"300.0.0.0/8\""));
    CHECK_STR(error_of(a, "300.1.1.1"), S("column 1: expected an address, not \"300.1.1.1\""));
    CHECK_STR(error_of(a, "nosuchport"),
              S("column 1: expected a port or an address, not \"nosuchport\""));
    CHECK_STR(error_of(a, "src tcp"),
              S("column 5: expected host, net, port or portrange, not \"tcp\""));
    CHECK_STR(error_of(a, "(tcp !"), S("column 6: expected ')', not \"!\""));
    arena_free(a);
}

TEST(filter_directions_of_nets_ports_and_both) {
    Packet p = pkt(PROTO_TCP, "10.0.0.1", 50000, "192.0.2.1", 443);
    CHECK(!keeps("dst net 10.0.0.0/8", &p));
    CHECK(!keeps("dst portrange 49152-65535", &p));
    CHECK(keeps("src port 50000", &p));
    CHECK(!keeps("src and dst port 443", &p));
    CHECK(keeps("1", &(Packet){.protocol = PROTO_UDP, .src_port = 1, .dst_port = 2}));
    Packet same = pkt(PROTO_UDP, "10.0.0.1", 7, "10.0.0.2", 7);
    CHECK(keeps("src and dst net 10.0.0.0/8", &same));
    CHECK(keeps("src and dst port 7", &same));
    CHECK(keeps("src and dst host 10.0.0.1", &(Packet){.src = same.src, .dst = same.src}));
}

TEST(filter_icmp_of_each_version) {
    Packet icmp = pkt(PROTO_ICMP, "10.0.0.1", 0, "10.0.0.2", 0);
    Packet t = pkt(PROTO_TCP, "10.0.0.1", 1000, "192.0.2.1", 443);
    CHECK(keeps("icmp", &icmp));
    CHECK(!keeps("icmp", &t));
    CHECK(!keeps("icmp6", &icmp));
}

TEST(filter_depth_is_counted_back_down) {
    Arena *a = arena_new(0);
    char text[2000];
    usize n = 0;
    // Many groups and nots side by side: only nesting counts against the limit.
    for (int i = 0; i < 70; i++) n += (usize)snprintf(text + n, sizeof text - n, "(tcp) or ");
    for (int i = 0; i < 70; i++) n += (usize)snprintf(text + n, sizeof text - n, "not udp or ");
    memcpy(text + n, "arp", 4);
    CHECK_STR(error_of(a, text), S("(compiled)"));
    // 64 nots are allowed, 65 are not.
    n = 0;
    for (int i = 0; i < 64; i++) n += (usize)snprintf(text + n, sizeof text - n, "not ");
    memcpy(text + n, "tcp", 4);
    CHECK_STR(error_of(a, text), S("(compiled)"));
    memmove(text + 4, text, n + 4);
    memcpy(text, "not ", 4);
    CHECK_STR(error_of(a, text), S("column 257: too deeply nested, not \"not\""));
    arena_free(a);
}

TEST(filter_compile_clears_an_old_error) {
    Arena *a = arena_new(0);
    Str error = S("old");
    CHECK(filter_compile(a, S("tcp"), &error));
    CHECK_EQ(error.len, 0);
    arena_free(a);
}

TEST(filter_canonical_form_of_chains) {
    Arena *a = arena_new(0);
    CHECK_STR(canonical(a, "tcp and udp and arp"), S("tcp and udp and arp"));
    CHECK_STR(canonical(a, "tcp or udp or arp"), S("tcp or udp or arp"));
    CHECK_STR(canonical(a, "greater 5"), S("greater 5"));
    arena_free(a);
}
