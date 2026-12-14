#include "test.h"

#include "net/addr.h"

static IpAddr parse(const char *s) {
    IpAddr ip = {0};
    CHECK(ip_parse(str_from_cstr(s), &ip));
    return ip;
}

static Str text(IpAddr ip, char *buf) {
    return (Str){buf, ip_format(ip, buf, IP_TEXT_MAX)};
}

TEST(addr_parses_and_writes_ipv4) {
    char buf[IP_TEXT_MAX];
    CHECK_STR(text(parse("192.0.2.1"), buf), S("192.0.2.1"));
    CHECK_STR(text(parse("0.0.0.0"), buf), S("0.0.0.0"));
    CHECK_STR(text(parse("255.255.255.255"), buf), S("255.255.255.255"));
    IpAddr ip;
    CHECK(!ip_parse(S("192.0.2"), &ip));
    CHECK(!ip_parse(S("192.0.2.256"), &ip));
    CHECK(!ip_parse(S("192.0.02.1"), &ip));
    CHECK(!ip_parse(S("192.0.2.1."), &ip));
    CHECK(!ip_parse(S(""), &ip));
    CHECK(!ip_parse(S("a.b.c.d"), &ip));
}

TEST(addr_writes_ipv6_as_rfc_5952_says) {
    char buf[IP_TEXT_MAX];
    CHECK_STR(text(parse("2001:0db8:0000:0000:0000:0000:0000:0001"), buf), S("2001:db8::1"));
    CHECK_STR(text(parse("::"), buf), S("::"));
    CHECK_STR(text(parse("::1"), buf), S("::1"));
    CHECK_STR(text(parse("fe80::"), buf), S("fe80::"));
    // The longest run of zeros, the first of two equal ones; a single zero stays.
    CHECK_STR(text(parse("2001:db8:0:0:1:0:0:1"), buf), S("2001:db8::1:0:0:1"));
    CHECK_STR(text(parse("2001:db8:0:1:1:1:1:1"), buf), S("2001:db8:0:1:1:1:1:1"));
    CHECK_STR(text(parse("2001:DB8::A"), buf), S("2001:db8::a"));
    CHECK_STR(text(parse("::ffff:192.0.2.1"), buf), S("::ffff:192.0.2.1"));
    CHECK_STR(text(parse("64:ff9b::192.0.2.1"), buf), S("64:ff9b::c000:201"));
}

TEST(addr_refuses_malformed_ipv6) {
    IpAddr ip;
    CHECK(!ip_parse(S("1::2::3"), &ip));
    CHECK(!ip_parse(S(":1"), &ip));
    CHECK(!ip_parse(S("1:"), &ip));
    CHECK(!ip_parse(S("1:2:3:4:5:6:7:8:9"), &ip));
    CHECK(!ip_parse(S("1:2:3:4:5:6:7"), &ip));
    CHECK(!ip_parse(S("12345::"), &ip));
    CHECK(!ip_parse(S("fe80::1%en0"), &ip));
    CHECK(!ip_parse(S("::1.2.3"), &ip));
}

TEST(addr_tells_the_scope) {
    CHECK_EQ(ip_scope(parse("8.8.8.8")), IP_SCOPE_GLOBAL);
    CHECK_EQ(ip_scope(parse("10.1.2.3")), IP_SCOPE_PRIVATE);
    CHECK_EQ(ip_scope(parse("172.16.0.1")), IP_SCOPE_PRIVATE);
    CHECK_EQ(ip_scope(parse("172.32.0.1")), IP_SCOPE_GLOBAL);
    CHECK_EQ(ip_scope(parse("192.168.1.1")), IP_SCOPE_PRIVATE);
    CHECK_EQ(ip_scope(parse("100.64.0.1")), IP_SCOPE_PRIVATE);
    CHECK_EQ(ip_scope(parse("127.0.0.1")), IP_SCOPE_LOOPBACK);
    CHECK_EQ(ip_scope(parse("169.254.1.1")), IP_SCOPE_LINK_LOCAL);
    CHECK_EQ(ip_scope(parse("224.0.0.251")), IP_SCOPE_MULTICAST);
    CHECK_EQ(ip_scope(parse("239.255.255.250")), IP_SCOPE_MULTICAST);
    CHECK_EQ(ip_scope(parse("255.255.255.255")), IP_SCOPE_BROADCAST);
    CHECK_EQ(ip_scope(parse("0.0.0.0")), IP_SCOPE_UNSPECIFIED);
    CHECK_EQ(ip_scope(parse("::")), IP_SCOPE_UNSPECIFIED);
    CHECK_EQ(ip_scope(parse("::1")), IP_SCOPE_LOOPBACK);
    CHECK_EQ(ip_scope(parse("fe80::1")), IP_SCOPE_LINK_LOCAL);
    CHECK_EQ(ip_scope(parse("ff02::fb")), IP_SCOPE_MULTICAST);
    CHECK_EQ(ip_scope(parse("fd00::1")), IP_SCOPE_PRIVATE);
    CHECK_EQ(ip_scope(parse("2001:db8::1")), IP_SCOPE_GLOBAL);
    CHECK_EQ(ip_scope(parse("::ffff:10.0.0.1")), IP_SCOPE_PRIVATE);
}

TEST(addr_matches_prefixes) {
    IpAddr net;
    u32 bits;
    CHECK(ip_parse_prefix(S("10.0.0.0/8"), &net, &bits));
    CHECK_EQ(bits, 8);
    CHECK(ip_in_prefix(parse("10.200.1.1"), net, bits));
    CHECK(!ip_in_prefix(parse("11.0.0.1"), net, bits));
    CHECK(!ip_in_prefix(parse("::1"), net, bits));
    CHECK(ip_parse_prefix(S("2001:db8::/33"), &net, &bits));
    CHECK(ip_in_prefix(parse("2001:db8:7fff::1"), net, bits));
    CHECK(!ip_in_prefix(parse("2001:db8:8000::1"), net, bits));
    CHECK(ip_parse_prefix(S("192.0.2.7"), &net, &bits));
    CHECK_EQ(bits, 32);
    CHECK(ip_in_prefix(parse("192.0.2.7"), net, 0));
    CHECK(!ip_parse_prefix(S("10.0.0.0/33"), &net, &bits));
    CHECK(!ip_parse_prefix(S("10.0.0.0/"), &net, &bits));
    CHECK(!ip_parse_prefix(S("10.0.0.0/x"), &net, &bits));
    CHECK(!ip_in_prefix(parse("10.0.0.1"), parse("10.0.0.0"), 40));
}

TEST(addr_orders_ipv4_before_ipv6) {
    CHECK(ip_cmp(parse("255.255.255.255"), parse("::")) < 0);
    CHECK(ip_cmp(parse("10.0.0.2"), parse("10.0.0.10")) < 0);
    CHECK_EQ(ip_cmp(parse("10.0.0.2"), parse("10.0.0.2")), 0);
    CHECK(ip_hash(parse("10.0.0.2")) != ip_hash(parse("10.0.0.3")));
}

TEST(addr_writes_mac_addresses) {
    u8 mac[6] = {0x02, 0x00, 0x5e, 0xab, 0xcd, 0xef};
    char buf[32];
    usize n = mac_format(mac, buf, sizeof buf);
    CHECK_STR(((Str){buf, n}), S("02:00:5e:ab:cd:ef"));
}
