#include "test.h"

#include "net/packet.h"

static IpAddr parse(const char *s) {
    IpAddr ip = {0};
    CHECK(ip_parse(str_from_cstr(s), &ip));
    return ip;
}

static Packet tcp(const char *src, const char *dst, u16 sport, u16 dport) {
    Packet p = {0};
    p.protocol = PROTO_TCP;
    p.src = parse(src), p.dst = parse(dst);
    p.src_port = sport, p.dst_port = dport;
    p.tcp_flags = TCP_SYN | TCP_ACK;
    return p;
}

TEST(packet_decodes_an_ethernet_tcp_frame) {
    u8 frame[256];
    Packet in = tcp("192.168.1.20", "192.0.2.10", 50311, 443);
    usize n = packet_build(LINK_ETHERNET, &in, (const u8 *)"hello", 5, frame, sizeof frame);
    CHECK_EQ(n, 14 + 20 + 20 + 5);
    Packet out;
    CHECK(packet_decode(LINK_ETHERNET, frame, n, (u32)n, 42, &out));
    CHECK_EQ(out.ts_ns, 42);
    CHECK_EQ(out.wire_len, n);
    CHECK_EQ(out.ip_version, 4);
    CHECK_EQ(out.protocol, PROTO_TCP);
    CHECK_EQ(out.ip_proto, 6);
    CHECK(ip_eq(out.src, in.src));
    CHECK(ip_eq(out.dst, in.dst));
    CHECK_EQ(out.src_port, 50311);
    CHECK_EQ(out.dst_port, 443);
    CHECK_EQ(out.tcp_flags, TCP_SYN | TCP_ACK);
    CHECK_EQ(out.payload_len, 5);
    CHECK(out.has_mac);
}

TEST(packet_decodes_ipv6_udp_and_icmpv6) {
    u8 frame[256];
    Packet in = {0};
    in.protocol = PROTO_UDP;
    in.src = parse("2001:db8::1"), in.dst = parse("2001:db8::2");
    in.src_port = 5353, in.dst_port = 5353;
    usize n = packet_build(LINK_RAW, &in, NULL, 10, frame, sizeof frame);
    Packet out;
    CHECK(packet_decode(LINK_RAW, frame, n, (u32)n, 0, &out));
    CHECK_EQ(out.ip_version, 6);
    CHECK_EQ(out.protocol, PROTO_UDP);
    CHECK_EQ(out.dst_port, 5353);
    CHECK_EQ(out.payload_len, 10);
    in.protocol = PROTO_ICMP;
    in.icmp_type = 128;
    n = packet_build(LINK_NULL, &in, NULL, 8, frame, sizeof frame);
    CHECK(packet_decode(LINK_NULL, frame, n, (u32)n, 0, &out));
    CHECK_EQ(out.protocol, PROTO_ICMP);
    CHECK_EQ(out.ip_proto, 58);
    CHECK_EQ(out.icmp_type, 128);
}

TEST(packet_decodes_arp) {
    u8 frame[64];
    Packet in = {0};
    in.protocol = PROTO_ARP;
    in.src = parse("192.168.1.20"), in.dst = parse("192.168.1.1");
    in.arp_op = ARP_REQUEST;
    usize n = packet_build(LINK_ETHERNET, &in, NULL, 0, frame, sizeof frame);
    CHECK_EQ(n, 42);
    Packet out;
    CHECK(packet_decode(LINK_ETHERNET, frame, n, 60, 0, &out));
    CHECK_EQ(out.protocol, PROTO_ARP);
    CHECK_EQ(out.arp_op, ARP_REQUEST);
    CHECK(ip_eq(out.dst, in.dst));
    CHECK_EQ(out.wire_len, 60);
    // ARP cannot be written over IPv6 or without Ethernet.
    CHECK_EQ(packet_build(LINK_RAW, &in, NULL, 0, frame, sizeof frame), 0);
}

TEST(packet_skips_vlan_tags) {
    u8 frame[256], tagged[260];
    Packet in = tcp("10.0.0.1", "10.0.0.2", 1000, 22);
    usize n = packet_build(LINK_ETHERNET, &in, NULL, 0, frame, sizeof frame);
    memcpy(tagged, frame, 12);
    tagged[12] = 0x81, tagged[13] = 0x00, tagged[14] = 0x00, tagged[15] = 0x05;
    memcpy(tagged + 16, frame + 12, n - 12);
    Packet out;
    CHECK(packet_decode(LINK_ETHERNET, tagged, n + 4, (u32)n + 4, 0, &out));
    CHECK_EQ(out.dst_port, 22);
}

TEST(packet_reads_linux_cooked_captures) {
    u8 frame[256], sll[300] = {0}, sll2[300] = {0};
    Packet in = tcp("10.0.0.1", "10.0.0.2", 1000, 80);
    usize n = packet_build(LINK_RAW, &in, NULL, 0, frame, sizeof frame);
    sll[14] = 0x08, sll[15] = 0x00;
    memcpy(sll + 16, frame, n);
    Packet out;
    CHECK(packet_decode(LINK_LINUX_SLL, sll, n + 16, (u32)n + 16, 0, &out));
    CHECK_EQ(out.dst_port, 80);
    sll2[0] = 0x08, sll2[1] = 0x00;
    memcpy(sll2 + 20, frame, n);
    CHECK(packet_decode(LINK_LINUX_SLL2, sll2, n + 20, (u32)n + 20, 0, &out));
    CHECK_EQ(out.dst_port, 80);
    CHECK(packet_decode(LINK_IPV4, frame, n, (u32)n, 0, &out));
    CHECK(!packet_decode(LINK_IPV6, frame, n, (u32)n, 0, &out));
}

TEST(packet_keeps_the_protocol_of_a_cut_transport_header) {
    u8 frame[256];
    Packet in = tcp("10.0.0.1", "10.0.0.2", 1000, 80);
    usize n = packet_build(LINK_RAW, &in, NULL, 0, frame, sizeof frame);
    Packet out;
    CHECK(packet_decode(LINK_RAW, frame, 30, (u32)n, 0, &out)); // a snapshot of 30 bytes
    CHECK_EQ(out.protocol, PROTO_TCP);
    CHECK_EQ(out.src_port, 0);
    CHECK_EQ(out.wire_len, n);
    CHECK(!packet_decode(LINK_RAW, frame, 19, (u32)n, 0, &out));
}

TEST(packet_does_not_read_ports_of_later_fragments) {
    u8 frame[256];
    Packet in = tcp("10.0.0.1", "10.0.0.2", 1000, 80);
    usize n = packet_build(LINK_RAW, &in, NULL, 0, frame, sizeof frame);
    frame[6] = 0x00, frame[7] = 0x10; // fragment offset 16
    Packet out;
    CHECK(packet_decode(LINK_RAW, frame, n, (u32)n, 0, &out));
    CHECK_EQ(out.protocol, PROTO_TCP);
    CHECK_EQ(out.dst_port, 0);
}

TEST(packet_follows_ipv6_extension_headers) {
    u8 frame[256];
    Packet in = {0};
    in.protocol = PROTO_UDP;
    in.src = parse("2001:db8::1"), in.dst = parse("2001:db8::2");
    in.src_port = 1, in.dst_port = 53;
    usize n = packet_build(LINK_RAW, &in, NULL, 0, frame, sizeof frame);
    // Put a hop-by-hop header of 8 bytes between the IPv6 header and UDP.
    u8 ext[300];
    memcpy(ext, frame, 40);
    ext[6] = 0; // next: hop-by-hop
    ext[4] = 0, ext[5] = (u8)(n - 40 + 8);
    memset(ext + 40, 0, 8);
    ext[40] = 17; // then UDP
    memcpy(ext + 48, frame + 40, n - 40);
    Packet out;
    CHECK(packet_decode(LINK_RAW, ext, n + 8, (u32)n + 8, 0, &out));
    CHECK_EQ(out.protocol, PROTO_UDP);
    CHECK_EQ(out.dst_port, 53);
}

TEST(packet_refuses_what_is_not_ip) {
    u8 frame[64] = {0};
    frame[12] = 0x88, frame[13] = 0xcc; // LLDP
    Packet out;
    CHECK(!packet_decode(LINK_ETHERNET, frame, sizeof frame, 64, 0, &out));
    CHECK(!packet_decode(LINK_ETHERNET, frame, 10, 64, 0, &out));
    CHECK(!packet_decode(999, frame, sizeof frame, 64, 0, &out));
    CHECK(!link_supported(999));
    CHECK(link_supported(LINK_ETHERNET));
}

TEST(packet_ignores_ethernet_padding) {
    u8 frame[256];
    Packet in = tcp("10.0.0.1", "10.0.0.2", 1000, 80);
    usize n = packet_build(LINK_ETHERNET, &in, NULL, 0, frame, sizeof frame);
    memset(frame + n, 0xee, 6); // padded to the minimum frame
    Packet out;
    CHECK(packet_decode(LINK_ETHERNET, frame, n + 6, (u32)n + 6, 0, &out));
    CHECK_EQ(out.payload_len, 0);
}
